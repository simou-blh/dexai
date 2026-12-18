"""Inner selection of detector v3 (docs/v3_plan.md, section 6).

One run: two tools left out, one training network m (plus public names), one other
network n for percentiles and the 1% threshold; window recall of both left-out
tools under the AND rule. For outer fold (T, o) only runs that leave T out and use
the two networks other than o count, so fold o never sees its own network or tool.
Outputs: results/tables/v3_inner.csv and v3_selection.json (commit before the outer
test). Finished (seed, network) blocks are kept in data/processed/v3/inner/.

Run from the project root:  python -m src.experiments.v3_select
"""
import time
from itertools import combinations

import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.tunnel.layers import config_name
from src.tunnel.pipeline import tunnel_recall, write_json
from src.v3.pipeline import (INNER_SEEDS, NAME_CONFIGS, NETS, TOOLS, VOLUME_CONFIGS, Calibration, Data, NameSet,
                             fit_volume, others, volume_layer, without)


def run_block(data, seed, m, volume):
    """All runs trained on network m. volume[(pair, config)] = {group: volume layer}."""
    names, rows = NameSet(data, (m,), seed), []
    for pair in combinations(TOOLS, 2):
        for i, config in enumerate(NAME_CONFIGS):
            model = names.fit(without(*pair), config)
            L = {g: names.layer(model, g) for g in (*pair, *others((m,)))}
            for j in range(len(VOLUME_CONFIGS)):
                V = volume[pair, j]
                for n in others((m,)):
                    q = data.groups[n]
                    cal = Calibration([(n, L[n], V[n], q.count, q.weight)])
                    for t, left in (pair, pair[::-1]):
                        g = data.groups[t]
                        hit = cal.alerts(L[t], V[t], g.count)["and"]
                        r = tunnel_recall(hit, g.win["capture"], data.captures[t]).mean()
                        rows.append({"seed": seed, "train_net": m, "cal_net": n, "tool": t, "also_out": left,
                                     "name": i, "volume": j, "recall": r, "threshold": cal.thr["and"]})
    return pd.DataFrame(rows)


def choose(runs):
    """Worst tool, then mean over tools (three decimals), then the simpler name and volume model."""
    per_tool = runs.groupby(["name", "volume", "tool"])["recall"].mean().unstack("tool")
    s = pd.DataFrame({"worst": per_tool.min(axis=1).round(3), "mean": per_tool.mean(axis=1).round(3)}).reset_index()
    s = s.sort_values(["worst", "mean", "name", "volume"], ascending=[False, False, True, True])
    b = s.iloc[0]
    return {"name": int(b["name"]), "volume": int(b["volume"]), "worst_tool_recall": float(b["worst"]),
            "mean_recall": float(b["mean"])}


def fold_runs(runs, tool, net):
    return runs[(runs["also_out"] == tool) & (runs["train_net"] != net) & (runs["cal_net"] != net)]


def main():
    out = OUT_DIR / "v3_selection.json"
    if out.exists():
        raise SystemExit("the selection already exists; it is made once")
    folder = ROOT / load_config()["paths"]["processed_dir"] / "v3" / "inner"
    folder.mkdir(exist_ok=True)
    data = Data()
    print(f"{len(data.length):,} names, {sum(len(g.win) for g in data.groups.values()):,} windows", flush=True)
    for m in NETS:
        todo = [s for s in INNER_SEEDS if not (folder / f"{s}_{m}.csv").exists()]
        if not todo:
            continue
        volume = {}
        for pair in combinations(TOOLS, 2):
            for j, c in enumerate(VOLUME_CONFIGS):
                model = fit_volume(data, without(*pair), (m,), c, "suffix")
                volume[pair, j] = {g: volume_layer(data, model, g) for g in (*pair, *others((m,)))}
        for seed in todo:
            t0 = time.time()
            run_block(data, seed, m, volume).to_csv(folder / f"{seed}_{m}.csv", index=False)
            print(f"{m} seed {seed}: {time.time() - t0:.0f} s", flush=True)
    runs = pd.concat([pd.read_csv(folder / f"{s}_{m}.csv") for s in INNER_SEEDS for m in NETS], ignore_index=True)
    runs.round(6).to_csv(OUT_DIR / "v3_inner.csv", index=False)
    write_json(out, {"rule": "and", "inner_seeds": INNER_SEEDS,
                     "name_configs": [config_name(c) for c in NAME_CONFIGS],
                     "volume_configs": [config_name(c) for c in VOLUME_CONFIGS],
                     "outer": {t: {n: choose(fold_runs(runs, t, n)) for n in NETS} for t in TOOLS},
                     "final": choose(runs)})
    print(out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
