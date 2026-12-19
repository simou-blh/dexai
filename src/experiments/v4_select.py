"""Inner selection of the long layer of detector v4 (docs/v4_plan.md, section 5).

One run: two tools left out, one training network, another network for the 0.5%
threshold; share of tunnels of each left-out tool alerted, mean over the recorded
tunnels and their two slow replays. The adversarial set is never read here.
Outputs: results/tables/v4_inner.csv and v4_selection.json (commit before the outer
test). Finished (seed, network) blocks are kept in data/processed/v4/inner/; with a
time limit in seconds the script stops between blocks with exit code 3.

Run from the project root:  python -m src.experiments.v4_select [seconds]
"""
import sys
import time
from itertools import combinations

import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.tunnel.layers import config_name
from src.tunnel.pipeline import write_json
from src.v3.pipeline import INNER_SEEDS, NETS, TOOLS, others, without
from src.v4.pipeline import CONFIGS, LONG_BUDGET, VERSIONS, LongModel, Units, folder, unit_threshold


def captures_of(units):
    """Captures of every tool: the same tunnels as in v3."""
    c = pd.read_csv(OUT_DIR / "v3_counts.csv")
    c = c[c["tool"] != "benign"].groupby("tool")["capture"].unique()
    return {t: sorted(c[t]) for t in TOOLS}


def share_alerted(x, hit, captures):
    """Share of tunnels with at least one alerting unit; a tunnel without a unit is missed."""
    got = x.loc[hit, "capture"].nunique()
    return got / len(captures)


def run_block(units, seed, m, captures):
    rows = []
    for pair in combinations(TOOLS, 2):
        for i, config in enumerate(CONFIGS):
            model = LongModel(units, without(*pair), (m,), config, seed)
            x = units.tunnels(pair, seed)
            s = model.score(x)
            for n in others((m,)):
                thr = unit_threshold([model.score(units.benign[n])], LONG_BUDGET)
                for t, left in (pair, pair[::-1]):
                    for v in VERSIONS:
                        k = ((x["tool"] == t) & (x["version"] == v)).to_numpy()
                        rows.append({"seed": seed, "train_net": m, "cal_net": n, "tool": t, "also_out": left, "version": v,
                                     "config": i, "alerted": share_alerted(x[k], s[k] >= thr, captures[t]),
                                     "threshold": thr, "dropped": "+".join(model.dropped)})
    return pd.DataFrame(rows)


def choose(runs):
    per_tool = runs.groupby(["config", "tool"])["alerted"].mean().unstack("tool")
    s = pd.DataFrame({"worst": per_tool.min(axis=1).round(3), "mean": per_tool.mean(axis=1).round(3)}).reset_index()
    b = s.sort_values(["worst", "mean", "config"], ascending=[False, False, True]).iloc[0]
    return {"config": int(b["config"]), "worst_tool": float(b["worst"]), "mean": float(b["mean"])}


def fold_runs(runs, tool, net):
    return runs[(runs["also_out"] == tool) & (runs["train_net"] != net) & (runs["cal_net"] != net)]


def main(limit=1e9):
    out, start = OUT_DIR / "v4_selection.json", time.monotonic()
    if out.exists():
        raise SystemExit("the selection already exists; it is made once")
    d = folder() / "inner"
    d.mkdir(exist_ok=True)
    units = Units()
    captures, longest = captures_of(units), 0.0
    for m in NETS:
        for seed in INNER_SEEDS:
            f = d / f"{seed}_{m}.csv"
            if f.exists():
                continue
            t0 = time.monotonic()
            if t0 - start + 1.2 * longest > limit:
                raise SystemExit(3)
            run_block(units, seed, m, captures).to_csv(f, index=False)
            longest = max(longest, time.monotonic() - t0)
            print(f"{m} seed {seed}: {time.monotonic() - t0:.0f} s", flush=True)
    runs = pd.concat([pd.read_csv(d / f"{s}_{m}.csv") for m in NETS for s in INNER_SEEDS], ignore_index=True)
    runs.round(6).to_csv(OUT_DIR / "v4_inner.csv", index=False)
    write_json(out, {"inner_seeds": INNER_SEEDS, "configs": [config_name(c) for c in CONFIGS],
                     "outer": {t: {n: choose(fold_runs(runs, t, n)) for n in NETS} for t in TOOLS}, "final": choose(runs)})
    print(out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main(*map(float, sys.argv[1:2]))
