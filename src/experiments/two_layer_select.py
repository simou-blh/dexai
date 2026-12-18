"""Inner selection of the two-layer detector (docs/two_layer_plan.md, section 6).

For every pair of training tools and every other tool h: fit on the pair, choose
the alert threshold on the validation benign windows, score the windows of h.
For an outer fold that holds out tool t, only runs in which t is neither trained
on nor scored are used. Nothing is scored on benign TEST captures here.

Outputs: results/tables/two_layer_selection_runs.csv and two_layer_selection.json
(commit both BEFORE src.experiments.two_layer_outer is run).

Run from the project root:  python -m src.experiments.two_layer_select
"""
import time
from itertools import combinations

import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.tunnel import layers as la
from src.tunnel.pipeline import FPR_BUDGET, SEEDS, TOOLS, Data, SeedRun, tunnel_recall, write_json

TIE_DECIMALS = 3


def run_seed(data, seed):
    s = SeedRun(data, seed)
    w = data.win
    val = data.benign_mask(seed, "val")
    caps = {t: sorted(data.pool.loc[data.pool["tool"] == t, "capture"].unique()) for t in TOOLS}
    rows = []
    sets = [c for k in (1, 2) for c in combinations(TOOLS, k)]
    for ia, ca in enumerate(la.A_CONFIGS):
        feats = {c: s.windows(s.score_names(s.fit_a(c, ca)))[0] for c in sets}
        for pair in combinations(TOOLS, 2):
            F = feats[pair]
            for ib, cb in enumerate(la.B_CONFIGS):
                b = s.fit_b(pair, feats, cb, la.WINDOW_FEATURES)
                p = b.predict_proba(F)[:, 1].astype(float)
                thr = la.alert_threshold(p[val], w.loc[val, "lab"], FPR_BUDGET)
                for h in TOOLS:
                    if h in pair:
                        continue
                    m = (w["tool"] == h).to_numpy()
                    r = tunnel_recall(p[m] >= thr, w.loc[m, "capture"], caps[h])
                    rows.append({"seed": seed, "trained_on": "+".join(pair), "held_out": h, "a": ia, "b": ib,
                                 "layer_a": la.config_name(ca), "layer_b": la.config_name(cb), "threshold": thr,
                                 "window_recall": r.mean(), "tunnels_alerted": (r > 0).mean()})
        print(f"seed {seed}: {la.config_name(ca)} done", flush=True)
    return pd.DataFrame(rows), {"rho": s.rho, "dropped": s.dropped}


def choose(runs, tools):
    """Best (a, b): highest mean over seeds of the worst held-out window recall; ties to the simpler."""
    inside = runs[runs["held_out"].isin(tools) & runs["trained_on"].map(lambda x: set(x.split("+")) <= set(tools))]
    worst = inside.groupby(["a", "b", "seed", "held_out"])["window_recall"].mean() \
        .groupby(["a", "b", "seed"]).min().groupby(["a", "b"]).mean().round(TIE_DECIMALS)
    a, b = worst[worst == worst.max()].sort_index().index[0]
    return int(a), int(b), worst


def main():
    tmp = ROOT / load_config()["paths"]["processed_dir"] / "tunnel"
    data = Data()
    print(f"{len(data.win):,} windows, {len(data.used):,} names", flush=True)
    parts, shortcut = [], {}
    for seed in SEEDS:
        t = time.time()
        r, shortcut[str(seed)] = run_seed(data, seed)
        r.to_csv(tmp / f"selection_{seed}.csv", index=False)
        parts.append(r)
        print(f"seed {seed}: {time.time() - t:.0f} s, dropped {shortcut[str(seed)]['dropped']}", flush=True)
    runs = pd.concat(parts, ignore_index=True)
    runs.to_csv(OUT_DIR / "two_layer_selection_runs.csv", index=False)
    out = {"rule": "highest mean over seeds of the worst held-out tool's window recall, rounded to "
                   f"{TIE_DECIMALS} decimals; ties to the simpler Layer A, then the simpler Layer B",
           "fpr_budget_validation": FPR_BUDGET, "seeds": list(SEEDS), "shortcut_check": shortcut,
           "note": "The same choice is used for the source-only key and for every ablation.", "outer": {}}
    for key, tools in [(t, [x for x in TOOLS if x != t]) for t in TOOLS] + [("final", list(TOOLS))]:
        a, b, worst = choose(runs, tools)
        entry = {"selected_from": tools, "a": a, "b": b, "layer_a": la.A_CONFIGS[a], "layer_b": la.B_CONFIGS[b],
                 "score": float(worst[(a, b)]), "all_scores": {f"a{i}_b{j}": float(v) for (i, j), v in worst.items()}}
        if key == "final":
            out["final"] = entry
        else:
            out["outer"][key] = entry
        print(key, entry["layer_a"], entry["layer_b"], entry["score"])
    write_json(OUT_DIR / "two_layer_selection.json", out)


if __name__ == "__main__":
    main()
