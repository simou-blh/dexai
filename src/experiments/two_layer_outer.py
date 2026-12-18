"""Outer leave-one-tool-out test of the two-layer detector (docs/two_layer_plan.md).

Runs ONCE, with the configurations of results/tables/two_layer_selection.json,
which must be committed and unchanged. Raw outputs in results/tables/:
  two_layer_tunnels.csv     one row per seed, held-out tool, key, method, variant, tunnel
  two_layer_benign.csv      false alarms per benign TEST capture
  two_layer_names.csv       Layer A per name (recall of the held-out tool, FPR per lab)
  two_layer_reliability.csv Brier, ECE and REVIEW share of the two-layer detector
Methods: two_layer, count_rule, layer_a_alone, no_layer_a, no_synthetic,
plus_short_names, plus_qtype (no CIC). Variants thin10 and thin100 are SYNTHETIC.

Run from the project root:  python -m src.experiments.two_layer_outer
"""
import json
import subprocess
import time
from itertools import combinations

import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT
from src.evaluation.selective_metrics import confidence
from src.reliability.selective_classification import select_threshold
from src.tunnel import layers as la
from src.tunnel.pipeline import FPR_BUDGET, LABS, SEEDS, TOOLS, Data, SeedRun, tunnel_recall

SELECTION = OUT_DIR / "two_layer_selection.json"
EQUAL_FPR = 0.01
TARGET_RISK, TAUS = 0.005, np.round(np.arange(0.5, 1.0, 0.005), 3)
QTYPE = ["q_a", "q_aaaa", "q_txt", "q_cname", "q_mx", "q_null"]
VARIANTS = ("full", "thin10", "thin100")
KEYS = ("suffix", "source")


def require_committed(path, root=ROOT):
    """Stop unless `path` is tracked by git and identical to the last commit."""
    def git(*a):
        return subprocess.run(["git", *a], cwd=root, capture_output=True, text=True)
    if git("ls-files", "--error-unmatch", str(path)).returncode or git("diff", "--quiet", "HEAD", "--", str(path)).returncode:
        raise SystemExit(f"{path} is not committed: commit the selection before the outer test")


def balanced_brier_ece(y, p, bins=10):
    """Brier score and ECE with equal total weight for both classes."""
    y, p = np.asarray(y, dtype=float), np.asarray(p, dtype=float)
    w = np.where(y == 1, 0.5 / max(y.sum(), 1), 0.5 / max((1 - y).sum(), 1))
    b = np.minimum((p * bins).astype(int), bins - 1)
    ece = sum(abs((w * (y - p))[b == i].sum()) for i in range(bins))
    return float((w * (y - p) ** 2).sum()), float(ece)


def short_share(data):
    """Share of distinct names whose subdomain part has 8 to 12 characters, per window."""
    n = np.array([8 <= len(s) <= 12 for s in data.sub], dtype=float)[data.pair_row]
    tot = np.bincount(data.pair_pos, weights=data.pair_n, minlength=len(data.win))
    return np.bincount(data.pair_pos, weights=data.pair_n * n, minlength=len(data.win)) / np.maximum(tot, 1)


def run_seed(data, seed, selection, totals):
    s, w = SeedRun(data, seed), data.win
    role = {r: data.benign_mask(seed, r) for r in ("val", "test")}
    caps = {t: sorted(data.pool.loc[data.pool["tool"] == t, "capture"].unique()) for t in TOOLS}
    extra = np.column_stack([short_share(data), w[QTYPE].to_numpy(float)])
    tunnels, benign, names, rel, cache = [], [], [], [], {}

    def layer_a(tools, ia, synthetic):
        k = (tools, ia, synthetic)
        if k not in cache:
            p = s.score_names(s.fit_a(tools, la.A_CONFIGS[ia], synthetic))
            cache[k] = (p, np.column_stack([s.windows(p)[0], extra]))
        return cache[k]

    for held in TOOLS:
        train = tuple(t for t in TOOLS if t != held)
        ia, cb = selection["outer"][held]["a"], la.B_CONFIGS[selection["outer"][held]["b"]]
        feats = {c: layer_a(c, ia, True)[1] for k in (1, 2, 3) for c in combinations(train, k)}
        plain = {c: layer_a(c, ia, False)[1] for k in (2, 3) for c in combinations(train, k)}

        p_names = layer_a(train, ia, True)[0]
        for tool, cap, lab, rows in [(g["tool"].iloc[0], c, g["lab"].iloc[0], data.row[g["name_id"].to_numpy()])
                                     for c, g in data.pool.groupby("capture", sort=True)]:
            if tool == held or (tool == "benign" and data.roles[seed][cap] == "test"):
                names.append({"seed": seed, "held_out": held, "lab": lab, "capture": cap, "tool": tool,
                              "names": len(rows), "flagged": int((p_names[rows] >= la.NAME_THRESHOLD).sum())})

        base_cols = list(range(6))
        no_cic = tuple(t for t in train if t != "DNSExfiltrator")
        specs = {"two_layer": (feats, base_cols, train, LABS),
                 "no_layer_a": (feats, base_cols[3:], train, LABS),
                 "no_synthetic": (plain, base_cols, train, LABS),
                 "plus_short_names": (feats, base_cols + [6], train, LABS)}
        if held != "DNSExfiltrator":
            specs["plus_qtype"] = (feats, base_cols + list(range(7, 13)), no_cic, ("UFU",))
        col_names = la.WINDOW_FEATURES + ["short_share"] + QTYPE
        for key in KEYS:
            kmask = (w["key"] == key).to_numpy()
            scores = {"count_rule": (w["n_unique"].to_numpy(float), LABS),
                      "layer_a_alone": (feats[train][:, 0], LABS)}
            for m, (F, cols, tools, labs) in specs.items():
                sub = {k: v[:, cols] for k, v in F.items()}
                b = s.fit_b(tools, sub, cb, [col_names[c] for c in cols], key=key, labs=labs, a_tools=train)
                scores[m] = (b.predict_proba(sub[train])[:, 1].astype(float), labs)
            for m, (p, labs) in scores.items():
                in_lab = w["lab"].isin(labs).to_numpy()
                val, test = (kmask & role[r] & in_lab for r in ("val", "test"))
                thr = {"locked": la.alert_threshold(p[val], w.loc[val, "lab"], FPR_BUDGET),
                       "equal_fpr": la.alert_threshold(p[test], w.loc[test, "lab"], EQUAL_FPR)}
                tag = {"seed": seed, "held_out": held, "key": key, "method": m}
                for v in VARIANTS:
                    t = kmask & (w["tool"] == held).to_numpy() & (w["variant"] == v).to_numpy()
                    n = w.loc[t].groupby("capture").size().reindex(caps[held], fill_value=0)
                    r = {k: tunnel_recall(p[t] >= x, w.loc[t, "capture"], caps[held]) for k, x in thr.items()}
                    tunnels.append(pd.DataFrame({**tag, "variant": v, "capture": caps[held], "windows": n.to_numpy(),
                                                 "recall_locked": r["locked"].to_numpy(),
                                                 "recall_equal_fpr": r["equal_fpr"].to_numpy()}))
                for cap, g in w[test].groupby("capture"):
                    q, tot = p[g.index.to_numpy()], totals.loc[(cap, key)]
                    benign.append({**tag, "lab": g["lab"].iloc[0], "capture": cap, "scored": len(g),
                                   "false_alarms_locked": int((q >= thr["locked"]).sum()),
                                   "false_alarms_equal_fpr": int((q >= thr["equal_fpr"]).sum()),
                                   "threshold_locked": thr["locked"], "threshold_equal_fpr": thr["equal_fpr"],
                                   "eligible": tot["eligible"], "all_windows": tot["windows"],
                                   "client_hours": tot["client_hours"]})
            # reliability of the two-layer detector; REVIEW threshold from inner held-out windows
            full = kmask & (w["variant"] == "full").to_numpy()
            val, test = kmask & role["val"], kmask & role["test"]
            y_in, p_in = [], []
            for h in train:
                pair = tuple(t for t in train if t != h)
                sub = {k: v[:, base_cols] for k, v in feats.items()}
                b = s.fit_b(pair, sub, cb, la.WINDOW_FEATURES, key=key)
                for mask, label in ((full & (w["tool"] == h).to_numpy(), 1), (val, 0)):
                    p_in.append(b.predict_proba(sub[pair][mask])[:, 1].astype(float))
                    y_in.append(np.full(mask.sum(), label))
            tau = select_threshold(np.concatenate(y_in), np.concatenate(p_in), TARGET_RISK, TAUS)
            p = scores["two_layer"][0]
            pos = full & (w["tool"] == held).to_numpy()
            brier, ece = balanced_brier_ece(np.r_[np.ones(pos.sum()), np.zeros(test.sum())], np.r_[p[pos], p[test]])
            rel.append({"seed": seed, "held_out": held, "key": key, "brier": brier, "ece": ece, "tau": tau,
                        "review_tunnel": float((confidence(p[pos]) < tau).mean()),
                        "review_benign": float((confidence(p[test]) < tau).mean())})
        print(f"seed {seed}: {held} done", flush=True)
    return pd.concat(tunnels), pd.DataFrame(benign), pd.DataFrame(names), pd.DataFrame(rel)


def main():
    require_committed(SELECTION)
    outputs = {n: OUT_DIR / f"two_layer_{n}.csv" for n in ("tunnels", "benign", "names", "reliability")}
    if any(p.exists() for p in outputs.values()):
        raise SystemExit("the outer test has already been run; it is run once")
    selection = json.loads(SELECTION.read_text(encoding="utf-8"))
    t = pd.read_csv(OUT_DIR / "two_layer_counts.csv")
    totals = t[t["variant"] == "full"].set_index(["capture", "key"])
    data = Data(keys=KEYS, variants=VARIANTS)
    print(f"{len(data.win):,} windows, {len(data.used):,} names", flush=True)
    parts = []
    for seed in SEEDS:
        t0 = time.time()
        parts.append(run_seed(data, seed, selection, totals))
        print(f"seed {seed}: {time.time() - t0:.0f} s", flush=True)
    for (name, path), frames in zip(outputs.items(), zip(*parts)):
        pd.concat(frames, ignore_index=True).to_csv(path, index=False)
        print("written", path.name)


if __name__ == "__main__":
    main()
