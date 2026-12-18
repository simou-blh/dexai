"""Experiment 12a: leave-one-encoding-out validation (CIC + SYNTHETIC names only).

All model and hyperparameter choices for the encoding-robust detectors are made
here. The independent dataset is never read by this module (a test enforces it).
The choices are written to results/tables/robust_selection.json, which is
committed BEFORE the final test is run.

Encodings ("folds"): the real CIC names (DNSExfiltrator, base64-like) and two
SYNTHETIC encodings generated offline: hex and base32 (cut to 41 characters,
half with a numeric chunk label). Dictionary-word names are NOT used here: they
stay a held-out stress test.

Per seed (CIC split as everywhere, 60/20/20 of distinct names):
  - augmented configs (aug=True): for each fold, train on CIC training benign
    names + the attack names of the two other encodings, validate on CIC
    validation benign names + the held-out encoding. Synthetic attack names in
    training: as many as real CIC training attack names.
  - non-augmented configs (aug=False): trained on CIC only; their "cic_base64"
    fold is the ordinary CIC validation (in distribution).
  - metrics at threshold 0.5: recall on the held-out encoding, FPR on CIC
    validation benign names.
Selection, per model family: the score is the worst recall over the hex and
base32 folds (held-out names unseen by every config), mean over seeds. Allowed
configs: FPR (worst fold, mean over seeds) <= FPR_BUDGET and recall on CIC
validation attacks >= CIC_RECALL_FLOOR in every seed. Ties go to the simpler
config. The "cic_base64" fold is reported, not used: for augmented configs it
trains on synthetic attacks only, for the others it is in-distribution. Features that fail the shortcut check (rule in
src/robust/features.py) are excluded from selection.

Caveat: hex was chosen as a synthetic encoding while we already knew that hex
names (dnscat2) break the tree models. No independent-test data is used, but
the choice is informed by that earlier result.

Run from the project root:  python -m src.experiments.robust_validation
"""
import gc
import json
import warnings
from datetime import datetime, timezone

import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.experiments.seed_stability import N_SEEDS, split
from src.robust.features import (AUG_ENCODINGS, CANDIDATE_FEATURES, SHORTCUT_RULE, BigramLM, extra_columns, lengths,
                                 shortcut_check, synthetic_attacks)
from src.robust.models import CURRENT, build, feature_columns, grid, name
from src.sessions.features import CI_COLUMNS, name_table

warnings.filterwarnings("ignore", category=FutureWarning)

FOLDS = ("cic_base64",) + AUG_ENCODINGS
FPR_BUDGET = 0.005
CIC_RECALL_FLOOR = 0.99
# Selection uses the folds whose held-out names are unseen by EVERY config (hex, base32).
# The "cic_base64" fold is reported only: for augmented configs it means training on
# synthetic attacks alone and testing on the real tool; for the others it is ordinary
# in-distribution validation, so it would not compare like with like.
SELECTION_FOLDS = AUG_ENCODINGS
SELECTION_FILE = "robust_selection.json"


def complexity(cfg):
    """Smaller = simpler (used only to break exact ties)."""
    return (int(cfg.get("bigram", False)), int(cfg.get("aug", False)),
            cfg.get("n_estimators", 0), cfg.get("max_depth") or 99,
            int(not cfg.get("monotone", False)), abs(np.log10(cfg.get("C", 1.0))))


def frame(names, lm):
    base = name_table(names)[CI_COLUMNS]
    return pd.concat([base.reset_index(drop=True), extra_columns(names, lm)], axis=1)


def fold_row(m, cols, Xv, yv, X_cic_att):
    """Recall on the held-out encoding, FPR on CIC validation benign names, and recall on
    CIC validation attack names (NaN when the model was trained without CIC attacks)."""
    d = m.predict_proba(Xv[cols].to_numpy(float))[:, 1] >= 0.5
    cic = np.nan if X_cic_att is None else float(
        (m.predict_proba(X_cic_att[cols].to_numpy(float))[:, 1] >= 0.5).mean())
    return {"recall": float(d[yv == 1].mean()), "fpr": float(d[yv == 0].mean()), "cic_val_recall": cic}


def select(summary, configs, allowed):
    chosen = {}
    by_name = {name(c): c for c in configs}
    for fam in ("logreg", "random_forest", "xgboost"):
        s = summary[(summary["family"] == fam) & summary["config"].map(lambda n: allowed(by_name[n]))]
        if s.empty:
            continue
        ok = s[(s["max_fpr_mean"] <= FPR_BUDGET) & (s["cic_val_recall_min"] >= CIC_RECALL_FLOOR)]
        pool, budget_met = (ok, True) if len(ok) else (s.nsmallest(1, "max_fpr_mean"), False)
        best = pool["worst_recall_mean"].max()
        tied = [by_name[n] for n in pool.loc[pool["worst_recall_mean"] == best, "config"]]
        chosen[fam] = {"config": min(tied, key=complexity), "fpr_budget_met": budget_met}
    return chosen


def main():
    cfg = load_config()
    proc = ROOT / cfg["paths"]["processed_dir"]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    seeds = list(range(cfg["random_seed"], cfg["random_seed"] + N_SEEDS))
    cic = pd.read_parquet(proc / "dns_features.parquet", columns=["qname", "label"])
    names, y = cic["qname"].tolist(), cic["label"].to_numpy()
    print(f"CIC distinct names: {len(names):,}", flush=True)
    base_cic = name_table(names)[CI_COLUMNS].reset_index(drop=True)

    configs = grid()
    rows, shortcut = [], None
    for seed in seeds:
        tr, va, _ = split(y, cfg, seed)
        lm = BigramLM().fit([names[i] for i in tr if y[i] == 0])
        X = pd.concat([base_cic, extra_columns(names, lm)], axis=1)
        if seed == seeds[0]:
            L = lengths(names)
            shortcut = pd.DataFrame([shortcut_check(c, X[c].to_numpy()[tr], y[tr], L[tr])
                                     for c in CI_COLUMNS + ["bigram_llh", "longest_label"]])
        n_tr, n_va = int((y[tr] == 1).sum()), int((y[va] == 1).sum())
        syn_tr = {e: frame(synthetic_attacks([e], n_tr, seed + 100 * k), lm)
                  for k, e in enumerate(AUG_ENCODINGS, 1)}
        syn_va = {e: frame(synthetic_attacks([e], n_va, seed + 100 * k + 50), lm)
                  for k, e in enumerate(AUG_ENCODINGS, 1)}
        ben_tr, att_tr = X.iloc[tr[y[tr] == 0]], X.iloc[tr[y[tr] == 1]]
        ben_va, att_va = X.iloc[va[y[va] == 0]], X.iloc[va[y[va] == 1]]

        def stack(ben, att_parts):
            Xs = pd.concat([ben] + att_parts, ignore_index=True)
            ys = np.r_[np.zeros(len(ben), int), np.ones(sum(len(a) for a in att_parts), int)]
            return Xs, ys

        val_sets = {"cic_base64": stack(ben_va, [att_va]),
                    **{e: stack(ben_va, [syn_va[e]]) for e in AUG_ENCODINGS}}
        for c in configs:
            print(f"seed {seed}: {name(c)}", flush=True)
            cols = feature_columns(c)
            key = {"seed": seed, "config": name(c), "family": c["family"]}
            if not c["aug"]:
                Xtr, ytr = stack(ben_tr, [att_tr])
                m = build(c, seed).fit(Xtr[cols].to_numpy(float), ytr)
                for fold, (Xv, yv) in val_sets.items():
                    rows.append({**key, "fold": fold, "cic_seen_in_training": True,
                                 **fold_row(m, cols, Xv, yv, att_va)})
                del m
                gc.collect()
                continue
            for fold in FOLDS:
                others = [e for e in AUG_ENCODINGS if e != fold]
                share = n_tr // len(others)
                with_cic = fold != "cic_base64"
                parts = ([att_tr] if with_cic else []) + [syn_tr[e].iloc[:share] for e in others]
                Xtr, ytr = stack(ben_tr, parts)
                m = build(c, seed).fit(Xtr[cols].to_numpy(float), ytr)
                Xv, yv = val_sets[fold]
                rows.append({**key, "fold": fold, "cic_seen_in_training": with_cic,
                             **fold_row(m, cols, Xv, yv, att_va if with_cic else None)})
                del m, Xtr, ytr
                gc.collect()

    runs = pd.DataFrame(rows)
    runs.insert(0, "data", "CIC + SYNTHETIC")
    runs.to_csv(OUT_DIR / "robust_validation_runs.csv", index=False)
    sel = runs[runs["fold"].isin(SELECTION_FOLDS)]
    per_seed = sel.groupby(["config", "family", "seed"]).agg(
        worst_recall=("recall", "min"), max_fpr=("fpr", "max"),
        cic_val_recall=("cic_val_recall", "min")).reset_index()
    summary = per_seed.groupby(["config", "family"]).agg(
        worst_recall_mean=("worst_recall", "mean"), worst_recall_std=("worst_recall", "std"),
        max_fpr_mean=("max_fpr", "mean"), cic_val_recall_min=("cic_val_recall", "min")).reset_index()
    fold_rec = runs.pivot_table(index="config", columns="fold", values="recall", aggfunc="mean")
    summary = summary.merge(fold_rec.add_prefix("recall_").reset_index(), on="config")
    summary = summary.sort_values(["family", "worst_recall_mean"], ascending=[True, False])
    summary.to_csv(OUT_DIR / "robust_validation_summary.csv", index=False)
    shortcut["role"] = np.where(shortcut["feature"].isin(CANDIDATE_FEATURES), "new candidate", "existing (reference)")
    failing = set(shortcut.loc[shortcut["fails_shortcut_check"] & shortcut["feature"].isin(CANDIDATE_FEATURES), "feature"])
    shortcut.to_csv(OUT_DIR / "robust_shortcut_check.csv", index=False)
    def allowed(c):
        cols = feature_columns(c)
        return not (set(cols) & failing)
    chosen = select(summary, configs, allowed)
    xgb = summary[summary["family"] == "xgboost"]
    mono = select(xgb[xgb["config"].str.contains("monotone=True")], configs, allowed)["xgboost"]
    free = select(xgb[xgb["config"].str.contains("monotone=False")], configs, allowed)["xgboost"]
    selection = {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "protocol": "leave-one-encoding-out on CIC + SYNTHETIC hex/base32; independent test data not read",
        "folds": list(FOLDS), "seeds": seeds, "threshold": 0.5, "fpr_budget": FPR_BUDGET,
        "selection_folds": list(SELECTION_FOLDS), "cic_recall_floor": CIC_RECALL_FLOOR,
        "selection_rule": "max mean worst recall over the hex and base32 folds, subject to mean worst-fold FPR <= budget and CIC validation recall >= floor in every seed; ties -> simpler; the cic_base64 fold is reported only",
        "shortcut_rule": SHORTCUT_RULE, "features_failing_shortcut_check": sorted(failing),
        "selected": {fam: v["config"] for fam, v in chosen.items()},
        "fpr_budget_met": {fam: v["fpr_budget_met"] for fam, v in chosen.items()},
        "xgboost_monotone_best": mono["config"], "xgboost_unconstrained_best": free["config"],
        "current": CURRENT,
        "caveat": "hex was chosen as a synthetic encoding while it was already known that hex names "
                  "(dnscat2) break the tree models",
    }
    (OUT_DIR / SELECTION_FILE).write_text(json.dumps(selection, indent=2), encoding="utf-8")

    pd.set_option("display.width", 250)
    pd.set_option("display.max_colwidth", 120)
    lines = ["Leave-one-encoding-out validation on CIC + SYNTHETIC names (hex, base32 generated offline).",
             "Independent test data not read. Threshold 0.5. FPR on CIC validation benign names.", "",
             "=== SHORTCUT CHECK (CIC training names, seed %d) ===" % seeds[0], SHORTCUT_RULE,
             shortcut.round(4).to_string(index=False), "",
             "=== TOP CONFIGS PER FAMILY (mean over seeds) ==="]
    for fam, g in summary.groupby("family"):
        lines.append(g.head(8).round(4).to_string(index=False))
        lines.append("")
    cur_names = [name(c) for c in CURRENT.values()]
    lines += ["=== CURRENT MODELS ===", summary[summary["config"].isin(cur_names)].round(4).to_string(index=False), "",
              "=== SELECTED ==="] + [f"{fam}: {name(v['config'])} (FPR budget met: {v['fpr_budget_met']})"
                                     for fam, v in chosen.items()]
    lines += [f"xgboost, best monotone: {name(mono['config'])}",
              f"xgboost, best unconstrained: {name(free['config'])}", "",
              "Caveat: " + selection["caveat"] + "."]
    txt = "\n".join(lines)
    print(txt)
    (OUT_DIR / "robust_validation_report.txt").write_text(txt, encoding="utf-8")


if __name__ == "__main__":
    main()
