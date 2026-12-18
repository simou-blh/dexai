"""Experiment 9: split conformal prediction as a third REVIEW policy (policy C).

Policies, all fitted on the CIC VALIDATION split only (uncalibrated scores):
  A            threshold from clean validation, target selective risk 0.5%
  B            threshold from validation + perturbed copies (noise 0.5, mimicry 0.2)
  C            split conformal, LAC score, alpha = 0.005, calibrated on clean validation
  C_mondrian   same, one quantile per class (class-conditional coverage)
  C_a0.01, C_a0.05   sensitivity of C to alpha

Test data: CIC test split (clean), the SYNTHETIC stress scenarios of the
reliability experiment (feature perturbations, not real traffic), and UFU-Do53-EXF
(another tool; views 'matched' and 'no_prefix'). Five seeds: split, model and
noise are redrawn per seed; the UFU sample is fixed.

Conformal guarantees hold only when calibration and test data are exchangeable,
i.e. on the clean CIC test split. Stress and UFU show what happens when they are not.

Run from the project root:  python -m src.experiments.conformal
"""
import warnings

import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.evaluation.selective_metrics import confidence
from src.experiments.cross_dataset_seeds import ufu_views
from src.experiments.distribution_shift import BUILDERS
from src.experiments.reliability import SCENARIOS, TARGET_RISK, VAL_SHIFTS
from src.experiments.seed_stability import N_SEEDS, split, target_met, threshold_grid
from src.experiments.stress_shift import apply_shift, case_insensitive_frame, reference_stats
from src.reliability.conformal import SplitConformal, conformal_report
from src.reliability.selective_classification import select_threshold

warnings.filterwarnings("ignore", category=FutureWarning)

ALPHA = TARGET_RISK                        # 0.005, the same level as the risk target
CONFORMAL = {"C": (ALPHA, False), "C_mondrian": (ALPHA, True),
             "C_a0.01": (0.01, False), "C_a0.05": (0.05, False)}
METRICS = ["coverage", "selective_risk", "review_benign", "review_attack", "missed_attack",
           "accepted_error_share", "set_coverage"]


def threshold_report(y, p, tau):
    """Policy A/B metrics with the same keys as conformal_report."""
    y = np.asarray(y).astype(int)
    p = np.asarray(p, dtype=float)
    acc = confidence(p) >= tau
    pred = (p >= 0.5).astype(int)
    err = acc & (pred != y)
    n_acc = int(acc.sum())
    return {
        "coverage": n_acc / len(y),
        "selective_risk": float(err[acc].mean()) if n_acc else 0.0,
        "accepted_error_share": float(err.mean()),
        "review_benign": float((~acc)[y == 0].mean()) if (y == 0).any() else np.nan,
        "review_attack": float((~acc)[y == 1].mean()) if (y == 1).any() else np.nan,
        "missed_attack": float((acc & (pred == 0))[y == 1].mean()) if (y == 1).any() else np.nan,
        "set_coverage": np.nan, "empty_sets": np.nan, "double_sets": np.nan,
    }


def run_seed(X, y, views, cfg, seed, taus):
    tr, va, te = split(y, cfg, seed)
    ref = reference_stats(X[tr], y[tr])
    val_sets = [X[va]] + [apply_shift(X[va], y[va], k, lv, ref, seed * 1000 + i)
                          for i, (k, lv) in enumerate(VAL_SHIFTS, start=1)]
    y_mix = np.tile(y[va], len(val_sets))
    tests = {n: (apply_shift(X[te], y[te], k, lv, ref, seed * 1000 + 100 + i), y[te])
             for i, (n, k, lv) in enumerate(SCENARIOS)}
    tests.update({f"ufu_{v}": xy for v, xy in views.items()})

    rows = []
    for mname, build in BUILDERS.items():
        print(f"seed {seed}: {mname}", flush=True)
        model = build(cfg, seed).fit(X[tr], y[tr])
        p_val = [model.predict_proba(v)[:, 1] for v in val_sets]
        p_mix = np.concatenate(p_val)
        tau_a = select_threshold(y[va], p_val[0], TARGET_RISK, taus)
        tau_b = select_threshold(y_mix, p_mix, TARGET_RISK, taus)
        policies = {"A": ("threshold", tau_a, target_met(y[va], p_val[0], tau_a, TARGET_RISK)),
                    "B": ("threshold", tau_b, target_met(y_mix, p_mix, tau_b, TARGET_RISK))}
        for name, (alpha, mondrian) in CONFORMAL.items():
            c = SplitConformal(alpha, mondrian).fit(p_val[0], y[va])
            policies[name] = ("conformal", c, None)
        for tname, (Xt, yt) in tests.items():
            p = model.predict_proba(Xt)[:, 1]
            for pname, (kind, obj, met) in policies.items():
                if kind == "threshold":
                    r = threshold_report(yt, p, obj)
                    extra = {"tau": obj, "q0": np.nan, "q1": np.nan, "target_met": met}
                else:
                    r = conformal_report(yt, p, obj)
                    extra = {"tau": np.nan, "q0": obj.q[0], "q1": obj.q[1], "target_met": np.nan}
                rows.append({"seed": seed, "test": tname, "model": mname, "policy": pname,
                             "alpha": CONFORMAL[pname][0] if pname in CONFORMAL else np.nan,
                             **extra, **r})
    return rows


def main():
    cfg = load_config()
    taus = threshold_grid(cfg)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s, flush=True)
        lines.append(str(s))

    cic = pd.read_parquet(ROOT / cfg["paths"]["processed_dir"] / "dns_features.parquet")
    X, y = case_insensitive_frame(cic).to_numpy(float), cic["label"].to_numpy()
    views = ufu_views(cfg, cic)
    seeds = [cfg["random_seed"] + i for i in range(N_SEEDS)]
    res = pd.DataFrame([r for s in seeds for r in run_seed(X, y, views, cfg, s, taus)])
    res.to_csv(OUT_DIR / "conformal_runs.csv", index=False)

    keys = ["test", "model", "policy"]
    agg = res.groupby(keys, sort=False)[METRICS + ["tau", "q0", "q1"]].agg(["mean", "std"])
    agg.columns = [f"{a}_{b}" for a, b in agg.columns]
    agg = agg.reset_index()
    agg.to_csv(OUT_DIR / "conformal_summary.csv", index=False)

    pd.set_option("display.width", 260)
    pd.set_option("display.max_rows", 500)
    out(f"Policies A, B, C on CIC (clean and SYNTHETIC stress) and UFU-Do53-EXF; seeds {seeds}.")
    out(f"Uncalibrated scores. Target selective risk (A, B) {TARGET_RISK}; conformal alpha (C) "
        f"{ALPHA}. Mean over seeds (std in conformal_summary.csv).")
    out("Conformal coverage is guaranteed only on exchangeable data (clean CIC test).")
    out()
    out("=== THRESHOLDS ON VALIDATION (mean over seeds) ===")
    th = res.drop_duplicates(["seed", "model", "policy"]).groupby(["model", "policy"], sort=False)
    out(th[["tau", "q0", "q1"]].mean().round(4).to_string())
    met = res[res["policy"].isin(["A", "B"])].drop_duplicates(["seed", "model", "policy"])
    out("seeds where the 0.5% target was met on validation:")
    out(met.groupby(["model", "policy"])["target_met"].sum().to_string())
    out()
    main_tests = ["clean", "noise_0.5", "noise_1.0", "mimicry_0.2", "mimicry_0.4",
                  "ufu_matched", "ufu_no_prefix"]
    show = agg[agg["test"].isin(main_tests) & agg["policy"].isin(["A", "B", "C", "C_mondrian"])]
    cols = ["test", "model", "policy"] + [f"{m}_mean" for m in METRICS]
    out("=== MAIN COMPARISON (A, B, C, C_mondrian) ===")
    out(show[cols].round(4).to_string(index=False))
    out()
    out("=== ALPHA SENSITIVITY OF C (clean CIC test) ===")
    sens = agg[(agg["test"] == "clean") & agg["policy"].str.startswith("C")]
    out(sens[cols].round(4).to_string(index=False))
    p = OUT_DIR / "conformal_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    print(f"Saved: {p}")


if __name__ == "__main__":
    main()
