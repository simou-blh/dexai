"""Experiment 7: stability across seeds and shift-aware calibration (SYNTHETIC stress).

For every seed the 60/20/20 split, the model and the perturbation noise are all
redrawn. Calibrators are fitted on validation data only, in two ways:
  clean : clean validation
  shift : validation + perturbed validation copies (noise 0.5, mimicry 0.2)
Thresholds use the shift-aware validation mix (policy B) and the same target
risk as the reliability experiment. `target_met` records whether ANY threshold
in the grid reaches the target on validation; if none does, select_threshold
falls back to the largest threshold and the target is not guaranteed.

noise_0.5 and mimicry_0.2 are the levels used for tuning ("seen"). The other
levels are not used for tuning ("unseen"), but they are the same KIND of shift.

Run from the project root:  python -m src.experiments.seed_stability
"""
import warnings

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.evaluation.calibration_metrics import brier, expected_calibration_error
from src.evaluation.detection_metrics import detection_metrics
from src.evaluation.selective_metrics import selective_report
from src.experiments.distribution_shift import BUILDERS
from src.experiments.reliability import SCENARIOS, TARGET_RISK, VAL_SHIFTS
from src.experiments.stress_shift import apply_shift, case_insensitive_frame, reference_stats
from src.reliability.calibration import Calibrator
from src.reliability.selective_classification import select_threshold

warnings.filterwarnings("ignore", category=FutureWarning)

N_SEEDS = 5
VARIANTS = [("none", "clean"), ("sigmoid", "clean"), ("isotonic", "clean"),
            ("sigmoid", "shift"), ("isotonic", "shift")]
KEYS = ["scenario", "seen_in_tuning", "model", "calibration", "fit_on"]


def threshold_grid(cfg):
    gs = cfg["selective_classification"]["threshold_grid"]
    taus = np.round(np.arange(gs["start"], gs["stop"] + 1e-9, gs["step"]), 3).tolist()
    return taus + [0.995, 0.999]


def target_met(y, p, tau, target):
    r = selective_report(y, p, tau)
    return bool(r["coverage"] > 0 and r["selective_risk"] <= target)


def split(y, cfg, seed):
    """Same protocol as build_features, with a different seed."""
    val, test = cfg["training"]["validation_size"], cfg["training"]["test_size"]
    trva, te = train_test_split(np.arange(len(y)), test_size=test, stratify=y, random_state=seed)
    tr, va = train_test_split(trva, test_size=val / (1 - test), stratify=y[trva],
                              random_state=seed)
    return tr, va, te


def run_seed(X, y, cfg, seed, taus):
    n_bins = cfg["evaluation"]["ece_n_bins"]
    tr, va, te = split(y, cfg, seed)
    ref = reference_stats(X[tr], y[tr])
    val_sets = [X[va]] + [apply_shift(X[va], y[va], k, lv, ref, seed * 1000 + i)
                          for i, (k, lv) in enumerate(VAL_SHIFTS, start=1)]
    y_mix = np.tile(y[va], len(val_sets))
    tests = {n: apply_shift(X[te], y[te], k, lv, ref, seed * 1000 + 100 + i)
             for i, (n, k, lv) in enumerate(SCENARIOS)}
    seen = {"clean"} | {f"{k}_{lv}" for k, lv in VAL_SHIFTS}

    rows = []
    for mname, build in BUILDERS.items():
        print(f"seed {seed}: fitting {mname}", flush=True)
        model = build(cfg, seed)
        model.fit(X[tr], y[tr])
        raw_val = [model.predict_proba(v)[:, 1] for v in val_sets]
        raw_mix = np.concatenate(raw_val)
        raw_test = {n: model.predict_proba(v)[:, 1] for n, v in tests.items()}
        for method, fit_on in VARIANTS:
            cal = Calibrator(method)
            cal.fit(*((raw_val[0], y[va]) if fit_on == "clean" else (raw_mix, y_mix)))
            p_mix = cal.predict(raw_mix)
            tau = select_threshold(y_mix, p_mix, TARGET_RISK, taus)
            met = target_met(y_mix, p_mix, tau, TARGET_RISK)
            for sname, raw in raw_test.items():
                p = cal.predict(raw)
                det = detection_metrics(y[te], p)
                rows.append({"seed": seed, "scenario": sname, "seen_in_tuning": sname in seen,
                             "model": mname, "calibration": method, "fit_on": fit_on,
                             "target_met": met, "f1": det["f1"], "recall": det["recall"],
                             "fpr": det["fpr"], "brier": brier(y[te], p),
                             "ece": expected_calibration_error(y[te], p, n_bins),
                             **selective_report(y[te], p, tau)})
    return rows


def main():
    cfg = load_config()
    seeds = [cfg["random_seed"] + i for i in range(N_SEEDS)]
    taus = threshold_grid(cfg)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s)
        lines.append(str(s))

    df = pd.read_parquet(ROOT / cfg["paths"]["processed_dir"] / "dns_features.parquet")
    X, y = case_insensitive_frame(df).to_numpy(float), df["label"].to_numpy()
    res = pd.DataFrame([r for s in seeds for r in run_seed(X, y, cfg, s, taus)])
    res.to_csv(OUT_DIR / "seed_stability_runs.csv", index=False)

    metrics = ["f1", "recall", "fpr", "brier", "ece", "tau", "coverage", "selective_risk"]
    agg = res.groupby(KEYS, sort=False)[metrics].agg(["mean", "std"])
    agg.columns = [f"{a}_{b}" for a, b in agg.columns]
    agg["seeds_target_met"] = res.groupby(KEYS, sort=False)["target_met"].sum()
    agg = agg.reset_index()
    agg.to_csv(OUT_DIR / "seed_stability_summary.csv", index=False)

    pd.set_option("display.width", 250)
    out(f"SYNTHETIC stress. seeds={seeds}; split, model and noise redrawn per seed; "
        f"target selective risk={TARGET_RISK}")
    out("Values are mean and sample standard deviation over seeds (not confidence intervals).")
    out()
    out("=== DETECTION, UNCALIBRATED, THRESHOLD 0.5 ===")
    base = agg[agg["calibration"] == "none"]
    out(base[["scenario", "model", "f1_mean", "f1_std", "recall_mean", "recall_std",
              "fpr_mean", "fpr_std"]].round(5).to_string(index=False))
    out()
    out("=== CALIBRATION AND POLICY B ===")
    out(agg[KEYS + ["brier_mean", "brier_std", "ece_mean", "ece_std", "tau_mean",
                    "seeds_target_met", "coverage_mean", "coverage_std",
                    "selective_risk_mean", "selective_risk_std"]]
        .round(4).to_string(index=False))

    p = OUT_DIR / "seed_stability_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {p}")


if __name__ == "__main__":
    main()
