"""Experiment 2b: SYNTHETIC feature-space stress test (clearly not real traffic).

Only the numeric features of existing test rows are perturbed; no payloads or
traffic are generated. Models are fitted on clean train data and scored on the
perturbed test split at threshold 0.5.

  noise    Gaussian noise on all rows, scale = level x train std per feature
  mimicry  exfiltration rows move `level` of the way toward the benign train
           mean (level 0 = unchanged, 1 = identical to the benign mean)

Run from the project root:  python -m src.experiments.stress_shift
"""
import warnings

import numpy as np
import pandas as pd

from src.data.build_features import lexical
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.evaluation.calibration_metrics import brier, expected_calibration_error
from src.evaluation.detection_metrics import detection_metrics
from src.experiments.distribution_shift import BUILDERS

warnings.filterwarnings("ignore", category=FutureWarning)

LEVELS = {"noise": [0.0, 0.25, 0.5, 1.0, 2.0],
          "mimicry": [0.0, 0.2, 0.4, 0.6, 0.8]}


def case_insensitive_frame(df):
    ci = pd.DataFrame([lexical(q.lower()) for q in df["qname"]], index=df.index)
    ci.columns = [c.replace("feat_", "ci_") for c in ci.columns]
    cols = [c for c in ci.columns if c not in ("ci_upper_ratio", "ci_lower_ratio")]
    return ci[cols]


def reference_stats(X_train, y_train):
    return {"sd": X_train.std(axis=0), "mu_benign": X_train[y_train == 0].mean(axis=0)}


def apply_shift(X, y, kind, level, ref, seed):
    """Return a perturbed copy of X. Synthetic; used for stress testing only."""
    X = np.array(X, dtype=float, copy=True)
    if level == 0:
        return X
    rng = np.random.default_rng(seed)
    if kind == "noise":
        X = X + level * ref["sd"] * rng.standard_normal(X.shape)
    elif kind == "mimicry":
        m = np.asarray(y) == 1
        X[m] = X[m] + level * (ref["mu_benign"] - X[m])
    else:
        raise ValueError(kind)
    return np.maximum(X, 0.0)


def main():
    cfg = load_config()
    seed = cfg["random_seed"]
    n_bins = cfg["evaluation"]["ece_n_bins"]
    proc = ROOT / cfg["paths"]["processed_dir"]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s)
        lines.append(str(s))

    df = pd.read_parquet(proc / "dns_features.parquet")
    ci = case_insensitive_frame(df)
    tr, te = (df["split_id"] == "train").to_numpy(), (df["split_id"] == "test").to_numpy()
    Xtr, ytr = ci[tr].to_numpy(float), df.loc[tr, "label"].to_numpy()
    Xte, yte = ci[te].to_numpy(float), df.loc[te, "label"].to_numpy()
    ref = reference_stats(Xtr, ytr)
    out(f"features: {list(ci.columns)}")
    out(f"train={len(Xtr)}  test={len(Xte)}  (SYNTHETIC perturbations on test only)")
    out()

    rows = []
    for mname, build in BUILDERS.items():
        print(f"fitting {mname} ...", flush=True)
        model = build(cfg, seed)
        model.fit(Xtr, ytr)
        for kind, levels in LEVELS.items():
            for lv in levels:
                Xs = apply_shift(Xte, yte, kind, lv, ref, seed)
                p = model.predict_proba(Xs)[:, 1]
                conf = np.where(p >= 0.5, p, 1 - p)
                det = detection_metrics(yte, p)
                rows.append({"model": mname, "shift": kind, "level": lv,
                             "brier": brier(yte, p),
                             "ece": expected_calibration_error(yte, p, n_bins),
                             "mean_conf": float(conf.mean()),
                             "overconf": float(conf.mean() - det["accuracy"]),
                             **det})

    res = pd.DataFrame(rows)
    res.to_csv(OUT_DIR / "stress_metrics.csv", index=False)
    pd.set_option("display.width", 250)
    show = ["shift", "level", "model", "accuracy", "recall", "fpr", "f1",
            "brier", "ece", "mean_conf", "overconf", "fp", "fn"]
    out("=== STRESS TEST (synthetic, threshold 0.5) ===")
    out(res.sort_values(["shift", "level", "model"])[show].round(4).to_string(index=False))

    p = OUT_DIR / "stress_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {p}")


if __name__ == "__main__":
    main()