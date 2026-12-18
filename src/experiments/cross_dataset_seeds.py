"""Experiment 8b: is the CIC -> UFU result stable across seeds?

The CIC split, the model and the validation noise are redrawn for five seeds.
The UFU sample stays fixed, so the spread reflects training, not test sampling.
Policy B with uncalibrated scores, and shift-aware isotonic calibration, use the
CIC validation split only.

Run from the project root:  python -m src.experiments.cross_dataset_seeds
"""
import warnings

import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.evaluation.calibration_metrics import brier, expected_calibration_error
from src.evaluation.detection_metrics import detection_metrics
from src.evaluation.selective_metrics import confidence
from src.experiments.cross_dataset import PREFIX, VISIBLE, load_ufu, visible_view
from src.experiments.distribution_shift import BUILDERS
from src.experiments.reliability import TARGET_RISK, VAL_SHIFTS
from src.experiments.seed_stability import N_SEEDS, split, threshold_grid
from src.experiments.stress_shift import apply_shift, case_insensitive_frame, reference_stats
from src.reliability.calibration import Calibrator
from src.reliability.selective_classification import select_threshold

warnings.filterwarnings("ignore", category=FutureWarning)


def ufu_views(cfg, cic):
    """UFU feature matrices: 'matched' (41 visible characters) and 'no_prefix'
    (the constant 'dnscat.' text removed), without names already in CIC."""
    proc = ROOT / cfg["paths"]["processed_dir"]
    raw, _ = load_ufu(proc / "ufu_queries.parquet", cfg["random_seed"])
    bare = raw.copy()
    t = bare["label"] == 1
    bare.loc[t, "qname"] = bare.loc[t, "qname"].str.slice(len(PREFIX))
    known = set(cic["qname"].str.lower())
    views = {}
    for name, d in (("matched", raw), ("no_prefix", bare)):
        u = visible_view(d, VISIBLE)[0]
        u = u[~u["qname"].str.lower().isin(known)]
        views[name] = (case_insensitive_frame(u).to_numpy(float), u["label"].to_numpy())
    return views


def main():
    cfg = load_config()
    n_bins, taus = cfg["evaluation"]["ece_n_bins"], threshold_grid(cfg)
    proc = ROOT / cfg["paths"]["processed_dir"]
    cic = pd.read_parquet(proc / "dns_features.parquet")
    X, y = case_insensitive_frame(cic).to_numpy(float), cic["label"].to_numpy()
    views = ufu_views(cfg, cic)

    rows = []
    for seed in range(cfg["random_seed"], cfg["random_seed"] + N_SEEDS):
        tr, va, _ = split(y, cfg, seed)
        ref = reference_stats(X[tr], y[tr])
        vals = np.vstack([X[va]] + [apply_shift(X[va], y[va], k, lv, ref, seed * 1000 + i)
                                    for i, (k, lv) in enumerate(VAL_SHIFTS, start=1)])
        y_mix = np.tile(y[va], 1 + len(VAL_SHIFTS))
        for mname, build in BUILDERS.items():
            print(f"seed {seed}: {mname}", flush=True)
            model = build(cfg, seed).fit(X[tr], y[tr])
            r_mix = model.predict_proba(vals)[:, 1]
            for view, (Xu, yu) in views.items():
                r = model.predict_proba(Xu)[:, 1]
                for method in ("none", "isotonic"):
                    cal = Calibrator(method).fit(r_mix, y_mix)
                    tau = select_threshold(y_mix, cal.predict(r_mix), TARGET_RISK, taus)
                    p = cal.predict(r)
                    det, review = detection_metrics(yu, p), confidence(p) < tau
                    rows.append({"seed": seed, "view": view, "model": mname,
                                 "calibration": method if method == "none" else "isotonic_shift",
                                 "recall": det["recall"], "fpr": det["fpr"],
                                 "roc_auc": det["roc_auc"], "brier": brier(yu, p),
                                 "ece": expected_calibration_error(yu, p, n_bins), "tau": tau,
                                 "exfil_missed": float(((p < 0.5) & ~review)[yu == 1].mean()),
                                 "exfil_review": float(review[yu == 1].mean()),
                                 "benign_review": float(review[yu == 0].mean())})
    res = pd.DataFrame(rows)
    res.to_csv(OUT_DIR / "cross_dataset_seeds.csv", index=False)
    cols = ["recall", "fpr", "roc_auc", "brier", "ece", "tau", "exfil_missed", "exfil_review",
            "benign_review"]
    agg = res.groupby(["view", "model", "calibration"], sort=False)[cols].agg(["mean", "std"])
    lo_hi = res.groupby(["view", "model", "calibration"], sort=False)["recall"].agg(["min", "max"])
    pd.set_option("display.width", 260)
    pd.set_option("display.max_columns", 40)
    txt = (f"CIC -> UFU, {N_SEEDS} seeds. Mean and sample standard deviation.\n"
           + "\n\n".join(agg[c].add_prefix(c + "_").round(4).to_string() for c in cols)
           + "\n\nrecall range\n" + lo_hi.round(4).to_string())
    print(txt)
    (OUT_DIR / "cross_dataset_seeds_report.txt").write_text(txt, encoding="utf-8")


if __name__ == "__main__":
    main()
