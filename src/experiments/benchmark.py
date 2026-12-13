"""Experiment 6: computational cost of detection, calibration, decision and SHAP.

Single process, wall-clock medians. Memory is the approximate change in process
RSS around model fitting (noisy; indicative only). Run from the project root:
  python -m src.experiments.benchmark
"""
import gc
import os
import platform
import sys
import warnings

import numpy as np
import pandas as pd
import psutil
import sklearn
import xgboost

from src.data.build_features import lexical
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.evaluation.performance_metrics import (median_time, model_size_kb,
                                                ms_per_1000, rss_mb)
from src.experiments.distribution_shift import BUILDERS
from src.experiments.stress_shift import case_insensitive_frame
from src.explainability.shap_analysis import shap_values_positive
from src.reliability.calibration import Calibrator
from src.reliability.selective_classification import decide

warnings.filterwarnings("ignore", category=FutureWarning)


def main():
    cfg = load_config()
    seed = cfg["random_seed"]
    proc = ROOT / cfg["paths"]["processed_dir"]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s)
        lines.append(str(s))

    df = pd.read_parquet(proc / "dns_features.parquet")
    ci = case_insensitive_frame(df)
    tr, va, te = (df["split_id"] == s for s in ("train", "val", "test"))
    Xtr, ytr = ci[tr].to_numpy(float), df.loc[tr, "label"].to_numpy()
    Xva, yva = ci[va].to_numpy(float), df.loc[va, "label"].to_numpy()
    Xte = ci[te].to_numpy(float)
    names = df.loc[te, "qname"].to_numpy()

    out("=== ENVIRONMENT ===")
    out(f"platform: {platform.platform()}")
    out(f"cpu: {platform.processor()}  logical cores: {os.cpu_count()}  "
        f"RAM: {psutil.virtual_memory().total / 1e9:.1f} GB")
    out(f"python {sys.version.split()[0]}  sklearn {sklearn.__version__}  "
        f"xgboost {xgboost.__version__}")
    out(f"train rows={len(Xtr)}  features={Xtr.shape[1]}")
    out()

    sample = names[:5000]
    fe_s, _ = median_time(lambda: [lexical(q.lower()) for q in sample], repeats=3)
    fe_ms = ms_per_1000(fe_s, len(sample))
    out(f"Feature extraction (pure Python): {fe_ms:.1f} ms per 1000 queries")
    out()

    x1, x1k, x10k = Xte[:1], Xte[:1000], Xte[:10000]
    det, cal, extra = [], [], []
    for mname, build in BUILDERS.items():
        print(f"benchmarking {mname} ...", flush=True)
        gc.collect()
        r0 = rss_mb()
        fit_s, model = median_time(lambda: build(cfg, seed).fit(Xtr, ytr), repeats=3)
        rss_delta = rss_mb() - r0
        single_s, _ = median_time(lambda: model.predict_proba(x1), repeats=100)
        b10_s, p10 = median_time(lambda: model.predict_proba(x10k), repeats=5)
        b1_s, _ = median_time(lambda: model.predict_proba(x1k), repeats=5)
        det.append({"model": mname, "train_s": fit_s, "rss_delta_mb_approx": rss_delta,
                    "model_kb": model_size_kb(model),
                    "predict_1row_ms": single_s * 1000.0,
                    "predict_ms_per_1000_batch1000": ms_per_1000(b1_s, 1000),
                    "predict_ms_per_1000_batch10000": ms_per_1000(b10_s, 10000)})

        p_val = model.predict_proba(Xva)[:, 1]
        p10 = p10[:, 1]
        iso_apply = 0.0
        for method in ("sigmoid", "isotonic"):
            cf_s, c = median_time(lambda: Calibrator(method).fit(p_val, yva), repeats=5)
            ca_s, _ = median_time(lambda: c.predict(p10), repeats=5)
            cal.append({"model": mname, "method": method, "fit_ms": cf_s * 1000.0,
                        "apply_ms_per_1000": ms_per_1000(ca_s, len(p10)),
                        "calibrator_kb": model_size_kb(c)})
            if method == "isotonic":
                iso_apply = ms_per_1000(ca_s, len(p10))
        dec_s, _ = median_time(lambda: decide(p10, 0.9), repeats=5)
        sh_s, _ = median_time(lambda: shap_values_positive(model, Xte[:1000], mname),
                              repeats=3)
        dec_ms = ms_per_1000(dec_s, len(p10))
        sh_ms = ms_per_1000(sh_s, 1000)
        pred_ms = ms_per_1000(b10_s, 10000)
        base = fe_ms + pred_ms + iso_apply + dec_ms
        extra.append({"model": mname, "decision_ms_per_1000": dec_ms,
                      "shap_ms_per_1000": sh_ms,
                      "pipeline_ms_per_1000": base,
                      "pipeline_with_shap_ms_per_1000": base + sh_ms,
                      "pipeline_queries_per_second": 1000.0 / (base / 1000.0)})

    pd.set_option("display.width", 250)
    d, c, e = pd.DataFrame(det), pd.DataFrame(cal), pd.DataFrame(extra)
    d.to_csv(OUT_DIR / "benchmark_detection.csv", index=False)
    c.to_csv(OUT_DIR / "benchmark_calibration.csv", index=False)
    e.to_csv(OUT_DIR / "benchmark_pipeline.csv", index=False)
    out("=== DETECTION MODELS (train = median of 3 fits) ===")
    out(d.round(3).to_string(index=False))
    out()
    out("=== CALIBRATION OVERHEAD (calibrator fit on clean val) ===")
    out(c.round(3).to_string(index=False))
    out()
    out("=== DECISION, SHAP AND END-TO-END (isotonic calibration, per 1000 queries) ===")
    out(e.round(3).to_string(index=False))

    p = OUT_DIR / "benchmark_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {p}")


if __name__ == "__main__":
    main()