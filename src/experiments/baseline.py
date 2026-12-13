"""Experiment 1: baseline detection (in-distribution split).

Feature sets (all computed from the visible query name):
  full_lexical      8 lexical features (includes upper/lower-case ratios)
  case_insensitive  lexical features on the LOWERCASED name (DNS is
                    case-insensitive); upper/lower ratios dropped
  artifact_only     capture-artifact columns (length, truncation, ...);
                    ABLATION ONLY, never a valid detector

Models are fitted on `train` only; val and test are scored at threshold 0.5
(no tuning). Run from the project root:  python -m src.experiments.baseline
"""
import pickle
import time

import joblib
import pandas as pd

from src.data.build_features import lexical
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.evaluation.detection_metrics import detection_metrics
from src.models.logistic_regression import build_logistic_regression
from src.models.random_forest import build_random_forest
from src.models.xgboost_model import build_xgboost

BUILDERS = {
    "logreg": build_logistic_regression,
    "random_forest": build_random_forest,
    "xgboost": build_xgboost,
}


def main():
    cfg = load_config()
    seed = cfg["random_seed"]
    proc = ROOT / cfg["paths"]["processed_dir"]
    models_dir = ROOT / cfg["paths"]["models_dir"]
    models_dir.mkdir(parents=True, exist_ok=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s)
        lines.append(str(s))

    df = pd.read_parquet(proc / "dns_features.parquet")
    ci = pd.DataFrame([lexical(q.lower()) for q in df["qname"]])
    ci.columns = [c.replace("feat_", "ci_") for c in ci.columns]
    df = pd.concat([df, ci], axis=1)

    sets = {
        "full_lexical": [c for c in df.columns if c.startswith("feat_")],
        "case_insensitive": [c for c in ci.columns
                             if c not in ("ci_upper_ratio", "ci_lower_ratio")],
        "artifact_only": [c for c in df.columns if c.startswith("art_")],
    }
    for name, cols in sets.items():
        out(f"{name}: {cols}")
    out()

    parts = {s: df[df["split_id"] == s] for s in ("train", "val", "test")}
    ytr = parts["train"]["label"].to_numpy()
    rows = []
    for sname, cols in sets.items():
        Xtr = parts["train"][cols].to_numpy(dtype=float)
        for mname, build in BUILDERS.items():
            print(f"fitting {sname} / {mname} ...", flush=True)
            model = build(cfg, seed)
            t0 = time.perf_counter()
            model.fit(Xtr, ytr)
            train_s = time.perf_counter() - t0
            size_kb = len(pickle.dumps(model)) / 1024
            for split in ("val", "test"):
                X = parts[split][cols].to_numpy(dtype=float)
                y = parts[split]["label"].to_numpy()
                t0 = time.perf_counter()
                proba = model.predict_proba(X)[:, 1]
                pred_s = time.perf_counter() - t0
                rows.append({"feature_set": sname, "model": mname, "split": split,
                             "n_features": len(cols), "train_s": round(train_s, 2),
                             "predict_s": round(pred_s, 3), "model_kb": round(size_kb, 1),
                             **detection_metrics(y, proba)})
            joblib.dump(model, models_dir / f"baseline_{sname}_{mname}.joblib")

    res = pd.DataFrame(rows)
    res.to_csv(OUT_DIR / "baseline_metrics.csv", index=False)
    pd.set_option("display.width", 250)
    show = ["feature_set", "model", "split", "accuracy", "precision", "recall",
            "f1", "fpr", "pr_auc", "roc_auc", "fp", "fn"]
    out("=== BASELINE METRICS (threshold 0.5, fitted on train only) ===")
    out(res[show].round(5).to_string(index=False))
    out()
    out("=== COST ===")
    cost = res[res["split"] == "test"][["feature_set", "model", "train_s", "predict_s", "model_kb"]]
    out(cost.to_string(index=False))

    p = OUT_DIR / "baseline_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {p}")


if __name__ == "__main__":
    main()