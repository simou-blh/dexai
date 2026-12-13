"""Experiment 2: traffic distribution shift (held-out partitions).

Feature sets: full_lexical and case_insensitive (artifact columns are never
used here). Models are fitted on the scenario's train rows only and scored at
threshold 0.5 on its test rows. No tuning, no test-label use.

Run from the project root:  python -m src.experiments.distribution_shift
"""
import time
import warnings

import pandas as pd

from src.data.build_features import lexical
from src.data.inspect_quality import ATTACK_TYPES, OUT_DIR, ROOT, load_config
from src.evaluation.calibration_metrics import brier, expected_calibration_error
from src.evaluation.detection_metrics import detection_metrics
from src.models.logistic_regression import build_logistic_regression
from src.models.random_forest import build_random_forest
from src.models.xgboost_model import build_xgboost

warnings.filterwarnings("ignore", category=FutureWarning)

BUILDERS = {
    "logreg": build_logistic_regression,
    "random_forest": build_random_forest,
    "xgboost": build_xgboost,
}


def scenarios(df):
    att, ben = df["label"] == 1, df["label"] == 0
    tr, te = df["split_id"] == "train", df["split_id"] == "test"
    light = df["pcap_group"] == "Attack_Light_Benign"
    heavy = df["pcap_group"] == "Attack_heavy_Benign"
    day1 = df["session"].isin(["benign_1", "benign_2"])
    s = {"light_to_heavy": (light, heavy), "heavy_to_light": (heavy, light)}
    for t in ATTACK_TYPES:
        is_t = att & (df["attack_type"] == t)
        s[f"leave_out_{t}"] = (tr & ~is_t, is_t | (te & ben))
    s["benign_session_shift"] = (tr & (att | (ben & day1)), (te & att) | (ben & ~day1))
    return s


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
    ci = pd.DataFrame([lexical(q.lower()) for q in df["qname"]])
    ci.columns = [c.replace("feat_", "ci_") for c in ci.columns]
    df = pd.concat([df, ci], axis=1)
    sets = {
        "full_lexical": [c for c in df.columns if c.startswith("feat_")],
        "case_insensitive": [c for c in ci.columns
                             if c not in ("ci_upper_ratio", "ci_lower_ratio")],
    }

    rows = []
    sc = scenarios(df)
    for k, (trm, tem) in sc.items():
        d_tr, d_te = df[trm], df[tem]
        out(f"[{k}] train={len(d_tr)} (pos {d_tr['label'].mean():.2f})  "
            f"test={len(d_te)} (pos {d_te['label'].mean():.2f})")
        for sname, cols in sets.items():
            for mname, build in BUILDERS.items():
                print(f"  fitting {k} / {sname} / {mname}", flush=True)
                m = build(cfg, seed)
                m.fit(d_tr[cols].to_numpy(float), d_tr["label"].to_numpy())
                proba = m.predict_proba(d_te[cols].to_numpy(float))[:, 1]
                y = d_te["label"].to_numpy()
                rows.append({"scenario": k, "feature_set": sname, "model": mname,
                             "n_train": len(d_tr), "n_test": len(d_te),
                             "brier": brier(y, proba),
                             "ece": expected_calibration_error(y, proba, n_bins),
                             **detection_metrics(y, proba)})
    out()
    res = pd.DataFrame(rows)
    res.to_csv(OUT_DIR / "shift_metrics.csv", index=False)
    pd.set_option("display.width", 250)
    show = ["scenario", "feature_set", "model", "accuracy", "recall", "fpr",
            "f1", "roc_auc", "brier", "ece", "fp", "fn"]
    out("=== SHIFT METRICS (threshold 0.5) ===")
    out(res[show].round(5).to_string(index=False))
    out()
    out("=== WORST CASE PER MODEL x FEATURE SET (lowest f1) ===")
    w = res.loc[res.groupby(["feature_set", "model"])["f1"].idxmin()]
    out(w[["feature_set", "model", "scenario", "f1", "recall", "fpr", "ece"]]
        .round(5).to_string(index=False))

    p = OUT_DIR / "shift_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {p}")


if __name__ == "__main__":
    main()