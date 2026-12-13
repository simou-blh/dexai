"""Experiment 2c: drop-one-feature ablation (checks for single-feature shortcuts).

Models are fitted on train and scored on clean test, plus two SYNTHETIC
perturbations of test (mimicry 0.2, noise 0.5). Also reports the false-positive
rate on benign test names whose visible length is >= LONG_LEN (rare long names),
to test whether features act as a proxy for the capture-truncated length.

Run from the project root:  python -m src.experiments.ablation
"""
import warnings

import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.evaluation.detection_metrics import detection_metrics
from src.experiments.distribution_shift import BUILDERS
from src.experiments.stress_shift import apply_shift, case_insensitive_frame, reference_stats

warnings.filterwarnings("ignore", category=FutureWarning)
LONG_LEN = 25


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
    feats = list(ci.columns)
    tr, te = (df["split_id"] == "train").to_numpy(), (df["split_id"] == "test").to_numpy()
    Xtr, ytr = ci[tr].to_numpy(float), df.loc[tr, "label"].to_numpy()
    Xte, yte = ci[te].to_numpy(float), df.loc[te, "label"].to_numpy()
    vis = df.loc[te, "art_visible_len"].to_numpy()
    long_benign = (yte == 0) & (vis >= LONG_LEN)
    ref = reference_stats(Xtr, ytr)
    mim = apply_shift(Xte, yte, "mimicry", 0.2, ref, seed)
    noi = apply_shift(Xte, yte, "noise", 0.5, ref, seed)
    out(f"benign test queries with visible length >= {LONG_LEN}: "
        f"{int(long_benign.sum())} of {int((yte == 0).sum())}")
    out()

    rows = []
    for mname, build in BUILDERS.items():
        for dropped in [None] + feats:
            print(f"fitting {mname} without {dropped}", flush=True)
            keep = [i for i, f in enumerate(feats) if f != dropped]
            m = build(cfg, seed)
            m.fit(Xtr[:, keep], ytr)
            pc = m.predict_proba(Xte[:, keep])[:, 1]
            pm = m.predict_proba(mim[:, keep])[:, 1]
            pn = m.predict_proba(noi[:, keep])[:, 1]
            dc, dm, dn = (detection_metrics(yte, p) for p in (pc, pm, pn))
            pl = pc[long_benign]
            rows.append({"model": mname, "dropped": dropped or "(none)",
                         "clean_f1": dc["f1"], "clean_fpr": dc["fpr"],
                         "mimicry0.2_recall": dm["recall"],
                         "noise0.5_f1": dn["f1"],
                         "fpr_long_benign": float((pl >= 0.5).mean()) if len(pl) else np.nan})
    res = pd.DataFrame(rows)
    res.to_csv(OUT_DIR / "ablation_metrics.csv", index=False)
    pd.set_option("display.width", 250)
    out("=== DROP-ONE-FEATURE ABLATION ===")
    out(res.round(5).to_string(index=False))

    p = OUT_DIR / "ablation_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {p}")


if __name__ == "__main__":
    main()