"""Experiment 8: REAL distribution shift, CIC-Bell-DNS-EXF-2021 <-> UFU-Do53-EXF.

Protocol, fixed before any UFU score was computed:
  - models are fitted on the source train split; calibrators and thresholds use
    the source validation split only; target labels are used for scoring only;
  - CIC names are visible up to VISIBLE characters (96-byte captures), so UFU
    names are cut to the same length ("matched" view, the main result);
  - sensitivity views: "full" (uncut names), "no_prefix" (without the constant
    "dnscat." text, as when the tool runs on its own domain), "no_aws" (benign
    names without the AWS search suffix);
  - UFU names are deduplicated after the cut, and names that also occur in the
    source train or validation split are removed from the target test set;
  - names in the exfiltration captures that are not dnscat2 packets (background
    lookups such as ubuntu.com) are dropped, not scored as attacks;
  - at most MAX_EXFIL attack names are kept (random, seeded): they are 3.4 million
    near-identical polling names. Recall and FPR do not depend on this cap, but
    precision, F1, Brier, ECE and risk depend on the class mix.

Interpretation: the dnscat2 queries of UFU carry no data bytes (see
inspect_ufu_payload), so this tests detection of another tool's tunnel polling,
not of outbound data. 80% of the benign names carry an AWS search suffix, so the
FPR is also reported without them.

Reported for CIC -> UFU: detection, calibration (none / sigmoid / isotonic,
fitted on clean or synthetic shift-aware source validation data) and REVIEW.
Reported for UFU -> CIC and UFU -> UFU: detection only.

Run from the project root:  python -m src.experiments.cross_dataset
"""
import warnings

import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.evaluation.calibration_metrics import brier, expected_calibration_error
from src.evaluation.detection_metrics import detection_metrics
from src.evaluation.selective_metrics import selective_report
from src.experiments.distribution_shift import BUILDERS
from src.experiments.reliability import TARGET_RISK, VAL_SHIFTS
from src.experiments.seed_stability import VARIANTS, split, target_met, threshold_grid
from src.experiments.stress_shift import apply_shift, case_insensitive_frame, reference_stats
from src.reliability.calibration import Calibrator
from src.reliability.selective_classification import select_threshold

warnings.filterwarnings("ignore", category=FutureWarning)

VISIBLE = 41
MAX_EXFIL = 500_000
PREFIX = "dnscat."
AWS_SUFFIX = r"\.(?:ec2|compute)\.internal$|ec2-utilities\.amazonaws\.com$"


def load_ufu(path, seed):
    """Unique UFU names with background traffic removed and attacks capped."""
    df = pd.read_parquet(path, columns=["qname", "label"]).drop_duplicates()
    low = df["qname"].str.lower()
    tunnel = low.str.startswith(PREFIX)
    noise = (df["label"] == 1) & ~tunnel
    pos = df[(df["label"] == 1) & tunnel]
    pos = pos.sample(min(MAX_EXFIL, len(pos)), random_state=seed)
    neg = df[df["label"] == 0]
    return pd.concat([neg, pos], ignore_index=True), int(noise.sum())


def load_ufu_lowmem(path, seed):
    """Same result as load_ufu, row for row, with far less memory.

    Reads only qname and label with pyarrow, deduplicates in Arrow (first
    occurrence kept, as drop_duplicates does), and draws the seeded attack sample
    by position, so only the kept rows ever become pandas objects. load_ufu ran
    out of memory (access violation in drop_duplicates) on the 4.5M-row table.
    """
    import pyarrow as pa
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    t = pq.read_table(path, columns=["qname", "label"])
    t = t.append_column("_i", pa.array(np.arange(t.num_rows, dtype=np.int64)))
    first = t.group_by(["qname", "label"], use_threads=False).aggregate([("_i", "min")])
    del t
    first = first.sort_by("_i_min").drop_columns(["_i_min"])
    label = first.column("label")
    tunnel = pc.starts_with(pc.utf8_lower(first.column("qname")), PREFIX)
    is_pos = pc.equal(label, 1)
    noise = int(pc.sum(pc.and_(is_pos, pc.invert(tunnel))).as_py() or 0)
    neg = first.filter(pc.equal(label, 0))
    pos = first.filter(pc.and_(is_pos, tunnel))
    del first, label, tunnel, is_pos
    # DataFrame.sample depends only on the length, so sampling a frame of
    # positions picks the same rows as sampling the full frame.
    k = min(MAX_EXFIL, pos.num_rows)
    idx = pd.DataFrame({"i": np.arange(pos.num_rows)}).sample(k, random_state=seed)["i"].to_numpy()
    pos = pos.take(pa.array(idx))
    out = pd.concat([neg.to_pandas(), pos.to_pandas()], ignore_index=True)
    out["qname"] = out["qname"].astype(str)
    return out, noise


def visible_view(df, n=VISIBLE):
    """Cut names to n characters, then keep one row per visible name.

    A visible name that occurs under both labels is ambiguous and is dropped.
    """
    d = df[["qname", "label"]].copy()
    if n is not None:
        d["qname"] = d["qname"].str.slice(0, n)
    d = d[d["qname"].str.len() > 0]
    ambiguous = d.groupby("qname")["label"].transform("nunique") > 1
    return d[~ambiguous].drop_duplicates("qname").reset_index(drop=True), int(
        d.loc[ambiguous, "qname"].nunique())


def scores(y, p, n_bins):
    conf = np.maximum(p, 1 - p)
    det = detection_metrics(y, p)
    return {**det, "brier": brier(y, p), "ece": expected_calibration_error(y, p, n_bins),
            "mean_conf": float(conf.mean()),
            "mean_conf_when_wrong": float(conf[(p >= 0.5) != y].mean())
            if ((p >= 0.5) != y).any() else np.nan}


def main():
    cfg = load_config()
    seed = cfg["random_seed"]
    n_bins = cfg["evaluation"]["ece_n_bins"]
    taus = threshold_grid(cfg)
    proc = ROOT / cfg["paths"]["processed_dir"]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s, flush=True)
        lines.append(str(s))

    cic = pd.read_parquet(proc / "dns_features.parquet")
    ufu_raw, n_noise = load_ufu(proc / "ufu_queries.parquet", seed)
    out(f"UFU background names in exfiltration captures, dropped: {n_noise}")
    no_prefix = ufu_raw.copy()
    tunnel = no_prefix["label"] == 1
    no_prefix.loc[tunnel, "qname"] = no_prefix.loc[tunnel, "qname"].str.slice(len(PREFIX))
    no_aws = ufu_raw[~ufu_raw["qname"].str.lower().str.contains(AWS_SUFFIX)]
    X, y = case_insensitive_frame(cic), cic["label"].to_numpy()
    feats = list(X.columns)
    X = X.to_numpy(float)
    part = {s: (cic["split_id"] == s).to_numpy() for s in ("train", "val", "test")}
    ref = reference_stats(X[part["train"]], y[part["train"]])
    seen_names = set(cic.loc[part["train"] | part["val"], "qname"].str.lower())

    targets = {"cic_test": (X[part["test"]], y[part["test"]])}
    frames = {}
    for view, n, source in (("matched", VISIBLE, ufu_raw), ("full", None, ufu_raw),
                            ("no_prefix", VISIBLE, no_prefix), ("no_aws", VISIBLE, no_aws)):
        u, amb = visible_view(source, n)
        known = u["qname"].str.lower().isin(seen_names)
        out(f"UFU {view}: {len(u)} unique names, {amb} ambiguous dropped, "
            f"{int(known.sum())} already in CIC train/val removed "
            f"({int(u.loc[known, 'label'].sum())} of them exfiltration)")
        u = u[~known].reset_index(drop=True)
        frames[view] = u
        targets[f"ufu_{view}"] = (case_insensitive_frame(u).to_numpy(float),
                                  u["label"].to_numpy())
        out(f"  scored: {len(u)} rows, exfiltration {int(u['label'].sum())}, "
            f"benign {int((u['label'] == 0).sum())}")
    out()

    Xtr, ytr = X[part["train"]], y[part["train"]]
    Xva, yva = X[part["val"]], y[part["val"]]
    vals = [Xva] + [apply_shift(Xva, yva, k, lv, ref, seed + i)
                    for i, (k, lv) in enumerate(VAL_SHIFTS, start=1)]
    y_mix = np.tile(yva, len(vals))

    det_rows, rel_rows = [], []
    for mname, build in BUILDERS.items():
        print(f"fitting {mname} on CIC", flush=True)
        model = build(cfg, seed)
        model.fit(Xtr, ytr)
        raw_val = [model.predict_proba(v)[:, 1] for v in vals]
        raw_mix = np.concatenate(raw_val)
        raw = {t: model.predict_proba(Xt)[:, 1] for t, (Xt, _) in targets.items()}
        for t, p in raw.items():
            det_rows.append({"train": "cic", "test": t, "model": mname,
                             **scores(targets[t][1], p, n_bins)})
        for method, fit_on in VARIANTS:
            cal = Calibrator(method)
            cal.fit(*((raw_val[0], yva) if fit_on == "clean" else (raw_mix, y_mix)))
            policies = {"A_clean_val": (yva, cal.predict(raw_val[0])),
                        "B_shift_val": (y_mix, cal.predict(raw_mix))}
            for pol, (yv, pv) in policies.items():
                tau = select_threshold(yv, pv, TARGET_RISK, taus)
                for t, r in raw.items():
                    yt, p = targets[t][1], cal.predict(r)
                    rep = selective_report(yt, p, tau)
                    caught = ((p >= 0.5) & (np.maximum(p, 1 - p) >= tau) & (yt == 1)).sum()
                    review = np.maximum(p, 1 - p) < tau
                    rel_rows.append({"test": t, "model": mname, "calibration": method,
                                     "fit_on": fit_on, "policy": pol,
                                     "target_met_on_val": target_met(yv, pv, tau, TARGET_RISK),
                                     "brier": brier(yt, p),
                                     "ece": expected_calibration_error(yt, p, n_bins),
                                     "exfil_alerted": float(caught / (yt == 1).sum()),
                                     "exfil_review": float(review[yt == 1].mean()),
                                     "exfil_missed": rep["accepted_fn"] / int((yt == 1).sum()),
                                     "benign_review": float(review[yt == 0].mean()), **rep})

    u = frames["matched"]
    Xu, yu = targets["ufu_matched"]
    utr, _, ute = split(yu, cfg, seed)
    for mname, build in BUILDERS.items():
        print(f"fitting {mname} on UFU", flush=True)
        model = build(cfg, seed)
        model.fit(Xu[utr], yu[utr])
        overlap = cic["qname"].str.lower().isin(set(u.loc[utr, "qname"].str.lower())).to_numpy()
        m = part["test"] & ~overlap
        for t, Xt, yt in (("ufu_matched_test", Xu[ute], yu[ute]), ("cic_test", X[m], y[m])):
            det_rows.append({"train": "ufu", "test": t, "model": mname,
                             **scores(yt, model.predict_proba(Xt)[:, 1], n_bins)})

    det, rel = pd.DataFrame(det_rows), pd.DataFrame(rel_rows)
    det.to_csv(OUT_DIR / "cross_dataset_detection.csv", index=False)
    rel.to_csv(OUT_DIR / "cross_dataset_reliability.csv", index=False)
    pd.set_option("display.width", 260)
    pd.set_option("display.max_columns", 40)

    out("=== FEATURE MEANS (why the shift matters) ===")
    tab = {"cic_benign": X[y == 0].mean(0), "cic_exfil": X[y == 1].mean(0)}
    for t in ("ufu_matched", "ufu_full"):
        Xt, yt = targets[t]
        tab[f"{t}_benign"], tab[f"{t}_exfil"] = Xt[yt == 0].mean(0), Xt[yt == 1].mean(0)
    out(pd.DataFrame(tab, index=feats).round(3).to_string())
    out()
    out("=== DETECTION, UNCALIBRATED, THRESHOLD 0.5 ===")
    out(det[["train", "test", "model", "accuracy", "precision", "recall", "fpr", "f1",
             "pr_auc", "roc_auc", "brier", "ece", "mean_conf", "mean_conf_when_wrong",
             "fp", "fn"]].round(4).to_string(index=False))
    out()
    out("=== CALIBRATION AND REVIEW, SOURCE-ONLY TUNING, CIC -> UFU (matched) ===")
    out(rel[rel["test"] == "ufu_matched"][
        ["model", "calibration", "fit_on", "policy", "tau", "target_met_on_val", "brier", "ece",
         "coverage", "selective_risk", "overall_risk", "exfil_alerted", "exfil_review",
         "exfil_missed", "benign_review"]].round(4).to_string(index=False))

    p = OUT_DIR / "cross_dataset_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {p}")


if __name__ == "__main__":
    main()
