"""Blind per-name test on Bubnov v2 (docs/blind_test_protocol_bubnov.md).

Order: frozen-file check; refit of the final Layer A and of the robust_final
models with exact-reproduction checks; then, only without --check-only, one
scoring run. Nothing is fitted, tuned or chosen on Bubnov data.
Outputs: results/tables/blind_bubnov_{counts,runs,lengths}.csv.

Run from the project root (untrusted input, isolated):
    python -I scripts/run_isolated.py src.experiments.blind_bubnov [--check-only]
"""
import gc
import json
import re
import sys

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

from src.data.download_bubnov import DEST, FILES, verify
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.experiments.blind_korving import blob_id, check_frozen, fit_seed, gate
from src.experiments.robust_final import models_to_run
from src.experiments.two_layer_outer import balanced_brier_ece
from src.evaluation.selective_metrics import confidence
from src.robust.features import extra_columns
from src.sessions.features import CI_COLUMNS, VISIBLE, name_table
from src.tunnel.final import FinalNames
from src.tunnel.pipeline import SEEDS, Data
from src.tunnel.windows import split_name

CLASSES = {0: "regular", 1: "dns2tcp", 2: "dnscapy", 3: "iodine", 4: "tuns"}
BLIND = ("dnscapy", "tuns")
PROTOCOL = ROOT / "docs" / "blind_test_protocol_bubnov.md"
BLOB_LINE = re.compile(r"^\| `([^`]+)` \| `([0-9a-f]{40})` \|$", re.M)
BINS = (("under_13", 0, 13), ("13_to_29", 13, 30), ("30_or_more", 30, 10**6))


def frozen_ids(text):
    """path -> blob id, from section 7 of the protocol."""
    ids = dict(BLOB_LINE.findall(text.split("## 7.", 1)[1]))
    if not ids:
        raise SystemExit("section 7 of the protocol has no blob ids: freeze the detector first")
    return ids


def read_classes(blobs):
    """(name, class) from the raw bytes of the files (protocol amendment B1).

    Only the columns `label` and `qname` are kept. The trailing root dot is
    removed, because no training name has one.
    """
    out = []
    for blob in blobs:
        lines = blob.decode("utf-8").split("\n")
        rows = [x.split(",") for x in lines[1:] if x]
        header = lines[0].split(",")
        if header[:2] != ["label", "qname"] or any(len(r) != len(header) for r in rows) \
                or not all(r[0] in {str(c) for c in CLASSES} for r in rows):
            raise SystemExit("file layout differs from the protocol: stop, amend and commit before scoring")
        out.append(pd.DataFrame({"name": [r[1].lower().removesuffix(".") for r in rows],
                                 "cls": [int(r[0]) for r in rows]}))
    return pd.concat(out, ignore_index=True)


def clean(t, known):
    """Drop duplicates per class, names in class 0 and a tunnel class, and names of our training data."""
    counts = t.groupby("cls").size().rename("rows").to_frame()
    t = t.drop_duplicates()
    counts["distinct"] = t.groupby("cls").size()
    both = set(t.loc[t["cls"] == 0, "name"]) & set(t.loc[t["cls"] != 0, "name"])
    amb = t["name"].isin(both)
    counts["dropped_ambiguous"] = t[amb].groupby("cls").size()
    t = t[~amb]
    seen = t["name"].isin(known)
    counts["dropped_in_training_data"] = t[seen].groupby("cls").size()
    t = t[~seen].reset_index(drop=True)
    counts["scored"] = t.groupby("cls").size()
    t["sub"] = [split_name(q)[0] for q in t["name"]]
    counts["scored_non_empty"] = t[t["sub"].str.len() > 0].groupby("cls").size()
    counts = counts.reindex(CLASSES).fillna(0).astype(int)
    counts.insert(0, "class", list(CLASSES.values()))
    return t, counts


def report(t, p, seed, model, tau=None):
    """Metric rows of one model: per class (all names, non-empty), and per length bin."""
    rows, bins = [], []
    cls, n = t["cls"].to_numpy(), t["sub"].str.len().to_numpy()
    for c, label in CLASSES.items():
        for part, m in (("all", cls == c), ("non_empty", (cls == c) & (n > 0))):
            r = {"seed": seed, "model": model, "class": label, "blind": label in BLIND, "names_in": part,
                 "n": int(m.sum()), "flagged": int((p[m] >= 0.5).sum())}
            if c and m.sum():
                z = (cls == 0) & (n > 0 if part == "non_empty" else True)
                r["brier"], r["ece"] = balanced_brier_ece(np.r_[np.ones(m.sum()), np.zeros(z.sum())], np.r_[p[m], p[z]])
            if tau is not None and m.sum():
                r["tau"], r["review"] = tau, float((confidence(p[m]) < tau).mean())
            rows.append(r)
        for b, lo, hi in BINS:
            m = (cls == c) & (n >= lo) & (n < hi)
            bins.append({"seed": seed, "model": model, "class": label, "length": b, "n": int(m.sum()),
                         "flagged": int((p[m] >= 0.5).sum())})
    return rows, bins


def known_names(proc):
    """Lower-case distinct names of CIC, UFU and Korving-F."""
    out = set(pd.read_parquet(proc / "dns_events.parquet", columns=["qname"])["qname"].str.lower().unique())
    out |= set(pd.read_parquet(proc / "korving_names.parquet", columns=["qname"])["qname"].str.lower())
    for f in sorted((proc / "ufu_events").glob("*.parquet")):
        c = pq.read_table(f, columns=["qname"], read_dictionary=["qname"])["qname"].combine_chunks()
        for chunk in getattr(c, "chunks", [c]):
            out |= {str(q).lower() for q in chunk.dictionary.to_pylist()}
    return out


def main(check_only):
    cfg = load_config()
    proc = ROOT / cfg["paths"]["processed_dir"]
    bad = check_frozen(frozen_ids(PROTOCOL.read_text(encoding="utf-8"))) + check_frozen()
    if bad:
        raise SystemExit(f"frozen files changed: {bad}")
    print("frozen-file check passed", flush=True)
    t = None
    if not check_only:
        if (OUT_DIR / "blind_bubnov_runs.csv").exists():
            raise SystemExit("already scored; the blind test is run once")
        for f in FILES:
            verify(f, (DEST / f).read_bytes())
        t = read_classes([(DEST / f).read_bytes() for f in FILES])
        known = known_names(proc)
        t, counts = clean(t, known)
        del known
        gc.collect()

    ref = pd.read_csv(OUT_DIR / "two_layer_final_reference.csv", dtype=str)
    choice = json.loads((OUT_DIR / "two_layer_selection.json").read_text(encoding="utf-8"))["final"]
    data, rows, bins = Data(), [], []
    scores = []
    for seed in SEEDS:
        fn = FinalNames(data, seed, choice)
        got, want = fn.reference(), ref[ref["seed"] == str(seed)].iloc[0]
        diff = {k: (str(v), want[k]) for k, v in got.items() if str(v) != want[k]}
        if diff:
            raise SystemExit(f"seed {seed}: final Layer A is not reproduced: {diff}")
        print(f"seed {seed}: final Layer A reproduced exactly", flush=True)
        if t is not None:
            scores.append((seed, "two_layer_A", fn.score(t["sub"].tolist()), fn.tau))
        del fn
        gc.collect()
    del data
    gc.collect()

    sel = json.loads((OUT_DIR / "robust_selection.json").read_text(encoding="utf-8"))
    runs = models_to_run(sel)
    cic = pd.read_parquet(proc / "dns_features.parquet", columns=["qname", "label"])
    names, y = cic["qname"].tolist(), cic["label"].to_numpy()
    base, gate_rows = name_table(names)[CI_COLUMNS].reset_index(drop=True), []
    if t is not None:
        cut = t["name"].str.slice(0, VISIBLE).tolist()
        tb = name_table(cut)[CI_COLUMNS].reset_index(drop=True)
    for seed in sel["seeds"]:
        lm, models, g = fit_seed(names, y, base, cfg, seed, runs)
        gate_rows += g
        if t is not None:
            X = pd.concat([tb, extra_columns(cut, lm)], axis=1)
            scores += [(seed, k, m.predict_proba(X[c].to_numpy(float))[:, 1], None) for k, (m, c) in models.items()]
    if not gate(gate_rows, pd.read_csv(OUT_DIR / "robust_final_runs.csv"))["ok"].all():
        raise SystemExit("reproducibility gate FAILED for the robust_final models; stop")
    print(f"robust_final gate passed: {len(gate_rows)} rows", flush=True)
    if t is None:
        return
    for seed, model, p, tau in scores:
        r, b = report(t, p, seed, model, tau)
        rows += r
        bins += b
    counts.to_csv(OUT_DIR / "blind_bubnov_counts.csv", index=False)
    pd.DataFrame(rows).to_csv(OUT_DIR / "blind_bubnov_runs.csv", index=False)
    pd.DataFrame(bins).to_csv(OUT_DIR / "blind_bubnov_lengths.csv", index=False)
    print(counts.to_string())
    s = pd.DataFrame(rows).assign(share=lambda d: d["flagged"] / d["n"])
    print(s.groupby(["names_in", "class", "model"])["share"].agg(["mean", "std"]).round(4).to_string())


if __name__ == "__main__":
    main("--check-only" in sys.argv[1:])
