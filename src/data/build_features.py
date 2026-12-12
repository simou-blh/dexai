"""Phase 1, step 9: dedup, feature extraction and in-distribution split.

Input : data/processed/dns_queries.parquet   (from build_query_table)
Output: data/processed/dns_features.parquet  (git-ignored)

Column families:
  feat_*  clean lexical features (length-normalised, no rule tokens) -> model inputs
  art_*   artifact / rule-derived columns -> diagnostics and ablation ONLY
  label, split_id and provenance columns are never features.

Run from the project root:  python -m src.data.build_features
"""
import math
import re
from collections import Counter

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import train_test_split

from src.data.inspect_quality import OUT_DIR, ROOT, load_config

VOWELS = set("aeiouAEIOU")
DIGITS = re.compile(r"\d+")


def entropy(s):
    n = len(s)
    if n == 0:
        return 0.0
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def lexical(q):
    s = q.replace(".", "")
    n = len(s)
    if n == 0:
        return dict(feat_entropy=0.0, feat_upper_ratio=0.0, feat_lower_ratio=0.0,
                    feat_digit_ratio=0.0, feat_special_ratio=0.0,
                    feat_unique_char_ratio=0.0, feat_vowel_ratio=0.0,
                    feat_max_digit_run=0)
    up = sum(ch.isupper() for ch in s)
    lo = sum(ch.islower() for ch in s)
    di = sum(ch.isdigit() for ch in s)
    letters = up + lo
    runs = DIGITS.findall(s)
    return dict(
        feat_entropy=entropy(s),
        feat_upper_ratio=up / n,
        feat_lower_ratio=lo / n,
        feat_digit_ratio=di / n,
        feat_special_ratio=(n - letters - di) / n,
        feat_unique_char_ratio=len(set(s)) / n,
        feat_vowel_ratio=(sum(ch in VOWELS for ch in s) / letters) if letters else 0.0,
        feat_max_digit_run=max((len(r) for r in runs), default=0),
    )


def artifacts(q, truncated):
    labels = q.split(".")
    return dict(
        art_visible_len=len(q),
        art_n_labels=len(labels),
        art_longest_label=max(len(x) for x in labels),
        art_first_label_len=len(labels[0]),
        art_first_label_is_digit=int(labels[0].isdigit()),
        art_truncated=int(truncated),
    )


def main():
    cfg = load_config()
    proc = ROOT / cfg["paths"]["processed_dir"]
    seed = cfg["random_seed"]
    val_size = cfg["training"]["validation_size"]
    test_size = cfg["training"]["test_size"]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s)
        lines.append(str(s))

    df = pd.read_parquet(proc / "dns_queries.parquet")
    before = df.groupby("label").size()

    df = (df.sort_values("ts", kind="stable")
            .drop_duplicates(subset="qname", keep="first")
            .reset_index(drop=True))
    after = df.groupby("label").size()
    out("=== DEDUP BY qname (keep earliest) ===")
    out(pd.DataFrame({"before": before, "after": after,
                      "removed_pct": ((1 - after / before) * 100).round(1)}).to_string())
    out()

    feats = pd.DataFrame([lexical(q) for q in df["qname"]])
    arts = pd.DataFrame([artifacts(q, t) for q, t in zip(df["qname"], df["qname_truncated"])])
    df = pd.concat([df.drop(columns=["rule_pattern", "qname_truncated"]), feats, arts], axis=1)
    feat_cols = [c for c in df.columns if c.startswith("feat_")]
    art_cols = [c for c in df.columns if c.startswith("art_")]

    idx = np.arange(len(df))
    y = df["label"].values
    tr_val, te = train_test_split(idx, test_size=test_size, stratify=y, random_state=seed)
    tr, va = train_test_split(tr_val, test_size=val_size / (1 - test_size),
                              stratify=y[tr_val], random_state=seed)
    df["split_id"] = ""
    df.loc[tr, "split_id"] = "train"
    df.loc[va, "split_id"] = "val"
    df.loc[te, "split_id"] = "test"

    out_path = proc / "dns_features.parquet"
    df.to_parquet(out_path, index=False)
    out(f"rows: {len(df)}   saved: {out_path}")
    out(f"clean features ({len(feat_cols)}): {feat_cols}")
    out(f"artifact columns ({len(art_cols)}): {art_cols}")
    out()

    out("=== IN-DISTRIBUTION SPLIT (rows) ===")
    out(pd.crosstab(df["split_id"], df["label"], margins=True).to_string())
    out()

    out("=== ROWS PER SESSION AND LABEL AFTER DEDUP ===")
    out(df.groupby(["pcap_group", "folder_kind", "session", "label"]).size().to_string())
    out()

    out("=== FEATURE MEANS BY LABEL ===")
    out(df.groupby("label")[feat_cols + art_cols].mean().T.round(4).to_string())
    out()

    out("=== SINGLE-FEATURE SEPARABILITY (AUC; sep = max(AUC, 1-AUC)) ===")
    rows = []
    for c in feat_cols + art_cols:
        a = roc_auc_score(df["label"], df[c])
        rows.append({"column": c, "auc": round(a, 4), "sep": round(max(a, 1 - a), 4)})
    sep = pd.DataFrame(rows)
    out(sep.to_string(index=False))
    sep.to_csv(OUT_DIR / "phase1_feature_separability.csv", index=False)

    p = OUT_DIR / "phase1_features_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {p}")


if __name__ == "__main__":
    main()