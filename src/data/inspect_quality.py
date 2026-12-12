"""Phase 1, step 2: provenance-aware quality checks (read-only).

Labels are DERIVED from the folder layout for inspection purposes only:
  Benign/ and */Benign/  -> benign
  */Attacks/             -> attack (light/heavy from the parent folder,
                            attack type from the file name)
No feature names are assumed. Never modifies raw data.

Run from the project root:  python -m src.data.inspect_quality
"""
from pathlib import Path

import pandas as pd
import yaml

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "results" / "tables"
ATTACK_TYPES = ["audio", "compressed", "exe", "image", "text", "video"]
SPEC_COUNTS = {"benign": 641642, "light attack": 53978, "heavy attack": 323698}
PROV = ["source_file", "source_group", "label", "folder_intensity",
        "attack_type", "class_group"]


def load_config():
    with open(ROOT / "config.yaml", "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def kind_of(name):
    n = name.lower()
    if n.startswith("stateful"):
        return "stateful"
    if n.startswith("stateless"):
        return "stateless"
    return "unknown"


def provenance(rel):
    parts = rel.parts
    top = parts[0]
    if top == "Benign":
        label, intensity = "benign", "none"
    else:
        intensity = "light" if "light" in top.lower() else "heavy"
        label = "attack" if parts[1] == "Attacks" else "benign"
    attack_type = "none"
    if label == "attack":
        attack_type = next((t for t in ATTACK_TYPES if t in rel.name.lower()), "unknown")
    class_group = "benign" if label == "benign" else f"{intensity} attack"
    return {
        "source_file": rel.name,
        "source_group": str(rel.parent),
        "label": label,
        "folder_intensity": intensity,
        "attack_type": attack_type,
        "class_group": class_group,
    }


def load_all(raw):
    frames = {"stateful": [], "stateless": []}
    for p in sorted(raw.rglob("*.csv")):
        kind = kind_of(p.name)
        if kind == "unknown":
            continue
        df = pd.read_csv(p, low_memory=False)
        for k, v in provenance(p.relative_to(raw)).items():
            df[k] = v
        frames[kind].append(df)
    return {k: pd.concat(v, ignore_index=True) for k, v in frames.items()}


def row_key(df, cols):
    return pd.util.hash_pandas_object(df[cols].astype(str), index=False)


def main():
    cfg = load_config()
    raw = ROOT / cfg["datasets"]["cic_bell_dns_exf_2021"]["raw_path"]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s)
        lines.append(str(s))

    data = load_all(raw)

    out("=== 1. SPEC RECONCILIATION (rows per class group) ===")
    tot = pd.DataFrame({k: d.groupby("class_group").size() for k, d in data.items()})
    tot["stateful+stateless"] = tot.sum(axis=1)
    tot["spec"] = [SPEC_COUNTS.get(i) for i in tot.index]
    tot["diff"] = tot["stateful+stateless"] - tot["spec"]
    out(tot.to_string())
    out()

    for kind, df in data.items():
        feats = [c for c in df.columns if c not in PROV]
        out("=" * 70)
        out(f"TABLE: {kind}   rows={len(df)}   feature columns={len(feats)}")
        out("=" * 70)

        keysets = [("all feature columns", feats)]
        if "timestamp" in feats:
            keysets.append(("feature columns EXCLUDING timestamp",
                            [c for c in feats if c != "timestamp"]))

        for name, cols in keysets:
            df["_k"] = row_key(df, cols)
            out(f"--- 2. DUPLICATES, key = {name} ---")
            g = df.groupby("class_group")["_k"].agg(rows="size", unique="nunique")
            g["dup_pct"] = ((1 - g["unique"] / g["rows"]) * 100).round(1)
            out(g.to_string())
            out(f"overall: rows={len(df)} unique_keys={df['_k'].nunique()}")

            lab = df.groupby("_k")["label"].nunique()
            ck = lab[lab > 1].index
            out(f"keys appearing under BOTH benign and attack: {len(ck)} "
                f"(rows involved: {int(df['_k'].isin(ck).sum())})")

            b = df[df["label"] == "benign"]
            nf = b.groupby("_k")["source_file"].nunique()
            ng = b.groupby("_k")["source_group"].nunique()
            out(f"benign keys present in >1 capture file: {int((nf > 1).sum())}")
            out(f"benign keys present in >1 source group: {int((ng > 1).sum())}")

            dd = df.drop_duplicates(["_k", "label"])
            out("class sizes after deduplication (unique key+label):")
            out(dd.groupby("class_group").size().to_string())
            out()

        if "timestamp" in df.columns:
            out("--- 3. TIMESTAMP RANGES (stateless) ---")
            ts = pd.to_datetime(df["timestamp"], errors="coerce")
            out(f"unparseable timestamps: {int(ts.isna().sum())}")
            tt = (df.assign(ts=ts)
                    .groupby(["class_group", "source_group", "source_file"])["ts"]
                    .agg(["min", "max", "count"]))
            tt.to_csv(OUT_DIR / "phase1_timestamp_ranges.csv")
            out(tt.to_string())
            out()

        out("--- 4. MISSING VALUES ---")
        na = df[feats].isna().sum()
        na = na[na > 0]
        out(na.to_string() if len(na) else "none")
        if len(na):
            rows_na = df[df[feats].isna().any(axis=1)]
            out("rows with any missing value, by class group:")
            out(rows_na.groupby("class_group").size().to_string())
        out()

        out("--- 5. CONSTANT COLUMNS (across the whole table) ---")
        nun = df[feats].nunique(dropna=False)
        const = nun[nun == 1]
        out(", ".join(const.index) if len(const) else "none")
        out()

        out("--- 6. NON-NUMERIC FEATURE COLUMNS ---")
        for c in feats:
            if not pd.api.types.is_numeric_dtype(df[c]):
                top = df[c].astype(str).str.slice(0, 60).value_counts().head(3)
                out(f"{c!r}: unique={df[c].nunique()}  top3={dict(top)}")
        out()

        del df["_k"]

    path = OUT_DIR / "phase1_quality_report.txt"
    path.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {path}")
    out(f"Saved: {OUT_DIR / 'phase1_timestamp_ranges.csv'}")


if __name__ == "__main__":
    main()