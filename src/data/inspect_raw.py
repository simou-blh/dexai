"""Phase 1, step 1: read-only inventory of the raw CIC-Bell-DNS-EXF-2021 CSV files.

Reports row/column counts, schemas, missing values, duplicates, and
low-cardinality columns (label candidates). Makes no assumptions about
feature names or the label column. Never modifies raw data.

Run from the project root:  python -m src.data.inspect_raw
"""
from pathlib import Path

import pandas as pd
import yaml

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "results" / "tables"
MAX_LOWCARD = 10


def load_config():
    with open(ROOT / "config.yaml", "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def read_csv_safe(path):
    for enc in ("utf-8", "latin-1"):
        try:
            return pd.read_csv(path, low_memory=False, encoding=enc), enc
        except UnicodeDecodeError:
            continue
    raise RuntimeError(f"Could not decode {path}")


def kind_of(name):
    n = name.lower()
    if n.startswith("stateful"):
        return "stateful"
    if n.startswith("stateless"):
        return "stateless"
    return "unknown"


def main():
    cfg = load_config()
    raw = ROOT / cfg["datasets"]["cic_bell_dns_exf_2021"]["raw_path"]
    files = sorted(raw.rglob("*.csv"))
    lines = []

    def out(s=""):
        print(s)
        lines.append(s)

    out(f"Raw directory: {raw}")
    out(f"CSV files found: {len(files)}")
    out()

    rows = []
    cols_by_kind = {}      # kind -> {relative path: tuple(columns)}
    lowcard = {}           # kind -> {column: set(values)}
    dtypes_ref = {}        # kind -> dtypes of first file
    head_ref = {}          # kind -> first 3 rows of first file

    for p in files:
        rel = p.relative_to(raw)
        kind = kind_of(p.name)
        df, enc = read_csv_safe(p)
        rows.append({
            "group": str(rel.parent),
            "file": p.name,
            "kind": kind,
            "encoding": enc,
            "rows": len(df),
            "cols": df.shape[1],
            "missing_cells": int(df.isna().sum().sum()),
            "duplicate_rows": int(df.duplicated().sum()),
        })
        cols_by_kind.setdefault(kind, {})[str(rel)] = tuple(df.columns)
        dtypes_ref.setdefault(kind, df.dtypes)
        head_ref.setdefault(kind, df.head(3))
        for c in df.columns:
            nun = df[c].nunique(dropna=True)
            if nun <= MAX_LOWCARD:
                lowcard.setdefault(kind, {}).setdefault(c, set()).update(
                    df[c].dropna().astype(str).unique().tolist()
                )

    inv = pd.DataFrame(rows)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    inv.to_csv(OUT_DIR / "phase1_file_inventory.csv", index=False)

    out("=== FILE INVENTORY ===")
    out(inv.to_string(index=False))
    out()

    out("=== ROW TOTALS BY GROUP AND KIND ===")
    out(inv.groupby(["group", "kind"])["rows"].sum().to_string())
    out()
    out("=== ROW TOTALS BY KIND ===")
    out(inv.groupby("kind")["rows"].sum().to_string())
    out()

    out("=== SCHEMA CONSISTENCY WITHIN EACH KIND ===")
    for kind, d in cols_by_kind.items():
        schemas = set(d.values())
        out(f"[{kind}] files: {len(d)}, distinct column layouts: {len(schemas)}")
        if len(schemas) > 1:
            ref = next(iter(d.values()))
            for rel, cols in d.items():
                if cols != ref:
                    out(f"  DIFFERS from first file: {rel}")
                    out(f"    only here : {sorted(set(cols) - set(ref))}")
                    out(f"    missing   : {sorted(set(ref) - set(cols))}")
    out()

    for kind, d in cols_by_kind.items():
        ref = next(iter(d.values()))
        out(f"=== COLUMNS AND DTYPES [{kind}] ({len(ref)} columns, first file) ===")
        for c in ref:
            out(f"  {c!r:45} {dtypes_ref[kind][c]}")
        out()
        out(f"=== FIRST 3 ROWS [{kind}] (transposed) ===")
        out(head_ref[kind].T.to_string())
        out()

    out(f"=== LOW-CARDINALITY COLUMNS (<= {MAX_LOWCARD} unique values in any file) ===")
    out("These are label CANDIDATES only; nothing is assumed.")
    for kind, d in lowcard.items():
        out(f"[{kind}]")
        for c, vals in d.items():
            shown = sorted(vals)[:15]
            out(f"  {c!r}: {shown}")
    out()

    (OUT_DIR / "phase1_schema_report.txt").write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {OUT_DIR / 'phase1_file_inventory.csv'}")
    out(f"Saved: {OUT_DIR / 'phase1_schema_report.txt'}")


if __name__ == "__main__":
    main()