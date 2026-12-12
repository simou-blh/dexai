"""Phase 1, step 4: look for exfiltration-like queries (read-only).

Per source file: top second-level domains (sld), and counts of rows with long
or high-entropy subdomains. Compares attack folders with benign folders.
Run from the project root:  python -m src.data.inspect_domains
"""
import pandas as pd

from src.data.inspect_overlap import load_stateless
from src.data.inspect_quality import OUT_DIR, ROOT, load_config


def main():
    cfg = load_config()
    raw = ROOT / cfg["datasets"]["cic_bell_dns_exf_2021"]["raw_path"]
    df = load_stateless(raw)
    lines = []

    def out(s=""):
        print(s)
        lines.append(str(s))

    out("=== subdomain_length and entropy by class group ===")
    out(df.groupby("class_group")[["subdomain_length", "entropy", "FQDN_count"]]
          .describe(percentiles=[.5, .99]).T.to_string())
    out()

    out("=== rows with subdomain_length >= 20, by file ===")
    long_ = df[df["subdomain_length"] >= 20]
    out(long_.groupby(["class_group", "source_file"]).size().to_string())
    out()

    out("=== top 8 sld per file ===")
    for (cg, f), g in df.groupby(["class_group", "source_file"]):
        top = g["sld"].astype(str).str.slice(0, 40).value_counts().head(8)
        out(f"[{cg}] {f}  rows={len(g)}")
        out("   " + ", ".join(f"{k}:{v}" for k, v in top.items()))
    out()

    out("=== slds seen ONLY in attack folders, top 25 by rows ===")
    ben = set(df.loc[df["label"] == "benign", "sld"].astype(str))
    att = df[df["label"] == "attack"].copy()
    att["sld"] = att["sld"].astype(str)
    only = att[~att["sld"].isin(ben)]
    out(f"rows: {len(only)}  distinct sld: {only['sld'].nunique()}")
    out(only["sld"].str.slice(0, 50).value_counts().head(25).to_string())

    p = OUT_DIR / "phase1_domains_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {p}")


if __name__ == "__main__":
    main()