"""Phase 1, step 8: build the packet-level DNS query table from the PCAPs.

One row per UDP/53 DNS query packet. Label comes from the exfiltration rule
validated in step 7 (NOT from folders or time windows). Raw data is never
modified. Output: data/processed/dns_queries.parquet (git-ignored).

Columns:
  ts, capture_date_utc            provenance only (never features)
  source_file, pcap_group, folder_kind, intensity, attack_type, session
                                   provenance / grouping keys (never features)
  qname, qname_truncated           visible query name (capture snaplen = 96)
  rule_pattern                     label-rule column (never a feature)
  label                            1 = exfiltration rule match, 0 = otherwise

Run from the project root:  python -m src.data.build_query_table
"""
import dpkt
import pandas as pd

from src.data.inspect_exfil_rule import ATTACKER, TRUNC, classify
from src.data.inspect_pcap import get_ip, open_reader
from src.data.inspect_pcap_failures import manual_question
from src.data.inspect_quality import ATTACK_TYPES, OUT_DIR, ROOT, load_config

DUPLICATE_FILE = "benign.pcap"   # byte-identical to Attack_Light_Benign\Benign\benign.pcap


def provenance(rel):
    parts = rel.parts
    if len(parts) == 1:
        group, kind, intensity = "Day1_Benign", "Benign", "none"
    else:
        group, kind = parts[0], parts[1]
        intensity = "light" if "light" in group.lower() else "heavy"
    attack_type = "none"
    if kind == "Attacks":
        attack_type = next((t for t in ATTACK_TYPES if t in rel.name.lower()), "unknown")
    return {"source_file": str(rel), "pcap_group": group, "folder_kind": kind,
            "intensity": intensity, "attack_type": attack_type, "session": rel.stem}


def read_queries(path):
    rows = []
    with open(path, "rb") as f:
        reader, _ = open_reader(f)
        dlt = reader.datalink()
        for ts, buf in reader:
            try:
                ip = get_ip(dlt, buf)
                if ip is None or not isinstance(ip.data, dpkt.udp.UDP):
                    continue
                u = ip.data
                if u.dport != 53:
                    continue
                mq = manual_question(bytes(u.data))
            except Exception:
                continue
            if mq is None or mq[0] != 0:
                continue
            name = mq[2]
            trunc, pat, _ = classify(name)
            base = name[:-len(TRUNC)] if trunc else name
            exfil = pat in ("init", "chunk") and (trunc or name.lower().endswith(ATTACKER))
            rows.append((ts, base, trunc, pat, int(exfil)))
    return rows


def main():
    cfg = load_config()
    raw = ROOT / cfg["datasets"]["cic_bell_dns_exf_2021"]["raw_path"] / "PCAP"
    proc = ROOT / cfg["paths"]["processed_dir"]
    proc.mkdir(parents=True, exist_ok=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s)
        lines.append(str(s))

    frames = []
    files = [p for p in sorted(raw.rglob("*.pcap")) if str(p.relative_to(raw)) != DUPLICATE_FILE]
    for i, p in enumerate(files, 1):
        rel = p.relative_to(raw)
        print(f"[{i}/{len(files)}] {rel}", flush=True)
        d = pd.DataFrame(read_queries(p),
                         columns=["ts", "qname", "qname_truncated", "rule_pattern", "label"])
        for k, v in provenance(rel).items():
            d[k] = v
        frames.append(d)

    df = pd.concat(frames, ignore_index=True)
    df["capture_date_utc"] = pd.to_datetime(df["ts"], unit="s").dt.strftime("%Y-%m-%d")
    df = df.sort_values("ts", kind="stable").reset_index(drop=True)
    out_path = proc / "dns_queries.parquet"
    df.to_parquet(out_path, index=False)

    out(f"rows: {len(df)}   saved: {out_path}")
    out()
    out("=== LABEL BY INTENSITY AND FOLDER KIND ===")
    out(pd.crosstab([df["intensity"], df["folder_kind"]], df["label"]).to_string())
    out()
    out("=== LABEL BY ATTACK TYPE (attack folders only) ===")
    out(pd.crosstab(df.loc[df["folder_kind"] == "Attacks", "attack_type"],
                    df.loc[df["folder_kind"] == "Attacks", "label"]).to_string())
    out()
    out("=== ROWS AND POSITIVES PER FILE ===")
    out(df.groupby("source_file").agg(rows=("label", "size"), positives=("label", "sum")).to_string())
    out()
    out("=== DUPLICATES AND OVERLAP (qname) ===")
    g = df.groupby("label")["qname"].agg(rows="size", unique="nunique")
    g["dup_pct"] = ((1 - g["unique"] / g["rows"]) * 100).round(2)
    out(g.to_string())
    pos, neg = set(df.loc[df["label"] == 1, "qname"]), set(df.loc[df["label"] == 0, "qname"])
    out(f"qnames present under BOTH labels: {len(pos & neg)}")
    out()
    out("=== VISIBLE NAME LENGTH BY LABEL ===")
    out(df.assign(len=df["qname"].str.len()).groupby("label")["len"]
          .describe(percentiles=[.5, .99]).to_string())
    out()
    out("=== TRUNCATED FLAG BY LABEL ===")
    out(pd.crosstab(df["label"], df["qname_truncated"]).to_string())
    out()
    out("=== NEGATIVES INSIDE ATTACK FOLDERS (background queries) ===")
    bg = df[(df["folder_kind"] == "Attacks") & (df["label"] == 0)]
    out(f"rows: {len(bg)}")
    out(bg["qname"].str.slice(0, 40).value_counts().head(8).to_string())

    p = OUT_DIR / "phase1_query_table_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {p}")


if __name__ == "__main__":
    main()