"""Phase 3, step 1: build the event table (one row per DNS query, NOT deduplicated).

Same packets and same label rule as build_query_table, plus the source and
destination IP addresses, so that queries can later be grouped by host pair and
time window. IP addresses are grouping keys only: they must NEVER be model
features (in this testbed the destination address alone separates the classes,
see results/tables/phase2_hosts_report.txt).

Output: data/processed/dns_events.parquet (git-ignored)
        results/tables/events_table_report.txt

Columns:
  ts                 capture timestamp (seconds since epoch, UTC)
  src_ip, dst_ip     addresses (grouping only, never features)
  qname              visible query name (cut at the 96-byte snap length,
                     without our "<truncated>" marker), same as dns_queries
  rule_label         1 = exfiltration rule match, 0 = otherwise
  session, pcap_group, folder_kind   provenance (never features)

The script stops with an error if the totals differ from the known
425,141 queries / 251,568 rule matches, or if the rows do not match
dns_queries.parquet. It never adjusts the data to force a match.

Run from the project root:  python -m src.data.build_events_table
"""
import sys

import dpkt
import pandas as pd

from src.data.build_query_table import DUPLICATE_FILE, provenance
from src.data.inspect_exfil_rule import ATTACKER, TRUNC, classify
from src.data.inspect_hosts import addrs
from src.data.inspect_pcap import get_ip, open_reader
from src.data.inspect_pcap_failures import manual_question
from src.data.inspect_quality import OUT_DIR, ROOT, load_config

EXPECTED_TOTAL = 425_141
EXPECTED_POSITIVE = 251_568
COLUMNS = ["ts", "src_ip", "dst_ip", "qname", "rule_label", "session", "pcap_group", "folder_kind"]


def rule_label(name):
    """The validated packet rule of build_query_table, on the raw decoded name."""
    trunc, pat, _ = classify(name)
    visible = name[:-len(TRUNC)] if trunc else name
    exfil = pat in ("init", "chunk") and (trunc or name.lower().endswith(ATTACKER))
    return visible, int(exfil)


def read_events(path):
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
                src, dst = addrs(ip)
            except Exception:
                continue
            if mq is None or mq[0] != 0:
                continue
            visible, label = rule_label(mq[2])
            rows.append((ts, src, dst, visible, label))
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
        d = pd.DataFrame(read_events(p), columns=["ts", "src_ip", "dst_ip", "qname", "rule_label"])
        prov = provenance(rel)
        for k in ("session", "pcap_group", "folder_kind"):
            d[k] = prov[k]
        frames.append(d)

    df = pd.concat(frames, ignore_index=True)[COLUMNS]
    df = df.sort_values("ts", kind="stable").reset_index(drop=True)

    out(f"PCAP files read: {len(files)} (skipped duplicate top-level {DUPLICATE_FILE})")
    total, pos = len(df), int(df["rule_label"].sum())
    out(f"events: {total:,}   rule_label=1: {pos:,}   rule_label=0: {total - pos:,}")
    out(f"expected: {EXPECTED_TOTAL:,} / {EXPECTED_POSITIVE:,}")
    problems = []
    if total != EXPECTED_TOTAL or pos != EXPECTED_POSITIVE:
        problems.append("totals differ from the known counts")

    ref_path = proc / "dns_queries.parquet"
    if ref_path.exists():
        ref = pd.read_parquet(ref_path, columns=["ts", "qname", "label", "session"])
        key = ["ts", "qname", "session"]
        a = df[key + ["rule_label"]].sort_values(key, kind="stable").reset_index(drop=True)
        b = ref.rename(columns={"label": "rule_label"})[key + ["rule_label"]] \
            .sort_values(key, kind="stable").reset_index(drop=True)
        same = len(a) == len(b) and a.equals(b)
        out(f"row-by-row match with dns_queries.parquet (ts, qname, session, label): {same}")
        if not same:
            problems.append("rows differ from dns_queries.parquet")
    else:
        out("dns_queries.parquet not found: row-by-row check skipped")

    out()
    out("=== EVENTS BY GROUP, KIND AND LABEL ===")
    out(pd.crosstab([df["pcap_group"], df["folder_kind"]], df["rule_label"], margins=True).to_string())
    out()
    out("=== EVENTS BY (src_ip, dst_ip) AND LABEL ===")
    out(pd.crosstab([df["src_ip"], df["dst_ip"]], df["rule_label"]).to_string())
    out()
    out("=== PER SESSION: events, rule matches, time span ===")
    s = df.groupby("session").agg(group=("pcap_group", "first"), kind=("folder_kind", "first"),
                                  events=("rule_label", "size"), positives=("rule_label", "sum"),
                                  start=("ts", "min"), end=("ts", "max"))
    s["minutes"] = ((s["end"] - s["start"]) / 60).round(1)
    s["start"] = pd.to_datetime(s["start"], unit="s").dt.strftime("%Y-%m-%d %H:%M:%S")
    out(s.drop(columns="end").sort_values(["group", "kind"]).to_string())
    out()
    out("Note: IP addresses are grouping keys only. One client sends every query, and the")
    out("destination address alone separates the two labels in this testbed.")

    if problems:
        out()
        out("STOP: " + "; ".join(problems) + ". Nothing was saved.")
        (OUT_DIR / "events_table_report.txt").write_text("\n".join(lines), encoding="utf-8")
        sys.exit(1)

    out_path = proc / "dns_events.parquet"
    df.to_parquet(out_path, index=False)
    out(f"Saved: {out_path}")
    p = OUT_DIR / "events_table_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    print(f"Saved: {p}")


if __name__ == "__main__":
    main()
