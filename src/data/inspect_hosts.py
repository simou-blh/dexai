"""Phase 2, step 1: which hosts and resolvers appear in the PCAP DNS queries (read-only).

Counts UDP/53 queries by (source IP, destination IP, label) using the validated
exfiltration rule. Answers: how many distinct hosts exist, and is the
attack traffic coming from one host?

Run from the project root:  python -m src.data.inspect_hosts
"""
import socket
from collections import Counter

import dpkt
import pandas as pd

from src.data.inspect_exfil_rule import ATTACKER, TRUNC, classify
from src.data.inspect_pcap import get_ip, open_reader
from src.data.inspect_pcap_failures import manual_question
from src.data.inspect_quality import OUT_DIR, ROOT, load_config

DUPLICATE_FILE = "benign.pcap"


def addrs(ip):
    fam = socket.AF_INET if isinstance(ip, dpkt.ip.IP) else socket.AF_INET6
    return socket.inet_ntop(fam, ip.src), socket.inet_ntop(fam, ip.dst)


def scan(path):
    c = Counter()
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
                if mq is None or mq[0] != 0:
                    continue
                name = mq[2]
                trunc, pat, _ = classify(name)
                exfil = pat in ("init", "chunk") and (trunc or name.lower().endswith(ATTACKER))
                src, dst = addrs(ip)
            except Exception:
                continue
            c[(src, dst, int(exfil))] += 1
    return c


def main():
    cfg = load_config()
    raw = ROOT / cfg["datasets"]["cic_bell_dns_exf_2021"]["raw_path"] / "PCAP"
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s)
        lines.append(str(s))

    rows = []
    files = [p for p in sorted(raw.rglob("*.pcap")) if str(p.relative_to(raw)) != DUPLICATE_FILE]
    for i, p in enumerate(files, 1):
        rel = str(p.relative_to(raw))
        print(f"[{i}/{len(files)}] {rel}", flush=True)
        for (src, dst, lab), n in scan(p).items():
            rows.append({"file": rel, "src": src, "dst": dst, "label": lab, "queries": n})
    df = pd.DataFrame(rows)
    df.to_csv(OUT_DIR / "phase2_hosts.csv", index=False)
    pd.set_option("display.width", 250)

    out("=== DISTINCT SOURCE / DESTINATION ADDRESSES BY LABEL ===")
    out(df.groupby("label").agg(src_ips=("src", "nunique"), dst_ips=("dst", "nunique"),
                                queries=("queries", "sum")).to_string())
    out()
    out("=== TOP 12 (src, dst, label) BY QUERIES ===")
    top = df.groupby(["src", "dst", "label"])["queries"].sum().sort_values(ascending=False)
    out(top.head(12).to_string())
    out()
    out("=== DISTINCT SOURCES PER FILE ===")
    out(df.groupby("file").agg(src_ips=("src", "nunique"), dst_ips=("dst", "nunique"),
                               queries=("queries", "sum")).to_string())
    out()
    out("=== SOURCES THAT SEND LABEL-1 QUERIES: share of their queries that are label 1 ===")
    g = df.groupby(["src", "label"])["queries"].sum().unstack(fill_value=0)
    for col in (0, 1):
        if col not in g.columns:
            g[col] = 0
    g["pct_label1"] = (g[1] / (g[0] + g[1]) * 100).round(2)
    out(g[g[1] > 0].sort_values(1, ascending=False).head(10).to_string())

    p = OUT_DIR / "phase2_hosts_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {p}")


if __name__ == "__main__":
    main()