"""Phase 1, step 5: read-only PCAP inspection with dpkt.

Per file: packet counts, DNS (port 53) query/response counts, queries under the
attacker domain (cicresearch.ca), query-name length stats, time span (UTC),
and SHA-256 prefix to detect duplicated files. Never modifies raw data.

Run from the project root:  python -m src.data.inspect_pcap
"""
import hashlib
from collections import Counter
from datetime import datetime, timezone

import dpkt
import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config

ATTACKER = "cicresearch.ca"
QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR",
          15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV"}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def open_reader(f):
    try:
        return dpkt.pcap.Reader(f), "pcap"
    except (ValueError, dpkt.NeedData):
        f.seek(0)
        return dpkt.pcapng.Reader(f), "pcapng"


def get_ip(dlt, buf):
    if dlt == 1:
        d = dpkt.ethernet.Ethernet(buf).data
    elif dlt == 113:
        d = dpkt.sll.SLL(buf).data
    elif dlt == 101:
        d = dpkt.ip.IP(buf)
    elif dlt == 0:
        d = dpkt.loopback.Loopback(buf).data
    else:
        return None
    return d if isinstance(d, (dpkt.ip.IP, dpkt.ip6.IP6)) else None


def fmt(t):
    if t is None:
        return ""
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def analyse(path):
    r = {"format": "", "linktype": -1, "packets": 0, "non_ip": 0, "dns_udp": 0,
         "dns_tcp_pkts": 0, "queries": 0, "responses": 0,
         "attacker_queries": 0, "errors": 0}
    qlens, qtypes, ports, suffixes, examples = [], Counter(), Counter(), Counter(), []
    t_min = t_max = a_min = a_max = None
    with open(path, "rb") as f:
        reader, r["format"] = open_reader(f)
        dlt = reader.datalink()
        r["linktype"] = dlt
        for ts, buf in reader:
            r["packets"] += 1
            t_min = ts if t_min is None else min(t_min, ts)
            t_max = ts if t_max is None else max(t_max, ts)
            try:
                ip = get_ip(dlt, buf)
                if ip is None:
                    r["non_ip"] += 1
                    continue
                l4 = ip.data
                if isinstance(l4, dpkt.udp.UDP):
                    ports[l4.dport] += 1
                    if 53 in (l4.sport, l4.dport):
                        r["dns_udp"] += 1
                        dns = dpkt.dns.DNS(l4.data)
                        if dns.qr == dpkt.dns.DNS_Q and dns.qd:
                            r["queries"] += 1
                            name = dns.qd[0].name
                            low = name.lower().rstrip(".")
                            qlens.append(len(name))
                            qtypes[dns.qd[0].type] += 1
                            suffixes[".".join(low.split(".")[-2:])] += 1
                            if low.endswith(ATTACKER):
                                r["attacker_queries"] += 1
                                a_min = ts if a_min is None else min(a_min, ts)
                                a_max = ts if a_max is None else max(a_max, ts)
                                if len(examples) < 2:
                                    examples.append(name[:90])
                        else:
                            r["responses"] += 1
                elif isinstance(l4, dpkt.tcp.TCP):
                    if 53 in (l4.sport, l4.dport):
                        r["dns_tcp_pkts"] += 1
            except Exception:  # malformed packet: count it, keep going
                r["errors"] += 1
    if qlens:
        r["qlen_p50"], r["qlen_p99"] = (int(x) for x in np.percentile(qlens, [50, 99]))
        r["qlen_max"] = int(max(qlens))
        r["qlen_ge60"] = int(sum(1 for q in qlens if q >= 60))
    r.update(first_utc=fmt(t_min), last_utc=fmt(t_max),
             attacker_first_utc=fmt(a_min), attacker_last_utc=fmt(a_max))
    extra = {
        "qtypes": {QTYPES.get(k, str(k)): v for k, v in qtypes.most_common(5)},
        "udp_dst_ports": dict(ports.most_common(5)),
        "suffixes": dict(suffixes.most_common(5)),
        "examples": examples,
    }
    return r, extra


def main():
    cfg = load_config()
    raw = ROOT / cfg["datasets"]["cic_bell_dns_exf_2021"]["raw_path"] / "PCAP"
    files = sorted(raw.rglob("*.pcap")) + sorted(raw.rglob("*.pcapng"))
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s)
        lines.append(str(s))

    rows, extras = [], {}
    for i, p in enumerate(files, 1):
        rel = str(p.relative_to(raw))
        print(f"[{i}/{len(files)}] {rel}", flush=True)
        r, ex = analyse(p)
        r = {"file": rel, "MB": round(p.stat().st_size / 1e6, 2),
             "sha256_16": sha256(p), **r}
        rows.append(r)
        extras[rel] = ex

    df = pd.DataFrame(rows)
    df.to_csv(OUT_DIR / "phase1_pcap_summary.csv", index=False)
    pd.set_option("display.width", 250)

    out("=== COUNTS ===")
    out(df[["file", "MB", "format", "packets", "dns_udp", "dns_tcp_pkts",
            "queries", "responses", "attacker_queries", "errors"]].to_string(index=False))
    out()
    out("=== QUERY NAME LENGTH (chars) ===")
    out(df[["file", "qlen_p50", "qlen_p99", "qlen_max", "qlen_ge60"]].to_string(index=False))
    out()
    out("=== TIME SPAN (UTC) ===")
    out(df[["file", "first_utc", "last_utc", "attacker_first_utc",
            "attacker_last_utc"]].to_string(index=False))
    out()
    out("=== DUPLICATE FILES (same SHA-256 prefix) ===")
    dup = df.groupby("sha256_16")["file"].apply(list)
    dup = dup[dup.map(len) > 1]
    out("\n".join(str(v) for v in dup) if len(dup) else "none")
    out()
    out("=== PER-FILE DETAILS ===")
    for rel, ex in extras.items():
        out(f"{rel}")
        out(f"  qtypes: {ex['qtypes']}")
        out(f"  udp dst ports: {ex['udp_dst_ports']}")
        out(f"  top name suffixes: {ex['suffixes']}")
        if ex["examples"]:
            out(f"  attacker query examples: {ex['examples']}")

    path = OUT_DIR / "phase1_pcap_report.txt"
    path.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {path}")


if __name__ == "__main__":
    main()