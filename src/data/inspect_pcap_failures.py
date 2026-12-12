"""Phase 1, step 6: diagnose DNS parse failures in the PCAPs (read-only).

For every UDP packet on port 53: decode the DNS header and first question name
manually (independent of dpkt's full parser), count queries/responses, count
queries under cicresearch.ca, and record why dpkt's parser failed.

Run from the project root:  python -m src.data.inspect_pcap_failures
"""
from collections import Counter

import dpkt
import numpy as np
import pandas as pd

from src.data.inspect_pcap import ATTACKER, QTYPES, get_ip, open_reader
from src.data.inspect_quality import OUT_DIR, ROOT, load_config

SAMPLE_FILES = ("heavy_audio.pcap", "light_exe.pcap", "light_image.pcap",
                "benign_heavy_1.pcap")


def manual_question(payload):
    """Return (qr, qdcount, name, qtype) from a raw DNS payload, or None."""
    if len(payload) < 13:
        return None
    flags = int.from_bytes(payload[2:4], "big")
    qd = int.from_bytes(payload[4:6], "big")
    i, labels = 12, []
    while i < len(payload):
        n = payload[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0:
            return flags >> 15, qd, ".".join(labels) + ".<ptr>", None
        labels.append(payload[i + 1:i + 1 + n].decode("latin-1"))
        i += 1 + n
    else:
        return flags >> 15, qd, ".".join(labels) + ".<truncated>", None
    qtype = int.from_bytes(payload[i:i + 2], "big") if len(payload) >= i + 2 else None
    return flags >> 15, qd, ".".join(labels), qtype


def stats(a):
    if not a:
        return ""
    return f"{int(np.percentile(a, 50))}/{int(np.percentile(a, 99))}/{int(max(a))}"


def analyse(path, want_samples):
    st = {"p53": 0, "qr0": 0, "qr1": 0, "manual_none": 0,
          "dpkt_fail": 0, "attacker_q": 0}
    errs, qtypes = Counter(), Counter()
    fail_len, ok_len, qname_len, samples = [], [], [], []
    with open(path, "rb") as f:
        reader, _ = open_reader(f)
        dlt = reader.datalink()
        for ts, buf in reader:
            try:
                ip = get_ip(dlt, buf)
                if ip is None or not isinstance(ip.data, dpkt.udp.UDP):
                    continue
                u = ip.data
                if 53 not in (u.sport, u.dport):
                    continue
            except Exception:
                continue
            st["p53"] += 1
            payload = bytes(u.data)
            mq = manual_question(payload)
            if mq is None:
                st["manual_none"] += 1
            else:
                qr, qd, name, qt = mq
                st["qr1" if qr else "qr0"] += 1
                if not qr:
                    qname_len.append(len(name))
                    qtypes[QTYPES.get(qt, str(qt))] += 1
                    if name.lower().endswith(ATTACKER):
                        st["attacker_q"] += 1
            try:
                dpkt.dns.DNS(payload)
                ok_len.append(len(payload))
            except Exception as e:
                st["dpkt_fail"] += 1
                fail_len.append(len(payload))
                errs[f"{type(e).__name__}: {str(e)[:40]}"] += 1
                if want_samples and len(samples) < 3:
                    samples.append({
                        "sport": u.sport, "dport": u.dport, "len": len(payload),
                        "qr": mq[0] if mq else None,
                        "name": mq[2] if mq else None,
                        "hex": payload[:48].hex(),
                    })
    return st, errs, qtypes, fail_len, ok_len, qname_len, samples


def main():
    cfg = load_config()
    raw = ROOT / cfg["datasets"]["cic_bell_dns_exf_2021"]["raw_path"] / "PCAP"
    files = [p for p in sorted(raw.rglob("*.pcap")) if str(p.relative_to(raw)) != "benign.pcap"]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s)
        lines.append(str(s))

    rows, details = [], {}
    for i, p in enumerate(files, 1):
        rel = str(p.relative_to(raw))
        print(f"[{i}/{len(files)}] {rel}", flush=True)
        st, errs, qtypes, fl, ol, ql, samples = analyse(p, p.name in SAMPLE_FILES)
        rows.append({"file": rel, **st,
                     "qname_len_p50/p99/max": stats(ql),
                     "fail_payload_p50/p99/max": stats(fl),
                     "ok_payload_p50/p99/max": stats(ol),
                     "top_qtypes": str(dict(qtypes.most_common(4)))})
        details[rel] = (errs, samples)

    df = pd.DataFrame(rows)
    df.to_csv(OUT_DIR / "phase1_pcap_failures_summary.csv", index=False)
    pd.set_option("display.width", 250)
    pd.set_option("display.max_colwidth", 60)

    out("=== MANUAL DECODE OF PORT-53 UDP PACKETS (independent of dpkt) ===")
    out("qr0=queries, qr1=responses, dpkt_fail=packets dpkt could not parse")
    out(df.drop(columns=["qname_len_p50/p99/max", "fail_payload_p50/p99/max",
                         "ok_payload_p50/p99/max", "top_qtypes"]).to_string(index=False))
    out()
    out("=== LENGTHS (p50/p99/max) AND QUERY TYPES ===")
    out(df[["file", "qname_len_p50/p99/max", "fail_payload_p50/p99/max",
            "ok_payload_p50/p99/max", "top_qtypes"]].to_string(index=False))
    out()
    out("=== WHY dpkt FAILED (top 3 per file) ===")
    for rel, (errs, _) in details.items():
        out(f"{rel}: {dict(errs.most_common(3))}")
    out()
    out("=== SAMPLE FAILING PACKETS ===")
    for rel, (_, samples) in details.items():
        for s in samples:
            out(f"{rel}")
            out(f"  sport={s['sport']} dport={s['dport']} len={s['len']} "
                f"qr={s['qr']} name={s['name']!r}")
            out(f"  hex48: {s['hex']}")

    path = OUT_DIR / "phase1_pcap_failures_report.txt"
    path.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {path}")


if __name__ == "__main__":
    main()