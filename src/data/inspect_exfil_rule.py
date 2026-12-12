"""Phase 1, step 7: identify exfiltration-like queries in the PCAPs (read-only).

Rule under test (derived from observed packets, not assumed): a UDP query to
port 53 whose first label is "init" or a number, and whose name is either cut
off by the capture or ends with cicresearch.ca. Reports per file how many
queries match, the capture snap length, and how many non-matching queries fall
inside vs outside the matching time window.

Run from the project root:  python -m src.data.inspect_exfil_rule
"""
from collections import Counter

import dpkt
import pandas as pd

from src.data.inspect_pcap import ATTACKER, fmt, get_ip, open_reader
from src.data.inspect_pcap_failures import manual_question
from src.data.inspect_quality import OUT_DIR, ROOT, load_config

TRUNC = ".<truncated>"


def classify(name):
    trunc = name.endswith(TRUNC)
    base = name[:-len(TRUNC)] if trunc else name
    first = base.split(".", 1)[0]
    if first.lower() == "init":
        pat = "init"
    elif first.isdigit():
        pat = "chunk"
    else:
        pat = "other"
    return trunc, pat, first


def analyse(path):
    c = Counter()
    qs, others, examples = [], Counter(), []
    max_chunk = -1
    with open(path, "rb") as f:
        reader, _ = open_reader(f)
        snaplen = getattr(reader, "snaplen", None)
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
            trunc, pat, first = classify(name)
            exfil = pat in ("init", "chunk") and (trunc or name.lower().endswith(ATTACKER))
            c["queries"] += 1
            c["truncated"] += int(trunc)
            if exfil:
                c["exfil_" + pat] += 1
                if pat == "chunk" and len(first) <= 9:
                    max_chunk = max(max_chunk, int(first))
                if len(examples) < 2:
                    examples.append(name[:60])
            elif trunc:
                c["trunc_not_exfil"] += 1
                others[name[:25]] += 1
            qs.append((ts, exfil))
    ex_ts = [t for t, e in qs if e]
    lo, hi = (min(ex_ts), max(ex_ts)) if ex_ts else (None, None)
    inside = sum(1 for t, e in qs if not e and lo is not None and lo <= t <= hi)
    outside = sum(1 for t, e in qs if not e) - inside
    row = {
        "snaplen": snaplen,
        "queries": c["queries"], "truncated": c["truncated"],
        "exfil_init": c["exfil_init"], "exfil_chunk": c["exfil_chunk"],
        "exfil_total": c["exfil_init"] + c["exfil_chunk"],
        "trunc_not_exfil": c["trunc_not_exfil"],
        "max_chunk_idx": max_chunk,
        "other_q_inside_exfil_window": inside,
        "other_q_outside_exfil_window": outside,
        "exfil_first_utc": fmt(lo), "exfil_last_utc": fmt(hi),
    }
    return row, others, examples


def main():
    cfg = load_config()
    raw = ROOT / cfg["datasets"]["cic_bell_dns_exf_2021"]["raw_path"] / "PCAP"
    files = [p for p in sorted(raw.rglob("*.pcap"))
             if str(p.relative_to(raw)) != "benign.pcap"]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s)
        lines.append(str(s))

    rows, details = [], {}
    for i, p in enumerate(files, 1):
        rel = str(p.relative_to(raw))
        print(f"[{i}/{len(files)}] {rel}", flush=True)
        r, others, ex = analyse(p)
        rows.append({"file": rel, **r})
        details[rel] = (others.most_common(3), ex)

    df = pd.DataFrame(rows)
    df["group"] = df["file"].map(lambda s: "attack" if "Attacks" in s else "benign")
    df.to_csv(OUT_DIR / "phase1_exfil_rule_summary.csv", index=False)
    pd.set_option("display.width", 250)

    out("=== RULE MATCHES PER FILE ===")
    out(df[["file", "snaplen", "queries", "truncated", "exfil_init", "exfil_chunk",
            "exfil_total", "trunc_not_exfil", "max_chunk_idx"]].to_string(index=False))
    out()
    out("=== TOTALS BY GROUP ===")
    out(df.groupby("group")[["queries", "truncated", "exfil_total",
                             "trunc_not_exfil"]].sum().to_string())
    out()
    out("=== EXFIL WINDOW (UTC) AND OTHER QUERIES INSIDE/OUTSIDE IT ===")
    out(df[df["exfil_total"] > 0][["file", "exfil_first_utc", "exfil_last_utc",
                                   "other_q_inside_exfil_window",
                                   "other_q_outside_exfil_window"]].to_string(index=False))
    out()
    out("=== EXAMPLES: matching names, and top truncated names NOT matching ===")
    for rel, (oth, ex) in details.items():
        out(rel)
        out(f"  matching examples: {ex}")
        out(f"  truncated but not matching: {oth}")

    path = OUT_DIR / "phase1_exfil_rule_report.txt"
    path.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {path}")


if __name__ == "__main__":
    main()