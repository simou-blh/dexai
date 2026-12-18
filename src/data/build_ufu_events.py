"""Build the UFU-Do53-EXF event table: one row per DNS query, with time and addresses.

Same packets, parser and query rule as build_ufu_table (UDP/53 queries, no
responses), but without aggregation, so that queries can be grouped by source
and time window. Memory-safe: one capture at a time, rows streamed to Parquet in
chunks of CHUNK rows, one output file per capture.

Label per event: 1 if the capture is an exfiltration scenario AND the name starts
with "dnscat." (a dnscat2 packet); background lookups inside the exfiltration
captures (e.g. ubuntu.com) are 0, as in cross_dataset.load_ufu.

Time and addresses are grouping keys only, never model features.

Input : data/raw/UFU-EXF/Do53/*.pcapng           (never modified)
Output: data/processed/ufu_events/<capture>.parquet  (git-ignored)
        results/tables/ufu_events_report.txt
Columns: ts, src_ip, dst_ip, qname, label, source_file

The script stops (and keeps no output for that capture) if the number of queries
in a capture differs from results/tables/ufu_query_table_summary.csv.

Run from the project root:  python -m src.data.build_ufu_events
"""
import sys

import dpkt
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from src.data.build_ufu_table import label_from_name
from src.data.inspect_exfil_rule import TRUNC
from src.data.inspect_hosts import addrs
from src.data.inspect_pcap import get_ip, open_reader
from src.data.inspect_pcap_failures import manual_question
from src.data.inspect_quality import OUT_DIR, ROOT, load_config

PREFIX = "dnscat."
CHUNK = 500_000
SCHEMA = pa.schema([("ts", pa.float64()), ("src_ip", pa.string()), ("dst_ip", pa.string()),
                    ("qname", pa.string()), ("label", pa.int8()), ("source_file", pa.string())])


def event_label(capture_label, name):
    return int(capture_label == 1 and name.lower().startswith(PREFIX))


def stream_events(path, capture_label):
    """Yield (ts, src, dst, qname, label) for every UDP/53 query of one capture."""
    with open(path, "rb") as f:
        reader, _ = open_reader(f)
        dlt = reader.datalink()
        packets = iter(reader)
        while True:
            try:
                ts, buf = next(packets)
            except StopIteration:
                return
            except (dpkt.Error, ValueError):
                return  # capture ends early; build_ufu_table counts this case
            try:
                ip = get_ip(dlt, buf)
                if ip is None or not isinstance(ip.data, dpkt.udp.UDP) or ip.data.dport != 53:
                    continue
                mq = manual_question(bytes(ip.data.data))
                src, dst = addrs(ip)
            except Exception:
                continue
            if mq is None or mq[0] != 0:
                continue
            name = mq[2]
            if name.endswith(TRUNC):
                name = name[:-len(TRUNC)]
            yield float(ts), src, dst, name, event_label(capture_label, name)


def write_capture(path, rel, out_path):
    lab = label_from_name(path.name)
    tmp = out_path.with_suffix(".part")
    n, pos, buf = 0, 0, []
    t0 = t1 = None
    srcs, dsts = set(), set()
    with pq.ParquetWriter(tmp, SCHEMA) as w:
        def flush():
            cols = list(zip(*buf))
            w.write_table(pa.table({"ts": cols[0], "src_ip": cols[1], "dst_ip": cols[2],
                                    "qname": cols[3], "label": pa.array(cols[4], pa.int8()),
                                    "source_file": [rel] * len(buf)}, schema=SCHEMA))
            buf.clear()
        for ev in stream_events(path, lab):
            buf.append(ev)
            n += 1
            pos += ev[4]
            t0 = ev[0] if t0 is None else min(t0, ev[0])
            t1 = ev[0] if t1 is None else max(t1, ev[0])
            srcs.add(ev[1])
            dsts.add(ev[2])
            if len(buf) >= CHUNK:
                flush()
                print(f"  {rel}: {n:,} events", flush=True)
        if buf:
            flush()
    return tmp, {"file": rel, "capture_label": lab, "events": n, "label_1": pos,
                 "label_0": n - pos, "sources": len(srcs), "destinations": len(dsts),
                 "minutes": round((t1 - t0) / 60, 1) if n else 0.0}


def main():
    cfg = load_config()
    raw = ROOT / cfg["datasets"]["ufu_exf"]["raw_path"] / "Do53"
    out_dir = ROOT / cfg["paths"]["processed_dir"] / "ufu_events"
    out_dir.mkdir(parents=True, exist_ok=True)
    ref = pd.read_csv(OUT_DIR / "ufu_query_table_summary.csv").set_index("file")["queries"]
    files = sorted(p for p in raw.rglob("*") if p.suffix.lower() in (".pcap", ".pcapng", ".cap"))
    if not files:
        raise SystemExit(f"no captures found under {raw}")

    rows, problems = [], []
    for i, p in enumerate(files, 1):
        rel = str(p.relative_to(raw))
        print(f"[{i}/{len(files)}] {rel}", flush=True)
        final = out_dir / (p.stem + ".parquet")
        tmp, st = write_capture(p, rel, final)
        expected = int(ref.get(rel, -1))
        st["expected_queries"] = expected
        if st["events"] != expected:
            tmp.unlink(missing_ok=True)
            problems.append(f"{rel}: {st['events']} events, expected {expected}")
        else:
            tmp.replace(final)
        rows.append(st)
        print(f"  {st}", flush=True)

    summ = pd.DataFrame(rows)
    lines = ["UFU-Do53-EXF event table (one row per UDP/53 query). Time and addresses are",
             "grouping keys only. label 1 = dnscat2 query in an exfiltration capture.", "",
             summ.to_string(index=False), "",
             f"total events: {summ['events'].sum():,}   label 1: {summ['label_1'].sum():,}"]
    if problems:
        lines += ["", "STOP: " + "; ".join(problems) + ". Those captures were not saved."]
    txt = "\n".join(lines)
    print(txt)
    (OUT_DIR / "ufu_events_report.txt").write_text(txt, encoding="utf-8")
    if problems:
        sys.exit(1)


if __name__ == "__main__":
    main()
