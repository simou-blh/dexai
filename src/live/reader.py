"""DNS queries from an uploaded CSV, PCAP or PCAPNG file: time, source and name. Answers and payloads are never kept."""
import io
import ipaddress

import dpkt
import pandas as pd

from src.data.build_tu_events import normalise, tcp_messages
from src.data.inspect_pcap_failures import manual_question
from src.data.own_capture_log import COPY_S, ip_packet, packets

TIME, NAME, SOURCE = ("ts", "time", "timestamp"), ("name", "qname", "query"), ("src", "source", "host", "client")
MOST = 2_000_000                                 # queries


def clean(d):
    """Sorted events with usable names."""
    d = d.assign(name=pd.Series([normalise(str(n)) for n in d["name"]], index=d.index, dtype=object))
    d = d[d["name"].notna() & (d["name"] != "") & d["ts"].notna()]
    if len(d) > MOST:
        raise ValueError(f"more than {MOST:,} queries; please split the file")
    return d.sort_values("ts", kind="stable").reset_index(drop=True)[["ts", "src", "name"]]


def read_csv(source, host="this source"):
    """Columns: a time (seconds or a date), a name and, if present, the source host."""
    d = pd.read_csv(source, dtype=str, keep_default_na=False)
    low = {c.strip().lower(): c for c in d.columns}
    when, name, src = (next((low[c] for c in names if c in low), None) for names in (TIME, NAME, SOURCE))
    if when is None or name is None:
        raise ValueError("the CSV needs a time column (ts, time) and a name column (name, qname)")
    ts = pd.to_numeric(d[when], errors="coerce")
    if ts.isna().all() and len(d):
        ts = (pd.to_datetime(d[when], utc=True, errors="coerce") - pd.Timestamp(0, tz="UTC")).dt.total_seconds()
    return clean(pd.DataFrame({"ts": ts.astype(float), "src": d[src] if src else host, "name": d[name]}))


def frames(blob):
    if blob[:4] == b"\x0a\x0d\x0d\x0a":
        yield from packets(blob)
        return
    try:
        yield from dpkt.pcap.Reader(io.BytesIO(blob))
    except (ValueError, dpkt.Error) as e:
        raise ValueError("not a readable PCAP or PCAPNG file") from e


def read_pcap(blob):
    """Queries to port 53. The address of the sender is kept as the label of the host, for grouping only."""
    rows, last = [], {}
    for t, frame in frames(blob):
        ip = ip_packet(bytes(frame))
        if ip is None or ip.data.dport != 53:
            continue
        data = bytes(ip.data.data)
        for m in ([data] if isinstance(ip.data, dpkt.udp.UDP) else tcp_messages(data)):
            q = manual_question(m)
            if q is None or q[0] != 0 or not q[1]:
                continue
            key = (ip.src, ip.data.sport, m[:2], q[2])
            if key not in last or abs(t - last[key]) > COPY_S:
                rows.append((float(t), str(ipaddress.ip_address(ip.src)), q[2]))
                last[key] = t
    return clean(pd.DataFrame(rows, columns=["ts", "src", "name"]).astype({"ts": float}))


def read(name, blob):
    return read_csv(io.BytesIO(blob)) if name.lower().endswith(".csv") else read_pcap(blob)


def pseudonyms(src):
    """Source -> client-001, client-002 ... in order of first query."""
    return {s: f"client-{i:03d}" for i, s in enumerate(dict.fromkeys(src), 1)}
