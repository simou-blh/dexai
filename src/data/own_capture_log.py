"""Keep only the time and the name of DNS queries from one pktmon chunk (pcapng). Called by scripts/own_capture.ps1.

Writes two columns, ts and name, and nothing else: no address, no port, no query type,
no answer. Addresses and ports are read in memory only, to drop the copies of a packet
that pktmon reports at every network layer.

    python -I scripts/run_isolated.py src.data.own_capture_log append <pcapng> <folder> <start> <end>
    python -I scripts/run_isolated.py src.data.own_capture_log expect <pcapng> <name>
    python -I scripts/run_isolated.py src.data.own_capture_log status <folder>
"""
import csv
import struct
import sys
from pathlib import Path

import dpkt

from src.data.build_tu_events import tcp_messages
from src.data.inspect_pcap_failures import manual_question

COPY_S = 0.5                     # the same query (ports, DNS id, name) within this time is one packet
SNAP = b"\xaa\xaa\x03\x00\x00\x00"
NEEDED_HOURS = 48


def packets(blob):
    """(time in seconds, bytes) of every packet of a pcapng file, whatever the link type."""
    i, end, units = 0, "<", []
    while i + 12 <= len(blob):
        kind = blob[i:i + 4]
        if kind == b"\x0a\x0d\x0d\x0a":
            end, units = "<" if blob[i + 8:i + 12] == b"\x4d\x3c\x2b\x1a" else ">", []
        n = struct.unpack(end + "I", blob[i + 4:i + 8])[0]
        if n < 12 or i + n > len(blob):
            return                                               # a cut last block is ignored
        body, code = blob[i + 8:i + n - 4], struct.unpack(end + "I", kind)[0]
        if code == 1:
            unit, j = 1e-6, 8
            while j + 4 <= len(body):
                opt, size = struct.unpack(end + "HH", body[j:j + 4])
                if opt == 0:
                    break
                if opt == 9:
                    r = body[j + 4]
                    unit = 2.0 ** -(r & 127) if r & 128 else 10.0 ** -r
                j += 4 + (size + 3) // 4 * 4
            units.append(unit)
        elif code == 6:
            dev, hi, lo, cap, _ = struct.unpack(end + "IIIII", body[:20])
            yield ((hi << 32) | lo) * (units[dev] if dev < len(units) else 1e-6), body[20:20 + cap]
        i += n


def ip_packet(frame):
    """IP packet inside an Ethernet, Wi-Fi or raw frame, or None."""
    starts = []
    for skip in (12, 16):                                        # Ethernet, with or without a VLAN tag
        kind = frame[skip:skip + 2]
        if kind in (b"\x08\x00", b"\x86\xdd"):
            starts.append(skip + 2)
    at = frame.find(SNAP, 0, 80)                                 # 802.11 data frame
    if at >= 0:
        starts.append(at + 8)
    for s in (*starts, 0):
        v = frame[s] >> 4 if len(frame) > s else 0
        try:
            ip = dpkt.ip.IP(frame[s:]) if v == 4 else dpkt.ip6.IP6(frame[s:]) if v == 6 else None
        except (dpkt.Error, ValueError, IndexError):
            ip = None
        if ip is not None and isinstance(ip.data, (dpkt.udp.UDP, dpkt.tcp.TCP)):
            return ip
    return None


def queries(blob):
    """(time, name) of every DNS query to port 53, copies removed."""
    last, out = {}, []
    for t, frame in packets(blob):
        ip = ip_packet(frame)
        if ip is None or ip.data.dport != 53:
            continue
        data = bytes(ip.data.data)
        for m in ([data] if isinstance(ip.data, dpkt.udp.UDP) else tcp_messages(data)):
            q = manual_question(m)
            if q is None or q[0] != 0 or not q[1]:
                continue
            key = (ip.src, ip.data.sport, m[:2], q[2])
            if key not in last or abs(t - last[key]) > COPY_S:
                out.append((t, q[2]))
                last[key] = t
    return out


def append(pcap, folder, start, end):
    """Add the queries of one chunk to queries.csv and its time span to coverage.csv."""
    found, folder = queries(Path(pcap).read_bytes()), Path(folder)
    for name, head, rows in (("queries.csv", ("ts", "name"), [(f"{t:.6f}", n) for t, n in found]),
                             ("coverage.csv", ("start", "end", "queries"), [(start, end, len(found))])):
        new = not (folder / name).exists()
        with open(folder / name, "a", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerows(([head] if new else []) + rows)
    return len(found)


def recorded_hours(ts):
    """Hours, counted from the first query, that hold at least one query (same rule as the test)."""
    ts = sorted(ts)
    return len({int((t - ts[0]) // 3600) for t in ts}) if ts else 0


def status(folder):
    f = Path(folder) / "queries.csv"
    ts = []
    if f.exists():
        with open(f, newline="", encoding="utf-8") as h:
            ts = [float(r["ts"]) for r in csv.DictReader(h)]
    h = recorded_hours(ts)
    return f"{len(ts):,} queries logged, {h} of {NEEDED_HOURS + 1} hours with traffic" + \
        (" - enough, you can stop" if h > NEEDED_HOURS else "")


if __name__ == "__main__":
    command, args = sys.argv[1], sys.argv[2:]
    if command == "append":
        print(append(*args))
    elif command == "status":
        print(status(*args))
    elif command == "expect":
        raise SystemExit(0 if args[1].lower() in {n.lower() for _, n in queries(Path(args[0]).read_bytes())} else 1)
    else:
        raise SystemExit("unknown command")
