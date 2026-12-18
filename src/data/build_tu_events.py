"""DNS query events of the Tu et al. captures, one capture at a time.

Keeps UDP and TCP queries to port 53 (QR = 0; TCP since protocol amendment C1);
every other packet is skipped. Output:
data/processed/tu_events/<capture>.parquet (git-ignored) with ts, src (number, not
the address), name, qtype, and results/tables/blind_tu_counts.csv with counts only
(no name, no address). In a tunnel capture only the tunnel is kept:
  - suffix group (rule of src.tunnel.windows) with the most distinct names;
  - client = the earliest sender among the addresses that sent at least half of
    those names (so that queries forwarded by a resolver are not counted twice).
No model is used here. The input is untrusted, run it isolated:
    python -I scripts/run_isolated.py src.data.build_tu_events
"""
import gc
from collections import Counter

import dpkt
import numpy as np
import pandas as pd

from src.data.download_tu import DEST
from src.data.inspect_exfil_rule import TRUNC
from src.data.inspect_hosts import addrs
from src.data.inspect_pcap import get_ip, open_reader
from src.data.inspect_pcap_failures import manual_question
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.tunnel.windows import split_name, strip_dnscat


def tcp_messages(data):
    """DNS messages of one TCP segment (2-byte length before each); a partial message is dropped."""
    while len(data) > 2:
        n = int.from_bytes(data[:2], "big")
        if n == 0 or len(data) < 2 + n:
            return
        yield data[2:2 + n]
        data = data[2 + n:]


def queries(stream, st):
    """(ts, src, name, qtype) of every query to port 53; st collects packet counts."""
    reader, _ = open_reader(stream)
    dlt, last_seq, packets = reader.datalink(), {}, iter(reader)
    while True:
        try:
            ts, buf = next(packets)
        except StopIteration:
            return
        except (dpkt.Error, ValueError):
            st["ends_early"] += 1
            return
        try:
            ip = get_ip(dlt, buf)
            seg = ip.data if ip is not None else None
            if not isinstance(seg, (dpkt.udp.UDP, dpkt.tcp.TCP)) or seg.dport != 53:
                continue
            src = addrs(ip)[0]
            if isinstance(seg, dpkt.udp.UDP):
                kind, messages = "udp", [bytes(seg.data)]
            else:
                if not seg.data or last_seq.get((src, seg.sport)) == seg.seq:
                    continue                                   # no data, or the same segment sent again
                last_seq[(src, seg.sport)] = seg.seq
                kind, messages = "tcp", list(tcp_messages(bytes(seg.data)))
                st["tcp_partial"] += not messages
            found = [manual_question(m) for m in messages]
        except Exception:
            st["unparsed"] += 1
            continue
        for q in found:
            if q is not None and q[0] == 0:
                st[f"{kind}_queries"] += 1
                yield float(ts), src, q[2], q[3]


def normalise(name):
    """Lower case, no truncation marker, no literal dnscat. (as in training); None for a pointer name."""
    if name.endswith(".<ptr>"):
        return None
    if name.endswith(TRUNC):
        name = name[:-len(TRUNC)]
    return strip_dnscat(name.lower().rstrip("."))


def tunnel_mask(src, names):
    """Rows of the tunnel, share of distinct names in its suffix group, number of senders of that group."""
    names = np.asarray(names, dtype=object)
    codes, uniq = pd.factorize(names)
    sfx = np.array([split_name(q)[1] for q in uniq], dtype=object)
    top = pd.Series(sfx).value_counts().sort_index(kind="stable").sort_values(ascending=False, kind="stable").index[0]
    in_top = (sfx == top)[codes]
    d = pd.DataFrame({"src": np.asarray(src)[in_top], "c": codes[in_top]})
    n = d.groupby("src")["c"].nunique()
    big = n[n >= 0.5 * d["c"].nunique()].index
    pool = d[d["src"].isin(big)] if len(big) else d
    client = pool["src"].iloc[0]                         # rows are in capture order
    return in_top & (np.asarray(src) == client), float((sfx == top).mean()), len(n)


def main():
    files = pd.read_csv(OUT_DIR / "blind_tu_files.csv")
    out = ROOT / load_config()["paths"]["processed_dir"] / "tu_events"
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for r in files.itertuples():
        ts, src, names, qt, codes, seen = [], [], [], [], {}, {}
        pointer, truncated, st = 0, 0, Counter()
        with open(DEST / r.path.split("/")[-1], "rb") as f:
            for t, s, q, k in queries(f, st):
                n = normalise(q)
                truncated += q.endswith(TRUNC)
                if n is None:
                    pointer += 1
                    continue
                ts.append(t)
                src.append(codes.setdefault(s, len(codes)))
                names.append(seen.setdefault(n, n))
                qt.append(k or 0)
        if not ts:
            raise SystemExit(f"{r.capture}: no DNS query found (link type or layout not handled); stop")
        order = np.argsort(np.array(ts), kind="stable")
        d = pd.DataFrame({"ts": np.array(ts)[order], "src": np.array(src, dtype="int32")[order],
                          "name": np.array(names, dtype=object)[order], "qtype": np.array(qt, dtype="int32")[order]})
        c = {"capture": r.capture, "tool": r.tool, "queries": len(d), "sources": len(codes), "pointer_names": pointer,
             "truncated_names": truncated,
             **{k: st[k] for k in ("udp_queries", "tcp_queries", "tcp_partial", "unparsed", "ends_early")},
             "distinct_names": d["name"].nunique(),
             "duration_s": float(d["ts"].iloc[-1] - d["ts"].iloc[0])}
        if r.tool != "benign":
            mask, c["tunnel_name_share"], c["tunnel_senders"] = tunnel_mask(d["src"].to_numpy(), d["name"].to_numpy())
            d = d[mask].reset_index(drop=True)
        c["kept_queries"], c["kept_names"] = len(d), d["name"].nunique()
        d.to_parquet(out / f"{r.capture}.parquet", index=False)
        rows.append(c)
        print(f"{len(rows)}/{len(files)} {r.capture}: {c['kept_queries']:,} of {c['queries']:,} queries", flush=True)
        del d, ts, src, names, qt, seen
        gc.collect()
    pd.DataFrame(rows).to_csv(OUT_DIR / "blind_tu_counts.csv", index=False)


if __name__ == "__main__":
    main()
