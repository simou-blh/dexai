"""Extra event data for the two-layer detector (docs/two_layer_plan.md).

  ufu <text>...  query type of every row of data/processed/ufu_events/<capture>.parquet
                 whose name contains one of the texts (no text: all captures), in the same
                 row order, as data/processed/ufu_qtypes/<capture>.parquet. Stops if the row
                 count or any timestamp differs from the event table.
  korving        data/processed/korving_events.parquet: ts, scenario, qname, qtype of the
                 tunnel queries sent by the tunnel client (its address is read from
                 .metadata). scenario = "<group>/<id>": four dnscat2 ids occur in both groups. Queries forwarded by the DNS server are left out.

Captures are streamed and never extracted. No model is used here. The input is
untrusted, so run it isolated, from the project root:
    python -I scripts/run_isolated.py src.data.build_tunnel_events korving
"""
import json
import sys
import tarfile
from array import array
from collections import Counter

import dpkt
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from src.data.build_korving_table import SRC, is_tunnel, parse_metadata, safe_members
from src.data.inspect_hosts import addrs
from src.data.inspect_pcap import get_ip, open_reader
from src.data.inspect_pcap_failures import manual_question
from src.data.inspect_quality import ROOT, load_config


def stream_queries(stream):
    """(ts, src, name, qtype) of every UDP/53 query; same rules as build_ufu_events."""
    reader, _ = open_reader(stream)
    dlt = reader.datalink()
    packets = iter(reader)
    while True:
        try:
            ts, buf = next(packets)
        except StopIteration:
            return
        except (dpkt.Error, ValueError):
            return
        try:
            ip = get_ip(dlt, buf)
            if ip is None or not isinstance(ip.data, dpkt.udp.UDP) or ip.data.dport != 53:
                continue
            mq = manual_question(bytes(ip.data.data))
            src, _ = addrs(ip)
        except Exception:
            continue
        if mq is None or mq[0] != 0:
            continue
        yield float(ts), src, mq[2], mq[3]


def client_address(metadata_text):
    """IPv4 address of the tunnel client in a Korving-F .metadata file."""
    line = next(x for x in metadata_text.splitlines() if x.startswith("scenario: "))
    found = [c["ipv4_address"] for c in json.loads(line[len("scenario: "):])["components"]
             if c["name"].lower().endswith("_client")]
    if len(found) != 1:
        raise ValueError(f"expected one tunnel client, found {found}")
    return found[0]


def ufu(texts, cfg):
    raw = ROOT / cfg["datasets"]["ufu_exf"]["raw_path"] / "Do53"
    proc = ROOT / cfg["paths"]["processed_dir"]
    (proc / "ufu_qtypes").mkdir(parents=True, exist_ok=True)
    files = [p for p in sorted(raw.rglob("*")) if p.suffix.lower() in (".pcap", ".pcapng", ".cap")
             and (not texts or any(t in p.stem for t in texts))]
    if not files:
        raise SystemExit(f"no UFU capture matches {texts}")
    for p in files:
        ts, qt = array("d"), array("H")
        with open(p, "rb") as f:
            for t, _, _, q in stream_queries(f):
                ts.append(t)
                qt.append(q or 0)              # 0 = not readable
        ref = pq.read_table(proc / "ufu_events" / f"{p.stem}.parquet", columns=["ts"])["ts"].to_numpy()
        if len(ts) != len(ref) or not np.array_equal(np.frombuffer(ts), ref):
            raise SystemExit(f"{p.name}: {len(ts)} rows do not match the event table ({len(ref)})")
        q = np.frombuffer(qt, dtype=np.uint16)
        pq.write_table(pa.table({"qtype": q}), proc / "ufu_qtypes" / f"{p.stem}.parquet")
        print(p.stem, len(q), "rows aligned; top types", Counter(q.tolist()).most_common(6), flush=True)


def korving(cfg):
    proc = ROOT / cfg["paths"]["processed_dir"]
    known = pd.read_parquet(proc / "korving_names.parquet", columns=["group", "scenario", "qname"]) \
        .groupby(["group", "scenario"]).size()
    parts = []
    for folder in sorted(d for g in SRC.iterdir() if g.is_dir() for d in g.iterdir()):
        text = (folder / ".metadata").read_text(encoding="utf-8")
        domain, client = parse_metadata(text)["domain"], client_address(text)
        rows = []
        with tarfile.open(folder / f"{folder.name}_full_dataset.tar.gz", "r:gz") as tar:
            for m in safe_members(tar):
                if m.name.endswith((".pcap", ".pcapng")):
                    rows += [(t, n, q or 0) for t, src, n, q in stream_queries(tar.extractfile(m))
                             if src == client and is_tunnel(n, domain)]
        d = pd.DataFrame(rows, columns=["ts", "qname", "qtype"])
        share = d["qname"].nunique() / known[(folder.parent.name, folder.name)]
        if share < 0.99:
            raise SystemExit(f"{folder.name}: client names cover only {share:.3f} of the scenario")
        d.insert(1, "scenario", f"{folder.parent.name}/{folder.name}")
        parts.append(d)
    out = pd.concat(parts, ignore_index=True)
    out.to_parquet(proc / "korving_events.parquet", index=False)
    print(f"korving: {len(parts)} scenarios, {len(out):,} client queries, "
          f"{out['qname'].nunique():,} distinct names", flush=True)


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args or args[0] not in ("ufu", "korving"):
        raise SystemExit("usage: build_tunnel_events ufu [text...] | korving")
    korving(load_config()) if args[0] == "korving" else ufu(args[1:], load_config())
