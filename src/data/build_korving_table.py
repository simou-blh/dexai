"""Korving-F name table for the blind test (docs/blind_test_protocol.md, step 4).

For each scenario folder under data/raw/korving_f/<group>/<id>/:
  - the .metadata gives tool, encoding, record type, compression, DNS server and
    the tunnel base domain (example.attack);
  - the archive is read as a stream (nothing is extracted to disk, no member
    is executed): every *.pcap member gives the DNS queries (UDP or TCP,
    destination port 53, QR = 0), decoded with the existing question decoder;
  - names under the base domain are tunnel names; all others are background,
    counted and dropped;
  - count check (protocol amendment A4): at least 99% of the distinct tunnel
    names written only with [A-Za-z0-9._+-] must also appear in the server's
    query log text inside the archive; otherwise the build stops.
Output: data/processed/korving_names.parquet (one row per distinct tunnel name
and scenario; git-ignored) and results/tables/blind_korving_counts.csv.
No model is used here.

Run from the project root (untrusted input: launch with -I, see the protocol):
    python -m src.data.build_korving_table
"""
import json
import re
import tarfile
from collections import Counter

import dpkt
import pandas as pd

from src.data.inspect_exfil_rule import TRUNC
from src.data.inspect_pcap import get_ip, open_reader
from src.data.inspect_pcap_failures import manual_question
from src.data.inspect_quality import OUT_DIR, ROOT, load_config

SRC = ROOT / "data" / "raw" / "korving_f"
SERVERS = ("BIND9", "COREDNS", "DNSMASQ", "POWERDNS")
TOOLS = (("iodine", "iodine"), ("dns2tcp", "dns2tcp"), ("dnscat", "dnscat2"))
PLAIN = re.compile(r"^[A-Za-z0-9._+\-]+$")
TOKEN = re.compile(rb"[A-Za-z0-9._+\-]+")
LOG_MIN_SHARE = 0.99


def parse_metadata(text):
    """Scenario description from a .metadata file."""
    fields = {}
    for line in text.splitlines():
        if ": " in line:
            k, v = line.split(": ", 1)
            fields[k] = v
    var = json.loads(fields.get("variables", "{}") or "{}")
    comps = [c["name"] for c in json.loads(fields["scenario"])["components"]]
    tool = next((label for key, label in TOOLS if any(key in c.lower() for c in comps)), None)
    server = next((c.upper() for c in comps if c.upper() in SERVERS), None)
    domains = set(re.findall(r"[a-z0-9-]+\.attack", text))
    if tool is None or server is None or len(domains) != 1:
        raise ValueError(f"cannot read tool/server/domain: {comps} {domains}")
    if tool == "iodine":
        encoding = var["encoding"]
    else:
        encoding = tool                      # dns2tcp and dnscat2 have no encoding option
    comp = var.get("compression")
    return {"tool": tool, "encoding": encoding, "record_type": var.get("record_type", "-"),
            "compression": "-" if comp is None else ("compressed" if comp else "none"),
            "server": server, "domain": domains.pop()}


def dns_payloads(stream):
    """Yield (transport, payload) of packets sent TO port 53."""
    reader, _ = open_reader(stream)
    dlt = reader.datalink()
    packets = iter(reader)
    while True:
        try:
            _, buf = next(packets)
        except StopIteration:
            return
        except (dpkt.Error, ValueError):
            yield "capture_ends_early", b""
            return
        try:
            if dlt == 276:
                ip = dpkt.sll2.SLL2(buf).data
                ip = ip if isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)) else None
            else:
                ip = get_ip(dlt, buf)
        except Exception:
            yield "unparsed", b""
            continue
        if ip is None:
            continue
        seg = ip.data
        if isinstance(seg, dpkt.udp.UDP) and seg.dport == 53:
            yield "udp", bytes(seg.data)
        elif isinstance(seg, dpkt.tcp.TCP) and seg.dport == 53 and len(seg.data) > 2:
            yield "tcp", bytes(seg.data)[2:]          # 2-byte length prefix


def query_names(stream, st):
    """Counter of query names (QR = 0) in one capture stream; st collects counts."""
    names = Counter()
    for kind, payload in dns_payloads(stream):
        if kind in ("capture_ends_early", "unparsed"):
            st[kind] += 1
            continue
        mq = manual_question(payload)
        if mq is None:
            st["undecoded"] += 1
            continue
        if mq[0] != 0:
            continue
        name = mq[2]
        if name.endswith(".<ptr>"):
            st["pointer_names"] += 1
            continue
        if name.endswith(TRUNC):
            st["truncated"] += 1
            name = name[:-len(TRUNC)]
        st[f"{kind}_queries"] += 1
        names[name] += 1
    return names


def is_tunnel(name, domain):
    low = name.lower().rstrip(".")
    return low == domain or low.endswith("." + domain)


def log_names(stream, domain):
    """Lower-case names under `domain` found anywhere in a log stream."""
    out, d = set(), domain.encode()
    for line in stream:
        if d not in line.lower():
            continue
        for tok in TOKEN.findall(line):
            t = tok.lower().rstrip(b".")
            if t == d or t.endswith(b"." + d):
                out.add(t.decode("latin-1"))
    return out


def safe_members(tar):
    """Regular files only; links, devices and absolute or parent paths are skipped."""
    for m in tar:
        if m.isfile() and not m.name.startswith(("/", "\\")) and ".." not in m.name.replace("\\", "/").split("/"):
            yield m


def read_scenario(folder):
    """Names, counts and log check of one scenario folder."""
    meta = parse_metadata((folder / ".metadata").read_text(encoding="utf-8"))
    archive = folder / f"{folder.name}_full_dataset.tar.gz"
    st, names, logged = Counter(), Counter(), set()
    n_pcaps = n_logs = 0
    with tarfile.open(archive, "r:gz") as tar:
        for m in safe_members(tar):
            base = m.name.replace("\\", "/").rsplit("/", 1)[-1]
            f = tar.extractfile(m)
            if base.endswith((".pcap", ".pcapng")):
                n_pcaps += 1
                names.update(query_names(f, st))
            elif base.endswith(".cast"):
                continue
            else:
                n_logs += 1
                logged |= log_names(f, meta["domain"])
    tunnel = [n for n in names if is_tunnel(n, meta["domain"])]
    plain = {n.lower().rstrip(".") for n in tunnel if PLAIN.match(n)}
    share = len(plain & logged) / len(plain) if plain else float("nan")
    counts = {"scenario": folder.name, "group": folder.parent.name, **meta,
              "pcaps": n_pcaps, "log_files": n_logs,
              "tunnel_queries": sum(names[n] for n in tunnel),
              "tunnel_names": len(tunnel),
              "background_names": len(names) - len(tunnel),
              "background_queries": sum(c for n, c in names.items() if not is_tunnel(n, meta["domain"])),
              "nonprintable_share": (sum(not n.isascii() or not n.isprintable() for n in tunnel) / len(tunnel))
              if tunnel else float("nan"),
              "plain_names": len(plain), "plain_in_log_share": share, **st}
    return meta, sorted(tunnel), counts


def check_ok(c):
    return c["pcaps"] > 0 and c["tunnel_names"] > 0 and (
        c["plain_names"] == 0 or c["plain_in_log_share"] >= LOG_MIN_SHARE)


def main():
    cfg = load_config()
    folders = sorted(p for g in ("dns_tunnel_c2", "dns_tunnel_file_transfer")
                     for p in (SRC / g).iterdir() if p.is_dir())
    if not folders:
        raise SystemExit(f"no scenario folders in {SRC}: run python -m src.data.download_korving")
    parts, rows = [], []
    for i, folder in enumerate(folders, 1):
        meta, tunnel, counts = read_scenario(folder)
        rows.append(counts)
        parts.append(pd.DataFrame({"scenario": folder.name, "group": folder.parent.name,
                                   **{k: meta[k] for k in ("tool", "encoding", "record_type",
                                                           "compression", "server")},
                                   "qname": tunnel}))
        print(f"{i}/{len(folders)} {folder.name} {meta['tool']} {meta['encoding']} {meta['server']}: "
              f"{counts['tunnel_names']:,} tunnel names, log share {counts['plain_in_log_share']:.4f}",
              flush=True)
    counts = pd.DataFrame(rows).fillna({"udp_queries": 0, "tcp_queries": 0})
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    counts.to_csv(OUT_DIR / "blind_korving_counts.csv", index=False)
    bad = counts[~counts.apply(check_ok, axis=1)]
    if len(bad):
        print(bad[["scenario", "tool", "server", "pcaps", "tunnel_names", "plain_names",
                   "plain_in_log_share"]].to_string(index=False))
        raise SystemExit(f"count check failed for {len(bad)} scenario(s): nothing saved for scoring")
    out = ROOT / cfg["paths"]["processed_dir"] / "korving_names.parquet"
    pd.concat(parts, ignore_index=True).to_parquet(out, index=False)
    print(f"Saved {out} and blind_korving_counts.csv")


if __name__ == "__main__":
    main()
