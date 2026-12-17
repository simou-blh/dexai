"""Audit of UFU-Do53-EXF: how many data bytes do the dnscat2 queries carry?

dnscat2 documents an encrypted MSG packet as: 5-byte header, 6-byte signature,
2-byte nonce, then the encrypted body (2-byte seq, 2-byte ack, data). Overhead is
therefore 17 bytes; everything above it is data. The same arithmetic is applied
to queries and to the answers that echo a dnscat2 name. Nothing is decrypted.
Protocol: https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md

Run from the project root:  python -m src.data.inspect_ufu_payload
"""
import re
from collections import Counter

import dpkt
import pandas as pd

from src.data.inspect_pcap import get_ip, open_reader
from src.data.inspect_pcap_failures import manual_question
from src.data.inspect_quality import OUT_DIR, ROOT, load_config

OVERHEAD = 17
PREFIX = "dnscat."
HEX = re.compile(r"[0-9a-f]+")
TYPES = {0: "SYN", 1: "MSG", 2: "FIN", 3: "ENC", 255: "PING"}


def decode(name):
    """dnscat2 packet bytes of a 'dnscat.<hex>[.<hex>...]' name, or None."""
    low = name.lower()
    if not low.startswith(PREFIX):
        return None
    h = low[len(PREFIX):].replace(".", "")
    return bytes.fromhex(h) if len(h) % 2 == 0 and HEX.fullmatch(h) else None


def data_bytes(packet):
    return max(len(packet) - OVERHEAD, 0)


def answer_packets(payload):
    """dnscat2 packets in TXT, CNAME or MX answers."""
    for rr in dpkt.dns.DNS(payload).an:
        if rr.type == dpkt.dns.DNS_TXT:
            raw = b"".join(rr.text) if isinstance(rr.text[0], bytes) else "".join(rr.text).encode()
            txt = raw.decode("latin-1").lower()
            if len(txt) % 2 == 0 and HEX.fullmatch(txt):
                yield bytes.fromhex(txt)
        elif rr.type in (dpkt.dns.DNS_CNAME, dpkt.dns.DNS_MX):
            name = rr.cname if rr.type == dpkt.dns.DNS_CNAME else rr.mxname
            pkt = decode(name)
            if pkt is not None:
                yield pkt


def audit(path):
    st = Counter()
    with open(path, "rb") as f:
        reader, _ = open_reader(f)
        dlt = reader.datalink()
        for _, buf in reader:
            try:
                ip = get_ip(dlt, buf)
                if ip is None or not isinstance(ip.data, dpkt.udp.UDP):
                    continue
                udp, payload = ip.data, bytes(ip.data.data)
                mq = manual_question(payload)
                pkt = decode(mq[2]) if mq else None
                if pkt is None or len(pkt) < 5:
                    continue
                if mq[0] == 0 and udp.dport == 53:
                    st["q_" + TYPES.get(pkt[2], "other")] += 1
                    if pkt[2] == 1:
                        st["q_msg_with_data"] += len(pkt) > OVERHEAD
                        st["q_data_bytes"] += data_bytes(pkt)
                elif mq[0] == 1 and udp.sport == 53:
                    for a in answer_packets(payload):
                        if len(a) >= 5 and a[2] == 1:
                            st["r_MSG"] += 1
                            st["r_msg_with_data"] += len(a) > OVERHEAD
                            st["r_data_bytes"] += data_bytes(a)
            except Exception:
                st["unparsed"] += 1
    return st


def main():
    cfg = load_config()
    raw = ROOT / cfg["datasets"]["ufu_exf"]["raw_path"] / "Do53"
    rows = []
    for p in sorted(raw.glob("*Exfiltration*")):
        print(p.name, flush=True)
        rows.append({"file": p.name, **audit(p)})
    res = pd.DataFrame(rows).fillna(0).set_index("file").astype(int)
    res.loc["TOTAL"] = res.sum()
    res.to_csv(OUT_DIR / "ufu_payload_audit.csv")
    pd.set_option("display.width", 250)
    txt = ("=== UFU-Do53-EXF: dnscat2 PACKETS AND DATA BYTES (q = query, r = answer) ===\n"
           + res.T.to_string())
    print(txt)
    (OUT_DIR / "ufu_payload_audit.txt").write_text(txt, encoding="utf-8")


if __name__ == "__main__":
    main()
