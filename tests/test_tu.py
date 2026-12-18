"""Tu et al. blind-test scripts on hand-made data (no download)."""
import numpy as np
import pandas as pd
import pytest

from src.data.build_tu_events import normalise, tunnel_mask
from src.data.download_tu import wanted
from src.data.inspect_exfil_rule import TRUNC
from src.experiments.blind_tu import load_windows, name_rows, window_rows


def _blob(path, sha):
    return {"type": "blob", "path": path, "sha": sha, "size": 1}


def test_identical_captures_are_kept_once():
    m = "datasets/base_malicious_dataset/"
    r = wanted([_blob("README.md", "0"), _blob(m + "dnscat2/a_down.pcapng", "1"), _blob(m + "dnscat2/a_up.pcapng", "1"),
                _blob("datasets/base_benign_dataset/ALEXA.pcap", "2"), _blob(m + "iodine/iodine_base32/x.pcapng", "3")])
    assert [(x["capture"], x["tool"]) for x in r] == [("ALEXA", "benign"), ("a_down", "dnscat2"), ("x", "iodine")]


def test_unexpected_folder_stops():
    with pytest.raises(SystemExit):
        wanted([_blob("datasets/general/x.pcap", "1")])


def test_names_are_normalised_as_in_training():
    assert normalise("DNSCAT.4Bae") == "4bae" and normalise("a.b.<ptr>") is None
    assert normalise("A.b.com" + TRUNC) == "a.b.com"


def test_tcp_queries_are_read_once():
    import io

    from collections import Counter

    import dpkt
    from src.data.build_tu_events import queries, tcp_messages
    from tests.test_korving import dns_query, pcap_bytes
    q = dns_query(b"a.example.attack")
    framed = len(q).to_bytes(2, "big") + q
    assert list(tcp_messages(framed * 2)) == [q, q] and list(tcp_messages(framed[:-1])) == []

    def seg(data, seq):
        t = dpkt.tcp.TCP(sport=4000, dport=53, seq=seq, data=data)
        ip = dpkt.ip.IP(src=b"\x0a\0\0\x01", dst=b"\x0a\0\0\x02", p=6, data=t)
        ip.len = 20 + len(t)
        return bytes(dpkt.ethernet.Ethernet(src=b"\0" * 6, dst=b"\0" * 6, type=0x0800, data=bytes(ip)))
    st = Counter()
    ev = list(queries(io.BytesIO(pcap_bytes([seg(b"", 1), seg(framed, 1), seg(framed, 1)])), st))
    assert [e[2] for e in ev] == ["a.example.attack"] and st["tcp_queries"] == 1


def test_only_the_client_side_of_the_tunnel_is_kept():
    names = ["www.bing.com", "a1.t.org", "a1.t.org", "a2.t.org", "a2.t.org", "a3.t.org", "a3.t.org"]
    mask, share, senders = tunnel_mask([0, 0, 1, 0, 1, 0, 1], names)       # source 1 forwards
    assert mask.tolist() == [False, True, False, True, False, True, False]
    assert share == pytest.approx(0.75) and senders == 2


def test_windows_names_and_missing_windows(tmp_path):
    pd.DataFrame({"ts": np.arange(6.0), "src": 0, "name": [f"a{i}.t.org" for i in range(6)], "qtype": 1}) \
        .to_parquet(tmp_path / "x.parquet")
    pd.DataFrame({"ts": [0.0], "src": 0, "name": ["b.t.org"], "qtype": 1}).to_parquet(tmp_path / "y.parquet")
    files = pd.DataFrame({"capture": ["x", "y"], "tool": ["det", "iodine"]})
    win, pairs, totals, names = load_windows(files, tmp_path)
    assert len(win) == 2 and len(names) == 7 and pairs["window"].nunique() == 2
    m = (win["key"] == "suffix").to_numpy()
    r = window_rows(win[m], totals, [True], {"seed": 42}).set_index("capture")
    assert r.loc["x", ["alerts", "eligible"]].tolist() == [1, 1] and r.loc["y", ["alerts", "eligible"]].tolist() == [0, 0]
    assert r["status"].to_dict() == {"x": "blind", "y": "seen tool"}
    n = pd.DataFrame(name_rows(names, np.full(7, 0.9), 0.95, 42))
    det = n[(n["level"] == "tool") & (n["group"] == "det") & (n["names_in"] == "all")].iloc[0]
    assert (det["n"], det["flagged"], det["review"]) == (6, 6, 6)


def test_summary_counts_missing_windows_and_pools_benign():
    from src.experiments.blind_tu_summary import benign_summary, tunnel_summary
    base = {"key": "suffix", "method": "two_layer", "seed": 42}
    t = tunnel_summary(pd.DataFrame([
        {**base, "capture": "a", "tool": "det", "status": "blind", "alerts": 1, "eligible": 4},
        {**base, "capture": "b", "tool": "ozymandns", "status": "blind", "alerts": 0, "eligible": 0}])).set_index("tool")
    assert t.loc["ALL blind", "share_alerted"] == 0.5 and t.loc["ALL blind", "recall_mean"] == 0.125
    assert t.loc["ozymandns", "without_window"] == 1
    b = benign_summary(pd.DataFrame([{**base, "capture": c, "alerts": a, "eligible": 100, "windows": 200, "client_hours": 2}
                                     for c, a in (("ALEXA", 9), ("daily_1", 1), ("daily_2", 2))])).set_index("capture")
    assert b.loc["campus, all", "fpr_mean"] == pytest.approx(0.04) and b.loc["daily (3)", "fpr_mean"] == pytest.approx(0.015)
