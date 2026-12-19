"""GraphTunnel blind-test code on made-up captures (nothing from the dataset)."""
import socket

import dpkt
import numpy as np
import pandas as pd
import pytest

from src.data import build_graphtunnel_events as be
from src.data.download_graphtunnel import wanted
from src.experiments import blind_graphtunnel as bg
from src.experiments import blind_graphtunnel_summary as bs
from src.v5 import core


def test_files_are_grouped_and_parts_not_counted_twice():
    tree = [{"type": "blob", "path": p, "size": 1, "sha": p} for p in (
        "README.md", "normal/normal/normal_0.pcap", "normal/normal/normal_1.pcap", "wildcard/w_0.pcap", "tunnel/dnspot.pcap",
        "tunnel/dnspot/dnspot_0.pcap", "tunnel/dns2tcp-key/a_0.pcap", "tunnel/dns2tcp-key/a_1.pcap", "unkownTunnel/cobalstrike.pcap",
        "crossEndPoint/AndIodine-MX.pcap", "tunnel/iodine-a.pcap")]
    g = pd.DataFrame(wanted(tree)).groupby("group").agg(n=("path", "size"), tool=("tool", "first"))
    assert g["n"].to_dict() == {"normal": 2, "wildcard": 1, "tunnel/dnspot": 1, "tunnel/dns2tcp-key": 2, "unkownTunnel/cobalstrike": 1,
                                "crossEndPoint/AndIodine-MX": 1, "tunnel/iodine-a": 1}
    assert g.loc["crossEndPoint/AndIodine-MX", "tool"] == "AndIodine" and g.loc["tunnel/iodine-a", "tool"] == "iodine"
    with pytest.raises(SystemExit, match="unknown tool"):
        wanted([{"type": "blob", "path": "tunnel/other.pcap", "size": 1, "sha": "x"}])


def packet(src, name):
    q = dpkt.dns.DNS(id=1, qd=[dpkt.dns.DNS.Q(name=name, type=1)])
    udp = dpkt.udp.UDP(sport=5000, dport=53, data=bytes(q))
    udp.ulen = len(udp)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton("10.0.0.9"), p=17, data=udp)
    ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(data=ip))


def test_reader_joins_files_in_time_order(tmp_path):
    for k, (t0, who) in enumerate(((100.0, "10.0.0.2"), (10.0, "10.0.0.1"))):
        with open(tmp_path / f"{k}.pcap", "wb") as f:
            w = dpkt.pcap.Writer(f)
            for i in range(3):
                w.writepkt(packet(who, f"N{i}.Example.com"), t0 + i)
    d, st = be.read_group([tmp_path / "0.pcap", tmp_path / "1.pcap"])
    assert d["ts"].tolist() == [10, 11, 12, 100, 101, 102] and d["src"].tolist() == [1, 1, 1, 0, 0, 0]
    assert d["name"][0] == "n0.example.com" and st["udp_queries"] == 6


def fake_events(rng):
    n, h = 4000, 14 * 3600
    crawl = pd.DataFrame({"ts": np.sort(rng.uniform(0, h, n)), "src": 0, "name": [f"w{i}.site{i % 50}.com" for i in rng.integers(300, size=n)]})
    wild = pd.DataFrame({"ts": np.sort(rng.uniform(0, 3600, 900)), "src": 0, "name": [f"u{i}.wild.com" for i in range(900)]})
    tun = pd.DataFrame({"ts": np.arange(400.0), "src": 0, "name": [f"{i:x}zz.t.com" for i in range(400)]})
    return {"normal": crawl, "wildcard": wild, "tunnel/dnspot": tun, "tunnel/iodine-a": tun.iloc[:15]}


def test_scoring_and_verdict():
    events, tools = fake_events(np.random.default_rng(0)), {"tunnel/dnspot": "dnspot", "tunnel/iodine-a": "iodine"}
    _, level, info = bg.units_of_benign(events["normal"], events["wildcard"])
    assert info["baseline_hours"] == 7 and level[2] >= 20

    def rule(x, level, names=None):
        return x["n_24"].to_numpy() >= level[2]

    t, w, b = bg.score_v5({"v5": rule}, events, tools)
    r = t[t["version"] == "recorded"].set_index("group")["alerted"]
    assert r.to_dict() == {"tunnel/dnspot": 1, "tunnel/iodine-a": 0} and len(t) == 6
    assert "shared_domain" not in set(w["style"]) and b.set_index("group").loc["wildcard", "false_alarms"] == 1
    v = bs.verdict_v5(t, w, b).iloc[0]
    assert v["recorded"] == 0.5 and v["recorded_new_tools"] == 1 and v["words_1_per_min_24h"] == 1 and not v["target_met"]


def test_v3_scoring_and_verdict():
    events = fake_events(np.random.default_rng(1))
    events["normal"] = events["normal"].assign(ts=lambda d: d["ts"] / 60)
    tools = {"tunnel/dnspot": "dnspot", "tunnel/iodine-a": "iodine", "tunnel/none": "tuns"}
    win, pairs = bg.v3_windows(events)
    ids, subs = pd.factorize(pairs["sub"])

    class Model:
        seed = 42

        def score_names(self, subs, static):
            return np.array([float("zz" in s) for s in subs])

        def alerts(self, key, layer, features, count):
            assert features.shape == (len(win), 3)
            return {"and": layer > 0.5}

    T, B = bg.score_v3(Model(), win, pairs, ids, list(subs), None, tools)
    x = pd.DataFrame(T).set_index("group")
    assert x["alerted"].gt(0).to_dict() == {"tunnel/dnspot": True, "tunnel/iodine-a": True, "tunnel/none": False}
    s = bs.verdict_v3(pd.DataFrame(T), pd.DataFrame(B)).iloc[0]
    assert s["tunnels_mean"] == pytest.approx(2 / 3) and s["fpr_normal"] == 0 and not s["target_met"]


def test_levels_have_three_windows():
    assert len(core.COUNTS) == 3
