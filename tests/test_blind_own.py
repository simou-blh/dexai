"""Own-capture reader, scorer and script on made-up packets. No real capture is used."""
import shutil
import socket
import struct
import subprocess
from pathlib import Path

import dpkt
import numpy as np
import pandas as pd
import pytest

from src.data import own_capture_log as log
from src.experiments import blind_own as bo
from src.experiments.blind_own_summary import verdict

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "own_capture.ps1"


def ip(name, sport=5000, dport=53, qr=0, qid=7, tcp=False, v6=False):
    msg = bytes(dpkt.dns.DNS(id=qid, qr=qr, qd=[dpkt.dns.DNS.Q(name=name, type=1)]))
    if tcp:
        seg = dpkt.tcp.TCP(sport=sport, dport=dport, data=struct.pack("!H", len(msg)) + msg)
    else:
        seg = dpkt.udp.UDP(sport=sport, dport=dport, data=msg)
        seg.ulen = len(seg)
    if v6:
        return bytes(dpkt.ip6.IP6(src=b"\x01" * 16, dst=b"\x02" * 16, nxt=17, plen=len(seg), hlim=9, data=seg))
    p = dpkt.ip.IP(src=socket.inet_aton("10.0.0.2"), dst=socket.inet_aton("10.0.0.1"), p=6 if tcp else 17, data=seg)
    p.len = len(p)
    return bytes(p)


ETH = b"\x02" * 12 + b"\x08\x00"
WIFI = b"\x88\x01" + b"\x02" * 24 + log.SNAP + b"\x08\x00"


def pcapng(rows):
    """rows: (time, link type index 0 or 1, frame). Interface 1 counts nanoseconds."""
    def block(kind, body):
        body += b"\0" * (-len(body) % 4)
        return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", 1, 0, 0))
    out += block(1, struct.pack("<HHI", 105, 0, 0) + struct.pack("<HHB3x", 9, 1, 9) + struct.pack("<HH", 0, 0))
    for t, dev, f in rows:
        n = int(round(t * (1e9 if dev else 1e6)))
        out += block(6, struct.pack("<IIIII", dev, n >> 32, n & 0xFFFFFFFF, len(f), len(f)) + f)
    return out


def test_reader_keeps_queries_once_for_every_link_type():
    a = ip("WWW.Example.com")
    blob = pcapng([(100, 0, ETH + a), (100.0001, 1, WIFI + a), (100.0002, 0, a),                 # one query seen at three layers
                   (105, 1, WIFI + a),                                                           # sent again later
                   (106, 0, ETH + ip("answer.com", sport=53, dport=5000, qr=1)), (107, 0, ETH + ip("other.com", dport=5353)),
                   (108, 0, ETH + ip("tcp.com", tcp=True)), (109, 0, ETH[:12] + b"\x86\xdd" + ip("six.com", v6=True)), (110, 0, b"junk")])
    got = log.queries(blob)
    assert [n for _, n in got] == ["WWW.Example.com", "WWW.Example.com", "tcp.com", "six.com"]
    assert np.allclose([t for t, _ in got], [100, 105, 108, 109])
    assert log.queries(blob[:-9]) == got                                                         # cut file


def test_log_holds_times_and_names_only(tmp_path):
    f = tmp_path / "c.pcapng"
    f.write_bytes(pcapng([(100, 0, ETH + ip("a,b\"c.com")), (4000, 0, ETH + ip("d.com", qid=8))]))
    assert log.append(f, tmp_path, 90, 5000) == 2 and log.append(f, tmp_path, 5000, 6000) == 2
    d = pd.read_csv(tmp_path / "queries.csv")
    assert list(d) == ["ts", "name"] and d["name"].tolist() == ["a,b\"c.com", "d.com"] * 2
    assert "10.0.0" not in (tmp_path / "queries.csv").read_text() and len(pd.read_csv(tmp_path / "coverage.csv")) == 2
    assert "4 queries logged, 2 of 49" in log.status(tmp_path) and "0 queries" in log.status(tmp_path / "none")


def capture(path, hours):
    rng = np.random.default_rng(0)
    d = pd.DataFrame({"ts": np.concatenate([1e9 + h * 3600 + np.sort(rng.uniform(0, 3599, 120)) for h in hours])})
    d["name"] = [f"H{i}.site{i % 6}.com" for i in rng.integers(200, size=len(d))]
    d.loc[d.index[-1], "name"] = "last.com"
    d.to_csv(path, index=False)


def test_exactly_the_first_48_recorded_hours(tmp_path):
    f = tmp_path / "q.csv"
    capture(f, range(48))
    with pytest.raises(SystemExit, match="only 48"):
        bo.load(f)
    capture(f, [*range(30), *range(50, 80)])                                                     # the PC slept in between
    d = bo.load(f)
    f.write_text(f.read_text() + f.read_text().split("\n", 1)[1])                                  # everything logged twice
    assert bo.load(f).equals(d)
    h = ((d["ts"] - d["ts"].min()) // 3600).astype(int)
    assert h.nunique() == 48 and h.max() in (66, 67, 68) and "last.com" not in set(d["name"]) and d["name"].str.islower().all()


def test_scores_and_verdict(tmp_path):
    f = tmp_path / "q.csv"
    capture(f, range(50))
    d = bo.load(f)
    v5 = bo.score_v5({"v5": lambda x, level, names: np.arange(len(x)) < 2, "raw": lambda x, level, names: x["n_24"].to_numpy() >= 10**6}, d)
    assert v5["baseline_hours"].tolist() == [24, 24] and v5["hours"].tolist() == [24, 24] and v5["false_alarms"].tolist() == [2, 0]

    class Model:
        seed = 42

        def score_names(self, subs):
            return np.ones(len(subs))

        def alerts(self, key, layer, features, count):
            return {"and": np.arange(len(count)) < 1, "or": count > 0}

    burst = pd.concat([d, pd.DataFrame({"ts": d["ts"].min() + np.arange(30.0), "src": 0, "name": [f"x{i}.b.com" for i in range(30)]})])
    v3 = pd.DataFrame(bo.score_v3(Model(), *bo.v3_windows(burst.sort_values("ts"))))
    v = verdict(v3, v5).set_index("detector")
    assert v.loc["v3 and", "decides"] and v.loc["v5", "decides"] and v["decides"].sum() == 2
    assert v.loc["v5", "target_met"] == (2 / v5["units"][0] < 0.01) and pd.isna(v.loc["raw", "target_met"])
    assert "name" not in {*v3, *v5}


def test_capture_folder_is_ignored_and_script_parses():
    root = SCRIPT.parents[1]
    assert subprocess.run(["git", "check-ignore", "-q", "data/raw/own_capture/queries.csv"], cwd=root).returncode == 0
    text = SCRIPT.read_text(encoding="utf-8")
    assert text.isascii() and "Remove-Item $etl, $pcap" in text
    ps = shutil.which("powershell")
    if ps:
        c = "$e=$null;[void][Management.Automation.Language.Parser]::ParseFile($args[0],[ref]$null,[ref]$e);$e.Count"
        r = subprocess.run([ps, "-NoProfile", "-Command", f"& {{{c}}} '{SCRIPT}'"], capture_output=True, text=True)
        assert r.stdout.strip() == "0", r.stdout + r.stderr
