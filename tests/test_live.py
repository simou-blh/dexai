"""Live Monitor on made-up files. No capture is started and the folder of the own capture is never opened."""
import ast
import json
import shutil
import struct
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import dpkt
import numpy as np
import pandas as pd
import pytest

from src.live import collect, engine, log, reader, watch
from src.tunnel.windows import build_windows
from src.v6.core import RULES
from tests.test_blind_own import ETH, ip, pcapng
from tests.test_response_guard import violations

ROOT = Path(__file__).resolve().parents[1]
RULE = next(r for r in RULES if r["stats"] == ("rare_5",) and (r["m"], r["k"], r["n"]) == (1, 4, 6))


class Seed:
    """Stand-in for one seed of v3: flags windows with at least `least` different names."""

    def __init__(self, least):
        self.least, self.features, self.volume, self.cal = least, ["ci_entropy"], {"suffix": self}, {"suffix": self}
        self.model = self

    name = volume_ = staticmethod(lambda x: np.clip(np.asarray(x, float), 0, 1))

    def score_names(self, subs, static=None):
        return np.full(len(subs), .9)

    def predict_proba(self, F):
        return np.tile([.1, .9], (len(F), 1))

    def alerts(self, key, layer, features, count):
        return {"and": count >= self.least}


@pytest.fixture
def det(monkeypatch):
    seeds = [Seed(n) for n in (10, 10, 10, 20, 20)]
    for s in seeds:
        s.cal = {"suffix": type("Cal", (), {"name": staticmethod(Seed.name), "volume": staticmethod(Seed.name)})}

    def shap(model, subs, static, pairs, win, hit):
        return pd.DataFrame({"ci_entropy": 1.5}, index=hit), pd.DataFrame({"log_unique": 2.0, "log_rate": -1.0}, index=hit)
    monkeypatch.setattr(engine, "shap_of", shap)
    return {"v3": seeds, "rule": RULE, "whitelist": frozenset({"white.com"})}


def classic(frames):
    """A little-endian PCAP file."""
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    return out + b"".join(struct.pack("<IIII", int(t), int(t % 1 * 1e6), len(f), len(f)) + f for t, f in frames)


def test_csv_with_several_headers():
    d = reader.read("a.csv", b"Time,QName,client\n2026-01-01 00:00:10,WWW.A.com.,pc1\n2026-01-01 00:00:05,b.com,pc2\nbad,c.com,pc2\n")
    assert d["name"].tolist() == ["b.com", "www.a.com"] and d["src"].tolist() == ["pc2", "pc1"] and d["ts"].iloc[1] - d["ts"].iloc[0] == 5
    assert set(reader.read("a.csv", b"ts,name\n1.5,a.com\n")["src"]) == {"this source"}
    assert reader.read("a.csv", b"ts,name\n").empty
    with pytest.raises(ValueError, match="time column"):
        reader.read("a.csv", b"x,y\n1,2\n")


def test_pcap_and_pcapng_give_the_same_queries():
    rows = [(100.0, ETH + ip("a.com")), (100.1, ETH + ip("a.com")), (101.0, ETH + ip("b.com", qid=8, tcp=True)), (102.0, ETH + ip("c.com", sport=53, dport=999, qr=1))]
    a, b = reader.read("x.pcap", classic(rows)), reader.read("x.pcapng", pcapng([(t, 0, f) for t, f in rows]))
    assert a["name"].tolist() == b["name"].tolist() == ["a.com", "b.com"] and set(a["src"]) == {"10.0.0.2"} and list(a) == ["ts", "src", "name"]
    assert reader.read("x.pcap", classic([])).empty
    with pytest.raises(ValueError, match="readable"):
        reader.read("x.pcap", b"not a capture at all, really not")
    assert reader.pseudonyms(["9.9.9.9", "1.1.1.1", "9.9.9.9"]) == {"9.9.9.9": "client-001", "1.1.1.1": "client-002"}


def test_log_rotates_and_holds_times_and_names_only(tmp_path):
    d, t = log.folder("pc", tmp_path), datetime(2026, 1, 1, tzinfo=timezone.utc)
    for i in range(6):
        log.append([(i, f"n{i}.com")] * 5, d, t + timedelta(seconds=i), max_bytes=60, max_files=3)
    f = log.files(d)
    assert len(f) == 3 and f[0].read_text().splitlines()[0] == "ts,name"
    assert log.read(d)["name"].tolist() == ["n3.com", "n4.com", "n5.com"] and log.labels(tmp_path) == ["pc"]
    for bad in ("../x", "A b", ""):
        with pytest.raises(ValueError):
            log.folder(bad, tmp_path)
    c = tmp_path / "c.pcap"
    c.write_bytes(classic([(100.0, ETH + ip("a.com"))]))
    assert collect.add(c, "server", tmp_path) == 1 and "10.0.0" not in log.files(tmp_path / "server")[0].read_text()


def traffic(hours, seed=0):
    """Two clients with ordinary repeated names, one query every 30 seconds each."""
    rng, n = np.random.default_rng(seed), hours * 120
    return pd.DataFrame({"ts": np.r_[np.arange(n) * 30.0, np.arange(n) * 30.0 + 7], "src": ["pc1"] * n + ["pc2"] * n,
                         "name": [f"h{i}.site{i % 3}.com" for i in rng.integers(12, size=2 * n)]})


def test_engine_decides_per_host_and_domain(det):
    ev = traffic(30)
    fast = pd.DataFrame({"ts": 20 * 3600 + np.arange(40.0), "src": "pc1", "name": [f"x{i}.fast.com" for i in range(40)]})
    some = pd.DataFrame({"ts": 21 * 3600 + np.arange(12.0), "src": "pc2", "name": [f"x{i}.some.com" for i in range(12)]})
    few = pd.DataFrame({"ts": 22 * 3600 + np.arange(15.0), "src": "pc2", "name": [f"x{i % 9}.few.com" for i in range(15)]})
    slow = pd.DataFrame({"ts": 16 * 3600 + np.arange(140) * 300.0, "src": "pc2", "name": [f"w{i}.slow.com" for i in range(140)]})
    white = slow.assign(name=[f"w{i}.white.com" for i in range(140)])
    ev = pd.concat([ev, fast, some, few, slow, white]).sort_values("ts", kind="stable").reset_index(drop=True)
    rows, shap, info = engine.score(ev, det)
    assert info["v6"] == "active" and info["baseline_hours"] == 15 and rows["confidence"].between(0, 1).all()
    three = rows[rows["detector"] == "v3"].set_index("domain")
    assert three.loc["fast.com", "decision"] == "MALICIOUS" and three.loc["fast.com", "host"] == "pc1" and three.loc["fast.com", "confidence"] == 1
    assert three.loc["some.com", "decision"] == "MALICIOUS" and three.loc["some.com", "confidence"] == .6 and three.loc["few.com", "decision"] == "BENIGN"
    six = rows[(rows["detector"] == "v6") & (rows["domain"] == "slow.com")].sort_values("start")
    d = six["decision"].tolist()
    assert set(six["host"]) == {"pc2"} and d.index("REVIEW") < d.index("MALICIOUS") and d[d.index("REVIEW"):d.index("MALICIOUS")] == ["REVIEW"] * 3
    assert set(rows[(rows["detector"] == "v6") & (rows["domain"] == "white.com")]["decision"]) == {"BENIGN"}
    assert set(shap[0].index) == set(rows[(rows["detector"] == "v3") & (rows["decision"] != "BENIGN")]["window"])
    e = engine.evidence(rows[rows["domain"] == "fast.com"][lambda x: x["detector"] == "v3"], shap, RULE)
    assert e["v3"]["windows"] == 1 and e["v3"]["volume_shap"]["log_unique"] == 2


def test_hosts_and_times_never_change_a_decision(det):
    ev = traffic(6)
    a = engine.score(ev, det)[0]
    b = engine.score(ev.assign(src=ev["src"].map({"pc1": "10.0.0.9", "pc2": "fe80::1"}), ts=ev["ts"] + 1e6), det)[0]
    assert a.drop(columns="host").equals(b.drop(columns="host")) and set(b["host"]) == {"10.0.0.9", "fe80::1"}


def test_short_or_empty_files_do_not_fail(det):
    rows, _, info = engine.score(traffic(1).iloc[:3], det)
    assert rows.empty and info["v6"] == "no baseline yet"
    assert engine.score(traffic(1).iloc[:0], det)[0].empty


def test_window_keys_follow_build_windows():
    rng, n = np.random.default_rng(1), 3000
    ev = pd.DataFrame({"ts": np.sort(rng.uniform(0, 3000, n)), "src": rng.integers(3, 9, n), "name": [f"a{rng.integers(50)}.{d}" for d in rng.choice(["x.co.uk", "y.co.uk", "z.com", "bad"], n)]})
    win, _, _ = build_windows(ev["ts"], ev["src"], ev["name"], np.zeros(n), 0.0, "suffix", 10**9, 42)
    k = engine.window_keys(ev, 0.0)
    assert np.array_equal(k["n"], win["n_queries"]) and set(k["host"]) <= set(range(3, 9))
    for r in k.head(20).itertuples():
        x = ev[(ev["src"] == r.host) & (ev["ts"] // 60 == round(r.start * 60))]
        assert x["name"].str.endswith(r.domain).any()


def test_scorer_learns_24_hours_then_keeps_the_limits(tmp_path, det):
    d = log.folder("pc", tmp_path)
    ev = traffic(40)
    ev = ev[ev["src"] == "pc1"]
    early = ev[ev["ts"] < 10 * 3600]
    log.append(list(zip(early["ts"], early["name"])), d)
    s = watch.run_once(d, det)
    assert s["baseline_hours"] == 10 and s["v6"] == "no baseline yet" and not (d / "baseline.json").exists()
    late = ev[ev["ts"] >= 10 * 3600]
    slow = [(25 * 3600 + i * 300.0, f"w{i}.slow.com") for i in range(150)]
    log.append(list(zip(late["ts"], late["name"])) + slow, d)
    s = watch.run_once(d, det)
    b = json.loads((d / "baseline.json").read_text())
    x = pd.DataFrame(json.loads((d / "decisions.json").read_text())["rows"])
    assert s["v6"] == "active" and b["until"] == 24 and b["level"]["rare_5"] == 20 and x[x["detector"] == "v6"]["start"].min() >= 24
    assert set(x[x["decision"] == "MALICIOUS"]["domain"]) == {"slow.com"} and set(x["host"]) == {"pc"}
    watch.run_once(d, det)
    assert json.loads((d / "baseline.json").read_text()) == b


def test_stored_detectors_are_the_frozen_ones():
    if not engine.ready():
        pytest.skip("no stored copy on this computer")
    from src.v6.core import label
    det = engine.detectors()
    ref = pd.read_csv(ROOT / "results" / "tables" / "v3_final_reference.csv", dtype=str)
    assert [repr(m.cal["suffix"].thr["and"]) for m in det["v3"]] == ref["and_threshold_suffix"].tolist()
    r = json.loads((ROOT / "results" / "tables" / "v6_final_reference.json").read_text())
    assert label(det["rule"]) == r["rule"] and len(det["whitelist"]) == r["whitelisted_domains"]
    rows, shap, _ = engine.score(pd.DataFrame({"ts": np.arange(60.0), "src": "a", "name": [f"{np.random.default_rng(i).bytes(16).hex()}.evil.com" for i in range(60)]}), det)
    assert rows["decision"].tolist() == ["MALICIOUS"] and set(shap[1].columns) == {"log_unique", "unique_ratio", "log_rate"}


def test_nothing_in_the_monitor_or_dashboard_can_run_commands():
    files = [*(ROOT / "src" / "live").glob("*.py"), *(ROOT / "dashboard").glob("*.py")]
    assert len(files) >= 11 and not {p.name: v for p in files if (v := violations(p))}
    text = "".join(p.read_text(encoding="utf-8") for p in files)
    assert '"own_capture"' not in text and "raw/own_capture" not in text                         # the monitor never reads the 48-hour capture
    assert not any(isinstance(n, ast.Call) and getattr(n.func, "attr", "") in ("fit", "partial_fit") for p in files for n in ast.walk(ast.parse(p.read_text(encoding="utf-8"))))


def test_live_folder_is_ignored_and_the_script_protects_the_own_capture():
    assert subprocess.run(["git", "check-ignore", "-q", "data/live/pc/queries_1.csv"], cwd=ROOT).returncode == 0
    text = (ROOT / "scripts" / "live_capture.ps1").read_text(encoding="utf-8")
    lock = "Global\\DEXAI-own-capture"
    assert text.isascii() and lock in text and lock in (ROOT / "scripts" / "own_capture.ps1").read_text(encoding="utf-8")
    body = text[text.index("$root ="):]
    assert body.index("if (-not $OwnCaptureStopped)") < body.index("WaitOne") < body.index("pktmon")                # both checks come before any capture command
    ps = shutil.which("powershell")
    if ps:                                                                                       # parsed only, never run
        c = "$e=$null;[void][Management.Automation.Language.Parser]::ParseFile($args[0],[ref]$null,[ref]$e);$e.Count"
        r = subprocess.run([ps, "-NoProfile", "-Command", f"& {{{c}}} '{ROOT / 'scripts' / 'live_capture.ps1'}'"], capture_output=True, text=True)
        assert r.stdout.strip() == "0", r.stdout + r.stderr
