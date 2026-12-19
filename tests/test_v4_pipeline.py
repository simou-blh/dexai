"""Detector v4: training rules, selection, one outer fold and the summary, on made-up traffic."""
import numpy as np
import pandas as pd
import pytest

from src.data import build_v4_tables as bt
from src.experiments import v4_outer, v4_select, v4_summary
from src.v3 import pipeline as v3
from src.v4 import longwin as lw
from src.v4 import pipeline as v4

B32 = np.array(list("abcdefghijklmnopqrstuvwxyz234567"))


def benign_events(rng, clients=4, hours=30, n=6000):
    sub = np.array(["www", "mail", "cdn", "img", "api", "a1", "b2", "c3"], dtype=object)
    names = [f"{s}.site{d}.com" for s, d in zip(rng.choice(sub, n), rng.integers(12, size=n))]
    return pd.DataFrame({"ts": np.sort(rng.uniform(0, hours * 3600, n)), "src": rng.integers(clients, size=n), "name": names})


def tunnel_events(rng, n=200):
    return pd.DataFrame({"ts": np.sort(rng.uniform(0, 120, n)), "src": 0,
                         "name": ["".join(rng.choice(B32, 30)) + ".evil.com" for _ in range(n)]})


@pytest.fixture(scope="module")
def units():
    rng, u = np.random.default_rng(0), v4.Units.__new__(v4.Units)
    u.benign = {n: bt.benign_stream(benign_events(rng))[0].assign(net=n, capture=n) for n in v3.NETS}
    real, slow = [], []
    for k, t in enumerate(v3.TOOLS):
        ev, tag = tunnel_events(rng), {"tool": t, "lab": "x", "capture": f"{t}/1"}
        real.append(bt.tunnel_units(ev["ts"], ev["src"], ev["name"].to_numpy(object)).assign(version="recorded", **tag))
        for rate, gap in (("1_per_min", 60.0), ("1_per_10min", 600.0)):
            slow.append(bt.slow_replay(ev["ts"], ev["name"], gap, 42, k).assign(seed=42, version=rate, **tag))
    u.real, u.slow = pd.concat(real), pd.concat(slow)
    return u


def test_benign_stream_links_windows_and_units():
    rng = np.random.default_rng(1)
    ev = benign_events(rng)
    burst = pd.DataFrame({"ts": 7230 + np.arange(20.0), "src": 2, "name": [f"x{i}.burst.co.uk" for i in range(20)]})
    u, win, pairs, info = bt.benign_stream(pd.concat([ev, burst], ignore_index=True))
    w = win[win["n_unique"] >= 15]
    assert len(w) == 1 and w["src"].item() == 2 and w["hour"].item() == 2
    hit, lost = v4.mark_units(u.assign(capture="c"), win.assign(capture="c"), (win["n_unique"] >= 15).to_numpy())
    assert hit.sum() == 1 and lost.empty and info.domains[u.loc[hit, "domain"].item()] == "burst.co.uk"
    assert pairs.groupby("window")["n_names"].sum().reindex(range(len(win))).tolist() == win["n_unique"].tolist()


def test_alert_without_a_unit_is_not_lost():
    u = pd.DataFrame({"capture": ["c"], "src": [1], "sfx": [1], "hour": [0]})
    w = pd.DataFrame({"capture": ["c", "c"], "src": [1, 1], "sfx": [1, 2], "hour": [0, 0]})
    hit, lost = v4.mark_units(u, w, np.array([True, True]))
    assert hit.tolist() == [True] and len(lost) == 1
    assert not v4.mark_units(u, w, np.array([False, False]))[0].any()


def test_tunnel_weights_are_equal_per_tool_version_and_tunnel():
    x = pd.DataFrame({"tool": ["a"] * 5 + ["b"], "version": ["r", "r", "r", "r", "s", "r"],
                      "capture": ["1", "1", "1", "2", "1", "9"], "hour": range(6)})
    w = pd.Series(v4.tunnel_weights(x))
    assert w[:5].sum() == pytest.approx(w[5]) and w[:4].sum() == pytest.approx(w[4]) and w[:3].sum() == pytest.approx(w[3])


def test_fixed_directions_and_shortcut_rule(units):
    m = v4.LongModel(units, v3.TOOLS, v3.NETS, v4.CONFIGS[1], 42)
    assert set(m.features) | set(m.dropped) == set(lw.FEATURES)
    x = units.benign["CIC"].copy()
    s = m.score(x)
    for f in m.features:
        sign = 1 if f.startswith(("log_new", "log_bytes")) else -1
        assert (sign * (m.score(x.assign(**{f: x[f] + 1})) - s) >= -1e-6).all(), f
    b = units.benign["CIC"].assign(mean_length=lambda d: d["log_bytes_24h"])
    assert "log_bytes_24h" in v4.shortcuts([units.benign["UFU"], b])[1]


def test_inner_selection_keeps_the_fold_out(units):
    caps = {t: [f"{t}/1"] for t in v3.TOOLS}
    r = v4_select.run_block(units, 42, "CIC", caps)
    assert len(r) == 28 * 2 * 2 * 2 * 3 and r.loc[r["version"] == "1_per_min", "alerted"].mean() > 0.9
    f = v4_select.fold_runs(r, "det", "Tu")
    assert set(f["cal_net"]) == {"UFU"} and set(f["also_out"]) == {"det"} and "det" not in set(f["tool"])
    assert set(v4_select.choose(r)) == {"config", "worst_tool", "mean"}


def test_shared_domain_tunnels_sit_in_real_client_traffic(monkeypatch):
    monkeypatch.setattr(bt.ad, "PER_CELL", 2)
    sample = list(bt.ad.tunnels(per_cell=2))
    monkeypatch.setattr(bt.ad, "tunnels", lambda: sample)
    ev = benign_events(np.random.default_rng(2), hours=40)
    u, _, _, info = bt.benign_stream(ev)
    hosts = bt.shared_hosts(u, info, ev, np.random.default_rng(0))
    out, wins, pairs, number = bt.shared_units(ev, info, u, hosts, "Tu", 100)
    x = pd.concat(out)
    assert number == 108 and len(wins) == len(pairs) and set(x["adv"]) == set(range(100, 108))
    both = x.pivot_table(index=["adv", "hour"], columns="part", values="log_new_24h").dropna()
    assert (both["with_tunnel"] >= both["benign_only"] - 1e-9).all() and (both["with_tunnel"] > both["benign_only"]).mean() > 0.9
    pop = x.pivot_table(index=["adv", "hour"], columns="part", values="popularity").dropna()
    assert (pop["with_tunnel"] >= pop["benign_only"] - 1e-9).all() and (x["popularity"] <= 1).all()


def raw(alerted, false_alarms):
    k = {"seed": 1, "method": "v4"}
    t = pd.DataFrame([{**k, "held_out": "x", "net": n, "version": v, "capture": c, "alerted": alerted}
                      for n in v3.NETS for v in v4.VERSIONS for c in "ab"])
    b = pd.DataFrame([{**k, "held_out": "x", "net": n, "capture": n, "units": 1000, "false_alarms": false_alarms,
                       "pairs": 50, "pairs_alerted": 2} for n in v3.NETS])
    a = pd.DataFrame([{**k, "held_out": "x", "net": n, "style": s, "mix": "alone", "rate": "1_per_min", "hours": 24,
                       "tunnels": 25, "alerted": 25 if s != "labels" else 5, "median_hours": 2.0} for n in v3.NETS
                      for s in (*v4_summary.MAIN, "fixed_set")])
    return t, b, a


def test_targets_need_recall_and_low_fpr():
    for alerted, fa, want in ((1, 9, True), (1, 10, False), (0, 0, False)):
        t, b, a = raw(alerted, fa)
        f = v4_summary.fold_table(t, b)
        assert bool(v4_summary.target_a(f, t)["target_met"].item()) is want
        s = v4_summary.target_b(a, f)
        assert np.allclose(s["alerted"], 0.8) and s.set_index("net")["target_met"].to_dict() == {"CIC": False, "Tu": fa < 10, "UFU": fa < 10}
    c = v4_summary.capture_table(b, pd.DataFrame({"capture": v3.NETS, "net": v3.NETS, "client_days": 4}))
    assert (c["pairs_per_client_day"] == 0.5).all()


def test_one_outer_fold(units, monkeypatch):
    """Every table of a fold, with made-up short layers; and the stop when v3 is not reproduced."""
    class Rule:
        thr_v3, thr_v4 = 0.5, 0.9

        def __init__(self, parts):
            assert {p[0] for p in parts} == {"CIC", "UFU"}

        def alerts(self, name, vol, count):
            return {"v3": name >= 0.5, "short": name >= 0.9}

    monkeypatch.setattr(v4_outer, "ShortRule", Rule)
    b, adv = units.benign["Tu"], []
    for i in range(2):
        x = units.slow[units.slow["version"] == "1_per_min"].iloc[:2].assign(adv=i, net="any", part="with_tunnel")
        adv.append(x)
    cells = pd.DataFrame({"adv": [0, 1], "net": "any", "style": "one_word", "mix": "alone", "rate": "1_per_min", "hours": 6})
    win = {"det": pd.DataFrame({"capture": ["det/1"] * 2}),
           "adv": pd.DataFrame({"adv": [0], "lab": ["any"], "hours_to_alert": [0.1]}),
           "all_Tu": pd.DataFrame({"capture": ["Tu", "Tu"], "src": [b["src"].iloc[0], 99], "sfx": [b["sfx"].iloc[0], 0],
                                   "hour": [b["hour"].iloc[0], 0]}),
           "CIC": pd.DataFrame({"capture": ["x"]}), "UFU": pd.DataFrame({"capture": ["x"]})}
    data = type("D", (), {"groups": {k: type("G", (), {"win": w, "count": np.ones(len(w)), "weight": np.ones(len(w))})
                                     for k, w in win.items()}})
    layer = {k: np.ones(len(w)) for k, w in win.items()}
    layer["det"] = np.array([1.0, 0.6])
    L = {("det", n, 0): layer for n in (("CIC", "UFU"), ("CIC",), ("UFU",))}
    raw3 = pd.DataFrame({"seed": [42], "held_out": ["det"], "net": ["Tu"], "capture": ["det/1"], "alerted": [2]})
    choice = {"det": {"Tu": {"name": 0, "volume": 0}}}
    args = (data, units, pd.concat(adv), cells, raw3, {(42, "det", "Tu"): 0.5}, 42, "det", "Tu", choice, 0, L, L, {"det": ["det/1"]})
    T, B, A = v4_outer.run_fold(*args)
    assert len(T) == 7 * 3 and T[T["version"] == "recorded"].set_index("method")["alerted"][["v4", "short", "v3"]].eq(1).all()
    assert T[(T["version"] != "recorded") & T["method"].isin(["short", "v3"])]["alerted"].eq(0).all()
    f = B.set_index("method")
    k = ["capture", "src", "sfx", "hour"]
    marked = int((b[k] == b[k].iloc[0]).all(axis=1).sum())
    assert f.loc["short", "false_alarms"] == marked + 1 and f.loc["short", "units"] == len(b) + 1 and f.loc["long", "units"] == len(b)
    a = A.set_index("method")["alerted"]
    assert a["short"] == 1 and a["v4"] == a["long"] == 2
    with pytest.raises(SystemExit, match="not reproduced"):
        v4_outer.run_fold(*args[:4], raw3.assign(alerted=1), *args[5:])


def test_outer_runs_once(monkeypatch, tmp_path):
    monkeypatch.setattr(v4_outer, "OUT_DIR", tmp_path)
    monkeypatch.setattr(v4_outer, "require_committed", lambda p: None)
    (tmp_path / "v4_benign.csv").write_text("x")
    with pytest.raises(SystemExit, match="once"):
        v4_outer.main()
