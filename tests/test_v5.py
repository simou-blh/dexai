"""Detector v5 on hand-made data."""
import numpy as np
import pandas as pd
import pytest

from src.data import build_v5_tables as bt
from src.v5 import core, synthetic


def plain(d):
    """Plan section 2 as plain loops: names with one visit in the network in the last 24 h."""
    seen = []
    for n, g in d.sort_values("ts").groupby("name"):
        run = []
        for t, s, dom in zip(g.ts, g.src, g.dom):
            if run and t - run[-1][0] > 60:
                seen += [(n, *run[0])] + ([(n, *run[-1])] if run[-1][0] - run[0][0] > 60 else [])
                run = []
            run.append((t, s, dom))
        seen += [(n, *run[0])] + ([(n, *run[-1])] if run[-1][0] - run[0][0] > 60 else [])
    v = pd.DataFrame(seen, columns=["name", "ts", "src", "dom"]).assign(h=lambda x: x.ts // 3600)
    rows, d = [], d.assign(h=d.ts // 3600)
    for (s, r), g in d.groupby(["src", "dom"]):
        for h in sorted(g.h.unique()):
            q = g[(g.h > h - 24) & (g.h <= h)]
            if len(q) >= 5:
                w = v[(v.h > h - 24) & (v.h <= h)]
                once = w[~w.name.duplicated(keep=False) & (w.src == s) & (w.dom == r)]
                rows.append({"src": s, "domain": r, "hour": int(h), "count24": q.name.nunique(),
                             **{f"n_{k}": int((once.h > h - k).sum()) for k in (1, 6, 24)}})
    return pd.DataFrame(rows)


@pytest.mark.parametrize("seed", [0, 1, 2])
def test_units_equal_the_plain_definition(seed):
    rng = np.random.default_rng(seed)
    d = pd.DataFrame({"ts": rng.uniform(0, 60 * 3600, 700), "src": rng.integers(3, size=700), "dom": rng.integers(3, size=700)})
    d["name"] = d.dom * 1000 + rng.integers(250, size=700)
    again = d.sample(200, random_state=seed)                                     # retries, some from another client
    d = pd.concat([d, again.assign(ts=again.ts + rng.uniform(0, 100, 200), src=rng.integers(3, size=200))], ignore_index=True)
    u, p = core.units(d.ts, d.src, d.dom, d.name, 0.0), plain(d)
    pd.testing.assert_frame_equal(u[list(p)].astype(int), p.astype(int), check_dtype=False)


def test_lookups_retries_and_long_runs():
    n = 100
    t, once = np.arange(n) * 60.0 * 5, np.arange(n)
    assert bt.tunnel_units(t, once)["n_24"].max() == n
    both = bt.tunnel_units(np.r_[t, t + 2, t + 7], np.r_[once, once, np.full(n, 999)])     # a retry and an ordinary name
    assert both["n_24"].max() == both["n_24"].iloc[-1] == n
    assert bt.tunnel_units(np.r_[t, t + 900], np.r_[once, once])["n_24"].iloc[-1] < 5      # sent twice: not seen
    assert bt.tunnel_units(np.arange(100) * 30.0, np.zeros(100, int))["n_24"].max() == 0


def frame(site, net, values, name="a.com", first=0):
    h = np.arange(first, first + len(values))
    return pd.DataFrame({"site": site, "net": net, "src": 1, "name": name, "hour": h, "n_1": values, "n_6": values,
                         "n_24": values, "count24": values, "mean_length": 5.0, "baseline": h < first + len(values) // 2})


@pytest.fixture
def data():
    rng = np.random.default_rng(0)
    b = [frame("A", "A", rng.integers(0, 9, 400)), frame("B", "B", rng.integers(0, 50, 400), "b.com"),
         frame("B", "B", np.full(10, 500), "churn.com"), frame("C1", "C", rng.integers(0, 9, 400)), frame("C2", "C", np.zeros(400, int))]
    return core.Networks(pd.concat(b, ignore_index=True), {"A": ("A",), "B": ("B",), "C": ("C1", "C2")})


def tunnels():
    return pd.concat([pd.DataFrame({"tool": t, "version": v, "capture": f"{t}{c}", "hour": range(6), "n_1": 60, "n_6": 200, "n_24": 400})
                      for t in "xy" for v in "rs" for c in range(3)], ignore_index=True)


def test_reference_level_baseline_and_shortcut(data):
    assert (data.level["A"] == 20).all() and data.level["B"][2] > 40
    assert core.baseline_hours(range(100)).tolist() == list(range(24)) and len(core.baseline_hours([5, 6, 9, 10, 11])) == 2
    x = pd.DataFrame({"n_1": [10], "n_6": [40], "n_24": [80]})
    assert core.excess(x, np.full(3, 20)).tolist() == [[0, 1, 2]]
    grow = frame("G", "G", np.r_[np.zeros(20, int), np.arange(30, 50)]).assign(mean_length=lambda d: d["n_24"])
    d = core.Detector(core.Networks(grow, {"G": ("G",)}), {"family": "rule", "windows": "24", "m": 1}, ["G"])
    assert not d.keep.any() and not d.windows                         # a feature that follows name length is dropped


def test_rule_and_whitelist(data):
    d = core.Detector(data, core.CONFIGS[1], ["B"])
    assert d.whitelist == {"churn.com", "b.com"}
    x = pd.DataFrame({"n_1": 0, "n_6": 0, "n_24": [39, 40, 400]})
    assert d.alerts(x, data.level["A"]).tolist() == [False, True, True]
    assert d.alerts(x, data.level["A"], ["a", "b", "churn.com"]).tolist() == [False, True, False]
    assert not core.Detector(data, core.CONFIGS[1], ["A"]).whitelist


@pytest.mark.parametrize("config", core.CONFIGS[-2:])
def test_models_keep_the_budget_without_their_own_whitelist(data, config):
    d = core.Detector(data, config, ["A", "B"], tunnels())
    for n in "AB":
        own = data.whitelist([m for m in "AB" if m != n])
        x = data.test[n]
        hit = core.Detector.alerts(d, x, data.level[n]) & ~x["name"].isin(own).to_numpy()
        assert hit.mean() <= core.MODEL_BUDGET
    t = tunnels()
    s = [d._score(np.array([[e, e, e]], float)[:, d.keep])[0] for e in range(8)]
    assert np.all(np.diff(s) >= 0) and len(d.alerts(t, data.level["A"])) == len(t)


def test_synthetic_traffic():
    t, c = synthetic.mixed_replay(np.arange(5000.0), np.arange(5000), 600.0, np.random.default_rng(0))
    real = (c < 5000).sum()
    assert real == 144 and 0.5 <= (len(c) - real) / real <= 3 and len(set(c[c >= 5000])) <= 5
    cells = {}
    for cell, _, t, sub, dom in synthetic.tunnels(per_cell=1):
        assert len(t) == len(sub) == len(dom) and (np.diff(t) >= 0).all()
        cells[tuple(cell.values())] = (t, sub, dom)
    assert len(cells) == 64
    u = {k: bt.tunnel_units(t, pd.factorize(pd.Series(s) + "|" + pd.Series(d).astype(str))[0], d, 0.0)["n_24"].max()
         for k, (t, s, d) in cells.items()}
    assert u["two_words", "alone", "1_per_10min", 24] >= 135 and u["two_words", "lookups_x3", "1_per_10min", 24] >= 135
    assert u["fixed_set", "alone", "1_per_min", 24] < 64 and u["five_domains", "alone", "1_per_10min", 24] < 50
    assert u["double", "alone", "1_per_10min", 24] < 30
    other = next(iter(synthetic.tunnels(seed=2026, per_cell=1)))[2]
    assert not np.array_equal(other, next(iter(synthetic.tunnels(per_cell=1)))[2])


def test_benign_units_ignore_the_length_of_names():
    rng = np.random.default_rng(3)
    names = [f"h{i}.site{i % 5}.com" for i in rng.integers(60, size=800)]
    ev = pd.DataFrame({"ts": rng.uniform(0, 36000, 800), "src": "c", "name": names})
    longer = ev.assign(name=["x" * 30 + n for n in names])
    a, b = (bt.benign_units(e, 0.0)[0] for e in (ev, longer))
    assert a[[*core.COUNTS, "name", "hour"]].equals(b[[*core.COUNTS, "name", "hour"]]) and (b["mean_length"] > a["mean_length"]).all()


def test_selection_needs_low_fpr_and_keeps_the_fold_out(data, monkeypatch):
    from src.experiments import v5_select
    from src.v5 import pipeline as pl
    runs = pd.DataFrame([{"config": c, "tool": t, "net": n, "alerted": a, "fpr": f}
                         for c, a, f in ((0, 1.0, 0.02), (1, 0.9, 0.004), (2, 0.9, 0.001)) for t in "xy" for n in "AB"])
    assert pl.choose(runs)["config"] == 2                          # best recall has too many false alarms; then lower FPR
    assert pl.choose(runs[runs["config"] == 0]) == {"config": 0, "worst_tool": 1.0, "mean": 1.0, "worst_fpr": 0.02, "passed": False}
    monkeypatch.setattr(pl, "TOOLS", ["x", "y", "z"])
    tun = pd.concat([tunnels().assign(version=v, seed=0 if v == "recorded" else 42, hours_to_alert=1.0) for v in pl.VERSIONS])
    r = pd.DataFrame(pl.measure(data, tun[tun["capture"].str.len() > 0], {t: [f"{t}{c}" for c in range(3)] for t in "xy"},
                                ("A",), "C", [42], [("x",), ("y",)]))
    assert len(r) == len(core.CONFIGS) * 2 and (r["alerted"] == 1).all() and r["fpr"].between(0, 1).all()
    f = pd.DataFrame([{"train": a, "net": b, "out": o, "tool": t} for a in ("CIC", "UFU", "Tu", "CIC+UFU") for b in ("CIC", "UFU", "Tu") if b not in a
                      for o in ("iodine+det", "iodine") for t in o.split("+")])
    k = v5_select.fold_runs(f, "det", "Tu")
    assert set(k["train"]) == set(k["net"]) == {"CIC", "UFU"} and set(k["tool"]) == {"iodine"} and set(k["out"]) == {"iodine+det"}


def test_outer_pieces():
    from src.experiments import v5_outer, v5_summary
    h = np.arange(52)
    rng = np.random.default_rng(1)
    x = pd.concat([frame("Tu daily", "Tu", rng.integers(0, 5, 52), n).assign(src=s, baseline=h < 24) for s in range(4) for n in "abcdefghij"])
    nets = core.Networks(x, {"Tu": ("Tu daily",)})
    w = [bt.tunnel_units(t, pd.factorize(s)[0], d, 0.0).assign(number=j, **c) for j, (c, _, t, s, d) in enumerate(synthetic.tunnels(per_cell=1))]
    w = pd.concat(w, ignore_index=True)
    both, alone = v5_outer.shared(nets, w, v5_outer.hosts(nets))
    d = core.Detector(nets, core.CONFIGS[1], ["Tu"])
    a = d.alerts(both, nets.level["Tu daily"]) & ~d.alerts(alone, nets.level["Tu daily"])
    assert both.loc[a, "number"].nunique() == 3 and not d.alerts(alone, nets.level["Tu daily"]).any()
    assert (v5_outer.dirty_levels(nets, w)["Tu daily"] >= nets.level["Tu daily"]).all()
    c = pd.DataFrame({"number": [1, 2], "style": "one_word", "mix": "alone", "rate": "1_per_min", "hours": 24})
    r = v5_outer.cell_rows(pd.Series({1: 2.0}), c, {"seed": 1, "held_out": "x", "net": "Tu", "method": "v5", "baseline": "clean"})
    assert r[["tunnels", "alerted", "median_hours"]].iloc[0].tolist() == [2, 1, 2]
    b = pd.DataFrame([{"held_out": "x", "net": n, "method": "v5", "seed": 1, "site": n, "units": 1000, "false_alarms": f, "pairs_alerted": 1, "days": 2}
                      for n, f in (("Tu", 9), ("UFU", 10))])
    s = v5_summary.target_b(pd.concat([r.assign(alerted=2), r.assign(net="UFU", alerted=2)]), b)
    assert s.set_index("net")["target_met"].to_dict() == {"Tu": True, "UFU": False}


def test_a_tunnel_must_alert_at_every_site(data):
    from src.v5 import pipeline as pl
    x = pd.DataFrame({"capture": ["p", "q"], "n_1": 0, "n_6": 0, "n_24": [30, 900], "hours_to_alert": [1.0, 2.0]})
    data.level["C2"] = np.full(3, 100.0)
    assert pl.hits(core.Detector(data, core.CONFIGS[0], ["A"]).alerts, data, "C", x, "capture").to_dict() == {"q": 2.0}
