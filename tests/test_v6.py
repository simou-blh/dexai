"""Detector v6 on small made-up traffic, against a slow direct count."""
import numpy as np
import pandas as pd
import pytest

from src.v5 import core as v5
from src.v6 import adversary, core
from src.v6.select import NETS, RULES, choose


def slow(ts, src, dom, name, h):
    """rare_r and info of (source, domain) at hour h, straight from the definition."""
    def visit_hours(keep):
        out = []
        for n in np.unique(name[keep]):
            t, last, start, slot = np.sort(ts[keep & (name == n)]), None, None, None
            for x in t:
                if last is None or x - last > 60:
                    start, slot = x, 0
                    out.append((n, x // 3600))
                elif (x - start) // 60 != slot:
                    slot = (x - start) // 60
                    out.append((n, x // 3600))
                last = x
        return [n for n, a in out if h - 24 < a <= h]
    net = pd.Series(visit_hours(np.ones(len(ts), bool))).value_counts()
    own = pd.Series(visit_hours((src == 0) & (dom == 0))).value_counts()
    D, V, p = len(own), own.sum(), own / own.sum()
    info = core.BITS * D + (V - D) * -(p * np.log2(p)).sum()
    return [int((net.reindex(own.index) <= r).sum()) for r in core.R], info


def test_counts_equal_the_definition():
    rng = np.random.default_rng(3)
    for _ in range(4):
        n = 400
        ts, src, name = np.sort(rng.uniform(0, 60 * 3600, n)), rng.integers(2, size=n), rng.integers(60, size=n)
        ts = np.sort(np.r_[ts, ts[:80] + rng.uniform(0, 90, 80)])                                # quick repeats
        src, name = np.r_[src, src[:80]], np.r_[name, name[:80]]
        src = (name % 3 != 0) * src                                        # some names of one source only
        dom = name % 2
        u = core.units(ts, src, dom, name, 0.0)
        x = u[(u["src"] == 0) & (u["domain"] == 0)]
        assert len(x) > 20
        for r in x.iloc[::5].itertuples():
            rare, info = slow(ts, src, dom, name, r.hour)
            own_run = [r.rare_1, r.rare_2, r.rare_3, r.rare_5]
            assert np.isclose(r.info, info), (r.hour, r.info, info)
            assert all(a <= b for a, b in zip(own_run, rare))                                    # a run shared by two sources belongs to its first
        one = src == 0                                                                          # with one source both agree
        u = core.units(ts[one], src[one], dom[one], name[one], 0.0)
        for r in u[u["domain"] == 0].iloc[::5].itertuples():
            rare, info = slow(ts[one], src[one], dom[one], name[one], r.hour)
            assert [r.rare_1, r.rare_2, r.rare_3, r.rare_5] == rare and np.isclose(r.info, info)


def test_capacity_of_known_streams():
    t = np.arange(0, 24 * 3600, 600.0)
    zero = np.zeros(len(t), int)
    new, fixed = core.units(t, zero, zero, np.arange(len(t)), 0.0), core.units(t, zero, zero, np.arange(len(t)) % 16, 0.0)
    assert new["info"].iloc[-1] == pytest.approx(144 * core.BITS) and new["rare_1"].iloc[-1] == 144
    assert fixed["info"].iloc[-1] == pytest.approx(16 * core.BITS + 128 * 4) and fixed["rare_5"].iloc[-1] == 0
    twice = core.units(np.r_[t, t + 1800], np.r_[zero, zero], np.r_[zero, zero], np.tile(np.arange(len(t)), 2), 0.0)
    assert twice["rare_1"].max() < 10 and twice["rare_2"].max() >= 140                           # the evasion of v5


def test_names_are_never_read():
    rng = np.random.default_rng(0)
    ts, name = np.sort(rng.uniform(0, 9e4, 300)), rng.integers(50, size=300)
    z = np.zeros(300, int)
    a, b = core.units(ts, z, z, name, 0.0, name * 3), core.units(ts, z, z, 49 - name, 0.0, np.ones(300))
    assert np.allclose(a[core.STATS], b[core.STATS])


def test_persistence_counts_high_hours_of_the_same_pair():
    hour, pair = np.array([0, 1, 2, 3, 10, 11, 1, 2]), np.array([1, 1, 1, 1, 1, 1, 2, 2])
    hit = np.array([1, 0, 1, 1, 1, 1, 1, 0], bool)
    assert core.persistent(pair, hour, hit, 2, 3).tolist() == [False, False, True, True, False, True, False, False]
    assert core.persistent(pair, hour, hit, 4, 12).tolist() == [False] * 4 + [True, True, False, False]
    assert core.persistent(pair, hour, hit, 1, 1).tolist() == hit.tolist()
    o = np.random.default_rng(1).permutation(8)
    assert core.persistent(pair[o], hour[o], hit[o], 2, 3).tolist() == core.persistent(pair, hour, hit, 2, 3)[o].tolist()


def test_whitelist_and_baseline_history():
    x = pd.DataFrame({"src": 0, "name": ["a.com"] * 4 + ["b.com"] * 4, "hour": [0, 1, 2, 3] * 2, "mean_length": range(8), "site": "S", "net": "S",
                      "baseline": [True, True, False, False] * 2, **{s: 1e5 for s in core.STATS}})
    x.loc[x["baseline"], core.STATS] = 5e4
    data = core.Networks(x)
    rule = {"stats": ("rare_2",), "m": 1, "k": 3, "n": 6}
    assert data.level["S"]["rare_2"] == 5e4
    f = data.false_alarms("S", rule, frozenset())[0]
    assert (f["units"], f["false_alarms"], f["pairs_alerted"]) == (4, 4, 2)                      # hours of the baseline are history, not scored
    assert data.false_alarms("S", rule, frozenset({"a.com"}))[0]["false_alarms"] == 2
    assert data.churn["S"] == {"a.com", "b.com"}


def test_adversary_is_reproducible_and_lasts_one_day():
    a, b = list(adversary.tunnels(5, 1)), list(adversary.tunnels(5, 1))
    assert len(a) == 15 and all(np.array_equal(x[2], y[2]) and list(x[3]) == list(y[3]) for x, y in zip(a, b))
    for cell, _, t, sub in a:
        assert 0 <= t.min() and t.max() < 86400 and np.all(np.diff(t) >= 0)
        n = 86400 / adversary.GAPS[cell["rate"]]
        assert 0.75 * n < len(t) < 2.1 * n
        if cell["kind"] == "set_16":
            assert len(set(sub)) <= 16 + 5


def test_selection_order():
    assert len(RULES) == 144 and all(r["k"] > 1 for r in RULES)
    rows = [{"rule": i, "net": n, "fpr": f, "adversarial": a, "tools": .5} for n in NETS
            for i, f, a in ((0, .004, .7), (1, .006, .9), (2, .004, .8), (64, .004, .8), (150, 0., 1.))]
    assert choose(pd.DataFrame(rows))["rule"] == 2                                               # 1: FPR, 150: no persistence
    assert choose(pd.DataFrame(rows), {"rare_1"})["rule"] == 64
    assert not choose(pd.DataFrame(rows).assign(fpr=.02))["passed"]
    assert v5.FLOOR == 20


def test_capacity_search_stays_just_under_the_limit():
    from src.v6 import capacity
    level, rule = {**core.FLOOR, "rare_2": 30.0}, {"stats": ("rare_2",), "m": 1, "k": 3, "n": 6}
    load = capacity.most("new", 1, level, rule)
    assert 25 <= load <= 31 and capacity.seen(capacity.stream("new", 1, load + 1), level, rule)
    assert not capacity.seen(capacity.stream("new", 1, load), level, rule)
    assert capacity.most("new", 4, level, rule) > 100                                            # rare_2 alone does not see four copies
    both = {**rule, "stats": ("rare_2", "info")}
    assert capacity.most("new", 4, level, both) < 31 and capacity.most("set", 16, level, both) < 300
    x, names = capacity.burst(both)
    assert names == 240 * 2 * 4 and not capacity.seen(x, level, both)
