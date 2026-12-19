"""Detector v4 on hand-made data."""
import numpy as np
import pandas as pd
import pytest

from src.v4 import adversary as ad
from src.v4 import longwin as lw


def test_registered_domain_follows_the_public_suffix_list():
    f = lw.registered_domain
    assert f("a.b.example.com") == ("a.b", "example.com") and f("example.com") == ("", "example.com")
    assert f("x.y.example.co.uk") == ("x.y", "example.co.uk") and f("com") == ("com", "-")
    assert f("a.b.c.ck") == ("a", "b.c.ck") and f("a.www.ck") == ("a", "www.ck")          # wildcard and exception
    assert f("k.customer.github.io") == ("k", "customer.github.io") and f("github.io") == ("", "github.io")
    assert f("12.aabbcc99") == ("12.aabbcc99", "-") and len(f("x" * 60 + ".example.com")[0]) == 41
    assert f("a.b.notarealtld") == ("a", "b.notarealtld")


def slow_units(d):
    """The definition of section 2, written as plain loops."""
    d = d.sort_values("ts").assign(h=lambda x: (x.ts // 3600).astype(int))
    new, last = [], {}
    for t, n in zip(d.ts, d.name_):
        new.append(n not in last or t - last[n] > 86400)
        last[n] = t
    d["new"], rows = new, []
    for (s, r), g in d.groupby(["src", "dom"]):
        for h in sorted(g.h.unique()):
            x = g[(g.h > h - 24) & (g.h <= h)]
            if len(x) < 5:
                continue
            row = {"src": s, "domain": r, "hour": h, "count24": x.name_.nunique()}
            for w in lw.WINDOWS:
                y = x[x.h > h - w]
                row |= {f"log_new_{w}h": np.log1p(y.new.sum()), f"log_bytes_{w}h": np.log1p(y["size"].sum()),
                        f"repeat_{w}h": 1 - y.new.mean()}
            day = d[(d.h > h - 24) & (d.h <= h)]
            row["popularity"] = (day[day.dom == r].src.nunique() - 1) / max(day.src.nunique() - 1, 1)
            rows.append(row)
    return pd.DataFrame(rows)


@pytest.mark.parametrize("seed", [0, 1, 2])
def test_units_equal_the_plain_definition(seed):
    rng = np.random.default_rng(seed)
    n = 900
    d = pd.DataFrame({"ts": rng.uniform(0, 60 * 3600, n), "src": rng.integers(4, size=n), "dom": rng.integers(3, size=n)})
    d.loc[d.src == 3, "ts"] /= 10                                              # one client is active only at the start
    d["name_"], d["size"] = d.dom * 100 + rng.integers(40, size=n), rng.integers(0, 41, size=n)
    got = lw.units(d.ts, d.src, d.dom, d.name_, d["size"], t0=0.0)
    want = slow_units(d)
    cols = ["src", "domain", "hour", "count24", *lw.FEATURES]
    got = got.sort_values(cols[:3])[cols].reset_index(drop=True)
    pd.testing.assert_frame_equal(got, want.sort_values(cols[:3])[cols].reset_index(drop=True), check_dtype=False, atol=1e-5)


def test_a_slow_tunnel_fills_its_windows():
    t = np.arange(144) * 600.0
    u = lw.units(t, np.zeros(144, int), np.zeros(144, int), np.arange(144), np.full(144, 10), t0=0.0)
    x = u.iloc[-1]
    assert np.expm1(x[["log_new_1h", "log_new_6h", "log_new_24h"]].astype(float)).round().tolist() == [6, 36, 144]
    assert x["count24"] == 144 and x["repeat_24h"] == 0 and x["popularity"] == 0 and u["hour"].tolist() == list(range(24))


def test_replay_keeps_order_and_rate():
    ts = np.array([5.0, 1.0, 3.0, 2.0])
    o, t = lw.replay(ts, 600, np.random.default_rng(0))
    assert ts[o].tolist() == [1, 2, 3, 5] and ((np.diff(t) >= 480) & (np.diff(t) <= 720)).all()
    assert len(lw.replay(np.arange(9999.0), 600, np.random.default_rng(0))[0]) == 144


def test_adversary_is_reproducible_and_uses_words_only():
    a, b = list(ad.tunnels(per_cell=1)), list(ad.tunnels(per_cell=1))
    assert len(a) == 32 + 12 and all(np.array_equal(x[2], y[2]) and np.array_equal(x[3], y[3]) for x, y in zip(a, b))
    vocabulary = {p for w in ad.words() for p in w.split("-")} | set(ad.SERVICES) | set(ad.ORDINARY)     # t-shirt, yo-yo
    assert len(ad.words()) == 7776
    for cell, _, t, sub, dom, real in a:
        assert (np.diff(t) >= 0).all() and real.sum() == cell["hours"] * 3600 / ad.GAPS[cell["rate"]]
        assert all(p in vocabulary for s in sub for p in s.replace(".", "-").split("-"))
        assert (t[-1] - t[0]) / 3600 == pytest.approx(cell["hours"], rel=0.15)
        if cell["style"] == "fixed_set":
            assert len(set(sub)) <= 64
