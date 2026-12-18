"""Unit tests for the session-level features (synthetic events, no data needed)."""
import math

import numpy as np
import pandas as pd
import pytest

from src.data.build_features import entropy
from src.sessions.features import (FEATURE_SETS, FULL, HEADLINE, NOT_FEATURES, capture_split,
                                   name_table, numeric_first, sessions, share_flagged, visible,
                                   window_ids)


def make_events():
    # capture A: source s1 sends 3 queries in window 0 (2 distinct names) and 1 in window 1;
    # source s2 sends 1 query in window 0. capture B: 2 queries, its own clock.
    return pd.DataFrame({
        "ts": [100.0, 101.0, 105.0, 175.0, 102.0, 5000.0, 5059.0],
        "src_ip": ["s1", "s1", "s1", "s1", "s2", "s1", "s1"],
        "capture": ["A", "A", "A", "A", "A", "B", "B"],
        "qname": ["12.abc.x", "12.abc.x", "www.example.com", "7.zz", "a.b", "q.r", "q.r"],
        "label": [1, 1, 0, 1, 0, 0, 0],
    })


def build(window=60):
    ev = make_events()
    codes, uniq = pd.factorize(ev["qname"])
    info = name_table(uniq)
    return sessions(ev, window, info, codes)


def test_window_ids_restart_per_capture():
    w = window_ids([100, 159.9, 160, 5000, 5061], ["A", "A", "A", "B", "B"], 60)
    assert list(w) == [0, 0, 1, 0, 1]


def test_session_grouping_and_counts():
    t, idx = build(60)
    t = t.set_index(["capture", "src_ip", "window"])
    assert len(t) == 4
    s = t.loc[("A", "s1", 0)]
    assert s["n_events"] == 3 and s["n_unique"] == 2
    assert s["label"] == 1 and s["label_share"] == pytest.approx(2 / 3)
    assert t.loc[("A", "s1", 1), "n_events"] == 1
    assert t.loc[("A", "s2", 0), "label"] == 0
    assert t.loc[("B", "s1", 0), "n_unique"] == 1
    assert len(idx) == len(make_events())


def test_feature_values():
    t, _ = build(60)
    s = t.set_index(["capture", "src_ip", "window"]).loc[("A", "s1", 0)]
    e1, e2 = entropy("12abcx"), entropy("wwwexamplecom")
    m = (2 * e1 + e2) / 3
    assert s["entropy_mean"] == pytest.approx(m)
    assert s["entropy_std"] == pytest.approx(math.sqrt((2 * (e1 - m) ** 2 + (e2 - m) ** 2) / 3))
    assert s["log_query_rate"] == pytest.approx(math.log1p(3 / 60))
    assert s["log_unique_names"] == pytest.approx(math.log1p(2))
    assert s["length_mean"] == pytest.approx((8 + 8 + 15) / 3)
    assert s["numeric_first_share"] == pytest.approx(2 / 3)


def test_name_table_and_helpers():
    info = name_table(["12.abc.x", "www.example.com"])
    assert list(info["numeric_first"]) == [1.0, 0.0]
    assert info.loc[0, "ci_entropy"] == pytest.approx(entropy("12abcx"))
    assert numeric_first("123.a") and not numeric_first("a1.b") and not numeric_first("")
    assert list(visible(["a" * 50, "short"])) == ["a" * 41, "short"]


def test_share_flagged():
    sh = share_flagged([0, 0, 1, 1, 1], [1, 0, 1, 1, 0], 2)
    assert list(sh) == pytest.approx([0.5, 2 / 3])


def test_no_ip_or_timestamp_in_feature_lists():
    assert set(HEADLINE) < set(FULL)
    for cols in FEATURE_SETS.values():
        assert not set(cols) & NOT_FEATURES
        assert not any("ip" in c.split("_") or "ts" == c for c in cols)
    assert not {"length_mean", "length_std", "numeric_first_share"} & set(HEADLINE)


def test_add_relative_own_baseline_and_peers():
    from src.sessions.features import add_relative
    # one source, 5 windows: rates 1,1,1,1 then 3 -> with k=3 only windows 3 and 4 are scored
    t = pd.DataFrame({"capture": "A", "src_ip": "s", "window": range(5),
                      "log_query_rate": [1.0, 1.0, 1.0, 1.0, 3.0],
                      "log_unique_names": [1.0, 2.0, 3.0, 4.0, 5.0]})
    add_relative(t, k=3, min_peers=3, floor=0.1)
    assert t["z_rate_own"].isna().tolist() == [True, True, True, False, False]
    assert t.loc[3, "z_rate_own"] == pytest.approx(0.0)
    assert t.loc[4, "z_rate_own"] == pytest.approx(2.0 / 0.1)      # flat baseline -> floor
    assert t.loc[3, "z_unique_own"] == pytest.approx((4 - 2) / 1.0)  # prev 1,2,3: mean 2, sd 1
    assert t["z_rate_peer"].isna().all()                             # single source: no peers
    # peers: 4 sources in one window, leave-one-out z of the busy one
    p = pd.DataFrame({"capture": "B", "src_ip": list("abcd"), "window": 0,
                      "log_query_rate": [1.0, 2.0, 3.0, 10.0], "log_unique_names": 1.0})
    add_relative(p, k=3, min_peers=3, floor=0.1)
    others = np.array([1.0, 2.0, 3.0])
    assert p.loc[3, "z_rate_peer"] == pytest.approx((10 - others.mean()) / others.std())
    assert p["z_rate_own"].isna().all()


def test_capture_split_disjoint_and_complete():
    attack = [f"a{i}" for i in range(12)]
    benign = [f"b{i}" for i in range(6)]
    for seed in range(5):
        sp = capture_split(attack, benign, seed)
        assert set(sp) == set(attack) | set(benign)          # every capture exactly once
        parts = pd.Series(sp)
        assert (parts[attack].value_counts().to_dict() == {"train": 8, "val": 2, "test": 2})
        assert (parts[benign].value_counts().to_dict() == {"train": 4, "val": 1, "test": 1})
    assert capture_split(attack, benign, 1) == capture_split(attack, benign, 1)
    with pytest.raises(ValueError):
        capture_split(attack[:5], benign, 0)
