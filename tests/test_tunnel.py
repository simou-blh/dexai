"""Two-layer detector: units, features and thresholds on hand-made data."""
import numpy as np
import pandas as pd
import pytest

from src.data.build_tunnel_events import client_address, stream_queries
from src.tunnel import layers as la
from src.tunnel.windows import build_windows, name_pool, split_name, strip_dnscat
from tests.test_korving import dns_query, metadata, packet, pcap_bytes


def test_suffix_rule_uses_the_name_only():
    assert split_name("pabysqty.example.attack") == ("pabysqty", "example.attack")
    assert split_name("onlydomains.com") == ("", "onlydomains.com")
    assert split_name("36861.w35qkg9gcihq4fqafmp9aqivwbcroc28xvv") == ("36861.w35qkg9gcihq4fqafmp9aqivwbcroc28xvv", "-")
    assert split_name(strip_dnscat("dnscat.4bae01f2af")) == ("4bae01f2af", "-")
    assert len(split_name("x" * 60 + ".example.attack")[0]) == 41


def test_windows_count_queries_names_and_rate():
    ts = [0, 1, 2, 3, 4, 10, 61, 62]
    names = ["a.x.com", "b.x.com", "b.x.com", "c.x.com", "a.x.com", "z.y.com", "a.x.com", "b.x.com"]
    win, pairs, tot = build_windows(ts, ["s"] * 8, names, [1, 1, 16, 1, 1, 1, 1, 1], 0.0, "suffix", 10, 42)
    assert tot["windows"] == 3 and tot["eligible"] == tot["sampled"] == 1
    r = win.iloc[0]
    assert (r.n_queries, r.n_unique, r.active_s) == (5, 3, 4.0)
    assert r.q_a == pytest.approx(0.8) and r.q_txt == pytest.approx(0.2)
    assert dict(zip(pairs["sub"], pairs["n_names"])) == {"a": 1, "b": 1, "c": 1}
    win2, _, tot2 = build_windows(ts, ["s"] * 8, names, [1] * 8, 0.0, "source", 10, 42)
    assert tot2["windows"] == 2 and win2.iloc[0].n_queries == 6


def test_names_that_share_a_cut_part_stay_distinct_in_the_count():
    long = "y" * 41
    names = [f"{long}{i}.x.com" for i in range(6)]
    win, pairs, _ = build_windows(range(6), ["s"] * 6, names, [1] * 6, 0.0, "suffix", 10, 42)
    assert win.iloc[0].n_unique == 6 and pairs["n_names"].tolist() == [6]


def test_window_cap_is_bounded_and_repeatable():
    ts = np.repeat(np.arange(50) * 60.0, 5)
    a = build_windows(ts, ["s"] * 250, ["a.x.com"] * 250, [1] * 250, 0.0, "suffix", 7, 42)
    b = build_windows(ts, ["s"] * 250, ["a.x.com"] * 250, [1] * 250, 0.0, "suffix", 7, 42)
    assert len(a[0]) == 7 and a[2]["eligible"] == 50 and a[0].equals(b[0])


def test_name_pool_drops_empty_parts():
    subs, empty, n = name_pool(["x.com", "a.x.com", "a.x.com", "a.y.com"], 10, 42)
    assert subs == ["a"] and n == 3 and empty == pytest.approx(1 / 3)


def test_new_name_features():
    assert la.max_consonant_run("pabysqty") == 6 and la.max_consonant_run("a1b2") == 1
    assert la.alternation("a1b2") == 1.0 and la.alternation("abcd") == 0.0
    X = la.static_features(["pabysqty", "www"])
    assert X.shape == (2, len(la.STATIC)) and np.isfinite(X).all()
    B = la.bigram_features(["qzxj", "mail"], ["mail", "main", "maps"] * 20)
    assert B[0, 0] < B[1, 0] and B[0, 1] >= B[1, 1]


def test_shortcut_rule_drops_a_length_proxy():
    L = np.arange(1, 101, dtype=float)
    X = np.random.default_rng(0).random((100, len(la.NAME_FEATURES)))
    X[:, la.NAME_FEATURES.index("max_consonant_run")] = L * 2
    _, bad = la.failing_features(X, L)
    assert bad == ["max_consonant_run"]


def test_no_forbidden_feature():
    for f in la.NAME_FEATURES + la.WINDOW_FEATURES:
        assert not any(b in f for b in ("len", "art_", "src", "ip", "ts", "suffix", "lab", "capture", "qtype"))


def test_balanced_weights():
    g, y = ["a"] * 10 + ["b"] * 2 + ["n"] * 4, np.array([1] * 12 + [0] * 4)
    w = la.balanced_weights(g, y)
    assert w[:10].sum() == pytest.approx(w[10:12].sum())
    assert w[y == 1].sum() == pytest.approx(w[y == 0].sum()) and w.mean() == pytest.approx(1)


def test_window_features_count_distinct_flagged_names():
    win = pd.DataFrame({"n_queries": [10, 5], "n_unique": [4, 1], "active_s": [0.0, 10.0]})
    X, flagged = la.window_features(win, np.array([0, 0, 1]), np.array([3, 1, 1]), np.array([0.9, 0.1, 0.5]))
    assert flagged.tolist() == [3, 1]
    assert X[0, 1] == pytest.approx(0.75) and X[0, 2] == pytest.approx(0.7)
    assert X[0, 5] == pytest.approx(np.log1p(10)) and X[1, 5] == pytest.approx(np.log1p(0.5))


def test_alert_threshold_holds_in_every_lab():
    s = np.r_[np.linspace(0, 0.5, 1000), np.linspace(0, 0.9, 100)]
    labs = np.array(["U"] * 1000 + ["C"] * 100)
    t = la.alert_threshold(s, labs, 0.005)
    assert (s[labs == "C"] >= t).mean() <= 0.005 and (s[labs == "U"] >= t).mean() <= 0.005
    tied = la.alert_threshold(np.ones(50), ["C"] * 50, 0.005)
    assert tied > 1.0                                # all tied: nothing may alert


def test_monotone_layer_b_increases_with_the_name_layer():
    rng = np.random.default_rng(0)
    X = rng.random((400, 6))
    y = (X[:, 0] + rng.normal(0, 0.2, 400) > 0.5).astype(int)
    m = la.fit_weighted(la.build_model(la.B_CONFIGS[2], 0, la.WINDOW_FEATURES), X, y, np.ones(400))
    grid = np.tile(X[0], (20, 1))
    grid[:, 0] = np.linspace(0, 1, 20)
    assert (np.diff(m.predict_proba(grid)[:, 1]) >= -1e-9).all()


def test_stream_queries_gives_source_and_type(tmp_path):
    import io
    ev = list(stream_queries(io.BytesIO(pcap_bytes([packet(dns_query(b"a.example.attack")),
                                                    packet(dns_query(b"a.example.attack", qr=1))]))))
    assert len(ev) == 1 and ev[0][1:] == ("192.168.0.30", "a.example.attack", 16)


def test_client_address_is_read_from_metadata():
    text = metadata().replace('"name": "iodine_client"', '"name": "iodine_client", "ipv4_address": "192.168.0.30"')
    assert client_address(text) == "192.168.0.30"


def test_rotation_tests_every_benign_capture():
    from src.tunnel.pipeline import rotated_roles
    caps, tested = [f"c{i}" for i in range(6)], set()
    for shift in range(5):
        r = rotated_roles(caps, shift)
        assert sorted(r.values()) == ["A", "A", "B", "test", "test", "val"]
        tested |= {c for c, v in r.items() if v == "test"}
    assert tested == set(caps)


def test_selection_never_uses_the_outer_tool():
    from src.experiments.two_layer_select import choose
    rows = []
    for a, b in ((0, 0), (1, 0)):
        for s in (42, 43):
            for pair, h in (("x+y", "z"), ("x+z", "y"), ("y+z", "x"), ("x+y", "out"), ("x+out", "z")):
                out = "out" in (h, *pair.split("+"))
                rows.append({"a": a, "b": b, "seed": s, "trained_on": pair, "held_out": h,
                             "window_recall": (1.0 - a) if out else 0.5 + 0.1 * a})
    a, b, worst = choose(pd.DataFrame(rows), ["x", "y", "z"])
    assert (a, b) == (1, 0) and worst[(1, 0)] == pytest.approx(0.6)


def test_selection_ties_go_to_the_simpler_configuration():
    from src.experiments.two_layer_select import choose
    rows = [{"a": a, "b": b, "seed": 42, "trained_on": "x+y", "held_out": "z", "window_recall": 0.9}
            for a in (1, 0) for b in (2, 1)]
    assert choose(pd.DataFrame(rows), ["x", "y", "z"])[:2] == (0, 1)


def test_tunnel_without_windows_counts_as_missed():
    from src.tunnel.pipeline import tunnel_recall
    r = tunnel_recall([True, False], ["a", "a"], ["a", "b"])
    assert r.tolist() == [0.5, 0.0]


def test_outer_test_refuses_an_uncommitted_selection(tmp_path):
    from src.experiments.two_layer_outer import require_committed
    f = tmp_path / "selection.json"
    f.write_text("{}")
    with pytest.raises(SystemExit):
        require_committed(f)


def test_balanced_brier_and_ece():
    from src.experiments.two_layer_outer import balanced_brier_ece
    assert balanced_brier_ece([1, 0, 0], [1.0, 0.0, 0.0]) == (0.0, 0.0)
    b, e = balanced_brier_ece([1, 0, 0, 0], [0.5] * 4)
    assert b == pytest.approx(0.25) and e == pytest.approx(0.0)


def _raw_tables():
    tun, ben = [], []
    for m, r in (("two_layer", 1.0), ("count_rule", 0.0)):
        for c, x in (("a", r), ("b", 0.5)):
            tun.append({"seed": 42, "held_out": "t", "key": "suffix", "method": m, "variant": "full", "capture": c,
                        "windows": 2, "recall_locked": x, "recall_equal_fpr": x})
        for lab, n, el in (("CIC", 200, 200), ("UFU", 1000, 4000)):
            ben.append({"seed": 42, "held_out": "t", "key": "suffix", "method": m, "lab": lab, "capture": lab,
                        "scored": n, "false_alarms_locked": 1, "false_alarms_equal_fpr": 2, "threshold_locked": 0.5,
                        "threshold_equal_fpr": 0.4, "eligible": el, "all_windows": el * 10, "client_hours": 8})
    return pd.DataFrame(tun), pd.DataFrame(ben)


def test_summary_target_and_margin():
    from src.experiments import two_layer_summary as su
    tun, ben = _raw_tables()
    s = su.add_target(su.tunnel_table(tun).merge(su.fpr_table(ben), on=su.KEY)).set_index("method")
    assert s.loc["two_layer", "fpr_CIC"] == pytest.approx(0.005) and s.loc["two_layer", "fpr_UFU"] == pytest.approx(0.001)
    assert s.loc["two_layer", "alerts_per_client_hour_UFU"] == pytest.approx(0.5)
    assert bool(s.loc["two_layer", "target_met"]) and not bool(s.loc["count_rule", "target_met"])
    m = su.margin_table(s.reset_index())
    assert m["margin_alerted_locked"].iloc[0] == 0.5 and m["margin_recall_locked"].iloc[0] == 0.5


def test_wilson_interval_of_zero_alarms_is_not_zero():
    from src.experiments.two_layer_summary import wilson
    lo, hi = wilson(0, 200)
    assert lo == 0.0 and 0.015 < hi < 0.025
