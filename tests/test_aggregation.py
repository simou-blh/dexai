"""Unit tests for src.response.aggregation on small synthetic event tables."""
import numpy as np
import pandas as pd

from src.response.aggregation import (TEST_SESSIONS, VAL_SESSIONS, apply_alert, choose_setting,
                                      evaluate, merge_incidents, window_table)

SRC, ATT, DNS = "10.0.0.5", "10.0.0.99", "8.8.8.8"


def ev(ts, session, decision, label, dst):
    return {"ts": float(ts), "session": session, "src_ip": SRC, "dst_ip": dst,
            "decision": decision, "rule_label": label}


def synthetic():
    rows = [ev(100 + i, "att", "MALICIOUS", 1, ATT) for i in range(20)]      # attack burst
    rows += [ev(100 + i, "att", "BENIGN", 0, DNS) for i in range(0, 20, 4)]  # background
    rows += [ev(t, "ben", "BENIGN", 0, DNS) for t in range(0, 120, 2)]
    rows += [ev(50, "ben", "MALICIOUS", 0, DNS)]                             # one false positive
    return pd.DataFrame(rows)


def test_window_counts_and_attack_flag():
    w = window_table(synthetic(), 60, ["src_ip", "dst_ip"])
    att = w[(w["session"] == "att") & (w["dst_ip"] == ATT)]
    assert att["n_malicious"].sum() == 20
    assert att["attack_window"].all()
    assert not w[w["session"] == "ben"]["attack_window"].any()


def test_alert_rule_needs_count_and_share():
    w = window_table(synthetic(), 60, ["src_ip"])
    a = apply_alert(w, 5, 0.5)
    assert a[w["session"] == "att"].any()
    assert not a[w["session"] == "ben"].any()        # 1 malicious of 31 events
    assert apply_alert(w, 1, 0.0)[w["session"] == "ben"].any()


def test_review_never_triggers_an_alert():
    e = pd.DataFrame([ev(10 + i, "s", "REVIEW", 1, ATT) for i in range(30)])
    w = window_table(e, 60, ["src_ip"])
    assert not apply_alert(w, 1, 0.0).any()


def test_delay_missed_and_false_alerts():
    e = synthetic()
    w = window_table(e, 60, ["src_ip"])
    s, sess = evaluate(w, apply_alert(w, 5, 0.5), e, 60)
    assert s["missed_sessions"] == 0
    # first attack event at t=100, its 60 s window [60, 120) ends at 120
    assert sess.loc[sess["session"] == "att", "delay_s"].iloc[0] == 20.0
    assert s["false_alert_windows"] == 0

    s2, sess2 = evaluate(w, apply_alert(w, 1, 0.0), e, 60)
    assert s2["false_alert_windows"] >= 1
    s3, _ = evaluate(w, apply_alert(w, 1000, 0.0), e, 60)
    assert s3["missed_sessions"] == 1 and np.isnan(s3["delay_mean_s"])


def test_choose_setting_prefers_zero_false_alerts_then_delay():
    grid = pd.DataFrame([
        {"window": 10, "n_min": 1, "share_min": 0.1, "false_alert_windows": 3, "missed_sessions": 0, "delay_mean_s": 1.0},
        {"window": 60, "n_min": 5, "share_min": 0.5, "false_alert_windows": 0, "missed_sessions": 0, "delay_mean_s": 30.0},
        {"window": 30, "n_min": 5, "share_min": 0.5, "false_alert_windows": 0, "missed_sessions": 0, "delay_mean_s": 12.0},
        {"window": 10, "n_min": 50, "share_min": 0.9, "false_alert_windows": 0, "missed_sessions": 2, "delay_mean_s": 5.0},
    ])
    best = choose_setting(grid)
    assert (best["window"], best["n_min"]) == (30, 5)
    assert choose_setting(grid[grid["false_alert_windows"] > 0]) is None


def test_merge_incidents_joins_close_windows_only():
    w = pd.DataFrame({
        "session": ["s"] * 3, "group_key": [SRC] * 3, "src_ip": [SRC] * 3,
        "win_start": [0.0, 10.0, 1000.0], "win_end": [10.0, 20.0, 1010.0],
        "first_ts": [1.0, 11.0, 1001.0], "last_ts": [9.0, 19.0, 1009.0],
        "n_events": [10, 10, 10], "n_malicious": [9, 8, 7], "n_review": [0, 0, 0],
        "n_label1": [9, 8, 7], "mal_top_dst": [ATT] * 3, "alert": [True, True, True]})
    inc = merge_incidents(w, gap=300)
    assert len(inc) == 2
    assert inc[0]["windows"] == 2 and inc[0]["n_malicious"] == 17
    assert inc[0]["dst_counts"] == {ATT: 17}


def test_validation_and_test_sessions_are_disjoint():
    assert set(VAL_SESSIONS).isdisjoint(TEST_SESSIONS)
    assert "benign_1" in VAL_SESSIONS and "benign_2" in TEST_SESSIONS
