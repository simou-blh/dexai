"""Unit tests for the dry-run response planner (synthetic alert windows)."""
import json

import pandas as pd

from src.response.planner import BANNER, NOT_EXECUTED, as_text, firewall_examples, plan

SRC, ATT = "10.0.0.5", "10.0.0.99"


def windows():
    base = {"grouping": "src_only", "split": "test", "session": "s1", "group_key": SRC,
            "src_ip": SRC, "dst_ip": "*", "n_review": 1, "mal_top_dst": ATT, "attack_window": True}
    rows = [
        {**base, "win_start": 0.0, "win_end": 10.0, "first_ts": 1.0, "last_ts": 9.0,
         "n_events": 10, "n_malicious": 9, "n_label1": 9, "alert": True},
        {**base, "win_start": 10.0, "win_end": 20.0, "first_ts": 10.0, "last_ts": 19.0,
         "n_events": 10, "n_malicious": 10, "n_label1": 10, "alert": True},
        {**base, "win_start": 20.0, "win_end": 30.0, "first_ts": 21.0, "last_ts": 29.0,
         "n_events": 10, "n_malicious": 0, "n_label1": 0, "alert": False,
         "mal_top_dst": None, "attack_window": False},
    ]
    return pd.DataFrame(rows)


def test_one_incident_with_evidence():
    recs = plan(windows(), {("src_only", "test"): (10, 5, 0.9)})
    assert len(recs) == 1
    r = recs[0]
    assert r["host"] == SRC and r["destination"] == ATT
    e = r["evidence"]
    assert e["alert_windows"] == 2 and e["events"] == 20 and e["malicious_events"] == 19
    assert e["malicious_share"] == 0.95 and e["review_events"] == 2
    assert e["rule"] == "MALICIOUS count >= 5 and share >= 0.9 per window"
    assert e["duration_s"] == 18.0


def test_recommendation_is_dry_run_and_serialisable():
    r = plan(windows(), {("src_only", "test"): (10, 5, 0.9)})[0]
    assert r["status"] == BANNER
    assert r["example_firewall_rules"]["status"] == NOT_EXECUTED
    assert any("after approval" in a for a in r["suggested_actions"])
    json.dumps(r)                                   # must be valid JSON
    text = as_text(r, 1)
    assert "NOT EXECUTED" in text and "Nothing is blocked" in text


def test_firewall_examples_are_plain_text_with_rollback():
    fw = firewall_examples(SRC, ATT)
    rules = fw["windows_netsh"] + fw["linux_iptables"]
    assert all(isinstance(x, str) for x in rules)
    assert any(ATT in x for x in fw["windows_netsh"])
    assert any("rollback" in x for x in fw["windows_netsh"])
    assert any(x.startswith("iptables -D") for x in fw["linux_iptables"])


def test_no_alert_no_recommendation():
    w = windows().assign(alert=False)
    assert plan(w, {("src_only", "test"): (10, 5, 0.9)}) == []
