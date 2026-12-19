"""Host attribution on made-up decisions: grouping, REVIEW, masking, text only."""
import pandas as pd

from src.response import attribution as at


def row(detector, host, domain, start, decision="MALICIOUS"):
    return {"detector": detector, "host": host, "domain": domain, "start": start, "end": start + 1, "decision": decision}


def incident(domain="real.org"):
    e = {"v3": {"windows": 3, "median_queries": 90, "median_names": 80, "name_percentile": .999, "volume_percentile": .99,
                "name_shap": {"ci_entropy": 2., "alternation": -1.}, "volume_shap": {"log_rate": 1.}},
         "v6": {"units": 4, "count": 90, "limit": 40, "high_hours": 6, "k": 4, "n": 6, "info_bytes": 300.}}
    r = pd.DataFrame([row("v3", "A", domain, 1), row("v6", "A", domain, 2)])
    return at.describe(at.incidents(r), r, lambda rows: e)[0]


def test_grouping_by_host_domain_and_time():
    r = pd.DataFrame([row("v6", "A", "x.com", 1), row("v3", "A", "x.com", 2.5), row("v6", "A", "x.com", 20), row("v3", "B", "x.com", 2), row("v3", "B", "y.com", 2)])
    i = at.incidents(r)
    assert [(x["host"], x["domain"], x["start_h"], x["end_h"]) for x in i] == [("A", "x.com", 1, 3.5), ("A", "x.com", 20, 21), ("B", "x.com", 2, 3), ("B", "y.com", 2, 3)]
    assert i[0]["alerts"] == {"v3": 1, "v6": 1} and i[0]["rows"] == [0, 1]
    h = at.rank_hosts(i)
    assert h["host"].tolist() == ["A", "B"] and h["detectors"].tolist() == [2, 1]


def test_review_never_alerts():
    only = pd.DataFrame([row("v6", "A", "x.com", h, d) for h in range(50) for d in ("REVIEW", "BENIGN")])
    assert at.incidents(only) == [] and at.incidents(only.iloc[:0]) == [] and at.rank_hosts([]).empty
    r = pd.DataFrame([row("v6", "A", "x.com", 1), row("v6", "A", "x.com", 5, "REVIEW"), row("v6", "A", "x.com", 1.5, "REVIEW"), row("v6", "A", "x.com", 10)])
    i = at.incidents(r)
    assert len(i) == 2 and i[0]["end_h"] == 2 and i[0]["review_rows"] == 1                       # REVIEW does not join two incidents
    assert at.votes_to_decision([0, 1, 2, 3, 5]).tolist() == ["BENIGN", "REVIEW", "REVIEW", "MALICIOUS", "MALICIOUS"]


def test_reasons_and_rules_are_text_marked_not_executed():
    i = incident()
    text = " ".join(i["reasons"])
    assert "entropy" in text and "switching" not in text and "90 rarely repeated names" in text
    assert "DEXAI does neither" in " ".join(i["recommendations"])
    assert i["suggested_rules"]["status"].startswith("NOT EXECUTED") and "real.org CNAME ." in i["suggested_rules"]["resolver zone (RPZ)"]


def test_rules_never_repeat_unusual_text_from_the_traffic():
    r = at.suggested_rules("10.0.0.1; reboot", "evil.com\nallow all")
    assert ";" not in r["firewall"] and "allow" not in str(r) and "<domain>" in str(r) and "<address of" in r["firewall"]
    assert "from 10.0.0.7 to" in at.suggested_rules("10.0.0.7", "a.com")["firewall"]


def test_masking_hides_real_domains():
    a, b = at.mask([incident(), incident("t1.test")], lambda d: d.endswith(".test"))
    assert "real.org" not in str(a) and a["domain"] == "real domain 1" and b["domain"] == "t1.test" and "t1.test" in str(b["suggested_rules"])
