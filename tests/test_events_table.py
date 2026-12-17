"""Unit tests for the event-table label rule (no PCAPs needed)."""
from src.data.build_events_table import COLUMNS, rule_label
from src.data.inspect_exfil_rule import TRUNC


def test_chunk_to_attacker_domain_is_positive():
    assert rule_label("12.QmFzZTY0.cicresearch.ca") == ("12.QmFzZTY0.cicresearch.ca", 1)


def test_truncated_chunk_is_positive_and_marker_is_removed():
    visible, label = rule_label("37.aGVsbG8gd29ybGQ" + TRUNC)
    assert label == 1
    assert visible == "37.aGVsbG8gd29ybGQ"


def test_init_label_is_positive():
    assert rule_label("init.abc.cicresearch.ca")[1] == 1


def test_ordinary_names_are_negative():
    assert rule_label("www.google.com")[1] == 0
    assert rule_label("12.example.com")[1] == 0          # numeric label, other domain, not cut
    assert rule_label("mail.example.com" + TRUNC)[1] == 0  # cut, but not an init/chunk label


def test_ip_columns_are_grouping_keys_present_in_schema():
    for col in ("src_ip", "dst_ip", "rule_label", "session"):
        assert col in COLUMNS
