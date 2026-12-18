"""Detector v3 on hand-made data."""
import io

import numpy as np
import pandas as pd
import pytest

from src.data import stream_domainradar as sd


def test_names_are_read_once_across_block_borders():
    raw = b'[{\n\t"_id": {},\n\t"domain_name": "a.example.com",\n\t"tls": {\n\t\t"domain_name": "nested"\n\t}\n},\n{\n\t"_id": {},\n\t"domain_name": "B.org"\n}]'
    for size in (1, 7, 30, len(raw)):
        r = sd.NameReader()
        for i in range(0, len(raw), size):
            r.feed(raw[i:i + size])
        assert r.names == ["a.example.com", "B.org"]


def test_parts_resume_at_the_missing_byte(monkeypatch, tmp_path):
    raw, calls = bytes(range(256)) * 10, []
    monkeypatch.setattr(sd.time, "sleep", lambda s: None)
    monkeypatch.setattr(sd, "PART", 1500)

    class Reply(io.BytesIO):
        status = 206

    def opener(req, timeout):
        a, b = map(int, req.get_header("Range")[6:].split("-"))
        calls.append(a)
        return Reply(raw[a:min(a + 1000, b + 1)])             # the connection drops early each time
    for i in (0, 1):
        assert sd.fetch_part("http://x", len(raw), i, tmp_path, float("inf"), opener)
    assert b"".join(sd.read_parts(tmp_path, 2)) == raw and calls == [0, 1000, 1500, 2500]
    assert sd.fetch_part("http://x", len(raw), 0, tmp_path, 0, opener) and len(calls) == 4   # kept, not fetched again


def test_fast_character_model_equals_the_existing_one():
    from src.tunnel import layers as la
    from src.v3.core import Bigram, Corpus
    subs = ["mail", "www.cdn-12", "", "qzxj9é", "a", "ec2-1-2-3.compute", "ž\U0001f600x", "mail2"]
    train = np.array([0, 1, 4, 5, 7])
    c = Corpus(subs)
    got = Bigram(c, train).features(c, chunk=3)
    assert np.allclose(got, la.bigram_features(subs, [subs[i] for i in train]), atol=1e-12)


def test_percentile_weights_networks_equally():
    from src.v3.core import Percentile
    p = Percentile([0, 1, 2, 3, 10, 20], [1, 1, 1, 1, 5, 5], ["a"] * 4 + ["b"] * 2)
    assert p([0, 4, 15, 99]).tolist() == pytest.approx([0.0, 0.5, 0.75, 1.0])


def test_threshold_respects_weights_in_every_network():
    from src.v3.core import threshold, weighted_fpr
    rng = np.random.default_rng(0)
    s, w, n = rng.random(3000), rng.integers(1, 9, 3000), np.repeat(["a", "b", "c"], 1000)
    s[n == "b"] += 0.5
    t = threshold(s, w, n, 0.01)
    f = [weighted_fpr(s[n == k] >= t, w[n == k]) for k in "abc"]
    assert max(f) <= 0.01 and weighted_fpr(s[n == "b"] >= t - 0.01, w[n == "b"]) > 0.01
    assert threshold([1.0] * 9, [1] * 9, ["a"] * 9) > 1.0             # all tied: no alert


def test_and_needs_both_layers():
    from src.v3.core import rule_scores
    r = rule_scores(np.array([1.0, 0.1]), np.array([0.2, 1.0]), [5, 900])
    assert r["and"].tolist() == [0.2, 0.1] and r["or"].tolist() == [1.0, 1.0] and r["count_rule"].tolist() == [5, 900]


def test_pool_flags_names_of_other_networks():
    from src.data.build_v3_tables import pool_rows
    p = pool_rows(["a.x.com", "b.x.com", "y.com", "a.z.org"], 10, {"Tu": {"a.x.com"}}, {"Tu": {"x.com"}})
    got = {(r.sub, r.in_Tu, r.sfx_Tu) for r in p.itertuples()}
    assert got == {("a", True, True), ("b", False, True), ("a", False, False)}
