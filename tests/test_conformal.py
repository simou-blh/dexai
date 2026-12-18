"""Unit tests for split conformal prediction (policy C)."""
import math

import numpy as np
import pytest

from src.evaluation.selective_metrics import confidence
from src.reliability.conformal import SplitConformal, conformal_quantile, conformal_report


def test_quantile_is_finite_sample_corrected():
    scores = np.arange(1, 100) / 100.0           # 99 scores: 0.01 .. 0.99
    # ceil(100 * 0.9) = 90 -> the 90th smallest score
    assert conformal_quantile(scores, 0.1) == pytest.approx(0.90)


def test_quantile_is_infinite_when_calibration_set_too_small():
    assert conformal_quantile([0.1, 0.2, 0.3], 0.01) == math.inf


def test_sets_map_to_three_decisions():
    c = SplitConformal(0.1)
    c.q = {0: 0.2, 1: 0.2}
    # p=0.95: only 1 -> MALICIOUS; p=0.05: only 0 -> BENIGN; p=0.5: none -> REVIEW
    assert list(c.decide([0.95, 0.05, 0.5])) == ["MALICIOUS", "BENIGN", "REVIEW"]
    c.q = {0: 0.7, 1: 0.7}
    assert list(c.decide([0.5])) == ["REVIEW"]              # both labels -> REVIEW
    sets = c.predict_sets([0.5])
    assert sets.sum() == 2


def test_infinite_quantile_sends_everything_to_review():
    c = SplitConformal(0.001).fit([0.9, 0.1], [1, 0])
    assert set(c.decide([0.99, 0.01, 0.6])) == {"REVIEW"}


def synthetic(n, rng):
    """Exchangeable data: a noisy score and labels drawn from it."""
    p = rng.beta(0.6, 0.6, size=n)
    y = (rng.random(n) < p).astype(int)
    return p, y


@pytest.mark.parametrize("alpha", [0.05, 0.1, 0.2])
def test_marginal_coverage_holds_on_exchangeable_data(alpha):
    rng = np.random.default_rng(0)
    covs = []
    for _ in range(40):
        pc, yc = synthetic(500, rng)
        pt, yt = synthetic(2000, rng)
        c = SplitConformal(alpha).fit(pc, yc)
        covs.append(conformal_report(yt, pt, c)["set_coverage"])
    assert np.mean(covs) >= 1 - alpha - 0.01


def test_mondrian_coverage_holds_per_class():
    rng = np.random.default_rng(1)
    cov0, cov1 = [], []
    for _ in range(40):
        pc, yc = synthetic(800, rng)
        pt, yt = synthetic(2000, rng)
        c = SplitConformal(0.1, mondrian=True).fit(pc, yc)
        s = c.predict_sets(pt)
        cov0.append(s[yt == 0, 0].mean())
        cov1.append(s[yt == 1, 1].mean())
    assert np.mean(cov0) >= 0.89 and np.mean(cov1) >= 0.89


def test_standard_variant_equals_a_confidence_threshold():
    rng = np.random.default_rng(2)
    pc, yc = synthetic(2000, rng)
    c = SplitConformal(0.3).fit(pc, yc)
    q = c.q[1]
    assert q < 0.5
    pt, _ = synthetic(1000, rng)
    accepted = c.decide(pt) != "REVIEW"
    assert np.array_equal(accepted, confidence(pt) >= 1 - q)


def test_report_counts_review_by_class():
    c = SplitConformal(0.1)
    c.q = {0: 0.2, 1: 0.2}
    r = conformal_report([1, 1, 0, 0], [0.95, 0.5, 0.05, 0.5], c)
    assert r["coverage"] == 0.5
    assert r["review_attack"] == 0.5 and r["review_benign"] == 0.5
    assert r["selective_risk"] == 0.0 and r["missed_attack"] == 0.0


def test_alpha_must_be_a_probability():
    with pytest.raises(ValueError):
        SplitConformal(0.0)
