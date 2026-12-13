"""Unit tests for calibration and selective classification (synthetic arrays)."""
import numpy as np

from src.evaluation.calibration_metrics import expected_calibration_error
from src.evaluation.selective_metrics import selective_report
from src.reliability.calibration import Calibrator
from src.reliability.selective_classification import decide, select_threshold


def test_decide_three_outcomes():
    out = decide([0.99, 0.01, 0.55, 0.45], 0.9)
    assert list(out) == ["MALICIOUS", "BENIGN", "REVIEW", "REVIEW"]


def test_selective_report_counts():
    y = np.array([1, 0, 1, 0])
    p = np.array([0.95, 0.05, 0.4, 0.6])
    strict = selective_report(y, p, 0.9)
    assert strict["coverage"] == 0.5 and strict["selective_risk"] == 0.0
    loose = selective_report(y, p, 0.5)
    assert loose["coverage"] == 1.0 and loose["selective_risk"] == 0.5


def test_select_threshold_smallest_meeting_target():
    y = np.array([1, 1, 0, 0, 1, 0])
    p = np.array([0.99, 0.98, 0.02, 0.01, 0.6, 0.55])
    assert select_threshold(y, p, 0.0, [0.5, 0.6, 0.7, 0.9]) == 0.6


def test_isotonic_reduces_ece_on_distorted_scores():
    rng = np.random.default_rng(0)
    p_true = rng.uniform(0, 1, 5000)
    y = (rng.uniform(0, 1, 5000) < p_true).astype(int)
    p_raw = p_true ** 3
    cal = Calibrator("isotonic").fit(p_raw, y)
    assert expected_calibration_error(y, cal.predict(p_raw)) < expected_calibration_error(y, p_raw)