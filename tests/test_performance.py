"""Unit tests for the computational-metrics helpers."""
from src.evaluation.performance_metrics import median_time, model_size_kb, ms_per_1000, rss_mb


def test_median_time_returns_result():
    t, r = median_time(lambda: 42, repeats=3)
    assert r == 42 and t >= 0.0


def test_ms_per_1000_conversion():
    assert abs(ms_per_1000(1.0, 1000) - 1000.0) < 1e-9


def test_size_and_rss_positive():
    assert model_size_kb({"a": list(range(100))}) > 0
    assert rss_mb() > 0