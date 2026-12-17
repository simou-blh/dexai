"""Unit tests for the seed-stability and cross-dataset helpers (small arrays)."""
import numpy as np
import pandas as pd
import pytest

from src.data.build_ufu_table import label_from_name
from src.experiments.cross_dataset import visible_view
from src.experiments.seed_stability import target_met
from src.reliability.selective_classification import select_threshold


def test_threshold_fallback_is_flagged():
    y, p = np.array([0, 0, 1, 1]), np.array([0.9999, 0.0001, 0.9999, 0.9999])
    tau = select_threshold(y, p, 0.005, [0.5, 0.9, 0.999])
    assert tau == 0.999 and not target_met(y, p, tau, 0.005)
    assert target_met(y, np.array([0.1, 0.1, 0.9, 0.9]), 0.5, 0.005)


def test_visible_view_cuts_dedups_and_drops_ambiguous():
    df = pd.DataFrame({"qname": ["abcdeX", "abcdeY", "zz", "zz", "same1", "same2"],
                       "label": [1, 1, 0, 1, 0, 0]})
    v, ambiguous = visible_view(df, 5)
    assert sorted(v["qname"]) == ["abcde", "same1", "same2"] and ambiguous == 1
    full, _ = visible_view(df, None)
    assert "abcdeX" in set(full["qname"])


def test_label_from_name():
    assert label_from_name("Do53_Exfiltration_001.pcap") == 1
    assert label_from_name("Do53_Benign_001.pcap") == 0
    with pytest.raises(ValueError):
        label_from_name("capture.pcap")
