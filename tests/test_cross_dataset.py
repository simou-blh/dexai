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


def test_load_ufu_lowmem_matches_load_ufu(tmp_path, monkeypatch):
    import pyarrow as pa
    import pyarrow.parquet as pq

    from src.experiments import cross_dataset as cd

    rng = np.random.default_rng(0)
    pos = [f"dnscat.{rng.integers(0, 60):x}abc" for _ in range(300)]
    neg = [f"host{rng.integers(0, 40)}.example.com" for _ in range(200)]
    noise = ["ubuntu.com", "Ubuntu.com"] * 5
    df = pd.DataFrame({"qname": pos + neg + noise,
                       "n_queries": 1, "source_file": "f",
                       "label": [1] * 300 + [0] * 200 + [1] * 10})
    df = df.sample(frac=1, random_state=1).reset_index(drop=True)
    path = tmp_path / "u.parquet"
    pq.write_table(pa.Table.from_pandas(df, preserve_index=False), path, row_group_size=97)
    monkeypatch.setattr(cd, "MAX_EXFIL", 25)
    for seed in (42, 43):
        a, na = cd.load_ufu(path, seed)
        b, nb = cd.load_ufu_lowmem(path, seed)
        assert na == nb
        pd.testing.assert_frame_equal(a.astype({"qname": str}), b, check_dtype=False)
