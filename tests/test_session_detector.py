"""Tests for the session-detector experiment helpers and the UFU event builder."""
import ast
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.data.build_ufu_events import event_label
from src.experiments.session_detector import metrics, per_query_training
from src.sessions.features import CI_COLUMNS, name_table

ROOT = Path(__file__).resolve().parents[1]


def test_metrics_threshold_and_missing_classes():
    m = metrics([1, 1, 0, 0], [0.9, 0.4, 0.6, 0.1])
    assert m["recall"] == 0.5 and m["fpr"] == 0.5 and m["n_pos"] == 2 and m["n_neg"] == 2
    only_pos = metrics([1, 1], [0.7, 0.2])
    assert only_pos["recall"] == 0.5 and np.isnan(only_pos["fpr"]) and np.isnan(only_pos["roc_auc"])


def test_per_query_training_uses_train_only_and_drops_ambiguous():
    names = ["12.abc", "www.a.com", "x.y", "zz.top"]
    info = name_table(names)
    codes = np.array([0, 0, 1, 2, 2, 3])
    labels = np.array([1, 1, 0, 0, 1, 0])          # name 2 has both labels
    train = np.array([True, True, True, True, True, False])  # name 3 only outside train
    X, y = per_query_training(codes, labels, train, info)
    assert len(y) == 2 and sorted(y.tolist()) == [0, 1]
    assert X.shape == (2, len(CI_COLUMNS))


def test_ufu_event_label():
    assert event_label(1, "dnscat.abcdef") == 1
    assert event_label(1, "DNSCAT.ABC") == 1
    assert event_label(1, "ubuntu.com") == 0          # background lookup in an exfil capture
    assert event_label(0, "dnscat.abcdef") == 0       # benign capture


@pytest.mark.parametrize("rel", ["src/sessions/features.py", "src/experiments/session_detector.py"])
def test_session_code_has_no_network_or_process_imports(rel):
    tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module.split(".")[0])
    assert not mods & {"socket", "subprocess", "requests", "urllib", "http", "tldextract"}
