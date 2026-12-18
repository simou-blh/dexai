"""Tests for the encoding-robustness features, model variants and validation guard."""
import ast
import math
from pathlib import Path

import numpy as np
import pytest

from src.robust.features import (ARTIFACT_FEATURES, BigramLM, longest_label, shortcut_check,
                                 synthetic_attacks)
from src.robust.models import CURRENT, MONOTONE, build, feature_columns, grid, name

ROOT = Path(__file__).resolve().parents[1]


def test_bigram_lm_scores_benign_like_names_higher():
    lm = BigramLM().fit(["google.com", "mail.google.com", "www.example.com", "docs.google.com"])
    s = lm.score(["maps.google.com", "x9q2kz7v.example.com"])
    assert s[0] > s[1]
    # add-one smoothing: probabilities per row sum to 1, unseen characters stay finite
    assert np.allclose((2.0 ** lm.logp).sum(axis=1), 1.0)
    assert np.isfinite(lm.score(["\u00e9\u00e9\u00e9"])).all()


def test_bigram_lm_exact_value_on_tiny_corpus():
    lm = BigramLM().fit(["ab"])          # symbols: unk, start, end, a, b -> V = 5
    # transitions of "ab": ^a, ab, b$, each seen once; each row with one count -> (1+1)/(1+5)
    assert lm.score(["ab"])[0] == pytest.approx(math.log2(2 / 6))


def test_longest_label():
    assert longest_label("12.abcdef.example.com") == 7
    assert longest_label("") == 0


def test_shortcut_check_flags_length_proxy_and_artifacts():
    rng = np.random.default_rng(0)
    n = 400
    lengths = rng.integers(5, 41, n).astype(float)
    labels = (rng.random(n) < 0.5).astype(int)
    lengths[labels == 1] = 41
    proxy = shortcut_check("proxy", lengths + rng.normal(0, 0.1, n), labels, lengths)
    noise = shortcut_check("noise", rng.random(n), labels, lengths)
    art = shortcut_check("longest_label", rng.random(n), labels, lengths)
    assert proxy["fails_shortcut_check"] and not noise["fails_shortcut_check"]
    assert art["fails_shortcut_check"] and "longest_label" in ARTIFACT_FEATURES


def test_synthetic_attacks_layouts_and_length():
    names = synthetic_attacks(["hex", "base32"], 400, seed=3)
    assert len(names) == 400 and all(len(q) <= 41 for q in names)
    numbered = [q for q in names if q.split(".")[0].isdigit()]
    assert 150 <= len(numbered) <= 250        # about half with a chunk number
    assert synthetic_attacks(["hex"], 10, 1) == synthetic_attacks(["hex"], 10, 1)
    assert synthetic_attacks([], 10, 1) == []


def test_monotone_constraints_follow_the_requested_directions():
    assert MONOTONE == {"ci_entropy": 1, "ci_digit_ratio": 1, "ci_special_ratio": 0,
                        "ci_unique_char_ratio": 1, "ci_vowel_ratio": -1, "ci_max_digit_run": 1}
    cfg = {"family": "xgboost", "max_depth": 3, "n_estimators": 10, "monotone": True, "bigram": True}
    m = build(cfg, 0)
    assert m.get_params()["monotone_constraints"] == "(1,1,0,1,-1,1,0)"
    assert feature_columns(cfg)[-1] == "bigram_llh"


def test_grid_never_contains_the_artifact_feature():
    g = grid()
    assert len(g) == 52 and len({name(c) for c in g}) == 52
    assert not any(c.get("longest_label") for c in g)
    assert set(CURRENT) == {"logreg", "random_forest", "xgboost"}


def test_validation_module_never_touches_the_independent_test_data():
    tree = ast.parse((ROOT / "src/experiments/robust_validation.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            assert "ufu" not in node.module.lower() and "cross_dataset" not in node.module
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert "ufu" not in node.value.lower()
        if isinstance(node, ast.Name):
            assert "ufu" not in node.id.lower()
