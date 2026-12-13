"""Calibration metrics for binary classifiers (Brier score, ECE)."""
import numpy as np
from sklearn.metrics import brier_score_loss


def brier(y_true, proba):
    return float(brier_score_loss(y_true, proba))


def expected_calibration_error(y_true, proba, n_bins=10):
    """ECE on predicted-class confidence (range [0.5, 1]), equal-width bins."""
    y = np.asarray(y_true)
    p = np.asarray(proba, dtype=float)
    pred = (p >= 0.5).astype(int)
    conf = np.where(pred == 1, p, 1.0 - p)
    correct = (pred == y).astype(float)
    edges = np.linspace(0.5, 1.0, n_bins + 1)
    idx = np.clip(np.digitize(conf, edges[1:-1]), 0, n_bins - 1)
    ece = 0.0
    for b in range(n_bins):
        m = idx == b
        if m.any():
            ece += m.mean() * abs(correct[m].mean() - conf[m].mean())
    return float(ece)