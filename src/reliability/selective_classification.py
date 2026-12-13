"""Selective classification with BENIGN / MALICIOUS / REVIEW outcomes.

REVIEW means "abstain under the configured policy"; it is not an attack label.
Thresholds are selected on validation data only.
"""
import numpy as np

from src.evaluation.selective_metrics import confidence, selective_report


def decide(p, tau):
    p = np.asarray(p, dtype=float)
    out = np.where(p >= 0.5, "MALICIOUS", "BENIGN").astype(object)
    out[confidence(p) < tau] = "REVIEW"
    return out


def select_threshold(y_val, p_val, target_risk, taus):
    """Smallest tau in `taus` (largest coverage) with val selective risk <= target."""
    for t in sorted(taus):
        r = selective_report(y_val, p_val, t)
        if r["coverage"] == 0:
            break
        if r["selective_risk"] <= target_risk:
            return float(t)
    return float(max(taus))