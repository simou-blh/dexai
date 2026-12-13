"""Selective-classification metrics: coverage, selective risk, risk-coverage."""
import numpy as np


def confidence(p):
    p = np.asarray(p, dtype=float)
    return np.maximum(p, 1.0 - p)


def selective_report(y_true, p, tau):
    """Accept a prediction when confidence >= tau; otherwise it goes to REVIEW."""
    y = np.asarray(y_true)
    p = np.asarray(p, dtype=float)
    pred = (p >= 0.5).astype(int)
    accepted = confidence(p) >= tau
    err = pred != y
    n_acc = int(accepted.sum())
    return {
        "tau": float(tau),
        "coverage": n_acc / len(y),
        "review_pct": 100.0 * (1.0 - n_acc / len(y)),
        "selective_risk": float(err[accepted].mean()) if n_acc else 0.0,
        "accepted_fn": int((err & accepted & (y == 1)).sum()),
        "accepted_fp": int((err & accepted & (y == 0)).sum()),
        "overall_risk": float(err.mean()),
    }