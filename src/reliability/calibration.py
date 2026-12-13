"""Post-hoc probability calibration: sigmoid (Platt) and isotonic.

Fit on validation data only, never on the test set. "none" is the identity.
"""
import numpy as np
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression

EPS = 1e-6
METHODS = ("none", "sigmoid", "isotonic")


def _logit(p):
    p = np.clip(np.asarray(p, dtype=float), EPS, 1.0 - EPS)
    return np.log(p / (1.0 - p))


class Calibrator:
    """Maps raw positive-class probabilities to calibrated ones."""

    def __init__(self, method):
        if method not in METHODS:
            raise ValueError(f"unknown method: {method}")
        self.method = method

    def fit(self, p_raw, y):
        if self.method == "sigmoid":
            self.model_ = LogisticRegression(max_iter=1000)
            self.model_.fit(_logit(p_raw).reshape(-1, 1), y)
        elif self.method == "isotonic":
            self.model_ = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip")
            self.model_.fit(np.asarray(p_raw, dtype=float), y)
        return self

    def predict(self, p_raw):
        p_raw = np.asarray(p_raw, dtype=float)
        if self.method == "none":
            return p_raw
        if self.method == "sigmoid":
            return self.model_.predict_proba(_logit(p_raw).reshape(-1, 1))[:, 1]
        return self.model_.predict(p_raw)