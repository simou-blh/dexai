"""Split (inductive) conformal prediction for the binary detector: policy C.

Nonconformity score of a labelled point: s = 1 - p_hat(y | x), where p_hat is the
model's probability for the TRUE label (LAC score). The threshold q_hat is the
ceil((n + 1)(1 - alpha))-th smallest score of a calibration set that the model
did not see (here: the validation split). A test point gets the prediction set

    C(x) = { y in {0, 1} : 1 - p_hat(y | x) <= q_hat }.

Decision: C = {1} -> MALICIOUS, C = {0} -> BENIGN, C = {0, 1} or C = {} -> REVIEW.

Guarantee (only if calibration and test points are exchangeable, i.e. come from
the same distribution): P(y in C(x)) >= 1 - alpha. Every accepted error and every
empty set is a case with y not in C(x), so the share of ALL test points that are
accepted wrongly is at most alpha. This is not the same as selective risk
(errors among accepted points), which policies A and B target.

Mondrian (class-conditional) variant: one q_hat per true class, giving
P(y in C(x) | y = k) >= 1 - alpha for each class k separately.

For a binary problem with this score the standard variant is equivalent to a
confidence threshold (tau = 1 - q_hat when q_hat < 0.5); the Mondrian variant gives
two different thresholds, one per class.
"""
import math

import numpy as np

LABELS = (0, 1)


def conformal_quantile(scores, alpha):
    """Finite-sample conformal quantile; +inf when the calibration set is too small."""
    s = np.sort(np.asarray(scores, dtype=float))
    n = len(s)
    if n == 0:
        return math.inf
    k = math.ceil((n + 1) * (1 - alpha))
    return math.inf if k > n else float(s[k - 1])


class SplitConformal:
    def __init__(self, alpha, mondrian=False):
        if not 0 < alpha < 1:
            raise ValueError("alpha must be in (0, 1)")
        self.alpha = float(alpha)
        self.mondrian = bool(mondrian)
        self.q = None

    def fit(self, p_cal, y_cal):
        p = np.asarray(p_cal, dtype=float)
        y = np.asarray(y_cal).astype(int)
        score = np.where(y == 1, 1.0 - p, p)          # 1 - p_hat(true label)
        if self.mondrian:
            self.q = {k: conformal_quantile(score[y == k], self.alpha) for k in LABELS}
        else:
            q = conformal_quantile(score, self.alpha)
            self.q = {k: q for k in LABELS}
        return self

    def predict_sets(self, p):
        """Boolean (n, 2) array: column k says whether label k is in the set."""
        if self.q is None:
            raise RuntimeError("fit first")
        p = np.asarray(p, dtype=float)
        in1 = (1.0 - p) <= self.q[1]
        in0 = p <= self.q[0]
        return np.column_stack([in0, in1])

    def decide(self, p):
        sets = self.predict_sets(p)
        out = np.full(len(sets), "REVIEW", dtype=object)
        out[sets[:, 1] & ~sets[:, 0]] = "MALICIOUS"
        out[sets[:, 0] & ~sets[:, 1]] = "BENIGN"
        return out


def conformal_report(y_true, p, model):
    """Selective metrics of a fitted SplitConformal, comparable with policies A and B."""
    y = np.asarray(y_true).astype(int)
    sets = model.predict_sets(p)
    dec = model.decide(p)
    acc = dec != "REVIEW"
    pred = (dec == "MALICIOUS").astype(int)
    err = acc & (pred != y)
    n_acc = int(acc.sum())
    size = sets.sum(axis=1)
    return {
        "coverage": n_acc / len(y),
        "selective_risk": float(err[acc].mean()) if n_acc else 0.0,
        "accepted_error_share": float(err.mean()),
        "review_benign": float((~acc)[y == 0].mean()) if (y == 0).any() else np.nan,
        "review_attack": float((~acc)[y == 1].mean()) if (y == 1).any() else np.nan,
        "missed_attack": float((acc & (pred == 0))[y == 1].mean()) if (y == 1).any() else np.nan,
        "set_coverage": float(sets[np.arange(len(y)), y].mean()),
        "empty_sets": float((size == 0).mean()),
        "double_sets": float((size == 2).mean()),
    }
