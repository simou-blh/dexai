"""Unit tests for the SHAP helpers (synthetic data)."""
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from src.explainability.shap_analysis import importance_share, shap_values_positive


def test_logreg_shap_is_additive():
    rng = np.random.default_rng(0)
    X = rng.normal(size=(300, 4))
    y = (X[:, 0] + 0.5 * X[:, 1] > 0).astype(int)
    m = make_pipeline(StandardScaler(), LogisticRegression()).fit(X, y)
    sv = shap_values_positive(m, X, "logreg")
    lr = m.steps[-1][1]
    assert np.allclose(sv.sum(axis=1) + lr.intercept_[0], m.decision_function(X))


def test_importance_share_sums_to_one():
    sv = np.array([[1.0, -1.0], [3.0, 1.0]])
    assert np.isclose(importance_share(sv).sum(), 1.0)