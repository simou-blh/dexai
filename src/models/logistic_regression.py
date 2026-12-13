"""Logistic Regression baseline detector (scaled inputs)."""
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler


def build_logistic_regression(cfg, seed):
    p = cfg["training"]["models"]["logistic_regression"]
    return make_pipeline(
        StandardScaler(),
        LogisticRegression(max_iter=p["max_iter"], C=p["C"], random_state=seed),
    )