"""XGBoost detector."""
from xgboost import XGBClassifier


def build_xgboost(cfg, seed):
    p = cfg["training"]["models"]["xgboost"]
    return XGBClassifier(
        n_estimators=p["n_estimators"], max_depth=p["max_depth"],
        learning_rate=p["learning_rate"], n_jobs=p["n_jobs"],
        random_state=seed, eval_metric="logloss", tree_method="hist",
    )