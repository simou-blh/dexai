"""Random Forest detector."""
from sklearn.ensemble import RandomForestClassifier


def build_random_forest(cfg, seed):
    p = cfg["training"]["models"]["random_forest"]
    return RandomForestClassifier(
        n_estimators=p["n_estimators"], max_depth=p["max_depth"],
        n_jobs=p["n_jobs"], random_state=seed,
    )