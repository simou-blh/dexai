"""Model variants searched by the leave-one-encoding-out validation.

A configuration is a plain dict, so the chosen ones can be stored in
results/tables/robust_selection.json and rebuilt exactly by robust_final.
"""
from itertools import product

from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from src.sessions.features import CI_COLUMNS

# Directions given by the user: entropy +, digit ratio +, unique-char ratio +,
# longest digit run +, vowel ratio -; special ratio and any extra feature free.
MONOTONE = {"ci_entropy": 1, "ci_digit_ratio": 1, "ci_special_ratio": 0,
            "ci_unique_char_ratio": 1, "ci_vowel_ratio": -1, "ci_max_digit_run": 1}


def feature_columns(cfg):
    cols = list(CI_COLUMNS)
    if cfg.get("bigram"):
        cols.append("bigram_llh")
    if cfg.get("longest_label"):          # ablation only, never selected
        cols.append("longest_label")
    return cols


def build(cfg, seed):
    fam = cfg["family"]
    if fam == "logreg":
        return make_pipeline(StandardScaler(),
                             LogisticRegression(C=cfg["C"], max_iter=1000, random_state=seed))
    if fam == "random_forest":
        return RandomForestClassifier(n_estimators=200, max_depth=cfg["max_depth"], n_jobs=-1,
                                      random_state=seed)
    if fam == "xgboost":
        kw = {}
        if cfg.get("monotone"):
            kw["monotone_constraints"] = "(" + ",".join(
                str(MONOTONE.get(c, 0)) for c in feature_columns(cfg)) + ")"
        return XGBClassifier(n_estimators=cfg["n_estimators"], max_depth=cfg["max_depth"],
                             learning_rate=0.1, n_jobs=-1, random_state=seed,
                             eval_metric="logloss", tree_method="hist", **kw)
    raise ValueError(f"unknown family {fam}")


def name(cfg):
    keys = [k for k in ("C", "max_depth", "n_estimators", "monotone", "aug", "bigram",
                        "longest_label") if k in cfg]
    return cfg["family"] + "(" + ", ".join(f"{k}={cfg[k]}" for k in keys) + ")"


def grid():
    out = []
    for aug, bg in product((False, True), (False, True)):
        for c in (0.1, 1.0, 10.0):
            out.append({"family": "logreg", "C": c, "aug": aug, "bigram": bg})
        for d in (None, 10):
            out.append({"family": "random_forest", "max_depth": d, "aug": aug, "bigram": bg})
        for d, n, mono in product((3, 6), (100, 300), (False, True)):
            out.append({"family": "xgboost", "max_depth": d, "n_estimators": n, "monotone": mono,
                        "aug": aug, "bigram": bg})
    return out


# The current models (config.yaml), for the comparison; never selected from the grid.
CURRENT = {
    "logreg": {"family": "logreg", "C": 1.0, "aug": False, "bigram": False},
    "random_forest": {"family": "random_forest", "max_depth": None, "aug": False, "bigram": False},
    "xgboost": {"family": "xgboost", "max_depth": 6, "n_estimators": 200, "monotone": False,
                "aug": False, "bigram": False},
}
