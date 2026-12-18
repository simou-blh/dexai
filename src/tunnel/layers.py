"""Layer A (names) and Layer B (windows). See docs/two_layer_plan.md, sections 4 and 5."""
import numpy as np
import pandas as pd
from scipy.stats import spearmanr
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from src.robust.features import SHORTCUT_RHO, BigramLM
from src.sessions.features import CI_COLUMNS, name_table

NEW_FEATURES = ("max_consonant_run", "alternation", "rare_bigram_share")
STATIC = CI_COLUMNS + ["max_consonant_run", "alternation"]
NAME_FEATURES = STATIC + ["bigram_llh", "rare_bigram_share"]
WINDOW_FEATURES = ["log_flagged", "flagged_share", "mean_score", "log_unique", "unique_ratio", "log_rate"]
A_FEATURES = WINDOW_FEATURES[:3]
NAME_THRESHOLD = 0.5
VOWELS = set("aeiou")
A_CONFIGS = [{"family": "logreg", "C": 0.1}, {"family": "logreg", "C": 1.0},
             {"family": "xgboost", "n": 200, "depth": 3}, {"family": "xgboost", "n": 200, "depth": 6}]
B_CONFIGS = [{"family": "logreg", "C": 1.0}, {"family": "xgboost", "n": 100, "depth": 3},
             {"family": "xgboost", "n": 100, "depth": 3, "monotone": True}]   # simplest first


def config_name(c):
    return c["family"] + "(" + ", ".join(f"{k}={v}" for k, v in c.items() if k != "family") + ")"


def max_consonant_run(s):
    best = run = 0
    for ch in s:
        run = run + 1 if "a" <= ch <= "z" and ch not in VOWELS else 0
        best = max(best, run)
    return best


def alternation(s):
    """Letter/digit switches per adjacent pair, dots ignored."""
    s = s.replace(".", "")
    if len(s) < 2:
        return 0.0
    return sum((a.isalpha() and b.isdigit()) or (a.isdigit() and b.isalpha())
               for a, b in zip(s, s[1:])) / (len(s) - 1)


def static_features(subs):
    """Features that need no fitted object, one row per subdomain part."""
    t = name_table(subs)[CI_COLUMNS]
    t["max_consonant_run"] = [float(max_consonant_run(s)) for s in subs]
    t["alternation"] = [alternation(s) for s in subs]
    return t[STATIC].to_numpy(float)


def bigram_features(subs, benign_train):
    """bigram_llh and rare_bigram_share from a model of benign TRAINING names only."""
    lm = BigramLM().fit(benign_train)
    tr = np.concatenate([lm.logp[c[:-1], c[1:]] for c in lm._encode(str(s).lower() for s in benign_train)])
    cut = np.quantile(tr, 0.05)
    out = np.empty((len(subs), 2))
    for i, c in enumerate(lm._encode(str(s).lower() for s in subs)):
        v = lm.logp[c[:-1], c[1:]]
        out[i] = v.mean(), (v < cut).mean()
    return out


def failing_features(X, lengths):
    """New features with |Spearman rho| >= SHORTCUT_RHO against length on benign training names."""
    rho = {f: float(spearmanr(X[:, NAME_FEATURES.index(f)], lengths).statistic) for f in NEW_FEATURES}
    return rho, [f for f, r in rho.items() if not abs(r) < SHORTCUT_RHO]


def balanced_weights(groups, y):
    """Equal weight per group inside a class and equal total weight per class (mean 1)."""
    g = pd.Series(np.asarray(groups, dtype=object))
    y = np.asarray(y)
    w = 1.0 / g.map(g.value_counts()).to_numpy(float)
    for c in (0, 1):
        w[y == c] /= w[y == c].sum()
    return w * len(y) / 2


def build_model(c, seed, features=None):
    if c["family"] == "logreg":
        return make_pipeline(StandardScaler(), LogisticRegression(C=c["C"], max_iter=1000, random_state=seed))
    kw = {}
    if c.get("monotone"):
        kw["monotone_constraints"] = "(" + ",".join("1" if f in A_FEATURES else "0" for f in features) + ")"
    return XGBClassifier(n_estimators=c["n"], max_depth=c["depth"], learning_rate=0.1, n_jobs=4,
                         random_state=seed, eval_metric="logloss", tree_method="hist", **kw)


def fit_weighted(model, X, y, w):
    key = f"{model.steps[-1][0]}__sample_weight" if hasattr(model, "steps") else "sample_weight"
    return model.fit(X, y, **{key: w})


def window_features(win, pair_pos, pair_n, pair_score):
    """Layer B inputs. pair_pos: row in win of every (window, name) pair; pair_n: distinct names."""
    n = len(win)
    flagged = np.bincount(pair_pos, weights=pair_n * (pair_score >= NAME_THRESHOLD), minlength=n)
    total = np.bincount(pair_pos, weights=pair_n, minlength=n)
    mean = np.bincount(pair_pos, weights=pair_n * pair_score, minlength=n) / np.maximum(total, 1)
    q, u = win["n_queries"].to_numpy(float), win["n_unique"].to_numpy(float)
    rate = q / np.maximum(win["active_s"].to_numpy(float), 1.0)
    return np.column_stack([np.log1p(flagged), flagged / np.maximum(total, 1), mean,
                            np.log1p(u), u / q, np.log1p(rate)]), flagged


def alert_threshold(scores, labs, budget):
    """Lowest threshold t with share(score >= t) <= budget in every lab."""
    scores, labs = np.asarray(scores, dtype=float), np.asarray(labs)
    t = -np.inf
    for lab in np.unique(labs):
        s = np.sort(scores[labs == lab])[::-1]
        k = int(np.floor(budget * len(s)))        # alerts allowed
        t = max(t, np.nextafter(s[k], np.inf) if k < len(s) else -np.inf)
    return float(t)
