"""Encoding-robustness building blocks: extra features, shortcut check, augmentation.

- BigramLM: character bigram model fitted on TRAINING benign names only; the
  feature is the mean log2-probability per character transition of a name
  (start and end markers included, add-one smoothing, unknown characters share
  one symbol). No external word list and no new dependency.
- longest_label: length of the longest label. It equals the art_longest_label
  capture artifact, so it is used in ablations only, never in a chosen model.
- shortcut_check: rule fixed before any result was seen (see SHORTCUT_RULE).
- synthetic_attacks: SYNTHETIC hex/base32 attack names (encoding_robustness
  generator, cut to 41 characters, half with a chunk number), for TRAINING only.
"""
import numpy as np
import pandas as pd
from scipy.stats import spearmanr
from sklearn.metrics import roc_auc_score

from src.experiments.encoding_robustness import generate

UNK, START, END = 0, 1, 2
SHORTCUT_RHO = 0.7
SHORTCUT_RULE = (f"A NEW candidate feature FAILS the shortcut check if it is a capture artifact (art_* family) "
                 f"or if |Spearman rho| between the feature and the visible name length is >= {SHORTCUT_RHO} "
                 f"on CIC training benign names. Failing candidates are ablation only. The six existing "
                 f"features are shown for reference and are not excluded by this rule.")
ARTIFACT_FEATURES = {"longest_label"}
CANDIDATE_FEATURES = ("bigram_llh", "longest_label")
AUG_ENCODINGS = ("hex", "base32")


class BigramLM:
    """Character bigram language model on lowercased names."""

    def fit(self, names):
        names = [str(q).lower() for q in names]
        chars = sorted({c for q in names for c in q})
        self.index = {c: i + 3 for i, c in enumerate(chars)}
        v = len(chars) + 3
        counts = np.zeros((v, v), dtype=float)
        for codes in self._encode(names):
            np.add.at(counts, (codes[:-1], codes[1:]), 1.0)
        self.logp = np.log2((counts + 1.0) / (counts.sum(axis=1, keepdims=True) + v))
        return self

    def _encode(self, names):
        get = self.index.get
        for q in names:
            yield np.fromiter((START, *(get(c, UNK) for c in q), END), dtype=np.int64)

    def score(self, names):
        """Mean log2-probability per transition (higher = more like training benign names)."""
        names = [str(q).lower() for q in names]
        out = np.empty(len(names), dtype=float)
        for i, codes in enumerate(self._encode(names)):
            out[i] = self.logp[codes[:-1], codes[1:]].mean()
        return out


def longest_label(name):
    return max((len(x) for x in str(name).split(".")), default=0)


def shortcut_check(name, values, labels, lengths):
    """One row of the shortcut table for a feature on CIC training names."""
    values, labels, lengths = (np.asarray(a, dtype=float) for a in (values, labels, lengths))
    ben = labels == 0
    rho = float(spearmanr(values[ben], lengths[ben]).statistic)
    long_mask = (labels == 1) | (ben & (lengths >= 30))
    auc = float(roc_auc_score(labels, values))
    auc_long = float(roc_auc_score(labels[long_mask], values[long_mask]))
    fails = name in ARTIFACT_FEATURES or name.startswith("art_") or abs(rho) >= SHORTCUT_RHO
    return {"feature": name, "auc_all": max(auc, 1 - auc), "auc_long_benign": max(auc_long, 1 - auc_long),
            "rho_length_benign": rho, "artifact": name in ARTIFACT_FEATURES or name.startswith("art_"),
            "fails_shortcut_check": bool(fails)}


def synthetic_attacks(encodings, n_total, seed):
    """SYNTHETIC attack names, split evenly over encodings and over the two layouts."""
    if not encodings or n_total <= 0:
        return []
    names = []
    per_enc = int(np.ceil(n_total / len(encodings)))
    for k, enc in enumerate(encodings):
        half = per_enc // 2
        names += generate(enc, "numbered", half, seed=seed * 1000 + 10 * k)
        names += generate(enc, "plain", per_enc - half, seed=seed * 1000 + 10 * k + 1)
    return names[:n_total]


def lengths(names):
    return np.array([len(str(q)) for q in names], dtype=float)


def extra_columns(names, lm):
    """bigram_llh (needs a fitted BigramLM) and longest_label for a list of names."""
    return pd.DataFrame({"bigram_llh": lm.score(names),
                         "longest_label": [float(longest_label(q)) for q in names]})
