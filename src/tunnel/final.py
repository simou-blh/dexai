"""The final detector: both layers fitted on all four tools (docs/two_layer_plan.md).

Configuration: entry "final" of results/tables/two_layer_selection.json. Used to
write its validation reference (two_layer_final) and to score new names.
"""
from itertools import combinations

import numpy as np

from src.reliability.selective_classification import select_threshold
from src.tunnel import layers as la
from src.tunnel.pipeline import FPR_BUDGET, LABS, TOOLS, SeedRun

TARGET_RISK, TAUS = 0.005, np.round(np.arange(0.5, 1.0, 0.005), 3)


class FinalNames:
    """Layer A of one seed, with its REVIEW threshold."""

    def __init__(self, data, seed, choice):
        self.s, self.config = SeedRun(data, seed), la.A_CONFIGS[choice["a"]]
        self.model = self.s.fit_a(TOOLS, self.config)
        self.p = self.s.score_names(self.model)
        val = data.pool[(data.pool["tool"] == "benign") & data.pool["capture"].map(data.roles[seed]).eq("val")]
        self.val_rows = {lab: data.row[val.loc[val["lab"] == lab, "name_id"].to_numpy()] for lab in LABS}
        self.triples = {c: self.s.score_names(self.s.fit_a(c, self.config)) for c in combinations(TOOLS, 3)}
        y, p = [], []
        for c, q in self.triples.items():
            held = next(t for t in TOOLS if t not in c)
            for rows, label in ((self.s.tool_rows[held], 1), (np.concatenate(list(self.val_rows.values())), 0)):
                y.append(np.full(len(rows), label))
                p.append(q[rows])
        self.tau = select_threshold(np.concatenate(y), np.concatenate(p), TARGET_RISK, TAUS)

    def score(self, subs):
        """Scores of new, lower-case subdomain parts (0 when empty)."""
        X = np.hstack([la.static_features(subs), la.bigram_features(subs, self.s.ben_names)])[:, self.s.cols]
        p = self.model.predict_proba(X.astype(np.float32))[:, 1].astype(float)
        p[[len(x) == 0 for x in subs]] = 0.0
        return p

    def reference(self):
        """Validation numbers that a refit must reproduce exactly."""
        out = {"seed": self.s.seed, "tau": self.tau, "features": "+".join(self.s.features)}
        for lab, rows in self.val_rows.items():
            out[f"val_names_{lab}"] = len(rows)
            out[f"val_flagged_{lab}"] = int((self.p[rows] >= la.NAME_THRESHOLD).sum())
            out[f"val_score_sum_{lab}"] = repr(float(self.p[rows].sum()))
        return out


def fit_final_b(fn, data, choice, key):
    """Layer B on all four tools and its alert threshold (validation benign windows)."""
    feats = {c: fn.s.windows(q)[0] for c, q in fn.triples.items()}
    F = fn.s.windows(fn.p)[0]
    b = fn.s.fit_b(TOOLS, feats, la.B_CONFIGS[choice["b"]], la.WINDOW_FEATURES, key=key)
    val = data.benign_mask(fn.s.seed, "val") & (data.win["key"] == key).to_numpy()
    p = b.predict_proba(F[val])[:, 1].astype(float)
    thr = la.alert_threshold(p, data.win.loc[val, "lab"], FPR_BUDGET)
    return b, thr, p
