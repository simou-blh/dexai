"""Data access, splits and fitting shared by selection, outer test and final fit.

Follows docs/two_layer_plan.md. A "tool set" is the tuple of tools whose tunnels
a model was trained on.
"""
import json

import numpy as np
import pandas as pd

from src.data.inspect_quality import ROOT, load_config
from src.robust.features import AUG_ENCODINGS, synthetic_attacks
from src.tunnel import layers as la

TOOLS = ("DNSExfiltrator", "dnscat2", "iodine", "dns2tcp")
LABS = ("CIC", "UFU")
SEEDS = (42, 43, 44, 45, 46)
ROLES = ("A", "A", "B", "val", "test", "test")
NAMES_PER_TOOL = NAMES_PER_LAB = 60_000
FPR_BUDGET = 0.005


def rotated_roles(captures, shift, seed=42):
    """capture -> role; one permutation, rotated by `shift` positions."""
    caps = sorted(captures)
    if len(caps) != len(ROLES):
        raise ValueError(f"expected {len(ROLES)} benign captures, got {len(caps)}")
    perm = np.random.default_rng(seed).permutation(len(caps))
    return {caps[perm[(i + shift) % len(caps)]]: r for i, r in enumerate(ROLES)}


class Data:
    """Windows, window-name pairs and name features of the chosen keys and variants."""

    def __init__(self, keys=("suffix",), variants=("full",)):
        d = ROOT / load_config()["paths"]["processed_dir"] / "tunnel"
        self.names = pd.read_parquet(d / "names.parquet")["sub"].to_numpy(object)
        win = pd.read_parquet(d / "windows.parquet")
        pairs = pd.read_parquet(d / "pairs.parquet")
        self.pool = pd.read_parquet(d / "pool.parquet")
        win = win[win["key"].isin(keys) & win["variant"].isin(variants)].reset_index(drop=True)
        pos = np.full(int(pairs["window"].max()) + 1, -1)
        pos[win["window"].to_numpy()] = np.arange(len(win))
        pairs = pairs[pos[pairs["window"].to_numpy()] >= 0]
        self.win = win
        self.pair_pos = pos[pairs["window"].to_numpy()]
        self.pair_n = pairs["n_names"].to_numpy(float)
        self.used = np.unique(np.r_[pairs["name_id"].to_numpy(), self.pool["name_id"].to_numpy()])
        row = np.full(len(self.names), -1)
        row[self.used] = np.arange(len(self.used))
        self.row = row
        self.pair_row = row[pairs["name_id"].to_numpy()]
        cache = d / "static.npy"
        if not cache.exists() or cache.stat().st_mtime < (d / "names.parquet").stat().st_mtime:
            np.save(cache, la.static_features(self.names).astype(np.float32))
        self.static = np.load(cache, mmap_mode="r")[self.used]
        self.sub = self.names[self.used]
        self.empty = np.array([len(s) == 0 for s in self.sub])
        self.roles = {}
        for lab in LABS:
            caps = win.loc[(win["lab"] == lab) & (win["tool"] == "benign"), "capture"].unique()
            for s in SEEDS:
                self.roles.setdefault(s, {}).update(rotated_roles(caps, s - SEEDS[0]))

    def benign_mask(self, seed, role):
        caps = [c for c, r in self.roles[seed].items() if r == role]
        return (self.win["tool"] == "benign").to_numpy() & self.win["capture"].isin(caps).to_numpy()


class SeedRun:
    """Everything that depends on the seed: benign split, bigram model, Layer A fits."""

    def __init__(self, data, seed):
        self.d, self.seed = data, seed
        self.benign = {lab: self._draw(data.pool[(data.pool["tool"] == "benign") & (data.pool["lab"] == lab)
                                                 & data.pool["capture"].map(data.roles[seed]).eq("A")],
                                       NAMES_PER_LAB) for lab in LABS}
        self.tool_rows = {t: self._draw(data.pool[data.pool["tool"] == t], NAMES_PER_TOOL) for t in TOOLS}
        ben_rows = np.concatenate(list(self.benign.values()))
        self.ben_names = data.sub[ben_rows]
        X = np.empty((len(data.used), len(la.NAME_FEATURES)), dtype=np.float32)
        X[:, :len(la.STATIC)] = data.static
        X[:, len(la.STATIC):] = la.bigram_features(data.sub, self.ben_names)
        self.rho, self.dropped = la.failing_features(X[ben_rows], [len(s) for s in self.ben_names])
        self.features = [f for f in la.NAME_FEATURES if f not in self.dropped]
        self.cols = [la.NAME_FEATURES.index(f) for f in self.features]
        self.X = X[:, self.cols]
        self.synth_names = [s.lower() for s in synthetic_attacks(AUG_ENCODINGS, NAMES_PER_TOOL, seed)]
        self.synth_X = np.hstack([la.static_features(self.synth_names),
                                  la.bigram_features(self.synth_names, self.ben_names)])[:, self.cols]

    def _draw(self, pool, total):
        """At most `total` names, the same number at most from every capture."""
        groups = [g["name_id"].to_numpy() for _, g in pool.groupby("capture", sort=True)]
        quota, rng = total // len(groups), np.random.default_rng(self.seed)
        ids = [g if len(g) <= quota else rng.choice(g, quota, replace=False) for g in groups]
        return self.d.row[np.concatenate(ids)]

    def fit_a(self, tools, config, synthetic=True):
        """Layer A fitted on the names of `tools`, benign names of both labs and SYNTHETIC names."""
        parts = [(t, 1, self.X[self.tool_rows[t]]) for t in tools]
        if synthetic:
            n = int(np.mean([len(self.tool_rows[t]) for t in tools]))
            pick = np.random.default_rng(self.seed).permutation(len(self.synth_X))[:n]
            parts.append(("SYNTHETIC", 1, self.synth_X[pick]))
        parts += [(lab, 0, self.X[r]) for lab, r in self.benign.items()]
        X = np.vstack([p[2] for p in parts])
        y = np.concatenate([np.full(len(p[2]), p[1]) for p in parts])
        g = np.concatenate([np.full(len(p[2]), p[0], dtype=object) for p in parts])
        return la.fit_weighted(la.build_model(config, self.seed), X, y, la.balanced_weights(g, y))

    def score_names(self, model):
        p = model.predict_proba(self.X)[:, 1].astype(float)
        p[self.d.empty] = 0.0                      # no subdomain part: nothing to judge
        return p

    def windows(self, p):
        """Layer B inputs of every window, and the number of flagged names, for name scores p."""
        return la.window_features(self.d.win, self.d.pair_pos, self.d.pair_n, p[self.d.pair_row])

    def fit_b(self, tools, feats, config, columns, key="suffix", labs=LABS, a_tools=None):
        """Layer B. feats[tool set] = window features from the Layer A of that tool set.

        The windows of tool t, and the benign windows next to them, are scored by
        the Layer A fitted without t. a_tools: tool set of the matching full
        Layer A when Layer B is fitted on fewer tools (query-type ablation).
        """
        w = self.d.win
        base = ((w["key"] == key) & (w["variant"] == "full")).to_numpy()
        ben = base & self.d.benign_mask(self.seed, "B") & w["lab"].isin(labs).to_numpy()
        X, y, g = [], [], []
        for t in tools:
            F = feats[tuple(x for x in (a_tools or tools) if x != t)]
            for mask, label in ((base & (w["tool"] == t).to_numpy(), 1), (ben, 0)):
                X.append(F[mask])
                y.append(np.full(mask.sum(), label))
                g.append(w.loc[mask, "tool" if label else "lab"].to_numpy(object))
        X, y, g = np.vstack(X), np.concatenate(y), np.concatenate(g)
        return la.fit_weighted(la.build_model(config, self.seed, columns), X, y, la.balanced_weights(g, y))


def tunnel_recall(alert, captures, all_captures):
    """Window recall per tunnel (0 for a tunnel without an eligible window)."""
    r = pd.Series(np.asarray(alert, dtype=float)).groupby(np.asarray(captures)).mean()
    return r.reindex(all_captures, fill_value=0.0)


def write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
