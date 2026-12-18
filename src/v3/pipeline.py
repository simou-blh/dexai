"""Data access, fitting and calibration shared by selection, outer test and final fit of v3.

Follows docs/v3_plan.md. `nets` is the tuple of networks whose benign names and
windows a model was trained on; `tools` the tuple of tools. Public names belong to
no network. A training name that also occurs in a network outside `nets` is removed.
"""
from itertools import combinations

import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.robust.features import AUG_ENCODINGS, synthetic_attacks
from src.tunnel import layers as la
from src.v3.core import RULES, SMOOTH, Bigram, Corpus, Percentile, rule_scores, threshold

TOOLS = ("iodine", "dns2tcp", "dnscat2", "DNSExfiltrator", "cobaltstrike", "dnsshell", "ozymandns", "det")
NETS = ("CIC", "UFU", "Tu")
SOURCES = {"CIC": "CIC", "UFU": "UFU", "Tu ALEXA": "Tu", "Tu daily": "Tu", "cesnet": None, "umbrella": None}
SEEDS, INNER_SEEDS = (42, 43, 44, 45, 46), (42, 43, 44)
CAP_NAMES = 30_000
NAME_CONFIGS = [{"family": "logreg", "C": 0.1}, {"family": "logreg", "C": 1.0},
                {"family": "xgboost", "n": 200, "depth": 3}]                    # simplest first
VOLUME_CONFIGS = [{"family": "logreg", "C": 1.0}, {"family": "xgboost", "n": 100, "depth": 3, "increasing": True}]
VOLUME_FEATURES = ("log_unique", "unique_ratio", "log_rate")


def others(nets):
    return tuple(n for n in NETS if n not in nets)


def without(*tools):
    return tuple(t for t in TOOLS if t not in tools)


def group_weights(groups, y, w):
    """Window weights w, scaled to equal total weight per group in a class, and per class (mean 1)."""
    g, y = pd.Series(np.asarray(groups, dtype=object)), np.asarray(y)
    w = np.asarray(w, dtype=float)
    w = w / pd.Series(w).groupby(g).transform("sum").to_numpy()
    for c in (0, 1):
        w[y == c] /= w[y == c].sum()
    return w * len(y) / 2


def volume_features(win):
    """Same three columns as the last three of tunnel.layers.window_features."""
    q, u = win["n_queries"].to_numpy(float), win["n_unique"].to_numpy(float)
    return np.column_stack([np.log1p(u), u / q, np.log1p(q / np.maximum(win["active_s"].to_numpy(float), 1.0))])


def build_volume_model(c, seed=42):
    if c["family"] == "logreg":
        return la.build_model(c, seed)
    m = la.build_model({k: v for k, v in c.items() if k != "increasing"}, seed)
    return m.set_params(monotone_constraints="(1,1,1)")


class Group:
    """The windows of one tool (its tunnels) or of one network (benign), with their names."""

    def __init__(self, win, mask, pair_pos, pair_row, pair_n):
        self.win = win[mask].reset_index(drop=True)
        local = np.full(len(win), -1)
        local[np.flatnonzero(mask)] = np.arange(mask.sum())
        keep = local[pair_pos] >= 0
        self.pos, self.n = local[pair_pos[keep]], pair_n[keep]
        self.rows, self.inv = np.unique(pair_row[keep], return_inverse=True)
        self.F = volume_features(self.win)
        self.count = self.win["n_unique"].to_numpy(float)
        self.weight = self.win["weight"].to_numpy(float)

    def name_layer(self, p):
        """p: score of every name in self.rows. Sum over distinct names / (distinct names + SMOOTH)."""
        return np.bincount(self.pos, weights=self.n * p[self.inv], minlength=len(self.win)) / (self.count + SMOOTH)

    def mask(self, key, variant="full"):
        return ((self.win["key"] == key) & (self.win["variant"] == variant)).to_numpy()


class Data:
    def __init__(self, keys=("suffix",), variants=("full",), folder=None, counts=None):
        root = ROOT / load_config()["paths"]["processed_dir"]
        d = folder or root / "v3"
        names = pd.read_parquet(d / "names.parquet")["sub"].to_numpy(object)
        win, pairs = pd.read_parquet(d / "windows.parquet"), pd.read_parquet(d / "pairs.parquet")
        pool = pd.read_parquet(d / "pool.parquet")
        win = win[win["key"].isin(keys) & win["variant"].isin(variants)].reset_index(drop=True)
        c = pd.read_csv(counts or OUT_DIR / "v3_counts.csv")
        self.totals = c[c["variant"] == "full"].set_index(["capture", "key"])
        if not self.totals.index.is_unique:
            raise SystemExit("capture names are not unique")
        share = self.totals["eligible"] / self.totals["sampled"].clip(lower=1)
        w = share.reindex(pd.MultiIndex.from_frame(win[["capture", "key"]])).to_numpy()
        win["weight"] = np.where(win["tool"] == "benign", w, 1.0)
        pos = np.full(int(pairs["window"].max()) + 1, -1)
        pos[win["window"].to_numpy()] = np.arange(len(win))
        pairs = pairs[pos[pairs["window"].to_numpy()] >= 0]
        used = np.unique(np.r_[pairs["name_id"].to_numpy(), pool["name_id"].to_numpy()])
        row = np.full(len(names), -1)
        row[used] = np.arange(len(used))
        pool["row"] = row[pool["name_id"].to_numpy()]
        self.pool = pool
        self.static = self._static(d, names, None if folder else root / "tunnel" / "static.npy")[used]
        sub = names[used]
        self.length = np.array([len(s) for s in sub])
        self.corpus = Corpus(sub)
        args = (pos[pairs["window"].to_numpy()], row[pairs["name_id"].to_numpy()], pairs["n_names"].to_numpy(float))
        benign = (win["tool"] == "benign").to_numpy()
        self.groups = {t: Group(win, (win["tool"] == t).to_numpy(), *args) for t in TOOLS}
        self.groups |= {n: Group(win, benign & (win["lab"] == n).to_numpy(), *args) for n in NETS}
        self.captures = {t: sorted(pool.loc[pool["tool"] == t, "capture"].unique()) for t in TOOLS}
        self._synth = {}

    @staticmethod
    def _static(d, names, old):
        """Static features of every name; the ids of the v2 table keep their values."""
        cache = d / "static.npy"
        if not cache.exists() or cache.stat().st_mtime < (d / "names.parquet").stat().st_mtime:
            first = np.load(old) if old is not None and old.exists() else np.empty((0, len(la.STATIC)), np.float32)
            rest = [la.static_features(names[i:i + 200_000]).astype(np.float32)
                    for i in range(len(first), len(names), 200_000)]
            np.save(cache, np.vstack([first, *rest]))
        return np.load(cache, mmap_mode="r")

    def synthetic(self, seed):
        if seed not in self._synth:
            names = [s.lower() for s in synthetic_attacks(AUG_ENCODINGS, CAP_NAMES, seed)]
            self._synth = {seed: (Corpus(names), la.static_features(names))}
        return self._synth[seed]


class NameSet:
    """Training names and features for one (networks, seed); fits the name model."""

    def __init__(self, data, nets, seed, public=True, strict=False):
        self.d, self.nets, self.seed = data, tuple(nets), seed
        pool = data.pool
        self.benign = {}
        for src, net in SOURCES.items():
            if net in nets or (net is None and public):
                p = pool[(pool["source"] == src) & (pool["tool"] == "benign")]
                for n in others(nets):
                    p = p[~p[f"{'sfx' if strict else 'in'}_{n}"] & ~p[f"in_{n}"]]
                self.benign[src] = self._draw(p)
        self.tools = {t: self._draw(pool[pool["tool"] == t]) for t in TOOLS}
        ben = np.concatenate(list(self.benign.values()))
        lm = Bigram(data.corpus, ben)
        X = np.hstack([data.static, lm.features(data.corpus)]).astype(np.float32)
        self.rho, self.dropped = la.failing_features(X[ben], data.length[ben])
        self.features = [f for f in la.NAME_FEATURES if f not in self.dropped]
        self.cols = [la.NAME_FEATURES.index(f) for f in self.features]
        self.X, self.lm = X[:, self.cols], lm
        corpus, static = data.synthetic(seed)
        self.synth = np.hstack([static, lm.features(corpus)]).astype(np.float32)[:, self.cols]

    def _draw(self, pool):
        """At most CAP_NAMES distinct names, at most the same number from every capture."""
        groups = [np.unique(g["row"].to_numpy()) for _, g in pool.groupby("capture", sort=True)]
        if not groups:
            return np.empty(0, dtype=int)
        quota, rng = max(CAP_NAMES // len(groups), 1), np.random.default_rng(self.seed)
        return np.unique(np.concatenate([g if len(g) <= quota else rng.choice(g, quota, replace=False) for g in groups]))

    def fit(self, tools, config):
        parts = [(t, 1, self.X[self.tools[t]]) for t in tools]
        n = int(np.mean([len(self.tools[t]) for t in tools]))
        pick = np.random.default_rng(self.seed).permutation(len(self.synth))[:n]
        parts.append(("SYNTHETIC", 1, self.synth[pick]))
        parts += [(s, 0, self.X[r]) for s, r in self.benign.items()]
        X = np.vstack([p[2] for p in parts])
        y = np.concatenate([np.full(len(p[2]), p[1]) for p in parts])
        g = np.concatenate([np.full(len(p[2]), p[0], dtype=object) for p in parts])
        return la.fit_weighted(la.build_model(config, self.seed), X, y, la.balanced_weights(g, y))

    def score(self, model, rows):
        p = model.predict_proba(self.X[rows])[:, 1].astype(float)
        p[self.d.length[rows] == 0] = 0.0                  # no subdomain part: nothing to judge
        return p

    def layer(self, model, group):
        g = self.d.groups[group]
        return g.name_layer(self.score(model, g.rows))


def fit_volume(data, tools, nets, config, key):
    """Volume model on full-speed tunnel windows and benign windows; needs no seed (nothing is random)."""
    X, y, g, w = [], [], [], []
    for names, label in ((tools, 1), (nets, 0)):
        for n in names:
            q = data.groups[n]
            m = q.mask(key)
            X.append(q.F[m])
            w.append(q.weight[m])
            y.append(np.full(m.sum(), label))
            g.append(np.full(m.sum(), n, dtype=object))
    X, y, g, w = np.vstack(X), np.concatenate(y), np.concatenate(g), np.concatenate(w)
    return la.fit_weighted(build_volume_model(config), X, y, group_weights(g, y, w))


def volume_layer(data, model, group):
    return model.predict_proba(data.groups[group].F)[:, 1].astype(float)


class Calibration:
    """Percentiles and 1% thresholds from benign windows scored without their own network.

    parts: one (network, name layer, volume layer, distinct names, weight) tuple per network.
    """

    def __init__(self, parts):
        nets = np.concatenate([np.full(len(p[1]), p[0], dtype=object) for p in parts])
        name, vol, count, w = (np.concatenate([p[i] for p in parts]) for i in (1, 2, 3, 4))
        self.name, self.volume = Percentile(name, w, nets), Percentile(vol, w, nets)
        s = self.scores(name, vol, count)
        self.thr = {r: threshold(s[r], w, nets) for r in RULES}

    def scores(self, name, vol, count):
        return rule_scores(self.name(name), self.volume(vol), count)

    def alerts(self, name, vol, count):
        return {r: s >= self.thr[r] for r, s in self.scores(name, vol, count).items()}


NET_SETS = [(n,) for n in NETS] + list(combinations(NETS, 2))
