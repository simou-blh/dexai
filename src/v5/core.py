"""Features, baseline, whitelist and candidates of detector v5 (docs/v5_plan.md, sections 2 to 4).

A unit is one source, one registered domain and one active hour. Only counts of
names reach the detector; a name is never read, so its length cannot matter.
"""
import numpy as np
import pandas as pd
from scipy.stats import spearmanr

from src.robust.features import SHORTCUT_RHO
from src.tunnel import layers as la
from src.tunnel.windows import MIN_QUERIES
from src.v3.core import threshold
from src.v4.longwin import DAY, HOUR, WINDOWS, distinct_spans, trailing

COUNTS = [f"n_{w}" for w in WINDOWS]
FLOOR, QUANTILE, SAME = 20, 0.995, 60.0
SITES = {"CIC": ("CIC",), "UFU": ("UFU",), "Tu": ("Tu daily", "Tu ALEXA")}
CONFIGS = [*({"family": "rule", "windows": "24", "m": m} for m in (1, 2, 3)),
           *({"family": "rule", "windows": "any", "m": m} for m in (1, 2, 3)),
           {"family": "logreg", "C": 1.0}, {"family": "xgboost", "n": 100, "depth": 3}]
MODEL_BUDGET = 0.005


def label(c):
    return f"{c['windows']} h, m={c['m']}" if c["family"] == "rule" else c["family"]


def visits(ts, name):
    """Rows that start a new visit of a name. A run of queries less than a minute apart is one visit,
    or two (first and last query) when the run itself lasts longer than a minute."""
    o = np.lexsort((ts, name))
    t, n = ts[o], name[o]
    start = np.r_[True, (n[1:] != n[:-1]) | (np.diff(t) > SAME)]
    first = np.flatnonzero(start)
    last = np.r_[first[1:], len(t)] - 1
    long = t[last] - t[first] > SAME
    return o[np.sort(np.r_[first, last[long]])]


def units(ts, src, domain, name, t0=None, size=None):
    """One row per unit with at least 5 queries in 24 h: never-repeated names in the last 1, 6 and 24 h.

    src, domain and name are integer codes of every query of one network.
    """
    ts = np.asarray(ts, float) - (np.min(ts) if t0 is None else t0)
    src, domain, name = (np.asarray(x).astype(np.int64) for x in (src, domain, name))
    hour, base = np.floor(ts / HOUR).astype(np.int64), int(domain.max()) + 1
    key = src * base + domain
    g = pd.DataFrame({"k": key, "h": hour, "s": 0.0 if size is None else size}).groupby(["k", "h"])["s"].agg(["size", "sum"]).reset_index()
    k, h = g["k"].to_numpy(), g["h"].to_numpy()
    out = pd.DataFrame({"src": k // base, "domain": k % base, "hour": h})
    q24 = trailing(k, h, k, h, h + DAY, g["size"].to_numpy(float))
    v = visits(ts, name)
    vn, vh, vk = name[v], hour[v], key[v]
    same = vn[1:] == vn[:-1]
    begin = np.r_[vh[:1], np.where(same, np.maximum(vh[1:], vh[:-1] + DAY), vh[1:])]   # until then the earlier visit is remembered
    until = np.r_[np.where(same, vh[1:], np.iinfo(np.int64).max), np.iinfo(np.int64).max]   # then it is repeated
    for w in WINDOWS:
        stop = np.minimum(vh + w, until)
        a = begin < stop
        out[f"n_{w}"] = trailing(k, h, vk[a], begin[a], stop[a], np.ones(int(a.sum())))
    a, b, c = distinct_spans(key, name, hour)
    out["count24"] = trailing(k, h, a, b, c, np.ones(len(a)))
    if size is not None:
        out["mean_length"] = trailing(k, h, k, h, h + DAY, g["sum"].to_numpy(float)) / q24
    return out[q24 >= MIN_QUERIES].reset_index(drop=True)


def baseline_hours(hours):
    """The first half of the recorded hours of a site, at most 24."""
    h = np.unique(hours)
    return h[:min(DAY, len(h) // 2)]


def limits(baseline):
    """Reference level of every window: max(20 names, 99.5th percentile of the baseline units)."""
    return np.maximum(FLOOR, np.quantile(baseline[COUNTS].to_numpy(float), QUANTILE, axis=0))


def excess(x, level):
    """log2 of the count over the reference level; 0 when the count is below it."""
    return np.log2(np.maximum(x[COUNTS].to_numpy(float) / level, 1.0))


def high_churn(benign):
    """Registered domains with 20 or more never-repeated names in at least two hours."""
    x = benign.loc[benign["n_24"] >= FLOOR, ["site", "name", "hour"]].drop_duplicates()
    n = x.groupby(["site", "name"]).size()
    return frozenset(n[n >= 2].index.get_level_values("name"))


class Networks:
    """Benign units per site, split into baseline and scored part, and the reference levels."""

    def __init__(self, benign, sites=SITES):
        self.sites, self.all = sites, benign
        self.base = {s: g[g["baseline"]] for s, g in benign.groupby("site")}
        self.test = {s: g[~g["baseline"]].reset_index(drop=True) for s, g in benign.groupby("site")}
        self.level = {s: limits(g) for s, g in self.base.items()}
        self._rho = {}

    def whitelist(self, nets):
        return high_churn(self.all[self.all["net"].isin(nets)])

    def shortcuts(self, nets):
        """Largest |rho| of every feature with mean name length over the benign sites of `nets`."""
        names = [s for n in nets for s in self.sites[n]]
        for s in names:
            if s not in self._rho:                               # the data never change after loading
                x = pd.concat([self.base[s], self.test[s]])
                self._rho[s] = [0.0 if np.ptp(c) == 0 else abs(spearmanr(c, x["mean_length"]).statistic) for c in excess(x, self.level[s]).T]
        return np.max([self._rho[s] for s in names], axis=0)


def tunnel_weights(x):
    """Equal weight for tools, in a tool for versions, in a version for tunnels, in a tunnel for units."""
    from src.v4.pipeline import tunnel_weights as w
    return w(x)


class Detector:
    """One candidate fitted on the benign traffic of `nets` and on training tunnels."""

    def __init__(self, data, config, nets, tunnels=None, use_whitelist=True):
        self.config, self.rho = config, data.shortcuts(nets)
        self.keep = self.rho < SHORTCUT_RHO
        self.whitelist = data.whitelist(nets) if use_whitelist else frozenset()
        self.model = None
        if config["family"] == "rule":
            self.windows = [2] if config["windows"] == "24" else [0, 1, 2]
            self.windows = [w for w in self.windows if self.keep[w]]
            return
        own = {}
        for n in nets:                                           # no network profits from its own whitelist
            w = data.whitelist([m for m in nets if m != n]) if use_whitelist and len(nets) > 1 else frozenset()
            own[n] = [excess(x[~x["name"].isin(w)], data.level[s])[:, self.keep] for s in data.sites[n] for x in [data.test[s]]]
            own[n] = (np.vstack(own[n]), sum(len(data.test[s]) for s in data.sites[n]))
        pos = [excess(tunnels, data.level[s])[:, self.keep] for n in nets for s in data.sites[n]]
        wp = np.concatenate([tunnel_weights(tunnels) / len(data.sites[n]) for n in nets for _ in data.sites[n]])
        wn = np.concatenate([np.full(len(x), 1 / len(x)) for x, _ in own.values()])
        X, y = np.vstack([*pos, *(x for x, _ in own.values())]), np.r_[np.ones(len(wp)), np.zeros(len(wn))]
        m = la.build_model(config, 42)
        if config["family"] == "xgboost":
            m.set_params(monotone_constraints="(" + ",".join("1" * X.shape[1]) + ")")
        self.model = la.fit_weighted(m, X, y, np.r_[wp / wp.sum(), wn / wn.sum()] * len(y) / 2)
        score, net, weight = [], [], []
        for n, (x, total) in own.items():
            score += [self._score(x), np.array([-1.0])]          # whitelisted units: in the share, never alerted
            net += [n] * (len(x) + 1)
            weight += [1.0] * len(x) + [float(total - len(x))]
        self.threshold = threshold(np.concatenate(score), weight, net, MODEL_BUDGET)

    def _score(self, e):
        return self.model.predict_proba(e)[:, 1].astype(float)

    def alerts(self, x, level, names=None):
        """Alert of every unit. names: registered domain of each unit, for the whitelist."""
        e = excess(x, level)
        if self.model is not None:
            hit = self._score(e[:, self.keep]) >= self.threshold if len(x) else np.zeros(0, bool)
        else:
            c = x[COUNTS].to_numpy(float)[:, self.windows]
            hit = (c >= self.config["m"] * np.asarray(level)[self.windows]).any(axis=1)
        return hit if names is None else hit & ~pd.Series(names).isin(self.whitelist).to_numpy()


def count_threshold(data, column, nets, budget):
    """Threshold of a plain count: at most `budget` of the scored benign units in every training network."""
    x = [pd.concat([data.test[s] for s in data.sites[n]])[column].to_numpy(float) for n in nets]
    return threshold(np.concatenate(x), np.ones(sum(map(len, x))), np.concatenate([[n] * len(v) for n, v in zip(nets, x)]), budget)
