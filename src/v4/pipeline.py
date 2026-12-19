"""Data access, fitting and alert rules of detector v4 (docs/v4_plan.md).

Short layers: the classes of v3 with the same training names, drawn beforehand, and a
0.5% threshold. Long layer: one model on the units of src/v4/longwin.py. A fold never
uses the held-out tool or the held-out network for fitting or for a threshold.
"""
import numpy as np
import pandas as pd
from scipy.stats import spearmanr

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.robust.features import SHORTCUT_RHO
from src.tunnel import layers as la
from src.v3 import pipeline as v3
from src.v3.core import Bigram, Corpus, threshold
from src.v4.longwin import FEATURES, INCREASING

SHORT_BUDGET = LONG_BUDGET = 0.005
TOTAL_BUDGET = 0.01
CONFIGS = [{"family": "logreg", "C": 1.0}, {"family": "xgboost", "n": 100, "depth": 3, "fixed_directions": True}]
VERSIONS = ("recorded", "1_per_min", "1_per_10min")
KEY = "suffix"


def folder():
    return ROOT / load_config()["paths"]["processed_dir"] / "v4"


# ---------------------------------------------------------------- long layer

class Units:
    """Long-window units: benign per network, recorded tunnels, slow replays per seed."""

    def __init__(self, d=None):
        d = d or folder()
        self.benign = {n: g.reset_index(drop=True) for n, g in pd.read_parquet(d / "benign_units.parquet").groupby("net")}
        self.real = pd.read_parquet(d / "real_units.parquet").assign(version="recorded")
        self.slow = pd.read_parquet(d / "slow_units.parquet")

    def tunnels(self, tools, seed):
        x = pd.concat([self.real, self.slow[self.slow["seed"] == seed]], ignore_index=True)
        return x[x["tool"].isin(tools)].reset_index(drop=True)


def shortcuts(frames):
    """Features with |Spearman rho| >= 0.7 against mean name length in any benign training network."""
    rho = {f: max(abs(np.nan_to_num(spearmanr(x[f], x["mean_length"]).statistic)) if x[f].nunique() > 1 else 0.0
                  for x in frames) for f in FEATURES}
    return rho, [f for f in FEATURES if rho[f] >= SHORTCUT_RHO]


def tunnel_weights(x):
    """Equal weight for tools, in a tool for versions, in a version for tunnels, in a tunnel for units."""
    w = 1.0 / x.groupby(["tool", "version", "capture"])["hour"].transform("size")
    w /= x.drop_duplicates(["tool", "version", "capture"]).groupby(["tool", "version"]).size() \
        .reindex(pd.MultiIndex.from_frame(x[["tool", "version"]])).to_numpy()
    return (w / x.groupby("tool")["version"].transform("nunique")).to_numpy()


class LongModel:
    def __init__(self, units, tools, nets, config, seed, drop=()):
        pos, neg = units.tunnels(tools, seed), [units.benign[n] for n in nets]
        self.rho, self.dropped = shortcuts(neg)
        self.features = [f for f in FEATURES if f not in self.dropped and f not in drop]
        wp, wn = tunnel_weights(pos), np.concatenate([np.full(len(b), 1 / len(b)) for b in neg])
        w = np.r_[wp / wp.sum(), wn / wn.sum()]
        X = np.vstack([x[self.features].to_numpy(float) for x in (pos, *neg)])
        y = np.r_[np.ones(len(pos)), np.zeros(len(wn))]
        model = la.build_model({k: v for k, v in config.items() if k != "fixed_directions"}, 42)
        if config.get("fixed_directions"):
            signs = [INCREASING[f.rsplit("_", 1)[0] if f != "popularity" else f] for f in self.features]
            model.set_params(monotone_constraints="(" + ",".join(map(str, signs)) + ")")
        self.model = la.fit_weighted(model, X, y, w * len(y) / 2)

    def score(self, x):
        return self.model.predict_proba(x[self.features].to_numpy(float))[:, 1].astype(float)


def unit_threshold(scores, budget):
    """scores: one array per network. Lowest threshold that keeps the budget in each of them."""
    s = np.concatenate(scores)
    nets = np.concatenate([np.full(len(x), i) for i, x in enumerate(scores)])
    return threshold(s, np.ones(len(s)), nets, budget)


# ---------------------------------------------------------------- short layers

class Data:
    """v3 windows plus the new ones, on a compact name table. Same interface as v3.pipeline.Data."""

    synthetic = v3.Data.synthetic

    def __init__(self, d=None, counts=None):
        d = d or folder()
        sub = pd.read_parquet(d / "names.parquet")["sub"].to_numpy(object)
        self.length = np.array([len(s) for s in sub])
        self.corpus = Corpus(sub)
        self.static = np.load(d / "static.npy", mmap_mode="r")
        self.draws = dict(np.load(d / "draws.npz"))
        c = pd.read_csv(counts or OUT_DIR / "v3_counts.csv")
        c = c[c["variant"] == "full"].set_index(["capture", "key"])
        win = pd.read_parquet(d / "windows.parquet").reset_index(drop=True)
        share = (c["eligible"] / c["sampled"].clip(lower=1)).reindex(pd.MultiIndex.from_frame(win[["capture", "key"]]))
        benign = (win["tool"] == "benign").to_numpy()
        win["weight"] = np.where(benign, share.to_numpy(), 1.0)
        args = self._pairs(win["window"].to_numpy(), pd.read_parquet(d / "pairs.parquet"))
        self.groups = {t: v3.Group(win, (win["tool"] == t).to_numpy(), *args) for t in v3.TOOLS}
        self.groups |= {n: v3.Group(win, benign & (win["lab"] == n).to_numpy(), *args) for n in v3.NETS}
        new = pd.read_parquet(d / "new_windows.parquet").assign(weight=1.0)
        args = self._pairs(new["window"].to_numpy(), pd.read_parquet(d / "more_pairs.parquet"))
        self.groups["adv"] = v3.Group(new, (new["tool"] == "adv").to_numpy(), *args)
        for n in v3.NETS:
            self.groups[f"all_{n}"] = v3.Group(new, ((new["tool"] == "allbenign") & (new["lab"] == n)).to_numpy(), *args)
        self._synth = {}

    @staticmethod
    def _pairs(window, pairs):
        at = np.full(int(window.max()) + 1, -1)
        at[window] = np.arange(len(window))
        return at[pairs["window"].to_numpy()], pairs["name_id"].to_numpy(), pairs["n_names"].to_numpy(float)


class NameSet(v3.NameSet):
    """Name model of v3 with the stored draws; fit, score and layer are inherited."""

    def __init__(self, data, nets, seed):
        self.d, self.nets, self.seed = data, tuple(nets), seed
        key = f"{seed}|{'+'.join(nets)}|"
        self.benign = {s: data.draws[key + s] for s in v3.SOURCES if key + s in data.draws}
        self.tools = {t: data.draws[f"{seed}|{t}"] for t in v3.TOOLS}
        ben = np.concatenate(list(self.benign.values()))
        self.lm = Bigram(data.corpus, ben)
        X = np.hstack([data.static, self.lm.features(data.corpus)]).astype(np.float32)
        self.rho, self.dropped = la.failing_features(X[ben], data.length[ben])
        self.features = [f for f in la.NAME_FEATURES if f not in self.dropped]
        self.cols = [la.NAME_FEATURES.index(f) for f in self.features]
        self.X = X[:, self.cols]
        corpus, static = data.synthetic(seed)
        self.synth = np.hstack([static, self.lm.features(corpus)]).astype(np.float32)[:, self.cols]


class ShortRule:
    """AND rule of v3 for one fold: the v3 threshold (1%) and the v4 threshold (0.5%)."""

    def __init__(self, parts):
        self.cal = v3.Calibration(parts)
        nets = np.concatenate([np.full(len(p[1]), p[0], dtype=object) for p in parts])
        name, vol, count, w = (np.concatenate([p[i] for p in parts]) for i in (1, 2, 3, 4))
        self.thr_v3 = self.cal.thr["and"]
        self.thr_v4 = threshold(self.cal.scores(name, vol, count)["and"], w, nets, SHORT_BUDGET)

    def alerts(self, name, vol, count):
        s = self.cal.scores(name, vol, count)["and"]
        return {"v3": s >= self.thr_v3, "short": s >= self.thr_v4}


def mark_units(units, win, alert):
    """Units whose source, suffix and hour hold an alerting window; and alerting groups without a unit."""
    k = ["capture", "src", "sfx", "hour"]
    a = win.loc[alert, k].drop_duplicates()
    if a.empty:
        return np.zeros(len(units), dtype=bool), a
    m = a.merge(units[k].drop_duplicates(), on=k, how="left", indicator=True)
    hit = pd.MultiIndex.from_frame(units[k]).isin(pd.MultiIndex.from_frame(a))
    return np.asarray(hit), m.loc[m["_merge"] == "left_only", k]
