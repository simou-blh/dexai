"""Counts, limits, persistence and rules of detector v6 (docs/v6_plan.md, sections 2 to 4).

A unit is one source, one registered domain and one active hour, as in v5. Names are
only counted, never read: no length, address or clock time reaches a rule.
"""
from itertools import product

import numpy as np
import pandas as pd
from scipy.stats import spearmanr

from src.robust.features import SHORTCUT_RHO
from src.v4.longwin import DAY, HOUR, trailing
from src.v5 import core as v5

R = (1, 2, 3, 5)
RARE, BITS = [f"rare_{r}" for r in R], 2 * np.log2(7776)      # two words of the EFF list
STATS = [*RARE, "info", "n_24"]                                # n_24: the count of v5, for comparison
FLOOR = {**{s: float(v5.FLOOR) for s in STATS}, "info": v5.FLOOR * BITS}
PERSISTENCE = ((2, 3), (2, 6), (3, 6), (4, 6), (3, 12), (6, 12), (6, 24), (12, 24))
CHOICES = [*((s,) for s in RARE), ("info",), *((s, "info") for s in RARE)]
RULES = [{"stats": s, "m": m, "k": k, "n": n} for s, m, (k, n) in product(CHOICES, (1, 2), PERSISTENCE)]
NO_PERSISTENCE = [{"stats": s, "m": m, "k": 1, "n": 1} for s, m in product(CHOICES, (1, 2))]
V5_RULE = {"stats": ("n_24",), "m": 1, "k": 1, "n": 1}


def label(rule):
    return f"{' or '.join(rule['stats'])}, m={rule['m']}, {rule['k']} of {rule['n']} h"


def visits(ts, name):
    """Rows that start a visit: the first query of a run, then one per minute the run lasts. Sorted by name, time."""
    o = np.lexsort((ts, name))
    t, n = ts[o], name[o]
    new = np.r_[True, (n[1:] != n[:-1]) | (np.diff(t) > v5.SAME)]
    start = t[np.flatnonzero(new)[np.cumsum(new) - 1]]
    slot = np.floor((t - start) / v5.SAME)
    return o[new | np.r_[True, np.diff(slot) != 0]]


def segments(group, hour):
    """Spans of hours with a constant number of visits in the last 24 h. Rows sorted by group, hour.

    Returns start, stop, count and the position after the latest visit of each span with a visit.
    """
    big = int(hour.max()) + DAY + 2
    x = group * big + hour
    at = np.unique(np.r_[x, x + DAY])
    right = np.searchsorted(x, at, "right")
    count = right - np.searchsorted(x, at - DAY, "right")
    i = np.flatnonzero(count > 0)                                # the last span of a group is empty, so i + 1 exists
    base = at[i] // big * big
    return at[i] - base, at[i + 1] - base, count[i], right[i]


def units(ts, src, domain, name, t0=None, size=None):
    """Units of v5 with the counts of v6. src, domain and name are integer codes of one network."""
    ts = np.asarray(ts, float) - (np.min(ts) if t0 is None else t0)
    src, domain, name = (np.asarray(x).astype(np.int64) for x in (src, domain, name))
    out = v5.units(ts, src, domain, name, 0.0, size)
    base = int(domain.max()) + 1
    key, hour = src * base + domain, np.floor(ts / HOUR).astype(np.int64)
    k, h = out["src"].to_numpy() * base + out["domain"].to_numpy(), out["hour"].to_numpy()

    v = visits(ts, name)
    a, b, count, right = segments(name[v], hour[v])
    owner, few = key[v], np.flatnonzero(count <= max(R))
    pairs = pd.concat([pd.DataFrame({"s": few[count[few] > i], "k": owner[right[few[count[few] > i]] - 1 - i]}) for i in range(max(R))])
    pairs = pairs.drop_duplicates()                              # a name counts once per source and domain
    s, own = pairs["s"].to_numpy(), pairs["k"].to_numpy()
    for r in R:
        j = count[s] <= r
        out[f"rare_{r}"] = trailing(k, h, own[j], a[s[j]], b[s[j]], np.ones(int(j.sum())))

    item = pd.factorize(key * (int(name.max()) + 1) + name)[0]
    v = visits(ts, item)
    a, b, count, right = segments(item[v], hour[v])
    own = key[v][right - 1]
    names, total = (trailing(k, h, own, a, b, x.astype(float)) for x in (np.ones(len(a)), count))
    same = trailing(k, h, own, a, b, count * np.log2(count))
    out["info"] = BITS * names + (total - names) * np.maximum(np.log2(np.maximum(total, 1)) - same / np.maximum(total, 1), 0)
    return out


def limits(baseline):
    """Limit of every statistic: its floor, or the 99.5th percentile of the baseline units."""
    return {s: max(FLOOR[s], float(np.quantile(baseline[s].to_numpy(float), v5.QUANTILE))) for s in STATS}


def high(x, level, rule):
    return np.any([x[s].to_numpy(float) >= rule["m"] * level[s] for s in rule["stats"]], axis=0)


def persistent(pair, hour, hit, k, n):
    """High units with at least k high units of their pair in the last n clock hours. Any row order."""
    pair, hour, hit = pd.factorize(np.asarray(pair))[0].astype(np.int64), np.asarray(hour, np.int64), np.asarray(hit, bool)
    if k == 1 or not len(hit):
        return hit
    hour = hour - hour.min()
    x = pair * (int(hour.max()) + n + 2) + hour
    s = np.sort(x[hit])
    return hit & (np.searchsorted(s, x, "right") - np.searchsorted(s, x - n, "right") >= k)


def alerts(x, pair, level, rule, whitelist=frozenset()):
    """Alert of every unit. pair: source and domain of each unit. x may hold the baseline hours, as history."""
    hit = high(x, level, rule)
    if whitelist:
        hit &= ~x["name"].isin(whitelist).to_numpy()
    return persistent(pair, x["hour"], hit, rule["k"], rule["n"])


class Networks:
    """Benign units of every site, with limits, and whitelists made from other networks."""

    def __init__(self, benign):
        self.site = {s: g.reset_index(drop=True) for s, g in benign.groupby("site")}
        self.sites = benign.groupby("net")["site"].unique().map(sorted).to_dict()
        self.pair = {s: g.groupby(["src", "name"]).ngroup().to_numpy() for s, g in self.site.items()}
        self.level = {s: limits(g[g["baseline"]]) for s, g in self.site.items()}
        churn = {n: g for n, g in benign.groupby("net")}
        self.churn = {n: v5.high_churn(g) for n, g in churn.items()}
        self.rho = {s: {c: self._rho(g, c, self.level[s][c]) for c in STATS} for s, g in self.site.items()}

    @staticmethod
    def _rho(x, stat, level):
        e = np.log2(np.maximum(x[stat].to_numpy(float) / level, 1.0))
        return 0.0 if np.ptp(e) == 0 else float(abs(spearmanr(e, x["mean_length"]).statistic))

    def whitelist(self, nets):
        return frozenset().union(*(self.churn[n] for n in nets))

    def dropped(self, nets):
        """Statistics that follow name length in a site of `nets`."""
        return {c for c in STATS for n in nets for s in self.sites[n] if self.rho[s][c] >= SHORTCUT_RHO}

    def false_alarms(self, net, rule, whitelist):
        rows = []
        for s in self.sites[net]:
            x = self.site[s]
            scored = ~x["baseline"].to_numpy()
            a = alerts(x, self.pair[s], self.level[s], rule, whitelist) & scored
            rows.append({"site": s, "units": int(scored.sum()), "false_alarms": int(a.sum()), "pairs_alerted": len(np.unique(self.pair[s][a]))})
        return rows

    def caught(self, net, x, rule):
        """First alert in hours of every tunnel (column id); it must alert against every site of the network."""
        first = [x[alerts(x, x["id"], self.level[s], rule)].groupby("id")["hours_to_alert"].min() for s in self.sites[net]]
        return pd.concat(first, axis=1, join="inner").max(axis=1)
