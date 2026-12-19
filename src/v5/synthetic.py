"""SYNTHETIC traffic of detector v5: mixed replays for training, word tunnels for the tests (docs/v5_plan.md).

The output is times and name codes only; nothing is ever sent.
"""
from itertools import product

import numpy as np

from src.v4.adversary import GAPS, HOURS, JITTER, PER_CELL, STYLES, names, words
from src.v4.longwin import DAY, replay

SEED, ORDINARY = 2027, ("www", "mail", "api", "cdn", "")
HARD = ("five_domains", "fixed_set", "double", "shared_domain")
LOOKUPS = {"alone": 0, "lookups": 1, "lookups_x3": 3}


def mixed_replay(ts, codes, gap, rng):
    """Real tunnel names in their order, one every `gap` seconds, with 0.5 to 3 ordinary lookups per query."""
    o, t = replay(np.asarray(ts, float), gap, rng, DAY)
    n = int(round(rng.uniform(0.5, 3) * len(t)))
    extra = int(codes.max()) + 1 + rng.integers(len(ORDINARY), size=n)
    return np.r_[t, rng.uniform(t[0], t[-1], n)], np.r_[codes[o], extra]


def tunnels(seed=SEED, per_cell=PER_CELL):
    """Yield (cell, number, times, subdomain parts, domain number)."""
    rng, vocabulary = np.random.default_rng(seed), words()
    cells = list(product(STYLES, LOOKUPS, GAPS, HOURS)) + [(s, "alone", g, h) for s, g, h in product(HARD, GAPS, HOURS)]
    for style, mix, gap, hours in cells:
        for i in range(per_cell):
            n = int(hours * 3600 / GAPS[gap])
            t = rng.uniform(0, 3600) + np.cumsum(GAPS[gap] * (1 + rng.uniform(-JITTER, JITTER, n)))
            sub = names(style if style not in ("double", "shared_domain") else "two_words", n, rng, vocabulary)
            dom = rng.integers(5, size=n) if style == "five_domains" else np.zeros(n, dtype=int)
            if style == "double":                               # every name is sent again 10 minutes to 2 hours later
                t, sub, dom = np.r_[t, t + rng.uniform(600, 7200, n)], np.r_[sub, sub], np.r_[dom, dom]
            m = LOOKUPS[mix] * n
            if m:
                t = np.r_[t, rng.uniform(t[0], t[-1], m)]
                sub = np.r_[sub, np.array(ORDINARY, dtype=object)[rng.integers(len(ORDINARY), size=m)]]
                dom = np.r_[dom, np.zeros(m, dtype=int)]
            o = np.argsort(t, kind="stable")
            yield {"style": style, "mix": mix, "rate": gap, "hours": hours}, i, t[o], sub[o], dom[o]
