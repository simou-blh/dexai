"""SYNTHETIC tunnels built to defeat v5 (docs/v6_plan.md, section 5). Times and names only; nothing is ever sent."""
from itertools import product

import numpy as np

from src.v4.adversary import ORDINARY, STYLES, names, words

DEV_SEED, OUTER_SEED, PER_CELL, DAY_S = 2029, 2030, 20, 86400.0
KINDS = ("once", "twice", "three_times", "set_64", "set_16")
GAPS = {"1_per_min": 60.0, "1_per_5min": 300.0, "1_per_10min": 600.0}
CELL = ["kind", "rate"]


def tunnel(kind, gap, rng, vocabulary):
    """Times in seconds from 0 to 24 h, and subdomain parts. gap: mean time between two queries, repeats included."""
    copies = {"twice": 2, "three_times": 3}.get(kind, 1)
    n = int(DAY_S / gap / copies)
    t = np.cumsum(gap * copies * (1 + rng.uniform(-0.3, 0.3, n)))
    if kind.startswith("set_"):
        fixed = names("two_words", 64, rng, vocabulary)[:int(kind[4:])]
        sub = fixed[rng.integers(len(fixed), size=n)]
    else:
        sub = names(STYLES[rng.integers(len(STYLES))], n, rng, vocabulary)
    times, parts = [t], [sub]
    for _ in range(copies - 1):
        times.append(times[-1] + rng.uniform(600, 7200, n))
        parts.append(sub)
    m = int(round(rng.uniform(0, 1) * n * copies))
    times.append(rng.uniform(0, DAY_S, m))
    parts.append(np.array(ORDINARY, dtype=object)[rng.integers(len(ORDINARY), size=m)])
    t, sub = np.concatenate(times), np.concatenate(parts)
    o = np.argsort(t, kind="stable")
    o = o[t[o] < DAY_S]
    return t[o], sub[o]


def tunnels(seed, per_cell=PER_CELL):
    """Yield (cell, number, times, subdomain parts)."""
    rng, vocabulary, j = np.random.default_rng(seed), words(), 0
    for kind, rate in product(KINDS, GAPS):
        for _ in range(per_cell):
            yield {"kind": kind, "rate": rate}, j, *tunnel(kind, GAPS[rate], rng, vocabulary)
            j += 1
