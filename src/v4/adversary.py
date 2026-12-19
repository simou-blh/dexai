"""SYNTHETIC low-and-slow tunnels made of ordinary words (docs/v4_plan.md, section 4).

Random payload picks words from the EFF list. The output is times and names only;
nothing is ever sent. Used once, to score the outer test.
"""
from itertools import product
from pathlib import Path

import numpy as np

WORDS = Path(__file__).parent / "lists" / "eff_large_wordlist.txt"
SEED, PER_CELL, JITTER = 2026, 25, 0.3
STYLES = ("one_word", "two_words", "labels", "service")
HARD = ("five_domains", "fixed_set", "shared_domain")
GAPS, HOURS = {"1_per_min": 60.0, "1_per_10min": 600.0}, (6, 24)
SERVICES = ("mail", "api", "cdn", "img", "app", "login", "static", "update", "shop", "news", "docs", "media")
ORDINARY = ("www", "mail", "api", "cdn", "")


def words():
    return np.array([x.split()[1] for x in WORDS.read_text(encoding="utf-8").splitlines() if x.strip()], dtype=object)


def names(style, n, rng, vocabulary):
    w = vocabulary[rng.integers(len(vocabulary), size=(max(n, 64), 3))]
    if style == "fixed_set":
        return (w[:64, 0] + "-" + w[:64, 1])[rng.integers(64, size=n)]
    w = w[:n]
    if style == "one_word":
        return w[:, 0]
    if style == "labels":
        return w[:, 0] + "." + w[:, 1] + "." + w[:, 2]
    if style == "service":
        return np.array(SERVICES, dtype=object)[rng.integers(len(SERVICES), size=n)] + "-" + w[:, 0]
    return w[:, 0] + "-" + w[:, 1]


def tunnels(seed=SEED, per_cell=PER_CELL):
    """Yield (cell, number, times in seconds, subdomain parts, domain number 0 to 4, is payload)."""
    rng, vocabulary = np.random.default_rng(seed), words()
    cells = [(s, m, g, h) for s, m, g, h in product(STYLES, ("alone", "lookups"), GAPS, HOURS)]
    cells += [(s, "alone", g, h) for s, g, h in product(HARD, GAPS, HOURS)]
    for style, mix, gap, hours in cells:
        for i in range(per_cell):
            n = int(hours * 3600 / GAPS[gap])
            start = rng.uniform(0, 3600)
            t = start + np.cumsum(GAPS[gap] * (1 + rng.uniform(-JITTER, JITTER, n)))
            sub = names(style, n, rng, vocabulary)
            dom = rng.integers(5, size=n) if style == "five_domains" else np.zeros(n, dtype=int)
            real = np.ones(n, dtype=bool)
            if mix == "lookups":
                t = np.r_[t, rng.uniform(t[0], t[-1], n)]
                sub = np.r_[sub, np.array(ORDINARY, dtype=object)[rng.integers(len(ORDINARY), size=n)]]
                dom, real = np.r_[dom, np.zeros(n, dtype=int)], np.r_[real, np.zeros(n, dtype=bool)]
                o = np.argsort(t, kind="stable")
                t, sub, dom, real = t[o], sub[o], dom[o], real[o]
            yield {"style": style, "mix": mix, "rate": gap, "hours": hours}, i, t, sub, dom, real
