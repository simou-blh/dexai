"""Units of the two-layer detector (docs/two_layer_plan.md, section 3).

Suffix rule, subdomain part, 60-second windows. The suffix, source, capture and
time build the window key only; none of them is ever a feature.
"""
import re

import numpy as np
import pandas as pd

VISIBLE = 41
WINDOW = 60.0
MIN_QUERIES = 5
NO_SUFFIX = "-"
KEYS = ("suffix", "source")
QTYPES = {1: "a", 28: "aaaa", 16: "txt", 5: "cname", 15: "mx", 10: "null"}
_LAST = re.compile(r"^([a-z]{2,24}|xn--[a-z0-9-]+)$")


def split_name(name):
    """(subdomain part, suffix) of a lower-case name; suffix "-" when none is recognisable."""
    q = name.rstrip(".")
    labels = q.split(".")
    if len(labels) >= 2 and _LAST.match(labels[-1]):
        return ".".join(labels[:-2])[:VISIBLE], ".".join(labels[-2:])
    return q[:VISIBLE], NO_SUFFIX


def strip_dnscat(name):
    return name[len("dnscat."):] if name.startswith("dnscat.") else name


def build_windows(ts, src, names, qtype, t0, key, cap, seed):
    """Aggregate one capture into windows.

    ts, src, qtype: arrays per query; names: lower-case full names per query.
    Returns (windows, pairs, totals): one row per sampled eligible window, the
    (window, subdomain part, number of distinct full names) pairs, and counts.
    """
    ts = np.asarray(ts, dtype=float)
    codes, uniq = pd.factorize(np.asarray(names, dtype=object))
    parts = [split_name(q) for q in uniq]
    sfx = pd.factorize(np.array([p[1] for p in parts], dtype=object))[0] if parts else np.array([], int)
    src = pd.factorize(np.asarray(src))[0]
    w = np.floor((ts - t0) / WINDOW).astype(np.int64)
    k = pd.DataFrame({"src": src, "sfx": sfx[codes] if key == "suffix" else 0, "w": w})
    gid = k.groupby(["src", "sfx", "w"], sort=True).ngroup().to_numpy()
    n_all = int(gid.max()) + 1 if len(gid) else 0
    n_q = np.bincount(gid, minlength=n_all)
    eligible = np.flatnonzero(n_q >= MIN_QUERIES)
    totals = {"windows": n_all, "eligible": len(eligible),
              "client_hours": len(pd.DataFrame({"s": src, "h": np.floor(ts / 3600)}).drop_duplicates())}
    if len(eligible) > cap:
        chosen = np.sort(np.random.default_rng(seed).choice(eligible, cap, replace=False))
    else:
        chosen = eligible
    totals["sampled"] = len(chosen)
    new = np.full(n_all, -1)
    new[chosen] = np.arange(len(chosen))
    g = new[gid]
    keep = g >= 0
    g, c, t, q = g[keep], codes[keep], ts[keep], np.asarray(qtype)[keep]
    n = len(chosen)
    lo, hi = np.full(n, np.inf), np.full(n, -np.inf)
    np.minimum.at(lo, g, t)
    np.maximum.at(hi, g, t)
    win = pd.DataFrame({"n_queries": np.bincount(g, minlength=n), "active_s": hi - lo})
    for code, label in QTYPES.items():
        win[f"q_{label}"] = np.bincount(g, weights=(q == code), minlength=n) / win["n_queries"]
    pair = pd.DataFrame({"window": g, "c": c}).drop_duplicates()
    win["n_unique"] = np.bincount(pair["window"], minlength=n)
    sub = np.array([p[0] for p in parts], dtype=object)
    pair["sub"] = sub[pair["c"].to_numpy()]
    pairs = pair.groupby(["window", "sub"], sort=False).size().rename("n_names").reset_index()
    return win, pairs, totals


def name_pool(names, cap, seed):
    """Distinct non-empty subdomain parts of a capture (at most cap) and the share of names without one."""
    uniq = pd.unique(np.asarray(names, dtype=object))
    subs = pd.Series([split_name(q)[0] for q in uniq], dtype=object)
    empty = float((subs.str.len() == 0).mean()) if len(subs) else float("nan")
    subs = subs[subs.str.len() > 0].drop_duplicates()
    if len(subs) > cap:
        subs = subs.sample(cap, random_state=seed)
    return subs.tolist(), empty, len(uniq)
