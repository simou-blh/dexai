"""Long-window units of detector v4 (docs/v4_plan.md, section 2).

A unit is one source, one registered domain and one hour in which the source
queried the domain. Every quantity is a trailing sum over hours, so it is computed
with running sums instead of one pass per window.
"""
from functools import lru_cache
from pathlib import Path

import numpy as np
import pandas as pd

from src.tunnel.windows import MIN_QUERIES, NO_SUFFIX, VISIBLE, _LAST

HOUR, WINDOWS, DAY = 3600, (1, 6, 24), 24
PSL = Path(__file__).parent / "lists" / "public_suffix_list.dat"
FEATURES = [f"{f}_{h}h" for h in WINDOWS for f in ("log_new", "log_bytes", "repeat")] + ["popularity"]
INCREASING = {"log_new": 1, "log_bytes": 1, "repeat": -1, "popularity": -1}


@lru_cache(maxsize=1)
def suffix_rules():
    rules = set()
    for line in PSL.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("//"):
            mark, rest = ("!", line[1:]) if line[0] == "!" else ("", line)
            rules.add(mark + rest)
            try:
                rules.add(mark + ".".join(p if p == "*" else p.encode("idna").decode() for p in rest.split(".")))
            except UnicodeError:
                pass
    return rules


def registered_domain(name):
    """(subdomain part cut at 41 characters, registered domain) of a lower-case name."""
    labels = name.rstrip(".").split(".")
    if len(labels) < 2 or not _LAST.match(labels[-1]):
        return name.rstrip(".")[:VISIBLE], NO_SUFFIX
    rules, size = suffix_rules(), 1
    for i in range(len(labels)):
        tail = ".".join(labels[i:])
        if "!" + tail in rules:
            size = len(labels) - i - 1
            break
        if tail in rules or ".".join(["*"] + labels[i + 1:]) in rules:
            size = len(labels) - i
            break
    cut = max(len(labels) - size - 1, 0)
    return ".".join(labels[:cut])[:VISIBLE], ".".join(labels[cut:])


def trailing(unit_key, unit_hour, key, start, stop, value):
    """For each unit: sum of `value` over the rows of its key with start <= hour < stop. Units sorted by key, hour."""
    k = np.concatenate([key, key, unit_key])
    h = np.concatenate([start, stop, unit_hour])
    v = np.concatenate([value, -np.asarray(value, float), np.zeros(len(unit_key))])
    last = np.r_[np.zeros(2 * len(key), int), np.ones(len(unit_key), int)]       # a unit sees all changes of its hour
    o = np.lexsort((last, h, k))
    run = np.cumsum(v[o])
    out = np.empty(len(unit_key))
    at = np.flatnonzero(last[o])
    out[o[at] - 2 * len(key)] = run[at]                            # every row adds and removes its value: no carry-over
    return np.round(out, 6) + 0.0


def distinct_spans(key, item, hour, length=DAY):
    """Hours in which each (key, item) counts as seen in the last `length` hours, without overlap."""
    d = pd.DataFrame({"k": key, "i": item, "h": hour}).drop_duplicates().sort_values(["k", "i", "h"])
    k, i, h = (d[c].to_numpy() for c in "kih")
    same = np.r_[(k[1:] == k[:-1]) & (i[1:] == i[:-1]), False]
    stop = h + length
    stop[same] = np.minimum(stop[same], h[1:][same[:-1]])
    return k, h, stop


def active_clients(src, hour):
    """Clients with a query in the 24 h up to the end of each hour."""
    k, a, z = distinct_spans(np.zeros(len(src), int), src, hour)
    hours = np.unique(hour)
    return pd.Series(trailing(np.zeros(len(hours), int), hours, k, a, z, np.ones(len(k))), index=hours)


def units(ts, src, domain, name, size, active=None, t0=None):
    """One row per unit with at least 5 queries in 24 h. All inputs are per query.

    domain, name and src are integer codes; size is the length of the subdomain
    part. active: number of active clients per hour, when the rows are only a part
    of the network.
    """
    ts = np.asarray(ts, float)
    src, domain, name, size = (np.asarray(x) for x in (src, domain, name, size))
    hour = np.floor((ts - (ts.min() if t0 is None else t0)) / HOUR).astype(np.int64)
    o = np.lexsort((ts, name))
    seen = np.r_[False, (name[o][1:] == name[o][:-1]) & (np.diff(ts[o]) <= DAY * HOUR)]
    new = np.empty(len(ts))
    new[o] = ~seen
    pair, _ = pd.factorize(pd.Series(src.astype(np.int64) * (int(domain.max()) + 1) + domain), sort=True)
    b = pd.DataFrame({"p": pair, "hour": hour, "src": src, "domain": domain, "q": 1.0, "new": new, "bytes": size.astype(float)})
    b = b.groupby(["p", "hour"], sort=True).agg(src=("src", "first"), domain=("domain", "first"), q=("q", "sum"),
                                              new=("new", "sum"), bytes=("bytes", "sum")).reset_index()
    p, h = b["p"].to_numpy(), b["hour"].to_numpy()
    out = b[["src", "domain", "hour"]].copy()
    for w in WINDOWS:
        q, n, size_sum = (trailing(p, h, p, h, h + w, b[c].to_numpy()) for c in ("q", "new", "bytes"))
        out[f"log_new_{w}h"], out[f"log_bytes_{w}h"], out[f"repeat_{w}h"] = np.log1p(n), np.log1p(size_sum), 1 - n / q
    out["mean_length"] = size_sum / q
    out["q24"] = q
    k, a, z = distinct_spans(pair, name, hour)
    out["count24"] = trailing(p, h, k, a, z, np.ones(len(k)))
    n_active = active_clients(src, hour) if active is None else active
    dom = out["domain"].to_numpy()
    o = np.lexsort((h, dom))
    k, a, z = distinct_spans(domain, src, hour)
    clients = np.empty(len(out))
    clients[o] = trailing(dom[o], h[o], k, a, z, np.ones(len(k)))
    n_active = n_active.reindex(h).ffill().to_numpy(float)
    out["popularity"] = (clients - 1) / np.maximum(n_active - 1, 1)
    out["clients"] = clients
    return out[out["q24"] >= MIN_QUERIES].reset_index(drop=True)


def replay(ts, gap, rng, hours=DAY, jitter=0.2):
    """New times for a query sequence: one query every `gap` seconds, for at most `hours`. Keeps the order."""
    n = min(len(ts), int(hours * HOUR / gap))
    steps = gap * (1 + rng.uniform(-jitter, jitter, n))
    return np.argsort(ts, kind="stable")[:n], rng.uniform(0, HOUR) + np.cumsum(steps)
