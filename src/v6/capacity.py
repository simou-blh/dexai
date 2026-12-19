"""Most bytes per day one domain can carry under the limits of a rule (docs/v6_plan.md, section 6). SYNTHETIC streams.

Steady streams of three days, found by search with the real detector. The search stops at
4 queries per minute: from 5 in a window of 60 seconds on, detector v3 looks at the stream.
Writes results/tables/v6_capacity.csv.   Run:  python -m src.v6.capacity
"""
import json
from functools import lru_cache

import numpy as np
import pandas as pd

from src.data.build_v6_tables import folder
from src.data.inspect_quality import OUT_DIR
from src.experiments.two_layer_outer import require_committed
from src.v6.core import BITS, RULES, V5_RULE, Networks, alerts, units

DAYS, MOST = 3, 4 * 1440
LONG_NAME = 1100                                                  # bits in a name filled to the DNS limit with base32
COPIES, SETS = (1, 2, 3, 4, 6, 8, 12), (2, 4, 8, 16, 32, 64, 128, 256)


@lru_cache(maxsize=None)
def stream(kind, size, per_day):
    """Units of a steady stream. kind "new": per_day new names, each sent `size` times, 30 minutes apart.
    kind "set": per_day queries over `size` fixed names."""
    n = per_day * DAYS
    t = (np.arange(n) + 0.5) * 86400 / per_day
    if kind == "new":
        t, name = np.concatenate([t + 1800 * i for i in range(size)]), np.tile(np.arange(n), size)
    else:
        name = np.random.default_rng(0).integers(size, size=n)
    zero = np.zeros(len(t), int)
    return units(t, zero, zero, name, 0.0)


def seen(x, level, rule):
    return len(x) > 0 and bool(alerts(x, np.zeros(len(x)), level, rule).any())


def most(kind, size, level, rule):
    """Largest load per day without an alert."""
    low, up = 0, MOST // (size if kind == "new" else 1)
    if not seen(stream(kind, size, up), level, rule):
        return up
    while up - low > 1:
        mid = (low + up) // 2
        low, up = (low, mid) if seen(stream(kind, size, mid), level, rule) else (mid, up)
    return low


def burst(rule):
    """4 new names per minute, only in k - 1 of every n hours."""
    hours = [h for h in range(24 * DAYS) if h % rule["n"] < rule["k"] - 1]
    t = np.concatenate([h * 3600 + np.arange(240) * 15.0 for h in hours])
    zero = np.zeros(len(t), int)
    return units(t, zero, zero, np.arange(len(t)), 0.0), len(t) / DAYS


def report(level, rule):
    rows = []
    for kind, sizes in (("new", COPIES), ("set", SETS)):
        for size in sizes:
            load = most(kind, size, level, rule)
            bits = (load * BITS, load * LONG_NAME) if kind == "new" else (load * np.log2(size),) * 2
            rows.append({"strategy": kind, "size": size, "per_day": load, "bytes_words": bits[0] / 8, "bytes_long_names": bits[1] / 8})
    if rule["k"] > 1:
        x, names = burst(rule)
        if seen(x, level, rule):
            raise SystemExit("the burst was expected to pass")
        rows.append({"strategy": "burst", "size": rule["k"] - 1, "per_day": names, "bytes_words": names * BITS / 8, "bytes_long_names": names * LONG_NAME / 8})
    return rows


def main():
    selection = OUT_DIR / "v6_selection.json"
    require_committed(selection)
    data = Networks(pd.read_parquet(folder() / "benign.parquet"))
    final = RULES[json.loads(selection.read_text(encoding="utf-8"))["final"]["rule"]]
    rows = [{"method": m, "site": s, **r} for m, rule in (("v6", final), ("v5", V5_RULE)) for s, level in data.level.items() for r in report(level, rule)]
    pd.DataFrame(rows).round(1).to_csv(OUT_DIR / "v6_capacity.csv", index=False)
    x = pd.DataFrame(rows)
    print(x.loc[x.groupby(["method", "site", "strategy"])["bytes_long_names"].idxmax()].round(0).to_string(index=False))


if __name__ == "__main__":
    main()
