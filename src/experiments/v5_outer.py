"""Outer test of detector v5: one tool and one network held out (docs/v5_plan.md, section 5). Development, not blind.

Runs ONCE, with v5_selection.json committed and unchanged. Raw outputs in results/tables/:
  v5_tunnels.csv  recorded tunnels of the held-out tool and their SYNTHETIC mixed replays
  v5_words.csv    SYNTHETIC word tunnels (seed 2027), per cell; "dirty" = against a baseline that holds a tunnel
  v5_benign.csv   false alarms per site of the held-out network, after its baseline
Methods: v5, v5_no_whitelist, raw (never-repeated names in 24 h, no baseline, 0.5%), count_rule (v4, 1%).

Run from the project root:  python -m src.experiments.v5_outer
"""
import json

import numpy as np
import pandas as pd

from src.data.build_v5_tables import folder
from src.data.inspect_quality import OUT_DIR
from src.experiments.two_layer_outer import require_committed
from src.experiments.v4_select import captures_of
from src.v3.pipeline import NETS, SEEDS, TOOLS, others, without
from src.v5.core import CONFIGS, COUNTS, Detector, count_threshold, limits
from src.v5.pipeline import VERSIONS, false_alarms, hits, load, versions
from src.v5.synthetic import SEED

SELECTION, OUTPUTS = OUT_DIR / "v5_selection.json", ("tunnels", "words", "benign")
CELL = ["style", "mix", "rate", "hours"]
HOST_SITE = "Tu daily"


def alert_functions(data, config, nets, train):
    """Method -> function(units, level, names=None)."""
    out = {"v5": Detector(data, config, nets, train).alerts, "v5_no_whitelist": Detector(data, config, nets, train, False).alerts}
    for name, column, budget in (("raw", "n_24", 0.005), ("count_rule", "count24", 0.01)):
        t = count_threshold(data, column, nets, budget)
        out[name] = lambda x, level, names=None, c=column, t=t: x[c].to_numpy(float) >= t
    return out


def dirty_levels(data, words):
    """Reference levels of every site when its baseline already holds one word tunnel at 1 per 10 minutes."""
    w = words[(words["style"] == "two_words") & (words["mix"] == "alone") & (words["rate"] == "1_per_10min") & (words["hours"] == 24)]
    w = w[w["number"] == w["number"].min()]
    return {s: limits(pd.concat([b, w[w["hour"] < b["hour"].nunique()]])) for s, b in data.base.items()}


def hosts(data, per_cell=25):
    """(client, domain) pairs of the scored part of Tu daily whose domain is used by 3 or more clients."""
    x = data.test[HOST_SITE]
    x = x[x["name"] != "-"]
    n = x.groupby("name")["src"].nunique()
    p = x[x["name"].isin(n[n >= 3].index)][["src", "name"]].drop_duplicates().sort_values(["src", "name"]).reset_index(drop=True)
    return p.iloc[np.sort(np.random.default_rng(SEED).choice(len(p), per_cell, replace=False))].reset_index(drop=True)


def shared(data, words, pairs):
    """Word tunnels inside the traffic of a real client to a popular domain: the counts add up."""
    x, rng, out = data.test[HOST_SITE], np.random.default_rng(SEED), []
    first = int(x["hour"].min())
    for j, (number, w) in enumerate(words[words["style"] == "shared_domain"].groupby("number", sort=True)):
        h = pairs.iloc[j % len(pairs)]
        own = x[(x["src"] == h["src"]) & (x["name"] == h["name"])].set_index("hour")[[*COUNTS, "count24"]]
        w = w.assign(hour=w["hour"] + first + int(rng.integers(0, 3)), name=h["name"])
        base = own.reindex(w["hour"]).fillna(0).to_numpy()
        both = w.copy()
        both[[*COUNTS, "count24"]] = w[[*COUNTS, "count24"]].to_numpy(float) + base
        alone = w.copy()
        alone[[*COUNTS, "count24"]] = base
        out.append((both, alone))
    return tuple(pd.concat(p, ignore_index=True) for p in zip(*out))


def cell_rows(first, cells, tag):
    c = cells.assign(first=cells["number"].map(first))
    g = c.groupby(CELL).agg(tunnels=("number", "size"), alerted=("first", "count"), median_hours=("first", "median")).reset_index()
    return g.assign(**tag)


def run_fold(data, tunnels, words, dirty, inside, captures, seed, t, o, config):
    T, W, B, tag = [], [], [], {"seed": seed, "held_out": t, "net": o}
    methods = alert_functions(data, config, others((o,)), versions(tunnels, without(t), seed))
    x, own = versions(tunnels, [t], seed), words[words["style"] != "shared_domain"]
    cells = words[["number", *CELL]].drop_duplicates()
    for m, alert in methods.items():
        for v in VERSIONS:
            h = hits(alert, data, o, x[x["version"] == v], "capture").reindex(captures[t])
            T.append(pd.DataFrame({**tag, "method": m, "version": v, "capture": captures[t], "alerted": h.notna().to_numpy().astype(int),
                                   "hours_to_alert": h.round(2).to_numpy()}))
        W.append(cell_rows(hits(alert, data, o, own, "number"), cells[cells["style"] != "shared_domain"], {**tag, "method": m, "baseline": "clean"}))
        clean, data.level = data.level, dirty
        W.append(cell_rows(hits(alert, data, o, own, "number"), cells[cells["style"] != "shared_domain"], {**tag, "method": m, "baseline": "dirty"}))
        data.level = clean
        if o == "Tu":                                            # an hour that alerts without the tunnel is not a detection
            both, alone = inside
            a = alert(both, data.level[HOST_SITE], both["name"]) & ~alert(alone, data.level[HOST_SITE], alone["name"])
            W.append(cell_rows(both[a].groupby("number")["hours_to_alert"].min(), cells[cells["style"] == "shared_domain"],
                               {**tag, "method": m, "baseline": "clean"}))
        B += [{**tag, "method": m, **r} for r in false_alarms(data, o, alert)]
    return pd.concat(T), pd.concat(W), pd.DataFrame(B)


def main():
    require_committed(SELECTION)
    if any((OUT_DIR / f"v5_{n}.csv").exists() for n in OUTPUTS):
        raise SystemExit("the outer test has already been run; it is run once")
    choice = json.loads(SELECTION.read_text(encoding="utf-8"))["outer"]
    data, tunnels = load()
    words = pd.read_parquet(folder() / "words.parquet")
    dirty, inside, captures = dirty_levels(data, words), shared(data, words, hosts(data)), captures_of(None)
    parts = []
    for seed in SEEDS:
        parts += [run_fold(data, tunnels, words, dirty, inside, captures, seed, t, o, CONFIGS[choice[t][o]["config"]]) for t in TOOLS for o in NETS]
        print(f"seed {seed} done", flush=True)
    for n, frames in zip(OUTPUTS, zip(*parts)):
        pd.concat(frames, ignore_index=True).to_csv(OUT_DIR / f"v5_{n}.csv", index=False)
        print(f"written v5_{n}.csv", flush=True)


if __name__ == "__main__":
    main()
