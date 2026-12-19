"""Units of detector v6 (docs/v6_plan.md). Output in data/processed/v6/ (git-ignored): benign.parquet,
tools.parquet (recorded, and SYNTHETIC mixed replays per seed), adversary_<seed>.parquet (SYNTHETIC).
Counts in results/tables/v6_counts.csv. Nothing here fits or chooses anything.

Run from the project root:  python -m src.data.build_v6_tables
"""
import gc

import numpy as np
import pandas as pd

from src.data.build_v5_tables import streams
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.v3.pipeline import SEEDS
from src.v4.longwin import HOUR, registered_domain
from src.v5 import synthetic
from src.v5.core import baseline_hours
from src.v6 import adversary, core

KEEP = ["hour", *core.STATS]


def folder():
    return ROOT / load_config()["paths"]["processed_dir"] / "v6"


def benign_units(ev, t0):
    """Units of one benign stream, hours counted from t0, and its recorded hours."""
    code, uniq = pd.factorize(ev["name"].to_numpy(object))
    parts = [registered_domain(q) for q in uniq]
    dom, domains = pd.factorize(np.array([p[1] for p in parts], dtype=object))
    size = np.array([len(p[0]) for p in parts])
    u = core.units(ev["ts"], pd.factorize(ev["src"])[0], dom[code], code, t0, size[code])
    return u.assign(name=domains[u["domain"]]), np.unique(np.floor((ev["ts"] - t0) / HOUR).astype(int))


def tunnel_units(t, codes, start=None):
    """Units of one tunnel with a domain of its own, hours from `start` or from its first query."""
    t = np.asarray(t, float)
    u = core.units(t, np.zeros(len(t), int), np.zeros(len(t), int), codes, start)
    return u[KEEP].assign(hours_to_alert=u["hour"] + 1 - (t.min() - (t.min() if start is None else start)) / HOUR)


def all_streams(proc):
    yield from streams(proc)
    for group in ("normal", "wildcard"):                         # wildcard has no baseline of its own
        yield "GraphTunnel", "GraphTunnel", group, "benign", pd.read_parquet(proc / "graphtunnel" / f"{group}.parquet")


def adversarial_units(seed):
    x = [tunnel_units(t, pd.factorize(sub)[0], 0.0).assign(id=j, **cell) for cell, j, t, sub in adversary.tunnels(seed)]
    return pd.concat(x, ignore_index=True)


def main():
    proc, out = ROOT / load_config()["paths"]["processed_dir"], folder()
    out.mkdir(exist_ok=True)
    benign, real, counts, hours, origin, k, n_src = [], [], [], {}, {}, 0, 0
    for site, net, cap, tool, ev in all_streams(proc):
        if tool == "benign":
            late = cap == "wildcard"
            t0 = float(ev["ts"].min()) if late else origin.setdefault(site, float(ev["ts"].min()))
            u, h = benign_units(ev, t0)
            if late:
                u["hour"] += 100_000                             # apart from the first group, and after its baseline
            else:
                hours.setdefault(site, []).append(h)
            n_src += 1
            benign.append(u.assign(src=u["src"] + 10_000 * n_src, site=site, net=net, capture=cap))
            counts.append({"site": site, "capture": cap, "queries": len(ev), "units": len(u), "recorded_hours": len(h)})
            print(counts[-1], flush=True)
        else:
            tag, code = {"tool": tool, "lab": net, "capture": cap}, pd.factorize(ev["name"].to_numpy(object))[0]
            real.append(tunnel_units(ev["ts"], code).assign(version="recorded", seed=0, **tag))
            for seed in SEEDS:
                for rate, gap in synthetic.GAPS.items():         # the replays of v5: same seeds, same numbers
                    t, c = synthetic.mixed_replay(ev["ts"], code, gap, np.random.default_rng([seed, int(gap), k]))
                    real.append(tunnel_units(t, c, 0.0).assign(version=rate, seed=seed, **tag))
            k += 1
        del ev
        gc.collect()
    benign, real = pd.concat(benign, ignore_index=True), pd.concat(real, ignore_index=True)
    benign["baseline"] = False
    for s, h in hours.items():
        benign.loc[(benign["site"] == s) & benign["hour"].isin(baseline_hours(np.concatenate(h))), "baseline"] = True
    real["id"] = real.groupby(["capture", "version", "seed"]).ngroup()
    benign.to_parquet(out / "benign.parquet", index=False)
    real.to_parquet(out / "tools.parquet", index=False)
    for seed in (adversary.DEV_SEED, adversary.OUTER_SEED):
        adversarial_units(seed).to_parquet(out / f"adversary_{seed}.parquet", index=False)
    c = pd.DataFrame(counts)
    c["baseline_units"] = c["site"].map(benign[benign["baseline"]].groupby("site").size())
    c["scored_units"] = c["site"].map(benign[~benign["baseline"]].groupby("site").size())
    c.to_csv(OUT_DIR / "v6_counts.csv", index=False)
    print(c.to_string(), f"\n{k} recorded tunnels")


if __name__ == "__main__":
    main()
