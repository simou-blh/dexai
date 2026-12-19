"""Units of detector v5 (docs/v5_plan.md). Output in data/processed/v5/ (git-ignored):
benign.parquet (with the registered domain, for the whitelist), tunnels.parquet
(recorded, and SYNTHETIC mixed replays per seed) and words.parquet (SYNTHETIC word
tunnels, seed 2027). Counts in results/tables/v5_counts.csv. Nothing here fits a model.

Run from the project root:  python -m src.data.build_v5_tables
"""
import gc

import numpy as np
import pandas as pd

from src.data.build_tunnel_windows import captures
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.v3.pipeline import SEEDS
from src.v4.longwin import HOUR, registered_domain
from src.v5 import core, synthetic
from src.v5.synthetic import GAPS

KEEP = ["src", "domain", "hour", *core.COUNTS, "count24"]


def folder():
    return ROOT / load_config()["paths"]["processed_dir"] / "v5"


def streams(proc):
    """(site, network, capture, tool, events). UFU files are days apart, so each keeps its own clients."""
    cic = []
    for lab, cap, tool, ev in captures(proc):
        if tool == "benign" and lab == "CIC":
            cic.append(ev)
            continue
        if cic:
            yield "CIC", "CIC", "all", "benign", pd.concat(cic, ignore_index=True)
            cic = []
        yield lab, lab, cap, tool, ev
    daily = []
    for r in pd.read_csv(OUT_DIR / "blind_tu_files.csv").itertuples():
        ev = pd.read_parquet(proc / "tu_events" / f"{r.capture}.parquet")
        if r.tool != "benign":
            yield "Tu", "Tu", r.capture, r.tool, ev
        elif r.capture == "ALEXA":
            yield "Tu ALEXA", "Tu", "ALEXA", "benign", ev
        else:
            daily.append(ev)
    yield "Tu daily", "Tu", "daily", "benign", pd.concat(daily, ignore_index=True)


def benign_units(ev, t0):
    """Units of one benign stream, with hours counted from t0, and its recorded hours."""
    code, uniq = pd.factorize(ev["name"].to_numpy(object))
    parts = [registered_domain(q) for q in uniq]
    dom, domains = pd.factorize(np.array([p[1] for p in parts], dtype=object))
    size = np.array([len(p[0]) for p in parts])
    u = core.units(ev["ts"], pd.factorize(ev["src"])[0], dom[code], code, t0, size[code])
    return u.assign(name=domains[u["domain"]]), np.unique(np.floor((ev["ts"] - t0) / HOUR).astype(int))


def tunnel_units(t, codes, dom=None, start=None):
    """Units of one tunnel with a domain of its own (or several: dom), hours from its first query."""
    t = np.asarray(t, float)
    u = core.units(t, np.zeros(len(t), int), np.zeros(len(t), int) if dom is None else dom, codes, start)
    return u[KEEP].assign(hours_to_alert=u["hour"] + 1 - (t.min() - (t.min() if start is None else start)) / HOUR)


def main():
    proc, out = ROOT / load_config()["paths"]["processed_dir"], folder()
    out.mkdir(exist_ok=True)
    benign, real, counts, hours, origin, k, n_src = [], [], [], {}, {}, 0, 0
    for site, net, cap, tool, ev in streams(proc):
        if tool == "benign":
            t0 = origin.setdefault(site, float(ev["ts"].min()))
            u, h = benign_units(ev, t0)
            if (h < 0).any():
                raise SystemExit(f"{site}: captures are not in time order")
            hours.setdefault(site, []).append(h)
            n_src += 1
            benign.append(u.assign(src=u["src"] + 10_000 * n_src, site=site, net=net, capture=cap))
            counts.append({"site": site, "capture": cap, "queries": len(ev), "units": len(u), "recorded_hours": len(h)})
            print(counts[-1], flush=True)
        else:
            tag, code = {"tool": tool, "lab": net, "capture": cap}, pd.factorize(ev["name"].to_numpy(object))[0]
            real.append(tunnel_units(ev["ts"], code).assign(version="recorded", seed=0, **tag))
            for seed in SEEDS:
                for rate, gap in GAPS.items():
                    t, c = synthetic.mixed_replay(ev["ts"], code, gap, np.random.default_rng([seed, int(gap), k]))
                    real.append(tunnel_units(t, c, start=0.0).assign(version=rate, seed=seed, **tag))
            k += 1
        del ev
        gc.collect()
    benign = pd.concat(benign, ignore_index=True)
    base = {s: core.baseline_hours(np.concatenate(h)) for s, h in hours.items()}
    benign["baseline"] = False
    for s, h in base.items():
        benign.loc[(benign["site"] == s) & benign["hour"].isin(h), "baseline"] = True
    benign.to_parquet(out / "benign.parquet", index=False)
    pd.concat(real, ignore_index=True).to_parquet(out / "tunnels.parquet", index=False)
    words = []
    for j, (cell, _, t, sub, dom) in enumerate(synthetic.tunnels()):
        full = pd.factorize(np.array([f"{a}|{b}" for a, b in zip(sub, dom)], dtype=object))[0]
        words.append(tunnel_units(t, full, dom, 0.0).assign(number=j, **cell))
    pd.concat(words, ignore_index=True).to_parquet(out / "words.parquet", index=False)
    c = pd.DataFrame(counts)
    c["baseline_hours"] = c["site"].map({s: len(h) for s, h in base.items()})
    c["baseline_units"] = c["site"].map(benign[benign["baseline"]].groupby("site").size())
    c["scored_units"] = c["site"].map(benign[~benign["baseline"]].groupby("site").size())
    c.to_csv(OUT_DIR / "v5_counts.csv", index=False)
    print(c.to_string(), f"\n{k} recorded tunnels, {j + 1:,} word tunnels")


if __name__ == "__main__":
    main()
