"""Final blind test of detector v3 on DNSTunnel2026 (docs/blind_test_protocol_dnstunnel2026.md).

Order: frozen-file check; refit with an exact check against v3_final_reference.csv;
one scoring run. Nothing is fitted, tuned or chosen on this dataset.
Outputs in results/tables/ (no name, no suffix, no company id):
  blind_dnstunnel2026_tunnels.csv  per seed, rule and tunnel: eligible and alerted windows
  blind_dnstunnel2026_benign.csv   per seed, rule and company number: windows without a tunnel record
  blind_dnstunnel2026_names.csv    name model by label and length (unit: distinct name per company)

    python -I scripts/run_isolated.py src.experiments.blind_dnstunnel2026 [--check-only]
"""
import gc
import json
import sys

import numpy as np
import pandas as pd

from src.data.build_dnstunnel2026 import out_dir
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.experiments.blind_bubnov import BINS, frozen_ids, known_names
from src.experiments.blind_korving import check_frozen
from src.tunnel.layers import NAME_THRESHOLD
from src.v3.core import RULES, SMOOTH
from src.v3.final import FinalV3
from src.v3.pipeline import SEEDS, Data, volume_features

PROTOCOL = ROOT / "docs" / "blind_test_protocol_dnstunnel2026.md"
OUTPUTS = ("tunnels", "benign", "names")


def training_names(proc):
    """Full names that occur in any training source."""
    known = set(known_names(proc))
    for f in sorted((proc / "v3").glob("domainradar_*.parquet")):
        known.update(pd.read_parquet(f)["name"])
    for f in sorted((proc / "tu_events").glob("*.parquet")):
        known.update(pd.read_parquet(f, columns=["name"])["name"].unique())
    return known


def mark_known(folder, known):
    for f in sorted((folder / "names").glob("*.parquet")):
        n = pd.read_parquet(f)
        n.assign(known=n["name"].isin(known)).to_parquet(f, index=False)


def score_bucket(model, folder, stem, tunnel_ids, companies):
    """Raw rows of one bucket for one seed."""
    win, pairs, names = (pd.read_parquet(folder / p / f"{stem}.parquet") for p in ("windows", "pairs", "names"))
    subs = pd.read_parquet(folder / "static" / f"{stem}.parquet")["sub"].tolist()
    p = model.score_names(subs, np.load(folder / "static" / f"{stem}.npy"))
    count = win["n_unique"].to_numpy(float)
    layer = np.bincount(pairs["window"], weights=pairs["n_names"] * p[pairs["sub_id"]], minlength=len(win)) / (count + SMOOTH)
    tunnel = win["tunnel_queries"].to_numpy() > 0
    tid = pd.Series(list(zip(win["company"], win["suffix"]))).map(tunnel_ids).to_numpy() if len(win) else np.empty(0)
    comp = win["company"].map(companies).to_numpy()
    t_rows, b_rows = [], []
    for r, hit in (model.alerts("suffix", layer, volume_features(win), count) if len(win) else {}).items():
        x = pd.DataFrame({"tunnel_id": tid, "company": comp, "alerted": hit.astype(int), "windows": 1})
        t_rows.append(x[tunnel].groupby("tunnel_id")[["windows", "alerted"]].sum().reset_index().assign(rule=r))
        b_rows.append(x[~tunnel].groupby("company")[["windows", "alerted"]].sum().reset_index().assign(rule=r))
    n, q = np.array([len(s) for s in subs])[names["sub_id"]], p[names["sub_id"]] >= NAME_THRESHOLD
    n_rows = [{"tunnel": bool(lab), "known": bool(k), "names_in": part, "names": int(m.sum()), "flagged": int((q & m).sum())}
              for lab in (False, True) for k in (False, True) for part, lo, hi in (("empty", 0, 1), *((b, max(lo, 1), hi) for b, lo, hi in BINS))
              for m in [(names["tunnel"] == lab).to_numpy() & (names["known"] == k).to_numpy() & (n >= lo) & (n < hi)]]
    return t_rows, b_rows, pd.DataFrame(n_rows)


def score_seed(model, folder):
    t = pd.read_parquet(folder / "tunnels.parquet")
    ids = {(c, s): i for c, s, i in zip(t["company"], t["suffix"], t["tunnel_id"])}
    stems = sorted(f.stem for f in (folder / "windows").glob("*.parquet"))
    found = sorted(set().union(*(pd.read_parquet(folder / "windows" / f"{s}.parquet", columns=["company"])["company"] for s in stems)))
    companies = {c: i + 1 for i, c in enumerate(found)}                 # a number, never the published id
    T, B, N = [], [], []
    for s in stems:
        a, b, n = score_bucket(model, folder, s, ids, companies)
        T, B = T + a, B + b
        N.append(n)
    tag = {"seed": model.seed}
    T = pd.concat(T).groupby(["rule", "tunnel_id"])[["windows", "alerted"]].sum()
    every = pd.MultiIndex.from_product([RULES, t["tunnel_id"]], names=["rule", "tunnel_id"])   # no window = missed
    T = T.reindex(every, fill_value=0).reset_index().merge(t[["tunnel_id", "queries", "names", "median_gap"]], on="tunnel_id")
    B = pd.concat(B).groupby(["rule", "company"])[["windows", "alerted"]].sum().reset_index()
    N = pd.concat(N).groupby(["tunnel", "known", "names_in"], sort=False)[["names", "flagged"]].sum().reset_index()
    return T.assign(**tag), B.assign(**tag), N.assign(**tag)


def main(check_only):
    bad = check_frozen(frozen_ids(PROTOCOL.read_text(encoding="utf-8")))
    if bad:
        raise SystemExit(f"frozen files changed: {bad}")
    print("frozen-file check passed", flush=True)
    paths = {n: OUT_DIR / f"blind_dnstunnel2026_{n}.csv" for n in OUTPUTS}
    if any(p.exists() for p in paths.values()):
        raise SystemExit("already scored; the blind test is run once")
    folder = out_dir()
    if not check_only:
        mark_known(folder, training_names(ROOT / load_config()["paths"]["processed_dir"]))
    ref = pd.read_csv(OUT_DIR / "v3_final_reference.csv", dtype=str).set_index("seed")
    choice = json.loads((OUT_DIR / "v3_selection.json").read_text(encoding="utf-8"))["final"]
    data, parts = Data(), []
    for seed in SEEDS:
        model = FinalV3(data, seed, choice)
        diff = [k for k, v in model.reference().items() if k != "seed" and str(v) != ref.loc[str(seed), k]]
        if diff:
            raise SystemExit(f"seed {seed}: the final detector is not reproduced: {diff}")
        print(f"seed {seed}: detector v3 reproduced exactly", flush=True)
        if not check_only:
            parts.append(score_seed(model, folder))
        del model
        gc.collect()
    if not check_only:
        for path, frames in zip(paths.values(), zip(*parts)):
            pd.concat(frames, ignore_index=True).to_csv(path, index=False)
        print("scored; three raw tables written")


if __name__ == "__main__":
    main("--check-only" in sys.argv[1:])
