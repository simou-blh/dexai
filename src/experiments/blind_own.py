"""Blind false-positive test of the frozen detectors v3 and v5 on the owner's own traffic
(docs/blind_test_protocol_own.md). There is no tunnel in it, so every alert is a false alarm.

Order: frozen-file check, both detectors reproduced exactly, the first 48 recorded hours
scored ONCE. Nothing is fitted, tuned or chosen. Raw tables in results/tables/, counts
only, no name: blind_own_v3.csv, blind_own_v5.csv, blind_own_counts.csv.

    python -I scripts/run_isolated.py src.experiments.blind_own [--check-only]
"""
import gc
import json
import sys

import numpy as np
import pandas as pd

from src.data.build_tu_events import normalise
from src.data.build_v5_tables import benign_units
from src.data.inspect_quality import OUT_DIR, ROOT
from src.data.own_capture_log import NEEDED_HOURS
from src.experiments.blind_bubnov import frozen_ids
from src.experiments.blind_korving import check_frozen
from src.v3.core import SMOOTH
from src.v3.pipeline import SEEDS, Data, volume_features
from src.v5.core import baseline_hours, limits
from src.v5.final import FinalV5

PROTOCOL = ROOT / "docs" / "blind_test_protocol_own.md"
CAPTURE = ROOT / "data" / "raw" / "own_capture" / "queries.csv"
OUTPUTS = ("v3", "v5", "counts")


def load(path=CAPTURE):
    """Events of the first 48 recorded hours. An hour is recorded when it holds at least one query."""
    d = pd.read_csv(path, dtype={"name": str}, keep_default_na=False).drop_duplicates(["ts", "name"])     # a chunk saved twice
    d = d.sort_values("ts", kind="stable")
    d["name"] = [normalise(n) for n in d["name"]]
    d = d[d["name"].notna()].reset_index(drop=True)
    hour = ((d["ts"] - d["ts"].iloc[0]) // 3600).astype(int)
    hours = np.unique(hour)
    if len(hours) <= NEEDED_HOURS:                               # the 49th hour proves that the 48th is complete
        raise SystemExit(f"only {len(hours)} recorded hours; the protocol needs {NEEDED_HOURS} complete ones")
    return d[hour.isin(hours[:NEEDED_HOURS])].assign(src=0).reset_index(drop=True)


def score_v5(methods, ev):
    u, h = benign_units(ev, float(ev["ts"].min()))
    base = u["hour"].isin(baseline_hours(h))
    level, x = limits(u[base]), u[~base].reset_index(drop=True)
    if x.empty:
        raise SystemExit("no unit after the baseline; stop")
    rows = []
    for m, alert in methods.items():
        a = np.asarray(alert(x, level, x["name"]))
        rows.append({"method": m, "units": len(x), "false_alarms": int(a.sum()), "domains": x["name"].nunique(),
                     "domains_alerted": x.loc[a, "name"].nunique(), "hours": x["hour"].nunique(), "hours_with_alert": x.loc[a, "hour"].nunique(),
                     "baseline_hours": len(baseline_hours(h)), "baseline_units": int(base.sum()), "level_24h": float(level[2])})
    return pd.DataFrame(rows)


def v3_windows(ev):
    from src.tunnel.windows import build_windows
    win, pairs, _ = build_windows(ev["ts"], ev["src"], ev["name"], np.zeros(len(ev)), float(ev["ts"].min()), "suffix", 10**9, 42)
    if win.empty:
        raise SystemExit("no window with 5 queries; stop")
    return win, pairs


def score_v3(model, win, pairs):
    ids, subs = pd.factorize(pairs["sub"])
    p, count = model.score_names([str(s) for s in subs]), win["n_unique"].to_numpy(float)
    layer = np.bincount(pairs["window"], weights=pairs["n_names"] * p[ids], minlength=len(win)) / (count + SMOOTH)
    return [{"seed": model.seed, "rule": r, "windows": len(win), "false_alarms": int(np.sum(hit))}
            for r, hit in model.alerts("suffix", layer, volume_features(win), count).items()]


def main(check_only):
    from src.v3.final import FinalV3
    bad = check_frozen(frozen_ids(PROTOCOL.read_text(encoding="utf-8")))
    if bad:
        raise SystemExit(f"frozen files changed: {bad}")
    paths = {n: OUT_DIR / f"blind_own_{n}.csv" for n in OUTPUTS}
    if any(p.exists() for p in paths.values()):
        raise SystemExit("already scored; the blind test is run once")
    ev = None if check_only else load()
    final = FinalV5()
    final.check()
    print("detector v5 reproduced exactly", flush=True)
    ref = pd.read_csv(OUT_DIR / "v3_final_reference.csv", dtype=str).set_index("seed")
    choice = json.loads((OUT_DIR / "v3_selection.json").read_text(encoding="utf-8"))["final"]
    windows, rows, data = None if check_only else v3_windows(ev), [], Data()
    for seed in SEEDS:
        model = FinalV3(data, seed, choice)
        diff = [k for k, v in model.reference().items() if k != "seed" and str(v) != ref.loc[str(seed), k]]
        if diff:
            raise SystemExit(f"seed {seed}: the final detector v3 is not reproduced: {diff}")
        print(f"seed {seed}: detector v3 reproduced exactly", flush=True)
        if not check_only:
            rows += score_v3(model, *windows)
        del model
        gc.collect()
    if check_only:
        return
    tables = {"v3": pd.DataFrame(rows), "v5": score_v5(final.methods(), ev),
              "counts": pd.DataFrame([{"queries": len(ev), "names": ev["name"].nunique(), "recorded_hours": NEEDED_HOURS,
                                       "days_spanned": round((ev["ts"].max() - ev["ts"].min()) / 86400, 1)}])}
    for n, p in paths.items():
        tables[n].to_csv(p, index=False)
    print("scored once; three raw tables written")


if __name__ == "__main__":
    main("--check-only" in sys.argv[1:])
