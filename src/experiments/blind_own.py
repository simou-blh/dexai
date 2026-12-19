"""Blind test of the frozen detectors v3, v5 and v6 on the owner's own traffic
(docs/blind_test_protocol_own.md). Every alert on the real traffic is a false alarm.

Order: frozen-file check, the three detectors reproduced exactly, the first 48 recorded
hours scored ONCE, alone and with the SYNTHETIC adversarial tunnels injected. Nothing is
fitted, tuned or chosen. Raw tables in results/tables/, counts only, no name:
blind_own_{v3,v5,v6,tunnels,counts}.csv.

    python -I scripts/run_isolated.py src.experiments.blind_own [--check-only]
"""
import gc
import json
import sys

import numpy as np
import pandas as pd

from src.data import build_v5_tables, build_v6_tables
from src.data.build_tu_events import normalise
from src.data.inspect_quality import OUT_DIR, ROOT
from src.data.own_capture_log import NEEDED_HOURS
from src.experiments.blind_bubnov import frozen_ids
from src.experiments.blind_korving import check_frozen
from src.v3.core import SMOOTH
from src.v3.pipeline import SEEDS, Data, volume_features
from src.v4.longwin import HOUR
from src.v5.core import baseline_hours, limits
from src.v5.final import FinalV5
from src.v6 import adversary, core
from src.v6.final import FinalV6

PROTOCOL = ROOT / "docs" / "blind_test_protocol_own.md"
CAPTURE = ROOT / "data" / "raw" / "own_capture" / "queries.csv"
OUTPUTS = ("v3", "v5", "v6", "tunnels", "counts")
INJECTION_SEED = 20261219                                        # fixed in the protocol
OWN = ".test"                                                    # reserved: no real domain ends with it


def load(path=CAPTURE):
    """Events of the first 48 recorded hours. An hour is recorded when it holds at least one query."""
    d = pd.read_csv(path, dtype={"name": str}, keep_default_na=False).drop_duplicates(["ts", "name"])     # a chunk saved twice
    d = d.sort_values("ts", kind="stable")
    d["name"] = [normalise(n) for n in d["name"]]
    d = d[d["name"].notna()].reset_index(drop=True)
    hour = ((d["ts"] - d["ts"].iloc[0]) // HOUR).astype(int)
    hours = np.unique(hour)
    if len(hours) <= NEEDED_HOURS:                               # the 49th hour proves that the 48th is complete
        raise SystemExit(f"only {len(hours)} recorded hours; the protocol needs {NEEDED_HOURS} complete ones")
    return d[hour.isin(hours[:NEEDED_HOURS])].assign(src=0).reset_index(drop=True)


def injected(ev, per_cell=adversary.PER_CELL):
    """SYNTHETIC tunnels, one domain each. Their 24 hours are the recorded hours after the baseline, in order."""
    t0 = float(ev["ts"].min())
    hours = np.unique(((ev["ts"] - t0) // HOUR).astype(int))
    free = hours[len(baseline_hours(hours)):]
    events, cells = [], []
    for cell, j, t, sub in adversary.tunnels(INJECTION_SEED, per_cell):
        h = (t // HOUR).astype(int)
        events.append(pd.DataFrame({"ts": t0 + free[h] * HOUR + t % HOUR, "name": [f"{s}.t{j}{OWN}" if s else f"t{j}{OWN}" for s in sub], "src": 0, "id": j}))
        cells.append({"id": j, **cell})
    return pd.concat(events, ignore_index=True), pd.DataFrame(cells)


def split(units, base):
    """Real units after the baseline, and tunnel units with the number of the tunnel."""
    tunnel = units["name"].str.endswith(OWN)
    t = units[tunnel].reset_index(drop=True)
    return units[~tunnel & ~units["hour"].isin(base)].reset_index(drop=True), t.assign(id=t["name"].str[1:-len(OWN)].astype(int))


def summary(m, x, a, base, n_base, level):
    return {"method": m, "units": len(x), "false_alarms": int(a.sum()), "domains": x["name"].nunique(), "domains_alerted": x.loc[a, "name"].nunique(),
            "hours": x["hour"].nunique(), "hours_with_alert": x.loc[a, "hour"].nunique(), "baseline_hours": len(base), "baseline_units": n_base, "level": level}


def score_long(ev, both, v5_methods, v6_methods):
    """False alarms of v5 and v6 on the real traffic, and the tunnels each method alerts."""
    t0, F5, F6, caught = float(ev["ts"].min()), [], [], {}
    for units, rows in ((build_v5_tables.benign_units, F5), (build_v6_tables.benign_units, F6)):
        u, h = units(ev, t0)
        base = baseline_hours(h)
        first, x = u[u["hour"].isin(base)], u[~u["hour"].isin(base)].reset_index(drop=True)
        mixed, t = split(units(both, t0)[0], base)
        if x.empty or not mixed[["hour", "n_24"]].equals(x[["hour", "n_24"]]):
            raise SystemExit("the injection changed the real units, or none is left; stop")
        if rows is F5:
            level = limits(first)
            for m, alert in v5_methods.items():
                rows.append(summary(m, x, np.asarray(alert(x, level, x["name"])), base, len(first), float(level[2])))
                caught[m] = set(t.loc[np.asarray(alert(t, level, t["name"])), "id"])
        else:
            level = core.limits(first)
            for m, (rule, white) in v6_methods.items():          # the baseline hours count as history, not as units
                a = core.alerts(u, u["name"], level, rule, white)[~u["hour"].isin(base).to_numpy()]
                rows.append(summary(m, x, a, base, len(first), level[rule["stats"][0]]))
                caught[m] = set(t.loc[core.alerts(t, t["id"], level, rule, white), "id"])
    return pd.DataFrame(F5), pd.DataFrame(F6), caught


def v3_windows(ev):
    from src.tunnel.windows import build_windows
    return build_windows(ev["ts"], ev["src"], ev["name"], np.zeros(len(ev)), float(ev["ts"].min()), "suffix", 10**9, 42)[:2]


def tunnel_windows(events):
    """Windows of every tunnel that v3 can look at (5 queries in 60 seconds), and the tunnel of each."""
    wins, pairs, n = [], [], 0
    for j, d in events.groupby("id"):
        w = ((d["ts"] - d["ts"].min()) // 60).value_counts()
        if w.max() >= 5:
            win, p = v3_windows(d.sort_values("ts"))
            wins.append(win.assign(id=j))
            pairs.append(p.assign(window=p["window"] + n))
            n += len(win)
    return (pd.concat(wins, ignore_index=True), pd.concat(pairs, ignore_index=True)) if wins else None


def score_v3(model, win, pairs):
    """Rule -> alert of every window."""
    ids, subs = pd.factorize(pairs["sub"])
    p, count = model.score_names([str(s) for s in subs]), win["n_unique"].to_numpy(float)
    layer = np.bincount(pairs["window"], weights=pairs["n_names"] * p[ids], minlength=len(win)) / (count + SMOOTH)
    return {r: np.asarray(hit, bool) for r, hit in model.alerts("suffix", layer, volume_features(win), count).items()}


def shares(caught, cells):
    x = [cells.assign(alerted=cells["id"].isin(ids)).groupby(adversary.CELL).agg(tunnels=("id", "size"), alerted=("alerted", "sum")).reset_index().assign(method=m)
         for m, ids in caught.items()]
    return pd.concat(x, ignore_index=True)


def main(check_only):
    from src.v3.final import FinalV3
    bad = check_frozen(frozen_ids(PROTOCOL.read_text(encoding="utf-8")))
    if bad:
        raise SystemExit(f"frozen files changed: {bad}")
    paths = {n: OUT_DIR / f"blind_own_{n}.csv" for n in OUTPUTS}
    if any(p.exists() for p in paths.values()):
        raise SystemExit("already scored; the blind test is run once")
    ev = None if check_only else load()
    five, six = FinalV5(), FinalV6()
    five.check()
    six.check()
    print("detectors v5 and v6 reproduced exactly", flush=True)
    if not check_only:
        tunnels, cells = injected(ev)
        both = pd.concat([ev[["ts", "src", "name"]], tunnels[["ts", "src", "name"]]], ignore_index=True).sort_values("ts", kind="stable").reset_index(drop=True)
        F5, F6, caught = score_long(ev, both, five.methods(), six.methods())
        windows, fast = v3_windows(ev), tunnel_windows(tunnels)
        if windows[0].empty:
            raise SystemExit("no window with 5 queries; stop")
    ref = pd.read_csv(OUT_DIR / "v3_final_reference.csv", dtype=str).set_index("seed")
    choice = json.loads((OUT_DIR / "v3_selection.json").read_text(encoding="utf-8"))["final"]
    rows, data = [], Data()
    for seed in SEEDS:
        model = FinalV3(data, seed, choice)
        diff = [k for k, v in model.reference().items() if k != "seed" and str(v) != ref.loc[str(seed), k]]
        if diff:
            raise SystemExit(f"seed {seed}: the final detector v3 is not reproduced: {diff}")
        print(f"seed {seed}: detector v3 reproduced exactly", flush=True)
        if not check_only:
            rows += [{"seed": seed, "rule": r, "windows": len(hit), "false_alarms": int(hit.sum())} for r, hit in score_v3(model, *windows).items()]
            caught[f"v3 and, seed {seed}"] = set() if fast is None else set(fast[0].loc[score_v3(model, *fast)["and"], "id"])
        del model
        gc.collect()
    if check_only:
        return
    tables = {"v3": pd.DataFrame(rows), "v5": F5, "v6": F6, "tunnels": shares(caught, cells),
              "counts": pd.DataFrame([{"queries": len(ev), "names": ev["name"].nunique(), "recorded_hours": NEEDED_HOURS,
                                       "days_spanned": round((ev["ts"].max() - ev["ts"].min()) / 86400, 1)}])}
    for n, p in paths.items():
        tables[n].to_csv(p, index=False)
    print("scored once; raw tables written")


if __name__ == "__main__":
    main("--check-only" in sys.argv[1:])
