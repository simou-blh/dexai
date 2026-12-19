"""Background scorer: reads data/live/<label>/ and writes the decisions next to it. It captures nothing and sends nothing.

The first 24 recorded hours are the baseline of v6: until they are complete only v3 decides.
Then the limits are kept in baseline.json. Decisions cover the last 72 hours.

    python -m src.live.watch <label> [--every 60] [--once]
"""
import argparse
import json
import time
from datetime import datetime, timezone

import numpy as np

from src.data.build_v6_tables import benign_units
from src.live import engine, log
from src.live.reader import clean
from src.v4.longwin import HOUR
from src.v6 import core

BASE_HOURS, KEEP_HOURS = 24, 72


def write(path, data):
    part = path.with_suffix(".part")
    part.write_text(json.dumps(data), encoding="utf-8")
    part.replace(path)                                           # a reader never sees half a file


def learn(d, ev):
    """Limits of v6 from the first 24 recorded hours, made once when the 25th has begun; and the hours recorded so far."""
    f = d / "baseline.json"
    if f.exists():
        return json.loads(f.read_text(encoding="utf-8")), BASE_HOURS
    t0 = float(ev["ts"].min())
    hour = ((ev["ts"] - t0) // HOUR).astype(int)
    hours = np.unique(hour)
    if len(hours) <= BASE_HOURS:
        return None, len(hours)
    u, _ = benign_units(ev[hour.isin(hours[:BASE_HOURS])].assign(src=0), t0)
    b = {"t0": t0, "until": int(hours[BASE_HOURS - 1]) + 1, "level": core.limits(u) if len(u) else dict(core.FLOOR)}
    write(f, b)
    return b, BASE_HOURS


def run_once(d, det):
    """Score the log of one source, write decisions.json and status.json, and return the status."""
    ev = clean(log.read(d).assign(src=d.name))
    status = {"scored_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "queries": len(ev), "baseline_hours": 0, "baseline_needed": BASE_HOURS, "decisions": {}}
    found = {}
    if len(ev):
        base, status["baseline_hours"] = learn(d, ev)
        t0 = base["t0"] if base else float(ev["ts"].min())
        first = max(0, int((ev["ts"].max() - t0) // HOUR) - KEEP_HOURS)
        ev = ev[ev["ts"] >= t0 + first * HOUR].reset_index(drop=True)
        if base:
            rows, shap, info = engine.score(ev, det, t0, base["level"], max(base["until"], first))
        else:
            rows, shap, info = engine.score(ev, det, t0, learn=True)
        found = {"rows": json.loads(rows.to_json(orient="records")), "name_shap": json.loads(shap[0].to_json(orient="index")),
                 "volume_shap": json.loads(shap[1].to_json(orient="index")), "info": info}
        status |= {"last_query": float(ev["ts"].max()), "decisions": rows["decision"].value_counts().to_dict(), "v6": info["v6"]}
    write(d / "decisions.json", found)
    write(d / "status.json", status)
    return status


def main():
    p = argparse.ArgumentParser()
    p.add_argument("label")
    p.add_argument("--every", type=int, default=60)
    p.add_argument("--once", action="store_true")
    a = p.parse_args()
    d, det, seen = log.folder(a.label), engine.detectors(), None
    d.mkdir(parents=True, exist_ok=True)
    print("Scoring", a.label, "- Ctrl+C ends it", flush=True)
    while True:
        state = [(f.name, f.stat().st_size) for f in log.files(d)]
        if state != seen:
            s = run_once(d, det)
            print(s["scored_at"], s["queries"], "queries", s["decisions"], flush=True)
            seen = state
        if a.once:
            return
        time.sleep(max(a.every, 10))


if __name__ == "__main__":
    main()
