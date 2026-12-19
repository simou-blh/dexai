"""Host attribution dry-run: the decisions of the frozen detectors v3 and v6, grouped by host. A demonstration, not a test.

Traffic: the hours of the Tu et al. campus capture after the baseline (development data,
which v3 and v6 were built on), with six tunnels placed on six clients drawn at random:
three recorded laboratory tunnels at their real speed, three SYNTHETIC slow ones. No model
is fitted for this, changed or tuned (src/live/engine.py). The owner's capture is never read.

Outputs: results/tables/attribution_demo.json (real domains masked) and attribution_summary.csv;
data/processed/live/demo.json (git-ignored, real domains).

Run from the project root:  python -m src.experiments.attribution_demo
"""
import json

import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.live import engine
from src.response import attribution as at
from src.tunnel.pipeline import write_json
from src.v4.adversary import words
from src.v4.longwin import HOUR, registered_domain
from src.v5.core import baseline_hours
from src.v6 import adversary

SEED, OWN = 2031, ".test"
RECORDED = ("iodine128_txt_up", "dnsshell_txt_up", "dnsexfiltrator_txt_up")
SLOW = (("once", "1_per_10min"), ("twice", "1_per_5min"), ("set_16", "1_per_min"))     # v6 is known to miss the last one
NOTE = ("Demonstration on development data (Tu et al. campus capture) with six placed tunnels: three recorded in a laboratory, three SYNTHETIC. "
        "Not a test and not a measure of accuracy.")


def traffic(proc):
    files = sorted((proc / "tu_events").glob("daily_dns_*.parquet"))
    return pd.concat([pd.read_parquet(f, columns=["ts", "src", "name"]) for f in files], ignore_index=True).sort_values("ts", kind="stable").reset_index(drop=True)


def place(ev, proc):
    """The traffic with six tunnels, the list of tunnels with the client that carries each, and the hours after the baseline."""
    t0, rng = float(ev["ts"].min()), np.random.default_rng(SEED)
    hour = ((ev["ts"] - t0) // HOUR).astype(int)
    free = np.unique(hour)[len(baseline_hours(hour)):]
    busy = ev.loc[hour.isin(free), "src"].value_counts()
    hosts = rng.choice(np.sort(busy[busy >= 500].index.to_numpy()), len(RECORDED) + len(SLOW), replace=False)
    parts, truth, vocabulary = [ev], [], words()
    for j, what in enumerate([*RECORDED, *SLOW]):
        domain = f"t{j}{OWN}"
        if j < len(RECORDED):
            x = pd.read_parquet(proc / "tu_events" / f"{what}.parquet").sort_values("ts", kind="stable")
            t = t0 + free[int(rng.integers(2, len(free) - 4))] * HOUR + (x["ts"] - x["ts"].min()).to_numpy()
            own = {n: registered_domain(n)[1] for n in x["name"].unique()}
            names = x["name"].map({n: n[:len(n) - len(d)] + domain if d != "-" else f"{n}.{domain}" for n, d in own.items()}).to_numpy(object)
            label = f"{what} (recorded)"
        else:
            t, sub = adversary.tunnel(what[0], adversary.GAPS[what[1]], rng, vocabulary)
            t = t0 + free[(t // HOUR).astype(int)] * HOUR + t % HOUR
            names, label = [f"{s}.{domain}" if s else domain for s in sub], f"{what[0]}, {what[1]} (SYNTHETIC)"
        parts.append(pd.DataFrame({"ts": t, "src": hosts[j], "name": names}))
        truth.append({"tunnel": label, "domain": domain, "host": f"client-{hosts[j]:03d}", "start_h": (float(np.min(t)) - t0) / HOUR})
    ev = pd.concat(parts, ignore_index=True).sort_values("ts", kind="stable").reset_index(drop=True)
    return ev.assign(src=[f"client-{h:03d}" for h in ev["src"]]), truth, free


def check(truth, found, ranks):
    """Adds to every placed tunnel what was found."""
    order = {h: k for k, h in enumerate(ranks["host"], 1)}
    for t in truth:
        own = [i for i in found if i["domain"] == t["domain"]]
        t["found_by"] = "+".join(sorted({d for i in own for d in i["alerts"]})) or "missed"
        t["right_host"] = bool(own) and all(i["host"] == t["host"] for i in own)
        t["rank_of_host"] = order.get(t["host"])
        t["hours_to_alert"] = round(min(i["start_h"] for i in own) - t["start_h"], 2) if own else None
    return truth


def main():
    proc = ROOT / load_config()["paths"]["processed_dir"]
    ev, truth, free = place(traffic(proc), proc)
    det = engine.detectors()
    rows, shap, scored = engine.score(ev, det)
    rows = rows[np.floor(rows["start"] + 1e-9).astype(int).isin(free)]                   # the same hours for both detectors
    found = at.describe(at.incidents(rows), rows, lambda r: engine.evidence(r, shap, det["rule"]))
    ranks = at.rank_hosts(found)
    truth = check(truth, found, ranks)
    true, carriers = {(t["host"], t["domain"]) for t in truth}, {t["host"] for t in truth}
    late = ((ev["ts"] - scored["t0"]) // HOUR).astype(int).isin(free)
    info = {"banner": at.BANNER, "note": NOTE, "incident_gap_h": at.GAP_H, "hours": len(free), "clients": int(ev.loc[late, "src"].nunique()), "queries": int(late.sum()),
            "limit_v6": scored["limit"], "decisions": {k: {d: int(n) for d, n in g["decision"].value_counts().items()} for k, g in rows.groupby("detector")},
            "incidents": len(found), "incidents_on_tunnels": sum((i["host"], i["domain"]) in true for i in found),
            "hosts_named": len(ranks), "hosts_named_without_tunnel": int((~ranks["host"].isin(carriers)).sum())}
    timeline = rows[rows["decision"] != engine.BENIGN].assign(hour=lambda x: x["start"].astype(int)).groupby(["host", "detector", "decision", "hour"]).size().reset_index(name="rows")
    doc = {**info, "hosts": json.loads(ranks.round(2).to_json(orient="records")), "timeline": json.loads(timeline.to_json(orient="records")), "placed_tunnels": truth}
    write_json(proc / "live" / "demo.json", {**doc, "incident_list": found})
    write_json(OUT_DIR / "attribution_demo.json", {**doc, "incident_list": at.mask(found, lambda d: d.endswith(OWN))})
    pd.DataFrame(truth).round(2).to_csv(OUT_DIR / "attribution_summary.csv", index=False)
    print(json.dumps(info, indent=1), "\n", pd.DataFrame(truth).to_string(), "\n", ranks.to_string())


if __name__ == "__main__":
    main()
