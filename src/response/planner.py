"""Phase 3, step 3: response planner, DRY-RUN ONLY.

Turns alert windows into incidents (consecutive alert windows of the same
session and host are merged) and writes one recommendation per incident:
host, destination, evidence, suggested analyst actions and example firewall
rules rendered as plain text and marked NOT EXECUTED.

This module never executes anything: no subprocess, no os.system, no sockets,
no network calls (enforced by tests/test_response_guard.py). A human analyst
decides whether to act; automatic blocking is out of scope.

Input:  data/processed/alerts_windows.parquet (from src.response.aggregation)
Output: results/tables/response_plan.json, response_plan.txt

Run from the project root:  python -m src.response.planner
"""
import json
from datetime import datetime, timezone

import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.response.aggregation import DEMO_NOTE, INCIDENT_GAP, merge_incidents

BANNER = "DRY-RUN: recommendations only. Nothing is blocked and no command is executed."
NOT_EXECUTED = "NOT EXECUTED - example text for an analyst, to be reviewed before any use"


def iso(ts):
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def firewall_examples(src, dst):
    """Example rules as plain strings. They are never run by this project."""
    name = f"DEXAI-review-{dst}"
    return {
        "status": NOT_EXECUTED,
        "windows_netsh": [
            f'netsh advfirewall firewall add rule name="{name}" dir=out action=block '
            f"protocol=UDP remoteip={dst} remoteport=53",
            f'netsh advfirewall firewall delete rule name="{name}"   (rollback)',
        ],
        "linux_iptables": [
            f"iptables -I FORWARD -s {src} -d {dst} -p udp --dport 53 -j DROP",
            f"iptables -D FORWARD -s {src} -d {dst} -p udp --dport 53 -j DROP   (rollback)",
        ],
    }


def recommend(incident, grouping, split, window, n_min, share_min):
    """One recommendation (a plain dict) for one incident."""
    dst_counts = {k: v for k, v in incident["dst_counts"].items() if isinstance(k, str)}
    dst = max(dst_counts, key=dst_counts.get) if dst_counts else "unknown"
    share = incident["n_malicious"] / incident["n_events"] if incident["n_events"] else 0.0
    src = incident["src_ip"]
    return {
        "status": BANNER,
        "grouping": grouping,
        "split": split,
        "session": incident["session"],
        "host": src,
        "destination": dst,
        "evidence": {
            "alert_windows": incident["windows"],
            "window_seconds": window,
            "rule": f"MALICIOUS count >= {n_min} and share >= {share_min} per window",
            "events": incident["n_events"],
            "malicious_events": incident["n_malicious"],
            "review_events": incident["n_review"],
            "malicious_share": round(share, 4),
            "malicious_events_by_destination": dst_counts,
            "first_event": iso(incident["first_ts"]),
            "last_event": iso(incident["last_ts"]),
            "duration_s": round(float(incident["last_ts"] - incident["first_ts"]), 1),
        },
        "suggested_actions": [
            f"Investigate host {src}: confirm the alert with the raw DNS log for this time range.",
            f"Check which process on {src} sends DNS queries to {dst} (for example with the "
            "endpoint's process and connection logs).",
            f"Look up who operates {dst} and whether this host is expected to use it as a resolver.",
            f"Consider blocking DNS from {src} to {dst} only after approval by the responsible "
            "person, using the example rules below as a starting point.",
            "Record the decision, and remove any temporary rule when the investigation ends.",
        ],
        "example_firewall_rules": firewall_examples(src, dst),
        "caveat": DEMO_NOTE,
    }


def as_text(rec, i):
    e = rec["evidence"]
    fw = rec["example_firewall_rules"]
    lines = [f"--- Recommendation {i} [{rec['grouping']}, {rec['split']}, session {rec['session']}] ---",
             rec["status"],
             f"Host: {rec['host']}    Destination: {rec['destination']}",
             f"Evidence: {e['malicious_events']} of {e['events']} events MALICIOUS "
             f"(share {e['malicious_share']}), {e['review_events']} REVIEW, "
             f"{e['alert_windows']} alert windows of {e['window_seconds']} s, "
             f"{e['first_event']} to {e['last_event']} ({e['duration_s']} s)",
             "Suggested analyst actions:"]
    lines += [f"  {k}. {a}" for k, a in enumerate(rec["suggested_actions"], 1)]
    lines.append(f"Example firewall rules ({fw['status']}):")
    lines += [f"  netsh:    {r}" for r in fw["windows_netsh"]]
    lines += [f"  iptables: {r}" for r in fw["linux_iptables"]]
    return "\n".join(lines)


def plan(windows, settings, gap=INCIDENT_GAP):
    """Recommendations for every (grouping, split) of an alert-window table.

    `settings` maps (grouping, split) to (window, n_min, share_min).
    """
    recs = []
    for (grouping, split), w in windows.groupby(["grouping", "split"], sort=True):
        window, n_min, share_min = settings[(grouping, split)]
        for inc in merge_incidents(w, gap):
            recs.append(recommend(inc, grouping, split, window, n_min, share_min))
    return recs


def main():
    cfg = load_config()
    proc = ROOT / cfg["paths"]["processed_dir"]
    windows = pd.read_parquet(proc / "alerts_windows.parquet")
    summary = pd.read_csv(OUT_DIR / "alerts_summary.csv")
    s = summary[summary["subset"] == "all"]
    settings = {(r.grouping, r.split): (int(r.window), int(r.n_min), float(r.share_min))
                for r in s.itertuples(index=False)}
    recs = plan(windows, settings)

    doc = {"banner": BANNER, "caveat": DEMO_NOTE, "incident_gap_s": INCIDENT_GAP,
           "recommendations": recs}
    (OUT_DIR / "response_plan.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")
    text = [BANNER, DEMO_NOTE, ""] + [as_text(r, i) + "\n" for i, r in enumerate(recs, 1)]
    (OUT_DIR / "response_plan.txt").write_text("\n".join(text), encoding="utf-8")

    t = pd.DataFrame([{"grouping": r["grouping"], "split": r["split"], "session": r["session"],
                       "destination": r["destination"], "windows": r["evidence"]["alert_windows"],
                       "malicious": r["evidence"]["malicious_events"],
                       "events": r["evidence"]["events"]} for r in recs])
    print(BANNER)
    print(f"recommendations: {len(recs)}")
    if len(t):
        print(t.groupby(["grouping", "split", "session"])
              .agg(incidents=("windows", "size"), alert_windows=("windows", "sum"),
                   malicious=("malicious", "sum"), destinations=("destination", "unique"))
              .to_string())
    print(f"Saved: {OUT_DIR / 'response_plan.json'}")
    print(f"Saved: {OUT_DIR / 'response_plan.txt'}")


if __name__ == "__main__":
    main()
