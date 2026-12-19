"""One table of the outer test of detector v6, for the dashboard. Reads saved results; fits and chooses nothing.

The false positives of GraphTunnel leave out its guessed subdomains ("wildcard"), as in the
blind test of v5: 235 units, of which v5 alerts 228 and v6 none (report, section 5.22).

Run from the project root:  python -m src.experiments.v6_summary
"""
import json

import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.v6.select import NETS

METHODS = ("v6", "v5")


def wildcard():
    """Units and alerts to leave out. v6 raises none: these units cover two hours and every rule needs at least three."""
    b = pd.read_csv(OUT_DIR / "blind_graphtunnel_benign.csv")
    r = b[(b["method"] == "v5") & (b["group"] == "wildcard")].iloc[0]
    return int(r["units"]), {"v5": int(r["false_alarms"]), "v6": 0}


def main():
    benign, adversary, tools = (pd.read_csv(OUT_DIR / f"v6_{n}.csv") for n in ("benign", "adversary", "tools"))
    chosen = json.loads((OUT_DIR / "v6_selection.json").read_text(encoding="utf-8"))["outer"]
    units, alerts = wildcard()
    rows = []
    for n in NETS:
        if n == "GraphTunnel" and int(chosen[n]["label"].split(", ")[-1].split(" of ")[0]) < 3:
            raise SystemExit("the rule could alert on the guessed subdomains; count them first")
        row = {"net": n, "rule": chosen[n]["label"]}
        for m in METHODS:
            b = benign[(benign["net"] == n) & (benign["method"] == m)]
            a = adversary[(adversary["net"] == n) & (adversary["method"] == m)]
            t = tools[(tools["net"] == n) & (tools["method"] == m) & (tools["version"] == "recorded")]
            out = (units, alerts[m]) if n == "GraphTunnel" else (0, 0)
            row |= {f"tunnels_{m}": a["alerted"].sum() / a["tunnels"].sum(), f"fpr_{m}": (b["false_alarms"].sum() - out[1]) / (b["units"].sum() - out[0]),
                    f"recorded_{m}": t["alerted"].sum() / t["tunnels"].sum()}
        rows.append(row)
    d = pd.DataFrame(rows).round(5)
    d.to_csv(OUT_DIR / "v6_summary.csv", index=False)
    print(d.to_string(index=False))


if __name__ == "__main__":
    main()
