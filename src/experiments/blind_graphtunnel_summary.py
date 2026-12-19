"""Verdict of the GraphTunnel blind test. Written before the download; fits nothing.

Run from the project root:  python -m src.experiments.blind_graphtunnel_summary
"""
import pandas as pd

from src.data.download_graphtunnel import NEW_TOOLS
from src.data.inspect_quality import OUT_DIR
from src.experiments.two_layer_summary import wilson
from src.v4.adversary import STYLES


def verdict_v5(tunnels, words, benign):
    """One row per method: share of tunnels, of 24 h word tunnels at both rates, FPR on `normal`, target."""
    rows = []
    for m in tunnels["method"].unique():
        t = tunnels[tunnels["method"] == m]
        r = t[t["version"] == "recorded"]
        w = words[(words["method"] == m) & words["style"].isin(STYLES)].groupby(["rate", "hours"])[["alerted", "tunnels"]].sum()
        w = w["alerted"] / w["tunnels"]
        b = benign[benign["method"] == m].set_index("group")
        fpr = b["false_alarms"] / b["units"]
        row = {"method": m, "tunnels": len(r), "recorded": r["alerted"].mean(), "recorded_new_tools": r.loc[r["tool"].isin(NEW_TOOLS), "alerted"].mean(),
               "replay_1_per_min": t.loc[t["version"] == "1_per_min", "alerted"].mean(), "replay_1_per_10min": t.loc[t["version"] == "1_per_10min", "alerted"].mean(),
               "words_1_per_min_24h": w["1_per_min", 24], "words_1_per_10min_24h": w["1_per_10min", 24],
               "words_1_per_min_6h": w["1_per_min", 6], "words_1_per_10min_6h": w["1_per_10min", 6],
               "fpr_normal": fpr["normal"], "units_normal": b.loc["normal", "units"], "fpr_wildcard": fpr["wildcard"], "units_wildcard": b.loc["wildcard", "units"]}
        row["fpr_low"], row["fpr_high"] = wilson(b.loc["normal", "false_alarms"], b.loc["normal", "units"])
        row["target_met"] = bool(row["recorded"] >= 0.8 and min(row["words_1_per_min_24h"], row["words_1_per_10min_24h"]) >= 0.95 and row["fpr_normal"] < 0.01)
        rows.append(row)
    return pd.DataFrame(rows)


def verdict_v3(tunnels, benign):
    t = tunnels.assign(found=tunnels["alerted"] > 0).groupby(["rule", "seed"])["found"].mean().groupby("rule").agg(["mean", "min", "max"])
    b = benign.assign(fpr=benign["false_alarms"] / benign["windows"]).groupby(["rule", "group"])["fpr"].mean().unstack("group")
    out = t.add_prefix("tunnels_").join(b.add_prefix("fpr_")).reset_index()
    out["target_met"] = (out["tunnels_mean"] >= 0.8) & (out["fpr_normal"] < 0.02)
    return out


def main():
    f = {n: pd.read_csv(OUT_DIR / f"blind_graphtunnel_{n}.csv") for n in ("tunnels", "words", "benign", "v3_tunnels", "v3_benign")}
    a, b = verdict_v5(f["tunnels"], f["words"], f["benign"]), verdict_v3(f["v3_tunnels"], f["v3_benign"])
    a.to_csv(OUT_DIR / "blind_graphtunnel_summary_v5.csv", index=False)
    b.to_csv(OUT_DIR / "blind_graphtunnel_summary_v3.csv", index=False)
    print(a.round(4).T.to_string(header=False), b.round(4).to_string(index=False), sep="\n\n")


if __name__ == "__main__":
    main()
