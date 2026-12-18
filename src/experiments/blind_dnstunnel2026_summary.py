"""Summary of the DNSTunnel2026 blind test. Written before the dataset was downloaded; fits nothing.

Target (AND rule): at least 80% of all tunnels alerted (a tunnel without an eligible
window is missed) and FPR under 2% on all eligible windows without a tunnel record,
means over five seeds. Outputs: blind_dnstunnel2026_summary.csv (all tunnels, and by
median gap between queries), _companies.csv (FPR per company number), _names_summary.csv.

Run from the project root:  python -m src.experiments.blind_dnstunnel2026_summary
"""
import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.experiments.two_layer_summary import wilson

TARGET_TUNNELS, TARGET_FPR = 0.80, 0.02
GAPS = (("all", -1, np.inf), ("gap_up_to_2s", -1, 2), ("gap_2_to_12s", 2, 12), ("gap_over_12s", 12, np.inf))


def tunnel_table(t):
    rows = []
    for rule, r in t.groupby("rule"):
        for label, lo, hi in GAPS:
            gap = r["median_gap"].fillna(np.inf)                 # one query only: no gap
            x = r if label == "all" else r[(gap > lo) & (gap <= hi)]
            if x.empty:
                continue
            s = x.assign(hit=x["alerted"] > 0, has=x["windows"] > 0).groupby("seed")
            hit, n = s["hit"].mean(), x["tunnel_id"].nunique()
            low, high = wilson(hit.mean() * n, n)
            w = s[["alerted", "windows"]].sum()
            rows.append({"rule": rule, "part": label, "tunnels": n, "with_eligible_window": s["has"].mean().mean(),
                         "tunnels_alerted": hit.mean(), "min_seed": hit.min(), "max_seed": hit.max(), "low": low,
                         "high": high, "windows": w["windows"].mean(),
                         "window_recall": (w["alerted"] / w["windows"].clip(lower=1)).mean()})
    return pd.DataFrame(rows)


def fpr_table(b, by=("rule",)):
    by = list(by)
    s = b.groupby([*by, "seed"])[["alerted", "windows"]].sum().reset_index()
    s["fpr"] = s["alerted"] / s["windows"]
    return s.groupby(by).agg(fpr=("fpr", "mean"), fpr_min_seed=("fpr", "min"), fpr_max_seed=("fpr", "max"),
                             benign_windows=("windows", "mean")).reset_index()


def main():
    t, b, n = (pd.read_csv(OUT_DIR / f"blind_dnstunnel2026_{x}.csv") for x in ("tunnels", "benign", "names"))
    s = tunnel_table(t).merge(fpr_table(b), on="rule")
    s["target_met"] = (s["part"] == "all") & s["tunnels_alerted"].ge(TARGET_TUNNELS) & s["fpr"].lt(TARGET_FPR)
    s.to_csv(OUT_DIR / "blind_dnstunnel2026_summary.csv", index=False)
    c = fpr_table(b, ("rule", "company"))
    c.to_csv(OUT_DIR / "blind_dnstunnel2026_companies.csv", index=False)
    parts = [n[n["names_in"] != "empty"].assign(names_in="non_empty"), n]
    n = pd.concat(parts).groupby(["tunnel", "known", "names_in", "seed"])[["names", "flagged"]].sum().reset_index()
    n["share"] = n["flagged"] / n["names"].where(n["names"] > 0)
    n = n.groupby(["tunnel", "known", "names_in"]).agg(names=("names", "mean"), share=("share", "mean"),
                                                       low=("share", "min"), high=("share", "max")).reset_index()
    n.to_csv(OUT_DIR / "blind_dnstunnel2026_names_summary.csv", index=False)
    for x in (s, c[c["rule"] == "and"], n):
        print(x.round(4).to_string(index=False))


if __name__ == "__main__":
    main()
