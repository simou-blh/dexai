"""Report tables of the v5 outer test. Written before the test was run; fits nothing.

Outputs in results/tables/: v5_summary_tools.csv (target A), v5_summary_words.csv
(target B and 6 h), v5_summary_cells.csv (every cell), v5_summary_sites.csv (FPR per site).

Run from the project root:  python -m src.experiments.v5_summary
"""
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.v4.adversary import STYLES

TARGET_TOOLS, TARGET_WORDS, TARGET_FPR = 0.80, 0.95, 0.01


def fold_fpr(benign):
    b = benign.groupby(["held_out", "net", "method", "seed"])[["false_alarms", "units"]].sum()
    return (b["false_alarms"] / b["units"]).groupby(["held_out", "net", "method"]).mean().rename("fpr")


def target_a(tunnels, benign):
    k = ["held_out", "net", "method"]
    t = tunnels.groupby([*k, "version"])["alerted"].mean().unstack("version").join(fold_fpr(benign)).reset_index()
    out = t.groupby(["held_out", "method"]).agg(worst_recorded=("recorded", "min"), worst_1_per_min=("1_per_min", "min"),
                                               worst_1_per_10min=("1_per_10min", "min"), worst_fpr=("fpr", "max"), nets=("net", "nunique")).reset_index()
    out["target_met"] = out["worst_recorded"].round(9).ge(TARGET_TOOLS) & out["worst_fpr"].lt(TARGET_FPR) & out["nets"].eq(3)
    return out


def target_b(words, benign):
    w = words[words["style"].isin(STYLES) & (words["baseline"] == "clean")]
    g = w.groupby(["net", "method", "rate", "hours", "held_out", "seed"])[["alerted", "tunnels"]].sum()
    s = (g["alerted"] / g["tunnels"]).groupby(["net", "method", "rate", "hours"]).agg(alerted="mean", worst="min").reset_index()
    f = fold_fpr(benign).groupby(["net", "method"]).agg(mean_fpr="mean", worst_fpr="max").reset_index()
    s = s.merge(f, on=["net", "method"])
    s["target_met"] = s["hours"].eq(24) & s["alerted"].round(9).ge(TARGET_WORDS) & s["worst_fpr"].lt(TARGET_FPR)
    return s


def cells(words):
    w = words.assign(share=words["alerted"] / words["tunnels"])
    return w.groupby(["style", "mix", "rate", "hours", "baseline", "net", "method"]).agg(
        alerted=("share", "mean"), worst=("share", "min"), median_hours=("median_hours", "median")).reset_index()


def sites(benign):
    b = benign.assign(fpr=benign["false_alarms"] / benign["units"], pairs_per_day=benign["pairs_alerted"] / benign["days"])
    return b.groupby(["net", "site", "method"]).agg(fpr=("fpr", "mean"), fpr_max=("fpr", "max"), units=("units", "max"),
                                                    pairs_per_day=("pairs_per_day", "mean")).reset_index()


def main():
    t, w, b = (pd.read_csv(OUT_DIR / f"v5_{n}.csv") for n in ("tunnels", "words", "benign"))
    out = {"tools": target_a(t, b), "words": target_b(w, b), "cells": cells(w), "sites": sites(b)}
    pd.set_option("display.width", 200)
    pd.set_option("display.max_rows", 500)
    for n, d in out.items():
        d.to_csv(OUT_DIR / f"v5_summary_{n}.csv", index=False)
        if n != "cells":
            print(d.round(4).to_string(index=False))
    print("target A met by", out["tools"].groupby("method")["target_met"].sum().to_dict(), "of 8 tools")


if __name__ == "__main__":
    main()
