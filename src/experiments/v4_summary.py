"""Report tables of the v4 outer test (docs/v4_plan.md, section 5).

Written before the outer test was run. Reads v4_{tunnels,benign,adversary}.csv, fits
nothing. Outputs in results/tables/:
  v4_summary_folds.csv      per fold and method: recorded tunnels, slow replays, FPR
  v4_summary_tools.csv      target A, per held-out tool and method
  v4_summary_adversary.csv  target B, per held-out network, rate and duration (main set)
  v4_summary_cells.csv      every style, mix and hard case
  v4_summary_captures.csv   FPR per capture, alerted pairs per client and day

Target A: recorded tunnels alerted >= 80% in the worst network fold and FPR < 1% in all
three. Target B: main set, 24 h, >= 80% at each rate for UFU and Tu held out, with
FPR < 1% in every fold of that network. All shares are means over the five seeds.

Run from the project root:  python -m src.experiments.v4_summary
"""
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.experiments.two_layer_summary import wilson

TARGET_TUNNELS, TARGET_FPR = 0.80, 0.01
MAIN = ("one_word", "two_words", "labels", "service")
FOLD = ["held_out", "net", "method"]


def fold_table(tunnels, benign):
    t = tunnels.groupby([*FOLD, "version", "seed"])["alerted"].mean().groupby([*FOLD, "version"]).mean().unstack("version")
    t = t.rename(columns={"recorded": "recorded", "1_per_min": "slow_1_per_min", "1_per_10min": "slow_1_per_10min"})
    b = benign.groupby([*FOLD, "seed"])[["false_alarms", "units"]].sum()
    b["fpr"] = b["false_alarms"] / b["units"]
    f = b.groupby(FOLD).agg(fpr=("fpr", "mean"), fpr_max_seed=("fpr", "max"), units=("units", "mean"))
    ci = [wilson(p * n, n) for p, n in zip(f["fpr"], f["units"])]
    f["fpr_low"], f["fpr_high"] = [c[0] for c in ci], [c[1] for c in ci]
    return t.join(f).reset_index()


def target_a(folds, tunnels):
    g = folds.groupby(["held_out", "method"])
    out = g.agg(worst_alerted=("recorded", "min"), mean_alerted=("recorded", "mean"), worst_slow_1_per_min=("slow_1_per_min", "min"),
                worst_slow_1_per_10min=("slow_1_per_10min", "min"), worst_fpr=("fpr", "max"), nets=("net", "nunique")).reset_index()
    out.insert(1, "tunnels", out["held_out"].map(tunnels.groupby("held_out")["capture"].nunique()))
    out["target_met"] = out["worst_alerted"].round(9).ge(TARGET_TUNNELS) & out["worst_fpr"].lt(TARGET_FPR) & out["nets"].eq(3)
    return out


def target_b(adversary, folds):
    a = adversary[adversary["style"].isin(MAIN)]
    s = a.groupby(["net", "method", "rate", "hours", "held_out", "seed"])[["alerted", "tunnels"]].sum()
    s["share"] = s["alerted"] / s["tunnels"]
    per_fold = s.groupby(["net", "method", "rate", "hours", "held_out"])["share"].mean()
    out = per_fold.groupby(["net", "method", "rate", "hours"]).agg(alerted="mean", worst_fold="min").reset_index()
    fpr = folds.groupby(["net", "method"])["fpr"].agg(["mean", "max"]).reset_index()
    out = out.merge(fpr.rename(columns={"mean": "mean_fpr", "max": "worst_fpr"}), on=["net", "method"])
    out["target_met"] = out["hours"].eq(24) & out["net"].isin(["UFU", "Tu"]) & out["alerted"].round(9).ge(TARGET_TUNNELS) & out["worst_fpr"].lt(TARGET_FPR)
    return out


def cells(adversary):
    k = ["style", "mix", "rate", "hours", "net", "method"]
    a = adversary.assign(share=adversary["alerted"] / adversary["tunnels"])
    return a.groupby(k).agg(alerted=("share", "mean"), worst=("share", "min"), median_hours=("median_hours", "median")).reset_index()


def capture_table(benign, counts):
    b = benign.merge(counts[["capture", "net", "client_days"]], on=["capture", "net"])
    total = b.groupby(["net", "method", "held_out", "seed"])[["false_alarms", "units", "pairs", "pairs_alerted", "client_days"]].sum() \
        .reset_index().assign(capture="all")
    b = pd.concat([b, total])
    b["fpr"], b["pairs_per_client_day"] = b["false_alarms"] / b["units"], b["pairs_alerted"] / b["client_days"]
    return b.groupby(["net", "capture", "method"]).agg(fpr=("fpr", "mean"), fpr_max=("fpr", "max"), units=("units", "max"),
                                                      pairs_per_client_day=("pairs_per_client_day", "mean")).reset_index()


def main():
    tunnels, benign, adversary = (pd.read_csv(OUT_DIR / f"v4_{n}.csv") for n in ("tunnels", "benign", "adversary"))
    folds = fold_table(tunnels, benign)
    a, b = target_a(folds, tunnels), target_b(adversary, folds)
    c, p = cells(adversary), capture_table(benign, pd.read_csv(OUT_DIR / "v4_counts.csv"))
    for name, t in (("folds", folds), ("tools", a), ("adversary", b), ("cells", c), ("captures", p)):
        t.to_csv(OUT_DIR / f"v4_summary_{name}.csv", index=False)
    pd.set_option("display.width", 220)
    pd.set_option("display.max_columns", 40)
    pd.set_option("display.max_rows", 500)
    print(a.round(4).to_string(index=False))
    print("target A met by", a.groupby("method")["target_met"].sum().to_dict(), "of 8 tools")
    print(b.round(4).to_string(index=False))
    print(p[p["capture"] == "all"].round(4).to_string(index=False))


if __name__ == "__main__":
    main()
