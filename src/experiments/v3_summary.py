"""Report tables of the v3 outer test (docs/v3_plan.md, sections 1 and 5).

Written before the outer test was run. Reads v3_{tunnels,benign,names}.csv, fits
nothing. Outputs in results/tables/:
  v3_summary_folds.csv     one row per held-out tool, network, key and method
  v3_summary.csv           per tool: worst and mean fold, target check
  v3_summary_captures.csv  FPR per benign capture, and ALEXA / daily apart
  v3_summary_by_lab.csv    tunnels per lab, and the slow SYNTHETIC variants
  v3_names_summary.csv     name model: recall and FPR per name

Target, per tool (grouping by source and suffix, AND): tunnels alerted >= 80% in the
worst of the three folds, and FPR on eligible benign windows < 2% in each of them
(means over seeds). The whole target is met only if all eight tools meet it.

Run from the project root:  python -m src.experiments.v3_summary
"""
import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.experiments.two_layer_summary import wilson

TARGET_TUNNELS, TARGET_FPR = 0.80, 0.02
METHOD = ["held_out", "key", "method"]
FOLD = METHOD + ["net"]


def tunnel_folds(tunnels, by=FOLD):
    t = tunnels.assign(hit=tunnels["alerted"] > 0, recall=tunnels["alerted"] / tunnels["windows"].clip(lower=1))
    s = t.groupby([*by, "seed"])[["hit", "recall"]].mean().reset_index()
    out = s.groupby(by).agg(tunnels_alerted=("hit", "mean"), tunnels_min_seed=("hit", "min"),
                            window_recall=("recall", "mean"))
    out["tunnels"] = t.groupby(by)["capture"].nunique()
    ci = [wilson(p * n, n) for p, n in zip(out["tunnels_alerted"], out["tunnels"])]
    out["tunnels_low"], out["tunnels_high"] = [c[0] for c in ci], [c[1] for c in ci]
    return out.reset_index()


def fpr_folds(benign, by=FOLD):
    """Sampled windows are scaled up to the eligible ones of their capture."""
    b = benign.assign(est=benign["false_alarms"] / benign["scored"].clip(lower=1) * benign["eligible"])
    s = b.groupby([*by, "seed"])[["est", "eligible", "all_windows", "client_hours", "false_alarms", "scored"]].sum().reset_index()
    s["fpr"], s["fpr_all"], s["per_hour"] = (s["est"] / s[c] for c in ("eligible", "all_windows", "client_hours"))
    out = s.groupby(by).agg(fpr=("fpr", "mean"), fpr_max_seed=("fpr", "max"), fpr_all_windows=("fpr_all", "mean"),
                            alerts_per_client_hour=("per_hour", "mean"), scored=("scored", "mean")).reset_index()
    ci = [wilson(p * n, n) for p, n in zip(out["fpr"], out["scored"])]
    out["fpr_low"], out["fpr_high"] = [c[0] for c in ci], [c[1] for c in ci]
    return out


def per_tool(folds):
    g = folds.groupby(METHOD)
    out = g.agg(tunnels=("tunnels", "max"), worst_tunnels_alerted=("tunnels_alerted", "min"),
                mean_tunnels_alerted=("tunnels_alerted", "mean"), worst_window_recall=("window_recall", "min"),
                worst_fpr=("fpr", "max"), mean_fpr=("fpr", "mean"), nets=("net", "nunique")).reset_index()
    fpr = folds.pivot(index=METHOD, columns="net", values="fpr").add_prefix("fpr_").reset_index()
    out = out.merge(fpr, on=METHOD)
    out["target_met"] = (out["worst_tunnels_alerted"].ge(TARGET_TUNNELS) & out["worst_fpr"].lt(TARGET_FPR)
                         & out["nets"].eq(3))
    return out


def main():
    tunnels, benign, names = (pd.read_csv(OUT_DIR / f"v3_{n}.csv") for n in ("tunnels", "benign", "names"))
    counts = pd.read_csv(OUT_DIR / "v3_counts.csv").drop_duplicates("capture").set_index("capture")["lab"]
    full = tunnels[tunnels["variant"] == "full"]
    folds = tunnel_folds(full).merge(fpr_folds(benign), on=FOLD)
    folds.to_csv(OUT_DIR / "v3_summary_folds.csv", index=False)
    s = per_tool(folds)
    s.to_csv(OUT_DIR / "v3_summary.csv", index=False)

    benign["part"] = np.where(benign["net"] != "Tu", benign["net"],
                              np.where(benign["capture"] == "ALEXA", "Tu ALEXA", "Tu daily"))
    by = ["key", "method"]
    caps = pd.concat([fpr_folds(benign, [*by, "part"]).rename(columns={"part": "capture"}).assign(level="part"),
                      fpr_folds(benign, [*by, "capture"]).assign(level="capture")])
    caps.to_csv(OUT_DIR / "v3_summary_captures.csv", index=False)

    tunnels["lab"] = tunnels["capture"].map(counts)
    labs = tunnel_folds(tunnels, [*FOLD, "variant", "lab"])
    labs.to_csv(OUT_DIR / "v3_summary_by_lab.csv", index=False)

    names["kind"] = np.where(names["tool"] != "benign", "recall", np.where(
        names["net"] != "Tu", "FPR " + names["net"], np.where(names["capture"] == "ALEXA", "FPR Tu ALEXA", "FPR Tu daily")))
    n = names.groupby(["mode", "held_out", "net", "kind", "seed"])[["flagged", "names"]].sum()
    n["share"] = n["flagged"] / n["names"]
    n = n.groupby(["mode", "held_out", "net", "kind"])["share"].agg(["mean", "min", "max"]).reset_index()
    n.to_csv(OUT_DIR / "v3_names_summary.csv", index=False)

    pd.set_option("display.width", 250)
    pd.set_option("display.max_columns", 40)
    print(s.round(4).to_string(index=False))
    main_rule = s[(s["key"] == "suffix") & (s["method"] == "and")]
    print(f"target met by {int(main_rule['target_met'].sum())} of {len(main_rule)} tools; "
          f"folds with FPR < 2%: {int(folds.loc[(folds['key'] == 'suffix') & (folds['method'] == 'and'), 'fpr'].lt(TARGET_FPR).sum())} of 24")
    print(caps[(caps["key"] == "suffix")].round(4).to_string(index=False))
    thin = tunnel_folds(tunnels, [*METHOD, "net", "variant"])
    print(thin[(thin["key"] == "suffix") & (thin["variant"] != "full")].groupby(["held_out", "method", "variant"])[
        "tunnels_alerted"].min().unstack("variant").round(3).to_string())
    print(n.round(4).to_string(index=False))


if __name__ == "__main__":
    main()
