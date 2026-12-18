"""Report tables from the raw outer-test files (docs/two_layer_plan.md, section 7).

Written before the outer test was run. Reads two_layer_{tunnels,benign,names}.csv,
fits nothing. Outputs: two_layer_summary.csv (per tool and method, with the
target check), two_layer_margin.csv (final detector minus count rule) and
two_layer_names_summary.csv.

Target, per tool: tunnels alerted (mean over seeds) >= 80% and FPR on eligible
benign windows < 1% in CIC and in UFU (mean over seeds of the pooled test captures).

Run from the project root:  python -m src.experiments.two_layer_summary
"""
import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR

TARGET_TUNNELS, TARGET_FPR = 0.80, 0.01
KEY = ["held_out", "key", "method"]


def wilson(k, n, z=1.96):
    """95% Wilson interval of a share."""
    if n == 0:
        return float("nan"), float("nan")
    p, d = k / n, 1 + z * z / n
    mid, half = (p + z * z / (2 * n)) / d, z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return float(max(mid - half, 0.0)), float(min(mid + half, 1.0))


def fpr_table(benign):
    """Per lab: FPR (mean and largest over seeds), counts, interval, all-window FPR, alerts per client-hour."""
    b = benign.copy()
    for k in ("locked", "equal_fpr"):
        b[f"est_{k}"] = b[f"false_alarms_{k}"] / b["scored"] * b["eligible"]     # sampled windows scaled up
    g = b.groupby(KEY + ["lab", "seed"]).sum(numeric_only=True).reset_index()
    g["fpr"], g["fpr_equal"] = g["est_locked"] / g["eligible"], g["est_equal_fpr"] / g["eligible"]
    g["fpr_all_windows"], g["alerts_per_client_hour"] = g["est_locked"] / g["all_windows"], g["est_locked"] / g["client_hours"]
    t = g.groupby(KEY + ["lab"]).agg(fpr=("fpr", "mean"), fpr_max_seed=("fpr", "max"), fpr_equal=("fpr_equal", "mean"),
                                     fpr_all_windows=("fpr_all_windows", "mean"),
                                     alerts_per_client_hour=("alerts_per_client_hour", "mean"),
                                     false_alarms=("false_alarms_locked", "mean"), scored=("scored", "mean")).reset_index()
    ci = [wilson(k, n) for k, n in zip(t["false_alarms"], t["scored"])]
    t["wilson_low"], t["wilson_high"] = [c[0] for c in ci], [c[1] for c in ci]
    out = t.pivot(index=KEY, columns="lab")
    out.columns = [f"{a}_{lab}" for a, lab in out.columns]
    return out.reset_index()


def tunnel_table(tunnels, by=()):
    t = tunnels.copy()
    for k in ("locked", "equal_fpr"):
        t[f"alerted_{k}"] = t[f"recall_{k}"] > 0
    cols = ["alerted_locked", "recall_locked", "alerted_equal_fpr", "recall_equal_fpr"]
    g = KEY + ["variant", *by]
    per_seed = t.groupby(g + ["seed"])[cols].mean().reset_index()
    out = per_seed.groupby(g)[cols].mean()
    out["alerted_min_seed"] = per_seed.groupby(g)["alerted_locked"].min()
    out["tunnels"] = t.groupby(g)["capture"].nunique()
    return out.reset_index()


def add_target(s):
    fpr_ok = s["fpr_CIC"].lt(TARGET_FPR) & s["fpr_UFU"].lt(TARGET_FPR)        # a missing lab is not a pass
    s["target_met"] = s["alerted_locked"].ge(TARGET_TUNNELS) & fpr_ok
    return s


def margin_table(s):
    """two_layer minus count_rule, per tool, key and variant."""
    i = ["held_out", "key", "variant"]
    cols = ["alerted_locked", "recall_locked", "alerted_equal_fpr", "recall_equal_fpr"]
    a, b = (s[s["method"] == m].set_index(i) for m in ("two_layer", "count_rule"))
    out = (a[cols] - b[cols]).add_prefix("margin_")
    for name, d in (("two_layer", a), ("count_rule", b)):
        for c in cols + ["fpr_CIC", "fpr_UFU"]:
            out[f"{name}_{c}"] = d[c]
    return out.reset_index()


def main():
    tunnels, benign, names = (pd.read_csv(OUT_DIR / f"two_layer_{n}.csv") for n in ("tunnels", "benign", "names"))
    tunnels["lab"] = np.where(tunnels["capture"].str.contains("/"), "Korving",
                              np.where(tunnels["capture"].str.startswith("File"), "UFU", "CIC"))
    s = add_target(tunnel_table(tunnels).merge(fpr_table(benign), on=KEY))
    s.to_csv(OUT_DIR / "two_layer_summary.csv", index=False)
    m = margin_table(s)
    m.to_csv(OUT_DIR / "two_layer_margin.csv", index=False)
    by_lab = tunnel_table(tunnels, by=("lab",))
    by_lab.to_csv(OUT_DIR / "two_layer_summary_by_lab.csv", index=False)
    names["kind"] = np.where(names["tool"] == "benign", "FPR " + names["lab"], "recall " + names["lab"])
    n = names.groupby(["held_out", "kind", "seed"])[["flagged", "names"]].sum()
    n["share"] = n["flagged"] / n["names"]
    n = n.groupby(["held_out", "kind"])["share"].agg(["mean", "std"]).reset_index()
    n.to_csv(OUT_DIR / "two_layer_names_summary.csv", index=False)
    pd.set_option("display.width", 260)
    pd.set_option("display.max_columns", 50)
    show = ["held_out", "key", "method", "tunnels", "alerted_locked", "recall_locked", "alerted_equal_fpr",
            "recall_equal_fpr", "fpr_CIC", "fpr_UFU", "target_met"]
    print(s.loc[s["variant"] == "full", show].round(4).to_string(index=False))
    print(m.iloc[:, :7].round(4).to_string(index=False))
    print(by_lab[(by_lab["method"] == "two_layer") & (by_lab["held_out"] == "dnscat2")].round(4).to_string(index=False))
    print(n.round(4).to_string(index=False))


if __name__ == "__main__":
    main()
