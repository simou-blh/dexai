"""Report tables of the Tu et al. blind test, from the committed raw files only.

Written before the scoring run. Means over five seeds, with the lowest and
highest seed. Outputs: results/tables/blind_tu_summary_{tunnels,benign,names}.csv.

Run from the project root:  python -m src.experiments.blind_tu_summary
"""
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.experiments.two_layer_summary import wilson


def spread(per_seed, keys, col):
    return per_seed.groupby(keys)[col].agg(["mean", "min", "max"]).rename(columns=lambda c: f"{col}_{c}")


def tunnel_summary(t):
    """Per tool, and for all blind and all seen tools together: tunnels alerted and window recall."""
    t = t.assign(alerted=t["alerts"] > 0, recall=t["alerts"] / t["eligible"].where(t["eligible"] > 0))
    t["recall"] = t["recall"].fillna(0.0)                                  # no eligible window = missed
    t = pd.concat([t, t.assign(tool="ALL " + t["status"])], ignore_index=True)
    keys = ["status", "tool", "key", "method"]
    g = t.groupby(keys + ["seed"]).agg(alerted=("alerted", "sum"), recall=("recall", "mean"),
                                       tunnels=("capture", "nunique"), without_window=("eligible", lambda s: int((s == 0).sum())),
                                       eligible=("eligible", "sum")).reset_index()
    out = spread(g, keys, "alerted").join(spread(g, keys, "recall")).join(
        g.groupby(keys)[["tunnels", "without_window", "eligible"]].first())
    out.insert(0, "share_alerted", out["alerted_mean"] / out["tunnels"])
    return out.reset_index()


def benign_summary(b):
    """FPR per benign capture, for the daily captures together and for all campus captures together."""
    daily = b[b["capture"].str.startswith("daily")].assign(capture="daily (3)")
    b = pd.concat([b, daily, b.assign(capture="campus, all")], ignore_index=True)
    keys = ["capture", "key", "method"]
    g = b.groupby(keys + ["seed"])[["alerts", "eligible", "windows", "client_hours"]].sum().reset_index()
    g["fpr"], g["fpr_all_windows"] = g["alerts"] / g["eligible"], g["alerts"] / g["windows"]
    g["alerts_per_client_hour"] = g["alerts"] / g["client_hours"]
    out = spread(g, keys, "fpr").join(g.groupby(keys).agg(
        alerts=("alerts", "mean"), eligible=("eligible", "first"), fpr_all_windows=("fpr_all_windows", "mean"),
        alerts_per_client_hour=("alerts_per_client_hour", "mean")))
    ci = [wilson(k, n) for k, n in zip(out["alerts"], out["eligible"])]
    out["wilson_low"], out["wilson_high"] = [c[0] for c in ci], [c[1] for c in ci]
    return out.reset_index()


def name_summary(n):
    n = n[n["n"] > 0].assign(flagged_share=lambda d: d["flagged"] / d["n"], review_share=lambda d: d["review"] / d["n"])
    keys = ["level", "status", "tool", "group", "names_in"]
    return spread(n, keys, "flagged_share").join(n.groupby(keys).agg(n=("n", "first"), review=("review_share", "mean"))).reset_index()


def main():
    raw = {k: pd.read_csv(OUT_DIR / f"blind_tu_{k}.csv") for k in ("tunnels", "benign", "names")}
    out = {"tunnels": tunnel_summary(raw["tunnels"]), "benign": benign_summary(raw["benign"]), "names": name_summary(raw["names"])}
    pd.set_option("display.width", 250)
    pd.set_option("display.max_columns", 40)
    pd.set_option("display.max_rows", 500)
    for k, d in out.items():
        d.to_csv(OUT_DIR / f"blind_tu_summary_{k}.csv", index=False)
        print((d[d["level"] == "tool"] if k == "names" else d).round(4).to_string(index=False))
    s = out["tunnels"].query("key == 'suffix' and method == 'two_layer' and tool == 'ALL blind'")["share_alerted"].iloc[0]
    f = out["benign"].query("key == 'suffix' and method == 'two_layer' and capture == 'campus, all'")["fpr_mean"].iloc[0]
    print(f"target (80% of blind tunnels, campus FPR < 1%): {s:.3f}, {f:.4f} ->", "met" if s >= 0.8 and f < 0.01 else "NOT met")


if __name__ == "__main__":
    main()
