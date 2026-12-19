"""Verdict of the test on the owner's own traffic. Written before the capture; fits nothing.

Run from the project root:  python -m src.experiments.blind_own_summary
"""
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.experiments.two_layer_summary import wilson

LIMIT, RECALL = {"v3 and": 0.02, "v5": 0.01, "v6": 0.01}, 0.80


def verdict(v3, v5, v6):
    """False positives: one row per detector and rule. v3: mean of five seeds. Only the keys of LIMIT decide."""
    rows = []
    for rule, g in v3.groupby("rule"):
        fpr = g["false_alarms"] / g["windows"]
        rows.append({"detector": f"v3 {rule}", "unit": "60-second window", "n": int(g["windows"].iloc[0]),
                     "fpr": fpr.mean(), "lowest_seed": fpr.min(), "highest_seed": fpr.max()})
    for r in pd.concat([v5, v6]).itertuples():
        fpr = r.false_alarms / r.units
        rows.append({"detector": r.method, "unit": "domain and hour", "n": r.units, "fpr": fpr, "lowest_seed": fpr, "highest_seed": fpr})
    out = pd.DataFrame(rows)
    ci = [wilson(p * n, n) for p, n in zip(out["fpr"], out["n"])]
    out["low"], out["high"] = [c[0] for c in ci], [c[1] for c in ci]
    out["limit"] = out["detector"].map(LIMIT)
    out["target_met"] = (out["fpr"] < out["limit"]).where(out["limit"].notna())
    return out.sort_values("limit", kind="stable", na_position="last")


def tunnels(t):
    """SYNTHETIC injected tunnels: share alerted by each method. Only v6 has a target."""
    g = t.groupby("method")[["tunnels", "alerted"]].sum().reset_index()
    g["share"] = g["alerted"] / g["tunnels"]
    g["target_met"] = (g["share"] >= RECALL).where(g["method"] == "v6")
    return g


def main():
    read = {n: pd.read_csv(OUT_DIR / f"blind_own_{n}.csv") for n in ("v3", "v5", "v6", "tunnels")}
    for name, x in (("summary", verdict(read["v3"], read["v5"], read["v6"])), ("summary_tunnels", tunnels(read["tunnels"]))):
        x.to_csv(OUT_DIR / f"blind_own_{name}.csv", index=False)
        print(x.round(4).to_string(index=False), "\n")
    print(read["tunnels"].pivot_table(index=["kind", "rate"], columns="method", values="alerted").to_string())


if __name__ == "__main__":
    main()
