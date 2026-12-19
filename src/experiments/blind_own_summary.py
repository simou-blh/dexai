"""Verdict of the false-positive test on the owner's own traffic. Written before the capture; fits nothing.

Run from the project root:  python -m src.experiments.blind_own_summary
"""
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.experiments.two_layer_summary import wilson

LIMIT = {"v3": 0.02, "v5": 0.01}


def verdict(v3, v5):
    """One row per detector and rule. v3: mean of five seeds. Only "and" and "v5" decide."""
    rows = []
    for rule, g in v3.groupby("rule"):
        fpr = g["false_alarms"] / g["windows"]
        rows.append({"detector": f"v3 {rule}", "decides": rule == "and", "unit": "60-second window", "n": int(g["windows"].iloc[0]),
                     "fpr": fpr.mean(), "lowest_seed": fpr.min(), "highest_seed": fpr.max(), "limit": LIMIT["v3"]})
    for r in v5.itertuples():
        fpr = r.false_alarms / r.units
        rows.append({"detector": r.method, "decides": r.method == "v5", "unit": "domain and hour", "n": r.units, "fpr": fpr,
                     "lowest_seed": fpr, "highest_seed": fpr, "limit": LIMIT["v5"]})
    out = pd.DataFrame(rows)
    ci = [wilson(p * n, n) for p, n in zip(out["fpr"], out["n"])]
    out["low"], out["high"] = [c[0] for c in ci], [c[1] for c in ci]
    out["target_met"] = (out["fpr"] < out["limit"]).where(out["decides"])
    return out.sort_values("decides", ascending=False, kind="stable")


def main():
    out = verdict(pd.read_csv(OUT_DIR / "blind_own_v3.csv"), pd.read_csv(OUT_DIR / "blind_own_v5.csv"))
    out.to_csv(OUT_DIR / "blind_own_summary.csv", index=False)
    print(out.round(4).to_string(index=False))


if __name__ == "__main__":
    main()
