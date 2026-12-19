"""Final tables of the frozen project: every independent test, and v3 leave-one-tool-out.

Reads saved result tables only; fits and scores nothing. Outputs in results/tables/:
  final_blind_tests.csv  one row per dataset, detector and tool
  final_v3_tools.csv     detector v3 (AND rule), one tool and one network held out

Run from the project root:  python -m src.experiments.final_summary
"""
import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR

FAMILIES = {"logreg": "Logistic Regression", "random_forest": "Random Forest", "xgboost": "XGBoost"}
COLUMNS = ["dataset", "blind", "detector", "tool", "unit", "found", "fpr", "verdict"]


def read(name):
    return pd.read_csv(OUT_DIR / f"{name}.csv", keep_default_na=False, na_values=[""])


def ufu():
    d = read("robust_final_summary").set_index(["test", "model"])
    out = []
    for kind, test, blind, verdict in (
            ("current", "ufu_matched", "independent", "trees fail, Logistic Regression holds"),
            ("selected", "ufu_no_prefix", "no: hex was chosen knowing dnscat2 uses it", "trees repaired, but not blind")):
        for k, label in FAMILIES.items():
            r = d.loc[(test, f"{kind}|{k}")]
            out.append(["UFU-Do53-EXF", blind, f"{label}, {'first models' if kind == 'current' else 'robust, without dnscat.'}",
                        "dnscat2", "names", r["recall_mean"], float(r["fpr_mean"]), verdict])
    return out


def korving():
    d = read("blind_korving_summary")
    d = d[(d["level"] == "tool_encoding") & (d["view"] == "V1_matched")]
    out = []
    for tool in ("iodine", "dns2tcp"):
        for k, label in FAMILIES.items():
            x = d[(d["tool"] == tool) & (d["model"] == f"selected|{k}")]
            out.append(["Korving-F", "yes", f"{label}, robust", tool, "names",
                        float(np.average(x["recall_mean"], weights=x["n"])), np.nan, "failed"])
    return out


def bubnov():
    d = read("blind_bubnov_runs")
    d = d[(d["model"] == "two_layer_A") & (d["names_in"] == "non_empty")]
    share = (d["flagged"] / d["n"]).groupby(d["class"]).mean()
    return [["Bubnov v2", "yes", "v2, name layer only", t, "names", share[t], share["regular"], v]
            for t, v in (("dnscapy", "expectation (0.90) met"), ("tuns", "expectation (0.90) missed"))]


def tu():
    t, b = read("blind_tu_summary_tunnels"), read("blind_tu_summary_benign")
    t, b = t[(t["key"] == "suffix") & (t["tool"] == "ALL blind")], b[(b["key"] == "suffix") & (b["capture"] == "campus, all")]
    t, b = t.set_index("method")["share_alerted"], b.set_index("method")["fpr_mean"]
    names = {"two_layer": "v2, both layers (main)", "volume_only": "v2, volume only", "count_rule": "count of distinct names"}
    return [["Tu et al.", "yes", label, "cobaltstrike, det, dnsshell, ozymandns", "tunnels", t[m], b[m],
             {"two_layer": "target missed (FPR)", "volume_only": "FPR over the 1% target",
              "count_rule": "best here, failed in other tests"}[m]] for m, label in names.items()]


def dnstunnel():
    return [["DNSTunnel2026", "not scored", "v3, both layers (AND)", "SmoothFlow", "tunnels", np.nan, np.nan,
             "not testable: published names are masked"]]


def graphtunnel():
    a, b = read("blind_graphtunnel_summary_v3").set_index("rule"), read("blind_graphtunnel_summary_v5").set_index("method")
    tools = "10 tools, 3 of them new"
    return [["GraphTunnel", "yes", "v3, both layers (AND)", tools, "tunnels", a.loc["and", "tunnels_mean"], a.loc["and", "fpr_normal"], "target met"],
            ["GraphTunnel", "yes", "v5, 24-hour count of never-repeated names", tools, "tunnels", b.loc["v5", "recorded"], b.loc["v5", "fpr_normal"],
             "target missed (FPR limit 1%)"]]


def v3_tools():
    s = read("v3_summary")
    s = s[(s["key"] == "suffix") & (s["method"] == "and")]
    f = read("v3_summary_folds")
    f = f[(f["key"] == "suffix") & (f["method"] == "and")].pivot(index="held_out", columns="net", values="tunnels_alerted")
    out = s[["held_out", "tunnels"]].merge(f.add_prefix("alerted_without_").reset_index(), on="held_out")
    return out.merge(s[["held_out", "worst_tunnels_alerted", "worst_fpr", "target_met"]], on="held_out") \
        .sort_values(["target_met", "worst_tunnels_alerted", "tunnels"], ascending=False)


def main():
    b = pd.DataFrame(ufu() + korving() + bubnov() + tu() + dnstunnel() + graphtunnel(), columns=COLUMNS)
    b.round(4).to_csv(OUT_DIR / "final_blind_tests.csv", index=False)
    v = v3_tools()
    v.round(4).to_csv(OUT_DIR / "final_v3_tools.csv", index=False)
    print(b.round(4).to_string(index=False))
    print(v.round(4).to_string(index=False))


if __name__ == "__main__":
    main()
