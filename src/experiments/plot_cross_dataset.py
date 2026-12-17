"""Figure for experiment 8 (reads the result tables, computes nothing new).

Run from the project root:  python -m src.experiments.plot_cross_dataset
"""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config

INK, MUTED, GRID = "#191919", "#666666", "#e7e7e7"
BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
MODELS = [("logreg", "Logistic Regression"), ("random_forest", "Random Forest"),
          ("xgboost", "XGBoost")]


def pct(v):
    return f"{100 * v:.1f}%" if 0.9995 > v >= 0.99 or 0 < v < 0.1 else f"{100 * v:.0f}%"


def clean(ax):
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(length=0, labelcolor=MUTED)


def main():
    runs = pd.read_csv(OUT_DIR / "seed_stability_runs.csv")
    runs = runs[(runs["scenario"] == "clean") & (runs["calibration"] == "none")]
    ufu = pd.read_csv(OUT_DIR / "cross_dataset_seeds.csv")
    ufu = ufu[ufu["calibration"] == "none"]
    series = [("Same dataset (CIC test)", BLUE, runs.groupby("model")["recall"]),
              ("Other tool (UFU, dnscat2)", ORANGE,
               ufu[ufu["view"] == "matched"].groupby("model")["recall"]),
              ('Other tool, without its "dnscat." text', AQUA,
               ufu[ufu["view"] == "no_prefix"].groupby("model")["recall"])]

    fig, (a, b) = plt.subplots(1, 2, figsize=(13, 5.2), gridspec_kw={"width_ratios": [1.25, 1]})
    x, w = np.arange(len(MODELS)), 0.25
    for k, (name, color, g) in enumerate(series):
        mean, sd = g.mean(), g.std()
        for i, (m, _) in enumerate(MODELS):
            pos = x[i] + (k - 1) * (w + 0.02)
            a.bar(pos, mean[m], w, color=color, label=name if i == 0 else None)
            a.errorbar(pos, mean[m], yerr=sd[m], color=INK, lw=1, capsize=3)
            a.text(pos, mean[m] + sd[m] + 0.02, pct(mean[m]), ha="center", color=INK, fontsize=9)
    a.set_xticks(x, [n for _, n in MODELS])
    a.set_ylim(0, 1.12)
    a.set_yticks([0, .25, .5, .75, 1], ["0%", "25%", "50%", "75%", "100%"])
    a.grid(axis="y", color=GRID, lw=0.8)
    a.set_axisbelow(True)
    clean(a)
    a.set_title("Share of tunnel queries detected (threshold 0.5)", loc="left", color=INK,
                fontsize=11, pad=30)
    a.legend(frameon=False, fontsize=8.5, labelcolor=MUTED, ncols=3, loc="lower left",
             bbox_to_anchor=(-0.02, 1.0), columnspacing=1.2, handlelength=1)

    m = ufu[ufu["view"] == "matched"].groupby("model")[
        ["exfil_missed", "exfil_review", "benign_review"]].mean()
    m["alert"] = 1 - m["exfil_missed"] - m["exfil_review"]
    for i, (key, _) in enumerate(MODELS[::-1]):
        left = 0.0
        for col, color, name in (("alert", BLUE, "Alert"), ("exfil_review", ORANGE, "REVIEW"),
                                 ("exfil_missed", AQUA, "Missed (called BENIGN)")):
            v = m.loc[key, col]
            b.barh(i, v, 0.42, left=left, color=color, edgecolor="white", lw=2,
                   label=name if i == 0 else None)
            if v > 0.08:
                b.text(left + v / 2, i, pct(v), ha="center", va="center", color=INK, fontsize=9)
            left += v
        b.text(0, i - 0.36, f"missed {pct(m.loc[key, 'exfil_missed'])}   |   benign queries sent "
               f"to REVIEW {pct(m.loc[key, 'benign_review'])}", color=MUTED, fontsize=8.5, va="center")
    b.set_yticks(range(3), [n for _, n in MODELS[::-1]])
    b.set_xlim(0, 1)
    b.set_ylim(-0.6, 2.5)
    b.set_xticks([0, .5, 1], ["0%", "50%", "100%"])
    clean(b)
    b.set_title("The same queries with the REVIEW option (other tool)", loc="left", color=INK,
                fontsize=11, pad=30)
    b.legend(frameon=False, fontsize=8.5, labelcolor=MUTED, ncols=3, loc="lower left",
             bbox_to_anchor=(-0.02, 1.0), columnspacing=1.2, handlelength=1)
    fig.text(0.01, 0.01, "Trained and tuned on CIC-Bell-DNS-EXF-2021 only. Mean of five seeds; "
             "whiskers: standard deviation. UFU-Do53-EXF tunnel queries are dnscat2 polling "
             "packets without data.", color=MUTED, fontsize=8)
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    for d in (ROOT / load_config()["paths"]["figures_dir"], ROOT / "docs" / "figures"):
        d.mkdir(parents=True, exist_ok=True)
        fig.savefig(d / "cross_dataset.png", dpi=130, facecolor="white")


if __name__ == "__main__":
    main()
