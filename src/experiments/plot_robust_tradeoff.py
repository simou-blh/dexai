"""Figure: recall of the current and the robust (locked selection) models.

Reads results/tables/robust_final_summary.csv only (no model is fitted or
tuned here) and draws one panel per model family: recall on the CIC test split,
UFU-Do53-EXF (41 characters), UFU without "dnscat.", and SYNTHETIC dictionary
words without and with a chunk number. The UFU false-positive rate of both
versions is written under each panel, so the price of the change is visible.

Run from the project root:  python -m src.experiments.plot_robust_tradeoff
Output: docs/figures/robust_tradeoff.png (versioned) and results/figures/.
"""
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT

TESTS = [("cic_test", "CIC test"), ("ufu_matched", "UFU"),
         ("ufu_no_prefix", "UFU without\n\"dnscat.\""),
         ("synthetic_words_plain", "Words"),
         ("synthetic_words_numbered", "Words +\nnumber")]
FAMILIES = [("logreg", "Logistic Regression"), ("random_forest", "Random Forest"),
            ("xgboost", "XGBoost")]
# Reference palette (dataviz skill), light mode: categorical slots 1 and 2, chrome inks.
CURRENT, ROBUST = "#257de0", "#f47230"
INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
LABEL_DELTA = 0.2      # direct value labels only where recall moved this much


def main():
    s = pd.read_csv(OUT_DIR / "robust_final_summary.csv")
    get = lambda m, t, c: float(s.loc[(s["model"] == m) & (s["test"] == t), c].iloc[0])

    plt.rcParams.update({"font.size": 10, "text.color": INK, "axes.labelcolor": INK2,
                         "xtick.color": INK2, "ytick.color": INK2})
    fig, axes = plt.subplots(1, 3, figsize=(15, 5.6), sharey=True)
    x, w = np.arange(len(TESTS)), 0.38
    for ax, (fam, title) in zip(axes, FAMILIES):
        cur = [get(f"current|{fam}", t, "recall_mean") for t, _ in TESTS]
        rob = [get(f"selected|{fam}", t, "recall_mean") for t, _ in TESTS]
        ax.axvspan(2.5, 4.5, color="#f4f4f4", zorder=0)
        ax.text(3.5, 1.12, "SYNTHETIC names", ha="center", va="center", color=INK2, fontsize=9)
        ax.bar(x - w / 2, cur, w, color=CURRENT, edgecolor="white", linewidth=2, zorder=3,
               label="Current model")
        ax.bar(x + w / 2, rob, w, color=ROBUST, edgecolor="white", linewidth=2, zorder=3,
               label="Robust (locked selection)")
        for i, (a, b) in enumerate(zip(cur, rob)):
            if max(a, b) < 0.01:          # both bars invisible: say so
                ax.text(i, 0.02, "both\n0.00", ha="center", va="bottom", fontsize=9, color=INK2)
            elif abs(a - b) >= LABEL_DELTA:
                ax.text(i - w / 2, a + 0.02, f"{a:.2f}", ha="center", va="bottom", fontsize=9, color=INK)
                ax.text(i + w / 2, b + 0.02, f"{b:.2f}", ha="center", va="bottom", fontsize=9, color=INK)
        f_cur, f_rob = (get(f"{v}|{fam}", "ufu_matched", "fpr_mean") for v in ("current", "selected"))
        ax.set_title(title, color=INK, fontsize=12, loc="left")
        ax.set_xlabel(f"False-positive rate on UFU: current {f_cur:.3f}, robust {f_rob:.3f}",
                      color=INK2, fontsize=9.5, labelpad=10)
        ax.set_xticks(x, [lab for _, lab in TESTS], fontsize=9)
        ax.set_ylim(0, 1.2)
        ax.set_yticks(np.linspace(0, 1, 6))
        ax.grid(axis="y", color=GRID, linewidth=0.8, zorder=0)
        for side in ("top", "right", "left"):
            ax.spines[side].set_visible(False)
        ax.spines["bottom"].set_color(AXIS)
        ax.tick_params(length=0)
    axes[0].set_ylabel("Recall at threshold 0.5 (mean of 5 seeds)")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="upper left", bbox_to_anchor=(0.01, 0.95), ncol=2, frameon=False)
    fig.suptitle("Training on synthetic hex/base32 names fixes the trees on UFU, "
                 "but they lose dictionary words with a number",
                 x=0.01, ha="left", fontsize=13, color=INK)
    fig.text(0.01, 0.01, "Source: results/tables/robust_final_summary.csv. Selection locked on CIC + "
             "SYNTHETIC hex/base32 before UFU was scored; hex was chosen knowing dnscat2 uses hex, "
             "so UFU is not a blind test.", fontsize=8.5, color=INK2)
    fig.tight_layout(rect=(0, 0.03, 1, 0.91))
    for folder in (ROOT / "docs" / "figures", ROOT / "results" / "figures"):
        folder.mkdir(parents=True, exist_ok=True)
        fig.savefig(folder / "robust_tradeoff.png", dpi=150, facecolor="white")
    print("Saved robust_tradeoff.png")


if __name__ == "__main__":
    main()
