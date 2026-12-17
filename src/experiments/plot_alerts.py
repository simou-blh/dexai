"""Figure for the alert layer (test sessions, grouping by src_ip only).

(a) start of an attack session: events per window, MALICIOUS events, alert windows.
(b) a whole benign session: MALICIOUS events per window against the alert count N.

Input:  data/processed/alerts_windows.parquet, results/tables/alerts_summary.csv
Output: results/figures/alerts_timeline.png and docs/figures/alerts_timeline.png

Run from the project root:  python -m src.experiments.plot_alerts
"""
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config

INK, MUTED, GRID, NEUTRAL = "#191919", "#666666", "#e7e7e7", "#b3b3b3"
BLUE, ORANGE = "#257de0", "#f47230"
GROUPING = "src_only"
ATTACK_SESSION, BENIGN_SESSION = "heavy_text", "benign_heavy_1"
ATTACK_MINUTES = 5


def style(ax):
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(length=0, labelcolor=MUTED, labelsize=8.5)
    ax.grid(axis="y", color=GRID, lw=0.8)
    ax.set_axisbelow(True)


def main():
    cfg = load_config()
    w = pd.read_parquet(ROOT / cfg["paths"]["processed_dir"] / "alerts_windows.parquet")
    s = pd.read_csv(OUT_DIR / "alerts_summary.csv")
    setting = s[(s["grouping"] == GROUPING) & (s["split"] == "test") & (s["subset"] == "all")].iloc[0]
    W, N, P = int(setting["window"]), int(setting["n_min"]), float(setting["share_min"])
    w = w[(w["grouping"] == GROUPING) & (w["split"] == "test")]

    fig, (a, b) = plt.subplots(1, 2, figsize=(11, 3.8), gridspec_kw={"width_ratios": [1, 1.4]})

    d = w[w["session"] == ATTACK_SESSION].sort_values("win_start")
    t0 = d["first_ts"].min()
    d = d[d["win_start"] < t0 + ATTACK_MINUTES * 60]
    x = (d["win_start"] - t0) / 60
    width = W / 60 * 0.8
    a.bar(x, d["n_events"], width, color=NEUTRAL, align="edge", label="all events")
    a.bar(x, d["n_malicious"], width, color=BLUE, align="edge", label="MALICIOUS")
    al = d[d["alert"]]
    top = d["n_events"].max() * 1.12
    a.scatter((al["win_start"] - t0) / 60 + width / 2, [top] * len(al), marker="|", s=60,
              color=ORANGE, label="alert window")
    style(a)
    a.set_xlabel("minutes since the first query of the session", color=MUTED, fontsize=8.5)
    a.set_ylabel(f"events per {W} s window", color=MUTED, fontsize=8.5)
    a.set_title(f"(a) Attack session {ATTACK_SESSION}: first {ATTACK_MINUTES} minutes",
                loc="left", color=INK, fontsize=10)
    a.set_ylim(0, top * 1.12)
    a.legend(frameon=False, fontsize=8, labelcolor=MUTED, loc="upper center", ncols=3,
             bbox_to_anchor=(0.5, -0.16))

    e = w[w["session"] == BENIGN_SESSION].sort_values("win_start")
    xb = (e["win_start"] - e["win_start"].min()) / 3600
    b.vlines(xb, 0, e["n_malicious"], color=BLUE, lw=1)
    b.axhline(N, color=ORANGE, lw=1.5, ls="--")
    b.text(xb.max(), N + 0.15, f"alert needs >= {N} MALICIOUS and share >= {P:g}",
           ha="right", va="bottom", color=INK, fontsize=8.5)
    peak = e.loc[e["n_malicious"].idxmax()]
    px_ = (peak["win_start"] - e["win_start"].min()) / 3600
    b.annotate(f"{int(peak['n_malicious'])} of {int(peak['n_events'])} events MALICIOUS "
               f"(share {peak['mal_share']:.2f} < {P:g}): no alert",
               xy=(px_, peak["n_malicious"]), xytext=(px_ + 0.15, peak["n_malicious"] + 0.3),
               color=INK, fontsize=8.5, va="bottom")
    style(b)
    b.set_ylim(0, max(N, peak["n_malicious"]) + 2.5)
    b.set_xlabel("hours since the start of the session", color=MUTED, fontsize=8.5)
    b.set_ylabel(f"MALICIOUS events per {W} s window", color=MUTED, fontsize=8.5)
    hours = len(e) * W / 3600
    b.set_title(f"(b) Benign session {BENIGN_SESSION}: {int(e['n_malicious'].sum())} MALICIOUS "
                f"events, {int(e['alert'].sum())} alerts", loc="left", color=INK, fontsize=10)

    fig.text(0.01, -0.02, "Test sessions, grouping by source address only, settings chosen on "
             "validation sessions. Lab testbed with one client: a demonstration, not a benchmark.",
             color=MUTED, fontsize=8)
    fig.tight_layout()
    for d_out in (ROOT / "results" / "figures", ROOT / "docs" / "figures"):
        d_out.mkdir(parents=True, exist_ok=True)
        fig.savefig(d_out / "alerts_timeline.png", dpi=130, facecolor="white", bbox_inches="tight")
    print(f"window {W} s, N {N}, p {P}; benign session windows with events: {len(e)} "
          f"({hours:.1f} h of non-empty windows)")
    print("Saved: results/figures/alerts_timeline.png and docs/figures/alerts_timeline.png")


if __name__ == "__main__":
    main()
