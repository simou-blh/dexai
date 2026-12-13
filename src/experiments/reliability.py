"""Experiments 3 and 4: calibration and selective classification under SYNTHETIC stress.

Models are fitted on train; calibrators are fitted on clean val only; test is
never used for fitting. Thresholds (target selective risk TARGET_RISK):
  A_clean_val  : chosen on clean val
  B_shift_val  : chosen on val + perturbed copies of val (noise 0.5, mimicry 0.2,
                 different random seeds from the test perturbations)
Perturbations are synthetic feature-space shifts, not real traffic.

Run from the project root:  python -m src.experiments.reliability
"""
import warnings

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.evaluation.calibration_metrics import brier, expected_calibration_error
from src.evaluation.selective_metrics import selective_report
from src.experiments.distribution_shift import BUILDERS
from src.experiments.stress_shift import apply_shift, case_insensitive_frame, reference_stats
from src.reliability.calibration import METHODS, Calibrator
from src.reliability.selective_classification import select_threshold

warnings.filterwarnings("ignore", category=FutureWarning)

TARGET_RISK = 0.005
SCENARIOS = [("clean", "none", 0.0),
             ("noise_0.25", "noise", 0.25), ("noise_0.5", "noise", 0.5),
             ("noise_1.0", "noise", 1.0), ("noise_2.0", "noise", 2.0),
             ("mimicry_0.1", "mimicry", 0.1), ("mimicry_0.2", "mimicry", 0.2),
             ("mimicry_0.3", "mimicry", 0.3), ("mimicry_0.4", "mimicry", 0.4)]
VAL_SHIFTS = [("noise", 0.5), ("mimicry", 0.2)]
FIG_SCENARIOS = ["noise_1.0", "mimicry_0.2"]


def reliability_points(y, p, n_bins=10):
    edges = np.linspace(0, 1, n_bins + 1)
    idx = np.clip(np.digitize(p, edges[1:-1]), 0, n_bins - 1)
    xs, ys = [], []
    for b in range(n_bins):
        m = idx == b
        if m.sum() >= 20:
            xs.append(p[m].mean())
            ys.append(y[m].mean())
    return xs, ys


def main():
    cfg = load_config()
    seed = cfg["random_seed"]
    n_bins = cfg["evaluation"]["ece_n_bins"]
    gs = cfg["selective_classification"]["threshold_grid"]
    taus = np.round(np.arange(gs["start"], gs["stop"] + 1e-9, gs["step"]), 3).tolist()
    taus += [0.995, 0.999]
    proc = ROOT / cfg["paths"]["processed_dir"]
    fig_dir = ROOT / cfg["paths"]["figures_dir"]
    fig_dir.mkdir(parents=True, exist_ok=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s)
        lines.append(str(s))

    df = pd.read_parquet(proc / "dns_features.parquet")
    ci = case_insensitive_frame(df)
    tr, va, te = (df["split_id"] == s for s in ("train", "val", "test"))
    Xtr, ytr = ci[tr].to_numpy(float), df.loc[tr, "label"].to_numpy()
    Xva, yva = ci[va].to_numpy(float), df.loc[va, "label"].to_numpy()
    Xte, yte = ci[te].to_numpy(float), df.loc[te, "label"].to_numpy()
    ref = reference_stats(Xtr, ytr)

    val_sets = [(Xva, yva)] + [
        (apply_shift(Xva, yva, k, lv, ref, seed + i), yva)
        for i, (k, lv) in enumerate(VAL_SHIFTS, start=1)]
    yv_all = np.concatenate([y for _, y in val_sets])
    test_sets = {n: (apply_shift(Xte, yte, k, lv, ref, seed), yte) for n, k, lv in SCENARIOS}

    out(f"SYNTHETIC stress; features={list(ci.columns)}")
    out(f"train={len(Xtr)} val={len(Xva)} test={len(Xte)}  target selective risk={TARGET_RISK}")
    out()

    cal_rows, sel_rows, curve_rows, thr_rows, best_of, store = [], [], [], [], {}, {}
    for mname, build in BUILDERS.items():
        print(f"fitting {mname} ...", flush=True)
        model = build(cfg, seed)
        model.fit(Xtr, ytr)
        raw_val = [model.predict_proba(X)[:, 1] for X, _ in val_sets]
        cals = {m: Calibrator(m).fit(raw_val[0], yva) for m in METHODS}
        vb = {m: brier(yva, cals[m].predict(raw_val[0])) for m in METHODS}
        best_of[mname] = min(("sigmoid", "isotonic"), key=vb.get)
        out(f"[{mname}] clean-val Brier: " + ", ".join(f"{m}={v:.6f}" for m, v in vb.items())
            + f"  -> selected: {best_of[mname]}")

        tau = {}
        for m in METHODS:
            pv = [cals[m].predict(r) for r in raw_val]
            tau[(m, "A_clean_val")] = select_threshold(yva, pv[0], TARGET_RISK, taus)
            tau[(m, "B_shift_val")] = select_threshold(yv_all, np.concatenate(pv), TARGET_RISK, taus)
            for pol in ("A_clean_val", "B_shift_val"):
                thr_rows.append({"model": mname, "calibration": m, "policy": pol,
                                 "tau": tau[(m, pol)]})

        for sname, (Xs, y) in test_sets.items():
            raw = model.predict_proba(Xs)[:, 1]
            for m in METHODS:
                p = cals[m].predict(raw)
                if sname in FIG_SCENARIOS:
                    store[(mname, sname, m)] = (y, p)
                cal_rows.append({"scenario": sname, "model": mname, "calibration": m,
                                 "brier": brier(y, p),
                                 "ece": expected_calibration_error(y, p, n_bins),
                                 "accuracy": float(((p >= 0.5) == y).mean())})
                for pol in ("A_clean_val", "B_shift_val"):
                    sel_rows.append({"scenario": sname, "model": mname, "calibration": m,
                                     "policy": pol, **selective_report(y, p, tau[(m, pol)])})
                for t in taus:
                    curve_rows.append({"scenario": sname, "model": mname, "calibration": m,
                                       **selective_report(y, p, t)})
    out()

    order = [s[0] for s in SCENARIOS]
    cal = pd.DataFrame(cal_rows)
    sel = pd.DataFrame(sel_rows)
    cal.to_csv(OUT_DIR / "reliability_calibration.csv", index=False)
    sel.to_csv(OUT_DIR / "reliability_selective.csv", index=False)
    pd.DataFrame(curve_rows).to_csv(OUT_DIR / "reliability_risk_coverage.csv", index=False)
    pd.set_option("display.width", 250)

    out("=== SELECTED THRESHOLDS ===")
    out(pd.DataFrame(thr_rows).to_string(index=False))
    out()

    cal["scenario"] = pd.Categorical(cal["scenario"], order, ordered=True)
    piv = cal.pivot_table(index=["scenario", "model"], columns="calibration",
                          values=["brier", "ece"], observed=True)
    piv.columns = [f"{a}_{b}" for a, b in piv.columns]
    out("=== CALIBRATION (test, lower is better) ===")
    out(piv.round(5).to_string())
    out()

    keep = sel.apply(lambda r: r["calibration"] in ("none", best_of[r["model"]]), axis=1)
    s2 = sel[keep].copy()
    s2["scenario"] = pd.Categorical(s2["scenario"], order, ordered=True)
    s2 = s2.sort_values(["scenario", "model", "calibration", "policy"])
    cols = ["scenario", "model", "calibration", "policy", "tau", "coverage",
            "selective_risk", "review_pct", "accepted_fn", "accepted_fp", "overall_risk"]
    out("=== SELECTIVE CLASSIFICATION (calibration = none vs selected) ===")
    out(s2[cols].round(4).to_string(index=False))

    cal_names = {"none": "uncalibrated", "sigmoid": "sigmoid", "isotonic": "isotonic"}
    fig, axes = plt.subplots(len(FIG_SCENARIOS), 3, figsize=(13, 8), sharex=True, sharey=True)
    for i, sc in enumerate(FIG_SCENARIOS):
        for j, mname in enumerate(BUILDERS):
            ax = axes[i, j]
            ax.plot([0, 1], [0, 1], "k--", lw=1)
            for m in METHODS:
                y, p = store[(mname, sc, m)]
                xs, ys = reliability_points(y, p)
                ax.plot(xs, ys, marker="o", ms=3, label=cal_names[m])
            ax.set_title(f"{mname} | {sc}", fontsize=9)
            if j == 0:
                ax.set_ylabel("observed positive rate")
            if i == len(FIG_SCENARIOS) - 1:
                ax.set_xlabel("mean predicted probability")
    axes[0, 0].legend(fontsize=7)
    fig.suptitle("Reliability diagrams (SYNTHETIC stress)")
    fig.tight_layout()
    fig.savefig(fig_dir / "reliability_diagrams.png", dpi=130)
    plt.close(fig)

    curves = pd.DataFrame(curve_rows)
    fig, axes = plt.subplots(len(FIG_SCENARIOS), 3, figsize=(13, 8), sharex=True)
    for i, sc in enumerate(FIG_SCENARIOS):
        for j, mname in enumerate(BUILDERS):
            ax = axes[i, j]
            for m in METHODS:
                c = curves[(curves.scenario == sc) & (curves.model == mname)
                           & (curves.calibration == m)]
                ax.plot(c["coverage"], c["selective_risk"], marker=".", ms=3, label=cal_names[m])
            ax.set_title(f"{mname} | {sc}", fontsize=9)
            if j == 0:
                ax.set_ylabel("selective risk")
            if i == len(FIG_SCENARIOS) - 1:
                ax.set_xlabel("coverage")
    axes[0, 0].legend(fontsize=7)
    fig.suptitle("Risk-coverage curves (SYNTHETIC stress)")
    fig.tight_layout()
    fig.savefig(fig_dir / "risk_coverage.png", dpi=130)
    plt.close(fig)
    out()
    out(f"Figures: {fig_dir / 'reliability_diagrams.png'}, {fig_dir / 'risk_coverage.png'}")

    p = OUT_DIR / "reliability_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {p}")


if __name__ == "__main__":
    main()