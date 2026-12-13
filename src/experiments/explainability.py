"""Experiment 5: SHAP explanations and feature-stability analysis.

Features: case-insensitive lexical set. Global importance for all three models;
stability across SYNTHETIC test-time stress and across held-out training
scenarios (XGBoost, retrained); four local explanations; SHAP timing.

Run from the project root:  python -m src.experiments.explainability
"""
import time
import warnings

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy.stats import spearmanr

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.experiments.distribution_shift import BUILDERS, scenarios
from src.experiments.stress_shift import apply_shift, case_insensitive_frame, reference_stats
from src.explainability.shap_analysis import importance_share, shap_values_positive

warnings.filterwarnings("ignore")

N_SHAP = 3000
N_SHAP_RF = 1000
CONDITIONS = [("clean", "none", 0.0), ("noise_0.5", "noise", 0.5),
              ("noise_1.0", "noise", 1.0), ("mimicry_0.2", "mimicry", 0.2),
              ("mimicry_0.3", "mimicry", 0.3)]


def main():
    cfg = load_config()
    seed = cfg["random_seed"]
    proc = ROOT / cfg["paths"]["processed_dir"]
    fig_dir = ROOT / cfg["paths"]["figures_dir"]
    fig_dir.mkdir(parents=True, exist_ok=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(seed)
    lines = []

    def out(s=""):
        print(s)
        lines.append(str(s))

    df = pd.read_parquet(proc / "dns_features.parquet")
    ci = case_insensitive_frame(df)
    feats = list(ci.columns)
    short = [f.replace("ci_", "") for f in feats]
    df = pd.concat([df, ci], axis=1)
    tr = (df["split_id"] == "train").to_numpy()
    te = (df["split_id"] == "test").to_numpy()
    Xtr, ytr = df.loc[tr, feats].to_numpy(float), df.loc[tr, "label"].to_numpy()
    Xte, yte = df.loc[te, feats].to_numpy(float), df.loc[te, "label"].to_numpy()
    names = df.loc[te, "qname"].to_numpy()
    ref = reference_stats(Xtr, ytr)
    sel = rng.choice(len(Xte), size=N_SHAP, replace=False)
    shifted = {n: apply_shift(Xte, yte, k, lv, ref, seed) for n, k, lv in CONDITIONS}

    share, timing, imp_rows, models = {}, [], [], {}
    for mname, build in BUILDERS.items():
        print(f"fitting {mname} + SHAP ...", flush=True)
        model = build(cfg, seed)
        model.fit(Xtr, ytr)
        models[mname] = model
        rows = sel[: (N_SHAP_RF if mname == "random_forest" else N_SHAP)]
        for cname, _, _ in CONDITIONS:
            t0 = time.perf_counter()
            sv = shap_values_positive(model, shifted[cname][rows], mname)
            dt = time.perf_counter() - t0
            share[(mname, cname)] = importance_share(sv)
            imp_rows.append({"group": "test_time", "model": mname, "condition": cname,
                             **dict(zip(feats, share[(mname, cname)]))})
            if cname == "clean":
                timing.append({"model": mname, "n_rows": len(rows),
                               "shap_seconds": round(dt, 3),
                               "shap_s_per_1000_rows": round(dt / len(rows) * 1000, 3)})

    out("SHAP units: log-odds (logreg, xgboost), probability (random_forest). "
        "Test-time shifts are SYNTHETIC.")
    out()
    out("=== GLOBAL IMPORTANCE SHARE (mean |SHAP|, normalised), clean test sample ===")
    g = pd.DataFrame({m: share[(m, "clean")] for m in BUILDERS}, index=short).T
    out(g.round(3).to_string())
    out()

    out("=== STABILITY ACROSS TEST-TIME CONDITIONS (importance share) ===")
    for mname in BUILDERS:
        t = pd.DataFrame({c: share[(mname, c)] for c, _, _ in CONDITIONS}, index=short).T
        t["spearman_vs_clean"] = [round(float(spearmanr(share[(mname, c)],
                                  share[(mname, "clean")])[0]), 3) for c, _, _ in CONDITIONS]
        out(f"[{mname}]")
        out(t.round(3).to_string())
        out()

    out("=== STABILITY ACROSS TRAINING SCENARIOS (xgboost, held-out test sets) ===")
    scen_share = {}
    for name, (trm, tem) in scenarios(df).items():
        d_tr, d_te = df[trm], df[tem]
        m = BUILDERS["xgboost"](cfg, seed)
        m.fit(d_tr[feats].to_numpy(float), d_tr["label"].to_numpy())
        Xs = d_te[feats].to_numpy(float)
        idx = rng.choice(len(Xs), size=min(N_SHAP, len(Xs)), replace=False)
        scen_share[name] = importance_share(shap_values_positive(m, Xs[idx], "xgboost"))
        imp_rows.append({"group": "train_scenario", "model": "xgboost", "condition": name,
                         **dict(zip(feats, scen_share[name]))})
    base = share[("xgboost", "clean")]
    st = pd.DataFrame(scen_share, index=short).T
    st["spearman_vs_clean"] = [round(float(spearmanr(scen_share[k], base)[0]), 3)
                               for k in scen_share]
    out(st.round(3).to_string())
    out()

    out("=== LOCAL EXPLANATIONS (xgboost, mimicry_0.2 stress; features are perturbed, "
        "query name is the original) ===")
    Xs, ys, nm = shifted["mimicry_0.2"][sel], yte[sel], names[sel]
    p = models["xgboost"].predict_proba(Xs)[:, 1]
    picks = {}

    def pick(mask, key, fn):
        i = np.flatnonzero(mask)
        if len(i):
            picks[key] = i[fn(p[i])]

    pick((ys == 1) & (p < 0.5), "missed_attack", np.argmin)
    pick((ys == 1) & (p >= 0.5), "caught_attack", np.argmax)
    pick((ys == 0) & (p < 0.5), "benign_correct", np.argmin)
    pick(np.ones(len(p), bool), "most_uncertain", lambda a: np.argmin(np.abs(a - 0.5)))
    keys = list(picks)
    ii = np.array([picks[k] for k in keys])
    sv_local = shap_values_positive(models["xgboost"], Xs[ii], "xgboost")
    loc = pd.DataFrame(sv_local, columns=short)
    loc.insert(0, "p_malicious", p[ii])
    loc.insert(0, "label", ys[ii])
    loc.insert(0, "qname", [str(q)[:38] for q in nm[ii]])
    loc.insert(0, "case", keys)
    out(loc.round(3).to_string(index=False))
    out()

    out("=== SHAP COMPUTE TIME (clean sample) ===")
    tdf = pd.DataFrame(timing)
    out(tdf.to_string(index=False))

    pd.DataFrame(imp_rows).to_csv(OUT_DIR / "explainability_importance.csv", index=False)
    loc.to_csv(OUT_DIR / "explainability_local.csv", index=False)
    tdf.to_csv(OUT_DIR / "explainability_timing.csv", index=False)

    fig, ax = plt.subplots(figsize=(9, 4))
    w = 0.27
    for k, m in enumerate(BUILDERS):
        ax.bar(np.arange(len(feats)) + (k - 1) * w, share[(m, "clean")], w, label=m)
    ax.set_xticks(range(len(feats)))
    ax.set_xticklabels(short, rotation=25, ha="right")
    ax.set_ylabel("importance share (mean |SHAP|)")
    ax.set_title("Global feature importance, clean test sample")
    ax.legend()
    fig.tight_layout()
    fig.savefig(fig_dir / "shap_global.png", dpi=130)
    plt.close(fig)

    rows_h = {f"test-time: {c}": share[("xgboost", c)] for c, _, _ in CONDITIONS}
    rows_h.update({f"train: {k}": v for k, v in scen_share.items()})
    M = np.array(list(rows_h.values()))
    fig, ax = plt.subplots(figsize=(8, 0.36 * len(rows_h) + 1.6))
    im = ax.imshow(M, aspect="auto", cmap="viridis")
    ax.set_xticks(range(len(feats)))
    ax.set_xticklabels(short, rotation=30, ha="right")
    ax.set_yticks(range(len(rows_h)))
    ax.set_yticklabels(list(rows_h), fontsize=8)
    for i in range(M.shape[0]):
        for j in range(M.shape[1]):
            ax.text(j, i, f"{M[i, j]:.2f}", ha="center", va="center", color="w", fontsize=7)
    fig.colorbar(im, ax=ax, label="importance share")
    ax.set_title("XGBoost feature importance across conditions")
    fig.tight_layout()
    fig.savefig(fig_dir / "shap_stability.png", dpi=130)
    plt.close(fig)

    fig, axes = plt.subplots(2, 2, figsize=(10, 6), sharex=True)
    for ax, k, row in zip(axes.ravel(), keys, sv_local):
        ax.barh(short, row, color=["tab:red" if v > 0 else "tab:blue" for v in row])
        ax.set_title(f"{k} | p={p[picks[k]]:.3f} | label={ys[picks[k]]}", fontsize=9)
    fig.suptitle("Local SHAP (XGBoost, mimicry 0.2; red pushes toward MALICIOUS)")
    fig.tight_layout()
    fig.savefig(fig_dir / "shap_local.png", dpi=130)
    plt.close(fig)

    path = OUT_DIR / "explainability_report.txt"
    path.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {path}")


if __name__ == "__main__":
    main()