"""Blind test on Korving-F (iodine, dns2tcp; dnscat2 = not blind).

Follows docs/blind_test_protocol.md. Models are the frozen ones of
robust_final (configs from robust_selection.json and config.yaml, seeds 42-46,
threshold 0.5), refit on CIC exactly as there. Nothing is fitted, tuned or
chosen on Korving data: every .fit call is in fit_seed (CIC only) or in
conformal.run_seed (CIC only).

Steps inside main():
  1. frozen-file check (git blob ids of commit 671a55b); stop on any difference;
  2. reproducibility gate: CIC-test metrics of every seed and model must equal
     results/tables/robust_final_runs.csv (|difference| < 1e-9); stop otherwise.
     With --cic-only the script ends here;
  3. scoring of data/processed/korving_names.parquet, views V1 (cut to 41
     characters) and V2 (base domain removed, then cut), names already in CIC
     removed, at most 100,000 names per scenario (seed 42), duplicates after
     the cut dropped per scenario and view;
  4. secondary: policies A/B/C of the current models (conformal.run_seed), at
     most 200,000 names per (view, tool, encoding), seed 42.
Outputs: results/tables/blind_korving_gate.csv, blind_korving_runs.csv,
blind_korving_summary.csv, blind_korving_policies.csv, blind_korving_report.txt.

Run from the project root:  python -m src.experiments.blind_korving [--cic-only]
"""
import argparse
import gc
import json
import subprocess
import warnings

import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.experiments.robust_final import metrics, models_to_run
from src.experiments.robust_validation import SELECTION_FILE
from src.experiments.seed_stability import split, threshold_grid
from src.robust.features import AUG_ENCODINGS, BigramLM, extra_columns, synthetic_attacks
from src.robust.models import build, feature_columns, name
from src.sessions.features import CI_COLUMNS, name_table

warnings.filterwarnings("ignore", category=FutureWarning)

FROZEN_COMMIT = "671a55b"
FROZEN = {   # git blob ids at 671a55b (docs/blind_test_protocol.md, section 3)
    "config.yaml": "f46279e288cf44696b8c05537ee321135cc0e160",
    "results/tables/robust_selection.json": "c764c4fdea7db4524b9783f1a0407ee18269d04b",
    "results/tables/robust_final_summary.csv": "68b67012b98bb526f0c127059435b637d197c582",
    "src/robust/features.py": "c8a62342f6b739fa1ede9625cae00e9d4e9e32e4",
    "src/robust/models.py": "4decfdcb202acc080617352702ae3e71d1459d82",
    "src/experiments/robust_final.py": "ccb64eca3abbbdc576824c90979ce3d151b61557",
    "src/sessions/features.py": "58c80b1f1b21625ec527613676533f0646c7132a",
}
VISIBLE = 41
MAX_PER_SCENARIO = 100_000
MAX_PER_POLICY_CELL = 200_000
SAMPLE_SEED = 42
GATE_TOL = 1e-9
BLIND_TOOLS = ("iodine", "dns2tcp")
NAMES_FILE = "korving_names.parquet"


def blob_id(path):
    out = subprocess.run(["git", "hash-object", str(path)], cwd=ROOT, capture_output=True,
                         text=True, check=True)
    return out.stdout.strip()


def check_frozen(frozen=FROZEN, hasher=blob_id):
    """List of (path, expected, found) that differ from the frozen state."""
    bad = []
    for path, want in frozen.items():
        got = hasher(ROOT / path)
        if got != want:
            bad.append((path, want, got))
    return bad


def fit_seed(names, y, base_cic, cfg, seed, runs):
    """Fit every frozen config for one seed on CIC, exactly as robust_final.main.

    Returns (bigram model, {key: fitted model}, CIC-test metric rows).
    Only CIC names and SYNTHETIC hex/base32 names reach .fit.
    """
    tr, _, te = split(y, cfg, seed)
    lm = BigramLM().fit([names[i] for i in tr if y[i] == 0])
    X = pd.concat([base_cic, extra_columns(names, lm)], axis=1)
    n_tr = int((y[tr] == 1).sum())
    syn = synthetic_attacks(list(AUG_ENCODINGS), n_tr, seed + 7)
    X_syn = pd.concat([name_table(syn)[CI_COLUMNS].reset_index(drop=True), extra_columns(syn, lm)], axis=1)
    models, rows = {}, []
    for key, c in runs.items():
        cols = feature_columns(c)
        Xtr = pd.concat([X.iloc[tr]] + ([X_syn] if c.get("aug") else []), ignore_index=True)
        ytr = np.r_[y[tr], np.ones(len(X_syn), int)] if c.get("aug") else y[tr]
        m = build(c, seed).fit(Xtr[cols].to_numpy(float), ytr)
        models[key] = (m, cols)
        p = m.predict_proba(X.iloc[te][cols].to_numpy(float))[:, 1]
        rows.append({"seed": seed, "model": key, "config": name(c), "test": "cic_test",
                     **metrics(y[te], p)})
        del Xtr, ytr
    return lm, models, rows


def gate(rows, reference):
    """Compare CIC-test rows with robust_final_runs.csv; returns the merged table."""
    ref = reference[reference["test"] == "cic_test"]
    got = pd.DataFrame(rows)
    m = got.merge(ref, on=["seed", "model", "test"], suffixes=("", "_ref"), how="left")
    for k in ("recall", "fpr", "roc_auc"):
        m[f"{k}_diff"] = (m[k] - m[f"{k}_ref"]).abs()
    m["ok"] = (m[[f"{k}_diff" for k in ("recall", "fpr", "roc_auc")]] < GATE_TOL).all(axis=1)
    return m


def strip_domain(name, domain="example.attack"):
    low = name.lower().rstrip(".")
    if low == domain:
        return ""
    if low.endswith("." + domain):
        return name.rstrip(".")[: -(len(domain) + 1)]
    return name


def views_of(names, known, n=VISIBLE):
    """V1 and V2 of one scenario's names: cut, drop empty, drop CIC names, dedupe."""
    out = {}
    for view, f in (("V1_matched", lambda q: q), ("V2_no_domain", strip_domain)):
        cut = pd.Series([f(q)[:n] for q in names], dtype="object")
        cut = cut[cut.str.len() > 0]
        removed = int(cut.str.lower().isin(known).sum())
        cut = cut[~cut.str.lower().isin(known)].drop_duplicates()
        out[view] = (cut.tolist(), removed)
    return out


def cap(names, k, seed=SAMPLE_SEED):
    names = sorted(names)
    if len(names) <= k:
        return names
    return pd.Series(names).sample(k, random_state=seed).tolist()


def score_scenarios(kor, known, fitted):
    """Scenario-level detection counts for every seed, model and view."""
    rows, counts = [], []
    meta_cols = ["group", "tool", "encoding", "record_type", "compression", "server"]
    for i, (sc, g) in enumerate(kor.groupby("scenario", sort=True), 1):
        meta = g.iloc[0][meta_cols].to_dict()
        full = cap(g["qname"].tolist(), MAX_PER_SCENARIO)
        for view, (names, removed) in views_of(full, known).items():
            counts.append({"scenario": sc, **meta, "view": view, "distinct_names": g["qname"].nunique(),
                           "sampled": len(full), "scored": len(names), "removed_as_cic": removed})
            if not names:
                continue
            base = name_table(names)[CI_COLUMNS].reset_index(drop=True)
            for seed, (lm, models) in fitted.items():
                X = pd.concat([base, extra_columns(names, lm)], axis=1)
                for key, (m, cols) in models.items():
                    p = m.predict_proba(X[cols].to_numpy(float))[:, 1]
                    rows.append({"seed": seed, "model": key, "view": view, "scenario": sc, **meta,
                                 "n": len(names), "detected": int((p >= 0.5).sum())})
                del X
            del base
        if i % 10 == 0:
            print(f"scored {i} scenarios", flush=True)
            gc.collect()
    return pd.DataFrame(rows), pd.DataFrame(counts)


def summarise(runs, by):
    """Pooled recall per seed, then mean and std over seeds."""
    keys = ["view", *by, "model"]
    per_seed = runs.groupby(keys + ["seed"], sort=False)[["n", "detected"]].sum().reset_index()
    per_seed["recall"] = per_seed["detected"] / per_seed["n"]
    agg = per_seed.groupby(keys, sort=False).agg(recall_mean=("recall", "mean"),
                                                 recall_std=("recall", "std"), n=("n", "first"))
    return agg.reset_index()


def policy_views(kor, known):
    """Feature matrices for the secondary policy analysis (current models only)."""
    from src.experiments.stress_shift import case_insensitive_frame
    out = {}
    for (tool, enc), g in kor.groupby(["tool", "encoding"], sort=True):
        per_view = {"V1_matched": [], "V2_no_domain": []}
        for _, s in g.groupby("scenario", sort=True):
            for view, (names, _) in views_of(cap(s["qname"].tolist(), MAX_PER_SCENARIO), known).items():
                per_view[view] += names
        for view, names in per_view.items():
            names = cap(names, MAX_PER_POLICY_CELL)
            if names:
                X = case_insensitive_frame(pd.DataFrame({"qname": names})).to_numpy(float)
                out[f"korving|{view}|{tool}|{enc}"] = (X, np.ones(len(names), int))
    return out


def main(cic_only=False):
    cfg = load_config()
    proc = ROOT / cfg["paths"]["processed_dir"]
    bad = check_frozen()
    if bad:
        raise SystemExit(f"frozen files changed since {FROZEN_COMMIT}: {bad}")
    print("frozen-file check passed", flush=True)

    sel = json.loads((OUT_DIR / SELECTION_FILE).read_text(encoding="utf-8"))
    runs_cfg = models_to_run(sel)
    cic = pd.read_parquet(proc / "dns_features.parquet", columns=["qname", "label"])
    names, y = cic["qname"].tolist(), cic["label"].to_numpy()
    base_cic = name_table(names)[CI_COLUMNS].reset_index(drop=True)

    fitted, gate_rows = {}, []
    for seed in sel["seeds"]:
        print(f"seed {seed}: fitting {len(runs_cfg)} frozen configs on CIC", flush=True)
        lm, models, rows = fit_seed(names, y, base_cic, cfg, seed, runs_cfg)
        fitted[seed] = (lm, models)
        gate_rows += rows
        gc.collect()
    g = gate(gate_rows, pd.read_csv(OUT_DIR / "robust_final_runs.csv"))
    g.to_csv(OUT_DIR / "blind_korving_gate.csv", index=False)
    if not g["ok"].all():
        print(g[~g["ok"]].to_string(index=False))
        raise SystemExit("reproducibility gate FAILED: models are not the frozen ones; stop")
    print(f"reproducibility gate passed: {len(g)} CIC-test rows equal robust_final_runs.csv", flush=True)
    if cic_only:
        return

    kor = pd.read_parquet(proc / NAMES_FILE)
    known = set(pd.Series(names).str.lower())
    del base_cic
    runs, counts = score_scenarios(kor, known, fitted)
    runs.to_csv(OUT_DIR / "blind_korving_runs.csv", index=False)
    counts.to_csv(OUT_DIR / "blind_korving_view_counts.csv", index=False)
    summ = []
    for level, by in (("tool_encoding", ["tool", "encoding"]),
                      ("tool_encoding_server", ["tool", "encoding", "server"]),
                      ("tool_encoding_record", ["tool", "encoding", "record_type", "compression"])):
        s = summarise(runs, by)
        s.insert(0, "level", level)
        summ.append(s)
    summ = pd.concat(summ, ignore_index=True)
    summ["blind"] = np.where(summ["tool"].isin(BLIND_TOOLS), "BLIND", "NOT BLIND (same tool as UFU)")
    summ["ablation"] = summ["model"].str.startswith("ablation")
    summ.to_csv(OUT_DIR / "blind_korving_summary.csv", index=False)
    del fitted
    gc.collect()

    # ---- secondary: policies A/B/C of the current models, fitted on CIC only ----
    from src.experiments.conformal import run_seed
    from src.experiments.stress_shift import case_insensitive_frame
    pviews = policy_views(kor, known)
    Xc = case_insensitive_frame(pd.read_parquet(proc / "dns_features.parquet")).to_numpy(float)
    taus = threshold_grid(cfg)
    prow = []
    for seed in sel["seeds"]:
        prow += [r for r in run_seed(Xc, y, pviews, cfg, seed, taus) if "korving|" in r["test"]]
    pol = pd.DataFrame(prow)
    pol["test"] = pol["test"].str.replace("ufu_korving|", "", regex=False)
    pol[["view", "tool", "encoding"]] = pol["test"].str.split("|", expand=True)
    pol.to_csv(OUT_DIR / "blind_korving_policies.csv", index=False)

    # ---- report (numbers only; interpretation is written after the commit) ----
    pd.set_option("display.width", 260)
    pd.set_option("display.max_rows", 2000)
    pd.set_option("display.max_colwidth", 60)
    lines = ["Blind test on Korving-F (docs/blind_test_protocol.md). Frozen models of robust_final, "
             f"seeds {sel['seeds']}, threshold 0.5, nothing fitted on Korving.",
             "iodine and dns2tcp: BLIND. dnscat2: NOT BLIND (same tool as UFU). "
             "Ablation rows (longest_label) are never chosen models.",
             f"Reproducibility gate: {len(g)} CIC-test rows equal robust_final_runs.csv.", ""]
    t = summ[summ["level"] == "tool_encoding"].copy()
    for view in ("V1_matched", "V2_no_domain"):
        piv = t[t["view"] == view].pivot_table(index=["tool", "encoding", "n"], columns="model",
                                               values="recall_mean", sort=False)
        lines += [f"=== recall per tool and encoding, {view} (mean of 5 seeds) ===",
                  piv.round(4).to_string(), ""]
    pa = pol.groupby(["view", "tool", "encoding", "model", "policy"], sort=False)[
        ["missed_attack", "review_attack", "coverage"]].mean().reset_index()
    lines += ["=== secondary: current models, policies fitted on CIC (missed / REVIEW share of tunnel names) ===",
              pa[pa["policy"].isin(["A", "B", "C"])].round(4).to_string(index=False), ""]
    lines.append("No FPR is estimated on Korving-F (no benign traffic). Reference FPRs: robust_final_summary.csv.")
    txt = "\n".join(lines)
    print(txt)
    (OUT_DIR / "blind_korving_report.txt").write_text(txt, encoding="utf-8")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--cic-only", action="store_true", help="frozen check and CIC gate only")
    main(ap.parse_args().cic_only)
