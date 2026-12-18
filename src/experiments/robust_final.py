"""Experiment 12b: final test of the encoding-robust detectors.

Reads the choices LOCKED in results/tables/robust_selection.json (written by
robust_validation and committed before this script was first run) and compares
them with the current models. Nothing here is tuned: threshold 0.5, configs as
stored. Five seeds, same CIC split as everywhere.

Tests:
  - cic_test: CIC test split (distinct names);
  - ufu_matched / ufu_no_prefix: UFU-Do53-EXF names cut to 41 characters, with
    and without the constant "dnscat." text, CIC names removed (as in
    cross_dataset_seeds); first and only use of UFU for these models;
  - synthetic_words_plain / synthetic_words_numbered: SYNTHETIC dictionary-word
    names (never used for training or selection), recall only.
Models: current (config.yaml), selected per family, the best monotone and best
unconstrained XGBoost, and an ABLATION adding longest_label (art_longest_label)
to the selected Logistic Regression; the ablation is never a chosen model.

Run from the project root:  python -m src.experiments.robust_final
"""
import gc
import json
import warnings

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.experiments.cross_dataset import PREFIX, VISIBLE, load_ufu_lowmem, visible_view
from src.experiments.encoding_robustness import generate
from src.experiments.robust_validation import SELECTION_FILE
from src.experiments.seed_stability import N_SEEDS, split
from src.robust.features import AUG_ENCODINGS, BigramLM, extra_columns, synthetic_attacks
from src.robust.models import build, feature_columns, name
from src.sessions.features import CI_COLUMNS, name_table

warnings.filterwarnings("ignore", category=FutureWarning)
N_WORDS = 20_000


def models_to_run(sel):
    runs = {f"current|{fam}": c for fam, c in sel["current"].items()}
    runs.update({f"selected|{fam}": c for fam, c in sel["selected"].items()})
    runs["xgboost_monotone_best"] = sel["xgboost_monotone_best"]
    runs["xgboost_unconstrained_best"] = sel["xgboost_unconstrained_best"]
    runs["ablation|logreg+longest_label"] = {**sel["selected"]["logreg"], "longest_label": True}
    return runs


def ufu_name_views(cfg, cic_names):
    """UFU names per view (41 characters, CIC names removed), as in cross_dataset_seeds.

    load_ufu_lowmem gives the same rows as load_ufu with much less memory.
    """
    proc = ROOT / cfg["paths"]["processed_dir"]
    raw, _ = load_ufu_lowmem(proc / "ufu_queries.parquet", cfg["random_seed"])
    raw["label"] = raw["label"].astype(np.int8)
    bare = raw.copy()
    t = bare["label"] == 1
    bare.loc[t, "qname"] = bare.loc[t, "qname"].str.slice(len(PREFIX))
    known = set(pd.Series(cic_names).str.lower())
    views = {}
    for view, d in (("ufu_matched", raw), ("ufu_no_prefix", bare)):
        u = visible_view(d, VISIBLE)[0]
        u = u[~u["qname"].str.lower().isin(known)]
        views[view] = (u["qname"].tolist(), u["label"].to_numpy().astype(int))
        del u
    del raw, bare, known, d
    gc.collect()
    return views


def metrics(y, p):
    d = p >= 0.5
    pos, neg = y == 1, y == 0
    return {"recall": float(d[pos].mean()) if pos.any() else np.nan,
            "fpr": float(d[neg].mean()) if neg.any() else np.nan,
            "roc_auc": float(roc_auc_score(y, p)) if pos.any() and neg.any() else np.nan,
            "n_pos": int(pos.sum()), "n_neg": int(neg.sum())}


def main():
    cfg = load_config()
    proc = ROOT / cfg["paths"]["processed_dir"]
    sel = json.loads((OUT_DIR / SELECTION_FILE).read_text(encoding="utf-8"))
    runs = models_to_run(sel)
    seeds = sel["seeds"]
    cic = pd.read_parquet(proc / "dns_features.parquet", columns=["qname", "label"])
    names, y = cic["qname"].tolist(), cic["label"].to_numpy()
    del cic
    base_cic = name_table(names)[CI_COLUMNS].reset_index(drop=True)
    views = ufu_name_views(cfg, names)
    base_views = {v: name_table(n)[CI_COLUMNS].reset_index(drop=True) for v, (n, _) in views.items()}
    print({v: len(n) for v, (n, _) in views.items()}, flush=True)

    rows = []
    for seed in seeds:
        tr, _, te = split(y, cfg, seed)
        lm = BigramLM().fit([names[i] for i in tr if y[i] == 0])
        X = pd.concat([base_cic, extra_columns(names, lm)], axis=1)
        n_tr = int((y[tr] == 1).sum())
        syn = synthetic_attacks(list(AUG_ENCODINGS), n_tr, seed + 7)
        X_syn = pd.concat([name_table(syn)[CI_COLUMNS].reset_index(drop=True), extra_columns(syn, lm)], axis=1)
        tests = {"cic_test": (X.iloc[te], y[te])}
        for v, (n, yy) in views.items():
            tests[v] = (pd.concat([base_views[v], extra_columns(n, lm)], axis=1), yy)
        for layout in ("plain", "numbered"):
            w = generate("dictionary words", layout, N_WORDS, seed=seed + 900)
            Xw = pd.concat([name_table(w)[CI_COLUMNS].reset_index(drop=True), extra_columns(w, lm)], axis=1)
            tests[f"synthetic_words_{layout}"] = (Xw, np.ones(len(w), int))
        for key, c in runs.items():
            print(f"seed {seed}: {key} = {name(c)}", flush=True)
            cols = feature_columns(c)
            Xtr = pd.concat([X.iloc[tr]] + ([X_syn] if c.get("aug") else []), ignore_index=True)
            ytr = np.r_[y[tr], np.ones(len(X_syn), int)] if c.get("aug") else y[tr]
            m = build(c, seed).fit(Xtr[cols].to_numpy(float), ytr)
            for test, (Xt, yt) in tests.items():
                p = m.predict_proba(Xt[cols].to_numpy(float))[:, 1]
                rows.append({"seed": seed, "model": key, "config": name(c), "test": test,
                             "data": "SYNTHETIC" if test.startswith("synthetic") else "real",
                             **metrics(yt, p)})
            del m, Xtr, ytr
            gc.collect()
        del tests, X, X_syn, lm
        gc.collect()

    res = pd.DataFrame(rows)
    res.to_csv(OUT_DIR / "robust_final_runs.csv", index=False)
    agg = res.groupby(["test", "model", "config", "data"], sort=False)[["recall", "fpr", "roc_auc"]] \
        .agg(["mean", "std"])
    agg.columns = [f"{a}_{b}" for a, b in agg.columns]
    agg = agg.reset_index()
    agg.to_csv(OUT_DIR / "robust_final_summary.csv", index=False)
    pd.set_option("display.width", 260)
    pd.set_option("display.max_colwidth", 100)
    pd.set_option("display.max_rows", 300)
    lines = [f"Final test of the choices locked in {SELECTION_FILE} (created {sel['created_utc']}).",
             f"Seeds {seeds}; threshold 0.5; nothing tuned here. SYNTHETIC rows are generated names.",
             "Ablation rows (longest_label = art_longest_label) are never chosen models.", ""]
    for test, g in agg.groupby("test", sort=False):
        lines += [f"=== {test} ===", g.drop(columns="test").round(4).to_string(index=False), ""]
    lines.append("Caveat: " + sel["caveat"] + ".")
    txt = "\n".join(lines)
    print(txt)
    (OUT_DIR / "robust_final_report.txt").write_text(txt, encoding="utf-8")


if __name__ == "__main__":
    main()
