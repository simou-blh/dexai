"""Experiment 11: session-level detector next to the per-query detector.

Sessions: all queries of one source in one fixed time window of one capture
(src/sessions/features.py). Source address and timestamp build the key only.

Protocol (5 seeds):
  - CIC is split by CAPTURE FILE: per seed, 8/2/2 attack captures and 4/1/1
    benign captures go to train/validation/test, so no window of a capture is in
    two splits. Validation is reported but not used to fit or tune anything.
  - Session models (LogReg, RF, XGBoost, same builders as the per-query models)
    are fitted on training sessions only. Threshold 0.5.
  - Per-query baseline: the same three models refit, per seed, on the distinct
    names of the training captures (six ci_* features). Its session score is the
    share of the session's queries it flags (p >= 0.5); the session is flagged
    when that share is >= 0.5.
  - Session label: 1 if the session contains at least one exfiltration query.
  - CIC -> UFU-Do53-EXF: nothing is tuned on UFU. Views "matched" (names cut to
    41 characters) and "no_prefix" (the constant "dnscat." text removed first).
  - SYNTHETIC test (offline, no traffic): in the CIC test attack captures, every
    exfiltration name is replaced by a dictionary-word name without a number
    (encoding_robustness.generate, "plain" layout), keeping the timestamps
    ("same timing") or keeping one exfiltration query in ten ("one in ten").
    Only sessions that contain injected names are scored (recall).
  - Feature sets: "headline" (no length, no numeric-first share), "full"
    (ablation) and "relative_own" (rate and distinct-name count as z-scores
    against the same source's previous 30 windows, plus the two entropy
    features). Windows 10, 60 (headline) and 300 seconds.
  - Relative variant (a), own baseline: the first 30 windows of every source
    have no baseline and get no score; every detector is therefore also
    reported on the rows that have one ("[own-baseline rows]"). Expected to
    collapse: CIC attack captures and the UFU tunnel are attack traffic from
    the start, so the baseline is the attack itself.
  - Relative variant (b), peers: z-score against the other sources active in
    the same capture and window (at least 3). UFU only: CIC has a single client,
    so it does not apply there and no model can be trained on it; it is scored
    untrained, flagged at z >= 2 (fixed, not tuned).

Run from the project root (needs dns_events.parquet and data/processed/ufu_events/):
    python -m src.experiments.session_detector
"""
import gc
import warnings

import numpy as np
import pandas as pd
import pyarrow.parquet as pq
from sklearn.metrics import roc_auc_score

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.experiments.distribution_shift import BUILDERS
from src.experiments.encoding_robustness import generate
from src.sessions.features import (BASELINE_WINDOWS, CI_COLUMNS, FEATURE_SETS, HEADLINE_WINDOW,
                                   MIN_PEERS, PEER_SCORES, WINDOWS, add_relative, capture_split,
                                   name_table, sessions, share_flagged, visible)

warnings.filterwarnings("ignore", category=FutureWarning)

N_SEEDS = 5
THRESHOLD = 0.5
PREFIX = "dnscat."
SYNTHETIC = {"synthetic_words_same_timing": 1.0, "synthetic_words_one_in_ten": 0.1}


SUMMARY_COLS = FEATURE_SETS["full"] + ["z_rate_own", "z_unique_own", "z_rate_peer", "z_unique_peer", "n_events"]
PEER_Z = 2.0           # fixed, conventional cut for the untrained peer z-scores (not tuned)
OWN_ROWS = " [own-baseline rows]"


def build_sessions(events, window, info, codes):
    """Session table with the relative (own-baseline and peer) columns added."""
    tab, idx = sessions(events, window, info, codes)
    return add_relative(tab), idx


def metrics(y, score, threshold=THRESHOLD):
    y, s = np.asarray(y), np.asarray(score, dtype=float)
    ok = np.isfinite(s)          # rows without a score (e.g. baseline warm-up) are left out
    y, s = y[ok], s[ok]
    d = s >= threshold
    pos, neg = y == 1, y == 0
    return {"n_pos": int(pos.sum()), "n_neg": int(neg.sum()),
            "recall": float(d[pos].mean()) if pos.any() else np.nan,
            "fpr": float(d[neg].mean()) if neg.any() else np.nan,
            "roc_auc": float(roc_auc_score(y, s)) if pos.any() and neg.any() else np.nan}


def load_cic(proc):
    ev = pd.read_parquet(proc / "dns_events.parquet",
                         columns=["ts", "src_ip", "qname", "rule_label", "session", "folder_kind"])
    ev = ev.rename(columns={"rule_label": "label", "session": "capture"})
    ev["qname"] = visible(ev["qname"]).to_numpy()
    return ev


def per_query_training(codes, labels, train_mask, info):
    """Distinct names of the training captures; names seen under both labels dropped."""
    d = pd.DataFrame({"c": codes[train_mask], "y": labels[train_mask]}).drop_duplicates()
    amb = d.groupby("c")["y"].transform("nunique") > 1
    d = d[~amb]
    return info[CI_COLUMNS].to_numpy()[d["c"].to_numpy()], d["y"].to_numpy()


def score_session_table(tab, idx, n, flags_by_key, sess_models):
    """Add one score column per per-query model and per session model."""
    cols = {}
    for key, flags in flags_by_key.items():
        cols[f"perq|{key}"] = share_flagged(idx, flags, n)
    for key, (model, feats) in sess_models.items():
        X = tab[feats].to_numpy(float)
        ok = np.isfinite(X).all(axis=1)
        sc = np.full(len(tab), np.nan)
        if ok.any():
            sc[ok] = model.predict_proba(X[ok])[:, 1]
        cols[f"sess|{key}"] = sc
    return pd.concat([tab.reset_index(drop=True), pd.DataFrame(cols)], axis=1)


def slim(scored):
    """Keep only the columns used after scoring (memory: UFU tables are kept for all
    captures until the end). Values are unchanged; label is stored as int8."""
    keep = ["label", "z_rate_own"] + PEER_SCORES + SUMMARY_COLS
    keep += [c for c in scored.columns if c.startswith(("perq|", "sess|"))]
    out = scored[list(dict.fromkeys(keep))].copy()
    out["label"] = out["label"].astype(np.int8)
    return out


def collect(rows, tab, test, data, seed, window, keys):
    """Metrics for every score column of one session table, on all rows and on the rows
    where the own-baseline features exist (same rows for every detector)."""
    collect_rows(rows, tab, test, data, seed, window, keys)
    if "z_rate_own" in tab:
        warm = tab[np.isfinite(tab["z_rate_own"].to_numpy(float))]
        collect_rows(rows, warm, test + OWN_ROWS, data, seed, window, keys)


def collect_rows(rows, tab, test, data, seed, window, keys):
    y = tab["label"].to_numpy()
    for k in keys:
        det, rest = k.split("|", 1)
        parts = rest.split("|")
        if det == "perq":
            s, fs, mname = int(parts[0]), "-", parts[1]
        else:
            s, fs, mname = int(parts[0]), parts[1], parts[2]
        if s != seed:
            continue
        rows.append({"data": data, "test": test, "window": window, "seed": seed,
                     "detector": "per_query_share" if det == "perq" else "session",
                     "feature_set": fs, "model": mname, **metrics(y, tab[k].to_numpy())})


def main(cic_only=False):
    """cic_only=True skips UFU and writes to *_cic_only files (quick check)."""
    cfg = load_config()
    proc = ROOT / cfg["paths"]["processed_dir"]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    tag = "_cic_only" if cic_only else ""
    seeds = list(range(cfg["random_seed"], cfg["random_seed"] + N_SEEDS))
    lines = []

    def out(s=""):
        print(s, flush=True)
        lines.append(str(s))

    # ---------------- CIC ----------------
    ev = load_cic(proc)
    codes, names = pd.factorize(ev["qname"])
    print(f"CIC: {len(ev):,} events, {len(names):,} distinct visible names", flush=True)
    info = name_table(names)
    kinds = ev.groupby("capture")["folder_kind"].first()
    attack_caps, benign_caps = list(kinds[kinds == "Attacks"].index), list(kinds[kinds == "Benign"].index)
    cic_tabs = {w: build_sessions(ev, w, info, codes) for w in WINDOWS}
    labels = ev["label"].to_numpy()

    rows, models_by_seed, feat_summ = [], {}, []
    for seed in seeds:
        sp = capture_split(attack_caps, benign_caps, seed)
        part_ev = ev["capture"].map(sp).to_numpy()
        Xq, yq = per_query_training(codes, labels, part_ev == "train", info)
        perq, flags = {}, {}
        for mname, build in BUILDERS.items():
            print(f"seed {seed}: per-query {mname} on {len(yq):,} training names", flush=True)
            m = build(cfg, seed).fit(Xq, yq)
            perq[mname] = m
            flags[f"{seed}|{mname}"] = m.predict_proba(info[CI_COLUMNS].to_numpy())[:, 1][codes] >= 0.5
        sess_models = {}
        for w in WINDOWS:
            tab, idx = cic_tabs[w]
            part = tab["capture"].map(sp).to_numpy()
            for fs, feats in FEATURE_SETS.items():
                tr = (part == "train") & np.isfinite(tab[feats].to_numpy(float)).all(axis=1)
                for mname, build in BUILDERS.items():
                    m = build(cfg, seed).fit(tab.loc[tr, feats].to_numpy(float),
                                             tab.loc[tr, "label"].to_numpy())
                    sess_models[(w, f"{seed}|{fs}|{mname}")] = (m, feats)
            here = {k: v for (ww, k), v in sess_models.items() if ww == w}
            scored = score_session_table(tab, idx, len(tab), flags, here)
            keys = [c for c in scored.columns if c.startswith(("perq|", "sess|"))]
            for name, mask in (("cic_test", part == "test"), ("cic_val", part == "val")):
                collect(rows, scored[mask], name, "real", seed, w, keys)
            if seed == seeds[0] and w == HEADLINE_WINDOW:
                g = tab.groupby("label")
                feat_summ.append(g[SUMMARY_COLS].mean().assign(own_baseline_share=g["z_rate_own"].apply(lambda s: s.notna().mean()),
                    dataset="CIC", sessions=g.size()).reset_index())

        # ---- SYNTHETIC dictionary-word sessions (CIC test attack captures) ----
        test_attack = [c for c in attack_caps if sp[c] == "test"]
        base = ev[ev["capture"].isin(test_attack)].reset_index(drop=True)
        for variant, keep in SYNTHETIC.items():
            rng = np.random.default_rng(seed)
            sub = base[(base["label"] == 0) | (rng.random(len(base)) < keep)].copy()
            pos = sub["label"].to_numpy() == 1
            sub.loc[pos, "qname"] = generate("dictionary words", "plain", int(pos.sum()), seed=seed)
            sc, sn = pd.factorize(sub["qname"])
            sinfo = name_table(sn)
            sflags = {f"{seed}|{k}": m.predict_proba(sinfo[CI_COLUMNS].to_numpy())[:, 1][sc] >= 0.5
                      for k, m in perq.items()}
            for w in WINDOWS:
                tab, idx = build_sessions(sub, w, sinfo, sc)
                here = {k: v for (ww, k), v in sess_models.items() if ww == w}
                scored = score_session_table(tab, idx, len(tab), sflags, here)
                scored = scored[scored["label"] == 1]
                if seed == seeds[0] and w == HEADLINE_WINDOW:
                    g = scored.groupby("label")
                    feat_summ.append(g[SUMMARY_COLS].mean().assign(own_baseline_share=g["z_rate_own"].apply(lambda s: s.notna().mean()),
                        dataset=f"{variant} (test captures, seed {seed})",
                        sessions=g.size()).reset_index())
                keys = [c for c in scored.columns if c.startswith(("perq|", "sess|"))]
                collect(rows, scored, variant, "SYNTHETIC", seed, w, keys)
        models_by_seed[seed] = (perq, sess_models)

    # ---------------- UFU (one capture at a time) ----------------
    ufu_dir = proc / "ufu_events"
    files = [] if cic_only else sorted(ufu_dir.glob("*.parquet"))
    if not files and not cic_only:
        raise SystemExit(f"no UFU event files in {ufu_dir}: run python -m src.data.build_ufu_events")
    ufu_tabs = {} if cic_only else {(v, w): [] for v in ("matched", "no_prefix") for w in WINDOWS}
    for f in files:
        t = pq.read_table(f, columns=["ts", "src_ip", "qname", "label"],
                          read_dictionary=["qname", "src_ip"]).to_pandas()
        t["capture"] = f.stem
        exfil_capture = "exfil" in f.stem.lower()
        cat = t["qname"].cat
        full = pd.Series(cat.categories.astype(str))
        print(f"UFU {f.stem}: {len(t):,} events, {len(full):,} distinct names", flush=True)
        for view in ("matched", "no_prefix"):
            nm = full
            if view == "no_prefix" and exfil_capture:
                tunnel = nm.str.lower().str.startswith(PREFIX)
                nm = nm.where(~tunnel, nm.str.slice(len(PREFIX)))
            vcodes, vnames = pd.factorize(visible(nm))
            ecodes = vcodes[cat.codes.to_numpy()]
            vinfo = name_table(vnames)
            Xv = vinfo[CI_COLUMNS].to_numpy()
            vflags = {}
            for seed, (perq, _) in models_by_seed.items():
                for k, m in perq.items():
                    vflags[f"{seed}|{k}"] = m.predict_proba(Xv)[:, 1][ecodes] >= 0.5
            for w in WINDOWS:
                tab, idx = build_sessions(t, w, vinfo, ecodes)
                here = {k: v for _, (_, sm) in models_by_seed.items()
                        for (ww, k), v in sm.items() if ww == w}
                ufu_tabs[(view, w)].append(slim(score_session_table(tab, idx, len(tab), vflags, here)))
                del tab, idx
            del vflags, vinfo, Xv
        del t
        gc.collect()

    for (view, w), parts in ufu_tabs.items():
        tab = pd.concat(parts, ignore_index=True)
        keys = [c for c in tab.columns if c.startswith(("perq|", "sess|"))]
        for seed in seeds:
            collect(rows, tab, f"ufu_{view}", "real", seed, w, keys)
        # Variant (b): untrained peer z-scores (no CIC model possible: one client there).
        for col in PEER_SCORES:
            s = tab[col].to_numpy(float)
            m = metrics(tab["label"].to_numpy(), s, threshold=PEER_Z)
            rows.append({"data": "real", "test": f"ufu_{view}", "window": w, "seed": -1,
                         "detector": "peer_zscore_untrained", "feature_set": f"z >= {PEER_Z}",
                         "model": col, **m, "scored_share": float(np.isfinite(s).mean())})
        if w == HEADLINE_WINDOW:
            g = tab.groupby("label")
            feat_summ.append(g[SUMMARY_COLS].mean().assign(own_baseline_share=g["z_rate_own"].apply(lambda s: s.notna().mean()),
                dataset=f"UFU {view}", sessions=g.size()).reset_index())

    # ---------------- outputs ----------------
    res = pd.DataFrame(rows)
    res.to_csv(OUT_DIR / f"session_detection_runs{tag}.csv", index=False)
    keys = ["data", "test", "window", "detector", "feature_set", "model"]
    agg = res.groupby(keys, sort=False)[["recall", "fpr", "roc_auc", "n_pos", "n_neg"]].agg(["mean", "std"])
    agg.columns = [f"{a}_{b}" for a, b in agg.columns]
    agg = agg.reset_index()
    agg.to_csv(OUT_DIR / f"session_detection_summary{tag}.csv", index=False)
    fsum = pd.concat(feat_summ, ignore_index=True)
    fsum.to_csv(OUT_DIR / f"session_features_summary{tag}.csv", index=False)

    pd.set_option("display.width", 250)
    pd.set_option("display.max_rows", 500)
    show = ["recall_mean", "recall_std", "fpr_mean", "fpr_std", "roc_auc_mean", "n_pos_mean", "n_neg_mean"]
    out("Session-level vs per-query detection. Sessions = (capture, source, window).")
    out(f"Seeds {seeds}; CIC split by capture file (8/2/2 attack, 4/1/1 benign). Threshold {THRESHOLD}.")
    out("Rows marked SYNTHETIC use injected dictionary-word names (offline; not real traffic).")
    out("Per-query detector: session score = share of queries flagged (p >= 0.5).")
    out()
    for w in WINDOWS:
        sel = agg[agg["window"] == w]
        out(f"=== WINDOW {w} s{' (headline)' if w == HEADLINE_WINDOW else ''} ===")
        out(sel[keys[:2] + keys[3:] + show].round(4).to_string(index=False))
        out()
    out(f"=== MEAN SESSION FEATURES (window {HEADLINE_WINDOW} s; CIC: all captures) ===")
    out(fsum.round(3).to_string(index=False))
    out()
    out("SYNTHETIC rows are generated names injected into real CIC timestamps; they are not traffic.")
    p = OUT_DIR / f"session_report{tag}.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    print(f"Saved: {p}")


if __name__ == "__main__":
    import sys
    main(cic_only="--cic-only" in sys.argv)
