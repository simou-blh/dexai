"""Blind test of both layers on the Tu et al. captures (docs/blind_test_protocol_tu.md).

Order: frozen-file check; refit of the final detector (selection 483c897) with an
exact check against two_layer_final_reference.csv; one scoring run. Nothing is
fitted, tuned or chosen on these captures. The count rule and the volume-only
model are the baselines of report section 5.13, with thresholds from the same
validation windows; --check-only writes them before the download.
Outputs: results/tables/blind_tu_{tunnels,benign,names}.csv (no name, no address).

    python -I scripts/run_isolated.py src.experiments.blind_tu [--check-only]
"""
import gc
import json
import sys

import numpy as np
import pandas as pd

from src.data.download_tu import BLIND
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.evaluation.selective_metrics import confidence
from src.experiments.blind_bubnov import BINS, frozen_ids, known_names
from src.experiments.blind_korving import check_frozen
from src.tunnel import layers as la
from src.tunnel.final import FinalNames, fit_final_b
from src.tunnel.pipeline import FPR_BUDGET, SEEDS, TOOLS, Data
from src.tunnel.windows import KEYS, build_windows, split_name

PROTOCOL = ROOT / "docs" / "blind_test_protocol_tu.md"
BASELINES = OUT_DIR / "blind_tu_baseline_thresholds.csv"
VOLUME = la.WINDOW_FEATURES[3:]
NO_CAP = 10**9


def status(tool):
    return "campus benign" if tool == "benign" else "blind" if tool in BLIND else "seen tool"


def load_windows(files, folder):
    """All eligible windows of every capture and key, and the distinct names per capture."""
    wins, pairs, totals, names, base = [], [], [], [], 0
    for r in files.itertuples():
        d = pd.read_parquet(folder / f"{r.capture}.parquet")
        for key in KEYS:
            w, p, tot = build_windows(d["ts"], d["src"], d["name"], d["qtype"], float(d["ts"].min()), key, NO_CAP, 42)
            w["key"], w["capture"], w["tool"] = key, r.capture, r.tool
            p["window"] += base
            base += len(w)
            wins.append(w)
            pairs.append(p)
            totals.append({"capture": r.capture, "tool": r.tool, "key": key, **tot})
        names.append(pd.DataFrame({"capture": r.capture, "tool": r.tool, "name": d["name"].unique()}))
    names = pd.concat(names, ignore_index=True)
    names["sub"] = [split_name(q)[0] for q in names["name"]]
    return pd.concat(wins, ignore_index=True), pd.concat(pairs, ignore_index=True), pd.DataFrame(totals), names


def window_rows(win, totals, alerts, tag):
    """One row per capture and key; a capture without an eligible window has no alert."""
    n = pd.Series(np.asarray(alerts, dtype=int)).groupby([win["capture"].to_numpy(), win["key"].to_numpy()]).sum()
    t = totals[totals["key"].isin(win["key"].unique())].copy()
    t["alerts"] = [int(n.get((c, k), 0)) for c, k in zip(t["capture"], t["key"])]
    return t.assign(status=t["tool"].map(status), **tag)


def name_rows(names, p, tau, seed):
    """Distinct names flagged at 0.5, per capture and per tool, by length of the subdomain part."""
    rows, n = [], names["sub"].str.len().to_numpy()
    groups = [("capture", c, g) for c, g in names.groupby("capture")] + \
             [("tool", t, g.drop_duplicates("name")) for t, g in names.groupby("tool")]
    for level, label, g in groups:
        i = g.index.to_numpy()
        for part, lo, hi in (("all", 0, 10**6), ("non_empty", 1, 10**6), *BINS):
            j = i[(n[i] >= lo) & (n[i] < hi)]
            rows.append({"seed": seed, "level": level, "group": label, "tool": g["tool"].iloc[0],
                         "status": status(g["tool"].iloc[0]), "names_in": part, "n": len(j),
                         "flagged": int((p[j] >= la.NAME_THRESHOLD).sum()),
                         "review": int((confidence(p[j]) < tau).sum())})
    return rows


def main(check_only):
    bad = check_frozen(frozen_ids(PROTOCOL.read_text(encoding="utf-8")))
    if bad:
        raise SystemExit(f"frozen files changed: {bad}")
    print("frozen-file check passed", flush=True)
    proc = ROOT / load_config()["paths"]["processed_dir"]
    if not check_only:
        if (OUT_DIR / "blind_tu_tunnels.csv").exists():
            raise SystemExit("already scored; the blind test is run once")
        win, pairs, totals, names = load_windows(pd.read_csv(OUT_DIR / "blind_tu_files.csv"), proc / "tu_events")
        seen = names["name"].isin(known_names(proc))
        print("distinct names also in training data, dropped from the per-name result:",
              names[seen].groupby("tool").size().to_dict(), flush=True)
        totals["names_in_training_data"] = totals["capture"].map(names[seen].groupby("capture").size()).fillna(0).astype(int)
        names = names[~seen].reset_index(drop=True)
        ids, subs = pd.factorize(pd.concat([pairs["sub"], names["sub"]], ignore_index=True))
        pair_id, name_id = ids[:len(pairs)], ids[len(pairs):]
        pos, cnt = pairs["window"].to_numpy(), pairs["n_names"].to_numpy(float)
        print(f"{len(win):,} eligible windows, {len(names):,} distinct names", flush=True)
        del pairs
        gc.collect()

    ref = pd.read_csv(OUT_DIR / "two_layer_final_reference.csv", dtype=str).set_index("seed")
    choice = json.loads((OUT_DIR / "two_layer_selection.json").read_text(encoding="utf-8"))["final"]
    data = Data(keys=KEYS)
    out_w, out_n, base_rows = [], [], []
    for seed in SEEDS:
        fn = FinalNames(data, seed, choice)
        got = {k: str(v) for k, v in fn.reference().items() if k != "seed"}
        if check_only is False:
            p = fn.score(list(subs))
            F, _ = la.window_features(win, pos, cnt, p[pair_id])
            out_n += name_rows(names, p[name_id], fn.tau, seed)
        for key in KEYS:
            b, thr, _ = fit_final_b(fn, data, choice, key)
            got[f"alert_threshold_{key}"] = repr(thr)
            feats = {c: fn.s.windows(q)[0][:, 3:] for c, q in fn.triples.items()}
            v = fn.s.fit_b(TOOLS, feats, la.B_CONFIGS[choice["b"]], VOLUME, key=key)
            val = data.benign_mask(seed, "val") & (data.win["key"] == key).to_numpy()
            labs = data.win.loc[val, "lab"]
            t_v = la.alert_threshold(v.predict_proba(fn.s.windows(fn.p)[0][val][:, 3:])[:, 1].astype(float), labs, FPR_BUDGET)
            t_c = la.alert_threshold(data.win.loc[val, "n_unique"], labs, FPR_BUDGET)
            base_rows.append({"seed": seed, "key": key, "volume_only": repr(t_v), "count_rule": repr(t_c)})
            if not check_only:
                m = (win["key"] == key).to_numpy()
                scores = {"two_layer": (b.predict_proba(F[m])[:, 1].astype(float), thr),
                          "volume_only": (v.predict_proba(F[m][:, 3:])[:, 1].astype(float), t_v),
                          "count_rule": (win.loc[m, "n_unique"].to_numpy(float), t_c)}
                for method, (s, t) in scores.items():
                    out_w.append(window_rows(win[m], totals, s >= t, {"seed": seed, "method": method, "threshold": t}))
        diff = {k: (v, ref.loc[str(seed), k]) for k, v in got.items() if v != ref.loc[str(seed), k]}
        if diff:
            raise SystemExit(f"seed {seed}: the final detector is not reproduced: {diff}")
        print(f"seed {seed}: final detector (both layers) reproduced exactly", flush=True)
        del fn
        gc.collect()
    base_rows = pd.DataFrame(base_rows)
    if check_only:
        base_rows.to_csv(BASELINES, index=False)
        return
    if not base_rows.astype(str).equals(pd.read_csv(BASELINES, dtype=str)):
        raise SystemExit("baseline thresholds are not reproduced; stop")
    w = pd.concat(out_w, ignore_index=True)
    w[w["tool"] != "benign"].to_csv(OUT_DIR / "blind_tu_tunnels.csv", index=False)
    w[w["tool"] == "benign"].to_csv(OUT_DIR / "blind_tu_benign.csv", index=False)
    pd.DataFrame(out_n).to_csv(OUT_DIR / "blind_tu_names.csv", index=False)
    print("scored; three raw tables written")


if __name__ == "__main__":
    main("--check-only" in sys.argv[1:])
