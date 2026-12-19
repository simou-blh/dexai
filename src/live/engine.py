"""Scoring with the frozen detectors v3 and v6. Nothing is fitted on the traffic, tuned or chosen here.

Decision of a 60-second window (v3): MALICIOUS when at least 3 of the 5 seeds alert,
REVIEW when 1 or 2 do. Decision of a domain and hour (v6): MALICIOUS when the rule
alerts, REVIEW when the count is over the limit but has not lasted long enough.
Everything else is BENIGN. The source groups the queries and is never a feature.
"Confidence" is the margin of the rule, not a probability: v3, the share of seeds that
agree; v6, the share of the needed or possible hours over the limit, or the distance
to the limit for a BENIGN hour.

The first run rebuilds v3 and v6, checks both against their frozen references and keeps
a copy in data/processed/live/ (git-ignored):  python -m src.live.engine
"""
import gc
import json

import joblib
import numpy as np
import pandas as pd

from src.data.build_v6_tables import benign_units
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.experiments.blind_korving import blob_id
from src.explainability.shap_analysis import shap_values_positive
from src.response.attribution import ALERT, REVIEW, votes_to_decision
from src.tunnel import layers as la
from src.tunnel.windows import MIN_QUERIES, WINDOW, build_windows, split_name
from src.v3.core import SMOOTH, Corpus
from src.v3.pipeline import SEEDS, VOLUME_FEATURES, volume_features
from src.v4.longwin import HOUR, registered_domain
from src.v5.core import baseline_hours
from src.v6 import core

BENIGN = "BENIGN"
COLUMNS = ["detector", "host", "domain", "start", "end", "decision", "confidence", "queries", "names", "votes", "name_percentile",
           "volume_percentile", "count", "limit", "high_hours", "info_bytes"]
FROZEN = ("results/tables/v3_final_reference.csv", "results/tables/v3_selection.json", "results/tables/v6_final_reference.json",
          "src/v3/final.py", "src/v3/pipeline.py", "src/v3/core.py", "src/v6/core.py", "src/tunnel/layers.py")
NO_SHAP = (pd.DataFrame(), pd.DataFrame())


def store():
    return ROOT / load_config()["paths"]["processed_dir"] / "live" / "detectors.joblib"


def build():
    """Both final detectors, each reproduced exactly or the program stops."""
    from src.v3.final import FinalV3
    from src.v3.pipeline import Data
    from src.v6.final import FinalV6
    six = FinalV6()
    six.check()
    ref = pd.read_csv(OUT_DIR / "v3_final_reference.csv", dtype=str).set_index("seed")
    choice = json.loads((OUT_DIR / "v3_selection.json").read_text(encoding="utf-8"))["final"]
    data, seeds = Data(), []
    for seed in SEEDS:
        m = FinalV3(data, seed, choice)
        if any(str(v) != ref.loc[str(seed), k] for k, v in m.reference().items() if k != "seed"):
            raise SystemExit(f"seed {seed}: the final detector v3 is not reproduced; stop")
        m.parts = {}                                             # reference windows: only needed for the check above
        seeds.append(m)
        print(f"seed {seed}: detector v3 reproduced exactly", flush=True)
        gc.collect()
    return {"v3": seeds, "rule": six.rule, "whitelist": six.whitelist}


def ready():
    return store().exists()


def detectors():
    """The stored copy, or a new one when it is missing or a frozen file differs."""
    ids = {f: blob_id(ROOT / f) for f in FROZEN}
    if ready():
        d = joblib.load(store())
        if d["frozen"] == ids:
            return d
    d = {**build(), "frozen": ids}
    store().parent.mkdir(exist_ok=True)
    joblib.dump(d, store(), compress=3)
    return d


def window_keys(ev, t0):
    """Source, registered domain and start of every window of build_windows, in its order."""
    code, uniq = pd.factorize(ev["name"].to_numpy(object))
    suffix = pd.factorize(np.array([split_name(q)[1] for q in uniq], dtype=object))[0][code]
    domain = np.array([registered_domain(q)[1] for q in uniq], dtype=object)[code]
    src, hosts = pd.factorize(ev["src"])
    k = pd.DataFrame({"src": src, "sfx": suffix, "w": np.floor((ev["ts"].to_numpy() - t0) / WINDOW).astype(int)})
    k["g"], k["domain"] = k.groupby(["src", "sfx", "w"], sort=True).ngroup(), domain
    k = k[k.groupby("g")["g"].transform("size") >= MIN_QUERIES]
    top = k.groupby(["g", "domain"]).size().reset_index(name="n").sort_values(["g", "n", "domain"], ascending=[True, False, True]).drop_duplicates("g")
    first = k.drop_duplicates("g").set_index("g").loc[top["g"]]
    return pd.DataFrame({"host": hosts[first["src"].to_numpy()], "domain": top["domain"].to_numpy(), "start": first["w"].to_numpy() * WINDOW / HOUR,
                         "n": k.groupby("g").size().loc[top["g"]].to_numpy()})


def shap_of(model, subs, static, pairs, win, hit):
    """SHAP of both layers for the windows `hit` (sorted); names are averaged by their weight in the window."""
    p = pairs[np.isin(pairs["window"], hit)]
    ids, at_row = np.unique(p["sub_id"], return_inverse=True)
    X = np.hstack([static[ids], model.lm.features(Corpus([subs[i] for i in ids]))]).astype(np.float32)[:, model.cols]
    s, w, row = shap_values_positive(model.model, X, "logreg")[at_row], p["n_names"].to_numpy(float), np.searchsorted(hit, p["window"])
    total = np.bincount(row, weights=w, minlength=len(hit))
    names = pd.DataFrame({f: np.bincount(row, weights=w * s[:, i], minlength=len(hit)) / total for i, f in enumerate(model.features)}, index=hit)
    volume = shap_values_positive(model.volume["suffix"], volume_features(win.loc[hit]), "logreg")
    return names, pd.DataFrame(volume, columns=VOLUME_FEATURES, index=hit)


def run_v3(ev, t0, models):
    """One row per window with 5 queries; SHAP of the windows that at least one seed flags."""
    keys = window_keys(ev, t0)
    if keys.empty:
        return pd.DataFrame(columns=COLUMNS), NO_SHAP
    win, pairs, _ = build_windows(ev["ts"], ev["src"], ev["name"], np.zeros(len(ev)), t0, "suffix", 10**9, 42)
    if not np.array_equal(keys["n"].to_numpy(), win["n_queries"].to_numpy()):
        raise RuntimeError("windows and keys do not match")
    pairs["sub_id"], subs = pd.factorize(pairs["sub"])
    subs = [str(s) for s in subs]
    static, count, F = la.static_features(subs), win["n_unique"].to_numpy(float), volume_features(win)
    votes, pct, parts = np.zeros(len(win), int), np.zeros((len(win), 2)), []
    for m in models:
        layer = np.bincount(pairs["window"], weights=pairs["n_names"] * m.score_names(subs, static)[pairs["sub_id"]], minlength=len(win)) / (count + SMOOTH)
        hit = np.flatnonzero(m.alerts("suffix", layer, F, count)["and"])
        votes[hit] += 1
        cal = m.cal["suffix"]
        pct += np.column_stack([cal.name(layer), cal.volume(m.volume["suffix"].predict_proba(F)[:, 1])]) / len(models)
        if len(hit):
            parts.append(shap_of(m, subs, static, pairs, win, hit))
    shap = tuple(pd.concat([p[i] for p in parts]).groupby(level=0).mean().fillna(0.0) for i in range(2)) if parts else NO_SHAP
    decision = votes_to_decision(votes, len(models))
    agree = np.where(decision == BENIGN, len(models) - votes, votes) / len(models)
    rows = keys.assign(detector="v3", end=keys["start"] + WINDOW / HOUR, decision=decision, confidence=agree, queries=win["n_queries"], names=count,
                       votes=votes, name_percentile=pct[:, 0], volume_percentile=pct[:, 1])
    return rows.reindex(columns=COLUMNS), shap


def run_v6(u, level, rule, whitelist, hosts):
    """One row per unit."""
    pair, stat = u.groupby(["src", "name"]).ngroup().to_numpy(), rule["stats"][0]
    white = u["name"].isin(whitelist).to_numpy()
    high = core.high(u, level, rule) & ~white
    alert = core.alerts(u, pair, level, rule, whitelist)
    x = pair * (int(u["hour"].max()) + rule["n"] + 2) + u["hour"].to_numpy()
    s = np.sort(x[high])
    hours = np.searchsorted(s, x, "right") - np.searchsorted(s, x - rule["n"], "right")
    ratio = np.clip(u[stat].to_numpy(float) / (rule["m"] * level[stat]), 0, 1)
    margin = np.where(alert, hours / rule["n"], np.where(high, hours / rule["k"], np.where(white, 1.0, 1 - ratio)))
    return pd.DataFrame({"detector": "v6", "host": hosts[u["src"]], "domain": u["name"].to_numpy(), "start": u["hour"].to_numpy(float),
                         "end": u["hour"].to_numpy() + 1.0, "decision": np.where(alert, ALERT, np.where(high, REVIEW, BENIGN)), "confidence": margin,
                         "count": u[stat].to_numpy(), "limit": level[stat], "high_hours": hours, "info_bytes": u["info"].to_numpy() / 8}).reindex(columns=COLUMNS)


def score(ev, det, t0=None, level=None, scored_from=0, learn=False):
    """Decisions for events (ts, src, name). Returns rows, SHAP tables and information.

    level: fixed limits of v6, which then judges the hours from scored_from on. Without it
    the first half of the recorded hours (at most 24) is the baseline, which v6 does not
    judge. learn: the baseline is not finished, so v6 gives no decision.
    """
    info = {"queries": len(ev), "v6": "no baseline yet", "baseline_hours": 0, "hours": 0, "t0": None, "limit": None, "windows_v3": 0, "units_v6": 0}
    if ev.empty:
        return pd.DataFrame(columns=[*COLUMNS, "window"]), NO_SHAP, info
    t0 = float(ev["ts"].min()) if t0 is None else t0
    code, hosts = pd.factorize(ev["src"])
    num = ev.assign(src=code)
    three, shap = run_v3(num, t0, det["v3"])
    if len(three):
        three["host"] = hosts[three["host"].to_numpy(int)]
    u, h = benign_units(num, t0)
    six = pd.DataFrame(columns=COLUMNS)
    if level is None and not learn:
        base = baseline_hours(h)
        if len(base):
            first = u[u["hour"].isin(base)]
            level, scored_from = core.limits(first) if len(first) else dict(core.FLOOR), int(base[-1]) + 1
            info["baseline_hours"] = len(base)
    if level is not None:
        info |= {"v6": "active", "limit": level[det["rule"]["stats"][0]]}
        if len(u):
            six = run_v6(u, level, det["rule"], det["whitelist"], hosts)
            six = six[six["start"] >= scored_from]
    info |= {"hours": len(h), "t0": t0, "windows_v3": len(three), "units_v6": len(six)}
    parts = [x for x in (three.assign(window=three.index), six.assign(window=-1)) if len(x)]
    rows = pd.concat(parts, ignore_index=True) if parts else pd.DataFrame(columns=[*COLUMNS, "window"])
    return rows, shap, info


def evidence(rows, shap, rule):
    """What the detectors measured for the rows of one incident."""
    out, a, b = {}, rows[rows["detector"] == "v3"], rows[rows["detector"] == "v6"]
    if len(a):
        names, volume = (m.loc[a["window"].astype(int)].mean() for m in shap)
        out["v3"] = {"windows": len(a), "median_queries": float(a["queries"].median()), "median_names": float(a["names"].median()),
                     "name_percentile": float(a["name_percentile"].mean()), "volume_percentile": float(a["volume_percentile"].mean()),
                     "name_shap": names.round(4).to_dict(), "volume_shap": volume.round(4).to_dict()}
    if len(b):
        out["v6"] = {"units": len(b), "count": float(b["count"].max()), "limit": float(b["limit"].iloc[0]), "high_hours": int(b["high_hours"].max()),
                     "k": rule["k"], "n": rule["n"], "info_bytes": float(b["info_bytes"].max())}
    return out


if __name__ == "__main__":
    detectors()
    print("ready:", store())
