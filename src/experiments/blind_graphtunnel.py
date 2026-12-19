"""Blind test of the final detectors v5 and v3 on GraphTunnel (docs/blind_test_protocol_graphtunnel.md).

Each part checks the frozen files, reproduces its detector exactly and scores ONCE.
Nothing is fitted, tuned or chosen here. Raw tables in results/tables/ (no name, no address):
  blind_graphtunnel_{tunnels,words,benign}.csv   part v5
  blind_graphtunnel_v3_{tunnels,benign}.csv      part v3

    python -I scripts/run_isolated.py src.experiments.blind_graphtunnel v5|v3 [--check-only]
"""
import gc
import json
import sys

import numpy as np
import pandas as pd

from src.data.build_graphtunnel_events import folder
from src.data.build_v5_tables import benign_units, tunnel_units
from src.data.inspect_quality import OUT_DIR, ROOT
from src.experiments.blind_bubnov import frozen_ids
from src.experiments.blind_korving import check_frozen
from src.v5 import synthetic
from src.v5.core import baseline_hours, limits
from src.v5.final import FinalV5

PROTOCOL = ROOT / "docs" / "blind_test_protocol_graphtunnel.md"
WORD_SEED, REPLAY_SEED = 2028, 47
CELL = ["style", "mix", "rate", "hours"]


def units_of_benign(normal, wildcard):
    """Scored units of both benign groups and the reference level from the first half of `normal`."""
    u, h = benign_units(normal, float(normal["ts"].min()))
    base = u["hour"].isin(baseline_hours(h))
    level = limits(u[base])
    w, hw = benign_units(wildcard, float(wildcard["ts"].min()))
    info = {"recorded_hours": len(h), "baseline_hours": len(baseline_hours(h)), "baseline_units": int(base.sum()), "level_24h": float(level[2])}
    return {"normal": u[~base].reset_index(drop=True), "wildcard": w}, level, info


def first_alert(x, alert, level, by):
    return x[alert(x, level)].groupby(by)["hours_to_alert"].min()


def score_v5(methods, events, tools):
    """events: group -> events. Returns the three raw tables."""
    benign, level, info = units_of_benign(events["normal"], events["wildcard"])
    real, words = [], []
    for k, (g, tool) in enumerate(sorted(tools.items())):
        code = pd.factorize(events[g]["name"].to_numpy(object))[0]
        real.append(tunnel_units(events[g]["ts"], code).assign(group=g, version="recorded"))
        for rate, gap in synthetic.GAPS.items():
            t, c = synthetic.mixed_replay(events[g]["ts"], code, gap, np.random.default_rng([REPLAY_SEED, int(gap), k]))
            real.append(tunnel_units(t, c, start=0.0).assign(group=g, version=rate))
    for j, (cell, _, t, sub, dom) in enumerate(synthetic.tunnels(seed=WORD_SEED)):
        if cell["style"] != "shared_domain":
            full = pd.factorize(np.array([f"{a}|{b}" for a, b in zip(sub, dom)], dtype=object))[0]
            words.append(tunnel_units(t, full, dom, 0.0).assign(number=j, **cell))
    real, words = pd.concat(real, ignore_index=True), pd.concat(words, ignore_index=True)
    cells, T, W, B = words[["number", *CELL]].drop_duplicates(), [], [], []
    for m, alert in methods.items():
        for v, x in real.groupby("version"):
            h = first_alert(x, alert, level, "group").reindex(sorted(tools))
            T.append(pd.DataFrame({"method": m, "version": v, "group": h.index, "tool": [tools[g] for g in h.index],
                                   "alerted": h.notna().astype(int).to_numpy(), "hours_to_alert": h.round(2).to_numpy()}))
        c = cells.assign(first=cells["number"].map(first_alert(words, alert, level, "number")))
        W.append(c.groupby(CELL).agg(tunnels=("number", "size"), alerted=("first", "count"), median_hours=("first", "median")).reset_index().assign(method=m))
        for g, x in benign.items():
            a = np.asarray(alert(x, level, x["name"]))
            B.append({"method": m, "group": g, "units": len(x), "false_alarms": int(a.sum()),
                      "pairs": len(x[["src", "name"]].drop_duplicates()), "pairs_alerted": len(x.loc[a, ["src", "name"]].drop_duplicates()), **info})
    return pd.concat(T), pd.concat(W), pd.DataFrame(B)


def v3_windows(events):
    """Eligible 60-second windows of every group (source and suffix), and their names."""
    from src.tunnel.windows import build_windows
    wins, pairs, base = [], [], 0
    for g, d in events.items():
        w, p, _ = build_windows(d["ts"], d["src"], d["name"], np.zeros(len(d)), float(d["ts"].min()), "suffix", 10**9, 42)
        pairs.append(p.assign(window=p["window"] + base))
        wins.append(w.assign(group=g))
        base += len(w)
    return pd.concat(wins, ignore_index=True), pd.concat(pairs, ignore_index=True)


def score_v3(model, win, pairs, ids, subs, static, tools):
    from src.v3.core import SMOOTH
    from src.v3.pipeline import volume_features
    count, p = win["n_unique"].to_numpy(float), model.score_names(subs, static)
    layer = np.bincount(pairs["window"], weights=pairs["n_names"] * p[ids], minlength=len(win)) / (count + SMOOTH)
    T, B = [], []
    for rule, hit in model.alerts("suffix", layer, volume_features(win), count).items():
        x = win[["group"]].assign(hit=np.asarray(hit, int)).groupby("group")["hit"].agg(["size", "sum"]).reindex([*sorted(tools), "normal", "wildcard"], fill_value=0)
        for g, tool in sorted(tools.items()):                    # a tunnel without an eligible window is missed
            n, a = x.loc[g]
            T.append({"seed": model.seed, "rule": rule, "group": g, "tool": tool, "windows": int(n), "alerted": int(a)})
        B += [{"seed": model.seed, "rule": rule, "group": g, "windows": int(x.loc[g, "size"]), "false_alarms": int(x.loc[g, "sum"])} for g in ("normal", "wildcard")]
    return T, B


def run_v3(events, tools, check_only):
    from src.tunnel import layers as la
    from src.v3.final import FinalV3
    from src.v3.pipeline import SEEDS, Data
    if not check_only:
        win, pairs = v3_windows(events)
        ids, subs = pd.factorize(pairs["sub"])
        subs = [str(s) for s in subs]
        static = la.static_features(subs)
        print(f"{len(win):,} windows, {len(subs):,} distinct subdomain parts", flush=True)
    ref = pd.read_csv(OUT_DIR / "v3_final_reference.csv", dtype=str).set_index("seed")
    choice = json.loads((OUT_DIR / "v3_selection.json").read_text(encoding="utf-8"))["final"]
    data, T, B = Data(), [], []
    for seed in SEEDS:
        model = FinalV3(data, seed, choice)
        diff = [k for k, v in model.reference().items() if k != "seed" and str(v) != ref.loc[str(seed), k]]
        if diff:
            raise SystemExit(f"seed {seed}: the final detector v3 is not reproduced: {diff}")
        print(f"seed {seed}: detector v3 reproduced exactly", flush=True)
        if not check_only:
            t, b = score_v3(model, win, pairs, ids, subs, static, tools)
            T, B = T + t, B + b
        del model
        gc.collect()
    return {"v3_tunnels": pd.DataFrame(T), "v3_benign": pd.DataFrame(B)}


def main(part, check_only):
    bad = check_frozen(frozen_ids(PROTOCOL.read_text(encoding="utf-8"))) if PROTOCOL.exists() or not check_only else []
    if bad:
        raise SystemExit(f"frozen files changed: {bad}")
    out = {"v5": ("tunnels", "words", "benign"), "v3": ("v3_tunnels", "v3_benign")}[part]
    paths = {n: OUT_DIR / f"blind_graphtunnel_{n}.csv" for n in out}
    if any(p.exists() for p in paths.values()):
        raise SystemExit("already scored; the blind test is run once")
    events = tools = None
    if not check_only:
        c = pd.read_csv(OUT_DIR / "blind_graphtunnel_counts.csv")
        c = c[c["kept"]]
        events = {g: pd.read_parquet(folder() / f"{g.replace('/', '__')}.parquet") for g in c["group"]}
        tools = {g: t for g, t in zip(c["group"], c["tool"]) if t != "benign"}
    if part == "v5":
        final = FinalV5()
        final.check()
        print("detector v5 reproduced exactly", flush=True)
        tables = {} if check_only else dict(zip(out, score_v5(final.methods(), events, tools)))
    else:
        tables = run_v3(events, tools, check_only)
    if not check_only:
        for n, p in paths.items():
            tables[n].to_csv(p, index=False)
        print("scored:", ", ".join(p.name for p in paths.values()))


if __name__ == "__main__":
    main(sys.argv[1], "--check-only" in sys.argv[2:])
