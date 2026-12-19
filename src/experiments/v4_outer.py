"""Outer test of detector v4: one tool and one network held out together (docs/v4_plan.md, section 5).

Runs ONCE, with v4_selection.json and v3_selection.json committed and unchanged. The
short layers must reproduce the v3 outer test exactly (tunnels and threshold), or the
run stops. Raw outputs in results/tables/:
  v4_tunnels.csv  recorded tunnels of the held-out tool and their slow replays (SYNTHETIC timing)
  v4_adversary.csv  SYNTHETIC word tunnels, per cell
  v4_benign.csv   false alarms per capture of the held-out network
Methods: v4; v4_no_popularity; its parts short and long; long_only (1%); count_rule (1%); v3.
Finished seeds are kept in data/processed/v4/outer/ and never scored twice; with a time
limit in seconds the script stops between seeds with exit code 3.

Run from the project root:  python -m src.experiments.v4_outer [seconds]
"""
import gc
import json
import sys
import time

import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.experiments.two_layer_outer import require_committed
from src.experiments.v3_outer import uses
from src.experiments.v4_select import captures_of
from src.v3.pipeline import NAME_CONFIGS, NET_SETS, NETS, SEEDS, TOOLS, VOLUME_CONFIGS, fit_volume, others, volume_layer, without
from src.v4.pipeline import (CONFIGS, KEY, LONG_BUDGET, TOTAL_BUDGET, VERSIONS, Data, LongModel, NameSet, ShortRule, Units,
                             folder, mark_units, unit_threshold)

SELECTION, V3_SELECTION = OUT_DIR / "v4_selection.json", OUT_DIR / "v3_selection.json"
OUTPUTS = ("tunnels", "benign", "adversary")
METHODS = ("v4", "v4_no_popularity", "short", "long", "long_only", "count_rule", "v3")
CELL = ["style", "mix", "rate", "hours", "net"]


def short_scores(data, seed, choice):
    """Name and volume layer of every group a fold needs; (tool, networks, config) -> {group: layer}."""
    N, V = {}, {}
    for nets in NET_SETS:
        s = NameSet(data, nets, seed)
        for t in TOOLS:
            fitted = {}
            for o, n, test in uses(nets):
                i, j = choice[t][o]["name"], choice[t][o]["volume"]
                if i not in fitted:
                    fitted[i] = s.fit(without(t), NAME_CONFIGS[i])
                groups = (n, t, f"all_{o}", "adv") if test else (n,)
                L = N.setdefault((t, nets, i), {})
                W = V.setdefault((t, nets, j), {})
                m = fit_volume(data, without(t), nets, VOLUME_CONFIGS[j], KEY)
                for g in groups:
                    L[g], W[g] = s.layer(fitted[i], g), volume_layer(data, m, g)
        del s
        gc.collect()
    return N, V


def long_scores(units, seed, t, o, config):
    """Alert functions of the long layer, its ablation, the 1% version and the count rule for fold (t, o)."""
    a, b = others((o,))
    out = {}
    for label, drop in (("long", ()), ("long_np", ("popularity",))):
        full = LongModel(units, without(t), (a, b), CONFIGS[config], seed, drop)
        ref = [LongModel(units, without(t), (m,), CONFIGS[config], seed, drop).score(units.benign[n]) for n, m in ((a, b), (b, a))]
        out[label] = (full.score, unit_threshold(ref, LONG_BUDGET))
        if label == "long":
            out["long_only"] = (full.score, unit_threshold(ref, TOTAL_BUDGET))
            out["dropped"] = "+".join(full.dropped)
    ref = [units.benign[n]["count24"].to_numpy(float) for n in (a, b)]
    out["count_rule"] = (lambda x: x["count24"].to_numpy(float), unit_threshold(ref, TOTAL_BUDGET))
    return out


def unit_alerts(rules, x):
    s = {}
    for label in ("long", "long_np", "long_only", "count_rule"):
        f, thr = rules[label]
        s[label] = f(x) >= thr if len(x) else np.zeros(0, dtype=bool)
    return s


def first_alert(x, hit, by, short=None):
    """Hours from the start to the first alert of every tunnel, from units and from short windows."""
    parts = [x.loc[hit, [by, "hours_to_alert"]]]
    if short is not None:
        parts.append(short)
    return pd.concat(parts).groupby(by)["hours_to_alert"].min()


def run_fold(data, units, adv, cells, v3_raw, v3_thr, seed, t, o, choice, config, N, V, captures):
    i, j, pair = choice[t][o]["name"], choice[t][o]["volume"], others((o,))
    parts = [(n, N[t, (m,), i][n], V[t, (m,), j][n], data.groups[n].count, data.groups[n].weight) for n, m in (pair, pair[::-1])]
    rule, L, W = ShortRule(parts), N[t, pair, i], V[t, pair, j]

    def short(group):
        return rule.alerts(L[group], W[group], data.groups[group].count)

    tag = {"seed": seed, "held_out": t, "net": o}
    g, hit = data.groups[t], short(t)
    k = (v3_raw["seed"] == seed) & (v3_raw["held_out"] == t) & (v3_raw["net"] == o)
    want = v3_raw[k].set_index("capture")["alerted"]
    got = g.win["capture"][hit["v3"]].value_counts().reindex(want.index, fill_value=0)
    if set(want.index) != set(captures[t]) or not np.array_equal(want.to_numpy(), got.to_numpy()) \
            or not np.isclose(v3_thr[seed, t, o], rule.thr_v3, rtol=0, atol=1e-6):
        raise SystemExit(f"fold {tag}: the v3 outer test is not reproduced; stop")

    rules = long_scores(units, seed, t, o, config)
    thr = {"thr_short": rule.thr_v4, "thr_long": rules["long"][1], "thr_count": rules["count_rule"][1], "dropped": rules["dropped"]}
    # recorded tunnels and slow replays
    T = []
    x_all = units.tunnels((t,), seed)
    # windows carry no start time here, so 1.0 only says "alerted"; times are reported for the adversarial set
    quick = {m: g.win.loc[hit[m], ["capture"]].assign(hours_to_alert=1.0) for m in ("short", "v3")}
    none = pd.DataFrame({"capture": [], "hours_to_alert": []})
    for v in VERSIONS:
        x = x_all[x_all["version"] == v].reset_index(drop=True)
        u = unit_alerts(rules, x)
        s, s3 = (quick["short"], quick["v3"]) if v == "recorded" else (none, none)     # never 5 queries in a minute
        no = np.zeros(len(x), dtype=bool)
        times = {"v4": (u["long"], s), "v4_no_popularity": (u["long_np"], s), "short": (no, s), "long": (u["long"], none),
                 "long_only": (u["long_only"], none), "count_rule": (u["count_rule"], none), "v3": (no, s3)}
        for m in METHODS:
            h = first_alert(x, times[m][0], "capture", times[m][1]).reindex(captures[t])
            T.append(pd.DataFrame({**tag, "method": m, "version": v, "capture": captures[t], "alerted": h.notna().to_numpy().astype(int),
                                   "hours_to_alert": h.round(2).to_numpy(), **thr}))
    # adversarial tunnels
    A, own = [], adv["net"].isin(["any", o]).to_numpy()
    x = adv[own].reset_index(drop=True)
    u, w, h = unit_alerts(rules, x), data.groups["adv"].win, short("adv")
    w_own = w["lab"].isin(["any", o]).to_numpy()
    base = (x["part"] == "benign_only").to_numpy()
    key = pd.MultiIndex.from_frame(x[["adv", "hour"]])
    for label in u:                                              # an hour that alerts without the tunnel is not a detection
        u[label] = u[label] & ~base & ~key.isin(key[base & u[label]])
    quick = {m: w.loc[h[m] & w_own, ["adv", "hours_to_alert"]] for m in ("short", "v3")}
    no, none = np.zeros(len(x), dtype=bool), pd.DataFrame({"adv": [], "hours_to_alert": []})
    times = {"v4": (u["long"], quick["short"]), "v4_no_popularity": (u["long_np"], quick["short"]), "short": (no, quick["short"]),
             "long": (u["long"], none), "long_only": (u["long_only"], none), "count_rule": (u["count_rule"], none), "v3": (no, quick["v3"])}
    c = cells[cells["net"].isin(["any", o])].reset_index(drop=True)
    for m in METHODS:
        first = c["adv"].map(first_alert(x, times[m][0], "adv", times[m][1]))
        r = c.assign(alerted=first.notna(), first=first).groupby(CELL).agg(tunnels=("adv", "size"), alerted=("alerted", "sum"),
                                                                        median_hours=("first", "median")).reset_index()
        A.append(r.rename(columns={"net": "shared_in"}).assign(**tag, method=m))
    # benign units of the held-out network
    B, x = [], units.benign[o]
    u, win, h = unit_alerts(rules, x), data.groups[f"all_{o}"].win, short(f"all_{o}")
    s, lost = {}, {}
    for m in ("short", "v3"):
        s[m], lost[m] = mark_units(x, win, h[m])
    no = np.zeros(len(x), dtype=bool)
    alerts = {"v4": (u["long"] | s["short"], "short"), "v4_no_popularity": (u["long_np"] | s["short"], "short"), "short": (s["short"], "short"),
              "long": (u["long"], None), "long_only": (u["long_only"], None), "count_rule": (u["count_rule"], None), "v3": (s["v3"], "v3")}
    for m in METHODS:
        a, part = alerts[m]
        for cap, idx in x.groupby("capture").groups.items():
            y, e = x.loc[idx], int((lost[part]["capture"] == cap).sum()) if part else 0
            f = a[idx.to_numpy()]
            B.append({**tag, "method": m, "capture": cap, "units": len(y) + e, "false_alarms": int(f.sum()) + e,
                      "pairs": len(y[["src", "domain"]].drop_duplicates()),
                      "pairs_alerted": len(y.loc[f, ["src", "domain"]].drop_duplicates()) + e, "no_unit": e})
    return pd.concat(T), pd.DataFrame(B), pd.concat(A)


def main(limit=1e9):
    start = time.monotonic()
    require_committed(SELECTION)
    require_committed(V3_SELECTION)
    if any((OUT_DIR / f"v4_{n}.csv").exists() for n in OUTPUTS):
        raise SystemExit("the outer test has already been run; it is run once")
    d = folder() / "outer"
    d.mkdir(exist_ok=True)
    done = lambda s: (d / f"{s}_{OUTPUTS[-1]}.csv").exists()                             # noqa: E731
    if not all(map(done, SEEDS)):
        choice = json.loads(V3_SELECTION.read_text(encoding="utf-8"))["outer"]
        long_choice = json.loads(SELECTION.read_text(encoding="utf-8"))["outer"]
        raw = pd.read_csv(OUT_DIR / "v3_tunnels.csv")
        raw = raw[(raw["method"] == "and") & (raw["key"] == KEY) & (raw["variant"] == "full")]
        thr = pd.read_csv(OUT_DIR / "v3_benign.csv")
        thr = thr[(thr["method"] == "and") & (thr["key"] == KEY)].groupby(["seed", "held_out", "net"])["threshold"].first()
        units, adv, cells = Units(), pd.read_parquet(folder() / "adv_units.parquet"), pd.read_parquet(folder() / "adv_cells.parquet")
        captures, data, longest = captures_of(units), Data(), 0.0
        print(f"{len(data.length):,} names; loaded in {time.monotonic() - start:.0f} s", flush=True)
        for seed in SEEDS:
            if done(seed):
                continue
            t0 = time.monotonic()
            if t0 - start + 1.2 * longest > limit:
                raise SystemExit(3)
            N, V = short_scores(data, seed, choice)
            print(f"seed {seed}: short layers {time.monotonic() - t0:.0f} s", flush=True)
            parts = [run_fold(data, units, adv, cells, raw, thr, seed, t, o, choice, long_choice[t][o]["config"], N, V, captures)
                     for t in TOOLS for o in NETS]
            for n, frames in zip(OUTPUTS, zip(*parts)):
                pd.concat(frames, ignore_index=True).to_csv(d / f"{seed}_{n}.csv", index=False)
            longest = max(longest, time.monotonic() - t0)
            print(f"seed {seed}: {time.monotonic() - t0:.0f} s, v3 reproduced in all folds", flush=True)
            del N, V
            gc.collect()
    for n in OUTPUTS:
        pd.concat([pd.read_csv(d / f"{s}_{n}.csv") for s in SEEDS], ignore_index=True).to_csv(OUT_DIR / f"v4_{n}.csv", index=False)
        print(f"written v4_{n}.csv", flush=True)


if __name__ == "__main__":
    main(*map(float, sys.argv[1:2]))
