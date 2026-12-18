"""Outer test of detector v3: one tool and one network held out together (docs/v3_plan.md, section 5).

Runs ONCE, with results/tables/v3_selection.json, which must be committed and
unchanged. Raw outputs in results/tables/:
  v3_tunnels.csv  alerted windows per seed, fold, key, method, variant and tunnel
  v3_benign.csv   false alarms per capture of the held-out network
  v3_names.csv    name model: flagged names of the held-out tool and network
Methods: the five rules, plus and_no_public and and_strict (ablations of AND).
Variants thin10 and thin100 are SYNTHETIC. A finished seed is kept in
data/processed/v3/outer/, so an interrupted run continues and never scores it twice.

Run from the project root:  python -m src.experiments.v3_outer
"""
import json
import time

import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.experiments.two_layer_outer import require_committed
from src.tunnel.layers import NAME_THRESHOLD
from src.v3.core import RULES
from src.v3.pipeline import (NAME_CONFIGS, NET_SETS, NETS, SEEDS, TOOLS, VOLUME_CONFIGS, Calibration, Data, NameSet,
                             fit_volume, others, volume_layer, without)

SELECTION = OUT_DIR / "v3_selection.json"
OUTPUTS = ("tunnels", "benign", "names")
KEYS, VARIANTS = ("suffix", "source"), ("full", "thin10", "thin100")
MODES = {"base": {}, "no_public": {"public": False}, "strict": {"strict": True}}


def uses(nets):
    """(held-out network, network to score, also score the held-out tool?) for models trained on `nets`."""
    if len(nets) == 2:
        o = others(nets)[0]
        return [(o, o, True)]
    a, b = others(nets)
    return [(a, b, False), (b, a, False)]


def volume_scores(data, choice):
    """(tool, networks, config, key) -> {group: volume layer}; the same for every seed."""
    out = {}
    for t in TOOLS:
        for nets in NET_SETS:
            for o, n, _ in uses(nets):
                j = choice[t][o]["volume"]
                for key in KEYS:
                    if (t, nets, j, key) not in out:
                        m = fit_volume(data, without(t), nets, VOLUME_CONFIGS[j], key)
                        out[t, nets, j, key] = {g: volume_layer(data, m, g) for g in (t, *others(nets))}
    return out


def name_scores(data, seed, choice):
    """(mode, tool, networks, config) -> {group: name layer}, and the per-name rows."""
    out, rows = {}, []
    for nets in NET_SETS:
        for mode, opt in MODES.items():
            if mode == "strict" and len(nets) == 1:
                continue                                        # percentiles and thresholds of "base" are kept
            s = NameSet(data, nets, seed, **opt)
            for t in TOOLS:
                fitted = {}
                for o, n, test in uses(nets):
                    i = choice[t][o]["name"]
                    if i not in fitted:
                        fitted[i] = s.fit(without(t), NAME_CONFIGS[i])
                    L = out.setdefault((mode, t, nets, i), {})
                    for g in (n, t) if test else (n,):
                        L[g] = s.layer(fitted[i], g)
                    if test:
                        rows += per_name(data, s, fitted[i], mode, t, o)
    return out, rows


def per_name(data, s, model, mode, tool, net):
    p, rows = data.pool, []
    benign = (p["tool"] == "benign") & p["source"].isin([net] if net != "Tu" else ["Tu ALEXA", "Tu daily"])
    for cap, g in p[benign | (p["tool"] == tool)].groupby("capture", sort=True):
        r = g["row"].unique()
        rows.append({"seed": s.seed, "held_out": tool, "net": net, "mode": mode, "tool": g["tool"].iloc[0],
                     "capture": cap, "names": len(r), "flagged": int((s.score(model, r) >= NAME_THRESHOLD).sum()),
                     "dropped_features": "+".join(s.dropped)})
    return rows


def run_seed(data, seed, choice, V):
    N, names = name_scores(data, seed, choice)
    tunnels, benign = [], []
    for t in TOOLS:
        for o in NETS:
            i, j, pair = choice[t][o]["name"], choice[t][o]["volume"], others((o,))
            for key in KEYS:
                cal = {}
                for mode in ("base", "no_public"):
                    parts = []
                    for n, m in (pair, pair[::-1]):             # windows of n, models trained on m
                        g = data.groups[n]
                        k = g.mask(key)
                        parts.append((n, N[mode, t, (m,), i][n][k], V[t, (m,), j, key][n][k], g.count[k], g.weight[k]))
                    cal[mode] = Calibration(parts)
                cal["strict"] = cal["base"]
                for mode in MODES:
                    L, W = N[mode, t, pair, i], V[t, pair, j, key]
                    label = {r: r for r in RULES} if mode == "base" else {"and": f"and_{mode}"}
                    tag = {"seed": seed, "held_out": t, "net": o, "key": key}
                    g = data.groups[t]
                    for v in VARIANTS:
                        k = g.mask(key, v)
                        caps = g.win.loc[k, "capture"]
                        n = caps.value_counts().reindex(data.captures[t], fill_value=0)
                        for r, hit in cal[mode].alerts(L[t][k], W[t][k], g.count[k]).items():
                            if r in label:
                                a = caps[hit].value_counts().reindex(data.captures[t], fill_value=0)
                                tunnels.append(pd.DataFrame({**tag, "method": label[r], "variant": v,
                                                             "capture": data.captures[t], "windows": n.to_numpy(),
                                                             "alerted": a.to_numpy()}))
                    g = data.groups[o]
                    k = g.mask(key)
                    for r, hit in cal[mode].alerts(L[o][k], W[o][k], g.count[k]).items():
                        if r in label:
                            for cap, h in pd.Series(hit).groupby(g.win.loc[k, "capture"].to_numpy()):
                                tot = data.totals.loc[(cap, key)]
                                benign.append({**tag, "method": label[r], "capture": cap, "scored": len(h),
                                               "false_alarms": int(h.sum()), "eligible": int(tot["eligible"]),
                                               "all_windows": int(tot["windows"]),
                                               "client_hours": int(tot["client_hours"]), "threshold": cal[mode].thr[r]})
    return pd.concat(tunnels, ignore_index=True), pd.DataFrame(benign), pd.DataFrame(names)


def main():
    require_committed(SELECTION)
    if any((OUT_DIR / f"v3_{n}.csv").exists() for n in OUTPUTS):
        raise SystemExit("the outer test has already been run; it is run once")
    choice = json.loads(SELECTION.read_text(encoding="utf-8"))["outer"]
    folder = ROOT / load_config()["paths"]["processed_dir"] / "v3" / "outer"
    folder.mkdir(exist_ok=True)
    todo = [s for s in SEEDS if not (folder / f"{s}_names.csv").exists()]
    if todo:
        data = Data(keys=KEYS, variants=VARIANTS)
        print(f"{len(data.length):,} names, {sum(len(g.win) for g in data.groups.values()):,} windows", flush=True)
        V = volume_scores(data, choice)
        print("volume models done", flush=True)
        for seed in todo:
            t0 = time.time()
            for n, frame in zip(OUTPUTS, run_seed(data, seed, choice, V)):      # names last: marks the seed as done
                frame.to_csv(folder / f"{seed}_{n}.csv", index=False)
            print(f"seed {seed}: {time.time() - t0:.0f} s", flush=True)
    for n in OUTPUTS:
        pd.concat([pd.read_csv(folder / f"{s}_{n}.csv") for s in SEEDS], ignore_index=True) \
            .to_csv(OUT_DIR / f"v3_{n}.csv", index=False)
        print(f"written v3_{n}.csv", flush=True)


if __name__ == "__main__":
    main()
