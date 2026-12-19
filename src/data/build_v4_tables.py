"""Tables of detector v4 (docs/v4_plan.md). Output in data/processed/v4/ (git-ignored).

units:  long-window units of benign traffic, of recorded tunnels, of their slow
        replays (SYNTHETIC timing) and of the SYNTHETIC adversarial set; and every
        eligible 60-second window of benign and adversarial traffic, for the short layers.
names:  one compact name table for the short layers: the training names that v3 draws
        for its seeds, the names of the v3 windows, and those of the new windows.
Counts in results/tables/v4_counts.csv. Nothing here fits a model.

Run from the project root, in this order:  python -m src.data.build_v4_tables units|names
"""
import gc
import sys
from types import SimpleNamespace

import numpy as np
import pandas as pd

from src.data.build_tunnel_windows import captures
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.tunnel import layers as la
from src.tunnel.windows import MIN_QUERIES, NO_SUFFIX, WINDOW, build_windows, split_name
from src.v3 import pipeline as v3
from src.v4 import adversary as ad
from src.v4 import longwin as lw

NO_CAP = 10**9
SHARED_CAPTURE = {"UFU": "File06_Do53_Benign", "Tu": "daily"}
NET_SETS = v3.NET_SETS + [v3.NETS]


def streams(proc):
    """(lab, capture, tool, events) as in v2 and v3; the three daily Tu captures are joined."""
    for lab, cap, tool, ev in captures(proc):
        yield lab, cap, tool, ev.assign(src=pd.factorize(ev["src"])[0])
    files = pd.read_csv(OUT_DIR / "blind_tu_files.csv")
    daily = []
    for r in files.itertuples():
        ev = pd.read_parquet(proc / "tu_events" / f"{r.capture}.parquet")
        if r.tool == "benign" and r.capture != "ALEXA":
            daily.append(ev)
        else:
            yield "Tu", r.capture, r.tool, ev
    yield "Tu", "daily", "benign", pd.concat(daily, ignore_index=True)


def short_windows(ts, src, names, t0):
    """Every eligible 60-second window with its source, suffix and hour; and its name pairs."""
    w, pairs, _ = build_windows(ts, src, names, np.zeros(len(ts)), t0, "suffix", NO_CAP, 42)
    code, uniq = pd.factorize(np.asarray(names, dtype=object))
    sfx = pd.factorize(np.array([split_name(q)[1] for q in uniq], dtype=object))[0][code]
    k = pd.DataFrame({"c": pd.factorize(np.asarray(src))[0], "s": sfx, "src": np.asarray(src),
                      "w": np.floor((np.asarray(ts, float) - t0) / WINDOW).astype(np.int64)})
    g = k.groupby(["c", "s", "w"], sort=True).agg(src=("src", "first"), n=("src", "size")).reset_index()
    g = g[g["n"] >= MIN_QUERIES].reset_index(drop=True)
    if not np.array_equal(g["n"].to_numpy(), w["n_queries"].to_numpy()):
        raise SystemExit("window order differs; stop")
    w = w[["n_queries", "active_s", "n_unique"]].assign(src=g["src"], sfx=g["s"], hour=g["w"] // 60)
    return w, pairs, sfx


def benign_stream(ev):
    """Units and windows of one benign stream, with the codes that link them."""
    names = ev["name"].to_numpy(object)
    code, uniq = pd.factorize(names)
    parts = [lw.registered_domain(q) for q in uniq]
    dom, domains = pd.factorize(np.array([p[1] for p in parts], dtype=object))
    size = np.array([len(p[0]) for p in parts])
    t0 = float(ev["ts"].min())
    win, pairs, sfx = short_windows(ev["ts"], ev["src"], names, t0)
    u = lw.units(ev["ts"], ev["src"], dom[code], code, size[code], t0=t0)
    link = pd.Series(sfx).groupby(dom[code]).first()
    u["sfx"] = link.reindex(u["domain"]).to_numpy()
    return u, win, pairs, SimpleNamespace(code=code, uniq=uniq, dom=dom, domains=domains, size=size, t0=t0)


def tunnel_codes(names):
    code, uniq = pd.factorize(names)
    return code, np.array([len(split_name(q)[0]) for q in uniq])[code]


def tunnel_units(ts, src, names):
    """Units of one recorded tunnel; a tunnel has one domain by definition."""
    code, size = tunnel_codes(names)
    u = lw.units(ts, src, np.zeros(len(ts), int), code, size)
    return u.assign(hours_to_alert=u["hour"] + 1.0)


def slow_replay(ts, names, gap, seed, number):
    """SYNTHETIC timing, real names in their real order."""
    rng = np.random.default_rng([seed, int(gap), number])
    o, t = lw.replay(np.asarray(ts, float), gap, rng)
    code, size = tunnel_codes(np.asarray(names, dtype=object)[o])
    u = lw.units(t, np.zeros(len(t), int), np.zeros(len(t), int), code, size, t0=0.0)
    return u.assign(hours_to_alert=u["hour"] + 1 - t[0] / lw.HOUR)


def shared_hosts(u, info, ev, rng):
    """25 (client, domain, start hour) with a domain used by at least 3 clients in 24 h."""
    hours = int((ev["ts"].max() - info.t0) / lw.HOUR)
    ok = u[(u["clients"] >= 3) & (info.domains[u["domain"]] != NO_SUFFIX)][["src", "domain"]].drop_duplicates()
    print(f"{len(ok)} client-domain pairs with a domain used by 3 or more clients", flush=True)
    if ok.empty:
        return []
    pick = ok.iloc[np.sort(rng.choice(len(ok), ad.PER_CELL, replace=len(ok) < ad.PER_CELL))]     # reused when scarce
    return [(int(a), int(b), int(h)) for a, b, h in zip(pick["src"], pick["domain"], rng.integers(0, hours - 25, len(pick)))]


def shared_units(ev, info, u, hosts, net, number):
    """The shared_domain tunnels placed inside the traffic of real clients of one network."""
    out, wins, pairs = [], [], []
    hour = np.floor((ev["ts"].to_numpy() - info.t0) / lw.HOUR).astype(np.int64)
    active = lw.active_clients(ev["src"].to_numpy(), hour)
    dom_rows = info.dom[info.code]
    for cell, i, t, sub, _, _ in ad.tunnels():
        if cell["style"] != "shared_domain":
            continue
        src, domain, start = hosts[i]
        t = t + start * lw.HOUR
        rows = np.flatnonzero(dom_rows == domain)
        full = np.array([f"{s}.{info.domains[domain]}" for s in sub], dtype=object)
        names = np.r_[info.uniq[info.code[rows]], full]
        ts = np.r_[ev["ts"].to_numpy()[rows] - info.t0, t]
        who = np.r_[ev["src"].to_numpy()[rows], np.full(len(t), src)]
        size = np.r_[info.size[info.code[rows]], [min(len(s), 41) for s in sub]]
        x = lw.units(ts, who, np.zeros(len(ts), int), pd.factorize(names)[0], size, active=active, t0=0.0)
        busy = np.unique((t // lw.HOUR).astype(int))
        x = x[(x["src"] == src) & x["hour"].isin(busy)]
        tag = {"adv": number, "net": net, **cell}
        out.append(x.assign(hours_to_alert=x["hour"] + 1 - t[0] / lw.HOUR, part="with_tunnel", **tag))
        b = u[(u["src"] == src) & (u["domain"] == domain) & u["hour"].isin(busy)]
        out.append(b.assign(hours_to_alert=np.nan, part="benign_only", **tag))
        mine = (who == src) & np.isin(ts // WINDOW, t // WINDOW)          # only minutes in which the tunnel sends
        add_windows(wins, pairs, ts[mine], names[mine], number, t[0])
        number += 1
    return out, wins, pairs, number


def add_windows(wins, pairs, ts, names, number, first):
    w, p, _ = short_windows(ts, np.zeros(len(ts), int), names, 0.0)
    if len(w):
        wins.append(w.assign(adv=number, hours_to_alert=w["hour"] + 1 - first / lw.HOUR))
        pairs.append(p)


def join_windows(wins, pairs, tags):
    base, W, P = 0, [], []
    for w, p, tag in zip(wins, pairs, tags):
        p = p.assign(window=p["window"] + base)
        W.append(w.assign(window=np.arange(base, base + len(w)), **tag))
        P.append(p)
        base += len(w)
    return pd.concat(W, ignore_index=True), pd.concat(P, ignore_index=True)


def step_units(proc, out):
    benign, real, slow, adv, wins, pairs, tags, counts = [], [], [], [], [], [], [], []
    rng, number, k = np.random.default_rng(ad.SEED), 0, 0
    cells = []
    for cell, i, t, sub, dom, _ in ad.tunnels():
        if cell["style"] == "shared_domain":
            continue
        full = np.array([f"{s}.t{d}.test" if s else f"t{d}.test" for s, d in zip(sub, dom)], dtype=object)
        size = np.array([min(len(s), 41) for s in sub])
        x = lw.units(t, np.zeros(len(t), int), dom, pd.factorize(full)[0], size, t0=0.0)
        adv.append(x.assign(hours_to_alert=x["hour"] + 1 - t[0] / lw.HOUR, part="with_tunnel", adv=number, net="any", **cell))
        cells.append({"adv": number, "net": "any", **cell})
        a, b = [], []
        add_windows(a, b, t, full, number, t[0])
        for w, p in zip(a, b):
            wins.append(w)
            pairs.append(p)
            tags.append({"lab": "any", "capture": "adv", "tool": "adv"})
        number += 1
    print(f"{number} adversarial tunnels with their own domain", flush=True)
    for lab, cap, tool, ev in streams(proc):
        if tool == "benign":
            u, w, p, info = benign_stream(ev)
            benign.append(u.assign(net=lab, capture=cap))
            wins.append(w)
            pairs.append(p)
            tags.append({"lab": lab, "capture": cap, "tool": "allbenign"})
            days = len(pd.DataFrame({"s": ev["src"], "d": (ev["ts"] - info.t0) // 86400}).drop_duplicates())
            counts.append({"net": lab, "capture": cap, "queries": len(ev), "units": len(u), "windows": len(w),
                           "pairs_source_domain": len(u[["src", "domain"]].drop_duplicates()), "client_days": days,
                           "clients": ev["src"].nunique(), "hours": round((ev["ts"].max() - info.t0) / 3600, 2)})
            print(counts[-1], flush=True)
            if SHARED_CAPTURE.get(lab) == cap:
                hosts = shared_hosts(u, info, ev, rng)
                if not hosts:
                    continue
                first = number
                a, ww, pp, number = shared_units(ev, info, u, hosts, lab, number)
                adv += a
                cells += [{"adv": first + j, "net": lab, **c} for j, c in enumerate(
                    c for c, *_ in ad.tunnels() if c["style"] == "shared_domain")]
                wins += ww
                pairs += pp
                tags += [{"lab": lab, "capture": "adv", "tool": "adv"}] * len(ww)
            del u, w, p, info
        else:
            tag = {"tool": tool, "lab": lab, "capture": cap}
            names = ev["name"].to_numpy(object)
            real.append(tunnel_units(ev["ts"], ev["src"], names).assign(**tag))
            for seed in v3.SEEDS:
                for rate, gap in ad.GAPS.items():
                    slow.append(slow_replay(ev["ts"], names, gap, seed, k).assign(seed=seed, version=rate, **tag))
            k += 1
        del ev
        gc.collect()
    W, P = join_windows(wins, pairs, tags)
    for name, frame in (("benign_units", pd.concat(benign)), ("real_units", pd.concat(real)), ("slow_units", pd.concat(slow)),
                        ("adv_units", pd.concat(adv)), ("adv_cells", pd.DataFrame(cells)), ("new_windows", W), ("new_pairs", P)):
        frame.reset_index(drop=True).to_parquet(out / f"{name}.parquet", index=False)
        print(name, f"{len(frame):,}", flush=True)
    pd.DataFrame(counts).to_csv(OUT_DIR / "v4_counts.csv", index=False)


def draws(pool):
    """Training names of v3 for every seed and set of training networks, chosen by its own code."""
    pool = pool.assign(row=pool["name_id"])
    out, benign = {}, pool[pool["tool"] == "benign"]
    for seed in v3.SEEDS:
        draw = lambda p: v3.NameSet._draw(SimpleNamespace(seed=seed), p)                 # noqa: E731
        for t in v3.TOOLS:
            out[f"{seed}|{t}"] = draw(pool[pool["tool"] == t])
        for nets in NET_SETS:
            for src, net in v3.SOURCES.items():
                if net in nets or net is None:
                    p = benign[benign["source"] == src]
                    for n in v3.others(nets):
                        p = p[~p[f"in_{n}"]]
                    out[f"{seed}|{'+'.join(nets)}|{src}"] = draw(p)
    return out


def step_names(old, out):
    d = draws(pd.read_parquet(old / "pool.parquet"))
    win = pd.read_parquet(old / "windows.parquet")
    win = win[(win["key"] == "suffix") & (win["variant"] == "full")]
    pairs = pd.read_parquet(old / "pairs.parquet")
    pairs = pairs[pairs["window"].isin(win["window"])]
    new_win, new = pd.read_parquet(out / "new_windows.parquet"), pd.read_parquet(out / "new_pairs.parquet")
    keep = np.unique(np.concatenate([pairs["name_id"].unique(), *d.values()]))
    names = pd.read_parquet(old / "names.parquet")["sub"].to_numpy(object)[keep]
    ids, uniq = pd.factorize(np.concatenate([names, new["sub"].to_numpy(object)]))
    assert np.array_equal(ids[:len(names)], np.arange(len(names)))
    first = np.load(old / "static.npy", mmap_mode="r")[keep]
    rest = la.static_features(uniq[len(names):]).astype(np.float32)
    np.save(out / "static.npy", np.vstack([first, rest]))
    pd.DataFrame({"sub": uniq}).to_parquet(out / "names.parquet", index=False)
    pd.DataFrame({"window": pairs["window"], "name_id": np.searchsorted(keep, pairs["name_id"]), "n_names": pairs["n_names"]}) \
        .to_parquet(out / "pairs.parquet", index=False)
    pd.DataFrame({"window": new["window"], "name_id": ids[len(names):], "n_names": new["n_names"]}) \
        .to_parquet(out / "more_pairs.parquet", index=False)
    win.to_parquet(out / "windows.parquet", index=False)
    np.savez(out / "draws.npz", **{k: np.searchsorted(keep, v) for k, v in d.items()})
    print(f"{len(uniq):,} names ({len(rest):,} new), {len(win):,} v3 windows, {len(new_win):,} new windows")


if __name__ == "__main__":
    processed = ROOT / load_config()["paths"]["processed_dir"]
    (processed / "v4").mkdir(exist_ok=True)
    if sys.argv[1] == "units":
        step_units(processed, processed / "v4")
    else:
        step_names(processed / "v3", processed / "v4")
