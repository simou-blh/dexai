"""Window and name tables of detector v3 (docs/v3_plan.md).

Takes the tables of build_tunnel_windows (CIC, UFU, Korving-F) unchanged and adds
the Tu et al. captures with the same rules and caps. The benign training pool is
rebuilt with its source and with flags that tell whether the full name, or its
suffix, occurs in each network. Output: data/processed/v3/ (git-ignored) and
counts in results/tables/v3_counts.csv.

Run from the project root:  python -m src.data.build_v3_tables
"""
import gc

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

from src.data.build_tunnel_windows import CAP_BENIGN, CAP_TUNNEL, SEED, THIN
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.tunnel.windows import KEYS, build_windows, name_pool, split_name

NETS = ("CIC", "UFU", "Tu")
POOL_FULL, POOL_PUBLIC, POOL_TU_TUNNEL = 20_000, 60_000, 30_000


def source_of(capture):
    return "Tu ALEXA" if capture == "ALEXA" else "Tu daily"


def benign_names(proc):
    """(network, source, capture, distinct lower-case full names) of every benign capture."""
    e = pd.read_parquet(proc / "dns_events.parquet", columns=["qname", "rule_label", "session", "folder_kind"])
    e = e[(e["folder_kind"] != "Attacks") & (e["rule_label"] == 0)]
    for s, g in e.groupby("session", sort=True):
        yield "CIC", "CIC", s, g["qname"].astype(str).str.lower().unique()
    del e
    for f in sorted((proc / "ufu_events").glob("*.parquet")):
        if "exfil" not in f.stem.lower():
            t = pq.read_table(f, columns=["qname"], read_dictionary=["qname"])["qname"].to_pandas()
            yield "UFU", "UFU", f.stem, pd.unique(t.cat.categories.astype(str).str.lower())
    for f in sorted((proc / "tu_events").glob("*.parquet")):
        if f.stem.startswith(("ALEXA", "daily")):
            yield "Tu", source_of(f.stem), f.stem, pd.read_parquet(f, columns=["name"])["name"].unique()


def pool_rows(names, cap, members, suffixes, seed=SEED):
    """Distinct (subdomain part, flags) of at most cap names with a non-empty subdomain part."""
    d = pd.DataFrame({"name": np.sort(np.asarray(names, dtype=object))})
    parts = [split_name(q) for q in d["name"]]
    d["sub"], sfx = [p[0] for p in parts], pd.Series([p[1] for p in parts], dtype=object)
    for n in members:
        d[f"in_{n}"], d[f"sfx_{n}"] = d["name"].isin(members[n]), sfx.isin(suffixes[n]).to_numpy()
    d = d[d["sub"].str.len() > 0]
    if len(d) > cap:
        d = d.sample(cap, random_state=seed)
    return d.drop(columns="name").drop_duplicates()


def main():
    proc = ROOT / load_config()["paths"]["processed_dir"]
    out, old = proc / "v3", proc / "tunnel"
    out.mkdir(exist_ok=True)

    members, suffixes = {n: set() for n in NETS}, {n: set() for n in NETS}
    for net, _, _, names in benign_names(proc):
        members[net].update(names)
    for n in NETS:
        suffixes[n] = {split_name(q)[1] for q in members[n]} - {"-"}
        print(n, f"{len(members[n]):,} names, {len(suffixes[n]):,} suffixes", flush=True)
    pool = [pool_rows(names, POOL_FULL, members, suffixes).assign(source=src, capture=cap, tool="benign")
            for _, src, cap, names in benign_names(proc)]
    for src in ("cesnet", "umbrella"):
        names = pd.read_parquet(out / f"domainradar_{src}.parquet")["name"]
        pool.append(pool_rows(names, POOL_PUBLIC, members, suffixes).assign(source=src, capture=src, tool="benign"))
    del members, suffixes
    gc.collect()

    win = pd.read_parquet(old / "windows.parquet")
    base, wins, pairs, totals = int(win["window"].max()) + 1, [win], [], []
    files = pd.read_csv(OUT_DIR / "blind_tu_files.csv")
    for r in files.itertuples():
        ev = pd.read_parquet(proc / "tu_events" / f"{r.capture}.parquet")
        benign, t0 = r.tool == "benign", float(ev["ts"].min())
        if not benign:
            subs, _, _ = name_pool(ev["name"].to_numpy(), POOL_TU_TUNNEL, SEED)
            pool.append(pd.DataFrame({"sub": subs, "source": r.tool, "capture": r.capture, "tool": r.tool}))
        for variant, keep in THIN.items():
            if benign and variant != "full":
                continue
            d = ev if keep == 1.0 else ev[np.random.default_rng(SEED).random(len(ev)) < keep]
            for key in KEYS:
                w, p, tot = build_windows(d["ts"], d["src"], d["name"], d["qtype"], t0, key,
                                          CAP_BENIGN if benign else CAP_TUNNEL, SEED)
                totals.append({"lab": "Tu", "capture": r.capture, "tool": r.tool, "key": key, "variant": variant,
                               "queries": len(d), **tot})
                p["window"] += base
                w.insert(0, "window", np.arange(base, base + len(w)))
                wins.append(w.assign(lab="Tu", capture=r.capture, tool=r.tool, key=key, variant=variant))
                base += len(w)
                pairs.append(p)
    tot = pd.concat([pd.read_csv(OUT_DIR / "two_layer_counts.csv"), pd.DataFrame(totals)], ignore_index=True)
    tot.drop(columns=["distinct_names", "empty_sub_share"]).to_csv(OUT_DIR / "v3_counts.csv", index=False)
    pd.concat(wins, ignore_index=True).to_parquet(out / "windows.parquet", index=False)

    # one name table: the old ids stay valid, new names are appended
    names = pd.read_parquet(old / "names.parquet")["sub"]
    old_pool = pd.read_parquet(old / "pool.parquet")
    old_pool = old_pool[old_pool["tool"] != "benign"]
    old_pool = old_pool.assign(sub=names.to_numpy()[old_pool["name_id"]], source=old_pool["tool"])
    pool = pd.concat([old_pool[["sub", "source", "capture", "tool"]], *pool], ignore_index=True)
    flags = [c for c in pool if c.startswith(("in_", "sfx_"))]
    pool[flags] = pool[flags].fillna(False).astype(bool)
    pairs = pd.concat(pairs, ignore_index=True)
    ids, uniq = pd.factorize(pd.concat([names, pairs["sub"], pool["sub"]], ignore_index=True))
    assert np.array_equal(ids[:len(names)], np.arange(len(names)))
    pairs["name_id"] = ids[len(names):len(names) + len(pairs)]
    pool["name_id"] = ids[len(names) + len(pairs):]
    pd.DataFrame({"sub": uniq}).to_parquet(out / "names.parquet", index=False)
    pool.drop(columns="sub").to_parquet(out / "pool.parquet", index=False)
    new = pairs[["window", "name_id", "n_names"]].astype("int32")
    pd.concat([pd.read_parquet(old / "pairs.parquet").astype("int32"), new], ignore_index=True) \
        .to_parquet(out / "pairs.parquet", index=False)
    t = tot[(tot["variant"] == "full") & (tot["key"] == "suffix")]
    print(t.groupby(["tool", "lab"]).agg(captures=("capture", "nunique"), eligible=("eligible", "sum"),
                                         sampled=("sampled", "sum")).to_string())
    print(pool.groupby("source").size().to_string())
    print(f"{len(uniq):,} distinct subdomain parts", flush=True)


if __name__ == "__main__":
    main()
