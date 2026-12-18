"""Window and name tables of the two-layer detector (docs/two_layer_plan.md).

One capture at a time, from the event tables of CIC, UFU and Korving-F. Output in
data/processed/tunnel/ (git-ignored): windows.parquet, pairs.parquet (window,
name id, distinct names), names.parquet (name id -> subdomain part), pool.parquet
(names for Layer A); counts in results/tables/two_layer_counts.csv.
Variants: "full", and for tunnels the SYNTHETIC slow versions "thin10", "thin100"
(each query kept with probability 1/10 or 1/100).

Run from the project root:  python -m src.data.build_tunnel_windows
"""
import gc

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.tunnel.windows import KEYS, build_windows, name_pool, strip_dnscat

SEED = 42
CAP_TUNNEL, CAP_BENIGN = 300, 5_000
POOL_TUNNEL, POOL_BENIGN = 5_000, 60_000
THIN = {"full": 1.0, "thin10": 0.1, "thin100": 0.01}


def captures(proc):
    """Yield (lab, capture, tool, events) with events = ts, src, name, qtype."""
    e = pd.read_parquet(proc / "dns_events.parquet",
                        columns=["ts", "src_ip", "qname", "rule_label", "session", "folder_kind"])
    for s, g in e.groupby("session", sort=True):
        attack = g["folder_kind"].iloc[0] == "Attacks"
        g = g[g["rule_label"] == int(attack)]
        yield "CIC", s, "DNSExfiltrator" if attack else "benign", pd.DataFrame(
            {"ts": g["ts"].to_numpy(float), "src": g["src_ip"].to_numpy(),
             "name": g["qname"].astype(str).str.lower().to_numpy(object), "qtype": 0})
    del e
    k = pd.read_parquet(proc / "korving_events.parquet")
    meta = pd.read_parquet(proc / "korving_names.parquet", columns=["group", "scenario", "tool"]).drop_duplicates()
    meta = dict(zip(meta["group"] + "/" + meta["scenario"], meta["tool"]))
    for s, g in k.groupby("scenario", sort=True):
        yield "Korving", s, meta[s], pd.DataFrame(
            {"ts": g["ts"].to_numpy(float), "src": "client",
             "name": g["qname"].astype(str).str.lower().to_numpy(object), "qtype": g["qtype"].to_numpy()})
    del k
    for f in sorted((proc / "ufu_events").glob("*.parquet")):
        exfil = "exfil" in f.stem.lower()
        t = pq.read_table(f, columns=["ts", "src_ip", "qname", "label"],
                          read_dictionary=["qname", "src_ip"]).to_pandas()
        q = pq.read_table(proc / "ufu_qtypes" / f.name)["qtype"].to_numpy()
        if len(q) != len(t):
            raise SystemExit(f"{f.stem}: query types do not match the event table")
        keep = (t["label"] == int(exfil)).to_numpy()
        cats = t["qname"].cat.categories.astype(str).str.lower()
        if exfil:
            cats = [strip_dnscat(c) for c in cats]
        names = np.array(list(cats), dtype=object)[t["qname"].cat.codes.to_numpy()[keep]]
        out = pd.DataFrame({"ts": t["ts"].to_numpy(float)[keep],
                            "src": t["src_ip"].cat.codes.to_numpy()[keep], "name": names, "qtype": q[keep]})
        del t, cats, names
        yield "UFU", f.stem, "dnscat2" if exfil else "benign", out


def main():
    cfg = load_config()
    proc = ROOT / cfg["paths"]["processed_dir"]
    out = proc / "tunnel"
    out.mkdir(parents=True, exist_ok=True)
    wins, pairs, pool, totals, base = [], [], [], [], 0
    for lab, cap, tool, ev in captures(proc):
        benign = tool == "benign"
        t0 = float(ev["ts"].min())
        subs, empty, distinct = name_pool(ev["name"].to_numpy(), POOL_BENIGN if benign else POOL_TUNNEL, SEED)
        pool.append(pd.DataFrame({"lab": lab, "capture": cap, "tool": tool, "sub": subs}))
        for variant, keep in THIN.items():
            if benign and variant != "full":
                continue
            d = ev if keep == 1.0 else ev[np.random.default_rng(SEED).random(len(ev)) < keep]
            for key in KEYS:
                w, p, tot = build_windows(d["ts"], d["src"], d["name"], d["qtype"], t0, key,
                                          CAP_BENIGN if benign else CAP_TUNNEL, SEED)
                totals.append({"lab": lab, "capture": cap, "tool": tool, "key": key, "variant": variant,
                               "queries": len(d), "distinct_names": distinct, "empty_sub_share": empty, **tot})
                p["window"] += base
                w.insert(0, "window", np.arange(base, base + len(w)))
                for c, v in (("lab", lab), ("capture", cap), ("tool", tool), ("key", key), ("variant", variant)):
                    w[c] = v
                base += len(w)
                wins.append(w)
                pairs.append(p)
        if lab != "Korving":
            print(lab, cap, tool, f"{len(ev):,} queries", flush=True)
        del ev
        gc.collect()
    pairs, pool = pd.concat(pairs, ignore_index=True), pd.concat(pool, ignore_index=True)
    ids, names = pd.factorize(pd.concat([pairs["sub"], pool["sub"]], ignore_index=True))
    pairs["name_id"], pool["name_id"] = ids[:len(pairs)], ids[len(pairs):]
    pd.DataFrame({"sub": names}).to_parquet(out / "names.parquet", index=False)
    pairs[["window", "name_id", "n_names"]].astype("int32").to_parquet(out / "pairs.parquet", index=False)
    pool.drop(columns="sub").to_parquet(out / "pool.parquet", index=False)
    pd.concat(wins, ignore_index=True).to_parquet(out / "windows.parquet", index=False)
    tot = pd.DataFrame(totals)
    tot.to_csv(OUT_DIR / "two_layer_counts.csv", index=False)
    print(tot.groupby(["key", "variant", "lab", "tool"])[["windows", "eligible", "sampled", "client_hours"]]
          .agg(["count", "sum"]).iloc[:, [0, 1, 3, 5, 7]].to_string())
    print(f"{len(names):,} distinct subdomain parts, {len(pairs):,} window-name pairs")


if __name__ == "__main__":
    main()
