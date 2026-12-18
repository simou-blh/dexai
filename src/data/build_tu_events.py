"""DNS query events of the Tu et al. captures, one capture at a time.

Keeps UDP queries to port 53 (QR = 0); every other packet is skipped. Output:
data/processed/tu_events/<capture>.parquet (git-ignored) with ts, src (number, not
the address), name, qtype, and results/tables/blind_tu_counts.csv with counts only
(no name, no address). In a tunnel capture only the tunnel is kept:
  - suffix group (rule of src.tunnel.windows) with the most distinct names;
  - client = the earliest sender among the addresses that sent at least half of
    those names (so that queries forwarded by a resolver are not counted twice).
No model is used here. The input is untrusted, run it isolated:
    python -I scripts/run_isolated.py src.data.build_tu_events
"""
import gc

import numpy as np
import pandas as pd

from src.data.build_tunnel_events import stream_queries
from src.data.download_tu import DEST
from src.data.inspect_exfil_rule import TRUNC
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.tunnel.windows import split_name, strip_dnscat


def normalise(name):
    """Lower case, no truncation marker, no literal dnscat. (as in training); None for a pointer name."""
    if name.endswith(".<ptr>"):
        return None
    if name.endswith(TRUNC):
        name = name[:-len(TRUNC)]
    return strip_dnscat(name.lower().rstrip("."))


def tunnel_mask(src, names):
    """Rows of the tunnel, share of distinct names in its suffix group, number of senders of that group."""
    names = np.asarray(names, dtype=object)
    codes, uniq = pd.factorize(names)
    sfx = np.array([split_name(q)[1] for q in uniq], dtype=object)
    top = pd.Series(sfx).value_counts().sort_index(kind="stable").sort_values(ascending=False, kind="stable").index[0]
    in_top = (sfx == top)[codes]
    d = pd.DataFrame({"src": np.asarray(src)[in_top], "c": codes[in_top]})
    n = d.groupby("src")["c"].nunique()
    big = n[n >= 0.5 * d["c"].nunique()].index
    pool = d[d["src"].isin(big)] if len(big) else d
    client = pool["src"].iloc[0]                         # rows are in capture order
    return in_top & (np.asarray(src) == client), float((sfx == top).mean()), len(n)


def main():
    files = pd.read_csv(OUT_DIR / "blind_tu_files.csv")
    out = ROOT / load_config()["paths"]["processed_dir"] / "tu_events"
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for r in files.itertuples():
        ts, src, names, qt, codes, seen = [], [], [], [], {}, {}
        pointer = truncated = 0
        with open(DEST / r.path.split("/")[-1], "rb") as f:
            for t, s, q, k in stream_queries(f):
                n = normalise(q)
                truncated += q.endswith(TRUNC)
                if n is None:
                    pointer += 1
                    continue
                ts.append(t)
                src.append(codes.setdefault(s, len(codes)))
                names.append(seen.setdefault(n, n))
                qt.append(k or 0)
        if not ts:
            raise SystemExit(f"{r.capture}: no DNS query found (link type or layout not handled); stop")
        order = np.argsort(np.array(ts), kind="stable")
        d = pd.DataFrame({"ts": np.array(ts)[order], "src": np.array(src, dtype="int32")[order],
                          "name": np.array(names, dtype=object)[order], "qtype": np.array(qt, dtype="int32")[order]})
        c = {"capture": r.capture, "tool": r.tool, "queries": len(d), "sources": len(codes), "pointer_names": pointer,
             "truncated_names": truncated, "distinct_names": d["name"].nunique(),
             "duration_s": float(d["ts"].iloc[-1] - d["ts"].iloc[0])}
        if r.tool != "benign":
            mask, c["tunnel_name_share"], c["tunnel_senders"] = tunnel_mask(d["src"].to_numpy(), d["name"].to_numpy())
            d = d[mask].reset_index(drop=True)
        c["kept_queries"], c["kept_names"] = len(d), d["name"].nunique()
        d.to_parquet(out / f"{r.capture}.parquet", index=False)
        rows.append(c)
        print(f"{len(rows)}/{len(files)} {r.capture}: {c['kept_queries']:,} of {c['queries']:,} queries", flush=True)
        del d, ts, src, names, qt, seen
        gc.collect()
    pd.DataFrame(rows).to_csv(OUT_DIR / "blind_tu_counts.csv", index=False)


if __name__ == "__main__":
    main()
