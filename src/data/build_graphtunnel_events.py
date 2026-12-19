"""DNS query events of the GraphTunnel captures. Same reader and rules as for Tu et al. (build_tu_events).

Output: data/processed/graphtunnel/<group>.parquet (git-ignored) with ts, src (a number,
not the address), name; counts only in results/tables/blind_graphtunnel_counts.csv.
In a tunnel capture only the tunnel is kept. A tunnel with exactly the same distinct
names as an earlier one is the same recording and is dropped. No model is used here.

    python -I scripts/run_isolated.py src.data.build_graphtunnel_events
"""
from collections import Counter

import numpy as np
import pandas as pd

from src.data.build_tu_events import normalise, queries, tunnel_mask
from src.data.download_graphtunnel import target
from src.data.inspect_quality import OUT_DIR, ROOT, load_config


def folder():
    return ROOT / load_config()["paths"]["processed_dir"] / "graphtunnel"


def read_group(paths):
    """Events of the captures of one group in time order, with one numbering of the sources."""
    ts, src, names, codes, seen, st = [], [], [], {}, {}, Counter()
    for p in paths:
        with open(p, "rb") as f:
            for t, s, q, _ in queries(f, st):
                n = normalise(q)
                if n is None:
                    st["pointer_names"] += 1
                    continue
                ts.append(t)
                src.append(codes.setdefault(s, len(codes)))
                names.append(seen.setdefault(n, n))
    d = pd.DataFrame({"ts": np.array(ts, float), "src": np.array(src, int), "name": np.array(names, dtype=object)})
    return d.sort_values("ts", kind="stable").reset_index(drop=True), st


def main():
    files = pd.read_csv(OUT_DIR / "blind_graphtunnel_files.csv")
    out, rows, sets = folder(), [], {}
    out.mkdir(parents=True, exist_ok=True)
    for (group, tool), g in files.groupby(["group", "tool"], sort=True):
        d, st = read_group([target(p) for p in g["path"]])
        if d.empty:
            raise SystemExit(f"{group}: no DNS query found; stop")
        r = {"group": group, "tool": tool, "files": len(g), "queries": len(d), "sources": d["src"].nunique(),
             "names": d["name"].nunique(), "hours": round((d["ts"].iloc[-1] - d["ts"].iloc[0]) / 3600, 2),
             "clock_hours_with_traffic": int((d["ts"] // 3600).nunique()),
             **{k: st[k] for k in ("udp_queries", "tcp_queries", "unparsed", "ends_early", "pointer_names")}}
        r["kept"] = True
        if tool != "benign":
            mask, r["tunnel_name_share"], r["tunnel_senders"] = tunnel_mask(d["src"].to_numpy(), d["name"].to_numpy())
            d = d[mask].reset_index(drop=True)
            same = [k for k, v in sets.items() if v == set(d["name"])]
            r["kept"], sets[group] = not same, set(d["name"])
        r["kept_queries"], r["kept_names"] = len(d), d["name"].nunique()
        if r["kept"]:
            d.to_parquet(out / f"{group.replace('/', '__')}.parquet", index=False)
        rows.append(r)
        print(f"{group}: {r['kept_queries']:,} of {r['queries']:,} queries, {r['sources']} sources, kept={r['kept']}", flush=True)
    pd.DataFrame(rows).to_csv(OUT_DIR / "blind_graphtunnel_counts.csv", index=False)


if __name__ == "__main__":
    main()
