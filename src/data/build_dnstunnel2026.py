"""DNSTunnel2026 raw records -> window tables (docs/blind_test_protocol_dnstunnel2026.md).

Written before the dataset was downloaded; run it only after the user's go.
download: one file, in resumable parts, MD5 checked, kept in data/raw/ (git-ignored).
events:   reads four columns as a stream and splits the rows into 64 files, so that
          one (company, suffix) group is always in one file.
windows:  same names, suffix rule and 60-second windows as in training; every
          eligible window is kept. Output: data/processed/dnstunnel2026/ (git-ignored).
Stops, without guessing, if a column, a label value or a time cannot be read, or if
the times have no seconds. Prints counts only, never a name.

    python -I scripts/run_isolated.py src.data.build_dnstunnel2026 download|events|windows [seconds]
"""
import hashlib
import json
import shutil
import sys
import time
import zlib
from concurrent.futures import ThreadPoolExecutor

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from src.data.inspect_quality import ROOT, load_config
from src.data.stream_domainradar import CONNECTIONS, PART, fetch_part, read_parts
from src.tunnel.layers import static_features
from src.tunnel.windows import MIN_QUERIES, WINDOW, build_windows, split_name

URL = "https://zenodo.org/api/records/23326431/files/raw_records_2025-02-26_2025-02-28.masked.csv.gz/content"
SIZE, MD5 = 1761117130, "c2ea9f7d91b3429921e2e76324760b76"
RAW = ROOT / "data" / "raw" / "dnstunnel2026"
COLUMNS = {"fqdn": "name", "date": "ts", "istunneldata": "tunnel", "companyuid": "company"}
LABELS = {"1": True, "true": True, "1.0": True, "0": False, "false": False, "0.0": False}
BUCKETS, NO_CAP = 64, 10**9


def out_dir():
    return ROOT / load_config()["paths"]["processed_dir"] / "dnstunnel2026"


def download(seconds=1e9):
    parts, target = RAW / "parts", RAW / "raw_records.csv.gz"
    parts.mkdir(parents=True, exist_ok=True)
    n, deadline = -(-SIZE // PART), time.monotonic() + seconds
    with ThreadPoolExecutor(CONNECTIONS) as ex:
        ok = sum(ex.map(lambda i: fetch_part(URL, SIZE, i, parts, deadline), range(n)))
    print(f"{ok} of {n} parts", flush=True)
    if ok < n:
        raise SystemExit(3)
    h = hashlib.md5()
    with open(target, "wb") as f:
        for b in read_parts(parts, n):
            h.update(b)
            f.write(b)
    if h.hexdigest() != MD5 or target.stat().st_size != SIZE:
        raise SystemExit("size or MD5 differs from the published value")
    shutil.rmtree(parts)
    print("MD5 ok")


def find_columns(header):
    """Published field -> column of the file, ignoring case, spaces and underscores."""
    norm = {"".join(ch for ch in str(c).lower() if ch.isalnum()): c for c in header}
    missing = [k for k in COLUMNS if k not in norm]
    if missing:
        raise SystemExit(f"columns not found: {missing}; amend the protocol before any score")
    return {norm[k]: v for k, v in COLUMNS.items()}


def clean(chunk):
    """Lower-case names, seconds since 1970, boolean label. Rows without a name are dropped."""
    d = chunk[chunk["name"].notna()].copy()
    label = d["tunnel"].astype(str).str.strip().str.lower().map(LABELS)
    if label.isna().any():
        raise SystemExit("unknown label value; amend the protocol before any score")
    ts = pd.to_datetime(d["ts"], utc=True, errors="coerce")
    if ts.isna().any():
        raise SystemExit("unreadable time; amend the protocol before any score")
    return pd.DataFrame({"ts": (ts - pd.Timestamp(0, tz="UTC")).dt.total_seconds().to_numpy(float),
                         "name": d["name"].astype(str).str.lower().str.rstrip(".").to_numpy(object),
                         "company": d["company"].astype(str).to_numpy(object), "tunnel": label.to_numpy(bool)})


def bucket_of(d):
    code, uniq = pd.factorize(d["name"])
    suffix = np.array([split_name(q)[1] for q in uniq], dtype=object)[code]
    key = pd.Series(d["company"].to_numpy(object) + "|" + suffix)
    code, uniq = pd.factorize(key)
    return np.array([zlib.crc32(k.encode("utf-8", "replace")) % BUCKETS for k in uniq])[code]


def events(source=None, out=None, chunksize=500_000):
    source, out = source or RAW / "raw_records.csv.gz", out or out_dir()
    (out / "events").mkdir(parents=True, exist_ok=True)
    header = pd.read_csv(source, nrows=0).columns
    names = find_columns(header)
    stats, writers = {"rows": 0, "no_name": 0, "tunnel": 0, "with_seconds": 0}, {}
    try:
        for chunk in pd.read_csv(source, usecols=list(names), dtype=str, chunksize=chunksize):
            d = clean(chunk.rename(columns=names))
            stats["rows"] += len(chunk)
            stats["no_name"] += len(chunk) - len(d)
            stats["tunnel"] += int(d["tunnel"].sum())
            stats["with_seconds"] += int((d["ts"] % 60 != 0).sum())
            for b, g in d.groupby(bucket_of(d)):
                t = pa.Table.from_pandas(g, preserve_index=False)
                if b not in writers:
                    writers[b] = pq.ParquetWriter(out / "events" / f"{b:02d}.parquet", t.schema)
                writers[b].write_table(t)
            if stats["rows"] % 10_000_000 < chunksize:
                print(f"{stats['rows']:,} rows", flush=True)
    finally:
        for w in writers.values():
            w.close()
    print(stats, flush=True)
    if stats["with_seconds"] < 0.5 * stats["rows"]:
        raise SystemExit("the times have no seconds; amend the protocol before any score")
    (out / "events.json").write_text(json.dumps(stats), encoding="utf-8")


def bucket_windows(d):
    """Eligible windows of one bucket with company, suffix and tunnel records; pairs; distinct names."""
    w, pairs, tot = build_windows(d["ts"], d["company"], d["name"], np.zeros(len(d)), 0.0, "suffix", NO_CAP, 42)
    code, uniq = pd.factorize(d["name"].to_numpy(object))
    sfx = np.array([split_name(q)[1] for q in uniq], dtype=object)[code]
    k = pd.DataFrame({"c": pd.factorize(d["company"].to_numpy(object))[0], "s": pd.factorize(sfx)[0],
                      "w": np.floor(d["ts"].to_numpy(float) / WINDOW).astype(np.int64),
                      "company": d["company"].to_numpy(object), "suffix": sfx, "tunnel": d["tunnel"].to_numpy(int)})
    g = k.groupby(["c", "s", "w"], sort=True).agg(company=("company", "first"), suffix=("suffix", "first"),
                                                 n=("tunnel", "size"), tunnel=("tunnel", "sum"))
    g = g[g["n"] >= MIN_QUERIES].reset_index(drop=True)
    if not np.array_equal(g["n"].to_numpy(), w["n_queries"].to_numpy()):
        raise SystemExit("window order differs; stop")
    w = w[["n_queries", "active_s", "n_unique"]].assign(company=g["company"], suffix=g["suffix"], tunnel_queries=g["tunnel"])
    return w, pairs, tot


def windows(out=None):
    out = out or out_dir()
    for part in ("windows", "pairs", "names", "static"):
        (out / part).mkdir(exist_ok=True)
    tot, tunnels = {"windows": 0, "eligible": 0}, []
    for f in sorted((out / "events").glob("*.parquet")):
        d = pd.read_parquet(f)
        w, p, t = bucket_windows(d)
        tot = {k: tot[k] + t[k] for k in tot}
        n = d.groupby(["company", "name"], sort=False).agg(tunnel=("tunnel", "max")).reset_index()
        n["sub"] = [split_name(q)[0] for q in n["name"]]
        subs = pd.Index(pd.unique(pd.concat([p["sub"], n["sub"]], ignore_index=True)))
        p["sub_id"], n["sub_id"] = subs.get_indexer(p["sub"]), subs.get_indexer(n["sub"])
        x = d[d["tunnel"]]
        if len(x):
            x = x.assign(suffix=[split_name(q)[1] for q in x["name"]])
            tunnels.append(x.groupby(["company", "suffix"]).agg(
                queries=("ts", "size"), names=("name", "nunique"), first=("ts", "min"), last=("ts", "max"),
                median_gap=("ts", lambda s: float(np.median(np.diff(np.sort(s)))) if len(s) > 1 else np.nan)).reset_index())
        w.to_parquet(out / "windows" / f.name, index=False)
        p.drop(columns="sub").to_parquet(out / "pairs" / f.name, index=False)
        n.drop(columns="sub").to_parquet(out / "names" / f.name, index=False)
        pd.DataFrame({"sub": subs}).to_parquet(out / "static" / f.name, index=False)
        np.save(out / "static" / f"{f.stem}.npy", static_features(list(subs)).astype(np.float32))
        print(f"{f.stem}: {t}", flush=True)
    t = pd.concat(tunnels, ignore_index=True) if tunnels else pd.DataFrame()
    t.insert(0, "tunnel_id", range(1, len(t) + 1))
    t.to_parquet(out / "tunnels.parquet", index=False)
    (out / "windows.json").write_text(json.dumps(tot), encoding="utf-8")
    print(f"{tot}; {len(t)} tunnels", flush=True)


if __name__ == "__main__":
    {"download": lambda *a: download(*map(float, a)), "events": events, "windows": windows}[sys.argv[1]](*sys.argv[2:3])
