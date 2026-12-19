"""Rotating CSV of query times and names in data/live/<label>/ (git-ignored). No address, no query type, no answer."""
import csv
import re
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from src.data.inspect_quality import ROOT

LIVE = ROOT / "data" / "live"
MAX_BYTES, MAX_FILES = 5_000_000, 20             # about 100 MB at most; the oldest file is deleted


def folder(label, root=LIVE):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", label):
        raise ValueError("a label has only small letters, digits and hyphens")
    return Path(root) / label


def files(d):
    return sorted(Path(d).glob("queries_*.csv"))


def append(rows, d, now=None, max_bytes=MAX_BYTES, max_files=MAX_FILES):
    """rows: (time, name). Starts a new file when the last one is full and deletes the oldest ones."""
    d = Path(d)
    d.mkdir(parents=True, exist_ok=True)
    old = files(d)
    if old and old[-1].stat().st_size < max_bytes:
        f = old[-1]
    else:
        f = d / f"queries_{(now or datetime.now(timezone.utc)).strftime('%Y%m%dT%H%M%S%f')}.csv"
    new = not f.exists()
    with open(f, "a", newline="", encoding="utf-8") as h:
        csv.writer(h).writerows(([("ts", "name")] if new else []) + [(f"{t:.6f}", n) for t, n in rows])
    for x in files(d)[:-max_files]:
        x.unlink()
    return f


def read(d):
    parts = [pd.read_csv(f, dtype={"name": str}, keep_default_na=False) for f in files(d)]
    if not parts:
        return pd.DataFrame({"ts": pd.Series(dtype=float), "name": pd.Series(dtype=object)})
    return pd.concat(parts, ignore_index=True).drop_duplicates(["ts", "name"])


def labels(root=LIVE):
    """Sources that have a log."""
    return sorted(p.name for p in Path(root).iterdir() if p.is_dir() and files(p)) if Path(root).exists() else []
