"""Names of the benign DomainRadar files (docs/dataset_domainradar.md), read as a stream.

Keeps only the top-level domain_name of each record. The file is fetched in parts
(data/raw/domainradar/<source>/, git-ignored) over four connections, so a stopped run
continues where it ended. The parts are then read in order, hashed, and deleted after
the names are saved. Stops if the size, the MD5 or the number of names differs from
the expected values. Output: data/processed/v3/domainradar_<source>.parquet.

    python -I scripts/run_isolated.py src.data.stream_domainradar cesnet|umbrella [seconds]

Exit code 3: the time limit was reached before all parts were there; run it again.
"""
import hashlib
import re
import shutil
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import pandas as pd

from src.data.download_korving import UA
from src.data.inspect_quality import ROOT, load_config

URL = "https://zenodo.org/api/records/13330074/files/benign_{}.json/content"
# number of records: the description says 461,338 for cesnet; the file (MD5 ok) holds 461,388
FILES = {"cesnet": (6437047412, "cea8cbe33ec308f76c5ecf3ef6a6219e", 461388),
         "umbrella": (6075400719, "41e340c0714d7455494c0f893193cb5e", 368956)}
NAME = re.compile(rb'\n\t"domain_name": "([^"\n]*)"')
TAIL = 4096
PART = 32 << 20
CONNECTIONS = 4


class NameReader:
    """Collects names from consecutive blocks; a name cut by a block border is read once."""

    def __init__(self):
        self.names, self.rest = [], b""

    def feed(self, block):
        data, end = self.rest + block, 0
        for m in NAME.finditer(data):
            self.names.append(m.group(1).decode("utf-8", "replace"))
            end = m.end()
        self.rest = data[max(end, len(data) - TAIL):]


def fetch_part(url, size, i, folder, deadline, opener=urllib.request.urlopen, retries=8):
    """Save part i. Returns True if it is complete. A part is renamed only when it has its full length."""
    start, end = i * PART, min((i + 1) * PART, size) - 1
    done, tmp = folder / f"{i:05d}", folder / f"{i:05d}.tmp"
    if done.exists():
        return True
    for attempt in range(retries):
        have = tmp.stat().st_size if tmp.exists() else 0
        try:
            if have < end - start + 1:
                req = urllib.request.Request(url, headers={**UA, "Range": f"bytes={start + have}-{end}"})
                with opener(req, timeout=60) as r, open(tmp, "ab") as f:
                    if r.status != 206:
                        raise SystemExit("the server ignored the requested range; stop")
                    while block := r.read(1 << 18):
                        f.write(block)
                        if time.monotonic() > deadline:
                            return False
            if tmp.stat().st_size == end - start + 1:
                tmp.rename(done)
                return True
        except OSError as e:
            print(f"part {i}: {e}", flush=True)
        if time.monotonic() > deadline:
            return False
        time.sleep(2 * (attempt + 1))
    return False


def read_parts(folder, n):
    for i in range(n):
        yield (folder / f"{i:05d}").read_bytes()


def main(source, seconds=1e9):
    size, md5, count = FILES[source]
    paths = load_config()["paths"]
    out = ROOT / paths["processed_dir"] / "v3" / f"domainradar_{source}.parquet"
    raw = ROOT / "data" / "raw" / "domainradar" / source
    out.parent.mkdir(parents=True, exist_ok=True)
    raw.mkdir(parents=True, exist_ok=True)
    n, deadline = -(-size // PART), time.monotonic() + seconds
    with ThreadPoolExecutor(CONNECTIONS) as ex:
        ok = sum(ex.map(lambda i: fetch_part(URL.format(source), size, i, raw, deadline), range(n)))
    print(f"{source}: {ok} of {n} parts", flush=True)
    if ok < n:
        raise SystemExit(3)
    h, reader, seen = hashlib.md5(), NameReader(), 0
    for b in read_parts(raw, n):
        h.update(b)
        reader.feed(b)
        seen += len(b)
    if seen != size or h.hexdigest() != md5:
        raise SystemExit(f"{source}: size or MD5 differs from the published value; nothing saved")
    if len(reader.names) != count:
        raise SystemExit(f"{source}: {len(reader.names):,} names, expected {count:,}; nothing saved")
    names = pd.Series(reader.names).str.lower().str.rstrip(".").drop_duplicates()
    names.to_frame("name").to_parquet(out, index=False)
    print(f"{source}: MD5 ok, {count:,} records, {len(names):,} distinct names saved", flush=True)
    shutil.rmtree(raw)


if __name__ == "__main__":
    main(sys.argv[1], *map(float, sys.argv[2:3]))
