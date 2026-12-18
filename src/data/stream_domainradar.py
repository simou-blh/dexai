"""Names of the benign DomainRadar files (docs/dataset_domainradar.md), read as a stream.

Keeps only the top-level domain_name of each record. The raw bytes are hashed and
dropped, never stored. A lost connection is resumed at the same byte. Stops if the
size, the MD5 or the number of names differs from the published values.
Output: data/processed/v3/domainradar_<source>.parquet (git-ignored).

    python -I scripts/run_isolated.py src.data.stream_domainradar cesnet|umbrella
"""
import hashlib
import re
import sys
import time
import urllib.request

import pandas as pd

from src.data.download_korving import UA
from src.data.inspect_quality import ROOT, load_config

URL = "https://zenodo.org/api/records/13330074/files/benign_{}.json/content"
FILES = {"cesnet": (6437047412, "cea8cbe33ec308f76c5ecf3ef6a6219e", 461338),
         "umbrella": (6075400719, "41e340c0714d7455494c0f893193cb5e", 368956)}
NAME = re.compile(rb'\n\t"domain_name": "([^"\n]*)"')
TAIL = 4096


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


def blocks(url, size, opener=urllib.request.urlopen, retries=20):
    """Yield the file in order; after an error, continue at the first missing byte."""
    pos = failures = 0
    while pos < size:
        try:
            req = urllib.request.Request(url, headers={**UA, "Range": f"bytes={pos}-"})
            with opener(req, timeout=120) as r:
                if r.status != 206 and pos:
                    raise SystemExit("the server ignored the resume position; stop")
                while block := r.read(1 << 20):
                    pos += len(block)
                    failures = 0
                    yield block
        except OSError as e:
            print(f"retry at {pos:,}: {e}", flush=True)
        if pos < size:
            failures += 1
            if failures > retries:
                raise SystemExit("too many failures without progress; stop")
            time.sleep(min(5 * failures, 60))


def main(source):
    size, md5, count = FILES[source]
    out = ROOT / load_config()["paths"]["processed_dir"] / "v3" / f"domainradar_{source}.parquet"
    out.parent.mkdir(parents=True, exist_ok=True)
    h, reader, seen = hashlib.md5(), NameReader(), 0
    for b in blocks(URL.format(source), size):
        h.update(b)
        reader.feed(b)
        if (seen + len(b)) // 2**29 > seen // 2**29:
            print(f"{source}: {(seen + len(b)) / 1e9:.1f} GB, {len(reader.names):,} names", flush=True)
        seen += len(b)
    if seen != size or h.hexdigest() != md5:
        raise SystemExit(f"{source}: size or MD5 differs from the published value; nothing saved")
    if len(reader.names) != count:
        raise SystemExit(f"{source}: {len(reader.names):,} names, published {count:,}; nothing saved")
    names = pd.Series(reader.names).str.lower().str.rstrip(".").drop_duplicates()
    names.to_frame("name").to_parquet(out, index=False)
    print(f"{source}: MD5 ok, {count:,} records, {len(names):,} distinct names saved", flush=True)


if __name__ == "__main__":
    main(sys.argv[1])
