"""Download the three multilabel files of Bubnov v2 (docs/blind_test_protocol_bubnov.md).

Only these three files, into data/raw/bubnov_v2/ (git-ignored). A file whose
SHA-256 differs from the published one stops the test and is not written.

Run from the project root, after the freeze commit:  python -m src.data.download_bubnov
"""
import hashlib
import json

from src.data.download_korving import get
from src.data.inspect_quality import ROOT

API = "https://data.mendeley.com/public-api/datasets/mzn9hvdcxg"
DEST = ROOT / "data" / "raw" / "bubnov_v2"
FILES = {
    "dtqbc-m-train.csv": (5190155, "d004806631bc38981d79d63d914e7074e1c9076887c5cff67d59537009155599"),
    "dtqbc-m-val.csv": (2607067, "e173cfb286222d59621b754edd223660c53aad770e579abe90b35e07e401e50d"),
    "dtqbc-m-test.csv": (3989244, "48f109f501e01696e78d22623e4f7938784071219acbf8924ea2211f3473a4f8"),
}


def verify(name, data):
    size, digest = FILES[name]
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit(f"{name}: size or SHA-256 differs from the published value; stop")


def main():
    listing = json.loads(get(API))
    urls = {f["filename"]: f["content_details"]["download_url"] for f in listing["files"]}
    missing = [n for n in FILES if n not in urls]
    if missing:
        raise SystemExit(f"not listed by the publisher: {missing}")
    DEST.mkdir(parents=True, exist_ok=True)
    for name in FILES:
        path = DEST / name
        data = path.read_bytes() if path.exists() else get(urls[name])
        verify(name, data)
        path.write_bytes(data)
        print(f"{name}: {len(data):,} bytes, SHA-256 as published", flush=True)


if __name__ == "__main__":
    main()
