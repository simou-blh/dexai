"""Download Korving-F dns-tunnel-dataset archives (blind test, docs/blind_test_protocol.md).

Pinned to the commit that added the MIT licence (COMMIT). For every scenario
folder, the archive `<id>_full_dataset.tar.gz` and its `.metadata` go into a
new folder data/raw/korving_f/<group>/<id>/ (git-ignored). Nothing is
extracted or run here. File names, sizes and SHA-256 are written to
results/tables/blind_korving_files.csv. Existing files with the expected
size are kept (resumable).

Run from the project root:  python -m src.data.download_korving
"""
import hashlib
import json
import time
import urllib.request

import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT

REPO = "Korving-F/dns-tunnel-dataset"
COMMIT = "9b47c3fcc570769dcebe762df1d50dfe77dadedf"   # "Add MIT License to the project"
GROUPS = ("dns_tunnel_c2", "dns_tunnel_file_transfer")
DEST = ROOT / "data" / "raw" / "korving_f"
UA = {"User-Agent": "generic-client"}


def get(url, timeout=120):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def wanted(tree):
    """(path, size) of every scenario archive and .metadata at the pinned commit."""
    out = []
    for x in tree:
        parts = x["path"].split("/")
        if x["type"] != "blob" or len(parts) != 3 or parts[0] not in GROUPS:
            continue
        if parts[2] == ".metadata" or parts[2] == f"{parts[1]}_full_dataset.tar.gz":
            out.append((x["path"], int(x["size"])))
    return sorted(out)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main():
    tree = json.loads(get(f"https://api.github.com/repos/{REPO}/git/trees/{COMMIT}?recursive=1"))
    if tree.get("truncated"):
        raise SystemExit("GitHub tree listing is truncated; stop")
    files = wanted(tree["tree"])
    n_arch = sum(p.endswith(".tar.gz") for p, _ in files)
    print(f"{len(files)} files ({n_arch} archives, {sum(s for _, s in files) / 1e6:.0f} MB)", flush=True)
    rows = []
    for i, (path, size) in enumerate(files, 1):
        dest = DEST / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        if not (dest.exists() and dest.stat().st_size == size):
            for attempt in range(3):
                try:
                    data = get(f"https://raw.githubusercontent.com/{REPO}/{COMMIT}/{path}")
                    break
                except OSError as e:
                    print(f"retry {attempt + 1} for {path}: {e}", flush=True)
                    time.sleep(5)
            else:
                raise SystemExit(f"download failed: {path}")
            if len(data) != size:
                raise SystemExit(f"size mismatch for {path}: {len(data)} != {size}")
            dest.write_bytes(data)
        rows.append({"path": path, "size": size, "sha256": sha256(dest)})
        if i % 20 == 0:
            print(f"{i}/{len(files)}", flush=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).assign(commit=COMMIT).to_csv(OUT_DIR / "blind_korving_files.csv", index=False)
    print(f"Saved {OUT_DIR / 'blind_korving_files.csv'}")


if __name__ == "__main__":
    main()
