"""Download the captures of Tu et al. (docs/blind_test_protocol_tu.md), pinned to COMMIT.

No licence file exists: the captures stay in data/raw/tu/ (git-ignored) and are
never redistributed. Every file is streamed to disk and must match its git blob
id. Captures with the same blob id are kept once.

Run from the project root, after the protocol commit:  python -m src.data.download_tu
"""
import hashlib
import json
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import pandas as pd

from src.data.download_korving import UA, get
from src.data.inspect_quality import OUT_DIR, ROOT

REPO = "Utah1A/DNS-tunnelling-detection-by-fusing-encoding-feature-and-behavioral-feature"
COMMIT = "5d71ddeddf84f8a7c7a024ce40a92891235bc3ce"
DEST = ROOT / "data" / "raw" / "tu"
TOOLS = {"cobaltstrike": "cobaltstrike", "det": "det", "dns_shell": "dnsshell", "ozymandns": "ozymandns",
         "dns2tcp": "dns2tcp", "dnscat2": "dnscat2", "dnsexfiltrator": "DNSExfiltrator", "iodine": "iodine"}
BLIND = ("cobaltstrike", "det", "dnsshell", "ozymandns")


def wanted(tree):
    """One row per distinct capture: path, size, blob id, tool ("benign" for the benign folder)."""
    rows, seen = [], set()
    for x in sorted(tree, key=lambda x: x["path"]):
        p = x["path"].split("/")
        if x["type"] != "blob" or not p[-1].endswith((".pcap", ".pcapng")) or ".." in p or x["sha"] in seen:
            continue
        if p[1] == "base_benign_dataset":
            tool = "benign"
        elif p[1] == "base_malicious_dataset":
            tool = TOOLS[p[2]]
        else:
            raise SystemExit(f"unexpected folder {p[1]}: stop and amend the protocol")
        seen.add(x["sha"])
        rows.append({"capture": p[-1].rsplit(".", 1)[0], "tool": tool, "path": x["path"],
                     "size": int(x["size"]), "blob": x["sha"]})
    return rows


def fetch(row):
    """Stream one file to disk and check its git blob id; nothing large is held in memory."""
    dest = DEST / row["path"].split("/")[-1]
    part = dest.with_name(dest.name + ".part")
    for attempt in range(3):
        h = hashlib.sha1(b"blob %d\0" % row["size"])
        try:
            if dest.exists():
                with open(dest, "rb") as f:
                    for block in iter(lambda: f.read(1 << 20), b""):
                        h.update(block)
            else:
                req = urllib.request.Request(f"https://raw.githubusercontent.com/{REPO}/{COMMIT}/{row['path']}", headers=UA)
                with urllib.request.urlopen(req, timeout=120) as r, open(part, "wb") as f:
                    for block in iter(lambda: r.read(1 << 20), b""):
                        h.update(block)
                        f.write(block)
        except OSError as e:
            print(f"retry {attempt + 1} for {dest.name}: {e}", flush=True)
            time.sleep(5)
            continue
        if h.hexdigest() != row["blob"]:
            raise SystemExit(f"{dest.name}: content differs from the pinned commit; stop")
        if part.exists():
            part.replace(dest)
        return dest.name
    raise SystemExit(f"download failed: {row['path']}")


def main():
    tree = json.loads(get(f"https://api.github.com/repos/{REPO}/git/trees/{COMMIT}?recursive=1"))
    if tree.get("truncated"):
        raise SystemExit("GitHub tree listing is truncated; stop")
    rows = wanted(tree["tree"])
    DEST.mkdir(parents=True, exist_ok=True)
    print(f"{len(rows)} distinct captures, {sum(r['size'] for r in rows) / 1e6:.0f} MB", flush=True)
    with ThreadPoolExecutor(3) as ex:
        for i, name in enumerate(ex.map(fetch, rows), 1):
            print(f"{i}/{len(rows)} {name} ok", flush=True)
    pd.DataFrame(rows).assign(commit=COMMIT).to_csv(OUT_DIR / "blind_tu_files.csv", index=False)


if __name__ == "__main__":
    main()
