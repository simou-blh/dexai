"""Download the GraphTunnel captures (docs/blind_test_protocol_graphtunnel.md), pinned to COMMIT.

No licence file exists: the captures stay in data/raw/graphtunnel/ (git-ignored) and are
never redistributed. Every file must match its git blob id. A folder of parts is skipped
when the same folder name exists as one merged file.

Run from the project root, after the protocol commit:  python -m src.data.download_graphtunnel
"""
import hashlib
import json
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import pandas as pd

from src.data.download_korving import UA, get
from src.data.inspect_quality import OUT_DIR, ROOT

REPO = "ggyggy666/DNS-Tunnel-Datasets"
COMMIT = "e3dccb8a9481cc984592bcc6a018a376dc8e5fac"
DEST = ROOT / "data" / "raw" / "graphtunnel"
TOOLS = {"AndIodine": "AndIodine", "DNS-shell": "dnsshell", "dns2tcp": "dns2tcp", "dnscat2": "dnscat2", "dnspot": "dnspot",
         "iodine": "iodine", "tuns": "tuns", "cobalstrike": "cobaltstrike", "ozymandns": "ozymandns", "tcp-over-dns": "tcp-over-dns"}
NEW_TOOLS = ("AndIodine", "dnspot", "tcp-over-dns", "tuns")


def wanted(tree):
    """One row per capture file to read: path, size, blob, group ("normal", "wildcard" or one tunnel) and tool."""
    blobs = [x for x in sorted(tree, key=lambda x: x["path"]) if x["type"] == "blob" and x["path"].endswith((".pcap", ".pcapng"))]
    paths, rows = {x["path"] for x in blobs}, []
    for x in blobs:
        p = x["path"].split("/")
        if ".." in p:
            raise SystemExit("unsafe path; stop")
        if p[0] in ("normal", "wildcard"):
            group, tool = p[0], "benign"
        else:
            if len(p) == 3 and f"{p[0]}/{p[1]}.pcap" in paths:
                continue                                        # parts of a file that is also there in one piece
            group = f"{p[0]}/{p[1].rsplit('.', 1)[0]}"
            found = [t for k, t in TOOLS.items() if p[1].startswith(k)]
            if len(found) != 1:
                raise SystemExit(f"unknown tool: {x['path']}; stop and amend the protocol")
            tool = found[0]
        rows.append({"path": x["path"], "group": group, "tool": tool, "size": int(x["size"]), "blob": x["sha"]})
    return rows


def target(path):
    return DEST / path.replace("/", "__")


def fetch(row):
    dest = target(row["path"])
    part = dest.with_name(dest.name + ".part")
    for attempt in range(3):
        h = hashlib.sha1(b"blob %d\0" % row["size"])
        try:
            if dest.exists():
                h.update(dest.read_bytes())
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
    print(f"{len(rows)} captures, {sum(r['size'] for r in rows) / 1e6:.0f} MB", flush=True)
    with ThreadPoolExecutor(4) as ex:
        for i, name in enumerate(ex.map(fetch, rows), 1):
            if i % 10 == 0 or i == len(rows):
                print(f"{i}/{len(rows)} checked", flush=True)
    pd.DataFrame(rows).assign(commit=COMMIT).to_csv(OUT_DIR / "blind_graphtunnel_files.csv", index=False)


if __name__ == "__main__":
    main()
