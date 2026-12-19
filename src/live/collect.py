"""Add the queries of a capture file to a rotating log. It never captures anything itself.

Used by scripts/live_capture.ps1, and by hand for captures of an authorized server you own.

    python -I scripts/run_isolated.py src.live.collect add <capture> <label>
    python -I scripts/run_isolated.py src.live.collect expect <capture> <name>
"""
import sys
from pathlib import Path

from src.live import log, reader


def add(capture, label, root=log.LIVE):
    d = reader.read_pcap(Path(capture).read_bytes())
    log.append(list(zip(d["ts"], d["name"])), log.folder(label, root))
    return len(d)


if __name__ == "__main__":
    command, capture, value = sys.argv[1:4]
    if command == "add":
        print(add(capture, value))
    elif command == "expect":
        raise SystemExit(0 if value.lower() in set(reader.read_pcap(Path(capture).read_bytes())["name"]) else 1)
    else:
        raise SystemExit("unknown command")
