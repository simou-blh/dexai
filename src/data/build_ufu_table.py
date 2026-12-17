"""Build the query table of UFU-Do53-EXF (independent evaluation data).

Same unit and same parser as build_query_table: UDP/53 DNS queries (no
responses). Labels follow the dataset authors: the capture scenario, read from
the file name. Queries are aggregated to unique names per capture file.

Input : data/raw/UFU-EXF/Do53/**/*.pcap*   (extracted archive, never modified)
Output: data/processed/ufu_queries.parquet (git-ignored)
Columns: qname, n_queries, source_file, label

Run from the project root:  python -m src.data.build_ufu_table
"""
from collections import Counter

import dpkt
import pandas as pd

from src.data.inspect_exfil_rule import TRUNC
from src.data.inspect_pcap import get_ip, open_reader
from src.data.inspect_pcap_failures import manual_question
from src.data.inspect_quality import OUT_DIR, ROOT, load_config


def label_from_name(name):
    low = name.lower()
    exfil, benign = "exfil" in low, "benign" in low
    if exfil == benign:
        raise ValueError(f"cannot read the scenario from the file name: {name}")
    return int(exfil)


def read_names(path):
    names, st = Counter(), Counter()
    with open(path, "rb") as f:
        reader, _ = open_reader(f)
        dlt = reader.datalink()
        packets = iter(reader)
        while True:
            try:
                _, buf = next(packets)
            except StopIteration:
                break
            except (dpkt.Error, ValueError):
                st["capture_ends_early"] += 1
                break
            st["packets"] += 1
            try:
                ip = get_ip(dlt, buf)
                if ip is None or not isinstance(ip.data, dpkt.udp.UDP) or ip.data.dport != 53:
                    continue
                mq = manual_question(bytes(ip.data.data))
            except Exception:
                st["unparsed"] += 1
                continue
            if mq is None or mq[0] != 0:
                continue
            name = mq[2]
            if name.endswith(TRUNC):
                st["truncated"] += 1
                name = name[:-len(TRUNC)]
            st["queries"] += 1
            names[name] += 1
    return names, st


def main():
    cfg = load_config()
    raw = ROOT / cfg["datasets"]["ufu_exf"]["raw_path"] / "Do53"
    proc = ROOT / cfg["paths"]["processed_dir"]
    proc.mkdir(parents=True, exist_ok=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s, flush=True)
        lines.append(str(s))

    files = sorted(p for p in raw.rglob("*") if p.suffix.lower() in (".pcap", ".pcapng", ".cap"))
    if not files:
        raise SystemExit(f"no captures found under {raw}")
    frames, stats = [], []
    for p in files:
        rel = str(p.relative_to(raw))
        names, st = read_names(p)
        lab = label_from_name(p.name)
        print(f"{rel}: {dict(st)}", flush=True)
        frames.append(pd.DataFrame({"qname": list(names), "n_queries": list(names.values()),
                                    "source_file": rel, "label": lab}))
        stats.append({"file": rel, "label": lab, "unique_names": len(names),
                      **{k: st[k] for k in ("packets", "queries", "truncated", "unparsed",
                                            "capture_ends_early")}})
    df = pd.concat(frames, ignore_index=True)
    df.to_parquet(proc / "ufu_queries.parquet", index=False)

    summ = pd.DataFrame(stats)
    summ.to_csv(OUT_DIR / "ufu_query_table_summary.csv", index=False)
    pd.set_option("display.width", 220)
    out("=== UFU-Do53-EXF: QUERIES PER CAPTURE (label = capture scenario) ===")
    out(summ.to_string(index=False))
    out()
    out("=== UNIQUE NAMES AND LENGTH BY LABEL ===")
    g = df.groupby("label")
    out(g["n_queries"].agg(names="size", queries="sum").to_string())
    out(df.assign(len=df["qname"].str.len()).groupby("label")["len"].describe().to_string())
    out()
    out("=== MOST FREQUENT PARENT DOMAINS (last two labels) BY LABEL ===")
    df["parent"] = df["qname"].str.lower().str.split(".").str[-2:].str.join(".")
    for lab in (0, 1):
        s = df[df["label"] == lab].groupby("parent")["n_queries"].sum()
        out(f"label {lab}: " + s.sort_values(ascending=False).head(8).to_dict().__repr__())
    p = OUT_DIR / "ufu_query_table_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {p}")


if __name__ == "__main__":
    main()
