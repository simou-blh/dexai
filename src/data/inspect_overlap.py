"""Phase 1, step 3: label-overlap diagnostic for the stateless table (read-only).

Question: how much of the folder-derived "attack" class has feature vectors
that are also present in the benign class? Timestamp is always excluded.

Run from the project root:  python -m src.data.inspect_overlap
"""
import pandas as pd

from src.data.inspect_quality import (OUT_DIR, PROV, ROOT, kind_of,
                                      load_config, provenance, row_key)

SHOW = ["FQDN_count", "subdomain_length", "entropy", "labels", "len",
        "longest_word", "sld"]
DROP_TEXT = ["timestamp", "longest_word", "sld"]


def load_stateless(raw):
    frames = []
    for p in sorted(raw.rglob("*.csv")):
        if kind_of(p.name) != "stateless":
            continue
        df = pd.read_csv(p, low_memory=False)
        for k, v in provenance(p.relative_to(raw)).items():
            df[k] = v
        frames.append(df)
    return pd.concat(frames, ignore_index=True)


def analyse(df, cols, title, out, per_file):
    d = df.copy()
    d["_k"] = row_key(d, cols)
    benign_keys = set(d.loc[d["label"] == "benign", "_k"])
    attack_keys = set(d.loc[d["label"] == "attack", "_k"])
    att = d[d["label"] == "attack"].copy()
    att["_shared"] = att["_k"].isin(benign_keys)
    ben = d[d["label"] == "benign"]

    out("=" * 70)
    out(f"KEY = {title}  ({len(cols)} columns)")
    out("=" * 70)
    out(f"attack rows: {len(att)}   unique attack vectors: {att['_k'].nunique()}")
    out(f"attack rows whose vector also occurs in benign: "
        f"{int(att['_shared'].sum())} ({att['_shared'].mean() * 100:.1f}%)")
    excl = att[~att["_shared"]]
    out(f"attack-exclusive rows: {len(excl)}   "
        f"unique attack-exclusive vectors: {excl['_k'].nunique()}")
    in_att = int(ben["_k"].isin(attack_keys).sum())
    out(f"benign rows: {len(ben)}   unique benign vectors: {ben['_k'].nunique()}")
    out(f"benign rows whose vector also occurs in attack: {in_att} "
        f"({in_att / len(ben) * 100:.1f}%)")
    out()

    pf = att.groupby("source_file").agg(
        rows=("_k", "size"),
        unique_vectors=("_k", "nunique"),
        shared_with_benign_pct=("_shared", lambda s: round(s.mean() * 100, 1)),
    )
    out("per attack file:")
    out(pf.to_string())
    out()
    per_file.append(pf.assign(keyset=title).reset_index())

    benign_counts = ben.groupby("_k").size()
    for label, sub in (("TOP 10 ATTACK VECTORS (by rows)", att),
                       ("TOP 10 ATTACK-EXCLUSIVE VECTORS (by rows)", excl)):
        if sub.empty:
            out(f"{label}: none")
            continue
        top = sub.groupby("_k").size().sort_values(ascending=False).head(10)
        rep = (sub.drop_duplicates("_k").set_index("_k")
                  .loc[top.index, [c for c in SHOW if c in sub.columns]])
        rep.insert(0, "attack_rows", top)
        rep.insert(1, "benign_rows",
                   benign_counts.reindex(top.index).fillna(0).astype(int))
        out(label)
        out(rep.to_string())
        out()


def main():
    cfg = load_config()
    raw = ROOT / cfg["datasets"]["cic_bell_dns_exf_2021"]["raw_path"]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s)
        lines.append(str(s))

    df = load_stateless(raw)
    feats = [c for c in df.columns if c not in PROV]
    per_file = []
    analyse(df, [c for c in feats if c != "timestamp"],
            "all stateless columns except timestamp", out, per_file)
    analyse(df, [c for c in feats if c not in DROP_TEXT],
            "numeric columns only (no timestamp, sld, longest_word)", out, per_file)

    pd.concat(per_file).to_csv(OUT_DIR / "phase1_overlap_per_file.csv", index=False)
    path = OUT_DIR / "phase1_overlap_report.txt"
    path.write_text("\n".join(lines), encoding="utf-8")
    out(f"Saved: {path}")


if __name__ == "__main__":
    main()