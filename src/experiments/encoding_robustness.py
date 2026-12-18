"""Experiment 10: SYNTHETIC encoding robustness (offline, no traffic).

Encoded query NAMES are generated as strings in memory from random bytes. Nothing
is sent: no DNS queries, no packets, no network calls. The names imitate how
tunnelling tools write data (base32, hexadecimal, dictionary words; base64url as
the reference used by DNSExfiltrator in the training data), are cut to the same
41 visible characters as CIC-Bell-DNS-EXF-2021, and are scored by FROZEN models
(trained once on the CIC training split, seed 42, never refit here).

Every name is malicious by construction, so the only metric that makes sense is
recall (share flagged MALICIOUS) and the share sent to REVIEW. These results are
synthetic and say nothing about real traffic or real tools.

Two layouts: "numbered" puts a decimal chunk number first ("12.<payload>"), like
the CIC attack names; "plain" has no number. The domain is example.com (reserved
for documentation, RFC 2606), usually removed by the 41-character cut.

Run from the project root:  python -m src.experiments.encoding_robustness
"""
import base64
import warnings

import joblib
import numpy as np
import pandas as pd

from src.data.build_features import lexical
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.reliability.selective_classification import decide

warnings.filterwarnings("ignore", category=FutureWarning)

VISIBLE = 41
DOMAIN = "example.com"
N_NAMES = 20_000
N_SEEDS = 5
LABEL_MAX = 63
# 64 common English words: one word per 6 bits of payload.
WORDS = ("apple", "river", "stone", "light", "green", "house", "table", "music",
         "paper", "water", "cloud", "bread", "chair", "glass", "plant", "smile",
         "train", "beach", "dream", "field", "heart", "honey", "lemon", "money",
         "night", "ocean", "piano", "queen", "radio", "salt", "tiger", "watch",
         "bird", "book", "cake", "door", "fish", "gold", "hill", "iron",
         "king", "lake", "moon", "nest", "park", "rain", "road", "rose",
         "sand", "ship", "snow", "star", "tree", "wind", "wolf", "yard",
         "blue", "city", "farm", "game", "hand", "home", "milk", "song")
assert len(set(WORDS)) == 64


def enc_base32(b):
    return base64.b32encode(b).decode().rstrip("=").lower()


def enc_hex(b):
    return b.hex()


def enc_base64url(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def enc_words(b):
    bits = "".join(f"{x:08b}" for x in b)
    bits += "0" * (-len(bits) % 6)
    return "".join(WORDS[int(bits[i:i + 6], 2)] for i in range(0, len(bits), 6))


ENCODINGS = {"base64url (reference)": enc_base64url, "base32": enc_base32,
             "hex": enc_hex, "dictionary words": enc_words}


def to_labels(s, size=LABEL_MAX):
    return ".".join(s[i:i + size] for i in range(0, len(s), size))


def make_name(payload, encoder, chunk=None, domain=DOMAIN, visible=VISIBLE):
    """One query name: [chunk.]encoded-payload-labels.domain, cut to `visible` chars."""
    body = to_labels(encoder(payload))
    name = f"{chunk}.{body}.{domain}" if chunk is not None else f"{body}.{domain}"
    return name[:visible]


def generate(encoding, layout, n, seed, payload_bytes=40):
    """n distinct synthetic names for one encoding and layout."""
    rng = np.random.default_rng(seed)
    enc = ENCODINGS[encoding]
    names = []
    for i in range(n):
        payload = rng.integers(0, 256, payload_bytes, dtype=np.uint8).tobytes()
        chunk = int(rng.integers(0, 100_000)) if layout == "numbered" else None
        names.append(make_name(payload, enc, chunk))
    return names


def features(names, columns):
    f = pd.DataFrame([lexical(q.lower()) for q in names])
    f.columns = [c.replace("feat_", "ci_") for c in f.columns]
    return f[columns].to_numpy(float)


def frozen_artifacts(cfg):
    path = ROOT / cfg["paths"]["models_dir"] / "dexai_artifacts.joblib"
    if path.exists():
        return joblib.load(path), f"loaded {path.name}"
    from src.experiments.export_artifacts import fit_artifacts
    return fit_artifacts(cfg), "fitted with fit_artifacts (seed 42; same as export_artifacts)"


def main():
    cfg = load_config()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s, flush=True)
        lines.append(str(s))

    art, how = frozen_artifacts(cfg)
    cols = art["features"]
    out("SYNTHETIC: names generated offline as strings; no traffic was produced or sent.")
    out(f"Frozen models: {how}. Names cut to {VISIBLE} characters. "
        f"{N_NAMES} names per encoding, layout and seed; seeds 0..{N_SEEDS - 1}.")
    out()

    rows, feat_rows, examples = [], [], []
    combos = [(e, l) for e in ENCODINGS for l in ("numbered", "plain")]
    for seed in range(N_SEEDS):
        for k, (encoding, layout) in enumerate(combos):
            names = generate(encoding, layout, N_NAMES, seed=seed * 100 + k)
            X = features(names, cols)
            if seed == 0:
                examples.append((encoding, layout, names[0]))
                feat_rows.append({"encoding": encoding, "layout": layout,
                                  **dict(zip(cols, X.mean(axis=0).round(3)))})
            for mname, model in art["models"].items():
                p = model.predict_proba(X)[:, 1]
                d = decide(p, art["tau_B"][f"{mname}|none"])
                rows.append({"seed": seed, "encoding": encoding, "layout": layout,
                             "model": mname, "n": len(names),
                             "recall": float((p >= 0.5).mean()),
                             "malicious_policy_b": float((d == "MALICIOUS").mean()),
                             "review_policy_b": float((d == "REVIEW").mean()),
                             "benign_policy_b": float((d == "BENIGN").mean())})

    res = pd.DataFrame(rows)
    res.insert(0, "data", "SYNTHETIC")
    res.to_csv(OUT_DIR / "encoding_robustness.csv", index=False)
    keys = ["encoding", "layout", "model"]
    met = ["recall", "malicious_policy_b", "review_policy_b", "benign_policy_b"]
    agg = res.groupby(keys, sort=False)[met].agg(["mean", "std"])
    agg.columns = [f"{a}_{b}" for a, b in agg.columns]
    agg = agg.reset_index()
    agg.insert(0, "data", "SYNTHETIC")
    agg.to_csv(OUT_DIR / "encoding_robustness_summary.csv", index=False)

    pd.set_option("display.width", 250)
    out("=== EXAMPLE NAMES (seed 0) ===")
    for e, l, n in examples:
        out(f"  {e:22s} {l:9s} {n}")
    out()
    out("=== RECALL AT 0.5 AND POLICY B DECISIONS, uncalibrated (mean and std over seeds) ===")
    out(agg.drop(columns="data").round(4).to_string(index=False))
    out()
    out("=== MEAN FEATURES OF THE SYNTHETIC NAMES (seed 0) ===")
    out(pd.DataFrame(feat_rows).to_string(index=False))
    out()
    out("SYNTHETIC result: generated strings, not captured traffic and not real tools.")
    p = OUT_DIR / "encoding_robustness_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    print(f"Saved: {p}")


if __name__ == "__main__":
    main()
