"""Session-level features: DNS events grouped by (capture, source, time window).

A session is all queries one source sends within one fixed time window of one
capture. The source address and the timestamp are used ONLY to build that key;
they are never features. No registered-domain grouping is used (in both labs the
tunnel names show no registered domain, see docs/DEXAI_report.md).

Features of a session (names cut to VISIBLE characters first, as everywhere):
  log_unique_names     log(1 + number of distinct names)
  log_query_rate       log(1 + queries per second)
  entropy_mean/_std    mean and standard deviation of the per-name entropy
                       (case-insensitive, dots removed: the ci_entropy feature)
  length_mean/_std     mean and standard deviation of the visible name length
  numeric_first_share  share of names whose first label is all digits
HEADLINE leaves out the last three: in CIC the visible length repeats the
41-character cut and a numeric first label is part of the label rule. FULL keeps
them and is reported as an ablation only.
"""
import numpy as np
import pandas as pd

from src.data.build_features import lexical

VISIBLE = 41
WINDOWS = (10, 60, 300)
HEADLINE_WINDOW = 60
HEADLINE = ["log_unique_names", "log_query_rate", "entropy_mean", "entropy_std"]
FULL = HEADLINE + ["length_mean", "length_std", "numeric_first_share"]
FEATURE_SETS = {"headline": HEADLINE, "full": FULL}
CI_COLUMNS = ["ci_entropy", "ci_digit_ratio", "ci_special_ratio", "ci_unique_char_ratio",
              "ci_vowel_ratio", "ci_max_digit_run"]
# Grouping keys and provenance: must never appear in a feature list.
NOT_FEATURES = {"ts", "src_ip", "dst_ip", "capture", "source_file", "session", "window",
                "label", "label_share", "n_events", "n_unique"}
# Relative variant (a): rates relative to the source's own past (defined after add_relative).
FEATURE_SETS["relative_own"] = ["z_rate_own", "z_unique_own", "entropy_mean", "entropy_std"]


def visible(names, n=VISIBLE):
    return pd.Series(names, dtype="object").str.slice(0, n)


def numeric_first(name):
    first = name.split(".", 1)[0]
    return bool(first) and first.isdigit()


NAME_CHUNK = 200_000


def name_table(names):
    """Per-name features for an array of (already cut) names.

    Returns the six per-query model features (CI_COLUMNS) plus the visible
    length and the numeric-first-label flag, one row per input name. Works in
    chunks so that millions of names do not need millions of dicts at once.
    """
    names = list(names)
    cols = CI_COLUMNS + ["length", "numeric_first"]
    out = np.empty((len(names), len(cols)), dtype=float)
    for lo in range(0, len(names), NAME_CHUNK):
        part = names[lo:lo + NAME_CHUNK]
        ci = pd.DataFrame([lexical(q.lower()) for q in part])
        if len(part):
            ci.columns = [c.replace("feat_", "ci_") for c in ci.columns]
            out[lo:lo + len(part), :len(CI_COLUMNS)] = ci[CI_COLUMNS].to_numpy(float)
        out[lo:lo + len(part), -2] = [len(q) for q in part]
        out[lo:lo + len(part), -1] = [numeric_first(q) for q in part]
    return pd.DataFrame(out, columns=cols)


def window_ids(ts, capture, window):
    """Window number of each event, counted from the first event of its capture."""
    ts = pd.Series(np.asarray(ts, dtype=float))
    cap = pd.Series(np.asarray(capture))
    start = ts.groupby(cap.to_numpy()).transform("min")
    return np.floor((ts - start).to_numpy() / window).astype(np.int64)


def sessions(events, window, info, codes):
    """Group events into sessions and compute the session features.

    events : DataFrame with columns ts, src_ip, capture, label (one row per query)
    info   : name_table() of the distinct names
    codes  : index into `info` for every event (e.g. from pd.factorize)
    Returns (table, idx): one row per session, and the session row of every event.
    """
    codes = np.asarray(codes)
    w = window_ids(events["ts"].to_numpy(), events["capture"].to_numpy(), window)
    keys = pd.DataFrame({"capture": events["capture"].to_numpy(),
                         "src_ip": events["src_ip"].to_numpy(), "window": w})
    grp = keys.groupby(["capture", "src_ip", "window"], sort=False)
    idx = grp.ngroup().to_numpy()
    table = grp.size().reset_index()[["capture", "src_ip", "window"]]  # same order as ngroup
    n_sess = len(table)
    cnt = np.bincount(idx, minlength=n_sess).astype(float)

    def mean_std(values):
        s1 = np.bincount(idx, weights=values, minlength=n_sess)
        s2 = np.bincount(idx, weights=values * values, minlength=n_sess)
        m = s1 / cnt
        return m, np.sqrt(np.maximum(s2 / cnt - m * m, 0.0))

    ent_m, ent_s = mean_std(info["ci_entropy"].to_numpy()[codes])
    len_m, len_s = mean_std(info["length"].to_numpy()[codes])
    num_m, _ = mean_std(info["numeric_first"].to_numpy()[codes])
    pair = pd.DataFrame({"s": idx, "c": codes}).drop_duplicates()
    n_unique = np.bincount(pair["s"].to_numpy(), minlength=n_sess).astype(float)
    lab = np.asarray(events["label"], dtype=float)
    lab_sum = np.bincount(idx, weights=lab, minlength=n_sess)

    table["n_events"] = cnt
    table["n_unique"] = n_unique
    table["log_unique_names"] = np.log1p(n_unique)
    table["log_query_rate"] = np.log1p(cnt / window)
    table["entropy_mean"], table["entropy_std"] = ent_m, ent_s
    table["length_mean"], table["length_std"] = len_m, len_s
    table["numeric_first_share"] = num_m
    table["label"] = (lab_sum > 0).astype(int)
    table["label_share"] = lab_sum / cnt
    return table, idx


BASELINE_WINDOWS = 30
MIN_PEERS = 3
Z_FLOOR = 0.1          # standard-deviation floor (log units) so a flat baseline does not explode
RELATIVE_OWN = ["z_rate_own", "z_unique_own", "entropy_mean", "entropy_std"]
PEER_SCORES = ["z_rate_peer", "z_unique_peer"]
_RELATIVE_BASE = (("log_query_rate", "rate"), ("log_unique_names", "unique"))


def add_relative(table, k=BASELINE_WINDOWS, min_peers=MIN_PEERS, floor=Z_FLOOR):
    """Add per-source relative versions of the two volume features (in place).

    (a) *_own: z-score against the same source's previous k non-empty windows in
        the same capture; NaN during the first k windows (warm-up).
    (b) *_peer: leave-one-out z-score against the other sources of the same
        capture and window; NaN when fewer than min_peers other sources are active.
    """
    t = table.sort_values(["capture", "src_ip", "window"])
    g = t.groupby(["capture", "src_ip"], sort=False, observed=True)
    for col, short in _RELATIVE_BASE:
        mean = g[col].transform(lambda s: s.shift(1).rolling(k, min_periods=k).mean())
        sd = g[col].transform(lambda s: s.shift(1).rolling(k, min_periods=k).std())
        # NaN wherever the rolling mean is NaN (warm-up)
        table.loc[t.index, f"z_{short}_own"] = (t[col] - mean) / np.maximum(sd.fillna(0.0), floor)

        w = table.groupby(["capture", "window"], observed=True)[col]
        n, s1 = w.transform("size"), w.transform("sum")
        s2 = table[col].pow(2).groupby([table["capture"], table["window"]], observed=True).transform("sum")
        others = n - 1
        m_loo = (s1 - table[col]) / others.where(others > 0)
        var = (s2 - table[col] ** 2) / others.where(others > 0) - m_loo ** 2
        z = (table[col] - m_loo) / np.maximum(np.sqrt(var.clip(lower=0)), floor)
        table[f"z_{short}_peer"] = z.where(others >= min_peers)
    return table


def share_flagged(idx, flags, n_sessions):
    """Per-session share of events flagged MALICIOUS by a per-query model."""
    idx = np.asarray(idx)
    cnt = np.bincount(idx, minlength=n_sessions).astype(float)
    hit = np.bincount(idx, weights=np.asarray(flags, dtype=float), minlength=n_sessions)
    return hit / cnt


def capture_split(attack, benign, seed, n_attack=(8, 2, 2), n_benign=(4, 1, 1)):
    """Assign whole captures to train / val / test, so no capture is in two splits."""
    rng = np.random.default_rng(seed)
    out = {}
    for caps, sizes in ((sorted(attack), n_attack), (sorted(benign), n_benign)):
        if sum(sizes) != len(caps):
            raise ValueError(f"split sizes {sizes} do not match {len(caps)} captures")
        order = rng.permutation(len(caps))
        bounds = np.cumsum((0,) + tuple(sizes))
        for part, lo, hi in zip(("train", "val", "test"), bounds[:-1], bounds[1:]):
            for i in order[lo:hi]:
                out[caps[i]] = part
    return out
