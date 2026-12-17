"""Phase 3, step 2: per-event decisions, time-window aggregation and alerts.

DEMONSTRATION, NOT A BENCHMARK. In CIC-Bell-DNS-EXF-2021 one client
(192.168.20.38) sends every query, every exfiltration query goes to
192.168.20.72 and every other query to 8.8.8.8, and query names are cut to
41 visible characters by the 96-byte capture snap length. Grouping by
(src_ip, dst_ip) is therefore trivial; grouping by src_ip only mixes benign and
attack events in the same windows and is the more honest of the two.

Pipeline
  1. Every event of data/processed/dns_events.parquet is scored by the
     Logistic Regression detector (6 case-insensitive lexical features of the
     visible name), fitted exactly as in experiments.export_artifacts.
     IP addresses, timestamps and session names are never features.
  2. Decision per event: BENIGN / MALICIOUS / REVIEW (threshold policy B).
     REVIEW never counts toward an alert.
  3. Events are grouped in fixed windows of W seconds, per capture file
     (session), by (src_ip, dst_ip) or by src_ip. A window raises an ALERT
     when MALICIOUS count >= N and MALICIOUS share (of all events in the
     window) >= p. The alert is time-stamped at the end of its window.
  4. W, N and p are chosen on VALIDATION sessions only, then applied once to
     TEST sessions.

Outputs: results/tables/alerts_{grid,summary,sessions,events}.csv and
alerts_report.txt (versioned); data/processed/alerts_windows.parquet
(window timeline, git-ignored).

Nothing here executes commands or touches the network.

Run from the project root:  python -m src.response.aggregation
"""
import itertools
import warnings

import numpy as np
import pandas as pd

from src.data.build_features import lexical
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.reliability.selective_classification import decide

warnings.filterwarnings("ignore", category=FutureWarning)

DETECTOR = "logreg"
VAL_SESSIONS = ["light_audio", "light_compressed", "light_exe", "light_image", "light_text",
                "light_video", "benign", "benign_1"]
TEST_SESSIONS = ["heavy_audio", "heavy_compressed", "heavy_exe", "heavy_image", "heavy_text",
                 "heavy_video", "benign_heavy_1", "benign_heavy_2", "benign_heavy_3", "benign_2"]
GROUPINGS = {"src_dst": ["src_ip", "dst_ip"], "src_only": ["src_ip"]}
WINDOWS = [10, 30, 60, 120, 300]
COUNTS = [1, 2, 3, 5, 10, 20, 50]
SHARES = [0.05, 0.1, 0.25, 0.5, 0.75, 0.9]
DEFAULT_WINDOW = 60
INCIDENT_GAP = 300   # alert windows closer than this (s) form one incident
DEMO_NOTE = ("DEMONSTRATION, NOT A BENCHMARK: one client sends every query, the destination "
             "IP alone separates the classes in this testbed (all rule matches go to "
             "192.168.20.72, all other queries to 8.8.8.8), and names are cut to 41 visible "
             "characters. IP addresses are used for grouping only, never as model features.")


# ---------------------------------------------------------------- windows

def window_table(events, window, keys):
    """One row per (session, keys..., window start) with decision counts.

    `events` needs columns ts, session, decision, rule_label, dst_ip and the
    grouping keys. A window with at least one rule_label 1 event is an attack
    window; the others are benign windows.
    """
    e = events.copy()
    e["win_start"] = (np.floor(e["ts"] / window) * window).astype(float)
    e["is_mal"] = (e["decision"] == "MALICIOUS").astype(int)
    e["is_rev"] = (e["decision"] == "REVIEW").astype(int)
    by = ["session"] + list(keys) + ["win_start"]
    w = e.groupby(by, sort=True).agg(n_events=("ts", "size"), n_malicious=("is_mal", "sum"),
                                     n_review=("is_rev", "sum"), n_label1=("rule_label", "sum"),
                                     first_ts=("ts", "min"), last_ts=("ts", "max")).reset_index()
    w["mal_share"] = w["n_malicious"] / w["n_events"]
    mal = e[e["is_mal"] == 1]
    if len(mal):
        top = (mal.groupby(by)["dst_ip"].agg(lambda s: s.value_counts().index[0])
               .rename("mal_top_dst").reset_index())
        w = w.merge(top, on=by, how="left")
    else:
        w["mal_top_dst"] = np.nan
    w["win_end"] = w["win_start"] + window
    w["attack_window"] = w["n_label1"] > 0
    return w


def apply_alert(windows, n_min, share_min):
    """Alert rule: MALICIOUS count >= n_min and MALICIOUS share >= share_min."""
    return (windows["n_malicious"] >= n_min) & (windows["mal_share"] >= share_min)


def evaluate(windows, alert, events, window):
    """Session and window metrics for one setting.

    Attack session: a session with at least one rule_label 1 event. Detection
    delay: end of the first alerted attack window minus the first rule_label 1
    event of the session. A session without an alerted attack window is missed.
    False-alert window: alerted window without any rule_label 1 event.
    """
    w = windows.assign(alert=np.asarray(alert, dtype=bool))
    first_attack = events[events["rule_label"] == 1].groupby("session")["ts"].min()
    rows = []
    for s, t0 in first_attack.items():
        hit = w[(w["session"] == s) & w["alert"] & w["attack_window"]]
        rows.append({"session": s,
                     "detected": len(hit) > 0,
                     "delay_s": float(hit["win_end"].min() - t0) if len(hit) else np.nan,
                     "alert_windows": int(w.loc[w["session"] == s, "alert"].sum()),
                     "attack_windows": int((w["session"] == s).mul(w["attack_window"]).sum()),
                     "alerted_attack_windows": int(len(hit))})
    sess = pd.DataFrame(rows, columns=["session", "detected", "delay_s", "alert_windows",
                                       "attack_windows", "alerted_attack_windows"])
    benign_w = ~w["attack_window"]
    benign_hours = benign_w.sum() * window / 3600
    false_alerts = int((w["alert"] & benign_w).sum())
    summary = {
        "attack_sessions": len(sess),
        "missed_sessions": int((~sess["detected"]).sum()) if len(sess) else 0,
        "delay_mean_s": float(sess["delay_s"].mean()) if sess["detected"].any() else np.nan,
        "delay_median_s": float(sess["delay_s"].median()) if sess["detected"].any() else np.nan,
        "delay_max_s": float(sess["delay_s"].max()) if sess["detected"].any() else np.nan,
        "alert_windows_per_attack_session": float(sess["alert_windows"].mean()) if len(sess) else np.nan,
        "attack_windows": int(w["attack_window"].sum()),
        "attack_windows_alerted_share": float(w.loc[w["attack_window"], "alert"].mean())
        if w["attack_window"].any() else np.nan,
        "benign_windows": int(benign_w.sum()),
        "benign_hours": float(benign_hours),
        "false_alert_windows": false_alerts,
        "false_alerts_per_benign_hour": float(false_alerts / benign_hours) if benign_hours else np.nan,
    }
    return summary, sess


def choose_setting(grid):
    """Zero false-alert windows on validation, then fewest missed sessions,
    then smallest mean delay; ties go to larger N, larger p, smaller W."""
    ok = grid[grid["false_alert_windows"] == 0]
    if ok.empty:
        return None
    ok = ok.assign(_d=ok["delay_mean_s"].fillna(np.inf))
    ok = ok.sort_values(["missed_sessions", "_d", "n_min", "share_min", "window"],
                        ascending=[True, True, False, False, True], kind="stable")
    return ok.iloc[0].drop(labels="_d")


def merge_incidents(windows, gap=INCIDENT_GAP):
    """Merge alerted windows of the same session and grouping key into incidents
    when the next alert window starts at most `gap` seconds after the previous ends."""
    a = windows[windows["alert"]].sort_values(["session", "group_key", "win_start"])
    out, cur = [], None
    for r in a.itertuples(index=False):
        if cur is not None and r.session == cur["session"] and r.group_key == cur["group_key"] \
                and r.win_start - cur["win_end"] <= gap:
            cur["win_end"] = r.win_end
            cur["last_ts"] = max(cur["last_ts"], r.last_ts)
            cur["windows"] += 1
            for k in ("n_events", "n_malicious", "n_review", "n_label1"):
                cur[k] += int(getattr(r, k))
            cur["dst_counts"][r.mal_top_dst] = cur["dst_counts"].get(r.mal_top_dst, 0) + int(r.n_malicious)
            continue
        if cur is not None:
            out.append(cur)
        cur = {"session": r.session, "group_key": r.group_key, "src_ip": r.src_ip,
               "win_start": r.win_start, "win_end": r.win_end, "first_ts": r.first_ts,
               "last_ts": r.last_ts, "windows": 1, "n_events": int(r.n_events),
               "n_malicious": int(r.n_malicious), "n_review": int(r.n_review),
               "n_label1": int(r.n_label1), "dst_counts": {r.mal_top_dst: int(r.n_malicious)}}
    if cur is not None:
        out.append(cur)
    return out


# ---------------------------------------------------------------- scoring

def score_events(events, art, calibration):
    """Probability, confidence decision and seen-in-training flag per event."""
    names = pd.Series(events["qname"].unique())
    feats = pd.DataFrame([lexical(q.lower()) for q in names])
    feats.columns = [c.replace("feat_", "ci_") for c in feats.columns]
    X = feats[art["features"]].to_numpy(float)
    raw = art["models"][DETECTOR].predict_proba(X)[:, 1]
    p = art["calibrators"][DETECTOR][calibration].predict(raw)
    prob = pd.Series(p, index=names.values)
    out = events.copy()
    out["p_malicious"] = out["qname"].map(prob).to_numpy()
    tau = art["tau_B"][f"{DETECTOR}|{calibration}"]
    out["decision"] = decide(out["p_malicious"].to_numpy(), tau)
    return out, tau


def event_summary(ev, split):
    rows = []
    for subset, mask in (("all", np.ones(len(ev), bool)), ("seen_in_train", ev["seen"].to_numpy()),
                         ("unseen", ~ev["seen"].to_numpy())):
        d = ev[mask]
        for lab in (0, 1):
            x = d[d["rule_label"] == lab]
            n = len(x)
            rows.append({"split": split, "subset": subset, "rule_label": lab, "events": n,
                         "malicious": int((x["decision"] == "MALICIOUS").sum()),
                         "review": int((x["decision"] == "REVIEW").sum()),
                         "benign": int((x["decision"] == "BENIGN").sum())})
    t = pd.DataFrame(rows)
    for c in ("malicious", "review", "benign"):
        t[f"{c}_rate"] = (t[c] / t["events"]).where(t["events"] > 0)
    return t


def brier(y, p):
    return float(np.mean((np.asarray(p) - np.asarray(y)) ** 2))


# ---------------------------------------------------------------- main

def main():
    from src.experiments.export_artifacts import fit_artifacts

    cfg = load_config()
    proc = ROOT / cfg["paths"]["processed_dir"]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def out(s=""):
        print(s)
        lines.append(str(s))

    out(DEMO_NOTE)
    out()
    events = pd.read_parquet(proc / "dns_events.parquet")
    sessions = set(events["session"])
    assert set(VAL_SESSIONS).isdisjoint(TEST_SESSIONS), "a session is in both splits"
    missing = (set(VAL_SESSIONS) | set(TEST_SESSIONS)) ^ sessions
    assert not missing, f"sessions not assigned or unknown: {missing}"
    out(f"events: {len(events):,}   validation sessions: {len(VAL_SESSIONS)}   "
        f"test sessions: {len(TEST_SESSIONS)}")

    feats = pd.read_parquet(proc / "dns_features.parquet")
    art = fit_artifacts(cfg, models=[DETECTOR], df=feats)
    train_names = set(feats.loc[feats["split_id"] == "train", "qname"])
    events["seen"] = events["qname"].isin(train_names)
    events["split"] = np.where(events["session"].isin(VAL_SESSIONS), "validation", "test")

    # Calibration choice on validation events: uncalibrated vs sigmoid.
    val_ev = events[events["split"] == "validation"]
    cal_rows = []
    for cal in ("none", "sigmoid"):
        sc, tau = score_events(val_ev, art, cal)
        cal_rows.append({"calibration": cal, "tau_B": tau,
                         "brier_validation_events": brier(sc["rule_label"], sc["p_malicious"]),
                         "review_rate_validation_events": float((sc["decision"] == "REVIEW").mean())})
    cal_tab = pd.DataFrame(cal_rows)
    calibration = cal_tab.sort_values("brier_validation_events").iloc[0]["calibration"]
    out("=== CALIBRATION CHOICE (validation events only) ===")
    out(cal_tab.to_string(index=False))
    gap = abs(cal_tab["brier_validation_events"].diff().iloc[-1])
    out(f"chosen: {calibration} (lower Brier on validation events; difference {gap:.2e})")
    out()

    scored, tau = score_events(events, art, calibration)
    out(f"detector: {DETECTOR}, calibration: {calibration}, tau (policy B): {tau}")
    out(f"events whose name is in the training split: {scored['seen'].mean():.4f} "
        f"(rule_label 1: {scored.loc[scored['rule_label'] == 1, 'seen'].mean():.4f}, "
        f"rule_label 0: {scored.loc[scored['rule_label'] == 0, 'seen'].mean():.4f})")
    out()

    ev_tab = pd.concat([event_summary(scored[scored["split"] == s], s)
                        for s in ("validation", "test")], ignore_index=True)
    ev_tab.to_csv(OUT_DIR / "alerts_events.csv", index=False)
    out("=== EVENT DECISIONS BY SPLIT, SUBSET AND RULE LABEL ===")
    out(ev_tab.round(4).to_string(index=False))
    out()

    val = scored[scored["split"] == "validation"]
    test = scored[scored["split"] == "test"]
    grid_rows, chosen, all_windows, sess_rows, sum_rows = [], {}, [], [], []
    for gname, keys in GROUPINGS.items():
        for W in WINDOWS:
            wv = window_table(val, W, keys)
            for n_min, share in itertools.product(COUNTS, SHARES):
                s, _ = evaluate(wv, apply_alert(wv, n_min, share), val, W)
                grid_rows.append({"grouping": gname, "window": W, "n_min": n_min,
                                  "share_min": share, **s})
        grid = pd.DataFrame([r for r in grid_rows if r["grouping"] == gname])
        best = choose_setting(grid)
        if best is None:
            out(f"STOP: no setting has zero false-alert windows on validation for {gname}.")
            pd.DataFrame(grid_rows).to_csv(OUT_DIR / "alerts_grid.csv", index=False)
            (OUT_DIR / "alerts_report.txt").write_text("\n".join(lines), encoding="utf-8")
            raise SystemExit(1)
        W, n_min, share = int(best["window"]), int(best["n_min"]), float(best["share_min"])
        chosen[gname] = (W, n_min, share)
        default = grid[(grid["window"] == DEFAULT_WINDOW)]
        default_best = choose_setting(default)

        for split, data in (("validation", val), ("test", test)):
            wt = window_table(data, W, keys)
            alert = apply_alert(wt, n_min, share)
            s, sess = evaluate(wt, alert, data, W)
            sum_rows.append({"grouping": gname, "split": split, "subset": "all", "window": W,
                             "n_min": n_min, "share_min": share, **s})
            sess_rows.append(sess.assign(grouping=gname, split=split))
            wt = wt.assign(alert=np.asarray(alert), grouping=gname, split=split, window=W,
                           group_key=wt[keys].astype(str).agg("|".join, axis=1))
            if "dst_ip" not in keys:
                wt["dst_ip"] = "*"
            all_windows.append(wt)
            if split == "test":
                for subset, mask in (("seen_in_train", data["seen"]), ("unseen", ~data["seen"])):
                    d = data[mask.to_numpy()]
                    wsub = window_table(d, W, keys)
                    s2, _ = evaluate(wsub, apply_alert(wsub, n_min, share), d, W)
                    sum_rows.append({"grouping": gname, "split": split, "subset": subset,
                                     "window": W, "n_min": n_min, "share_min": share, **s2})
        out(f"=== {gname}: chosen on validation W={W}s N={n_min} p={share} ===")
        if default_best is not None:
            out(f"    best with the default W={DEFAULT_WINDOW}s: N={int(default_best['n_min'])} "
                f"p={default_best['share_min']} mean delay {default_best['delay_mean_s']:.1f}s, "
                f"missed {int(default_best['missed_sessions'])}")

    pd.DataFrame(grid_rows).to_csv(OUT_DIR / "alerts_grid.csv", index=False)
    summary = pd.DataFrame(sum_rows)
    summary.to_csv(OUT_DIR / "alerts_summary.csv", index=False)
    sessions_tab = pd.concat(sess_rows, ignore_index=True)
    sessions_tab.to_csv(OUT_DIR / "alerts_sessions.csv", index=False)
    windows = pd.concat(all_windows, ignore_index=True)
    cols = ["grouping", "split", "window", "session", "group_key", "src_ip", "dst_ip",
            "win_start", "win_end", "first_ts", "last_ts", "n_events", "n_malicious",
            "n_review", "n_label1", "mal_share", "mal_top_dst", "attack_window", "alert"]
    # Large (tens of thousands of rows): kept out of Git, rebuilt by this script.
    windows[cols].to_parquet(proc / "alerts_windows.parquet", index=False)

    out()
    out("=== SUMMARY (validation = tuning, test = evaluated once) ===")
    pd.set_option("display.width", 250)
    show = ["grouping", "split", "subset", "window", "n_min", "share_min", "attack_sessions",
            "missed_sessions", "delay_mean_s", "delay_max_s", "alert_windows_per_attack_session",
            "attack_windows_alerted_share", "benign_hours", "false_alert_windows",
            "false_alerts_per_benign_hour"]
    out(summary[show].round(3).to_string(index=False))
    out()
    out("=== PER ATTACK SESSION ===")
    out(sessions_tab[["grouping", "split", "session", "detected", "delay_s", "alert_windows",
                      "attack_windows", "alerted_attack_windows"]].round(1).to_string(index=False))
    out()
    out("Notes:")
    out("- Validation and test are disjoint sessions, but the detector was trained on a random")
    out("  60% of unique names drawn from ALL sessions, so many test names were seen in training;")
    out("  the seen_in_train / unseen rows show how much this matters.")
    out("- In the seen/unseen rows each subset is windowed on its own, so window counts differ.")
    out("- alert_windows counts every alerted window; consecutive alert windows are merged")
    out("  into incidents by src.response.planner.")
    out("- The detection delay includes waiting for the window to close, so it cannot be")
    out("  smaller than the time left in the first attack window.")
    out("- " + DEMO_NOTE)
    p = OUT_DIR / "alerts_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    print(f"Saved: {p}")


if __name__ == "__main__":
    main()
