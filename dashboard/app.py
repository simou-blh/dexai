"""DEXAI dashboard: research-prototype interface for the experiments.

Run from the project root:  python -m streamlit run dashboard/app.py
The scientific contribution is the experimental methodology and results,
not this interface. REVIEW means "abstain"; it is not an attack label.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import joblib
import numpy as np
import pandas as pd
import plotly.express as px
import streamlit as st

TABLES = ROOT / "results" / "tables"
FIGS = ROOT / "results" / "figures"
DOC_FIGS = ROOT / "docs" / "figures"
ART = ROOT / "models" / "dexai_artifacts.joblib"
ALERT_WINDOWS = ROOT / "data" / "processed" / "alerts_windows.parquet"
PLAN = TABLES / "response_plan.json"
MAX_ROWS = 20000


def table(name):
    p = TABLES / f"{name}.csv"
    if not p.exists():
        st.warning(f"Missing {p.name}: run the corresponding experiment first.")
        return None
    return pd.read_csv(p)


def image(name, caption):
    for folder in (FIGS, DOC_FIGS):      # results/figures is git-ignored; docs/figures is versioned
        p = folder / name
        if p.exists():
            st.image(str(p), caption=caption)
            return


def level(s):
    return 0.0 if s == "clean" else float(s.split("_")[1])


@st.cache_resource
def load_artifacts():
    return joblib.load(ART) if ART.exists() else None


def page_overview():
    st.title("DEXAI")
    st.caption("Confidence-aware and explainable ML for DNS exfiltration detection "
               "under traffic distribution shifts (research prototype)")
    p = ROOT / "data" / "processed" / "dns_features.parquet"
    if p.exists():
        d = pd.read_parquet(p, columns=["label", "split_id"])
        c1, c2, c3 = st.columns(3)
        c1.metric("Unique queries", f"{len(d):,}")
        c2.metric("Exfiltration (label 1)", f"{int(d['label'].sum()):,}")
        c3.metric("Benign (label 0)", f"{int((d['label'] == 0).sum()):,}")
        st.dataframe(pd.crosstab(d["split_id"], d["label"]))
    st.subheader("Main findings")
    st.markdown(
        "- Labels were rebuilt from the PCAPs with a packet rule (the CSV labels are "
        "time-window based and mostly background traffic).\n"
        "- In-distribution and on natural held-out splits every model scores above "
        "99.9%: the task is easy (one tool, one domain, one encoding).\n"
        "- On another dataset and tool (UFU-Do53-EXF, dnscat2), recall falls to 71% for "
        "Random Forest and XGBoost; Logistic Regression keeps 99.9% (five-seed means).\n"
        "- With REVIEW, Random Forest misses no tunnel query there, but 96% of them and "
        "19% of benign queries go to REVIEW.\n"
        "- Calibration helps only for the kind of shift it was fitted on: tuned on "
        "synthetic stress, it raises false positives on the real shift.\n"
        "- Calibration and the REVIEW decision add negligible cost; SHAP is the only "
        "expensive part (Random Forest most).")
    st.subheader("Limitations")
    st.markdown(
        "- Trained on one dataset and tool; its PCAPs are truncated (96-byte snaplen), "
        "so only 41 characters of a query name are visible.\n"
        "- The UFU tunnel traffic is idle polling without data, not data exfiltration.\n"
        "- Stress tests are synthetic perturbations, not real traffic.\n"
        "- Long benign names have a much higher false-positive rate than the headline.\n"
        "- Research prototype only: not a production monitor.")


def page_detection():
    st.header("DNS detection")
    art = load_artifacts()
    if art is None:
        st.error("Artifacts not found. Run: python -m src.experiments.export_artifacts")
        return
    from src.experiments.stress_shift import case_insensitive_frame
    from src.explainability.shap_analysis import shap_values_positive
    from src.reliability.selective_classification import decide

    c1, c2 = st.columns(2)
    mname = c1.selectbox("Model", list(art["models"]), index=2)
    method = c2.selectbox("Calibration", ["sigmoid", "none", "isotonic"])
    tau0 = float(art["tau_B"][f"{mname}|{method}"])
    tau = st.slider("Confidence threshold (below it the decision is REVIEW)",
                    0.5, 0.999, tau0, 0.001, key=f"tau_{mname}_{method}")
    st.caption(f"Default = shift-aware validation threshold (policy B) = {tau0:.3f}. "
               "Models were trained on names cut at 41 characters, from one tool. On another "
               "tool the tree models missed many tunnel queries (see Experiments).")
    default = ("www.google.com\n0.J4HgHlgzQH6j0ZYg822fnjet1rH6nhslzKFceUM\n"
               "init.KNUGC2CNMFTWQ43POVSC43LQGN6DGOBQGY3Q\ndns.google")
    text = st.text_area("Query names (one per line)", default, height=130)
    up = st.file_uploader("...or a CSV with a 'qname' column", type="csv")
    if up is not None:
        dfu = pd.read_csv(up)
        if "qname" not in dfu.columns:
            st.error("The CSV needs a 'qname' column.")
            return
        names = dfu["qname"].astype(str).tolist()
    else:
        names = [x.strip() for x in text.splitlines() if x.strip()]
    if not names:
        return
    names = names[:MAX_ROWS]

    df = pd.DataFrame({"qname": names})
    X = case_insensitive_frame(df).to_numpy(float)
    model = art["models"][mname]
    p = art["calibrators"][mname][method].predict(model.predict_proba(X)[:, 1])
    out = df.assign(p_malicious=np.round(p, 4), decision=decide(p, tau))
    cnt = out["decision"].value_counts()
    for col, k in zip(st.columns(3), ["BENIGN", "MALICIOUS", "REVIEW"]):
        col.metric(k, int(cnt.get(k, 0)))
    st.dataframe(out)

    st.subheader("Local explanation (SHAP)")
    i = int(st.number_input("Row (0-based)", 0, len(out) - 1, 0))
    sv = shap_values_positive(model, X[i:i + 1], mname)[0]
    fig = px.bar(x=sv, y=[f.replace("ci_", "") for f in art["features"]],
                 orientation="h", labels={"x": "SHAP (positive = toward MALICIOUS)", "y": ""})
    st.plotly_chart(fig)
    st.caption("SHAP explains the model's behaviour; it is not evidence of causation.")


def page_reliability():
    st.header("Prediction reliability (SYNTHETIC stress)")
    cal = table("reliability_calibration")
    if cal is None:
        return
    c1, c2 = st.columns(2)
    kind = c1.radio("Perturbation", ["noise", "mimicry"], horizontal=True)
    metric = c2.selectbox("Metric (lower is better)", ["ece", "brier"])
    sub = cal[(cal["scenario"] == "clean") | cal["scenario"].str.startswith(kind)].copy()
    sub["level"] = sub["scenario"].map(level)
    st.plotly_chart(px.line(sub.sort_values("level"), x="level", y=metric, color="model",
                            line_dash="calibration", markers=True))
    image("reliability_diagrams.png", "Reliability diagrams (noise 1.0 and mimicry 0.2)")


def page_selective():
    st.header("Selective classification")
    curves, sel = table("reliability_risk_coverage"), table("reliability_selective")
    if curves is None or sel is None:
        return
    scens = sorted(curves["scenario"].unique(), key=lambda s: (s.split("_")[0], level(s)))
    c1, c2, c3 = st.columns(3)
    scen = c1.selectbox("Scenario", scens, index=min(6, len(scens) - 1))
    model = c2.selectbox("Model", sorted(curves["model"].unique()))
    cals = c3.multiselect("Calibration", ["none", "sigmoid", "isotonic"],
                          default=["none", "sigmoid", "isotonic"])
    sub = curves[(curves["scenario"] == scen) & (curves["model"] == model)
                 & curves["calibration"].isin(cals)]
    st.plotly_chart(px.line(sub.sort_values("coverage"), x="coverage", y="selective_risk",
                            color="calibration", markers=True))
    cols = ["policy", "calibration", "tau", "coverage", "selective_risk",
            "review_pct", "accepted_fn", "accepted_fp"]
    st.dataframe(sel[(sel["scenario"] == scen) & (sel["model"] == model)][cols].round(4))
    st.caption("Policy A: threshold from clean validation. "
               "Policy B: from validation plus perturbed copies.")
    image("risk_coverage.png", "Risk-coverage curves (noise 1.0 and mimicry 0.2)")


def page_explainability():
    st.header("Explainability (SHAP)")
    imp = table("explainability_importance")
    if imp is None:
        return
    feats = [c for c in imp.columns if c.startswith("ci_")]
    g = imp[(imp["group"] == "test_time") & (imp["condition"] == "clean")]
    long = g.melt(id_vars=["model"], value_vars=feats, var_name="feature", value_name="share")
    st.plotly_chart(px.bar(long, x="feature", y="share", color="model", barmode="group",
                           title="Global importance share (mean |SHAP|), clean test sample"))
    x = imp[imp["model"] == "xgboost"].copy()
    x["condition"] = x["group"] + ": " + x["condition"]
    st.plotly_chart(px.imshow(x.set_index("condition")[feats], aspect="auto",
                              color_continuous_scale="Viridis",
                              title="XGBoost importance across test-time stress and training scenarios"))
    loc = table("explainability_local")
    if loc is not None:
        st.subheader("Local explanations (XGBoost, mimicry 0.2)")
        st.dataframe(loc.round(3))
    abl = table("ablation_metrics")
    if abl is not None:
        st.subheader("Drop-one-feature ablation")
        st.dataframe(abl.round(5))


def page_experiments():
    st.header("Experimental results")
    t1, t2, t5, t3, t4 = st.tabs(["Baseline", "Natural shift", "Other dataset",
                                  "Synthetic stress", "Cost"])
    with t1:
        b = table("baseline_metrics")
        if b is not None:
            st.dataframe(b[b["split"] == "test"].round(5))
    with t2:
        s = table("shift_metrics")
        if s is not None:
            st.dataframe(s.sort_values("f1").round(5))
    with t5:
        st.caption("Trained and tuned on CIC-Bell-DNS-EXF-2021, tested on UFU-Do53-EXF (dnscat2 "
                   "polling, no data). 'no_prefix' removes the constant 'dnscat.' text. "
                   "Mean of five seeds.")
        image("cross_dataset.png", "Detection and REVIEW on another tool")
        x = table("cross_dataset_seeds")
        if x is not None:
            st.dataframe(x.drop(columns="seed").groupby(["view", "model", "calibration"])
                         .mean().round(4).reset_index())
    with t3:
        m = table("stress_metrics")
        if m is not None:
            metric = st.selectbox("Metric", ["recall", "fpr", "f1", "ece", "overconf", "brier"])
            st.plotly_chart(px.line(m, x="level", y=metric, color="model",
                                    facet_col="shift", markers=True))
    with t4:
        for n in ("benchmark_detection", "benchmark_calibration", "benchmark_pipeline"):
            d = table(n)
            if d is not None:
                st.subheader(n.replace("_", " "))
                st.dataframe(d.round(3))


CAVEAT_HEX = ("Not a blind test. Choices were locked on CIC + SYNTHETIC hex/base32 names "
              "(robust_selection.json, commit 3a33827) before UFU was scored, but hex was chosen "
              "while we already knew that dnscat2 names are hex.")
CAVEAT_SYNTHETIC = ("SYNTHETIC: generated names scored offline, not traffic from real tools.")
CAVEAT_PEERS = ("Peer baseline not testable: UFU never has 4 sources active in the same minute "
                "(0 sessions scored at 10 and 60 s, 33 at 300 s).")
TEST_NAMES = {"cic_test": "CIC test", "ufu_matched": "UFU (41 characters)",
              "ufu_no_prefix": "UFU without \"dnscat.\"",
              "synthetic_words_plain": "SYNTHETIC words", "synthetic_words_numbered":
              "SYNTHETIC words + number"}


def page_final():
    st.header("Final results (models frozen)")
    st.warning("Detector v3 passed its first blind test (GraphTunnel: 23 of 24 fast laboratory tunnels, 0.38% false "
               "positives). Detector v5, made for slow tunnels, missed its blind target by a little (1.11%, limit 1%). "
               "The benign traffic of that test comes from a script, not from people.")
    st.subheader("Tests on independent data")
    b = table("final_blind_tests")
    if b is not None:
        for c in ("found", "fpr"):
            b[c] = [f"{v:.1%}" if pd.notna(v) else "none" for v in b[c]]
        st.dataframe(b, hide_index=True)
        st.caption("found = share of names, or of tunnels with at least one alert (see unit); the two units must not be "
                   "compared. fpr = share of benign names, or of benign 60-second windows. Mean of five seeds. "
                   "Korving-F has no benign traffic.")
    st.subheader("Detector v3: one tool and one network held out together")
    st.warning("Not a blind test: the failure on the Tu et al. captures shaped v3.")
    v = table("final_v3_tools")
    if v is not None:
        for c in [k for k in v if k.startswith("alerted") or k.startswith("worst")]:
            v[c] = [f"{x:.2%}" if c == "worst_fpr" else f"{x:.1%}" for x in v[c]]
        st.dataframe(v, hide_index=True)
        st.caption("Target: 80% of tunnels alerted whichever network is missing, and a false-positive rate under 2%. "
                   "alerted_without_X = network X held out. Three tools have one or two tunnels. "
                   "Laboratory tunnels, nearly all fast; slow ones are often missed (SYNTHETIC test).")
    st.subheader("Detector v5: slow tunnels made of ordinary words (SYNTHETIC)")
    w = table("v5_summary_words")
    if w is not None:
        w = w[w["method"].isin(["v5", "count_rule"])].copy()
        for c in ("alerted", "worst", "mean_fpr", "worst_fpr"):
            w[c] = [f"{x:.2%}" if "fpr" in c else f"{x:.1%}" for x in w[c]]
        st.dataframe(w.rename(columns={"net": "network_held_out"}), hide_index=True)
        st.caption("Development test, not blind. Target: 24-hour tunnels, 95% alerted and under 1% false positives per source, "
                   "domain and active hour.")
    g = table("blind_graphtunnel_summary_v5")
    if g is not None:
        st.caption("Blind test on GraphTunnel. Only v5 was the candidate; the other rows are comparisons.")
        st.dataframe(g[["method", "recorded", "words_1_per_min_24h", "words_1_per_10min_24h", "fpr_normal", "fpr_low", "fpr_high",
                        "target_met"]].round(4), hide_index=True)
    st.subheader("Detector v4: slow tunnels made of ordinary words (SYNTHETIC)")
    st.warning("Target missed, v4 is not adopted. The plain count of distinct subdomains does better than v4, "
               "but it raises too many false alarms on the Tu campus network.")
    a = table("v4_summary_adversary")
    if a is not None:
        a = a[a["method"].isin(["v4", "count_rule", "v3"])].copy()
        for c in ("alerted", "worst_fold", "mean_fpr", "worst_fpr"):
            a[c] = [f"{x:.2%}" if "fpr" in c else f"{x:.1%}" for x in a[c]]
        st.dataframe(a.rename(columns={"net": "network_held_out"}), hide_index=True)
        st.caption("Target: 24-hour tunnels, 80% alerted and under 1% false positives in every fold, for UFU and Tu. "
                   "False positives are counted per source, domain and active hour, so they cannot be compared with the "
                   "60-second windows above. Not a blind test.")


def page_robust():
    st.header("Encoding-robust detectors (locked selection)")
    st.warning(CAVEAT_HEX)
    t1, t2, t3 = st.tabs(["Final test", "Selection (validation)", "Synthetic encodings"])
    with t1:
        st.caption("Threshold 0.5, nothing tuned, mean of five seeds. 'current' = config.yaml models; "
                   "'selected' = locked choice per family. The longest_label row is an ABLATION "
                   "(capture artifact, length shortcut) and never a chosen model.")
        image("robust_tradeoff.png", "Recall of current and robust models (UFU FPR under each panel)")
        f = table("robust_final_summary")
        if f is not None:
            f = f.assign(test=f["test"].map(TEST_NAMES).fillna(f["test"]))
            test = st.selectbox("Test", list(f["test"].unique()))
            st.dataframe(f[f["test"] == test].drop(columns="test").round(4), hide_index=True)
    with t2:
        st.caption("Leave-one-encoding-out on CIC + SYNTHETIC hex and base32 names; UFU not read. "
                   "Score: worst recall over the hex and base32 folds, FPR budget 0.5%, CIC recall >= 0.99.")
        v = table("robust_validation_summary")
        if v is not None:
            fam = st.selectbox("Family", list(v["family"].unique()))
            st.dataframe(v[v["family"] == fam].sort_values("worst_recall_mean", ascending=False)
                         .round(4), hide_index=True)
        sh = table("robust_shortcut_check")
        if sh is not None:
            st.subheader("Shortcut check")
            st.dataframe(sh.round(4), hide_index=True)
    with t3:
        st.warning(CAVEAT_SYNTHETIC)
        st.caption("Frozen current models (models/dexai_artifacts.joblib); names cut to 41 characters; "
                   "mean of five seeds.")
        e = table("encoding_robustness_summary")
        if e is not None:
            piv = e.pivot_table(index=["encoding", "layout"], columns="model", values="recall_mean")
            st.dataframe(piv.round(4))
            st.dataframe(e.round(4), hide_index=True)


def page_conformal():
    st.header("Conformal prediction: policy C")
    st.warning("The coverage guarantee holds only when test traffic is exchangeable with the "
               "calibration data (clean CIC). Under shift (UFU) set coverage falls to 0.37-0.56. "
               "Stress scenarios are SYNTHETIC feature perturbations. Policy C is split conformal "
               "(see CONFIDERAI); it is not presented as a new method.")
    c = table("conformal_summary")
    if c is None:
        return
    a, b = st.columns(2)
    test = a.selectbox("Test", list(c["test"].unique()))
    model = b.selectbox("Model", list(c["model"].unique()))
    sub = c[(c["test"] == test) & (c["model"] == model)]
    cols = ["policy", "set_coverage_mean", "coverage_mean", "missed_attack_mean",
            "review_attack_mean", "review_benign_mean", "selective_risk_mean"]
    st.dataframe(sub[[k for k in cols if k in sub]].round(4), hide_index=True)
    st.caption("A: threshold from clean validation; B: shift-aware threshold; C: split conformal "
               "(alpha 0.005); C_mondrian: one quantile per class; C_a0.01 / C_a0.05: other alpha. "
               "coverage = share of queries not sent to REVIEW.")


def page_sessions():
    st.header("Session-level detector")
    st.warning(CAVEAT_PEERS)
    st.warning(CAVEAT_SYNTHETIC + " The word sessions put generated names into real CIC timestamps.")
    st.caption("Sessions = queries of one source in one time window of one capture; addresses and "
               "times are keys, never features. relative_own = z-scores against the source's own "
               "previous 30 windows; it collapses because the tunnel runs from the first window. "
               "'[own-baseline rows]' = only sessions that have such a baseline. Mean of five seeds.")
    s = table("session_detection_summary")
    if s is None:
        return
    a, b = st.columns(2)
    window = a.selectbox("Window (s)", sorted(s["window"].unique()), index=1)
    test = b.selectbox("Test", list(s["test"].unique()))
    sub = s[(s["window"] == window) & (s["test"] == test)]
    st.dataframe(sub[["data", "detector", "feature_set", "model", "recall_mean", "recall_std",
                      "fpr_mean", "fpr_std", "n_pos_mean", "n_neg_mean"]].round(4), hide_index=True)


@st.cache_data
def load_alert_windows():
    return pd.read_parquet(ALERT_WINDOWS) if ALERT_WINDOWS.exists() else None


@st.cache_data
def load_plan():
    return json.loads(PLAN.read_text(encoding="utf-8")) if PLAN.exists() else None


def page_alerts():
    st.header("Alerts and response (dry-run)")
    st.error("Recommendations only. Nothing is blocked.")
    st.caption("Demonstration on CIC-Bell-DNS-EXF-2021, not a benchmark: one client sends every "
               "query and the destination address alone separates the classes in this testbed. "
               "IP addresses are used for grouping only, never as model features. Settings were "
               "chosen on validation sessions (light day + benign_1) and evaluated once on test "
               "sessions (heavy day + benign_2). REVIEW never raises an alert.")
    summ = table("alerts_summary")
    if summ is not None:
        st.subheader("Summary")
        st.dataframe(summ[["grouping", "split", "subset", "window", "n_min", "share_min",
                           "attack_sessions", "missed_sessions", "delay_mean_s", "delay_max_s",
                           "benign_hours", "false_alert_windows",
                           "false_alerts_per_benign_hour"]].round(3), hide_index=True)

    w = load_alert_windows()
    if w is None:
        st.info("Window timeline not found: run `python -m src.response.aggregation` "
                "(it writes data/processed/alerts_windows.parquet, which is not versioned).")
        return
    c1, c2 = st.columns(2)
    grouping = c1.radio("Grouping", ["src_only", "src_dst"], horizontal=True,
                        help="src_only mixes benign and attack events in the same windows; "
                             "src_dst is trivial here because the destination separates the classes.")
    sessions = sorted(w["session"].unique())
    session = c2.selectbox("Session", sessions,
                           index=sessions.index("heavy_audio") if "heavy_audio" in sessions else 0)
    d = w[(w["grouping"] == grouping) & (w["session"] == session)].copy()
    d["time"] = pd.to_datetime(d["win_start"], unit="s")
    split = d["split"].iloc[0] if len(d) else "?"
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Split", split)
    k2.metric("Windows", f"{d['win_start'].nunique():,}")
    k3.metric("Alert windows", f"{int(d['alert'].sum()):,}")
    k4.metric("False-alert windows", f"{int((d['alert'] & ~d['attack_window']).sum()):,}")

    st.subheader("Window timeline")
    t = d.groupby("time", as_index=False).agg(events=("n_events", "sum"),
                                              malicious=("n_malicious", "sum"),
                                              review=("n_review", "sum"), alert=("alert", "max"))
    long = t.melt(id_vars=["time", "alert"], value_vars=["events", "malicious", "review"],
                  var_name="count", value_name="value")
    fig = px.line(long, x="time", y="value", color="count",
                  labels={"time": "window start (UTC)", "value": "events per window"})
    alerts = t[t["alert"]]
    if len(alerts):
        fig.add_scatter(x=alerts["time"], y=alerts["malicious"], mode="markers",
                        name="alert window", marker={"symbol": "triangle-up", "size": 8})
    st.plotly_chart(fig)

    st.subheader("Alert windows")
    a = d[d["alert"]]
    if a.empty:
        st.write("No alert in this session.")
    else:
        cols = ["time", "group_key", "n_events", "n_malicious", "n_review", "mal_share",
                "mal_top_dst", "attack_window"]
        st.dataframe(a[cols].head(MAX_ROWS).assign(mal_share=lambda x: x["mal_share"].round(3)),
                     hide_index=True)

    st.subheader("Recommendations")
    plan = load_plan()
    if plan is None:
        st.info("No recommendations file: run `python -m src.response.planner`.")
        return
    recs = [r for r in plan["recommendations"]
            if r["session"] == session and r["grouping"] == grouping]
    if not recs:
        st.write("No recommendation for this session.")
    for i, r in enumerate(recs, 1):
        e = r["evidence"]
        with st.expander(f"Incident {i}: host {r['host']} -> {r['destination']} "
                         f"({e['malicious_events']:,} MALICIOUS events, {e['alert_windows']} windows)",
                         expanded=(i == 1)):
            st.warning(r["status"])
            st.write(f"From {e['first_event']} to {e['last_event']} ({e['duration_s']} s). "
                     f"{e['malicious_events']:,} of {e['events']:,} events MALICIOUS "
                     f"(share {e['malicious_share']}), {e['review_events']:,} REVIEW. "
                     f"Rule: {e['rule']}.")
            st.markdown("**Suggested analyst actions**")
            st.markdown("\n".join(f"{k}. {x}" for k, x in enumerate(r["suggested_actions"], 1)))
            fw = r["example_firewall_rules"]
            st.markdown(f"**Example firewall rules: {fw['status']}**")
            st.code("\n".join(fw["windows_netsh"] + [""] + fw["linux_iptables"]), language="text")


def main():
    st.set_page_config(page_title="DEXAI", layout="wide")
    pages = {"Overview": page_overview, "Final results": page_final, "Detection": page_detection,
             "Reliability": page_reliability, "Selective classification": page_selective,
             "Explainability": page_explainability, "Experiments": page_experiments,
             "Robust detectors": page_robust, "Conformal (policy C)": page_conformal,
             "Session detector": page_sessions,
             "Alerts and response (dry-run)": page_alerts}
    choice = st.sidebar.radio("Page", list(pages))
    pages[choice]()


if __name__ == "__main__":
    main()