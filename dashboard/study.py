"""Pages Explainability, Reliability and Results. They only show saved tables; nothing is fitted or scored here."""
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from dashboard import ui
from dashboard.monitor import demo
from src.data.inspect_quality import OUT_DIR, ROOT
from src.response.attribution import words

FIGURES = (ROOT / "results" / "figures", ROOT / "docs" / "figures")
NOT_BLIND = "Not a blind test. "
CAVEAT_HEX = (NOT_BLIND + "Choices were locked on CIC + SYNTHETIC hex/base32 names (robust_selection.json, commit 3a33827) before UFU was scored, "
              "but hex was chosen while we already knew that dnscat2 names are hex.")
CAVEAT_PEERS = "Peer baseline not testable: UFU never has 4 sources active in the same minute (0 sessions scored at 10 and 60 s, 33 at 300 s)."
CAVEAT_SYNTHETIC = "SYNTHETIC: generated names scored offline, not traffic from real tools."


def table(name):
    p = OUT_DIR / f"{name}.csv"
    if not p.exists():
        st.info(f"Missing {p.name}: run the corresponding experiment first.")
        return None
    return pd.read_csv(p)


def image(name, caption):
    for folder in FIGURES:                                       # results/figures is git-ignored, docs/figures is versioned
        if (folder / name).exists():
            st.image(str(folder / name), caption=caption)
            return


def percent(d, columns, digits=1):
    return d.assign(**{c: [f"{v:.{digits}%}" if pd.notna(v) else "none" for v in d[c]] for c in columns})


def shap_bar(values, key):
    v = pd.Series(values).sort_values()
    fig = go.Figure(go.Bar(x=v.values, y=[words(f) for f in v.index], orientation="h", marker_color=[ui.ORANGE if x > 0 else ui.CYAN for x in v],
                           text=[f"{x:+.2f}" for x in v], textposition="auto", hovertemplate="%{y}: %{x:+.3f}<extra></extra>"))
    ui.chart(fig, key, height=90 + 30 * len(v), x="SHAP value", y="")


# ---- Explainability

def page_explainability():
    ui.hero("Explainability", "Why a detector decided. SHAP explains the behaviour of the model; it is not evidence of a cause.")
    a, b, c = st.tabs(["v3: SHAP of an alert", "v6: a rule you can read", "First name models"])
    with a, ui.glass("shap"):
        v = demo()
        fast = [i for i in v["incidents"] if "v3" in i["evidence"]] if v else []
        if not fast:
            st.info("No demonstration file. Run `python -m src.experiments.attribution_demo`.")
        else:
            st.caption("From the recorded demonstration. v3 alerts only when both layers are high. Each is a Logistic Regression, so SHAP is exact; values are averaged over the seeds that alert. Right of 0 pushes toward MALICIOUS.")
            i = fast[st.selectbox("Incident", range(len(fast)), format_func=lambda k: f"{fast[k]['host']} and {fast[k]['domain']}")]
            left, right = st.columns([3, 2])
            with left:
                st.markdown("**Name layer**")
                shap_bar(i["evidence"]["v3"]["name_shap"], "shap-name")
            with right:
                st.markdown("**Volume layer**")
                shap_bar(i["evidence"]["v3"]["volume_shap"], "shap-volume")
            st.text("\n".join(i["reasons"]))
    with b, ui.glass("rule"):
        st.markdown("**v6 has no learned model, so it needs no SHAP.** For each source and domain it counts the names that were asked at most 5 times in 24 hours.\n\n"
                    "1. The limit is 20 names, or the 99.5th percentile of the first hours of this network if that is higher.\n"
                    "2. It alerts when the count is over the limit in at least 4 of the last 6 hours.\n"
                    "3. Over the limit for a shorter time is REVIEW.\n"
                    "4. 134 domains that often use many new names in the development networks never alert. A tunnel hidden there is not seen.")
        st.caption("Never used as a feature: addresses, clock time, name length, query type, suffix.")
    with c:
        imp = table("explainability_importance")
        if imp is not None:
            with ui.glass("importance"):
                st.caption("The first models of the project judge single names. They are kept for comparison.")
                f = [k for k in imp if k.startswith("ci_")]
                g = imp[(imp["group"] == "test_time") & (imp["condition"] == "clean")].set_index("model")[f]
                fig = go.Figure([go.Bar(name=m, x=[words(k) for k in f], y=g.loc[m], marker_color=col) for m, col in zip(g.index, (ui.CYAN, ui.ORANGE, ui.VIOLET))])
                ui.chart(fig, "importance", y="share of mean |SHAP|", percent=True)
                st.dataframe(g.rename(columns=words).round(3))
        with ui.glass("local"):
            image("shap_local.png", "Local explanations of the first models")
            image("shap_stability.png", "Stability of the explanations under SYNTHETIC stress")


# ---- Reliability

def page_reliability():
    ui.hero("Reliability", "How far a confidence value can be trusted, and what the project does when it is unsure.")
    st.info("These studies use the first name models. v3 and v6 give a rule margin, not a calibrated probability: no probability is claimed for them.")
    a, b, c = st.tabs(["Calibration", "REVIEW (selective)", "Conformal (policy C)"])
    with a, ui.glass("calibration"):
        cal = table("reliability_calibration")
        if cal is not None:
            st.warning("SYNTHETIC stress on features, not real traffic.")
            x, y = st.columns(2)
            kind = x.radio("Stress", ["noise", "mimicry"], horizontal=True)
            metric = y.selectbox("Metric (lower is better)", ["ece", "brier"])
            d = cal[(cal["scenario"] == "clean") | cal["scenario"].str.startswith(kind)].copy()
            d["level"] = [0.0 if s == "clean" else float(s.split("_")[1]) for s in d["scenario"]]
            model = x.selectbox("Model", sorted(d["model"].unique()))
            d = d[d["model"] == model].sort_values("level")
            fig = px.line(d, x="level", y=metric, color="calibration", markers=True, color_discrete_sequence=[ui.CYAN, ui.ORANGE, ui.VIOLET])
            ui.chart(fig, "calibration", x="strength of the stress", y=metric)
            image("reliability_diagrams.png", "Reliability diagrams (noise 1.0 and mimicry 0.2)")
    with b, ui.glass("selective"):
        curves, sel = table("reliability_risk_coverage"), table("reliability_selective")
        if curves is not None and sel is not None:
            st.caption("A model may answer REVIEW instead of guessing. Risk is the error among the answers it keeps. Policy A: threshold from clean data. Policy B: from data with SYNTHETIC stress.")
            x, y = st.columns(2)
            scenario = x.selectbox("Scenario", sorted(curves["scenario"].unique()))
            model = y.selectbox("Model ", sorted(curves["model"].unique()))
            d = curves[(curves["scenario"] == scenario) & (curves["model"] == model)].sort_values("coverage")
            fig = px.line(d, x="coverage", y="selective_risk", color="calibration", color_discrete_sequence=[ui.CYAN, ui.ORANGE, ui.VIOLET])
            ui.chart(fig, "risk", x="share of queries answered", y="error among them")
            k = ["policy", "calibration", "tau", "coverage", "selective_risk", "review_pct", "accepted_fn", "accepted_fp"]
            st.dataframe(sel[(sel["scenario"] == scenario) & (sel["model"] == model)][k].round(4), hide_index=True)
    with c, ui.glass("conformal"):
        st.warning("The coverage guarantee holds only when test traffic is exchangeable with the calibration data (clean CIC). Under shift (UFU) set coverage falls to 0.37-0.56. "
                   "Policy C is split conformal (see CONFIDERAI); it is not presented as a new method.")
        d = table("conformal_summary")
        if d is not None:
            x, y = st.columns(2)
            test, model = x.selectbox("Test", list(d["test"].unique())), y.selectbox("Model  ", list(d["model"].unique()))
            d = d[(d["test"] == test) & (d["model"] == model)]
            k = ["policy", "set_coverage_mean", "coverage_mean", "missed_attack_mean", "review_attack_mean", "review_benign_mean", "selective_risk_mean"]
            st.dataframe(d[[q for q in k if q in d]].round(4), hide_index=True)


# ---- Results

def blind_tests():
    st.warning("Detector v3 passed its first blind test (GraphTunnel: 23 of 24 fast laboratory tunnels, 0.38% false positives). Detector v5 missed its blind target by a little "
               "(1.11%, limit 1%). The benign traffic of that test comes from a script, not from people.")
    b = table("final_blind_tests")
    if b is not None:
        with ui.glass("blind"):
            st.subheader("Every test on independent data")
            st.dataframe(percent(b, ["found", "fpr"], 2), hide_index=True)
            st.caption("found = share of names, or of tunnels with at least one alert (see unit); these two must not be compared. fpr = share of benign names, or of benign windows or hours. "
                       "Korving-F has no benign traffic.")
    if (OUT_DIR / "blind_own_summary.csv").exists():
        with ui.glass("own"):
            st.subheader("The owner's own traffic")
            for n in ("blind_own_summary", "blind_own_summary_tunnels"):
                st.dataframe(table(n).round(4), hide_index=True)
    else:
        st.info("Still open: the blind test of v3, v5 and v6 on the owner's own traffic. The protocol is locked and nothing has been scored.")


def both_detectors():
    st.warning(NOT_BLIND + "Development results: one tool and one network held out for v3, one network held out for v6. v6 has no blind result yet.")
    s = table("v6_summary")
    if s is not None:
        with ui.glass("v6"):
            st.subheader("v6: slow tunnels written to escape v5 (SYNTHETIC)")
            a, b = st.columns(2)
            for col, what, title, key in ((a, "tunnels", "Tunnels alerted (target: 80%)", "v6-recall"), (b, "fpr", "False positives (target: under 1%)", "v6-fpr")):
                with col:
                    st.markdown(f"**{title}**")
                    fig = go.Figure([go.Bar(name=m, x=s["net"], y=s[f"{what}_{m}"], marker_color=c, text=[f"{v:.2%}" if what == "fpr" else f"{v:.0%}" for v in s[f"{what}_{m}"]],
                                            textposition="outside", cliponaxis=False) for m, c in (("v6", ui.CYAN), ("v5", ui.ORANGE))])
                    fig.add_hline(y=.8 if what == "tunnels" else .01, line_dash="dot", line_color=ui.MUTED)
                    ui.chart(fig, key, percent=True if what == "tunnels" else "y")
            st.dataframe(percent(s, [c for c in s if c.startswith(("tunnels_", "fpr_", "recorded_"))], 2), hide_index=True)
            st.caption("Dotted lines: targets. False positives: share of benign domains and hours. GraphTunnel without its guessed subdomains. recorded = the short laboratory tunnels, which v6 is not made for.")
    v = table("final_v3_tools")
    if v is not None:
        with ui.glass("v3"):
            st.subheader("v3: fast tunnels, one tool and one network held out together")
            st.dataframe(percent(percent(v, [k for k in v if k.startswith("alerted") or k == "worst_tunnels_alerted"]), ["worst_fpr"], 2), hide_index=True)
            st.caption("Target: 80% of tunnels alerted whichever network is missing, and under 2% of benign 60-second windows. Three tools have one or two tunnels.")


def capacity():
    c = table("v6_capacity")
    if c is None:
        return
    steady = c[c["strategy"] != "burst"].groupby(["method", "site"])[["bytes_words", "bytes_long_names"]].max().reset_index()
    burst = c[c["strategy"] == "burst"].iloc[0]
    six, five = (steady[steady["method"] == m].set_index("site")["bytes_long_names"] / 1000 for m in ("v6", "v5"))
    ui.kpis([("Steady tunnel under v6", f"{six.min():.0f} to {six.max():.0f} KB", "a day, one domain, longest possible names"),
             ("The same under v5", f"{five.min():.0f} to {five.max():.0f} KB", "a day"),
             ("Burst that v6 misses", f"{burst['bytes_long_names'] / 1000:.0f} KB", "a day: 3 active hours in every 6"),
             ("Burst, names made of words", f"{burst['bytes_words'] / 1000:.1f} KB", "a day")])
    with ui.glass("capacity"):
        st.subheader("Most bytes a day without an alert, steady tunnel")
        fig = go.Figure([go.Bar(name=m, x=x.index, y=x.values, marker_color=k, text=[f"{v:.0f} KB" for v in x], textposition="outside", cliponaxis=False)
                         for m, x, k in (("v6", six, ui.CYAN), ("v5", five, ui.ORANGE))])
        ui.chart(fig, "capacity", y="KB a day, one domain")
        t = c.loc[c.groupby(["method", "site", "strategy"])["bytes_long_names"].idxmax()]
        kinds = {"new": "new names, each repeated", "set": "fixed set of names, the order carries the data", "burst": "burst in few hours"}
        st.dataframe(t.assign(strategy=t["strategy"].map(kinds)).rename(columns={"site": "limits learned on", "size": "repeats, set size or hours", "per_day": "names or queries a day",
                     "bytes_words": "bytes a day, word names", "bytes_long_names": "bytes a day, longest names"}).round(0), hide_index=True)
        st.caption("SYNTHETIC streams, searched up to 4 queries a minute, where v3 starts to look. Several domains multiply these figures, and a whitelisted domain has no limit. "
                   "They are limits of this rule against streams we wrote, not a guarantee.")


def limits():
    with ui.glass("limits"):
        st.subheader("What these results do not show")
        st.markdown(
            "- **v6 has no blind result.** Its numbers are from development data that shaped it.\n"
            "- **All tunnels come from laboratories or are SYNTHETIC.** No real attack was ever scored.\n"
            "- **v3 sees fast tunnels only:** at least 5 queries a minute to one domain. Its blind test used scripted benign traffic.\n"
            "- **v6 misses short activity.** It needs 4 high hours in 6, and alerts 3 to 5% of the short recorded tunnels.\n"
            "- **A set of 16 fixed names escapes v6** at any speed, and bursts can carry about 396 KB a day.\n"
            "- **v6 needs clean first hours.** A tunnel that is already running raises the limit.\n"
            "- **Encrypted DNS is invisible** (browsers with secure DNS, VPNs).\n"
            "- **False alarms are normal.** Content networks, security products and telemetry can look like tunnels. A person must decide.\n"
            "- **Several blind tests failed before:** the first full detector (v2) on Tu et al., v5 on GraphTunnel, the name models on Korving-F.\n"
            "- **No novelty is claimed** for counting names, persistence or calibration.")


def earlier():
    with ui.glass("earlier"):
        pick = st.selectbox("Study", ["Detector v5", "Detector v4 (not adopted)", "Robust name models", "Sessions", "Another dataset (UFU)", "SYNTHETIC encodings", "Cost"])
        if pick == "Detector v5":
            st.caption("Development test, not blind.")
            names = ["v5_summary_words", "blind_graphtunnel_summary_v5"]
        elif pick == "Detector v4 (not adopted)":
            st.warning("Target missed, v4 is not adopted. A plain count of distinct subdomains does better than v4, but it raises too many false alarms on the Tu campus network.")
            names = ["v4_summary_adversary"]
        elif pick == "Robust name models":
            st.warning(CAVEAT_HEX)
            image("robust_tradeoff.png", "Recall of the first and the robust models")
            names = ["robust_final_summary"]
        elif pick == "Sessions":
            st.warning(CAVEAT_PEERS)
            names = ["session_detection_summary"]
        elif pick == "Another dataset (UFU)":
            image("cross_dataset.png", "Detection and REVIEW on another tool")
            names = ["cross_dataset_seeds"]
        elif pick == "SYNTHETIC encodings":
            st.warning(CAVEAT_SYNTHETIC)
            names = ["encoding_robustness_summary"]
        else:
            names = ["benchmark_detection", "benchmark_calibration", "benchmark_pipeline"]
        for n in names:
            d = table(n)
            if d is not None:
                st.caption(n)
                st.dataframe(d.round(4), hide_index=True)


def page_results():
    ui.hero("Results", "All blind tests, the two final detectors, what an attacker can still do, and what the numbers do not show.")
    for tab, show in zip(st.tabs(["Blind tests", "v3 + v6", "Attacker capacity", "Honest limits", "Earlier studies"]), (blind_tests, both_detectors, capacity, limits, earlier)):
        with tab:
            show()
