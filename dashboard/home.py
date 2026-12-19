"""Pages Overview and About."""
import plotly.graph_objects as go
import streamlit as st

from dashboard import ui
from dashboard.study import table


def page_overview():
    ui.hero("DEXAI", "Detects data leaving a network through DNS, explains each alert, and says when it is unsure. Research prototype, defensive use only.")
    ui.badges("v3: fast tunnels", "v6: slow tunnels", "models frozen", "dry-run only")
    ui.legend()
    b, s = table("final_blind_tests"), table("v6_summary")
    if b is None or s is None:
        return
    g = b[(b["dataset"] == "GraphTunnel") & b["detector"].str.startswith("v3")].iloc[0]
    ui.kpis([("v3 blind test: tunnels found", f"{g['found']:.1%}", "GraphTunnel, 24 laboratory tunnels"),
             ("v3 blind test: false positives", f"{g['fpr']:.2%}", "of benign 60-second windows, limit 2%"),
             ("v6 development: slow tunnels found", f"{s['tunnels_v6'].min():.0%} to {s['tunnels_v6'].max():.0%}", "four networks, SYNTHETIC tunnels, target 80%"),
             ("v6 development: false positives", f"{s['fpr_v6'].min():.2%} to {s['fpr_v6'].max():.2%}", "of domains and hours, limit 1%"),
             ("Blind test on own traffic", "open", "protocol locked, not scored")])
    left, right = st.columns([3, 2])
    with left, ui.glass("tests"):
        st.subheader("False positives in the blind tests with whole tunnels")
        d = b[(b["unit"] == "tunnels") & b["fpr"].notna() & ~b["detector"].str.startswith(("count", "v2, volume"))]
        x = [f"{r.detector.split(',')[0]} on {r.dataset}" for r in d.itertuples()]
        fig = go.Figure(go.Bar(x=d["fpr"], y=x, orientation="h", marker_color=ui.CYAN, text=[f"{v:.2%}" for v in d["fpr"]], textposition="outside", cliponaxis=False,
                               hovertemplate="%{y}: %{x:.2%}<extra></extra>"))
        fig.update_xaxes(range=[0, 1.18 * d["fpr"].max()])
        ui.chart(fig, "overview", height=230, x="", y="", percent="x")
        st.caption("Lower is better. Limits: v2 1%, v3 2%, v5 1%. v2 and v3 count windows, v5 counts domains and hours, so v5 cannot be compared directly.")
    with right, ui.glass("how"):
        st.subheader("How a decision is made")
        st.markdown("1. Group the queries by source and domain. The source is never a model feature.\n"
                    "2. **v3** looks at one minute: do the names look coded, **and** is the volume unusual?\n"
                    "3. **v6** looks at 24 hours: too many rarely repeated names, for several hours?\n"
                    "4. **MALICIOUS** opens an incident. **REVIEW** means unsure and never alerts. **BENIGN** is everything else.\n"
                    "5. A person decides. DEXAI blocks nothing.")
    st.warning("These detectors miss known tricks, such as short bursts and small sets of repeated names. See Results, Honest limits.")


def page_about():
    ui.hero("About", "What this project is, what it uses, and its rules.")
    a, b = st.columns(2)
    with a, ui.glass("about"):
        st.subheader("Purpose")
        st.markdown("DEXAI studies DNS exfiltration detection when the tool, the encoding or the network changes. The contribution is the method: "
                    "protocols and expectations written before each test, and failures reported like successes. This dashboard is only a window on it.\n\n"
                    "It is a research prototype, not a product. It does not replace a security team.")
        st.subheader("Privacy")
        st.markdown("- The Live Monitor keeps times and names only. No answer, no payload.\n- Addresses group queries and are never a feature.\n"
                    "- Uploaded files stay in memory.\n- Captures and logs are git-ignored and never shared.\n- The dashboard listens on this computer only and sends no usage statistics.")
    with b, ui.glass("data"):
        st.subheader("Data")
        st.markdown("- CIC-Bell-DNS-EXF-2021, Canadian Institute for Cybersecurity\n- UFU-Do53-EXF, Borges and Miani\n- Korving-F\n- Bubnov v2\n"
                    "- Tu et al. tunnel captures and campus traffic\n- GraphTunnel, Gao et al., IEEE TIFS 2024\n\nFull citations and licences are in the docs folder. "
                    "Third-party captures are never redistributed, and no trained model is published.")
        st.subheader("Rules of the project")
        st.markdown("- Monitor only what you own or are allowed to monitor.\n- Nothing is executed or blocked.\n- SYNTHETIC data is always labelled.\n"
                    "- v3, v5 and v6 are frozen: no tuning after a result is seen.")
