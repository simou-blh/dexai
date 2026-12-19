"""DEXAI dashboard: a window on the frozen detectors and the results of the experiments.

Run from the project root:  python -m streamlit run dashboard/app.py
The contribution is the experimental method and its results, not this interface.
REVIEW means "unsure"; it is not an attack label and never alerts. Nothing is blocked.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import streamlit as st

from dashboard import background, home, monitor, study, ui

PAGES = {"Overview": home.page_overview, "Live Monitor": monitor.page_live, "Alerts & Hosts": monitor.page_alerts, "Explainability": study.page_explainability,
         "Reliability": study.page_reliability, "Results": study.page_results, "About": home.page_about}


def main():
    st.set_page_config(page_title="DEXAI", layout="wide")
    ui.style()
    with st.sidebar:
        st.markdown("## DEXAI")
        st.caption("DNS exfiltration detection, research prototype")
        choice = st.radio("Page", list(PAGES), label_visibility="collapsed", key="page")
        st.divider()
        background.switch()
        st.caption("Dry-run only. Nothing is blocked. Models v3, v5 and v6 are frozen.")
    slot = background.place()
    PAGES[choice]()
    background.mount(slot)


main()
