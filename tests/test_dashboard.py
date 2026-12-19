"""Every dashboard page runs without an exception (streamlit.testing.v1.AppTest).

Pages whose data are missing (for example in a fresh clone without the
datasets) must show a message, not fail.
"""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

APP = Path(__file__).resolve().parents[1] / "dashboard" / "app.py"
PAGES = ["Overview", "Final results", "Detection", "Reliability", "Selective classification",
         "Explainability", "Experiments", "Robust detectors", "Conformal (policy C)",
         "Session detector", "Alerts and response (dry-run)"]


@pytest.mark.parametrize("page", PAGES)
def test_page_runs_without_exception(page):
    at = AppTest.from_file(str(APP), default_timeout=120)
    at.run()
    assert not at.exception
    at.sidebar.radio[0].set_value(page).run()
    assert not at.exception, f"{page}: {at.exception}"


def test_alert_page_shows_dry_run_banner():
    at = AppTest.from_file(str(APP), default_timeout=120)
    at.run()
    at.sidebar.radio[0].set_value("Alerts and response (dry-run)").run()
    assert any("Nothing is blocked" in e.value for e in at.error)


@pytest.mark.parametrize("page,text", [("Robust detectors", "Not a blind test"),
                                       ("Final results", "missed its blind target by a little"),
                                       ("Final results", "Not a blind test"),
                                       ("Final results", "v4 is not adopted"),
                                       ("Conformal (policy C)", "exchangeable"),
                                       ("Session detector", "Peer baseline not testable"),
                                       ("Session detector", "SYNTHETIC")])
def test_new_pages_show_their_caveat(page, text):
    at = AppTest.from_file(str(APP), default_timeout=120)
    at.run()
    at.sidebar.radio[0].set_value(page).run()
    assert not at.exception
    assert any(text in w.value for w in at.warning), page
