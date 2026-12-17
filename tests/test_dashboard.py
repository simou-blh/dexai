"""Every dashboard page runs without an exception (streamlit.testing.v1.AppTest).

Pages whose data are missing (for example in a fresh clone without the
datasets) must show a message, not fail.
"""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

APP = Path(__file__).resolve().parents[1] / "dashboard" / "app.py"
PAGES = ["Overview", "Detection", "Reliability", "Selective classification",
         "Explainability", "Experiments", "Alerts and response (dry-run)"]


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
