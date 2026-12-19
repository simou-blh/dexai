"""Every dashboard page runs without an exception (streamlit.testing.v1.AppTest) and shows its caveat.

Pages whose data are missing (for example in a fresh clone without the datasets) must
show a message, not fail.
"""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from dashboard import ui

APP = Path(__file__).resolve().parents[1] / "dashboard" / "app.py"
PAGES = ["Overview", "Live Monitor", "Alerts & Hosts", "Explainability", "Reliability", "Results", "About"]


def open_page(page):
    at = AppTest.from_file(str(APP), default_timeout=120)
    at.run()
    assert at.sidebar.radio[0].options == PAGES
    at.sidebar.radio[0].set_value(page).run()
    assert not at.exception, f"{page}: {at.exception}"
    return at


def text(at):
    return " ".join(str(e.value) for k in ("warning", "error", "info", "success", "markdown", "caption", "text") for e in at.get(k))


@pytest.mark.parametrize("page,words", [
    ("Overview", ["v3 blind test", "Blind test on own traffic", "blocks nothing"]),
    ("Live Monitor", ["never blocks", "not a probability", "Do not start this while the 48-hour capture runs"]),
    ("Alerts & Hosts", ["DRY-RUN", "Nothing is blocked", "REVIEW never alerts", "NOT EXECUTED", "5 of 6 tunnels"]),
    ("Explainability", ["not evidence of a cause", "needs no SHAP"]),
    ("Reliability", ["no probability is claimed", "exchangeable", "SYNTHETIC"]),
    ("Results", ["missed its blind target by a little", "Not a blind test", "v6 has no blind result", "16 fixed names", "SYNTHETIC"]),
    ("About", ["not a product", "sends no usage statistics"])])
def test_page_runs_and_shows_its_caveat(page, words):
    shown = text(open_page(page))
    assert not [w for w in words if w not in shown]


@pytest.mark.parametrize("study,words", [("Robust name models", "Not a blind test"), ("Sessions", "Peer baseline not testable"), ("Detector v4 (not adopted)", "v4 is not adopted"),
                                         ("SYNTHETIC encodings", "SYNTHETIC"), ("Detector v5", "not blind"), ("Another dataset (UFU)", "cross_dataset_seeds"), ("Cost", "benchmark")])
def test_earlier_studies(study, words):
    at = open_page("Results")
    next(s for s in at.selectbox if s.label == "Study").set_value(study).run()
    assert not at.exception and words in text(at)


@pytest.mark.parametrize("page", ["Live Monitor", "Alerts & Hosts"])
@pytest.mark.parametrize("traffic", ["Live log", "Upload a file"])
def test_other_sources_open_without_data(page, traffic, monkeypatch, tmp_path):
    from src.live import log
    monkeypatch.setattr(log.labels, "__defaults__", (tmp_path,))
    at = open_page(page)
    next(r for r in at.radio if r.label == "Traffic").set_value(traffic).run()
    assert not at.exception


def test_names_from_traffic_are_escaped(monkeypatch):
    shown = []
    monkeypatch.setattr(ui.st, "markdown", lambda x, **k: shown.append(x))
    ui.kpis([("<script>alert(1)</script>", "<b>", "&")])
    ui.badges("<img src=x>")
    ui.hero("<i>", "<u>")
    assert not any(t in "".join(shown) for t in ("<script>", "<img", "<b>", "<i>", "<u>"))


def test_the_dashboard_stays_on_this_computer():
    config = (APP.parents[1] / ".streamlit" / "config.toml").read_text(encoding="utf-8")
    assert "gatherUsageStats = false" in config and 'address = "localhost"' in config
    code = "".join(p.read_text(encoding="utf-8") for p in [*APP.parent.glob("*.py"), *APP.parent.glob("assets/*")])
    assert "http://" not in code and "https://" not in code and "@import" not in code
