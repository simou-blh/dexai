"""The scene behind the dashboard: which state it shows, and what it must never show. The drawing itself is checked in a browser."""
import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from dashboard import background, monitor

ROOT = Path(__file__).resolve().parents[1]
JS = (ROOT / "dashboard" / "assets" / "network_bg.js").read_text(encoding="utf-8")


@pytest.fixture
def shown(monkeypatch):
    """Every message sent to the browser."""
    sent = []
    monkeypatch.setattr(background, "_scene", lambda data, **k: sent.append(data))
    return sent


def app():
    at = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=120).run()
    assert not at.exception
    return at


@pytest.mark.parametrize("counts,state", [({"MALICIOUS": 1, "REVIEW": 9, "BENIGN": 99}, "ATTACK"), ({"REVIEW": 1, "BENIGN": 99}, "REVIEW"),
                                          ({"MALICIOUS": 0, "REVIEW": 0, "BENIGN": 5}, "SAFE"), ({"BENIGN": 5}, "SAFE"), ({}, "NONE"), (None, "NONE"), ({"BENIGN": 0}, "NONE")])
def test_the_worst_decision_wins_and_no_data_is_not_safe(counts, state):
    m = background.message("Off", counts, "x")
    assert m["state"] == state and "DEMO" not in m["title"]
    assert ("SAFE" in m["title"]) == (state == "SAFE")


def test_a_review_is_never_called_an_alert_and_nothing_is_called_blocked():
    assert "not an alert" in background.message(None, {"REVIEW": 1}, "x")["note"]
    assert "alert raised, nothing blocked" in background.message(None, {"MALICIOUS": 1}, "x")["note"]
    drawn = [x for x in JS.split('"')[1::2]]
    assert "▲ alert raised" in drawn and not [x for x in drawn if "block" in x.lower().replace("display:block", "")]


def test_the_recorded_demonstration_sets_the_state_on_every_page(shown):
    at = app()
    for page in at.sidebar.radio[0].options:
        at.sidebar.radio[0].set_value(page).run()
        assert not at.exception and shown[-1]["state"] == "ATTACK" and "not live" in shown[-1]["note"]


@pytest.mark.parametrize("name,state", background.DEMO.items())
def test_the_demo_switch_is_labelled_and_changes_no_number(shown, name, state):
    at = app()
    before = [m.value for m in at.main.markdown]
    at.sidebar.segmented_control[0].set_value(name).run()
    assert shown[-1]["state"] == state and shown[-1]["title"].startswith("DEMO: ") and "not real decisions" in shown[-1]["note"]
    assert any("DEMO is on" in c.value for c in at.sidebar.caption) and [m.value for m in at.main.markdown] == before
    at.sidebar.segmented_control[0].set_value("Off").run()
    assert "DEMO" not in shown[-1]["title"]


def test_the_state_follows_the_chosen_live_log(shown, monkeypatch, tmp_path):
    from src.live import log
    for label, d in (("a", {"BENIGN": 3}), ("b", {"REVIEW": 1, "BENIGN": 3})):
        (tmp_path / label).mkdir()
        (tmp_path / label / "status.json").write_text(json.dumps({"decisions": d}), encoding="utf-8")
    monkeypatch.setattr(log, "labels", lambda *a: ["a", "b"])
    monkeypatch.setattr(log, "folder", lambda label, *a: tmp_path / label)
    state = {"source": monitor.LIVE}
    monkeypatch.setattr(monitor.st, "session_state", state)
    assert background.state_of(monitor.latest()[0]) == "SAFE"
    state["label"] = "b"
    assert background.state_of(monitor.latest()[0]) == "REVIEW" and monitor.latest()[1] == "live log b"
    monkeypatch.setattr(log, "labels", lambda *a: [])
    state.pop("label")
    assert background.state_of(monitor.latest()[0]) == "NONE"


def test_the_layer_cannot_take_clicks_or_run_text_from_outside():
    assert JS.count("pointer-events:none") >= 2 and "prefers-reduced-motion" in JS and "document.hidden" in JS
    assert not [x for x in ("innerHTML", "eval(", "fetch(", "XMLHttpRequest", "import(", "WebSocket") if x in JS]


def stale(monkeypatch):
    """A server that was started before latest() existed keeps the old module in memory."""
    monkeypatch.delattr(monitor, "latest")


def broken(monkeypatch):
    def fail():
        raise ValueError("half a file")
    monkeypatch.setattr(monitor, "latest", fail)


def empty(monkeypatch):
    monkeypatch.setattr(monitor, "latest", lambda: (None, "live log"))


@pytest.mark.parametrize("lookup", [stale, broken, empty])
@pytest.mark.parametrize("name", ["Off", *background.DEMO])
def test_the_sidebar_never_shows_an_error_when_the_lookup_fails(shown, monkeypatch, lookup, name):
    lookup(monkeypatch)
    at = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=120).run()
    at.sidebar.segmented_control[0].set_value(name).run()
    assert not at.exception and at.sidebar.radio[0].options
    assert shown[-1]["state"] == background.DEMO.get(name, "NONE")
    assert ("NO DECISIONS YET" in shown[-1]["title"]) == (name == "Off")


@pytest.mark.parametrize("name", ["Off", *background.DEMO])
def test_the_real_component_is_mounted_without_an_error(name):
    at = app()
    at.sidebar.segmented_control[0].set_value(name).run()
    assert not at.exception
