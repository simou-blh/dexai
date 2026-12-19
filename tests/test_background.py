"""The scene behind the dashboard: which state it shows, and what it must never show. The drawing itself is checked in a browser."""
import json
import random
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from dashboard import background, monitor
from src.live import engine

ROOT = Path(__file__).resolve().parents[1]
JS = (ROOT / "dashboard" / "assets" / "network_bg.js").read_text(encoding="utf-8")


@pytest.fixture
def shown(monkeypatch):
    """Every state shown: the badge of the page, and the scene must agree with it."""
    sent = []
    monkeypatch.setattr(background.ui, "state_badge", lambda state, title, note: sent.append({"state": state, "title": title, "note": note}))

    def scene(data, **k):
        assert data["state"] == sent[-1]["state"]
    monkeypatch.setattr(background, "_scene", scene)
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
    assert "▲ alert raised" in drawn and not [x for x in drawn if "blocked" in x.lower()]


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


def traffic(review=False):
    """SYNTHETIC CSV of 30 hours of ordinary names from one PC. With review: many different names under one domain, in the last hour only."""
    rows = [(3600 * h + 60 * m + 7 * k, f"{n}.example.com") for h in range(30) for m in range(0, 60, 6) for k, n in enumerate(("www", "mail", "cdn"))]
    rows += [(3600 * h + 30 + 4 * q, "www.example.org") for h in range(30) for q in range(6)]
    if review:
        w = "river stone maple cloud paper green table light north winter garden silver bridge candle forest".split()
        rows += [(29 * 3600 + 70 * i + 35, f"{w[i % 15]}-{w[(7 * i + i // 15) % 15]}{i}.example.net") for i in range(45)]
    random.Random(1).shuffle(rows)
    return "ts,src,name\n" + "\n".join(f"{t},pc-1,{n}" for t, n in rows)


def test_demo_off_the_recorded_demonstration_is_an_attack(shown):
    at = app()
    assert at.sidebar.segmented_control[0].value == "Off"
    assert shown[-1]["state"] == "ATTACK"


@pytest.mark.skipif(not engine.ready(), reason="the frozen detectors are not stored on this computer")
@pytest.mark.parametrize("review,state,title", [(False, "SAFE", "● SAFE"), (True, "REVIEW", "◆ REVIEW NEEDED")])
def test_demo_off_an_uploaded_file_sets_the_state(shown, review, state, title):
    """Through the real upload control and the real frozen detectors."""
    at = app()
    at.sidebar.radio[0].set_value("Live Monitor").run()
    next(r for r in at.main.radio if r.label == "Traffic").set_value(monitor.UPLOAD).run()
    assert shown[-1]["state"] == "NONE"                          # nothing is uploaded yet: not SAFE
    at.file_uploader[0].upload("traffic.csv", traffic(review).encode()).run()
    next(b for b in at.button if b.label == "Analyse").click().run()
    assert not at.exception
    n = at.session_state["upload"]["decisions"]
    assert sum(d.get("BENIGN", 0) for d in n.values()) and not sum(d.get("MALICIOUS", 0) for d in n.values())
    assert bool(sum(d.get("REVIEW", 0) for d in n.values())) == review
    assert (shown[-1]["state"], shown[-1]["title"]) == (state, title) and "uploaded file" in shown[-1]["note"]
    at.sidebar.radio[0].set_value("Overview").run()              # and it stays on the other pages
    assert shown[-1]["state"] == state


@pytest.mark.parametrize("decisions,state", [({"v3": {"BENIGN": 4}, "v6": {"BENIGN": 2}}, "SAFE"), ({"v3": {"BENIGN": 4}, "v6": {"REVIEW": 1}}, "REVIEW"),
                                             ({"v3": {"REVIEW": 4}, "v6": {"MALICIOUS": 1}}, "ATTACK"), ({}, "NONE")])
def test_both_detectors_count_for_the_state(monkeypatch, decisions, state):
    monkeypatch.setattr(monitor.st, "session_state", {"source": monitor.UPLOAD, "upload": {"decisions": decisions}})
    assert background.state_of(background.current()[0]) == state


def test_the_overview_explains_the_background(shown):
    assert any("Background follows the latest detector decisions: MALICIOUS &gt; REVIEW &gt; SAFE" in m.value for m in app().main.markdown)
