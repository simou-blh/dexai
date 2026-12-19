"""Pages Live Monitor and Alerts & Hosts. They read files and write nothing; they never start a capture and never run a command."""
import json
from datetime import datetime, timezone

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard import ui
from src.data.inspect_quality import ROOT, load_config
from src.live import engine, log, reader
from src.response import attribution as at

DEMO, LIVE, UPLOAD = "Recorded demo", "Live log", "Upload a file"
MAX_TABLE = 2000
COMMANDS = """# 1. Only after the 48-hour capture has ended. Administrator window, leave it open:
powershell -ExecutionPolicy Bypass -File scripts\\live_capture.ps1 start -OwnCaptureStopped

# 2. Scorer, in a normal window:
.venv\\Scripts\\python.exe -m src.live.watch this-pc

# Stop the capture, from any window:
powershell -ExecutionPolicy Bypass -File scripts\\live_capture.ps1 stop"""
SERVER = """# On a server you own and are allowed to monitor: queries only, one file an hour
tcpdump -i any -s 400 -G 3600 -w dns_%Y%m%d%H.pcap 'udp dst port 53 or tcp dst port 53'

# Here, for every copied file. Delete the file afterwards:
.venv\\Scripts\\python.exe -I scripts\\run_isolated.py src.live.collect add dns_2026010112.pcap my-server
.venv\\Scripts\\python.exe -m src.live.watch my-server --once"""


@st.cache_resource(show_spinner="Loading the frozen detectors")
def frozen():
    return engine.detectors()


def demo():
    """The recorded demonstration: with real domain names when the local file exists, masked otherwise."""
    local = ROOT / load_config()["paths"]["processed_dir"] / "live" / "demo.json"
    versioned = ROOT / "results" / "tables" / "attribution_demo.json"
    real = local.exists() and st.session_state.get("real_names", False)
    f = local if real else versioned
    if not f.exists():
        return None
    d = json.loads(f.read_text(encoding="utf-8"))
    return {"title": DEMO, "note": d["note"], "queries": d["queries"], "hours": d["hours"], "decisions": d["decisions"], "limit": d["limit_v6"], "v6": "active",
            "timeline": pd.DataFrame(d["timeline"]), "incidents": d["incident_list"], "truth": pd.DataFrame(d["placed_tunnels"]), "rows": None, "has_local": local.exists()}


def view(title, note, rows, shap, info, rule):
    """Everything the two pages show, from engine.score."""
    found = at.describe(at.incidents(rows), rows, lambda r: engine.evidence(r, shap, rule))
    t = rows.assign(hour=rows["start"].astype(float).astype(int)).groupby(["host", "detector", "decision", "hour"]).size().reset_index(name="rows") if len(rows) else \
        pd.DataFrame(columns=["host", "detector", "decision", "hour", "rows"])
    return {"title": title, "note": note, "queries": info["queries"], "hours": info["hours"], "limit": info["limit"], "v6": info["v6"], "timeline": t, "incidents": found,
            "decisions": {k: g["decision"].value_counts().to_dict() for k, g in rows.groupby("detector")} if len(rows) else {}, "truth": None,
            "rows": rows.assign(reason=why(rows, shap, rule)) if len(rows) else rows}


def why(rows, shap, rule):
    """One short reason per decision."""
    out = []
    for r in rows.itertuples():
        if r.detector == "v3":
            text = f"names above {100 * r.name_percentile:.1f}% and volume above {100 * r.volume_percentile:.1f}% of benign windows"
            if r.decision != engine.BENIGN:
                top = [w for w, _ in at.top_shap(shap[0].loc[int(r.window)].to_dict(), 2)] + [w for w, _ in at.top_shap(shap[1].loc[int(r.window)].to_dict(), 1)]
                text += f"; {int(r.votes)} of 5 seeds alert; SHAP: {', '.join(top)}"
        else:
            text = f"{r.count:.0f} rarely repeated names in 24 h, limit {r.limit:.0f}"
            if r.decision != engine.BENIGN:
                text += f"; over it in {int(r.high_hours)} of the last {rule['n']} hours, {rule['k']} needed"
        out.append(text)
    return out


def live(label):
    d = log.folder(label)
    if not (d / "decisions.json").exists():
        return None, None
    status, x = (json.loads((d / f"{n}.json").read_text(encoding="utf-8")) for n in ("status", "decisions"))
    if not x:
        return status, None
    shap = tuple(pd.DataFrame.from_dict(x[k], orient="index").rename(index=int) for k in ("name_shap", "volume_shap"))
    rule = {"k": 4, "n": 6} if not engine.ready() else frozen()["rule"]
    return status, view(label, "DNS names and times of this source. The log has no client address, so every query belongs to the source as a whole.",
                        pd.DataFrame(x["rows"], columns=[*engine.COLUMNS, "window"]), shap, {"queries": status["queries"], "hours": x["info"]["hours"], "limit": x["info"]["limit"], "v6": x["info"]["v6"]}, rule)


def upload():
    if not engine.ready():
        st.info("The frozen detectors are not stored on this computer yet. Run `python -m src.live.engine` once (about three minutes; it needs the processed data).")
        return None
    f = st.file_uploader("CSV with a time and a name column (optional: src), or PCAP / PCAPNG", type=["csv", "pcap", "pcapng"])
    if f is not None and st.button("Analyse", type="primary"):
        try:
            ev = reader.read(f.name, f.getvalue())
        except (ValueError, pd.errors.ParserError) as e:
            st.error(f"The file could not be read: {e}")
            return st.session_state.get("upload")
        alias = reader.pseudonyms(ev["src"])
        with st.spinner("Scoring"):
            rows, shap, info = engine.score(ev.assign(src=ev["src"].map(alias)), frozen())
        st.session_state["upload"] = view(UPLOAD, "Offline analysis of one file. It stays in the memory of this session and is not saved.", rows, shap, info, frozen()["rule"])
        st.session_state["alias"] = {v: str(k) for k, v in alias.items()}
    return st.session_state.get("upload")


def source(page):
    """The traffic both pages look at."""
    names = [DEMO, LIVE, UPLOAD]
    with ui.glass(f"source-{page}"):
        pick = st.radio("Traffic", names, horizontal=True, key=f"source_{page}", index=names.index(st.session_state.get("source", DEMO)))
        st.session_state["source"] = pick
        if pick == DEMO:
            v = demo()
            if v is None:
                st.info("No demonstration file. Run `python -m src.experiments.attribution_demo`.")
            elif v["has_local"]:
                if st.checkbox("Show real domain names (local file, never versioned)", key=f"real_{page}", value=st.session_state.get("real_names", False)) != st.session_state.get("real_names", False):
                    st.session_state["real_names"] = not st.session_state.get("real_names", False)
                    v = demo()
            return pick, v
        if pick == UPLOAD:
            return pick, upload()
        labels = log.labels()
        if not labels:
            st.info("There is no live log. Do not start one while the 48-hour capture runs: both use the same Windows tool.")
            return pick, None
        kept = st.session_state.get("label")
        label = st.selectbox("Source", labels, key=f"label_{page}", index=labels.index(kept) if kept in labels else 0)
        st.session_state["label"] = label
        status, v = live(label)
        if status is None:
            st.info("This log has not been scored yet. Start the scorer: `python -m src.live.watch <label>`.")
        else:
            last = datetime.fromtimestamp(status["last_query"], timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if status.get("last_query") else "none"
            st.caption(f"Last query {last}. Scored {status['scored_at']}. Baseline of v6: {status['baseline_hours']} of {status['baseline_needed']} hours.")
        return pick, v


def latest():
    """({decision: number}, name) of the traffic chosen on the two pages, for the scene behind the dashboard. Draws nothing."""
    pick = st.session_state.get("source", DEMO)
    if pick == LIVE:
        labels = log.labels()
        label = st.session_state.get("label") or (labels[0] if labels else None)
        f = log.folder(label) / "status.json" if label else None
        return (json.loads(f.read_text(encoding="utf-8"))["decisions"], f"live log {label}") if f and f.exists() else (None, "live log")
    v = st.session_state.get("upload") if pick == UPLOAD else demo()
    return {d: total(v, d) for d in ui.MARK} if v else None, "uploaded file" if pick == UPLOAD else "recorded traffic, not live"


def total(v, decision):
    return sum(d.get(decision, 0) for d in v["decisions"].values())


def numbers(v):
    ui.kpis([("Queries", f"{v['queries']:,}", f"{v['hours']} hours with traffic"),
             (f"{ui.MARK['MALICIOUS']} MALICIOUS", f"{total(v, 'MALICIOUS'):,}", "decisions, not queries"),
             (f"{ui.MARK['REVIEW']} REVIEW", f"{total(v, 'REVIEW'):,}", "unsure; never an alert"),
             (f"{ui.MARK['BENIGN']} BENIGN", f"{total(v, 'BENIGN'):,}", "not proof that the traffic is clean"),
             ("Limit of v6", f"{v['limit']:.0f} names" if v["limit"] else "none", "per day and domain, learned from this traffic" if v["v6"] == "active" else v["v6"])])


def flagged_by_hour(v, key):
    t = v["timeline"]
    t = t[t["decision"] != engine.BENIGN] if len(t) else t
    if t.empty:
        st.success("No MALICIOUS or REVIEW decision in this traffic.")
        return
    fig = go.Figure()
    for d in ("MALICIOUS", "REVIEW"):
        g = t[t["decision"] == d].groupby("hour")["rows"].sum()
        fig.add_bar(x=g.index, y=g.values, name=f"{ui.MARK[d]} {d}", marker_color=ui.STATUS[d], hovertemplate="hour %{x}: %{y} decisions<extra>" + d + "</extra>")
    fig.update_layout(barmode="stack")
    ui.chart(fig, key, x="hours since the start of the recording", y="decisions")


def monitor_body(v, key):
    numbers(v)
    st.caption(v["note"])
    with ui.glass(f"hours-{key}"):
        st.subheader("MALICIOUS and REVIEW decisions per hour")
        flagged_by_hour(v, f"hours-{key}")
    with ui.glass(f"rows-{key}"):
        st.subheader("Decisions")
        r = v["rows"]
        if r is None:
            st.caption("The demonstration file keeps incidents only. They are on the page Alerts & Hosts.")
        elif r.empty:
            st.write("No decision: no domain reached 5 queries in a minute, and v6 has no baseline yet.")
        else:
            want = st.multiselect("Show", list(ui.MARK), default=["MALICIOUS", "REVIEW"], key=f"want-{key}")
            x = r[r["decision"].isin(want)].sort_values("start", ascending=False)
            st.dataframe(x[["decision", "confidence", "detector", "host", "domain", "start", "reason"]].head(MAX_TABLE).round(2), hide_index=True,
                         column_config={"start": "hour", "confidence": st.column_config.ProgressColumn("confidence", min_value=0, max_value=1, format="%.2f")})
            if len(x) > MAX_TABLE:
                st.caption(f"First {MAX_TABLE:,} of {len(x):,} rows.")
        st.caption("Confidence is the margin of the rule, not a probability. v3: share of the five seeds that agree. v6: share of the hours over the limit, or the distance to the limit "
                   "when BENIGN. v3 judges a domain with at least 5 queries in 60 seconds, v6 one with at least 5 in 24 hours; anything below is not judged.")


def page_live():
    ui.hero("Live Monitor", "The frozen detectors v3 (fast tunnels) and v6 (slow tunnels) on DNS names and times. Research prototype: it watches, it never blocks.")
    pick, v = source("live")
    if pick == LIVE and v is not None:
        @st.fragment(run_every="20s")
        def refresh():
            label = st.session_state["label_live"]
            fresh = live(label)[1]
            if fresh is not None:
                monitor_body(fresh, "live")
        refresh()
    elif v is not None:
        monitor_body(v, "still")
    with st.expander("How to collect live DNS names"):
        st.warning("Do not start this while the 48-hour capture runs. The script refuses to start in that case, and it needs the switch -OwnCaptureStopped.")
        st.write("Only monitor a PC or server that you own or are allowed to monitor. The log holds times and names, no answers and no addresses. It still shows which sites are used: keep it private.")
        st.code(COMMANDS, language="text")
        st.code(SERVER, language="text")
        st.caption("This page does not run these commands. Files rotate in data/live (git-ignored), at most about 100 MB per source. Encrypted DNS in browsers and VPNs is not visible.")


def host_chart(v):
    t = v["timeline"]
    t = t[t["decision"] == at.ALERT].groupby(["host", "detector", "hour"], as_index=False)["rows"].sum()
    order = at.rank_hosts(v["incidents"])["host"].tolist()[:20][::-1]
    fig = go.Figure()
    for d, c, s in (("v3", ui.BLUE, "circle"), ("v6", ui.ORANGE, "diamond")):
        g = t[(t["detector"] == d) & t["host"].isin(order)]
        fig.add_scatter(x=g["hour"], y=g["host"], mode="markers", name=f"{d} alert", customdata=g["rows"],
                        marker={"color": c, "symbol": s, "size": 11, "line": {"color": ui.SURFACE, "width": 2}}, hovertemplate="%{y}, hour %{x}: %{customdata} alerts<extra>" + d + "</extra>")
    fig.update_yaxes(categoryorder="array", categoryarray=order)
    ui.chart(fig, "hosts", height=120 + 30 * len(order), x="hours since the start of the recording", y="")


def incident_card(i, n):
    with st.expander(f"{n}. {ui.MARK['MALICIOUS']} {i['host']} and {i['domain']}".replace("_", "\\_").replace("*", "\\*").replace("[", "(").replace("]", ")"), expanded=n == 1):
        ui.badges(*(f"{d}: {at.count(k, 'alert')}" for d, k in i["alerts"].items()), f"hour {i['start_h']:.1f} to {i['end_h']:.1f}", f"{i['review_rows']} REVIEW nearby, not counted")
        a, b = st.columns(2)
        with a:
            st.markdown("**Why**")
            for x in i["reasons"]:
                st.text(x)
        with b:
            st.markdown("**What an analyst can do**")
            for k, x in enumerate(i["recommendations"], 1):
                st.text(f"{k}. {x}")
        r = i["suggested_rules"]
        st.markdown(f"**Example rules: {r['status']}**")
        st.code("\n\n".join(f"{k}:\n{x}" for k, x in r.items() if k != "status"), language="text")


def page_alerts():
    ui.hero("Alerts & Hosts", "Which host, which domain, why, and what a person could do next.")
    st.error("DRY-RUN. Recommendations only. Nothing is blocked and no command is executed. REVIEW never alerts.")
    _, v = source("alerts")
    if v is None:
        return
    found = v["incidents"]
    if st.session_state.get("alias") and v["title"] == UPLOAD and st.checkbox("Show the addresses of the uploaded file (this session only)"):
        names = st.session_state["alias"]
        with ui.glass("alias"):
            st.dataframe(pd.DataFrame({"host": list(names), "address or source": list(names.values())}), hide_index=True)
            st.caption("Addresses group the queries. They are never a model feature.")
    hosts = at.rank_hosts(found)
    ui.kpis([("Hosts to check", len(hosts), "with at least one incident"), ("Incidents", len(found), f"same host and domain, less than {at.GAP_H} hours apart"),
             ("Both detectors agree", int((hosts["detectors"] > 1).sum()) if len(hosts) else 0, "hosts; look at these first"),
             ("REVIEW decisions", f"{total(v, 'REVIEW'):,}", "shown, never alerted")])
    st.caption(v["note"])
    if not found:
        st.success("No incident. This does not prove that the traffic is clean.")
        return
    with ui.glass("hosts"):
        st.subheader("Hosts by time")
        host_chart(v)
        st.dataframe(hosts.rename(columns={"first_h": "first alert (hour)"}).round(1), hide_index=True)
        st.caption("Order: number of detectors that agree, then number of alerts. This is a rule for reading, not a probability of infection.")
    if v["truth"] is not None:
        t = v["truth"]
        with ui.glass("truth"):
            st.subheader("Check: were the placed tunnels traced to the right host?")
            carriers = set(t["host"])
            others = int((~hosts["host"].isin(carriers)).sum())
            st.write(f"{int(t['right_host'].sum())} of {len(t)} tunnels were found on the right host. {others} other hosts were named although no tunnel was placed there: these are false alarms or unknown traffic.")
            names = {"start_h": "start (hour)", "found_by": "found by", "right_host": "right host", "rank_of_host": "rank of host", "hours_to_alert": "hours to alert"}
            st.dataframe(t.round(2).rename(columns=names), hide_index=True)
    st.subheader("Incidents")
    for n, i in enumerate(found[:30], 1):
        incident_card(i, n)
    if len(found) > 30:
        st.caption(f"First 30 of {len(found)} incidents.")
