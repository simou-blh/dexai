"""Look of the dashboard: glass cards, KPI cards, badges and one Plotly style. No font, script or image is loaded from the network."""
import html

import streamlit as st

BASE, SURFACE, INK, MUTED, GRID = "#07090e", "#0d1117", "#e9edf3", "#9aa4b5", "rgba(154,164,181,0.13)"
CYAN, ORANGE, VIOLET = "#1a9fba", "#e76624", "#7f6ae0"       # series colours, checked for colour-blind readers on SURFACE
STATUS = {"MALICIOUS": "#dc3c3d", "REVIEW": "#fbb315", "BENIGN": "#0aac23"}
MARK = {"MALICIOUS": "▲", "REVIEW": "◆", "BENIGN": "●"}       # a decision is never shown by colour alone

CSS = """
<style>
/* Neutral and nearly black. Colour comes from the scene, from the state (--dx-accent) and from the data only. */
:root { --dx-accent: #1a9fba; --dx-line: rgba(255,255,255,.085); --dx-card: rgba(11,14,20,.80); --dx-radius: 14px; --dx-gap: 14px; }
html[data-dx-state="ATTACK"] { --dx-accent: #dc3c3d; }
html[data-dx-state="REVIEW"] { --dx-accent: #fbb315; }
[data-testid="stAppViewContainer"], #dexai-net-bg { background: linear-gradient(180deg, #0a0d14, #05070b); }
/* With the animated scene mounted, the app is transparent and the scene carries the same background. */
html.dx-net .stApp, html.dx-net [data-testid="stAppViewContainer"], html.dx-net [data-testid="stMain"] { background: transparent; }
[data-testid="stHeader"] { background: transparent; }
[data-testid="stSidebar"] { background: rgba(7,9,14,.90); border-right: 1px solid var(--dx-line); }
.block-container { padding-top: 3.4rem; max-width: 1360px; }
h1, h2, h3 { letter-spacing: -.01em; }

[class*="st-key-glass"], .dx-card, [data-testid="stExpander"] details {
  background: var(--dx-card); border: 1px solid var(--dx-line); border-radius: var(--dx-radius); backdrop-filter: blur(6px); }
[class*="st-key-glass"], .dx-card { box-shadow: 0 8px 26px rgba(0,0,0,.34); }
[class*="st-key-glass"] { padding: 1.1rem 1.2rem 1.2rem; }
.dx-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: var(--dx-gap); margin: 0 0 1rem; }   /* Streamlit pulls the next element up by 1rem */
.dx-card { padding: 1rem 1.2rem; }
.dx-label { color: #9aa4b5; font-size: .82rem; }
.dx-value { color: #e9edf3; font-size: 1.55rem; font-weight: 650; line-height: 1.3; }
.dx-note { color: #9aa4b5; font-size: .8rem; line-height: 1.4; }
.dx-hero h1 { margin: 0; padding: 0; font-size: 2rem; }
.dx-hero p { color: #9aa4b5; margin: .2rem 0 1.1rem; max-width: 75ch; }
.dx-badge { display: inline-block; padding: .12rem .6rem; border-radius: 999px; font-size: .78rem; color: #e9edf3;
  border: 1px solid var(--dx-line); background: rgba(11,14,20,.80); margin-right: .35rem; }
[data-testid="stAlertContainer"] { background: var(--dx-card); border: 1px solid var(--dx-line); border-radius: var(--dx-radius); }
[data-testid="stImage"] img { border-radius: 10px; filter: brightness(.86); }
[data-testid="stBaseButton-primary"] { color: #05070b; }

/* The state: a part of the page, above the title. */
.st-key-state-bar { min-height: 2rem; gap: 0; }
.dx-state { display: inline-flex; flex-wrap: wrap; gap: 0 .6rem; align-items: baseline; padding: .22rem .85rem; border-radius: 999px; font-size: .8rem;
  color: #e9edf3; background: rgba(11,14,20,.88); border: 1px solid var(--dx-mark, #9aa4b5); }
.dx-state strong { letter-spacing: .02em; }
.dx-state span { color: #9aa4b5; }
.dx-state[data-state="SAFE"] { --dx-mark: #0aac23; }
.dx-state[data-state="REVIEW"] { --dx-mark: #fbb315; }
.dx-state[data-state="ATTACK"] { --dx-mark: #dc3c3d; animation: dx-pulse 1.8s ease-in-out infinite; }
@keyframes dx-pulse { 50% { box-shadow: 0 0 0 4px rgba(220,60,61,.24), 0 0 18px rgba(220,60,61,.45); } }
@media (prefers-reduced-motion: reduce) { .dx-state { animation: none !important; } }
.dx-legend { color: #9aa4b5; font-size: .84rem; margin: 0 0 1rem; }
.dx-legend b { font-weight: 400; margin-right: .3rem; }

/* Navigation: neutral, with a thin bar in the colour of the state. */
.st-key-page, .st-key-page [data-testid="stRadio"] { width: 100% !important; }
.st-key-page [role="radiogroup"] { gap: 2px; width: 100%; }
.st-key-page [role="radiogroup"] > * { width: 100%; }
.st-key-page [role="radiogroup"] label { width: 100%; padding: .48rem .85rem; border-radius: 8px; box-shadow: inset 0 0 0 0 var(--dx-accent); transition: box-shadow .25s, background .25s; }
.st-key-page [role="radiogroup"] label :not(:has(p)):not(p):not(p *):not(input) { display: none; }
.st-key-page [role="radiogroup"] label:hover { background: rgba(255,255,255,.04); }
.st-key-page [role="radiogroup"] label:focus-within { outline: 2px solid #9aa4b5; outline-offset: -2px; }
.st-key-page [role="radiogroup"] label:has(input:checked) { background: rgba(255,255,255,.065); box-shadow: inset 3px 0 0 0 var(--dx-accent); }
</style>
"""

def style():
    st.markdown(CSS, unsafe_allow_html=True)


def esc(x):
    """Names and hosts come from untrusted traffic: never put them in HTML without this."""
    return html.escape(str(x))


def hero(title, text):
    st.markdown(f'<div class="dx-hero"><h1>{esc(title)}</h1><p>{esc(text)}</p></div>', unsafe_allow_html=True)


def kpis(items):
    """items: (label, value, note)."""
    cards = "".join(f'<div class="dx-card"><div class="dx-label">{esc(a)}</div><div class="dx-value">{esc(b)}</div><div class="dx-note">{esc(c)}</div></div>'
                    for a, b, c in items)
    st.markdown(f'<div class="dx-row">{cards}</div>', unsafe_allow_html=True)


def badges(*texts):
    st.markdown("".join(f'<span class="dx-badge">{esc(t)}</span>' for t in texts), unsafe_allow_html=True)


def state_badge(state, title, note):
    """The state of the background, as a part of the page."""
    st.markdown(f'<div class="dx-state" role="status" data-state="{esc(state)}"><strong>{esc(title)}</strong><span>{esc(note)}</span></div>', unsafe_allow_html=True)


def legend():
    marks = "".join(f'<b style="color:{STATUS[d]}">{MARK[d]}</b>' for d in MARK)
    st.markdown(f'<p class="dx-legend">{marks} Background follows the latest detector decisions: MALICIOUS &gt; REVIEW &gt; SAFE</p>', unsafe_allow_html=True)


def glass(key):
    return st.container(key=f"glass-{key}")


def chart(fig, key, height=340, x=None, y=None, percent=False):
    """One look for every chart."""
    fig.update_layout(height=height, paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(5,7,11,.55)", font={"color": INK, "size": 13},
                      margin={"l": 10, "r": 10, "t": 30, "b": 10}, bargap=.3, bargroupgap=.06, barcornerradius=4,
                      legend={"orientation": "h", "y": 1.12, "x": 0, "title": None}, hoverlabel={"bgcolor": SURFACE, "font_color": INK})
    fig.update_xaxes(automargin=True, gridcolor=GRID, zeroline=False, tickfont_color=MUTED, title_font_color=MUTED)
    fig.update_yaxes(automargin=True, gridcolor=GRID, zeroline=False, tickfont_color=MUTED, title_font_color=MUTED)
    if x is not None:
        fig.update_xaxes(title=x)
    if y is not None:
        fig.update_yaxes(title=y)
    if percent:
        (fig.update_xaxes if percent == "x" else fig.update_yaxes)(tickformat=".0%" if percent is True else ".1%")
    st.plotly_chart(fig, key=key, theme=None, config={"displayModeBar": False})
