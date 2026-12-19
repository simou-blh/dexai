"""Look of the dashboard: glass cards, KPI cards, badges and one Plotly style. No font, script or image is loaded from the network."""
import html

import streamlit as st

SURFACE, INK, MUTED, GRID = "#131a2c", "#eef2fb", "#a3aec6", "rgba(163,174,198,0.16)"
BLUE, ORANGE, AQUA = "#338ced", "#e76624", "#00a888"         # series colours, checked for colour-blind readers on SURFACE
STATUS = {"MALICIOUS": "#dc3c3d", "REVIEW": "#fbb315", "BENIGN": "#0aac23"}
MARK = {"MALICIOUS": "▲", "REVIEW": "◆", "BENIGN": "●"}       # a decision is never shown by colour alone

CSS = """
<style>
[data-testid="stAppViewContainer"] {
  background:
    radial-gradient(900px 600px at 12% -8%, rgba(51,140,237,.30), transparent 62%),
    radial-gradient(800px 620px at 96% 6%, rgba(152,135,239,.24), transparent 60%),
    radial-gradient(900px 700px at 60% 108%, rgba(0,168,136,.18), transparent 60%),
    #0b1020;
  background-attachment: fixed;
}
[data-testid="stHeader"] { background: transparent; }
[data-testid="stSidebar"] {
  background: rgba(16,23,42,.55);
  backdrop-filter: blur(22px) saturate(140%);
  border-right: 1px solid rgba(255,255,255,.08);
}
.block-container { padding-top: 2.6rem; max-width: 1360px; }
h1, h2, h3 { letter-spacing: -.01em; }
[class*="st-key-glass"], .dx-card {
  background: linear-gradient(140deg, rgba(255,255,255,.085), rgba(255,255,255,.03));
  border: 1px solid rgba(255,255,255,.12);
  border-radius: 18px;
  backdrop-filter: blur(18px) saturate(140%);
  box-shadow: 0 10px 34px rgba(0,0,0,.28), inset 0 1px 0 rgba(255,255,255,.08);
}
[class*="st-key-glass"] { padding: 1.1rem 1.25rem 1.2rem; }
.dx-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(158px, 1fr)); gap: 14px; margin: .2rem 0 1rem; }
.dx-card { padding: 1rem 1.15rem; }
.dx-label { color: #a3aec6; font-size: .82rem; }
.dx-value { color: #eef2fb; font-size: 1.6rem; font-weight: 650; line-height: 1.25; }
.dx-note { color: #a3aec6; font-size: .8rem; line-height: 1.4; }
.dx-hero h1 { margin: 0; padding: 0; font-size: 2.1rem; }
.dx-hero p { color: #a3aec6; margin: .2rem 0 1rem; max-width: 75ch; }
.dx-badge { display: inline-block; padding: .12rem .6rem; border-radius: 999px; font-size: .78rem; color: #eef2fb;
  border: 1px solid rgba(255,255,255,.2); background: rgba(255,255,255,.07); margin-right: .35rem; }
[data-testid="stSidebar"] [data-testid="stRadio"], [data-testid="stSidebar"] [data-testid="stElementContainer"]:has([role="radiogroup"]) { width: 100% !important; }
[data-testid="stSidebar"] [role="radiogroup"] { gap: 4px; width: 100%; }
[data-testid="stSidebar"] [role="radiogroup"] > * { width: 100%; }
[data-testid="stSidebar"] [role="radiogroup"] label { width: 100%; padding: .5rem .8rem; border-radius: 12px; border: 1px solid transparent; }
[data-testid="stSidebar"] [role="radiogroup"] label :not(:has(p)):not(p):not(p *):not(input) { display: none; }
[data-testid="stSidebar"] [role="radiogroup"] label:hover { background: rgba(255,255,255,.06); }
[data-testid="stSidebar"] [role="radiogroup"] label:focus-within { outline: 2px solid #338ced; }
[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) {
  background: linear-gradient(90deg, rgba(51,140,237,.34), rgba(152,135,239,.20)); border-color: rgba(255,255,255,.16); }
[data-testid="stExpander"] details { border-radius: 14px; background: rgba(255,255,255,.04); border-color: rgba(255,255,255,.1); }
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


def glass(key):
    return st.container(key=f"glass-{key}")


def chart(fig, key, height=340, x=None, y=None, percent=False):
    """One look for every chart."""
    fig.update_layout(height=height, paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font={"color": INK, "size": 13},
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
