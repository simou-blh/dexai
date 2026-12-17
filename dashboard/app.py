"""DEXAI dashboard: research-prototype interface for the experiments.

Run from the project root:  python -m streamlit run dashboard/app.py
The scientific contribution is the experimental methodology and results,
not this interface. REVIEW means "abstain"; it is not an attack label.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import joblib
import numpy as np
import pandas as pd
import plotly.express as px
import streamlit as st

TABLES = ROOT / "results" / "tables"
FIGS = ROOT / "results" / "figures"
ART = ROOT / "models" / "dexai_artifacts.joblib"
MAX_ROWS = 20000


def table(name):
    p = TABLES / f"{name}.csv"
    if not p.exists():
        st.warning(f"Missing {p.name}: run the corresponding experiment first.")
        return None
    return pd.read_csv(p)


def image(name, caption):
    p = FIGS / name
    if p.exists():
        st.image(str(p), caption=caption)


def level(s):
    return 0.0 if s == "clean" else float(s.split("_")[1])


@st.cache_resource
def load_artifacts():
    return joblib.load(ART) if ART.exists() else None


def page_overview():
    st.title("DEXAI")
    st.caption("Confidence-aware and explainable ML for DNS exfiltration detection "
               "under traffic distribution shifts (research prototype)")
    p = ROOT / "data" / "processed" / "dns_features.parquet"
    if p.exists():
        d = pd.read_parquet(p, columns=["label", "split_id"])
        c1, c2, c3 = st.columns(3)
        c1.metric("Unique queries", f"{len(d):,}")
        c2.metric("Exfiltration (label 1)", f"{int(d['label'].sum()):,}")
        c3.metric("Benign (label 0)", f"{int((d['label'] == 0).sum()):,}")
        st.dataframe(pd.crosstab(d["split_id"], d["label"]))
    st.subheader("Main findings")
    st.markdown(
        "- Labels were rebuilt from the PCAPs with a packet rule (the CSV labels are "
        "time-window based and mostly background traffic).\n"
        "- In-distribution and on natural held-out splits every model scores above "
        "99.9%: the task is easy (one tool, one domain, one encoding).\n"
        "- On another dataset and tool (UFU-Do53-EXF, dnscat2), recall falls to 71% for "
        "Random Forest and XGBoost; Logistic Regression keeps 99.9% (five-seed means).\n"
        "- With REVIEW, Random Forest misses no tunnel query there, but 96% of them and "
        "19% of benign queries go to REVIEW.\n"
        "- Calibration helps only for the kind of shift it was fitted on: tuned on "
        "synthetic stress, it raises false positives on the real shift.\n"
        "- Calibration and the REVIEW decision add negligible cost; SHAP is the only "
        "expensive part (Random Forest most).")
    st.subheader("Limitations")
    st.markdown(
        "- Trained on one dataset and tool; its PCAPs are truncated (96-byte snaplen), "
        "so only 41 characters of a query name are visible.\n"
        "- The UFU tunnel traffic is idle polling without data, not data exfiltration.\n"
        "- Stress tests are synthetic perturbations, not real traffic.\n"
        "- Long benign names have a much higher false-positive rate than the headline.\n"
        "- Research prototype only: not a production monitor.")


def page_detection():
    st.header("DNS detection")
    art = load_artifacts()
    if art is None:
        st.error("Artifacts not found. Run: python -m src.experiments.export_artifacts")
        return
    from src.experiments.stress_shift import case_insensitive_frame
    from src.explainability.shap_analysis import shap_values_positive
    from src.reliability.selective_classification import decide

    c1, c2 = st.columns(2)
    mname = c1.selectbox("Model", list(art["models"]), index=2)
    method = c2.selectbox("Calibration", ["sigmoid", "none", "isotonic"])
    tau0 = float(art["tau_B"][f"{mname}|{method}"])
    tau = st.slider("Confidence threshold (below it the decision is REVIEW)",
                    0.5, 0.999, tau0, 0.001, key=f"tau_{mname}_{method}")
    st.caption(f"Default = shift-aware validation threshold (policy B) = {tau0:.3f}. "
               "Models were trained on names cut at 41 characters, from one tool. On another "
               "tool the tree models missed many tunnel queries (see Experiments).")
    default = ("www.google.com\n0.J4HgHlgzQH6j0ZYg822fnjet1rH6nhslzKFceUM\n"
               "init.KNUGC2CNMFTWQ43POVSC43LQGN6DGOBQGY3Q\ndns.google")
    text = st.text_area("Query names (one per line)", default, height=130)
    up = st.file_uploader("...or a CSV with a 'qname' column", type="csv")
    if up is not None:
        dfu = pd.read_csv(up)
        if "qname" not in dfu.columns:
            st.error("The CSV needs a 'qname' column.")
            return
        names = dfu["qname"].astype(str).tolist()
    else:
        names = [x.strip() for x in text.splitlines() if x.strip()]
    if not names:
        return
    names = names[:MAX_ROWS]

    df = pd.DataFrame({"qname": names})
    X = case_insensitive_frame(df).to_numpy(float)
    model = art["models"][mname]
    p = art["calibrators"][mname][method].predict(model.predict_proba(X)[:, 1])
    out = df.assign(p_malicious=np.round(p, 4), decision=decide(p, tau))
    cnt = out["decision"].value_counts()
    for col, k in zip(st.columns(3), ["BENIGN", "MALICIOUS", "REVIEW"]):
        col.metric(k, int(cnt.get(k, 0)))
    st.dataframe(out)

    st.subheader("Local explanation (SHAP)")
    i = int(st.number_input("Row (0-based)", 0, len(out) - 1, 0))
    sv = shap_values_positive(model, X[i:i + 1], mname)[0]
    fig = px.bar(x=sv, y=[f.replace("ci_", "") for f in art["features"]],
                 orientation="h", labels={"x": "SHAP (positive = toward MALICIOUS)", "y": ""})
    st.plotly_chart(fig)
    st.caption("SHAP explains the model's behaviour; it is not evidence of causation.")


def page_reliability():
    st.header("Prediction reliability (SYNTHETIC stress)")
    cal = table("reliability_calibration")
    if cal is None:
        return
    c1, c2 = st.columns(2)
    kind = c1.radio("Perturbation", ["noise", "mimicry"], horizontal=True)
    metric = c2.selectbox("Metric (lower is better)", ["ece", "brier"])
    sub = cal[(cal["scenario"] == "clean") | cal["scenario"].str.startswith(kind)].copy()
    sub["level"] = sub["scenario"].map(level)
    st.plotly_chart(px.line(sub.sort_values("level"), x="level", y=metric, color="model",
                            line_dash="calibration", markers=True))
    image("reliability_diagrams.png", "Reliability diagrams (noise 1.0 and mimicry 0.2)")


def page_selective():
    st.header("Selective classification")
    curves, sel = table("reliability_risk_coverage"), table("reliability_selective")
    if curves is None or sel is None:
        return
    scens = sorted(curves["scenario"].unique(), key=lambda s: (s.split("_")[0], level(s)))
    c1, c2, c3 = st.columns(3)
    scen = c1.selectbox("Scenario", scens, index=min(6, len(scens) - 1))
    model = c2.selectbox("Model", sorted(curves["model"].unique()))
    cals = c3.multiselect("Calibration", ["none", "sigmoid", "isotonic"],
                          default=["none", "sigmoid", "isotonic"])
    sub = curves[(curves["scenario"] == scen) & (curves["model"] == model)
                 & curves["calibration"].isin(cals)]
    st.plotly_chart(px.line(sub.sort_values("coverage"), x="coverage", y="selective_risk",
                            color="calibration", markers=True))
    cols = ["policy", "calibration", "tau", "coverage", "selective_risk",
            "review_pct", "accepted_fn", "accepted_fp"]
    st.dataframe(sel[(sel["scenario"] == scen) & (sel["model"] == model)][cols].round(4))
    st.caption("Policy A: threshold from clean validation. "
               "Policy B: from validation plus perturbed copies.")
    image("risk_coverage.png", "Risk-coverage curves (noise 1.0 and mimicry 0.2)")


def page_explainability():
    st.header("Explainability (SHAP)")
    imp = table("explainability_importance")
    if imp is None:
        return
    feats = [c for c in imp.columns if c.startswith("ci_")]
    g = imp[(imp["group"] == "test_time") & (imp["condition"] == "clean")]
    long = g.melt(id_vars=["model"], value_vars=feats, var_name="feature", value_name="share")
    st.plotly_chart(px.bar(long, x="feature", y="share", color="model", barmode="group",
                           title="Global importance share (mean |SHAP|), clean test sample"))
    x = imp[imp["model"] == "xgboost"].copy()
    x["condition"] = x["group"] + ": " + x["condition"]
    st.plotly_chart(px.imshow(x.set_index("condition")[feats], aspect="auto",
                              color_continuous_scale="Viridis",
                              title="XGBoost importance across test-time stress and training scenarios"))
    loc = table("explainability_local")
    if loc is not None:
        st.subheader("Local explanations (XGBoost, mimicry 0.2)")
        st.dataframe(loc.round(3))
    abl = table("ablation_metrics")
    if abl is not None:
        st.subheader("Drop-one-feature ablation")
        st.dataframe(abl.round(5))


def page_experiments():
    st.header("Experimental results")
    t1, t2, t5, t3, t4 = st.tabs(["Baseline", "Natural shift", "Other dataset",
                                  "Synthetic stress", "Cost"])
    with t1:
        b = table("baseline_metrics")
        if b is not None:
            st.dataframe(b[b["split"] == "test"].round(5))
    with t2:
        s = table("shift_metrics")
        if s is not None:
            st.dataframe(s.sort_values("f1").round(5))
    with t5:
        st.caption("Trained and tuned on CIC-Bell-DNS-EXF-2021, tested on UFU-Do53-EXF (dnscat2 "
                   "polling, no data). 'no_prefix' removes the constant 'dnscat.' text. "
                   "Mean of five seeds.")
        image("cross_dataset.png", "Detection and REVIEW on another tool")
        x = table("cross_dataset_seeds")
        if x is not None:
            st.dataframe(x.drop(columns="seed").groupby(["view", "model", "calibration"])
                         .mean().round(4).reset_index())
    with t3:
        m = table("stress_metrics")
        if m is not None:
            metric = st.selectbox("Metric", ["recall", "fpr", "f1", "ece", "overconf", "brier"])
            st.plotly_chart(px.line(m, x="level", y=metric, color="model",
                                    facet_col="shift", markers=True))
    with t4:
        for n in ("benchmark_detection", "benchmark_calibration", "benchmark_pipeline"):
            d = table(n)
            if d is not None:
                st.subheader(n.replace("_", " "))
                st.dataframe(d.round(3))


def main():
    st.set_page_config(page_title="DEXAI", layout="wide")
    pages = {"Overview": page_overview, "Detection": page_detection,
             "Reliability": page_reliability, "Selective classification": page_selective,
             "Explainability": page_explainability, "Experiments": page_experiments}
    choice = st.sidebar.radio("Page", list(pages))
    pages[choice]()


if __name__ == "__main__":
    main()