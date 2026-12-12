# DEXAI

**Confidence-Aware and Explainable Artificial Intelligence for Reliable DNS Data Exfiltration Detection Under Traffic Distribution Shifts**

## Overview

DEXAI is a research-oriented AI cybersecurity project that investigates whether
confidence-aware and explainable machine learning can improve the reliability of
DNS data exfiltration detection when traffic conditions differ from the training
environment. It is a research prototype for defensive cybersecurity, not a
production monitoring system.

The framework combines three mechanisms:

1. **Confidence calibration** - do predicted probabilities reflect real reliability?
2. **Selective classification** - abstain (REVIEW) instead of forcing uncertain predictions.
3. **Explainable AI (SHAP)** - which DNS features drive the decisions?

Decision outcomes: `BENIGN`, `MALICIOUS`, `REVIEW`.

## Research Objectives

- Study DNS exfiltration techniques and existing ML detection approaches.
- Build baseline detectors (Logistic Regression, Random Forest, XGBoost).
- Evaluate performance under different traffic conditions (distribution shift).
- Evaluate calibration (Sigmoid / Isotonic; Brier score, ECE, reliability diagrams).
- Implement selective classification and measure coverage vs. selective risk.
- Explain predictions with SHAP and compare feature stability.
- Measure computational overhead.
- Provide an interactive Streamlit dashboard for experimental visualization.

The originality of the approach remains subject to systematic literature review
and experimental validation.

## Main Technologies

Python, pandas, NumPy, scikit-learn, XGBoost, SHAP, Matplotlib, Plotly,
Streamlit, Jupyter, joblib, PyYAML, psutil, pytest.

## Installation (Windows PowerShell)

Recommended: Python 3.12 or 3.13 (64-bit). Avoid 3.14 until all dependencies publish wheels.

    python -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt

Run the venv command with a 3.12 or 3.13 interpreter (for example via
`py -V:<tag> -m venv .venv`; see `py --list` for available tags).

Verify the setup:

    python -m pytest -v

## Project Structure

    DEXAI/
    |-- data/            raw/, processed/, external/  (contents not versioned)
    |-- notebooks/       exploratory analysis
    |-- src/
    |   |-- data/            loading, preprocessing, validation
    |   |-- models/          RF, XGBoost, Logistic Regression
    |   |-- reliability/     calibration, selective classification
    |   |-- explainability/  SHAP analysis
    |   |-- evaluation/      detection, calibration, selective, performance metrics
    |   `-- experiments/     baseline, distribution shift, comparison
    |-- dashboard/       Streamlit app and pages
    |-- models/          trained model artifacts (not versioned)
    |-- results/         figures/, tables/, reports/
    |-- tests/
    |-- docs/
    |-- config.yaml
    |-- requirements.txt
    `-- README.md

## Datasets

Datasets are not included. See `data/raw/README.md` for placement instructions
and `docs/dataset_documentation_template.md` for documenting each dataset.

## Current Development Status

**Initialized.** Project structure and environment are ready.
Next: **Phase 1 - Dataset Inspection and Validation.**
No models, experiments, or results exist yet.