# DEXAI

**Confidence-Aware and Explainable Artificial Intelligence for Reliable DNS Data Exfiltration Detection Under Traffic Distribution Shifts**

Research prototype for defensive cybersecurity (not a production monitor).

## What it does
Packet-level DNS exfiltration detection with three reliability mechanisms:
confidence calibration (sigmoid / isotonic), selective classification
(`BENIGN` / `MALICIOUS` / `REVIEW`, where REVIEW means abstain) and SHAP.
Models: Logistic Regression, Random Forest, XGBoost.

## Key findings (details in docs/DEXAI_report.md)
- The provided CSV labels are time-window based and mostly background traffic; labels were rebuilt from the PCAPs with a validated packet rule.
- In-distribution and on natural held-out splits every model scores above 99.9% (one tool, one domain, one encoding).
- Reliability problems appear only under SYNTHETIC feature-space stress (confident, mostly missed attacks).
- Isotonic calibration fitted on clean data worsened calibration under shift; a clean-validation threshold never abstains, a shift-aware one does.
- Calibration and REVIEW cost almost nothing; SHAP (especially for Random Forest) is the expensive part.

## Setup (Windows PowerShell, Python 3.12 or 3.13)
    py -V:<tag> -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install -r requirements.txt
    python -m pytest -q

## Data
Datasets are not included. Download CIC-Bell-DNS-EXF-2021 (CSV and PCAP) from
https://www.unb.ca/cic/datasets/dns-exf-2021.html into
`data/raw/CIC-Bell-DNS-EXF-2021/` (PCAPs in a `PCAP` subfolder). Cite the dataset
and Mahdavifar et al., IEEE ICCNS 2021. See docs/dataset_cic_bell_dns_exf_2021.md.

## Reproduce (run from the project root, in this order)
    python -m src.data.build_query_table
    python -m src.data.build_features
    python -m src.experiments.baseline
    python -m src.experiments.distribution_shift
    python -m src.experiments.stress_shift
    python -m src.experiments.reliability
    python -m src.experiments.explainability
    python -m src.experiments.benchmark
    python -m src.experiments.ablation
    python -m src.experiments.export_artifacts
    python -m streamlit run dashboard/app.py

The scripts `src/data/inspect_*.py` are the read-only Phase 1 audits behind the
label reconstruction. Tables are written to `results/tables/`, figures to
`results/figures/` (not versioned), models to `models/` (not versioned).

## Structure
    src/data/          audits, query table, features
    src/models/        LogReg, Random Forest, XGBoost builders
    src/reliability/   calibration, selective classification
    src/evaluation/    detection, calibration, selective, performance metrics
    src/explainability SHAP helpers
    src/experiments/   baseline, shift, stress, reliability, explainability,
                       benchmark, ablation, artifact export
    dashboard/         Streamlit app
    docs/              report and dataset documentation
    tests/             unit and environment tests

## Limitations
Single dataset and tool; truncated captures (96-byte snaplen); synthetic stress
tests; labels from our own rule; novelty not yet assessed by a literature review.

## Status
Experiments, dashboard and report draft complete. Remaining: literature review,
final proofreading and presentation.