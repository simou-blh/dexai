<div align="center">

# 🛡️ DEXAI

### Confidence-Aware & Explainable AI for Reliable DNS Data Exfiltration Detection Under Traffic Distribution Shifts

*Not just another DNS attack classifier: a detector that knows **how sure it is**, **when to abstain**, and **why it decided**.*

![Python](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-calibration-F7931E?logo=scikitlearn&logoColor=white)
![XGBoost](https://img.shields.io/badge/XGBoost-gradient%20boosting-1E8CBE)
![SHAP](https://img.shields.io/badge/SHAP-explainability-8A2BE2)
![Streamlit](https://img.shields.io/badge/Streamlit-dashboard-FF4B4B?logo=streamlit&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-research%20prototype%20v2.0-blue)

[Overview](#-overview) · [The Problem](#-the-problem) · [Approach](#-approach) · [Architecture](#-architecture) · [Datasets](#-datasets) · [Experiments](#-experiments) · [Dashboard](#-dashboard) · [Quick Start](#-quick-start) · [Roadmap](#-roadmap) · [Limitations](#-scope-limitations--ethics)

</div>

---

## 📌 Overview

**DEXAI** is a research-oriented cybersecurity prototype that investigates whether **confidence-aware** and **explainable** machine learning can make DNS data exfiltration detection more **transparent, reliable, and responsible**.

Instead of forcing every DNS observation into *benign* or *malicious*, DEXAI adds a third outcome, **REVIEW**, and measures how trustworthy its predictions remain when traffic conditions differ from the training data.

| Pillar | Question it answers | Technique |
| --- | --- | --- |
| 🎯 **Confidence Calibration** | *Does "98% confident" really mean 98% correct?* | Platt (sigmoid) scaling, isotonic regression |
| ✋ **Selective Classification** | *When should the model refuse to decide?* | Threshold-based abstention → `REVIEW` |
| 🔍 **Explainability** | *Which DNS features drove this decision?* | SHAP (global + local) |
| 🌊 **Distribution Shift** | *Does it still work on traffic it has not seen?* | Cross-condition / cross-dataset evaluation |

> **Scientific positioning.** DEXAI does **not** claim to be the first to use calibration, selective prediction, or SHAP in cybersecurity. Its contribution is the **experimental study of these mechanisms together, for DNS exfiltration, under changing traffic conditions**. Originality remains provisional until a systematic literature review confirms it.

---

## 🧨 The Problem

### How DNS exfiltration works

DNS is almost always allowed through firewalls, which makes it a convenient **covert channel**. Malware on a compromised host encodes stolen data into the *subdomain* of DNS queries; the attacker's authoritative name server decodes it.

```mermaid
sequenceDiagram
    autonumber
    participant M as 🦠 Malware on compromised host
    participant L as Local DNS resolver
    participant F as 🔥 Firewall (allows DNS)
    participant P as Public DNS (root / TLD)
    participant A as 🕵️ Attacker-controlled authoritative DNS / C2

    M->>M: Collect data and encode it
    M->>L: Query <encoded-data>.badsite.com
    L->>F: Does anyone know badsite.com?
    F->>P: DNS traffic passes through
    P-->>L: Delegation to attacker's name server
    L->>A: Query reaches attacker with payload in the subdomain
    A->>A: Decode data hidden in the query
    A-->>M: Response (e.g. "send-more") = command and control
```

### Why ML detectors alone are not enough

| # | Limitation | Consequence |
| --- | --- | --- |
| 1 | **Distribution shift:** models learn their training traffic | Good lab accuracy, degraded real-world performance |
| 2 | **Miscalibrated confidence:** `P=0.98` ≠ 98% correct | Misleading alerts and wasted analyst time |
| 3 | **Black-box decisions** | Analysts cannot tell a meaningful alert from a dataset artifact |

> *Detection accuracy alone is insufficient to establish the reliability of an AI-based security system.*

---

## 💡 Approach

### The three-outcome decision

```mermaid
flowchart LR
    X["DNS observation<br/>(feature vector)"] --> M["Trained model<br/>RF / XGBoost / LR"]
    M --> C["Calibrated<br/>probability p"]
    C --> D{"Decision policy<br/>(thresholds from validation set)"}
    D -- "confident benign" --> B["✅ BENIGN<br/>accept"]
    D -- "confident malicious" --> MAL["🚨 MALICIOUS<br/>raise alert"]
    D -- "uncertain" --> R["🟡 REVIEW<br/>human inspection"]
    B --> S["SHAP explanation"]
    MAL --> S
    R --> S
```

| Decision | Meaning | System response |
| --- | --- | --- |
| **BENIGN** | Legitimate with sufficient confidence | Accept |
| **MALICIOUS** | DNS exfiltration with sufficient confidence | Generate alert |
| **REVIEW** | Confidence/reliability conditions not met | Request further inspection |

**Illustrative example** (thresholds are tuned on validation data, not fixed):

| Obs. | Predicted | Confidence | Decision |
| --- | --- | --- | --- |
| A | BENIGN | 98% | ✅ BENIGN |
| B | MALICIOUS | 96% | 🚨 MALICIOUS |
| C | MALICIOUS | 54% | 🟡 REVIEW |

> ⚠️ `REVIEW` means *"the system chose not to make a definitive call"*. It is **not** a detector of new attacks or unknown malware. A system that sends nearly everything to REVIEW is useless, so every accuracy gain is reported **together with coverage**.

---

## 🏗️ Architecture

```mermaid
flowchart TB
    subgraph DATA["① Data"]
        D1[("DNS datasets<br/>CIC-Bell-DNS-EXF-2021 and others")] --> D2["Acquisition<br/>load · validate · label check"]
        D2 --> D3["Preprocessing<br/>missing · duplicates · encoding · scaling<br/>(fit on train only)"]
        D3 --> D4["Feature analysis"]
    end

    subgraph ML["② Detection engine"]
        M1["Random Forest"]
        M2["XGBoost"]
        M3["Logistic Regression"]
    end

    subgraph REL["③ Reliability layer"]
        R1["Confidence calibration<br/>sigmoid · isotonic<br/>(validation set only)"]
        R2["Selective classification<br/>BENIGN · MALICIOUS · REVIEW"]
    end

    subgraph XAI["④ Explainability"]
        X1["SHAP global importance"]
        X2["SHAP local explanations"]
    end

    subgraph OUT["⑤ Output"]
        O1["Streamlit dashboard"]
        O2["Experimental evaluation<br/>metrics · figures · tables"]
    end

    D4 --> M1 & M2 & M3
    M1 & M2 & M3 --> R1 --> R2
    R2 --> X1 & X2
    X1 & X2 --> O1 --> O2
```

### Leakage-prevention rules (non-negotiable)

- ✅ All preprocessing parameters are learned from the **training set only**.
- ✅ Calibration is fitted on a **dedicated validation split** (or proper CV).
- ✅ Decision thresholds are chosen on **validation data**.
- ❌ The **test set never** influences preprocessing, calibration, or thresholds.

### Module map

| Layer | Path | Responsibility |
| --- | --- | --- |
| Data | `src/data/` | `loader.py`, `preprocessing.py`, `validation.py` |
| Models | `src/models/` | `random_forest.py`, `xgboost_model.py`, `logistic_regression.py` |
| Reliability | `src/reliability/` | `calibration.py`, `selective_classification.py` |
| Explainability | `src/explainability/` | `shap_analysis.py` |
| Evaluation | `src/evaluation/` | detection · calibration · selective · performance metrics |
| Experiments | `src/experiments/` | `baseline.py`, `distribution_shift.py`, `comparison.py` |
| UI | `dashboard/` | Streamlit app and pages |

---

## 🗂️ Datasets

| Dataset | Role | Notes |
| --- | --- | --- |
| **[CIC-Bell-DNS-EXF-2021](https://www.unb.ca/cic/datasets/dns-exf-2021.html)** | 🥇 Primary | 641,642 benign · 53,978 light-attack · 323,698 heavy-attack · 30 features (14 stateless + 16 stateful) |
| **[BCCC-CIC-Bell-DNS-2024](https://www.yorku.ca/research/bccc/ucs-technical/cybersecurity-datasets-cds/malicious-dns-and-attacks-bccc-cic-bell-dns-2024/)** | Candidate independent evaluation | Usable only if features and labels are truly compatible |
| **UFU-Do53-EXF / UFU-DoH-EXF** ([paper](https://arxiv.org/abs/2611.36105)) | Candidate stress test | DoH has different observability; DEXAI does **not** inspect encrypted payloads |

**Selection rule:** a dataset is used for independent evaluation *only if* its feature definitions allow a technically meaningful comparison. Matching column names are not enough.

Before any experiment, each dataset is audited for: file formats, feature/label definitions, timestamps, capture IDs, collection conditions, missing values, duplicates, class balance, cross-dataset compatibility, and **leakage**. Use [`docs/dataset_documentation_template.md`](docs/dataset_documentation_template.md) to record the findings.

> Raw data is **git-ignored**. Download datasets manually into `data/raw/` (see [`data/raw/README.md`](data/raw/README.md)).

---

## 🔬 Experiments

```mermaid
flowchart LR
    E1["<b>E1</b><br/>Baseline detection"] --> E2["<b>E2</b><br/>Distribution shift"]
    E2 --> E3["<b>E3</b><br/>Calibration"]
    E3 --> E4["<b>E4</b><br/>Selective classification"]
    E4 --> E5["<b>E5</b><br/>Explainability"]
    E5 --> E6["<b>E6</b><br/>Computational cost"]
```

| # | Experiment | Goal | Key metrics |
| --- | --- | --- | --- |
| **E1** | Baseline detection | Compare RF / XGBoost / LR under one protocol | Precision, Recall, F1, FPR, PR-AUC, ROC-AUC |
| **E2** | Traffic distribution shift | Measure performance change when test ≠ train | Same as E1, in-distribution vs shifted |
| **E3** | Confidence calibration | Compare calibrated vs uncalibrated outputs | Brier score, ECE, reliability diagrams |
| **E4** | Selective classification | Does abstaining reduce errors on accepted predictions? | Coverage, selective risk, % REVIEW, risk-coverage curve |
| **E5** | Explainability | Which features matter and are they stable across conditions? | SHAP global/local, importance comparison |
| **E6** | Computational cost | Overhead of calibration + abstention + SHAP | Train/inference time, memory, model size |

> ⚠️ **Heavy-vs-light attack splits are *not* automatically a distribution-shift test.** Collection conditions and class composition may confound results. Exact shift scenarios are chosen only after the dataset audit.

### Research questions and hypotheses

| RQ | Hypothesis |
| --- | --- |
| **RQ1** Distribution shift | **H1** Detection performance can deteriorate under traffic distribution shift |
| **RQ2** Calibration | **H2** Calibration improves the reliability of predicted probabilities |
| **RQ3** Selective classification | **H3** Abstention reduces errors among accepted predictions |
| **RQ4** Feature stability | **H4** Some DNS features stay informative across conditions |
| **RQ5** Efficiency | **H5** Reliability gains come at acceptable computational cost |

These hypotheses are **not assumed true**; experiments decide.

### Evaluation dimensions

| Detection | Reliability | Computation |
| --- | --- | --- |
| Accuracy*, Precision, Recall, F1, FPR, PR-AUC, ROC-AUC | Brier score, ECE, reliability diagram, coverage, selective risk | Training time, inference time, memory, model size |

\*Accuracy is never used alone, especially with imbalanced classes.

---

## 📊 Dashboard

A Streamlit interface for inspecting results and analyzing DNS observations. **The interface is not the contribution; the validated experimental findings are.**

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ 🛡️ DEXAI     Model: [XGBoost ▾]  Calibration: [Isotonic ▾]  Dataset: [..▾]  │
├───────────────┬───────────────────────────────────────┬──────────────────────┤
│ ▣ Overview    │  KPI CARDS                            │  REVIEW QUEUE        │
│ ◉ Detection   │  Accuracy · Recall · FPR · ECE        │  ──────────────────  │
│ ◎ Reliability │  Coverage · Selective risk · % REVIEW │  #482  p=0.54  ⚠️    │
│ ✋ Selective  ├───────────────────────────────────────┤  #913  p=0.61  ⚠️    │
│ 🔍 Explain    │  RELIABILITY DIAGRAM  │  RISK-COVERAGE│  #1204 p=0.49  ⚠️    │
│ 📈 Results    │  (calibrated vs raw)  │  CURVE        │                      │
│               ├───────────────────────────────────────┤  Decision counts     │
│               │  SHAP: global importance · local view │  ■ BENIGN ■ MAL ■ REV│
└───────────────┴───────────────────────────────────────┴──────────────────────┘
```

| Page | Shows |
| --- | --- |
| **1 · Overview** | Dataset stats, class distribution, model status, experiment summary |
| **2 · DNS Detection** | Upload feature file, pick model, run classification, inspect labels/confidence/REVIEW items |
| **3 · Prediction Reliability** | Confidence distributions, calibration comparison, Brier, ECE, reliability diagrams |
| **4 · Selective Classification** | Coverage, selective risk, thresholds, accepted vs REVIEW, risk-coverage curves |
| **5 · Explainability** | Global SHAP, local SHAP, contribution plots, observation comparison |
| **6 · Experimental Results** | Model comparison, in-distribution vs shifted, calibration results, benchmarks |

---

## 🚀 Quick Start

**Requirements:** Python 3.13 (the version used in development), Git.

```powershell
# 1. Clone
git clone https://github.com/simou-blh/dexai.git
cd dexai

# 2. Virtual environment
python -m venv .venv
.venv\Scripts\Activate.ps1          # Windows PowerShell
# source .venv/bin/activate         # Linux / macOS

# 3. Install dependencies
pip install -r requirements.txt     # or requirements.lock.txt for exact pinned versions

# 4. Environment variables
copy .env.example .env              # cp .env.example .env on Linux / macOS

# 5. Verify the setup
python -m pytest -v

# 6. Launch the dashboard
streamlit run dashboard/app.py
```

Paths and experiment parameters live in [`config.yaml`](config.yaml).

---

## 🗺️ Roadmap

Implementation target: **~5 development days**, assuming dataset access and compatibility checks go smoothly. Cross-dataset experiments are **postponed rather than done incorrectly** if datasets turn out to be incompatible.

- [x] **Day 0: Environment & project skeleton:** repo structure, config, requirements, environment tests (33 passing)
- [ ] **Day 1: Dataset inspection & preparation:** schema, class balance, missing values, duplicates, leakage check, split definition
- [ ] **Day 2: Baseline models:** Logistic Regression, Random Forest, XGBoost, saved models
- [ ] **Day 3: Calibration & selective classification:** sigmoid/isotonic, Brier/ECE, REVIEW mechanism, risk-coverage plots
- [ ] **Day 4: Explainability & dashboard:** SHAP integration, Streamlit pages
- [ ] **Day 5: Experimental evaluation & documentation:** shift experiments, computational benchmarks, figures, report, presentation

---

## 🧭 Scope, Limitations & Ethics

**In scope:** DNS exfiltration detection · supervised ML · calibration · selective classification · SHAP · distribution-shift evaluation · public datasets · reproducible reporting.

**Out of scope:** active intrusion prevention · automatic traffic blocking · production deployment · inspecting encrypted DNS payloads without visibility · detecting *every* tunneling technique · universal zero-day detection · autonomous incident response.

**Ethical commitments**

- Defensive research only, using **public** datasets with provenance and licensing preserved.
- No unauthorized network monitoring, no collection of personal DNS data, **no generation or deployment of real exfiltration attacks**.
- SHAP shows what the *model* relies on, **not causality**.
- Uncertain predictions are never presented as confirmed attacks; human review stays available.

---

## 📁 Repository Structure

```
dexai/
├── config.yaml                  # paths & experiment parameters
├── requirements.txt             # direct dependencies
├── requirements.lock.txt        # pinned versions
├── pytest.ini
├── .env.example
├── data/
│   ├── raw/                     # original datasets (git-ignored)
│   ├── processed/               # cleaned data (git-ignored)
│   └── external/                # independent evaluation data
├── docs/                        # dataset documentation, specification
├── notebooks/                   # exploration & analysis
├── src/
│   ├── data/                    # loader · preprocessing · validation
│   ├── models/                  # RF · XGBoost · Logistic Regression
│   ├── reliability/             # calibration · selective classification
│   ├── explainability/          # SHAP analysis
│   ├── evaluation/              # detection · calibration · selective · performance metrics
│   └── experiments/             # baseline · distribution shift · comparison
├── dashboard/
│   ├── app.py
│   └── pages/
├── models/                      # trained models (git-ignored)
├── results/
│   ├── figures/
│   ├── tables/
│   └── reports/
└── tests/
```

---

## 📚 References

**Datasets**
1. CIC-Bell-DNS-EXF-2021, University of New Brunswick: <https://www.unb.ca/cic/datasets/dns-exf-2021.html>
2. BCCC-CIC-Bell-DNS-2024, York University: <https://www.yorku.ca/research/bccc/ucs-technical/cybersecurity-datasets-cds/malicious-dns-and-attacks-bccc-cic-bell-dns-2024/>
3. UFU-Do53-EXF and UFU-DoH-EXF (2026): <https://arxiv.org/abs/2611.36105>

**Explainable AI for DNS exfiltration**

4. *Comparing Explainable AI Framework: Study Case on Detection of DNS Exfiltration Attack Using Neural Network* (2025): <https://www.sciencedirect.com/science/article/pii/S187705092502705X>

**DNS tunneling & detection**

5. *A Classifier with Unknown Pattern Recognition for DNS Tunneling Detection in Dynamic Networks* (2026): <https://www.mdpi.com/2079-9292/15/3/709>
6. *AI-driven DNS tunneling detection using temporal aware heterogeneous GNN* (2026): <https://www.sciencedirect.com/science/article/pii/S2590005626005825>
7. *Information-Based Heavy Hitters for Real-Time DNS Data Exfiltration Detection*, NDSS 2024: <https://www.ndss-symposium.org/wp-content/uploads/2024-388-paper.pdf>
8. *DNS Exfiltration Guided by Generative Adversarial Networks* (2024): <https://ieeexplore.ieee.org/abstract/document/10628994>

**Reliability & evaluation**

9. *Benchmark-shift-aware intrusion detection research* (2026): <https://www.mdpi.com/2079-9292/15/17/3761>

> These references form the *initial* literature base and must be reviewed in detail (protocols, datasets, features, limitations) before the literature review is considered complete.

---

## 📄 License

Released under the [MIT License](LICENSE).

<div align="center">

**DEXAI** · Reliability-oriented AI cybersecurity research · Built by [@simou-blh](https://github.com/simou-blh)

*Research Specification v2.0: ready for dataset and methodology validation.*

</div>
