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

**Status (2026-12-18):** research prototype complete: detection, calibration, REVIEW, SHAP, cross-dataset test, alert layer and dry-run recommendations. 71 tests pass, also in a fresh clone. Not a production system; it blocks nothing.

[Overview](#-overview) · [Findings](#-key-findings) · [The Problem](#-the-problem) · [Approach](#-approach) · [Architecture](#-architecture) · [Datasets](#-datasets) · [Experiments](#-experiments) · [Dashboard](#-dashboard) · [Quick Start](#-quick-start) · [Roadmap](#-roadmap) · [Limitations](#-scope-limitations--ethics)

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

> **Scientific positioning.** DEXAI does **not** claim to be the first to use calibration, selective prediction, or SHAP in cybersecurity. Its contribution is the **experimental study of these mechanisms together, for DNS exfiltration, under changing traffic conditions**. Our scoping review found earlier work on each mechanism separately ([details](docs/literature_review.md)).

---

## 📈 Key Findings

![Cross-dataset results](docs/figures/cross_dataset.png)

1. **A near-perfect score did not mean a reliable detector.** Every model exceeds 99.9% accuracy on its own dataset. On traffic from another tool, Random Forest and XGBoost detect only 71% of the tunnel queries. Logistic Regression keeps 99.9%.
2. **`REVIEW` prevents most silent misses, at a high price.** Random Forest goes from missing 29% of the tunnel queries to missing none, but 96% of them, and 19% of benign queries, then need a human.
3. **Calibration helps only for the kind of shift it was fitted on.** Tuned on synthetic stress, it works there and raises false positives on the real shift.
4. **Public labels need checking.** The CIC CSV files lack the exfiltration queries, and the UFU-Do53-EXF tunnel packets carry no data (the dnscat2 tunnel was idle, so this tests detection of another tool's tunnel, not of stolen data).
5. **The tree models lean on one constant string.** Without the literal `dnscat.` text in the names, Random Forest finds 3% and XGBoost 11% of the tunnel queries; Logistic Regression still finds 98%.
6. **An alert layer works in the lab, with a thin margin (demonstration).** Grouping decisions per host in 10-second windows flags all 6 held-out attack sessions after 6.6 s on average, with no false alert in 17 to 18 hours of benign traffic. One benign burst of internationalised domain names came close to alerting. The testbed has one client and the destination address separates the classes, so this is not a benchmark. Recommendations are dry-run only: nothing is blocked.
7. **Synthetic hex and base32 training names remove the trees' dependence on `dnscat.`, but the test is not blind.** Model choices were locked on CIC plus generated names before UFU was scored. Without `dnscat.`, the selected Random Forest and XGBoost find 100% of tunnel names (before: 3% and 11%) at 0.1% FPR. Hex was chosen knowing that dnscat2 uses hex. The same models miss dictionary-word names.
8. **The blind test on two new tools failed.** On Korving-F, the frozen models find about 21% of distinct iodine names and 1 to 4% of dns2tcp names. Most of these names are short polling messages, unlike the long names the models were trained on.
9. **Judging a minute of traffic instead of one name notices every lab tunnel, mostly because of volume.** With each tool left out of training in turn, the two-layer detector alerts all tunnels of all four tools with under 1% false positives on benign windows (grouped by source and domain; grouped by source only, two tools miss that limit). The name layer matters mainly for slowed-down tunnels (synthetic). This is not a blind test, and the low false-positive rate did not hold on a new network (finding 11).
10. **A second blind test, on names only, was half passed.** The frozen name layer flags 97.8% of dnscapy names but only 56.7% of tuns names (we expected at least 90%), with 3.1% false positives. It still misses most short numbered polling names.
11. **The first blind test of the full detector failed on false alarms.** On captures it had never seen, the frozen detector alerts 10 of 11 tunnels of four new tools, but also 11.4% of benign campus windows (target: under 1%). The name layer mistakes long machine-generated host names for tunnels. A plain count of new names did better on this test, though it failed on others.
12. **Asking both layers to agree removes most of those false alarms, but the target is still missed.** Detector v3 was tested with one of eight tools and one of three networks held out together. False positives stay under 2% in 23 of 24 folds (campus average 0.69%). Five of eight tools reach 80% of tunnels alerted in every fold; dns2tcp, dnsshell and ozymandns do not, always when the CIC network is the missing one. This is not a blind test.
13. **The final blind test could not be run.** DNSTunnel2026 was reserved for detector v3, but its published file contains masked numbers instead of names. Nothing was scored. v3 got its blind test later (finding 16).
14. **Looking back 24 hours did not solve slow tunnels.** Detector v4 adds a long-window layer. On synthetic tunnels that send one ordinary word per minute, it alerts 49% (UFU) and 10% (Tu), and none at one per 10 minutes. It also raises false alarms on 20% of benign CIC traffic units. A plain count of distinct subdomains does better, but gives 10.6% false alarms on the campus network. v4 is not adopted.
15. **Counting names that are never repeated finds slow tunnels with few false alarms, but the blind target was missed by a little.** Detector v5 compares this count with the network's own first hours. On GraphTunnel, data it had never seen, it alerts all 24 tunnels and all synthetic 24-hour word tunnels, but also 1.11% of benign units (limit: 1%). Two plain fixed limits did better there, although they fail on the campus network when it is left out.
16. **Detector v3 passed its first blind test.** On the same data it alerts 23 of 24 tunnels of ten tools with 0.38% false positives (limit: 2%). These tunnels are fast, and the benign traffic comes from a script. v3 still cannot see slow tunnels.
17. **Asking for persistence lowers false alarms but opens a door.** Detector v6 also counts names that are repeated a few times, and alerts only after four high hours in six. In development it keeps false positives under 1% on all four networks and finds 49 to 100% of SYNTHETIC tunnels built to escape v5. In exchange it misses short tunnels, and bursts of up to three hours can carry about 396 KB a day unseen. Its blind test, on the owner's own traffic, is not done yet.

### Final results (models frozen 2026-12-19)

Tests on independent data. Three values: Logistic Regression / Random Forest / XGBoost.

| Dataset | Blind? | Detector | Tool | Found | False positives | Outcome |
|---|---|---|---|---|---|---|
| UFU-Do53-EXF | independent data, thresholds fixed before | first models: LogReg / RF / XGBoost | dnscat2 | 99.95 / 70.8 / 71.5% of names | 1.7 / 2.7 / 3.9% of names | trees fail |
| UFU-Do53-EXF | **no** (hex chosen knowing dnscat2 uses it) | robust models, without "dnscat." | dnscat2 | 99.99 / 100 / 100% of names | 3.7 / 0.1 / 0.1% of names | trees repaired |
| Korving-F | yes | robust models | iodine | 20.8 / 20.9 / 20.9% of names | no benign traffic | **failed** |
| Korving-F | yes | robust models | dns2tcp | 1.0 / 2.9 / 1.1% of names | no benign traffic | **failed** |
| Bubnov v2 | yes | v2, name layer only | dnscapy | 97.8% of names | 3.1% of names | expectation met |
| Bubnov v2 | yes | v2, name layer only | tuns | 56.7% of names | 3.1% of names | **expectation (90%) missed** |
| Tu et al. | yes | v2, both layers | cobaltstrike, det, dnsshell, ozymandns | 10 of 11 tunnels | 11.4% of campus windows | **target missed** |
| DNSTunnel2026 | **not scored** | v3, both layers | SmoothFlow | none | none | names are masked in the published file |
| GraphTunnel | yes | **v3, both layers (AND)** | 10 tools, 3 of them new | 23 of 24 tunnels | 0.38% of windows | **target met** |
| GraphTunnel | yes | v5, 24-hour count | same | 24 of 24 tunnels | 1.11% of source-domain-hours | **target missed (limit 1%)** |

Detector v3, one tool and one network held out together (**not blind**; target: 80% of tunnels alerted everywhere, false positives under 2%):

| Held-out tool (tunnels) | Alerted without CIC | without UFU | without Tu campus | Highest false-positive rate | Target |
|---|---|---|---|---|---|
| DNSExfiltrator (13) | 100% | 100% | 100% | 0.24% | met |
| cobaltstrike (6) | 100% | 100% | 100% | 0.18% | met |
| det (1) | 100% | 100% | 100% | 0.20% | met |
| iodine (132) | 84.4% | 100% | 100% | 0.19% | met |
| dnscat2 (21) | 81.0% | 100% | 100% | 0.24% | met |
| dns2tcp (36) | 57.2% | 100% | 100% | 1.01% | **missed** |
| dnsshell (2) | 50% | 100% | 100% | 2.73% | **missed** |
| ozymandns (2) | 50% | 100% | 100% | 0.77% | **missed** |

Detector v4, SYNTHETIC word-based tunnels of 24 hours (**not blind**; target: 80% alerted, false positives under 1% per source, domain and hour; **missed, v4 is not adopted**):

| Missing network | Rate | v4 | Count rule | v3 | False positives: v4 / count rule / v3 |
|---|---|---|---|---|---|
| UFU | 1 per minute | 48.7% | 100% | 0% | 0.12 / 0.22 / 0.00% |
| UFU | 1 per 10 minutes | 0% | 100% | 0% | same |
| Tu | 1 per minute | 10.1% | 100% | 0% | 0.23 / 10.6 / 0.44% |
| Tu | 1 per 10 minutes | 0% | 100% | 0% | same |
| CIC | 1 per minute | 84.2% | 100% | 0% | 19.9 / 0.00 / 0.00% |
| CIC | 1 per 10 minutes | 95.6% | 100% | 0% | same |

Detector v5, SYNTHETIC word-based tunnels of 24 hours (target: 95% alerted, false positives under 1% per source, domain and hour):

| Network | Blind? | 1 per minute | 1 per 10 minutes | False positives |
|---|---|---|---|---|
| CIC held out | no | 100% | 100% | 0.09% |
| UFU held out | no | 100% | 100% | 0.12% |
| Tu held out | no | 100% | 87.5% | 0.15% |
| GraphTunnel | **yes** | 100% | 100% | **1.11%** |

- **Detector v3 has passed one blind test** (GraphTunnel: 23 of 24 fast laboratory tunnels, 0.38% false positives). The benign traffic there is a script that queries popular domains, not people. In the development test above, v3 missed its target for three of eight tools.
- v2 failed its blind test on false alarms (Tu et al.), and v5 missed its target by a little (GraphTunnel: 1.11% false positives, limit 1%).
- "Names" and "tunnels" are different units: a detector can miss most names of a tunnel and still notice it. Rows with different units must not be compared.
- All tunnels come from laboratories. Three tools have one or two tunnels, so one tunnel is 50 or 100 points.
- v3 depends on the networks that set its thresholds, and it often misses slow tunnels (SYNTHETIC test).
- The Tu captures have no licence yet. They are never redistributed, and no trained model is published.

![Alert layer on test sessions](docs/figures/alerts_timeline.png)

Full results, limits and evidence: [docs/DEXAI_report.md](docs/DEXAI_report.md).
Key findings with sources: [docs/FINDINGS.md](docs/FINDINGS.md). Blind-test protocol, fixed before the download: [docs/blind_test_protocol.md](docs/blind_test_protocol.md).

![Current vs robust models](docs/figures/robust_tradeoff.png)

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
        D2 --> D3["Preprocessing<br/>labels rebuilt from PCAPs · deduplication"]
        D3 --> D4["Six lexical features<br/>of the query name"]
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
| Data | `src/data/` | `inspect_*.py` (audits), `build_query_table.py`, `build_features.py`, `build_ufu_table.py`, `build_events_table.py`, `build_ufu_events.py` |
| Models | `src/models/` | `random_forest.py`, `xgboost_model.py`, `logistic_regression.py` |
| Reliability | `src/reliability/` | `calibration.py`, `selective_classification.py`, `conformal.py` (split conformal, policy C) |
| Sessions | `src/sessions/` | `features.py` (queries grouped by source and time window; addresses and times are keys, never features; own-history and peer z-scores) |
| Encoding robustness | `src/robust/` | `features.py` (character-bigram score, shortcut check, synthetic hex/base32 training names), `models.py` (model variants) |
| Explainability | `src/explainability/` | `shap_analysis.py` |
| Evaluation | `src/evaluation/` | detection · calibration · selective · performance metrics |
| Experiments | `src/experiments/` | `baseline`, `distribution_shift`, `stress_shift`, `reliability`, `explainability`, `benchmark`, `ablation`, `seed_stability`, `cross_dataset`, `cross_dataset_seeds`, `conformal`, `export_artifacts`, `encoding_robustness` (synthetic), `session_detector`, `robust_validation` (selection, CIC + synthetic only), `robust_final` (test of the locked selection), `blind_korving` (blind test on Korving-F), `plot_*` (figures) |
| Response (dry-run) | `src/response/` | `aggregation.py` (time-window alerts per host), `planner.py` (text recommendations; never executes anything) |
| UI | `dashboard/` | `app.py`, a seven-page Streamlit app: Overview, Live Monitor, Alerts & Hosts, Explainability, Reliability, Results, About |

---

## 🗂️ Datasets

| Dataset | Role | Notes |
| --- | --- | --- |
| **[CIC-Bell-DNS-EXF-2021](https://www.unb.ca/cic/datasets/dns-exf-2021.html)** | 🥇 Primary | We use the **PCAPs**, not the provided CSVs: 425,141 queries, 357,450 after deduplication ([why](docs/dataset_cic_bell_dns_exf_2021.md)) |
| **[BCCC-CIC-Bell-DNS-2024](https://www.yorku.ca/research/bccc/ucs-technical/cybersecurity-datasets-cds/malicious-dns-and-attacks-bccc-cic-bell-dns-2024/)** | Not used | Derived from the primary dataset, so not an independent test |
| **UFU-Do53-EXF** ([paper](https://arxiv.org/abs/2611.36105), [data](https://github.com/CborgesUFU/DNS-360-Dataset)) | 🧪 Independent evaluation | Different tool (dnscat2), lab and benign domains. CC BY-NC 4.0. The DoH part is not used |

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
| **7 · Robust detectors** | Final test of the locked selection, trade-off figure, validation and shortcut check, SYNTHETIC encoding table; caveat: hex chosen knowing dnscat2 uses hex |
| **8 · Conformal (policy C)** | Coverage, REVIEW and misses per test and model; caveat: guarantee only without shift |
| **9 · Session detector** | Results per window and test; caveats: peer baseline not testable on UFU, SYNTHETIC word sessions |
| **10 · Alerts and response (dry-run)** | Banner "Recommendations only. Nothing is blocked.", session selector, window timeline, alert windows, recommendations with example firewall rules marked NOT EXECUTED |

---

## 🚀 Quick Start

**Requirements:** Python 3.13 (the version used in development), Git.

```powershell
# 1. Clone
git clone https://github.com/simou-blh/dexai-dns-exfiltration-detection.git
cd dexai-dns-exfiltration-detection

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

```

**Reproduce the results.** Download the PCAPs of CIC-Bell-DNS-EXF-2021 into `data/raw/CIC-Bell-DNS-EXF-2021/PCAP/` and the UFU-Do53-EXF captures into `data/raw/UFU-EXF/Do53/`, then run in this order:

```powershell
python -m src.data.build_query_table
python -m src.data.build_features
python -m src.data.build_ufu_table
python -m src.data.inspect_ufu_payload
python -m src.data.inspect_hosts
python -m src.data.build_events_table
python -m src.data.build_ufu_events
python -m src.experiments.baseline
python -m src.experiments.distribution_shift
python -m src.experiments.stress_shift
python -m src.experiments.reliability
python -m src.experiments.seed_stability
python -m src.experiments.cross_dataset
python -m src.experiments.cross_dataset_seeds
python -m src.experiments.conformal
python -m src.experiments.plot_cross_dataset
python -m src.experiments.explainability
python -m src.experiments.benchmark
python -m src.experiments.ablation
python -m src.experiments.export_artifacts
python -m src.experiments.encoding_robustness
python -m src.experiments.session_detector
python -m src.experiments.robust_validation
python -m src.experiments.robust_final
python -m src.data.download_korving
python -I scripts/run_isolated.py src.data.build_korving_table
python -m src.experiments.blind_korving
python -I scripts/run_isolated.py src.data.build_tunnel_events ufu
python -I scripts/run_isolated.py src.data.build_tunnel_events korving
python -m src.data.build_tunnel_windows
python -m src.experiments.two_layer_select     # commit the selection before the next line
python -m src.experiments.two_layer_outer      # runs once
python -m src.experiments.two_layer_summary
python -m src.experiments.two_layer_final
python -m src.data.download_bubnov
python -I scripts/run_isolated.py src.experiments.blind_bubnov   # runs once
python -m src.data.download_tu                 # no licence: evaluation only, never redistribute
python -I scripts/run_isolated.py src.data.build_tu_events
python -I scripts/run_isolated.py src.experiments.blind_tu       # runs once
python -m src.experiments.blind_tu_summary
python -I scripts/run_isolated.py src.data.stream_domainradar cesnet     # then: umbrella
python -m src.data.build_v3_tables
python -m src.experiments.v3_select            # commit the selection before the next line
python -m src.experiments.v3_outer             # runs once
python -m src.experiments.v3_summary
python -m src.experiments.v3_final
python -m src.data.build_v4_tables units       # then: names
python -m src.experiments.v4_select            # commit the selection before the next line
python -m src.experiments.v4_outer             # runs once
python -m src.experiments.v4_summary
python -m src.data.build_v5_tables
python -m src.experiments.v5_select            # commit the selection before the next line
python -m src.experiments.v5_outer             # runs once
python -m src.experiments.v5_summary
python -m src.v5.final                         # reference of the final v5
python -m src.data.download_graphtunnel        # no licence: evaluation only, never redistribute
python -I scripts/run_isolated.py src.data.build_graphtunnel_events
python -I scripts/run_isolated.py src.experiments.blind_graphtunnel v5   # runs once, then: v3
python -m src.experiments.blind_graphtunnel_summary
python -m src.experiments.final_summary        # tables of all blind tests and of v3
python -m src.response.aggregation
python -m src.response.planner
python -m src.experiments.plot_alerts
python -m streamlit run dashboard/app.py
```

The Live Monitor scores DNS names and times with the frozen detectors v3 and v6: a recorded demonstration, an uploaded CSV or PCAP, or a live log of a PC or server you own (`scripts/live_capture.ps1` and `python -m src.live.watch <label>`). It never blocks anything, and its recommendations are text. The dashboard listens on this computer only.

Behind every page, an animated DNS scene shows the worst decision of the traffic chosen on Live Monitor or Alerts & Hosts: SAFE, REVIEW NEEDED or UNDER ATTACK. It is decoration: nothing is measured or blocked by it. The sidebar switch "DEMO background" forces a state for presentations, and the badge then says DEMO. Pictures: `docs/figures/dashboard_safe.png`, `dashboard_attack.png`, `dashboard_review.png`, and all pages in `dashboard_pages_1920.jpg` and `dashboard_pages_1366.jpg`.

On a fresh clone without the data, the dashboard still starts: the versioned tables and figures are shown, and pages that need the processed data or the fitted models say which command to run.

Paths and experiment parameters live in [`config.yaml`](config.yaml).

---

## 🗺️ Roadmap

- [x] **Dataset audit:** CSVs rejected, labels rebuilt from the packet captures
- [x] **Baseline models:** Logistic Regression, Random Forest, XGBoost
- [x] **Reliability:** calibration, REVIEW mechanism, risk-coverage curves
- [x] **Explainability and dashboard:** SHAP, Streamlit app
- [x] **Evaluation:** held-out traffic, synthetic stress, five seeds, cost, cross-dataset test
- [x] **Literature:** scoping review ([docs/literature_review.md](docs/literature_review.md))
- [x] **Alert layer and dry-run response:** time-window alerts per host, text recommendations only
- [x] **Presentation outline** ([docs/PRESENTATION_OUTLINE.md](docs/PRESENTATION_OUTLINE.md))
- [ ] **Presentation slides**
- [ ] **Evaluation with several clients and several tunnelling tools**
- [ ] **Systematic literature review** in IEEE Xplore, ACM DL and Scopus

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
dexai-dns-exfiltration-detection/
├── config.yaml                  # paths & experiment parameters
├── requirements.txt             # direct dependencies
├── requirements.lock.txt        # pinned versions
├── pytest.ini
├── .env.example
├── data/
│   ├── raw/                     # original datasets (git-ignored)
│   ├── processed/               # cleaned data (git-ignored)
│   └── external/                # independent evaluation data
├── docs/                        # report, dataset notes, literature review, figures
├── src/
│   ├── data/                    # audits · query tables · features
│   ├── models/                  # RF · XGBoost · Logistic Regression
│   ├── reliability/             # calibration · selective classification · conformal
│   ├── sessions/                # session features (source x time window)
│   ├── robust/                  # encoding-robust features and model variants
│   ├── explainability/          # SHAP analysis
│   ├── evaluation/              # detection · calibration · selective · performance metrics
│   ├── experiments/             # one script per experiment
│   └── response/                # time-window alerts · dry-run recommendations (no execution)
├── dashboard/
│   └── app.py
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

> What each paper does and does not cover, and which ones we could read, is in [docs/literature_review.md](docs/literature_review.md).

---

## 📄 License

Released under the [MIT License](LICENSE).

<div align="center">

**DEXAI** · Reliability-oriented AI cybersecurity research · Built by [@simou-blh](https://github.com/simou-blh)

*Research prototype, not a production monitor.*

</div>
