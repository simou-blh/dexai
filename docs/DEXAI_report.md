# DEXAI: Confidence-Aware and Explainable AI for DNS Exfiltration Detection Under Traffic Distribution Shifts

Research prototype report (draft). Results come from the scripts in `src/experiments/` and the tables in `results/tables/`. Every number below can be regenerated with the commands in the README.

## 1. Summary
We built a packet-level DNS exfiltration detector on CIC-Bell-DNS-EXF-2021 and studied its reliability with confidence calibration, selective classification (BENIGN / MALICIOUS / REVIEW) and SHAP. Main outcomes:
- The provided CSV labels are unusable for supervised learning; we rebuilt labels from the PCAPs with a validated packet rule.
- The task is easy: every model exceeds 99.9% accuracy in-distribution and on natural held-out partitions.
- Reliability problems appear only under SYNTHETIC feature-space stress, where models become confidently wrong, mostly by missing attacks.
- Isotonic calibration fitted on clean validation data worsened calibration under shift. A threshold chosen on clean validation never abstains; one chosen on perturbed validation cuts accepted errors at a coverage cost.
- Calibration and the REVIEW decision cost almost nothing; SHAP is the only expensive component.

## 2. Related work and novelty
Not written yet. The reference list in the v2.0 specification has not been verified by us. Until a systematic literature review is done, this project makes no claim of novelty. Its contribution is the experimental design and the findings reported here.

## 3. Dataset and label reconstruction
- Source and citation: see `docs/dataset_cic_bell_dns_exf_2021.md`.
- CSV audit: stateful and stateless CSVs have no label column; 294,300 of 294,353 attack-folder stateless rows have feature vectors also found in benign rows; the attacker domain appears in one CSV row.
- The dataset page states labels come from timestamps. Several attack files extend beyond the documented attack windows (up to about 7h50m for heavy_text).
- PCAP audit: capture snap length is 96 bytes; dpkt cannot fully parse most attack queries because the names are cut (53 visible characters), which explains their absence from the CSVs.
- Label rule: UDP/53 query whose first label is "init" or numeric and whose name is cut off or ends with cicresearch.ca. It matches 251,568 queries in attack PCAPs and 0 in benign PCAPs, and reproduces the documented attack windows.
- Table: 425,141 queries from 18 captures; after deduplication by qname 357,450 (251,564 positive, 105,886 benign); stratified 60/20/20 split (214,470 / 71,490 / 71,490).

## 4. Method
- Features: six lexical features computed on the lowercased visible name (entropy, digit ratio, special ratio, unique-character ratio, vowel ratio, longest digit run). Capture artifacts (visible length, truncation flag, first-label type) are excluded from models and used only in an ablation.
- Models: Logistic Regression, Random Forest, XGBoost (configuration in `config.yaml`, seed 42).
- Calibration: sigmoid and isotonic, fitted on clean validation data only.
- Selective classification: accept if confidence >= tau, else REVIEW. Target selective risk 0.5%. Policy A chooses tau on clean validation; policy B on validation plus two perturbed copies (noise 0.5, mimicry 0.2).
- Synthetic stress (clearly not real traffic): Gaussian noise scaled by training standard deviation; mimicry moves exfiltration rows a fraction toward the benign mean.
- Explainability: SHAP (exact linear SHAP for Logistic Regression, TreeExplainer for tree models).

## 5. Results

### 5.1 Baseline and natural shift (RQ1)
- In-distribution (threshold 0.5): all configurations reach accuracy >= 0.9998; worst case 11 false positives out of 21,177 benign test queries.
- Natural held-out scenarios (light to heavy, heavy to light, six leave-one-attack-type-out, held-out benign sessions): lowest F1 0.99958, highest FPR 0.0015, recall >= 0.9997, ECE <= 0.0006.
- H1 is NOT supported by natural shifts on this dataset. The detectors rely on lexical randomness, which is the same across file types, intensities and sessions.

### 5.2 Synthetic stress (RQ1)
- Mimicry 0.2: recall 0.9985 (LogReg), 0.9879 (RF), 0.7257 (XGBoost). Mimicry 0.4: 0.1877, 0.0592, 0.0.
- Noise 1.0: XGBoost ECE 0.2052; models keep mean confidence of about 0.90 to 0.98 while accuracy falls to 0.77 to 0.89.
- Errors are mostly false negatives (missed exfiltration).
- H1 is supported only under synthetic perturbation, so it shows what can go wrong, not what happens in real traffic.

### 5.3 Calibration (RQ2)
- Isotonic wins on clean validation Brier but is worse than uncalibrated scores under shift (RF at noise 0.5: Brier 0.0949 vs 0.0431; ECE 0.101 vs 0.017). Sigmoid is close to uncalibrated.
- H2 is only partly supported: calibration is harmless on clean data and can be harmful under shift when fitted on clean data.

### 5.4 Selective classification (RQ3)
- Policy A never abstains (tau = 0.5 for every model; 0% REVIEW).
- Policy B (uncalibrated scores), mimicry 0.2: XGBoost REVIEW 54.4%, accepted false negatives 288 instead of 13,800, selective risk 0.0090; RF REVIEW 54.4%, selective risk 0.0004.
- Abstention has a ceiling: XGBoost stays confidently wrong at mimicry 0.4 and above, and thresholds tuned at one shift level do not hold at others (RF at noise 1.0: selective risk 0.090).
- H3 is supported conditionally: it needs a threshold chosen with shift-aware validation data and it costs coverage.

### 5.5 Explainability (RQ4)
- Entropy dominates (importance share 0.50 to 0.66), followed by longest digit run.
- Under natural training scenarios the XGBoost importance ranking is stable (Spearman 0.94 to 1.0; with six features 0.943 is one adjacent swap).
- Under synthetic mimicry the XGBoost share of unique-character ratio rises from 0.07 to 0.32 and Spearman falls to 0.77.
- Ablation: removing unique-character ratio raises XGBoost mimicry-0.2 recall from 0.726 to 0.958 (exploratory, evaluated on perturbed test data).
- SHAP values explain model behaviour, not causes.

### 5.6 Cost (RQ5)
- Calibrator fit 2 to 16 ms; apply about 0.02 to 0.03 ms per 1,000 queries; REVIEW decision about 0.07 ms per 1,000.
- Training: LogReg 0.12 s, XGBoost 0.73 s, RF 6.8 s. Single-query latency: 0.26 ms, 0.72 ms, 28 ms. Model size: 1.3 KB, 252 KB, 2.7 MB.
- End to end (feature extraction, detection, isotonic calibration, decision): 8.5 to 13.3 ms per 1,000 queries (about 75,000 to 117,000 queries per second on one machine).
- SHAP per 1,000 rows: about 0.02 ms (LogReg), 57 ms (XGBoost), 1,376 ms (RF).
- H5 is supported. Raw PCAP parsing is not included in these timings.

## 6. Limitations
- One dataset, one tool (DNSExfiltrator), one attacker domain, one encoding; no cross-dataset evaluation.
- PCAPs are truncated (96 bytes), so the visible name is cut at 53 characters; the models are trained on that view.
- Labels come from our own rule. The rule is validated on this dataset only.
- Stress tests are synthetic feature perturbations, not real traffic, and selective-classification thresholds were tuned on perturbations of the same kind.
- Long benign names (visible length >= 25, 2.8% of benign test queries) have a false-positive rate of 1.2 to 4.7%, far above the headline FPR.
- Stateful features could not be reproduced (DNSDB lookups).
- Results use one split seed; variance across seeds was not measured.
- This is a research prototype, not a production monitor.

## 7. Deviations from specification v2.0
- Features come from the query name, not the 30 CSV features; labels come from a PCAP rule, not folders or time windows.
- Stateful features and the additional datasets (BCCC-CIC-Bell-DNS-2024, UFU-Do53/DoH-EXF) were not used.
- Isolation Forest was not run (optional in the spec).
- A synthetic stress test and an ablation were added.

## 8. Future work
- Systematic literature review and novelty assessment.
- Cross-dataset evaluation and real traffic from other tools and encodings.
- Multiple seeds with confidence intervals.
- Calibration fitted on shift-aware validation data; conformal or abstention methods with coverage guarantees.
- Longer captures without truncation.

## 9. Reproducibility
See the README for the ordered list of commands. Raw data are not distributed; see the dataset license and citation.