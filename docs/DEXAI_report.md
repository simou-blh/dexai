# DEXAI: Confidence-Aware and Explainable AI for DNS Exfiltration Detection Under Traffic Distribution Shifts

Research prototype report. Results come from the scripts in `src/experiments/` and the tables in `results/tables/`. Every number below can be regenerated with the commands in the README.

## 1. Summary
We built a packet-level detector of DNS exfiltration on CIC-Bell-DNS-EXF-2021 and studied whether its decisions stay reliable when the traffic changes. It combines confidence calibration, selective classification (BENIGN / MALICIOUS / REVIEW) and SHAP. Main outcomes:
- **A near-perfect score did not mean a reliable detector.** Every model exceeds 99.9% accuracy on held-out CIC traffic. On an independent dataset made with another tool (dnscat2), recall at the default threshold falls to 71% for Random Forest and 71% for XGBoost. Logistic Regression keeps 99.9%.
- **REVIEW prevents most silent misses, at a high price.** With thresholds tuned on CIC only, Random Forest misses none of the tunnel queries and XGBoost 4%. But 90 to 96% of those queries go to REVIEW instead of raising an alert, and so do 19 to 36% of benign queries.
- **Calibration helps only for the kind of shift it was fitted on.** Fitted on clean data, isotonic calibration is harmful under synthetic stress. Fitted on stressed data, it is the best or close to the best option there, yet it raises false positives sharply on the real shift.
- **Two public datasets do not contain what their labels suggest.** The CIC CSV files lack the exfiltration queries, so we rebuilt the labels from the packet captures. The dnscat2 packets of UFU-Do53-EXF carry no data bytes in either direction.
- Calibration and REVIEW cost almost nothing to compute. SHAP is the only expensive part.

![Cross-dataset results](figures/cross_dataset.png)

## 2. Related work and novelty
A scoping review (13 works, search log and reading status in `docs/literature_review.md`) gives this position:
- Each mechanism already exists in this field. The authors of CIC-Bell-DNS-EXF-2021 use a "suspicious" class between benign and malicious. CONFIDERAI combines conformal prediction with rule-based explanations and is tested on DNS tunnelling. Tomic et al. (2026) report a Brier score for exfiltration detection. SHAP has been applied to this same dataset.
- Failure on unseen data is also known. GraphTunnel (IEEE TIFS 2024) reports a CNN falling from 99.71% F1 on CIC-Bell-DNS-EXF-2021 to 57.14% on an unseen dataset.
- In the text we could read, we did not find a DNS study that measures calibration and abstention together under a real cross-tool shift with every threshold fixed on the source data, nor a report of the two dataset problems above.

This was not a systematic review and two papers could not be opened. We therefore say "we did not find", and make no claim to be first.

## 3. Dataset and label reconstruction
- Source and citation: see `docs/dataset_cic_bell_dns_exf_2021.md`.
- CSV audit: stateful and stateless CSVs have no label column; 294,300 of 294,353 attack-folder stateless rows have feature vectors also found in benign rows; the attacker domain appears in one CSV row.
- The dataset page states labels come from timestamps. Several attack files extend beyond the documented attack windows (up to about 7h50m for heavy_text).
- PCAP audit: capture snap length is 96 bytes; dpkt cannot fully parse most attack queries because the names are cut (41 visible characters), which explains their absence from the CSVs.
- Label rule: UDP/53 query whose first label is "init" or numeric and whose name is cut off or ends with cicresearch.ca. It matches 251,568 queries in attack PCAPs and 0 in benign PCAPs, and reproduces the documented attack windows.
- Independent evaluation data: UFU-Do53-EXF (Borges and Miani, 2026), ten captures with a different tool (dnscat2), laboratory and benign domain list. Labels are the authors' capture scenarios. We dropped 152 background names (such as ubuntu.com) from the exfiltration captures.
- Payload audit of UFU-Do53-EXF: an encrypted dnscat2 message has 17 bytes of overhead according to the tool's protocol document. All 3,446,975 message queries and the 3,446,973 answers we parsed have exactly that size, so they carry no data. The captures show an idle tunnel being polled. They test the detection of another tool's tunnel, not of stolen data leaving.
- Table: 425,141 queries from 18 captures; after deduplication by qname 357,450 (251,564 positive, 105,886 benign); stratified 60/20/20 split (214,470 / 71,490 / 71,490).

## 4. Method
- Features: six lexical features computed on the lowercased visible name (entropy, digit ratio, special ratio, unique-character ratio, vowel ratio, longest digit run). Capture artifacts (visible length, truncation flag, first-label type) are excluded from models and used only in an ablation.
- Models: Logistic Regression, Random Forest, XGBoost (configuration in `config.yaml`, seed 42).
- Calibration: sigmoid and isotonic, fitted on clean validation data only.
- Selective classification: accept if confidence >= tau, else REVIEW. Target selective risk 0.5%. Policy A chooses tau on clean validation; policy B on validation plus two perturbed copies (noise 0.5, mimicry 0.2).
- Synthetic stress (clearly not real traffic): Gaussian noise scaled by training standard deviation; mimicry moves exfiltration rows a fraction toward the benign mean.
- Stability: the split, the model and the noise are redrawn for five seeds. We report mean and standard deviation.
- Cross-dataset test: models, calibrators and thresholds use CIC only; UFU labels are used only for scoring. UFU names are cut to the same 41 visible characters, deduplicated, and names already seen in CIC are removed (1,061,705 benign names; 500,000 tunnel names drawn at random from 3.4 million near-identical ones).
- Explainability: SHAP (exact linear SHAP for Logistic Regression, TreeExplainer for tree models).

## 5. Results

### 5.1 Baseline and natural shift (RQ1)
- In-distribution (threshold 0.5): all configurations reach accuracy >= 0.9998; worst case 11 false positives out of 21,177 benign test queries.
- Natural held-out scenarios (light to heavy, heavy to light, six leave-one-attack-type-out, held-out benign sessions): lowest F1 0.99958, highest FPR 0.0015, recall >= 0.9997, ECE <= 0.0006.
- Within this dataset, H1 is NOT supported by natural shifts. The detectors rely on lexical randomness, which is the same across file types, intensities and sessions.

### 5.2 Synthetic stress (RQ1)
- Mimicry 0.2: recall 0.9985 (LogReg), 0.9879 (RF), 0.7257 (XGBoost). Mimicry 0.4: 0.1877, 0.0592, 0.0.
- Noise 1.0: XGBoost ECE 0.2052; models keep mean confidence of about 0.90 to 0.98 while accuracy falls to 0.77 to 0.89.
- Errors are mostly false negatives (missed exfiltration).
- Over five seeds the order of the models is stable: at mimicry 0.2, recall is 0.999 (LogReg), 0.967 +/- 0.019 (RF) and 0.731 +/- 0.040 (XGBoost).
- This is synthetic evidence. Section 5.3 gives the real test.

### 5.3 Real shift: another dataset and another tool (RQ1)
Trained on CIC, tested on UFU-Do53-EXF, threshold 0.5, five seeds (mean +/- standard deviation):

| Model | Recall on CIC test | Recall on UFU | Recall on UFU without the "dnscat." text | FPR on UFU |
|---|---|---|---|---|
| Logistic Regression | 1.000 | 0.999 +/- 0.000 | 0.982 +/- 0.009 | 0.017 +/- 0.004 |
| Random Forest | 1.000 | 0.708 +/- 0.031 | 0.030 +/- 0.013 | 0.027 +/- 0.001 |
| XGBoost | 1.000 | 0.715 +/- 0.100 | 0.114 +/- 0.052 | 0.039 +/- 0.010 |

- H1 is supported by real traffic. The simplest model is the most robust one, which the in-domain scores could not show.
- dnscat2 starts its names with the constant text "dnscat." when no domain is set. An attacker with a domain would not send it. Without it, the tree models miss 89 to 97% of the tunnel queries.
- Why: dnscat2 writes data in hexadecimal. Its names have lower entropy (3.88 against 4.47) and more digits (0.54 against 0.25) than the base64 names seen in training. Trees cut the feature space at fixed values and do not extrapolate; the linear model adds up the evidence.
- The false-positive rate on UFU is mostly caused by names carrying an AWS search suffix (80% of UFU benign names). Without them it is at most 0.0008 for every model (one seed).
- The failure is symmetric (one seed): trained on UFU, where every model has an F1 of at least 0.9999, recall on CIC is 0.33 (LogReg) and below 0.001 (RF, XGBoost).
- Ranking survives better than the threshold: ROC-AUC on UFU is 0.9996 (LogReg), 0.981 (RF) and 0.953 (XGBoost). Much of the loss comes from a decision threshold that no longer fits.

### 5.4 Calibration (RQ2)
- Fitted on clean validation data, isotonic calibration wins on clean data and is worse than uncalibrated scores under synthetic stress (RF at noise 0.5: Brier 0.0949 against 0.0431). Sigmoid stays close to uncalibrated.
- The fitting data matter more than the method. Fitted on validation data that include stressed copies, both methods beat uncalibrated scores over five seeds at every stress level, except for LogReg at the two mildest ones (XGBoost at mimicry 0.2: Brier 0.004 isotonic and 0.005 sigmoid, against 0.161).
- This gain does not carry over to the real shift. On UFU, the same shift-aware isotonic calibration worsens the Brier score of LogReg (0.011 to 0.077), RF (0.070 to 0.079) and XGBoost (0.086 to 0.324). It finds nearly all tunnel queries but raises the false-positive rate to 0.18, 0.15 and 0.52.
- H2 is conditionally supported: calibration improves reliability when the fitting data represent the shift, and can harm it otherwise.

### 5.5 Selective classification (RQ3)
- Synthetic stress: a threshold from clean validation (policy A) never abstains. One from shift-aware validation (policy B) sends 54.4% to REVIEW at mimicry 0.2 and cuts the accepted false negatives of XGBoost from 13,800 to 288.
- The target was not always reachable. For uncalibrated XGBoost no threshold met the 0.5% target on validation in any of five seeds, so the code used the largest value (0.999). Its results come without the intended guarantee.
- Abstention has a ceiling: XGBoost stays confidently wrong at mimicry 0.4 and above.
- Real shift (policy B, uncalibrated, five seeds):

| Model | Tunnel queries missed | Tunnel queries to REVIEW | Benign queries to REVIEW |
|---|---|---|---|
| Logistic Regression | 0.0004 | 0.0001 | 0.001 |
| Random Forest | 0.0000 | 0.960 | 0.195 |
| XGBoost | 0.040 | 0.905 | 0.363 |

- REVIEW works as a safety net: Random Forest goes from missing 29% of the tunnel queries to missing none. It is not a detector: almost nothing raises an alert, and a fifth to a third of benign names would need inspection. In practice a jump in the REVIEW rate is best read as a warning that the traffic has changed and the model needs retraining.
- H3 is supported, with a coverage cost that is too high for routine use of the tree models.

### 5.6 Explainability (RQ4)
- Entropy dominates (importance share 0.50 to 0.66), followed by longest digit run.
- Under natural training scenarios the XGBoost importance ranking is stable (Spearman 0.94 to 1.0; with six features 0.943 is one adjacent swap).
- Under synthetic mimicry the XGBoost share of unique-character ratio rises from 0.07 to 0.32 and Spearman falls to 0.77.
- Ablation: removing unique-character ratio raises XGBoost mimicry-0.2 recall from 0.726 to 0.958 (exploratory, evaluated on perturbed test data).
- The real shift agrees with this weakness: unique-character ratio falls from 0.62 in CIC attacks to 0.43 in dnscat2 names. Nearly all dnscat2 names lie below the 1st percentile of the training attacks, for this feature and for entropy.
- SHAP values explain model behaviour, not causes.

### 5.7 Cost (RQ5)
- Calibrator fit 2 to 16 ms; apply about 0.02 to 0.03 ms per 1,000 queries; REVIEW decision about 0.07 ms per 1,000.
- Training: LogReg 0.12 s, XGBoost 0.73 s, RF 6.8 s. Single-query latency: 0.26 ms, 0.72 ms, 28 ms. Model size: 1.3 KB, 252 KB, 2.7 MB.
- End to end (feature extraction, detection, isotonic calibration, decision): 8.5 to 13.3 ms per 1,000 queries (about 75,000 to 117,000 queries per second on one machine).
- SHAP per 1,000 rows: about 0.02 ms (LogReg), 57 ms (XGBoost), 1,376 ms (RF).
- H5 is supported. Raw PCAP parsing is not included in these timings.

## 6. Hypotheses
| | Verdict | Evidence |
|---|---|---|
| H1 Performance can drop under shift | Supported | Not within CIC; clearly on UFU and under synthetic stress |
| H2 Calibration improves probabilities | Conditional | Only when the fitting data represent the shift |
| H3 Abstention reduces accepted errors | Supported, costly | Fewer misses, large REVIEW load |
| H4 Some features stay informative | Partly | Stable within CIC; not under mimicry |
| H5 Acceptable cost | Supported | Except SHAP |

## 7. Limitations
- Two tools in total (DNSExfiltrator and dnscat2) and laboratory traffic only.
- The UFU tunnel traffic is idle polling without data, and 3.4 million names are near copies of each other. Its recall figures describe one traffic pattern, not a population of attacks.
- CIC captures are cut at 96 bytes, so the visible name stops at 41 characters and the models are trained on that view.
- CIC labels come from our own packet rule. UFU labels are the authors' capture scenarios.
- Precision, F1, Brier, ECE and selective risk on UFU depend on our class mix (32% tunnel names). Recall and FPR do not.
- Stress tests are synthetic feature perturbations. Policy B is tuned on perturbations of the same kind.
- On CIC, long benign names (25 visible characters or more, 2.8% of benign test queries) have a false-positive rate of 1.2 to 1.8% with the full feature set, far above the headline FPR.
- Detection uses one query name at a time. Methods that use several queries, such as GraphTunnel, report better generalisation.
- Stateful features could not be reproduced (DNSDB lookups).
- This is a research prototype, not a production monitor.

## 8. Future work
- Train on several tools and test on one left out, with data-carrying tunnels (the public DNS-Tunnel-Datasets of Gao et al. cover about ten tools).
- Use the REVIEW rate as a drift alarm and measure how fast it reacts.
- Abstention with coverage guarantees (conformal prediction), already explored for DNS tunnelling.
- Aggregate queries per domain. Complete the systematic literature review.

### Deviations from specification v2.0
- Features come from the query name, not from the 30 CSV features; CIC labels come from a packet rule, not from folders or time windows.
- Stateful features, Isolation Forest (optional) and the DoH data were not used. BCCC-CIC-Bell-DNS-2024 was rejected because it is derived from the primary dataset.
- A synthetic stress test, an ablation, a five-seed study and two dataset audits were added.

## 9. Reproducibility
See the README for the ordered list of commands. Raw data are not distributed; see the dataset license and citation.