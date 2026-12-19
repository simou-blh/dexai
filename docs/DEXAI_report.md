# DEXAI: Confidence-Aware and Explainable AI for DNS Exfiltration Detection Under Traffic Distribution Shifts

Research prototype report. Results come from the scripts in `src/experiments/` and the tables in `results/tables/`. Every number below can be regenerated with the commands in the README.

## 1. Summary
We built a packet-level detector of DNS exfiltration on CIC-Bell-DNS-EXF-2021 and studied whether its decisions stay reliable when the traffic changes. It combines confidence calibration, selective classification (BENIGN / MALICIOUS / REVIEW) and SHAP. Main outcomes:
- **A near-perfect score did not mean a reliable detector.** Every model exceeds 99.9% accuracy on held-out CIC traffic. On an independent dataset made with another tool (dnscat2), recall at the default threshold falls to 71% for Random Forest and 71% for XGBoost. Logistic Regression keeps 99.9%.
- **REVIEW prevents most silent misses, at a high price.** With thresholds tuned on CIC only, Random Forest misses none of the tunnel queries and XGBoost 4%. But 90 to 96% of those queries go to REVIEW instead of raising an alert, and so do 19 to 36% of benign queries.
- **Calibration helps only for the kind of shift it was fitted on.** Fitted on clean data, isotonic calibration is harmful under synthetic stress. Fitted on stressed data, it is the best or close to the best option there, yet it raises false positives sharply on the real shift.
- **Two public datasets do not contain what their labels suggest.** The CIC CSV files lack the exfiltration queries, so we rebuilt the labels from the packet captures. The dnscat2 packets of UFU-Do53-EXF carry no data bytes in either direction.
- **The tree models depend on one constant string.** dnscat2 starts its names with "dnscat." when no domain is set. Without that text, Random Forest finds 3% and XGBoost 11% of the tunnel queries; Logistic Regression still finds 98%.
- **Conformal prediction keeps its promise only on unchanged traffic.** Split conformal (policy C, alpha 0.005) covers the true class for 99.5% of clean CIC test queries, as guaranteed. On UFU its coverage falls to 37 to 56%; it misses no more tunnel queries than policy B but sends 38 to 61% of benign queries to REVIEW.
- **A session-level detector does not fix the cross-lab problem.** Grouping queries by source and minute catches the SYNTHETIC dictionary-word tunnel (Logistic Regression, 99.85% of sessions) only at the original tunnel speed, and nothing at one tenth of it. On UFU it flags 60% of benign sessions, because benign traffic there is far busier than in CIC; the per-query Logistic Regression stays at recall 1.000 and FPR 0.006 per session.
- **Training on synthetic hex and base32 names removes the trees' dependence on "dnscat.", but this test is not fully blind.** Choices were made on CIC plus generated hex/base32 names only and committed before UFU was scored. On UFU without "dnscat." the selected Random Forest and XGBoost find 100% of tunnel names (current models 3% and 11%) with an FPR of 0.1%. hex was picked as a training encoding while we already knew dnscat2 uses hex, so this shows that augmenting with the right encoding transfers, not that the models handle an unknown one. The same models find 0% of SYNTHETIC dictionary-word names.
- **The blind test on two new tools failed.** On Korving-F, frozen models find about 21% of distinct iodine names and 1 to 4% of dns2tcp names (section 5.12). Recall follows the share of long names almost exactly: short polling names, 79% of iodine and 99% of dns2tcp names, are missed. The training changes that fixed dnscat2 made almost no difference on these tools.
- **Judging a minute of traffic notices every lab tunnel, mostly because of volume.** With each of four tools left out of training in turn, the two-layer detector alerts all tunnels with an FPR of 0.32 to 0.76% (CIC) and 0.04 to 0.12% (UFU) on benign windows grouped by source and domain. Grouped by source only, two tools miss the 1% limit. The name layer matters mainly for slowed-down tunnels (SYNTHETIC). This is not a blind test (section 5.13), and the low FPR did not hold on a new network (section 5.15).
- **The name layer half-passed a second blind test.** On Bubnov v2 it flags 97.8% of dnscapy names but 56.7% of tuns names, where we expected at least 90%, at an FPR of 3.1%. These data could not test the tunnel layer (section 5.14).
- **The first blind test of the full detector failed on false alarms.** On the Tu et al. captures it alerts 10 of 11 tunnels of four new tools, but also 11.4% of campus benign windows (target: under 1%). The name layer mistakes long machine-generated host names for tunnels. A simple count of new names alerts all 11 tunnels without a false alarm there, though it failed in the earlier test (section 5.15).
- **Asking both layers to agree fixes most false alarms, but not on every network.** Detector v3, tested with one of eight tools and one of three networks held out together, keeps the FPR under 2% in 23 of 24 folds (the campus network: 0.69% on average, against 11.4% for the previous detector). Five of eight tools reach 80% of tunnels in every fold; dns2tcp, dnsshell and ozymandns fall to 50 or 57% when CIC is the missing network. The target is therefore missed, and this is not a blind test (section 5.16).
- **The final blind test could not be run.** DNSTunnel2026 was reserved for v3, but its published file contains masked numbers instead of names, so nothing was scored (section 5.17). All independent tests are in one table in section 5.18.
- **A long-window layer did not solve slow tunnels (SYNTHETIC test).** Detector v4 looks at 1 to 24 hours per source and domain. On word-based tunnels sent once a minute it alerts 49% (UFU) and 10% (Tu), and none at one per 10 minutes; it also alerts on 20% of benign CIC units. A plain count of distinct subdomains does better but raises 10.6% false positives on Tu. v4 is not adopted (section 5.19).
- **Counting never-repeated names works better, but its blind target was missed by a little.** Detector v5 compares this count with the network's own first hours. On the blind GraphTunnel captures it alerts all 24 tunnels and all SYNTHETIC 24-hour word tunnels, with 1.11% false positives against a limit of 1% (sections 5.20 and 5.21).
- **Detector v3 passed its first blind test.** On GraphTunnel it alerts 23 of 24 tunnels of ten tools with 0.38% false positives (limit 2%). The tunnels are fast and the benign traffic comes from a script (section 5.21).
- **Rates relative to a host's own past do not help here.** Tunnel sessions look normal against their own history because the tunnel runs from the first window. A peer comparison could not be tested: UFU never has four sources active in the same minute.
- **On synthetic names, one encoding defeats every model (SYNTHETIC, no traffic).** Base32 names are found like the training ones and hexadecimal names repeat the dnscat2 result. Names made of dictionary words without a number are found at 2.5% by Logistic Regression and 0% by the tree models.
- Calibration and REVIEW cost almost nothing to compute. SHAP is the only expensive part.
- **An alert layer on top of the per-query decisions works in this lab, with a thin margin.** On the held-out heavy-day captures it flags all 6 attack sessions after 6.6 s on average and raises no false alert in 17 to 18 hours of benign traffic. One benign window of internationalised domain names reached 11 MALICIOUS queries out of 14 and stayed below the alert rule only because of the 90% share condition. This testbed has one client, so it is a demonstration, not a benchmark. The project only writes recommendations; nothing is blocked.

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
- Selective classification: accept if confidence >= tau, else REVIEW. Target selective risk 0.5%. Policy A chooses tau on clean validation; policy B on validation plus two perturbed copies (noise 0.5, mimicry 0.2). Policy C is split conformal prediction (LAC score 1 − p(true class), alpha 0.005, our own implementation in `src/reliability/conformal.py`), fitted on clean validation only: a set {1} gives MALICIOUS, {0} BENIGN, an empty or double set REVIEW.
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

![Reliability diagrams](figures/reliability_diagrams.png)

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

![Risk and coverage](figures/risk_coverage.png)

**Policy C: split conformal prediction** (`src/experiments/conformal.py`, five seeds, uncalibrated scores, everything fitted on CIC validation; `results/tables/conformal_report.txt`, `conformal_summary.csv`). The method is standard and has already been used for DNS tunnelling (CONFIDERAI; see `docs/literature_review.md`, section 4b, for what differs). Its coverage guarantee holds only when calibration and test data are exchangeable, which is true for the clean CIC test and false for the stressed copies and for UFU.
- Clean CIC test: the true class is in the set for 99.50 to 99.55% of queries (0.9947 to 0.9969 per seed), as the guarantee says for alpha 0.005. All REVIEW decisions come from empty sets (0.45 to 0.49% of queries); there are no double sets. Policies A and B send 0 to 0.25% to REVIEW, and accepted errors are at most 0.01% of queries under every policy.
- C is a much stricter rule than B. In the binary case it is a threshold of 1 − q, which is 0.995 (LogReg), 0.997 (RF) and 0.9996 (XGBoost) on average, against 0.516, 0.960 and 0.999 for policy B.
- Under shift the guarantee fails. Set coverage falls to 0.20 to 0.75 at noise 1.0, 0.31 to 0.51 at mimicry 0.2 (SYNTHETIC stress) and 0.37 to 0.56 on UFU.
- Real shift, UFU without the "dnscat." text (mean over five seeds):

| Model | Policy | Tunnel queries missed | Tunnel queries to REVIEW | Benign queries to REVIEW | Set coverage |
|---|---|---|---|---|---|
| Logistic Regression | A | 0.018 | 0.000 | 0.000 | - |
| Logistic Regression | B | 0.017 | 0.003 | 0.001 | - |
| Logistic Regression | C | 0.0001 | 0.381 | 0.607 | 0.465 |
| Random Forest | A | 0.971 | 0.000 | 0.000 | - |
| Random Forest | B | 0.000 | 1.000 | 0.195 | - |
| Random Forest | C | 0.000 | 1.000 | 0.376 | 0.424 |
| XGBoost | A | 0.886 | 0.000 | 0.000 | - |
| XGBoost | B | 0.163 | 0.837 | 0.363 | - |
| XGBoost | C | 0.064 | 0.936 | 0.450 | 0.373 |

- For Logistic Regression, C removes almost all misses (1.8% to 0.01%) but sends 61% of benign and 38% of tunnel names to REVIEW, where policy B keeps both near 0.1 to 0.3%. For the tree models C reviews more benign traffic than B and misses less (XGBoost) or the same (RF).
- C does not fix confident errors: at mimicry 0.4 XGBoost still misses 86% of exfiltration queries under C (92% under B).
- One q per class (Mondrian) changes little. Larger alpha (0.01, 0.05) gives more REVIEW on clean data, not less: coverage falls to about 0.99 and 0.95 for LogReg and XGBoost, because LAC with a near-perfect model uses its error budget on empty sets. Random Forest gives many scores of exactly 0, so q is 0 for both and coverage stays at 0.9947.
- Reading: on unchanged traffic policy C delivers its promise but sends about alpha of the traffic to REVIEW while removing almost no errors; under shift it gives no guarantee and reacts like a stricter policy B, with fewer misses and a larger REVIEW load.

### 5.6 Explainability (RQ4)
- Entropy dominates (importance share 0.50 to 0.66), followed by longest digit run.
- Under natural training scenarios the XGBoost importance ranking is stable (Spearman 0.94 to 1.0; with six features 0.943 is one adjacent swap).
- Under synthetic mimicry the XGBoost share of unique-character ratio rises from 0.07 to 0.32 and Spearman falls to 0.77.
- Ablation: removing unique-character ratio raises XGBoost mimicry-0.2 recall from 0.726 to 0.958 (exploratory, evaluated on perturbed test data).
- The real shift agrees with this weakness: unique-character ratio falls from 0.62 in CIC attacks to 0.43 in dnscat2 names. Nearly all dnscat2 names lie below the 1st percentile of the training attacks, for this feature and for entropy.
- SHAP values explain model behaviour, not causes.

![Global SHAP importance](figures/shap_global.png)
![SHAP stability across scenarios](figures/shap_stability.png)
![Local SHAP explanation](figures/shap_local.png)

### 5.7 Cost (RQ5)
- Calibrator fit 2 to 16 ms; apply about 0.02 to 0.03 ms per 1,000 queries; REVIEW decision about 0.07 ms per 1,000.
- Training: LogReg 0.12 s, XGBoost 0.73 s, RF 6.8 s. Single-query latency: 0.26 ms, 0.72 ms, 28 ms. Model size: 1.3 KB, 252 KB, 2.7 MB.
- End to end (feature extraction, detection, isotonic calibration, decision): 8.5 to 13.3 ms per 1,000 queries (about 75,000 to 117,000 queries per second on one machine).
- SHAP per 1,000 rows: about 0.02 ms (LogReg), 57 ms (XGBoost), 1,376 ms (RF).
- H5 is supported. Raw PCAP parsing is not included in these timings.

### 5.8 Alert layer and dry-run response (demonstration)
**Read this first.** In CIC-Bell-DNS-EXF-2021 one client (192.168.20.38) sends all 425,141 queries; all 251,568 rule matches go to 192.168.20.72 and all other queries to 8.8.8.8 (`results/tables/phase2_hosts_report.txt`, `events_table_report.txt`). The destination address alone therefore separates the classes, and the names are cut to 41 visible characters. Addresses are used only to group events, never as features. The results below show how an alert layer behaves; they do not measure how it would perform on a real network.

Method (`src/response/aggregation.py`):
- Event table: one row per query, not deduplicated, same label rule (`src/data/build_events_table.py`).
- Detector: Logistic Regression on the six lexical features, fitted as in `export_artifacts`. It is the only model that keeps its recall on the other tool (0.9995, and 0.9818 without "dnscat."; `cross_dataset_seeds_report.txt`) and the only one that met the 0.5% selective-risk target in 5 of 5 seeds (`seed_stability_summary.csv`).
- Calibration: sigmoid, chosen on validation events (Brier 0.000361 against 0.000362 uncalibrated, a negligible difference); REVIEW threshold 0.51 (policy B) (`alerts_report.txt`).
- Each event becomes BENIGN, MALICIOUS or REVIEW. Events are counted in fixed windows per capture, grouped by (source, destination) or by source only. A window alerts when it holds at least N MALICIOUS events and their share of all events is at least p. REVIEW never alerts.
- Sessions are split, never mixed: validation = the six light-day attack captures, `benign` and `benign_1`; test = the six heavy-day attack captures, `benign_heavy_1/2/3` and `benign_2`. Window (10 to 300 s), N (1 to 50) and p (0.05 to 0.9) are chosen on validation only: zero false-alert windows first, then fewest missed sessions, then smallest mean delay. Both groupings select W = 10 s, N = 5, p = 0.9. With the default 60 s window the best setting would be N = 20, p = 0.9, with a mean validation delay of 37.2 s.

Results on the test sessions (`alerts_summary.csv`, `alerts_sessions.csv`):

| Grouping | Attack sessions detected | Mean delay (max) | Attack windows alerted | False-alert windows | Benign hours |
|---|---|---|---|---|---|
| source and destination | 6 of 6 | 6.6 s (9.3 s) | 99.99% | 0 | 18.4 |
| source only | 6 of 6 | 6.6 s (9.3 s) | 99.7% | 0 | 17.2 |

- The delay counts until the end of the first alerted window, so most of it is the 10 s window itself.
- "Benign hours" are non-empty benign windows times the window length (time with traffic, not clock time).
- Grouping by source and destination is trivial here. Grouping by source only puts benign and attack queries in the same windows and is the more honest test; in this capture set the two give almost the same result because attack captures contain few benign queries (0 to 235 per file, `phase2_hosts.csv`).
- **Thin margin.** The test session `benign_heavy_1` contains a window with 11 MALICIOUS events out of 14 (share 0.79). It did not alert only because p = 0.9. The names are internationalised domain names in punycode (`xn--...`, mostly Japanese sites), which look random to lexical features. The same names occur in a validation window (14 of 18, share 0.78), so the share threshold was in effect tuned on them. Seven validation and twelve test benign windows hold at least two MALICIOUS events.
- **Leakage check.** 60% of the event names (both classes) are in the training split, because the detector was trained on a random 60% of unique names from all captures. Per event, results hardly change: on test, benign names are flagged MALICIOUS at a rate of 0.0005 when seen and 0.0007 when unseen, and every rule match is flagged in both groups (`alerts_events.csv`). Windowed on unseen names only, all 6 sessions are still detected, the mean delay grows to 11.2 s (max 22.9 s) and 94% of attack windows alert. Windowed on seen names only, one false-alert window appears (0.06 per benign hour), because removing the unseen benign queries raises the MALICIOUS share of the punycode window.

![Alert timeline](figures/alerts_timeline.png)

Dry-run response (`src/response/planner.py`): consecutive alert windows of one session and host are merged into an incident (gap of at most 300 s). Each incident gets one recommendation (`results/tables/response_plan.json`, `.txt`): host, destination, evidence (counts, share, time range, windows), analyst actions (investigate, find the process, check the destination, block only after approval, record and roll back) and example Windows `netsh` and Linux `iptables` rules written as text and marked NOT EXECUTED. There are 24 recommendations: one per attack session (6 validation, 6 test) for each grouping, all pointing at 192.168.20.72, and none for benign sessions. Nothing in `src/response` can run a command or open a connection; `tests/test_response_guard.py` enforces it.

### 5.9 Synthetic encoding robustness (SYNTHETIC, offline)
**Read this first.** These names are strings generated in memory from random bytes (`src/experiments/encoding_robustness.py`). No traffic was produced or sent, and no real tool was run. The results show how the frozen models react to other ways of writing data into a name. They are not measurements on real traffic.

Method:
- Encodings: base64url (as in the training data, reference), base32 (lowercase), hexadecimal, and dictionary words (each 6 bits becomes one of 64 common English words).
- Layouts: "numbered" puts a decimal chunk number first, like the CIC attack names; "plain" has none. The domain is `example.com`. Every name is cut to 41 visible characters.
- Frozen models: `models/dexai_artifacts.joblib` (seed 42, trained on the CIC training split, not refit). Uncalibrated scores; recall at threshold 0.5 and the policy B decisions. 20,000 names per encoding, layout and seed; five seeds. Every name is malicious by construction, so only recall and the decision shares are meaningful.

Recall at threshold 0.5, mean over five seeds (`results/tables/encoding_robustness_summary.csv`, `encoding_robustness_report.txt`; standard deviations are at most 0.003):

| Encoding | Layout | LogReg | RF | XGBoost |
|---|---|---|---|---|
| base64url (reference) | numbered | 1.000 | 1.000 | 1.000 |
| base64url (reference) | plain | 0.9997 | 0.997 | 0.990 |
| base32 | numbered | 1.000 | 0.9999 | 0.9999 |
| base32 | plain | 0.9999 | 0.998 | 0.995 |
| hexadecimal | numbered | 0.9997 | 0.144 | 0.110 |
| hexadecimal | plain | 0.998 | 0.166 | 0.120 |
| dictionary words | numbered | 0.999 | 0.955 | 0.987 |
| dictionary words | plain | 0.025 | 0.000 | 0.000 |

- Base32 behaves like the training encoding for every model.
- Hexadecimal repeats the real dnscat2 result of section 5.3 on synthetic names: Logistic Regression keeps its recall, the tree models find 11 to 17%. Under policy B, Random Forest sends 100% of these names to REVIEW; XGBoost sends 99.4% (numbered) and 87.8% (plain) to REVIEW and accepts 0.6% and 12.2% as BENIGN.
- Dictionary words without a chunk number defeat all three models. They have no digits and a low entropy (3.81 on average, against 4.36 to 4.45 for base32 and base64url plain names; feature means from seed 0). Under policy B, Logistic Regression accepts 97.5% of them as BENIGN with no REVIEW at all; Random Forest accepts 89.4% as BENIGN (10.6% to REVIEW); XGBoost accepts 40.3% as BENIGN (59.7% to REVIEW).
- With a chunk number the same words are found again (recall 0.955 to 0.999). The longest digit run of these names is 4.9 on average against 0 without the number, so the detection comes from the number, not from the words. A tool that numbers chunks in another way, or not at all, would not be caught by these features.
- REVIEW does not help here: when a name looks ordinary, the models are confidently wrong, as with strong mimicry in section 5.2.

### 5.10 Session-level detector
Method (`src/sessions/features.py`, `src/experiments/session_detector.py`):
- A session is all queries of one source in one fixed time window of one capture. The source address and the timestamp build this key only; they are never features. No registered-domain grouping: the tunnel names of both labs show no registered domain, and the fallback key would separate the classes on its own.
- Headline features: number of distinct names, query rate (both log-scaled), mean and standard deviation of name entropy, all on names cut to 41 characters. The "full" set adds mean and standard deviation of length and the share of numeric first labels; in CIC these repeat the 41-character cut and the label rule, so it is an ablation only.
- CIC is split by capture file (per seed 8/2/2 attack and 4/1/1 benign captures), five seeds; a session is positive if it holds at least one exfiltration query. The per-query models are refit on the names of the same training captures; their session score is the share of the session's queries flagged, and the session is flagged at a share of 0.5. Session models use the same three algorithms. Threshold 0.5 everywhere, nothing tuned on UFU.
- UFU events were rebuilt from the captures (`src/data/build_ufu_events.py`): 21,694,467 queries, every capture matching the earlier query count; label 1 is a dnscat2 query in an exfiltration capture (3,447,029). File08 is one tunnel client polling about once per second for 39 days.

Results, 60-second windows, mean over five seeds (`results/tables/session_detection_summary.csv`):

| Test | Detector | LogReg recall / FPR | RF recall / FPR | XGBoost recall / FPR |
|---|---|---|---|---|
| CIC test (426 positive, 281 negative sessions) | per-query share | 1.000 / 0.000 | 1.000 / 0.000 | 1.000 / 0.000 |
| CIC test | session, headline | 1.000 / 0.000 | 1.000 / 0.000 | 1.000 / 0.000 |
| UFU, 41 characters (57,626 / 14,979) | per-query share | 1.000 / 0.006 | 0.987 / 0.004 | 0.947 / 0.001 |
| UFU, 41 characters | session, headline | 0.999 / 0.604 | 0.000 / 0.001 | 0.000 / 0.000 |
| UFU without "dnscat." | per-query share | 1.000 / 0.006 | 0.000 / 0.004 | 0.000 / 0.001 |
| UFU without "dnscat." | session, headline | 0.406 / 0.604 | 0.000 / 0.001 | 0.000 / 0.000 |
| SYNTHETIC words, same timing (426 sessions) | per-query share | 0.000 | 0.000 | 0.000 |
| SYNTHETIC words, same timing | session, headline | 0.999 | 0.000 | 0.820 (std 0.319) |
| SYNTHETIC words, one query in ten | session, headline | 0.000 | 0.000 | 0.000 |

- In CIC every detector is perfect, so the comparison there says nothing.
- The session detector does not transfer to UFU. Benign UFU sessions are much busier than anything in CIC (on average 1,218 queries per minute against 91 for CIC benign sessions; `session_features_summary.csv`), so the session Logistic Regression flags 60% of them (std 35% over seeds), and the tree models flag no tunnel session at all: dnscat2 polls about 60 queries per minute with an entropy of 3.88, both outside the range of the CIC attacks (118 queries per minute, entropy 4.47).
- Per query, Logistic Regression keeps its UFU result at session level (recall 1.000, FPR 0.006 on both views); the per-query trees again depend on the "dnscat." text.
- The full feature set (ablation) does not help on UFU: session Logistic Regression drops to 0.966 recall with FPR 0.725 (41 characters) and 0.000 without "dnscat."; the tree models stay at 0.
- **SYNTHETIC answer (generated names in real CIC timestamps, not traffic).** The dictionary-word names that every per-query model misses are found at session level by Logistic Regression (0.999 at 60 s, 0.997 at 10 s, 0.987 at 300 s) when they keep the timing of the CIC tunnel. These sessions keep the CIC attack volume (117 queries per minute) and the low entropy spread of tunnel names (std 0.142), with a mean entropy of 3.81 between benign (3.08) and CIC attacks (4.47). With one tunnel query in ten (12 queries per minute) no detector finds them at 60 s, and at most 0.124 (XGBoost, 300 s, std 0.278) in any window. Even at full speed Random Forest finds none at 10 and 60 s (0.112 at 300 s).
- Other windows do not change the picture: on UFU (41 characters) the session Logistic Regression has FPR 0.426 at 10 s and 0.229 at 300 s.
- Reading: in these data a session detector helps only against a fast tunnel whose names look ordinary, and only with the linear model; it fails on the real cross-lab shift because traffic volume differs between labs. The per-query Logistic Regression remains the most robust detector we have.

**Relative baselines (rerun of 2026-12-18, same split and seeds; headline rows unchanged).** Two variants replace absolute traffic volume, which differs between labs:
- (a) *Own baseline* (feature set `relative_own`): query rate and distinct-name count as z-scores against the same source's previous 30 windows, plus the two entropy features. The first 30 windows of every source have no baseline; all detectors are also reported on the remaining rows (`[own-baseline rows]`), and the conclusions do not change there.
- (b) *Peers*: leave-one-out z-score against the other sources of the same capture and window (at least 3 others), flagged untrained at z >= 2. It cannot apply to CIC (one client).

Results at 60 s, mean over five seeds (`session_detection_summary.csv`):

| Test | relative_own LogReg recall / FPR | RF | XGBoost |
|---|---|---|---|
| CIC test | 1.000 / 0.000 | 1.000 / 0.000 | 1.000 / 0.000 |
| UFU, 41 characters | 0.578 (std 0.519) / 0.0009 | 0.000 / 0.0004 | 0.200 / 0.000 |
| UFU without "dnscat." | 0.000 / 0.0009 | 0.000 / 0.0004 | 0.000 / 0.000 |
| SYNTHETIC words, same timing | 0.051 | 0.000 | 0.527 (std 0.495) |
| SYNTHETIC words, one query in ten | 0.177 | 0.000 | 0.214 |

- As expected, the own-baseline z-scores of attack sessions are close to 0 (CIC attacks -0.02, UFU tunnel 0.00; `session_features_summary.csv`): the tunnel runs from the first window, so its baseline is the tunnel itself. What remains is the entropy signal. The UFU recall of the Logistic Regression depends on the seed (0.955, 0.995, 0.019, 0.921, 0.001) and disappears without "dnscat.".
- The false-positive rate on UFU falls from 0.604 (headline) to 0.0009, but only because the volume signal is gone.
- (b) could not be evaluated: no UFU minute has more than 3 active sources, so 0 sessions are scored at 10 and 60 s and 33 sessions (0.2%) at 300 s (5 tunnel, 28 benign; recall 1.0, FPR 0.107). Too few to draw any conclusion.

### 5.11 Encoding-robust per-query detectors (selection locked before the independent test)
Protocol (`src/robust/`, `src/experiments/robust_validation.py`, `src/experiments/robust_final.py`):
- Candidate changes: a character-bigram log-likelihood (`bigram_llh`, fitted on training benign names only); SYNTHETIC hex and base32 attack names (generated offline, cut to 41 characters) added to training (`aug`); XGBoost with monotonic constraints; regularisation and depth settings.
- Shortcut check, fixed before results: a new feature fails if it is a capture artifact or has |Spearman rho| >= 0.7 with the visible length on CIC training benign names. `bigram_llh` passes (rho 0.25); `longest_label` fails (it equals `art_longest_label`, rho 0.85) and is ablation only.
- Selection: leave-one-encoding-out on CIC plus the SYNTHETIC hex and base32 names, five seeds. Score: worst recall over the hex and base32 folds, subject to FPR <= 0.5% on CIC validation benign names and CIC validation recall >= 0.99 in every seed. UFU was not read.
- The choices were written to `results/tables/robust_selection.json` and committed (3a33827) before the final script ran. The final test (threshold 0.5, nothing tuned) uses the CIC test split, UFU with and without "dnscat." and SYNTHETIC dictionary-word names never used for training or selection.
- **Caveat:** hex was chosen as a training encoding while we already knew that dnscat2 names are hex and break the tree models. UFU was not used, but the choice was informed by it. The UFU result below shows that the right augmentation transfers to real traffic; it is not evidence of robustness to an unknown encoding.

Selected: Logistic Regression C = 0.1 with augmentation, no bigram; Random Forest depth 10 with augmentation and bigram; XGBoost depth 3, 100 trees, unconstrained, with augmentation and bigram. The best monotone XGBoost scored the same as the unconstrained one on validation and on every test.

Results, mean over five seeds (`results/tables/robust_final_summary.csv`):

| Test | Model | Current recall / FPR | Selected recall / FPR |
|---|---|---|---|
| CIC test | LogReg / RF / XGBoost | 1.000 / 0.0004, 0.0004, 0.0002 | 1.000 / 0.0007, 0.0004, 0.0002 |
| UFU, 41 characters | LogReg | 0.9995 / 0.017 | 1.000 / 0.037 |
| | RF | 0.708 / 0.027 | 1.000 / 0.001 |
| | XGBoost | 0.715 / 0.039 | 0.9998 / 0.001 |
| UFU without "dnscat." | LogReg | 0.982 / 0.017 | 0.9999 / 0.037 |
| | RF | 0.030 / 0.027 | 1.000 / 0.001 |
| | XGBoost | 0.114 / 0.039 | 1.000 / 0.001 |
| SYNTHETIC words, no number | LogReg / RF / XGBoost | 0.028 / 0.000 / 0.0003 | 0.581 / 0.000 / 0.0003 |
| SYNTHETIC words with chunk number | LogReg / RF / XGBoost | 0.999 / 0.945 / 0.990 | 0.9999 / 0.021 / 0.039 |

- The "current" rows reproduce the earlier five-seed UFU results exactly, so the test data are the same.
- The tree models no longer depend on the "dnscat." text, and their UFU false-positive rate falls from 3 to 4% to 0.1%.
- The selected Logistic Regression doubles its UFU false-positive rate (0.017 -> 0.037).
- New weakness: the selected trees lose the dictionary-word names that carry a chunk number (RF 0.945 -> 0.021, XGBoost 0.990 -> 0.039). Trained on random-looking attack names, they seem to have learned "random-looking" rather than "carries a sequence number".
- Ablation only: adding `longest_label` (a capture artifact) to the selected Logistic Regression gives 1.000 on every test with FPR 0.0009 on UFU. This repeats the length shortcut (every CIC and UFU tunnel name fills the 41 visible characters); it is not a usable model.

### 5.12 Blind test on new tools: Korving-F (iodine, dns2tcp)
Protocol: `docs/blind_test_protocol.md`, fixed before the download. The models are the frozen ones of section 5.11 (same configurations, seeds and threshold). The scoring script was committed first (1281136), the CIC gate reproduced all 45 reference rows exactly, all 272 downloaded files matched the pinned commit, scoring ran once, and the raw tables were committed before any interpretation (cd9e153). Data: 136 scenarios, 728,287 distinct tunnel names (`docs/dataset_korving.md`).

*Correction (found 2026-12-18, after the test):* the scoring grouped names by scenario id, but four dnscat2 ids occur in both the C2 and the file-transfer group. The 8 dnscat2 scenarios were therefore scored as 4 merged pairs (132 units, not 136). The iodine and dns2tcp scenarios, the blind part, all have unique ids and are unaffected. The raw tables are left as produced. The two-layer detector uses group plus id.

Recall at threshold 0.5, names cut to 41 characters, mean over five seeds (`results/tables/blind_korving_summary.csv`):

| Tool | Cell | Names | Current LogReg / RF / XGBoost | Selected LogReg / RF / XGBoost |
|---|---|---|---|---|
| iodine (blind) | base32 | 159,402 | 0.196 / 0.195 / 0.195 | 0.197 / 0.197 / 0.198 |
| iodine (blind) | base64 | 147,683 | 0.210 / 0.208 / 0.208 | 0.210 / 0.211 / 0.212 |
| iodine (blind) | base128 | 140,196 | 0.222 / 0.221 / 0.221 | 0.223 / 0.224 / 0.224 |
| iodine (blind) | raw | 152,903 | 0.204 / 0.203 / 0.203 | 0.204 / 0.205 / 0.206 |
| dns2tcp (blind) | all | 118,495 | 0.009 / 0.008 / 0.008 | 0.010 / 0.029 / 0.011 |
| dnscat2 (**not blind**) | all | 9,608 | 1.000 / 0.846 / 0.783 | 1.000 / 1.000 / 0.999 |

Against the expectations written before the test:
- *base32: high recall for all models.* **Not met**: 0.195 to 0.198 for iodine. The expectation was also badly posed: the iodine setting is the client option `-O`, which sets the encoding of the answers (downstream), not of the query names we score. Every cell holds the same kinds of names, including bytes outside ASCII in the base32 cell, so the four cells are not a comparison of query-name encodings. No dns2tcp scenario is base32.
- *base64 and base128: unknown.* Recall 0.21 and 0.22, with the same caveat.
- *The current trees may depend on the base domain.* Seen for dnscat2 only: without `example.attack`, current Random Forest falls from 0.846 to 0.031 and XGBoost from 0.783 to 0.136, while the selected trees stay at 1.000. On iodine and dns2tcp removing the domain changes the current models by less than 0.001.

Why it fails (post hoc, from the saved counts; nothing was rescored):
- 78.9% of distinct iodine names are 8 characters long before the domain, all starting with `p`; 98.9% of dns2tcp names are 10 characters long. These look like polling messages sent while data flows in the answers. The models were trained on CIC attack names that all fill the 41 visible characters.
- Over the 96 iodine scenarios, recall equals the share of names with 30 or more characters before the domain to within 0.017 for every model (correlation at least 0.9999). The detectors therefore appear to catch the long, data-carrying names and to miss nearly all short ones. Per-name scores were not saved, so this is an inference.
- Removing the domain raises the best monotone XGBoost on dns2tcp from 0.044 to 0.226, but with a standard deviation of 0.109 over seeds. It is not a reason to prefer that model.

Abstention does not rescue this: with the current models, policy B still misses 78 to 80% of iodine names and 94 to 99% of dns2tcp names silently, and policy C 77 to 80% and 85 to 99% (`blind_korving_policies.csv`, ranges over models and cells, 41-character view).

Limits: recall only, as the dataset has no benign traffic. Recall counts distinct names, so it is not the chance of noticing a tunnel: every iodine and dns2tcp scenario also contains some detected names for the selected Random Forest. One dns2tcp scenario (7,421 names) has no name the log check can cover. The session analysis was dropped before the download.

### 5.13 Two-layer detector, leave-one-tool-out
Plan: `docs/two_layer_plan.md`, fixed before any fit. Layer A scores single names; Layer B judges all queries one source sends to one domain suffix in 60 seconds. Each tool in turn is left out of all training and selection. The configurations were locked and committed (483c897) before the outer test, which ran once; raw results were committed before interpretation (fd2c7ec). The inner selection chose Logistic Regression for both layers in every fold. None of the three new name features failed the length shortcut check.

Main grouping (source and suffix), means of five seeds (`two_layer_summary.csv`, `two_layer_margin.csv`). FPR is on benign windows with at least 5 queries; the CIC interval is a 95% Wilson interval for the mean count (about 286 test windows per seed):

| Held-out tool | Tunnels alerted | Window recall | FPR CIC | FPR UFU | Count rule: tunnels alerted | Margin, tunnels | Margin, window recall | Target |
|---|---|---|---|---|---|---|---|---|
| DNSExfiltrator (12) | 100% | 1.000 | 0.55% (0.1 to 2.3%) | 0.12% | 0% | +100 points | +100 points | met |
| dnscat2 (12) | 100% | 1.000 | 0.48% (0.1 to 2.2%) | 0.11% | 33% | +67 points | +67 points | met |
| iodine (96) | 100% | 1.000 | 0.76% (0.3 to 2.7%) | 0.04% | 100% | 0 | +1.7 points | met |
| dns2tcp (32) | 100% | 1.000 | 0.32% (0.1 to 2.0%) | 0.11% | 50% | +50 points | +50 points | met |

The count rule (distinct names per window) has FPR 0% on CIC and 1.64% on UFU, so it misses the target for every tool. At an equal test FPR of 1% the margins are the same, except iodine window recall (+1.8 points).

**With source-only grouping the target is missed for two tools.** All tunnels are still alerted, but the FPR is 1.32% on CIC when iodine is held out and 1.81% on UFU when dns2tcp is held out. DNSExfiltrator (0.62% / 0.32%) and dnscat2 (0.79% / 0.23%) meet it.

What the headline does not show:
- **The target is met on the mean, not with certainty.** The CIC intervals all reach about 2% or more (1.95 to 2.7%), and single seeds go above 1% (2.0% for iodine, suffix grouping).
- **In these labs, volume alone is almost enough.** Layer B without any name-layer input also alerts every tunnel and meets the target with suffix grouping (CIC 0.41 to 0.46%, UFU 0.04%). In nearly every tunnel window each query name is new (distinct/total ratio 1.0), while the median benign window has 0.34 to 0.55 (suffix) or 0.44 to 0.73 (source only). With source-only grouping the volume-only version fails on CIC (1.3 to 1.4%).
- **The count rule is a weak baseline.** The margins above measure the gain over counting names, not over the best simple rule; the volume-only model is the harder comparison.
- **The name layer earns its place on slow tunnels (SYNTHETIC).** Tunnels alerted with suffix grouping when only 1 in 10 or 1 in 100 queries is kept:

| Held-out tool | 1/10: two layers / volume only / count rule | 1/100: two layers / volume only / count rule |
|---|---|---|
| DNSExfiltrator | 100 / 98 / 0% | 92 / 3 / 0% |
| dnscat2 | 100 / 87 / 0% | 42 / 18 / 0% |
| iodine | 100 / 100 / 71% | 100 / 100 / 0% |
| dns2tcp | 100 / 83 / 50% | 50 / 50 / 0% |

  At 1/100 the two-layer detector alerts every tunnel that still has one window of 5 queries; the misses are tunnels with no such window. With source-only grouping the two versions alert the same share of tunnels.
- **Ablations.** SYNTHETIC training names make no visible difference here. Adding the share of short names changes little. Adding query types makes things worse (UFU FPR 1.7 to 8.2%; trained without CIC, which has no query type for attacks).

Per name, Layer A finds 77.4% of iodine and 88.1% of dns2tcp names when those tools are held out, and 99.7 to 100% for dnscat2 and DNSExfiltrator. The earlier frozen models found about 21% and 1 to 4% (section 5.12), but this is not a like-for-like gain: Layer A is trained on other Korving-F tools, and the design was changed after seeing that failure. On non-empty benign names its FPR is 2.5 to 5.4% on CIC and 0.8 to 1.3% on UFU, too high to alert on single names.

On all benign windows, including those under 5 queries, the FPR is 0.01% or less with suffix grouping: 0.09 to 0.19 alerts per client-hour on CIC and 0.04 to 0.13 on UFU. Brier score and ECE (equal class weights) are at most 0.006 and 0.014. REVIEW is close to zero except for benign windows when iodine is held out (7.4%). These figures are good because lab windows are easy, and REVIEW is centred on a score of 0.5 while the alert thresholds are far lower, so it does not mark windows near the alert decision.

Limits: iodine and dns2tcp shaped this design, so leave-one-tool-out is not a blind test. Korving-F has no benign traffic, so tool and lab are confounded. Most iodine and dns2tcp tunnels last one eligible window, so "tunnel alerted" is one decision. The benign UFU captures repeat a small set of names (1,123 distinct names in 2.2 million queries in one capture); real networks also send bursts of one-time names (content delivery, security lookups), where the distinct/total ratio would be high for benign traffic. This was not tested. The blind test of section 5.15 confirmed that the low FPR does not hold on a new network.

### 5.14 Blind test on Bubnov v2 (names only)
Protocol: `docs/blind_test_protocol_bubnov.md`, written before the download; detector frozen in a5da784. The files matched their published hashes. The script first stopped because the file layout was not the expected one; the reader was amended and committed before any score (52ca2de). Scoring ran once, after an exact reproduction of all frozen models, and the raw tables were committed before interpretation (48f254d). The data have names only, so this tests **Layer A, not the two-layer detector as a whole**.

Share of distinct names flagged at 0.5, mean of five seeds (`blind_bubnov_runs.csv`). "Older models" are the frozen ones of section 5.11:

| Class | Names | Layer A (final) | Older: selected LogReg / RF / XGBoost | Older: current LogReg / RF / XGBoost |
|---|---|---|---|---|
| dnscapy (**blind**) | 8,786 | 0.978 | 0.996 / 0.946 / 0.946 | 0.992 / 0.946 / 0.944 |
| tuns (**blind**) | 8,755 | 0.567 (std 0.051) | 0.000 / 0.392 / 0.395 | 0.000 / 0.000 / 0.000 |
| dns2tcp (seen tool) | 4,555 | 0.961 | 0.637 / 0.637 / 0.725 | 0.636 / 0.645 / 0.642 |
| iodine (seen tool, damaged names) | 5,707 | 0.624 (std 0.067) | 0.002 / 0.149 / 0.095 | 0.004 / 0.007 / 0.010 |
| regular: FPR, non-empty subdomain part | 8,033 | 0.031 | 0.033 / 0.000 / 0.000 | 0.026 / 0.017 / 0.017 |

Against the expectations written before the download:
- *tuns: at least 0.90.* **Not met**: 0.567.
- *dnscapy: 0.5 to 0.9.* Exceeded (0.978), but the older models already reach 0.94 to 0.996, so this is not a gain of the new design.
- *iodine and dns2tcp: at least 0.80 on long names, lower on short ones.* Met for dns2tcp (1.000 long, 0.892 short). **Not met** for iodine (0.622 long). The publisher replaced undecodable bytes in 98.9% of the iodine rows, so this says little about real iodine names.
- *Regular names: FPR under 0.05 on non-empty subdomain parts.* Met on average (0.031), but it is 0.117 on regular names of 13 to 29 characters. 93% of the regular names have a subdomain part, so the average is not flattered by empty ones.

Why tuns is missed (post hoc, from names and length bins; nothing was rescored): 60% of its distinct names are short numbered polls such as `r45773.tunnel`, and Layer A finds 27.9% of these against 100% of the long data-carrying names. dnscapy has the same kind of short names (`c.1.13093.tunnel`, 58.2% found), but they are only 5% of its names. This is the weakness already seen on Korving-F: single short polling names carry little evidence. The tunnel layer was built for this case, but these data cannot show whether it works.

The selected Random Forest keeps a far lower FPR (0.04% against 3.1%) and finds fewer tunnel names. Layer A is meant as an input to Layer B, not as an alert by itself. The REVIEW threshold fitted on our data (0.99 to 0.995) sends 26.7% of regular and 60.1% of tuns names to REVIEW, which is not a usable workload.

Limits: one capture setup with one domain per tool except iodine (three); regular names come from another source than the tunnels; names only. Recall counts distinct names, not tunnels noticed.

### 5.15 Blind test of both layers on the Tu et al. captures
Protocol: `docs/blind_test_protocol_tu.md`, committed before the download (3fc3016). Data: `docs/dataset_tu.md` (no licence file, permission asked, never redistributed). The event builder first stopped because one benign capture is DNS over TCP; the reader was amended and committed before any score (1e605a5). The final detector was refitted and matched its reference exactly for all five seeds, scoring ran once, and the raw tables were committed before interpretation (282d99e). This is the first blind test of the tunnel layer.

**Target (80% of blind tunnels, campus FPR under 1%): not met.** The detector alerts 10 of 11 blind tunnels, but its campus FPR is 11.4%. Grouping by source and suffix, means of five seeds (`blind_tu_summary_*.csv`):

| Tunnels alerted (window recall) | Two layers | Volume only | Count rule | Names flagged by Layer A |
|---|---|---|---|---|
| cobaltstrike (**blind**, 6) | 6 (1.000) | 6 (0.994) | 6 (0.903) | 99.7% |
| det (**blind**, 1) | 1 (1.000) | 1 (1.000) | 1 (0.158) | 99.9% |
| ozymandns (**blind**, 2) | 2 (1.000) | 2 (1.000) | 2 (0.968) | 93.6% |
| dnsshell (**blind**, 2) | **1** (0.500) | 2 (1.000) | 2 (0.957) | 83.3% |
| **All blind (11)** | **10 (0.909)** | 11 (0.997) | 11 (0.857) | |
| Seen tools: iodine (36) | 36 | 36 | 36 | 95.5% |
| Seen tools: dnscat2 (9) | 9 | 9 | 9 | 100.0% |
| Seen tools: dns2tcp (4) | 4 | 4 | 4 | 96.0% |
| Seen tools: DNSExfiltrator (1) | 1 | 1 | 1 | 100% |

| FPR on benign windows (lowest to highest seed) | Windows | Two layers | Volume only | Count rule |
|---|---|---|---|---|
| Campus, daily captures | 27,985 | 9.5% (1.6 to 17.0%) | 2.1% (0.5 to 4.4%) | 0% |
| Campus, ALEXA | 1,313 | 52.5% (40.0 to 62.0%) | 0% | 0% |
| **Campus, all** | 29,298 | **11.4% (3.4 to 19.0%)** | 2.0% (0.5 to 4.2%) | 0% |
| Enterprise | | not in the repository | | |

That is 1.7 false alerts per client-hour. With source-only grouping the two-layer FPR is 40.2% and the volume-only FPR 20.9%, with the same tunnels alerted; the count rule stays at 0% and alerts 8 to 9 of the 11. Per name, Layer A wrongly flags 47.8% of campus names with a subdomain part (78.1% on ALEXA, about 20% on the daily captures).

Against the expectations written before the download:

| Expectation | Result | |
|---|---|---|
| At least 9 of 11 blind tunnels | 10 of 11 | met |
| det, dnsshell, ozymandns: all 5 | 4 of 5 | **not met** |
| cobaltstrike: at least 4 of 6 | 6 of 6 | met |
| Seen tools: at least 95% of 50 | 50 of 50 | met |
| Daily FPR 0.5 to 3% | 9.5% | **not met** |
| ALEXA FPR over 5% | 52.5% | right direction, wrong reason (see below) |
| Volume-only FPR at least as high as two layers | 2.0% against 11.4% | **wrong** |
| Count rule alerts fewer blind tunnels | 11 against 10 | **wrong** |
| Source-only: same recall, higher FPR | yes | met |
| Names: det and ozymandns at least 0.90; dnsshell 0.5 to 0.9; cobaltstrike 0.4 to 0.9 | 0.999 and 0.936; 0.833; 0.997 | met; cobaltstrike above the range |
| Seen tools per name | all above their minimum | met |
| Campus names FPR 3 to 10% | 47.8% | **not met** |

Why (post hoc, from saved rates and aggregate name statistics; nothing was rescored):
- **The name layer causes most false alarms.** It flags 89.7% of campus names with 30 or more characters before the suffix. These are machine-generated host names, with several labels and about 40% digits. The CIC and UFU benign names used for training hold few such names. On ALEXA, names repeat a lot (median distinct/total ratio 0.13, so volume alone raises no alarm): I expected many new names there, and the name layer alone causes its 52.5%.
- **It also causes the only miss.** `dnsshell_txt_down` sends plain numbers such as `1711303210`; Layer A flags none of its 12,499 names, and that outweighs a volume signal that both simpler methods catch.
- **Volume alone also misses the 1% target** (2.0%): in at least 5% of the windows of two daily captures every query has a new name.
- **The thresholds do not carry over.** Set for 0.5% on our validation windows, they give 3.4 to 19.0% here, depending on the seed.

**The count rule wins this test** (11 of 11, no false alarm), but it is not a general answer. These tunnels send hundreds of new names per minute, and its threshold (318 to 418 names) lies between them and this quiet network (at most 88). In section 5.13 the same rule missed every DNSExfiltrator tunnel and exceeded 1% FPR on UFU, and here it alerts in only 16% of det windows.

What this changes: the FPR of section 5.13 (under 1%) describes the two networks used for training, not a new network. The name layer generalises to new tools but not to new benign traffic. The detector is not usable as an alert source in its current form.

Limits: 11 blind tunnels from one simulated environment, all fast (most windows hold hundreds of new names), so slow tunnels remain untested. The authors filtered the benign captures by hand. ALEXA is one automated client visiting popular sites, not normal use. Enterprise traffic and attacks with real commands could not be tested. These captures are now seen: any fix needs another unseen network.

### 5.16 Detector v3: one tool and one network held out together
Plan and expectations: `docs/v3_plan.md`, committed before any code (a542daf). Changes against v2: public benign host names (DomainRadar, 830,344 names, at most 30,000 drawn from each of its two lists), the Tu captures in training, trigger = **both** layers must be unusual (AND), and thresholds set on benign windows of networks the models were not trained on. Selection was locked (c37c7c9), the test ran once, and the raw tables were committed before interpretation (0d75c1f). **This is not a blind test:** the failure of section 5.15 shaped the design.

**Target (for every tool: 80% of tunnels alerted in its worst network fold, FPR under 2% on every held-out network): not met.** Five of eight tools meet it; dns2tcp, dnsshell and ozymandns do not. The FPR limit holds in 23 of 24 folds. Grouping by source and suffix, AND rule, means of five seeds (`v3_summary_folds.csv`):

| Held-out tool (tunnels) | Alerted, CIC held out | Alerted, UFU held out | Alerted, Tu held out | Highest FPR (always Tu) | Target |
|---|---|---|---|---|---|
| DNSExfiltrator (13) | 100% | 100% | 100% | 0.24% | met |
| cobaltstrike (6) | 100% | 100% | 100% | 0.18% | met |
| det (1) | 100% | 100% | 100% | 0.20% | met |
| iodine (132) | 84.4% | 100% | 100% | 0.19% | met |
| dnscat2 (21) | 81.0% | 100% | 100% | 0.24% | met |
| dns2tcp (36) | **57.2%** | 100% | 100% | 1.01% | missed |
| ozymandns (2) | **50%** | 100% | 100% | 0.77% | missed |
| dnsshell (2) | **50%** | 100% | 100% | **2.73%** | missed |

No false alarm was raised in any fold on CIC (905 windows, so the 95% interval reaches 0.4%) or UFU (29,916 sampled windows). On Tu campus the mean FPR over the eight tools is 0.69%: 0% on ALEXA and 0.73% on the daily captures.

The rules side by side (worst fold over all tools and networks; suffix grouping):

| Rule | Tools with at least 80% of tunnels in every fold | Highest FPR CIC / UFU / Tu | Tools meeting the target |
|---|---|---|---|
| **AND (main)** | 5 of 8 | 0 / 0 / 2.7% | 5 |
| OR | 7 of 8 | 0 / 0 / 11.3% | 0 |
| Name layer only | 3 of 8 | 0 / 0 / 11.3% | 0 |
| Volume layer only | 5 of 8 | 0 / 53.1% / 0.3% | 5 |
| Count rule | 5 of 8 | 0 / 61.6% / 0% | 0 |

Why (post hoc, from saved tables; nothing was rescored):
- **All misses are in the folds that hold out CIC** (42 of 213 tunnels). Thresholds then come from UFU and Tu only, the two busy networks, and the AND threshold rises to about 0.975 (seven of the eight tools), against 0.80 to 0.96 in the other folds. Short tunnels with little volume or short names fall below it: the iodine and dns2tcp scenarios of Korving-F often have one or two eligible windows, and the four idle dnscat2 tunnels of UFU send few names.
- **The three networks set the result as much as the models do.** Which network is missing moves recall from 100% to 50 or 57%. Two networks are too few to set a threshold that holds on a third.
- **AND removes the v2 false alarms.** The name layer alone still alerts on 39.9% of ALEXA windows and 7.7% of daily windows; the volume layer does not agree, so AND stays quiet.
- **The name layer still fails on some tools.** It flags 33 to 41% of ozymandns names, but 70 to 89% without the public names: more benign host names also hide this tool.
- **Volume only meets the target for as many tools, but is fragile:** with dnscat2 and UFU held out it alerts on 53% of UFU's benign windows, and it notices only 1 of 13 DNSExfiltrator tunnels in two of three folds.

Ablations of AND: without the public names the Tu window FPR is lower (0.23% against 0.69%) and 4 tools meet the target instead of 5, although more single names are flagged by mistake (Tu daily 20.7% against 12.4%). So the public names did not lower the window FPR; they changed which tunnels are found. With names that share a suffix with the held-out network removed as well, FPR is unchanged (0.67%) and iodine falls to 76.1%, below the target.

Source-only grouping: AND alerts on 11.8% of Tu windows (12.3% on the daily captures), so the grouping by suffix is needed. Slow tunnels (SYNTHETIC, worst fold): at one tenth of the queries, AND alerts 82% of iodine, 43% of dnscat2, 31% of dns2tcp and 8% of DNSExfiltrator tunnels; at one hundredth, 0 to 50% depending on the tool. **AND pays for its low FPR with slow tunnels:** OR finds 92% of the DNSExfiltrator tunnels at one tenth.

Against the expectations written before the code:

| Expectation (worst network fold) | Result | |
|---|---|---|
| iodine, dns2tcp, dnscat2, DNSExfiltrator, cobaltstrike, det, ozymandns at least 95% | 3 of 7 (84, 57, 81, 100, 100, 100, 50%) | **not met** |
| dnsshell 1 of 2 | 1 of 2, but 2 of 2 in the other two folds | met in the worst fold; my reason (AND can never alert on plain numbers) was wrong |
| FPR: CIC under 2%, UFU under 1% | 0 and 0 | met |
| FPR: Tu 0.5 to 3%, ALEXA under 5% | 0.18 to 2.73% (mean 0.69%), ALEXA 0% | met, partly below the range |
| At least one fold over 2% | one (dnsshell, Tu) | met |
| Full target missed | missed | met |
| OR: highest recall, FPR over 5% on Tu | 7.7 to 11.3%; highest for 7 of 8 tools (dnscat2: name layer) | mostly met |
| Volume only: all tunnels, FPR 1 to 5% on Tu | 8% of DNSExfiltrator, 62% of dnscat2, 67% of dns2tcp; Tu FPR up to 0.3% | **wrong** |
| Count rule misses most DNSExfiltrator and dnscat2 tunnels | 92% and 38% missed | half met |
| Source-only FPR over 2% on Tu | 11.8% | met |
| Higher per-name FPR on Tu without public names | ALEXA 72.9 against 65.4%, daily 20.7 against 12.4% | met |

Limits: not blind; three networks, so each threshold rests on two; det, dnsshell and ozymandns have one or two tunnels, so one tunnel is 50 or 100 points; the Tu captures have no licence yet, and if the authors refuse, the results fall back to the folds that hold out Tu, retrained without its tunnels. 100% in those folds cannot be assumed to survive that.

### 5.17 DNSTunnel2026: the blind test that could not be run
The protocol, the scoring code and the expectations were committed before the download (34a1992). The file matched its MD5, and the reader then stopped by the protocol's own rule (5fcbe2d). The public description promises the full names as text. In the published file all 77,702,354 records carry only a masked number for the name and the domain. The name layer reads characters, so AND, the main rule, has no input. **Nothing was scored, and the target was neither met nor missed.** The volume layer and the count rule could be scored on the masked ids, but that is a smaller test of another rule; it was not run. The written expectations (target missed, 50 to 80% of tunnels, FPR 1 to 5%) stay untested.

### 5.18 Final summary of the frozen project
The models are frozen since 2026-12-19. All tests on independent data, in the order they were run (three values: Logistic Regression / Random Forest / XGBoost; means of five seeds):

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

Baselines on Tu et al.: volume only 11 of 11 tunnels at 2.0%, count of distinct names 11 of 11 at 0%. The count rule fails elsewhere: 61.6% false positives on UFU when its threshold comes from the other two networks (section 5.16).

Detector v3, AND rule, one tool and one network held out together (**not blind**; target: 80% of tunnels alerted in every column and a false-positive rate under 2%):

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

How to read these tables:
- **Detector v3 has passed one blind test** (GraphTunnel: 23 of 24 fast laboratory tunnels, 0.38% false positives). The benign traffic there is a script that queries popular domains, not people. In the development test above, v3 missed its target for three of eight tools.
- v2 failed its blind test on false alarms (Tu et al.), and v5 missed its target by a little (GraphTunnel: 1.11% false positives, limit 1%).
- "Names" and "tunnels" are different units: a detector can miss most names of a tunnel and still notice it. Rows with different units must not be compared.
- All tunnels come from laboratories. Three tools have one or two tunnels, so one tunnel is 50 or 100 points.
- v3 depends on the networks that set its thresholds, and it often misses slow tunnels (SYNTHETIC test).
- The Tu captures have no licence yet. They are never redistributed, and no trained model is published.
Source: `results/tables/final_blind_tests.csv` and `final_v3_tools.csv`, written by `python -m src.experiments.final_summary`.

### 5.19 Detector v4: a long-window layer for low-and-slow tunnels (target missed)
The user reopened the work for one question: can DEXAI notice a slow tunnel that uses ordinary words? Plan, expectations, generator and selection were committed before the single outer test (`docs/v4_plan.md`). v3 is unchanged. **This is not a blind test, and all slow and word-based tunnels are SYNTHETIC.**

**Method.** v4 adds a layer that looks at one source and one registered domain over the last 1, 6 and 24 hours: new subdomains, total subdomain bytes, repeat ratio, and how many other clients use the domain. v4 alerts if the two short layers of v3 (threshold for 0.5% false positives instead of 1%) or the long layer (0.5%) alert. The unit for false positives is one source, one domain and one active hour, so these rates cannot be compared with the 60-second windows of section 5.16. The short layers reproduced the v3 outer test exactly in all 120 runs.

**Target B, SYNTHETIC word-based tunnels lasting 24 hours** (main set; mean over eight tool folds and five seeds; target: 80% alerted with under 1% false positives in every fold, for UFU and for Tu):

| Missing network | Rate | v4 | Count rule | v3 | False positives: v4 / count rule / v3 |
|---|---|---|---|---|---|
| UFU | 1 per minute | 48.7% | 100% | 0% | 0.12 / 0.22 / 0.00% |
| UFU | 1 per 10 minutes | 0% | 100% | 0% | same |
| Tu | 1 per minute | 10.1% | 100% | 0% | 0.23 / 10.6 / 0.44% |
| Tu | 1 per 10 minutes | 0% | 100% | 0% | same |
| CIC | 1 per minute | 84.2% | 100% | 0% | 19.9 / 0.00 / 0.00% |
| CIC | 1 per 10 minutes | 95.6% | 100% | 0% | same |

v4 misses the target for both networks and both rates. v3 sees none of these tunnels, because they never send 5 queries in a minute. The CIC rows are not a success: the detector alerts there on a fifth of benign units.

**Target A, recorded tunnels** (80% alerted in the worst fold and under 1% false positives in every fold): met by 0 of 8 tools with v4, 5 with v3, and 0 with the count rule.
- v4 alerts every recorded tunnel of every tool in every fold, including those that v3 misses.
- It fails on false positives: 9.1 to 48.3% of benign units in all eight folds without CIC (up to 74% for one seed). The other 16 folds stay under 1%.
- The count rule also alerts every recorded tunnel, but with 10.6% false positives on Tu.

**Why it fails** (the first two points are measured, the third is our reading):
- The shortcut check removes the byte features for 6 and 24 hours in every fold, and the counts of new subdomains over 6 and 24 hours in the folds without UFU or without Tu. There, the model keeps only one-hour volume, the repeat ratios and popularity.
- Adding ordinary lookups to the tunnel's domain takes v4 from 90 to 100% to 0% at 1 per minute on UFU, although the number of new names is the same. Recorded tunnels almost never repeat a name.
- The model therefore seems to have learned "nothing is repeated" more than "many new names", and its thresholds do not carry over between networks.
- The inner selection could not warn us. It measured tunnels alerted at a threshold set on one other network, never the false positives on a third one.

**The count rule is better than v4 on this set, but it is not a solution.** It counts distinct subdomains per source and domain in 24 hours. Its threshold is 80 when Tu is available for setting it, and then it meets target B on UFU. Without Tu the threshold is 19 and 10.6% of Tu units raise an alert. It also needs 80 names: at 1 per 10 minutes this takes 13.5 hours, and a 6-hour tunnel is missed.

**Hard cases.** A tunnel that reuses 64 names is missed by v4 on UFU (0%) and Tu (about 1%), and by the count rule on UFU and CIC. Five domains in turn at 1 per 10 minutes escape both on UFU. Tunnels hidden in a shared popular domain behave like the others on Tu; the UFU cells rest on 6 client-domain pairs and say little.

**Without popularity**, results hardly change (UFU at 1 per minute: 49.6% against 48.7%), so that feature adds nothing measurable.

| Expectation written before the code | Result |
|---|---|
| v4, 24 h: at least 95% at 1 per minute, 30 to 75% at 1 per 10 minutes | wrong: 48.7 and 10.1%, then 0% |
| v4, 6 h: 80 to 95%, then under 20% | wrong at 1 per minute (48.7 and 10.0%), right at 1 per 10 minutes (0%) |
| Count rule, 24 h: at least 90%, then 10 to 60% | right, then too low (100%) |
| v3: 0% | right |
| Target B met at 1 per minute | wrong |
| Target A missed because dns2tcp, dnsshell and ozymandns stay near 50% | missed, but for false positives; all tunnels are alerted |
| False positives: CIC and UFU under 1%, Tu 0.5 to 2%, one fold over 1% | wrong for CIC (19.9%); UFU 0.12%; Tu 0.23% |
| The count rule comes close to v4 | it beats v4 on slow tunnels |
| Total bytes may fail the shortcut check | right, in every fold |

**Decision.** The long layer is not worth its complexity and is not adopted. Nothing was changed after the result, and no final v4 model was fitted. v3 remains the final detector, and slow word-based tunnels remain a blind spot.
Source: `results/tables/v4_tunnels.csv`, `v4_benign.csv`, `v4_adversary.csv` (raw) and `v4_summary_*.csv`.

### 5.20 Detector v5: never-repeated names against the network's own baseline (development test)
Plan and expectations: `docs/v5_plan.md`, committed before the code. The v4 results and benign counts of all three networks were known, so this test is development and section 5.21 is the judgement.

**Method.** v5 counts, per source and registered domain, the names that were queried only once in the network in the last 24 hours (repeats within a minute count once). Each network gets a baseline from its first recorded hours, without labels; these hours are not scored. Domains that often exceed 20 such names in the training networks are whitelisted. Repeat ratio, name length and byte counts are not used, and every training replay is mixed with ordinary repeated lookups. Selection now measures both the tunnels alerted and the false positives on a network that was not used for training.

**Selected:** the simplest candidate, with no learned model. v5 alerts when the 24-hour count reaches the 99.5th percentile of the baseline, or 20 if that is higher (m = 1). Logistic Regression and XGBoost were no better. False positives in selection were 0.83% on Tu, close to the limit. Inside the folds, m = 2 or 3 was chosen when Tu was held out.

| Network held out | Word tunnels, 24 h, 1 per minute | 1 per 10 minutes | False positives: v5 | Count rule of v4 |
|---|---|---|---|---|
| CIC | 100% | 100% | 0.09% | 0% |
| UFU | 100% | 100% | 0.12% | 0.28% |
| Tu | 100% | 87.5% | 0.15% | 16.8% |

- **Target B (95% alerted, under 1% false positives) is met in five of six cells.** It is missed on Tu at 1 per 10 minutes: in the fold without dns2tcp, the selection chose m = 3, which needs about 180 names.
- **Target A is met by 7 of 8 tools.** dns2tcp reaches 66.7% in that same fold.
- Ordinary lookups to the same domain no longer hide a tunnel: with one or three lookups per name, the main set gives the same shares. This was the failure of v4.
- The whitelist changes little: 0.06 points on UFU and nothing elsewhere, because networks share almost no high-churn domain.
- The per-network baseline matters here: the same count with a fixed limit gives 4.0% false positives on Tu.
- **Ways to escape (SYNTHETIC):** sending every name twice at 1 per 10 minutes (0% alerted everywhere), 64 fixed names (0% on CIC and Tu, about 60% on UFU), and tunnels of 6 hours at 1 per 10 minutes (36 names; 0% on CIC and Tu).
- A baseline that already holds one slow tunnel costs little: on CIC, 1 per 10 minutes falls from 100% to 88%.

Wrong expectations: m = 2 was not selected; both targets were not fully met; false positives on Tu and ALEXA were lower than written; and sending every name twice does not defeat v5 at 1 per minute on CIC and UFU (92 and 100% alerted at 24 h).
Source: `results/tables/v5_tunnels.csv`, `v5_words.csv`, `v5_benign.csv` (raw), `v5_summary_*.csv`.

### 5.21 Blind test on GraphTunnel: v5 narrowly misses, v3 passes
Protocol, expectations and code were committed before the download (`docs/blind_test_protocol_graphtunnel.md`, 9d416b4), both detectors were reproduced exactly, each was scored once, and the raw tables were committed before this text (4054979). Data: `docs/dataset_graphtunnel.md`. 24 recorded tunnels of ten tools; dnspot, tcp-over-dns and AndIodine are new to the project, and tuns was seen as names only.

| | v5 | Limit | v3 (AND) | Limit |
|---|---|---|---|---|
| Recorded tunnels alerted | 24 of 24 | 80% | 23 of 24 (all seeds) | 80% |
| Word tunnels, 24 h (SYNTHETIC), both rates | 100% | 95% | cannot see them | - |
| False positives on `normal` | **1.11%** (29 of 2,612 units; 95% interval 0.77 to 1.59%) | 1% | 0.38% of 3,815 windows | 2% |
| **Target** | **missed** | | **met** | |

- **v5 missed its target by three units.** The 29 alerts come from 6 source-domain pairs, so the interval is too narrow if anything. The result is close to the limit, but the limit was fixed before and it is a miss.
- **v3 passed its first blind test.** It misses only DNS-shell. The name layer alone finds 75% of the tunnels; the volume layer alone raises 20.9% false positives and OR 17.7%. Asking both to agree is what works here.
- **Fixed limits did better than the baseline of v5 here.** Never-repeated names with a limit of 58: 0.23%; distinct names with a limit of 83 (count rule): 0.11%; both alert every recorded tunnel and every 24-hour word tunnel. They were comparisons and not candidates, and both fail when Tu is held out (4.0 and 16.8%). Choosing one of them now would mean choosing on the blind test.
- The low baseline explains the difference: the first seven hours gave a limit of 22 names, and a crawler keeps meeting new names after that.
- On `wildcard` traffic (guessed subdomains, reported apart), v5 alerts on 97% of units and v3 on 5.8% of windows. v5 cannot tell subdomain guessing from a tunnel.
- Replays of the blind tunnels with ordinary lookups (SYNTHETIC): v5 alerts 100% at 1 per minute and 22 of 24 at 1 per 10 minutes.

| Expectation written before the download | Result |
|---|---|
| v5 misses its target, 1 to 10% false positives | right, at the low end (1.11%) |
| v5, recorded tunnels at least 95%; word tunnels of 24 h 100% | right |
| Reference level between 20 and 100 names | right (21.8) |
| v5, 6 h at 1 per 10 minutes: 0 to 10% | wrong: 100%, because the level was low |
| v5 on `wildcard`: over 20% | right (97%) |
| Whitelist under 0.5 points | right (0.15) |
| Count rule: more false positives than v5 | wrong (0.11%) |
| v3: 75 to 95% of tunnels, under 2% false positives | slightly better (95.8%, 0.38%) |

**What this means.** v3 is the only full detector with a passed blind test, for fast tunnels in laboratory traffic. v5 is the only one with a per-network baseline that sees slow word tunnels, but it did not pass. Nothing was changed after the result. Running both together was not tested. No blind test so far has real users as benign traffic and low false alarms at the same time.
Source: `results/tables/blind_graphtunnel_*.csv`.

### 5.22 Detector v6: persistence and rarely repeated names (development test)
Plan and expectations: `docs/v6_plan.md`, committed before the code. GraphTunnel is now development data, so nothing here is blind.

**Method.** v6 keeps the units, baseline and whitelist of v5 and changes three things. It counts names with at most r visits in 24 hours, not only names seen once. It alerts only when the limit is reached in k of the last N hours. It was also offered `info`, an estimate of the distinct information a source sends to a domain, in bits per day.

**Selected:** `rare_5`, 4 of the last 6 hours, from 144 rules on four networks (worst false-positive rate 0.49%, margin 0.5%). **The capacity metric was not allowed in.** It reads no length, but in UFU it follows name length (rho 0.71), and the check fixed in the plan drops a count from 0.70 on. With it, the best rule would have alerted 85% of the development tunnels in the worst network instead of 55%. We kept the rule we had written and report `info` only as a comparison.

Leave one network out: the rule is chosen on three networks and measured on the fourth. Adversarial tunnels are SYNTHETIC, 300 per network.

| Network held out | Rule chosen | False positives: v6 | v5 | Adversarial tunnels: v6 | v5 |
|---|---|---|---|---|---|
| CIC | rare_5, 4 of 6 h | 0.04% | 0.11% | 80.0% | 24.7% |
| UFU | rare_3 or info, 6 of 12 h | 0.17% | 0.12% | 100% | 52.3% |
| Tu | rare_5, 6 of 12 h | 0.04% | 0.60% | **48.7%** | 20.0% |
| GraphTunnel, ordinary traffic | rare_5, 3 of 6 h | 0.73% | 1.11% | 80.0% | 51.3% |

- **False positives are under 1% in all four networks.** On GraphTunnel persistence helps only partly: 19 alerts instead of 29 in 2,612 units, on 5 domains and sources instead of 6.
- v6 raises no alert on the guessed subdomains of GraphTunnel (`wildcard`, 235 units; v5: 228). This is not a better judgement: that traffic lasts two hours, less than the persistence.
- **The 80% target is met in three networks and missed on Tu**, where the crawl of popular sites sets a limit of 59 names. Names sent two or three times are now alerted everywhere, except on Tu at 1 per 10 minutes.
- **A set of 16 fixed names is never alerted without `info`**, at any rate. Fewer than 20 names cannot reach the limit.
- **The price of persistence:** v6 alerts only 3 to 5% of the 213 recorded laboratory tunnels, which are short, and v5 all of them. v6 cannot replace v3.

**How much can leave in one day without an alert of v6** (one domain, final rule, SYNTHETIC streams, search up to 4 queries a minute, where v3 starts to look):

| Strategy | Names made of two words | Names filled to the DNS limit |
|---|---|---|
| Steady, every name repeated (6 to 12 times) | 0.3 to 0.9 KB | 13 to 39 KB |
| Same against v5 (3 to 6 times) | 1.5 to 4.6 KB | 63 to 195 KB |
| 64 to 128 fixed names, the order carries the data | 4.3 to 5.0 KB | same |
| **Burst: 3 active hours in every 6** | 9.3 KB | **396 KB** |

- Against a steady tunnel v6 leaves 3 to 5 times less room than v5. **Against bursts it is worse than v5**, which needs no persistence. The largest amount that passes v6 alone is 396 KB a day per domain.
- Several domains in turn multiply these figures, and a whitelisted domain has no limit at all. The figures are limits of this rule against streams we wrote, not a guarantee.

Wrong expectations: `info` was not selected; Tu stayed under 80%; the capacity figures were expected to be lower (60 to 500 bytes and 3 to 20 KB); `set_64` was expected to be missed at 1 per 10 minutes and is alerted in three networks.
Source: `results/tables/v6_benign.csv`, `v6_adversary.csv`, `v6_tools.csv`, `v6_capacity.csv` (raw), `v6_inner.csv`, `v6_selection.json`.

## 6. Hypotheses
| | Verdict | Evidence |
|---|---|---|
| H1 Performance can drop under shift | Supported | Not within CIC; clearly on UFU and under synthetic stress |
| H2 Calibration improves probabilities | Conditional | Only when the fitting data represent the shift |
| H3 Abstention reduces accepted errors | Supported, costly | Fewer misses, large REVIEW load; the conformal guarantee (policy C) holds on clean data only |
| H4 Some features stay informative | Partly | Stable within CIC; not under mimicry |
| H5 Acceptable cost | Supported | Except SHAP |

## 7. Limitations
- **The false-positive rate does not carry over to a new network** (section 5.15): 11.4% of campus windows against under 1% on the two networks used for training. The name layer has seen too few machine-generated benign host names.
- The v3 detector (section 5.16) depends on which networks set its thresholds: without CIC it misses 42 of 213 tunnels, with CIC none. It also notices few slowed-down tunnels (SYNTHETIC), and a tunnel that sends fewer than 5 queries a minute is never judged. The long-window layer of v4 failed to close this gap (section 5.19); v5 closes it on SYNTHETIC tunnels but missed its blind false-positive limit (section 5.21).
- v5 needs some hours of assumed clean traffic from each new network. It alerts on subdomain guessing, and a sender that repeats its names or uses a small fixed set can escape.
- Slow and word-based tunnels exist only as SYNTHETIC data here; every recorded tunnel is short (median 1 to 3 minutes). Only one benign source, Tu, shows real users for more than a day.
- Ten tools in total: eight are used in training v3, and dnscapy and tuns were seen as names only. Attack traffic comes from laboratories only.
- Short polling names are a blind spot of the models in sections 5.1 to 5.12: on iodine and dns2tcp most names are 8 to 10 characters before the domain and are missed (section 5.12). The two-layer detector (section 5.13) notices these tunnels from whole windows, and 10 of 11 blind tunnels (section 5.15), but with far too many false alarms on a new network. On the blind names of section 5.14, Layer A alone still misses most short numbered names (72% for tuns).
- The UFU tunnel traffic is idle polling without data, and 3.4 million names are near copies of each other. Its recall figures describe one traffic pattern, not a population of attacks.
- CIC captures are cut at 96 bytes, so the visible name stops at 41 characters and the models are trained on that view.
- CIC labels come from our own packet rule. UFU labels are the authors' capture scenarios.
- Precision, F1, Brier, ECE and selective risk on UFU depend on our class mix (32% tunnel names). Recall and FPR do not.
- Stress tests are synthetic feature perturbations. Policy B is tuned on perturbations of the same kind.
- The encoding test (section 5.9) uses generated strings, not traffic from real tools; it shows that names made of ordinary words, without numbers, are not detected by these lexical features.
- On CIC, long benign names (25 visible characters or more, 2.8% of benign test queries) have a false-positive rate of 1.2 to 1.8% with the full feature set, far above the headline FPR.
- Except in sections 5.10, 5.13, 5.15 and 5.16, detection uses one query name at a time. Methods that use several queries, such as GraphTunnel, report better generalisation. Our own session detector (section 5.10) uses simple volume and entropy statistics per source and window; it did not generalise from CIC to UFU, and CIC has only 18 captures to split.
- The encoding-robust selection (section 5.11) used hex as a training encoding while it was known that dnscat2 is hex, so its UFU result is not a blind test. Its trees miss dictionary-word names, with or without a number.
- The peer baseline for sessions could not be tested: UFU never has four active sources in one window.
- Stateful features could not be reproduced (DNSDB lookups).
- The alert layer is tested on one lab client whose attack traffic goes to its own server; the destination address alone separates the classes. Its delays and false-alert counts are not estimates for a real network. Its share threshold sits only just above a benign burst of internationalised domain names seen in both splits.
- The detector behind the alert layer was trained on a random 60% of unique names from all captures, including the test captures; 60% of test events have a name seen in training.
- The response planner only writes text. The example firewall rules were never run or tested. Automatic blocking is out of scope.
- This is a research prototype, not a production monitor, and it does not protect any network.

## 8. Future work
The models are frozen; these are ideas for later work, not open tasks.
- A blind test on traffic of real users, with readable names, times and clients.
- A detector for slow tunnels that passes a blind test. v5 with a longer baseline or a higher floor, and v5 together with v3, are the next ideas. Both need a new plan and unseen data, because the GraphTunnel results are now known. The Domainator captures are still unseen, but hold attacks only.
- Train on several tools and test on one left out, with data-carrying tunnels (the public DNS-Tunnel-Datasets of Gao et al. cover about ten tools).
- Use the REVIEW rate as a drift alarm and measure how fast it reacts.
- Conformal variants meant for shift (weighted or adaptive conformal prediction); plain split conformal (policy C) loses its guarantee on UFU.
- Session features that do not depend on the traffic volume of one lab. A host's own history does not work when the tunnel runs from the start (section 5.10); peer comparison needs captures with many clients. Per-domain aggregation on data where the registered domain is visible.
- Detect tunnels that send short polling names, for example from many distinct names under one domain. Korving-F has now been scored, so any such change needs a new unseen dataset for a blind test. Add word-based names to training without making them a new shortcut. Complete the systematic literature review.
- Test the alert layer on captures with several clients and a shared resolver, train the detector on captures that are kept out of the evaluation, and handle internationalised domain names (punycode) explicitly.

### Deviations from specification v2.0
- Features come from the query name, not from the 30 CSV features; CIC labels come from a packet rule, not from folders or time windows.
- Stateful features, Isolation Forest (optional) and the DoH data were not used. BCCC-CIC-Bell-DNS-2024 was rejected because it is derived from the primary dataset.
- A synthetic stress test, an ablation, a five-seed study and two dataset audits were added.
- An alert layer (time windows per host) and a response planner were added. The planner is dry-run only: it writes recommendations and example rules as text and never blocks or executes anything. Automatic blocking stays out of scope.

## 9. Reproducibility
See the README for the ordered list of commands. Raw data are not distributed; see the dataset license and citation.