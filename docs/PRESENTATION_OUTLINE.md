# DEXAI: presentation outline (about 10 slides)

Outline only, no slides yet. Every number is copied from the file named after it (paths relative to `results/tables/` unless they start with `docs/`). Figures are in `docs/figures/`. Format (pptx or web deck) and language are still to be decided.

## 1. The question
- DNS is allowed through almost every firewall, so data can leave a network hidden in query names; machine-learning detectors report near-perfect scores on public datasets.
- Our question is not "how accurate?" but "can we still trust the decision when the traffic changes, and does the system know when it is unsure?"
- Data: CIC-Bell-DNS-EXF-2021, 425,141 DNS queries from 18 captures, 251,568 of them exfiltration (`events_table_report.txt`); a second public dataset made with another tool, UFU-Do53-EXF (`ufu_query_table_report.txt`).
- Figure: none (title slide), or the pipeline diagram from the README.

## 2. Checking the data first
- The ready-made CSV files cannot be used: 294,300 of 294,353 attack-folder rows have a feature vector that also appears in benign rows (`phase1_overlap_report.txt`), and the exfiltration queries are missing.
- We rebuilt the labels from the raw packets with a rule that matches 251,568 queries in attack captures and 0 in benign captures (`events_table_report.txt`). Captures are cut at 96 bytes, so names are visible up to 41 characters (`docs/dataset_cic_bell_dns_exf_2021.md`).
- The second dataset's tunnel carries no data: 3,446,975 dnscat2 queries and 3,446,973 answers with 0 data bytes (`ufu_payload_audit.txt`). It tests detecting another tool's tunnel, not stolen data.
- Figure: none (a small table of these three facts).

## 3. Method
- Six lexical features of the lowercased visible name (entropy, digit ratio, special ratio, unique-character ratio, vowel ratio, longest digit run); timestamps, addresses and capture artefacts are never features (`docs/DEXAI_report.md`, section 4).
- Three models (Logistic Regression, Random Forest, XGBoost), probability calibration (sigmoid, isotonic), and a third answer, REVIEW, when confidence is below a threshold chosen on validation data for a 0.5% error target.
- SHAP explanations; split 214,470 / 71,490 / 71,490 unique names (`phase1_features_report.txt`); five random seeds for stability (`seed_stability_summary.csv`).
- Figure: none, or the "three-outcome decision" table of the README.

## 4. Near-perfect at home
- Lowest test accuracy of all configurations: 0.99983 (`baseline_metrics.csv`).
- Across nine natural held-out scenarios (light to heavy, unseen file types, other benign days) the lowest F1 is 0.99958 and the highest false-positive rate 0.0015 (`shift_metrics.csv`).
- Message: inside one dataset nothing seems to go wrong, which is exactly why it cannot tell us whether the detector is reliable.
- Figure: `reliability_diagrams.png` (calibration looks fine in-domain).

## 5. Another tool, real traffic
- Trained and tuned on CIC only, tested on dnscat2 traffic, five seeds: recall 0.9995 +/- 0.0003 for Logistic Regression, 0.7080 +/- 0.0309 for Random Forest, 0.7146 +/- 0.1001 for XGBoost (`cross_dataset_seeds_report.txt`).
- Without the constant text "dnscat." in the names: 0.9818, 0.0295 and 0.1140 (`cross_dataset_seeds_report.txt`). The tree models leaned on that string.
- Why: dnscat2 writes hexadecimal, so its names have lower entropy (3.881 against 4.470) and more digits (digit ratio 0.538 against 0.253) than the training attacks (`cross_dataset_report.txt`). The simplest model generalises best.
- Figure: `cross_dataset.png` (left panel).

## 6. REVIEW: a safety net with a price
- With the REVIEW threshold tuned on CIC, Random Forest misses 0.0000 and XGBoost 0.0402 of the tunnel queries (`cross_dataset_seeds_report.txt`).
- But 0.9598 (Random Forest) and 0.9046 (XGBoost) of the tunnel queries go to REVIEW instead of alerting, and so do 0.1948 and 0.3634 of benign queries (`cross_dataset_seeds_report.txt`).
- Reading: a sudden jump in the REVIEW rate is a useful signal that the traffic changed; it is not a replacement for detection.
- Figure: `cross_dataset.png` (right panel); optionally `risk_coverage.png`, labelled as synthetic stress.

## 7. Calibration does not travel
- Under synthetic mimicry (a feature perturbation we made, not real traffic), isotonic calibration fitted on stressed validation data cuts the XGBoost Brier score from 0.1612 to 0.0039 (`seed_stability_summary.csv`).
- On the real dnscat2 shift the same calibration makes it worse: XGBoost Brier 0.0863 to 0.3236 and false-positive rate 0.0391 to 0.5211 (`cross_dataset_seeds_report.txt`).
- Calibration helps only for the kind of change it was fitted on.
- Figure: `reliability_diagrams.png`.

## 8. What the models look at, and what it costs
- Entropy carries 0.50 to 0.66 of the SHAP importance on clean data, followed by the longest digit run (`explainability_importance.csv`).
- End-to-end processing takes 8.5 to 13.3 ms per 1,000 queries (75,192 to 117,073 queries per second on one machine); SHAP adds 1,376 ms per 1,000 for Random Forest (`benchmark_pipeline.csv`).
- Calibration and REVIEW are almost free; explanations are the expensive part.
- Figure: `shap_global.png` (optionally `shap_local.png` for one query).

## 9. From decisions to alerts (demonstration)
- Decisions are counted per host in time windows; settings chosen on the light-day captures (10 s windows, at least 5 MALICIOUS queries and a 0.9 share) and tested once on the heavy-day captures (`alerts_report.txt`).
- Test: 6 of 6 attack sessions flagged, mean delay 6.6 s (max 9.3 s), 0 false-alert windows in 17.2 benign hours when grouping by source only (`alerts_summary.csv`). One benign burst of internationalised domain names reached 11 of 14 MALICIOUS (share 0.79) and stayed just under the rule (`docs/DEXAI_report.md`, section 5.8).
- Honest frame: one client, and the destination address alone separates the classes, so this shows how the layer works, not how well it would work on a real network. Recommendations are text only; nothing is blocked (`response_plan.txt`).
- Figure: `alerts_timeline.png`.

## 10. Limits, prior work and next steps
- Two tools, laboratory traffic, one client; the UFU tunnel was idle; 60% of the names behind the alert test were seen in training (`alerts_report.txt`).
- Prior work exists for each mechanism (a "suspicious" class in the CIC paper, conformal prediction with rules for DNS tunnelling in CONFIDERAI, cross-dataset failure in GraphTunnel: 99.71% to 57.14% F1); we found no DNS study that measures calibration and REVIEW together under a real cross-tool shift, but this was not a systematic review and we make no claim to be first (`docs/literature_review.md`).
- Next: several data-carrying tunnelling tools with leave-one-tool-out tests, captures with many clients, REVIEW rate as a drift alarm, a systematic literature review.
- Figure: none.
