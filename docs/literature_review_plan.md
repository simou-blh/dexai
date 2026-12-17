# Literature review plan (novelty check)

Status: SUPERSEDED by `literature_review.md` (scoping review, 2026-12-17). Kept for the decision rule.

Original status: NOT DONE. The references below come from the v2.0 specification and have
not been verified or read by the project team. Do not cite them as support for
any claim until the "Answers" table is filled in from the papers themselves.

## 1. Novelty decision rule
DEXAI may claim a gap only if no prior DNS-exfiltration or DNS-tunnelling paper
combines ALL of:
- (a) evaluation under held-out or shifted traffic (not only a random split);
- (b) confidence calibration of the detector;
- (c) selective classification / abstention (a REVIEW outcome);
- (d) feature-level explanation (e.g. SHAP).
If one paper covers all four, reposition the project as a replication or an
extension and say so in the report. If several papers cover subsets, state
exactly which subset each covers. Never claim to be first at calibration,
selective classification or SHAP in cybersecurity in general.

## 2. Search strings (record the date and database for each)
- "DNS exfiltration" AND (calibration OR "calibrated" OR "confidence")
- "DNS tunneling" AND ("selective classification" OR abstention OR "reject option")
- "DNS exfiltration" AND (SHAP OR explainable OR "feature importance")
- "DNS exfiltration" AND ("distribution shift" OR "domain shift" OR "cross-dataset")
- "CIC-Bell-DNS-EXF-2021" AND (label OR timestamp OR duplicate OR leakage)
- "intrusion detection" AND "benchmark shift" (for the evaluation protocol)
Databases: Google Scholar, IEEE Xplore, ScienceDirect, MDPI, arXiv, ACM DL.
Inclusion: DNS exfiltration or tunnelling detection with ML, 2018 onward, with
an experimental protocol. Exclusion: no evaluation, no access to full text.

## 3. References from the v2.0 specification (to verify and read)
1. CIC-Bell-DNS-EXF-2021 dataset page and Mahdavifar et al., IEEE ICCNS 2021.
2. BCCC-CIC-Bell-DNS-2024 (York University).
3. UFU-Do53-EXF and UFU-DoH-EXF dataset paper (arXiv link in the spec).
4. "Comparing Explainable AI Framework: ... DNS Exfiltration Attack Using Neural Network" (2025).
5. "A Classifier with Unknown Pattern Recognition for DNS Tunneling Detection in Dynamic Networks" (2026).
6. "AI-driven DNS tunneling detection using temporal aware heterogeneous GNN" (2026).
7. "Information-Based Heavy Hitters for Real-Time DNS Data Exfiltration Detection", NDSS 2024.
8. "DNS Exfiltration Guided by Generative Adversarial Networks" (2024).
9. "Benchmark-shift-aware intrusion detection research" (2026).
For each: open the paper, confirm it exists, and fill the table below.

## 4. Answers (fill in from the papers)
| # | Dataset(s) | Split protocol | Shift evaluated? | Calibration? | Abstention? | XAI? | Labels / leakage handling | Reported limits |
|---|---|---|---|---|---|---|---|---|
| 1 | | | | | | | | |
| 4 | | | | | | | | |
| 5 | | | | | | | | |
| 6 | | | | | | | | |
| 7 | | | | | | | | |
| 8 | | | | | | | | |
| 9 | | | | | | | | |

## 5. Questions specific to this project
- Does any paper that uses CIC-Bell-DNS-EXF-2021 mention duplicates, time-window labels or capture truncation? If not, our dataset audit is a separate contribution; state it carefully.
- Do other papers report near-perfect scores on this dataset with a random split? If yes, cite them as context for the easy-task finding.
- Which papers evaluate on a second dataset, and how did performance change?

## 6. Output
After filling the table, replace section 2 of docs/DEXAI_report.md with a short
related-work section and a precise statement of what is and is not new.