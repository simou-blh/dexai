# Agent changelog

One section per step of the work plan of 2026-12-18 (events, alerts, dry-run response). Numbers come from the files named in each section.

## Step 0: sync (2026-12-18)
- Committed and pushed the pending work of 2026-12-17 in logical commits: c5c2a5e (five-seed stability), 09c7ad9 (UFU-Do53-EXF table and dnscat2 payload audit), 26ae16c (cross-dataset CIC -> UFU), 8b692f1 (phase 2 host audit), 3025534 (dashboard tab), 91a6fc6 (report, literature review, README, figures), 008ff72 (handoff).
- Host audit (`results/tables/phase2_hosts_report.txt`): one client, 192.168.20.38, sends all 425,141 queries; all 251,568 rule matches go to 192.168.20.72 and all 173,573 other queries to 8.8.8.8.
- The leak check `git ls-files | Select-String -Pattern 'data/raw|\.parquet|\.joblib|\.env$|\.venv'` always lists `data/raw/.gitkeep` and `data/raw/README.md`. Both are placeholders tracked since 661e2e2 and hold no data; they are allowed, every other match blocks a commit.
- The GitHub repository was renamed. Remote updated with `git remote set-url origin https://github.com/simou-blh/dexai-dns-exfiltration-detection.git`; the README clone command and the handoff now use the new address (4931443).
- Tests: 45 passed before every commit.

## Step 1: events table (2026-12-18)
- New `src/data/build_events_table.py`: one row per UDP/53 query in the 18 distinct CIC PCAPs (the duplicate top-level `benign.pcap` is skipped), not deduplicated. Columns: ts, src_ip, dst_ip, qname (visible name), rule_label, session, pcap_group, folder_kind. It reuses the packet readers, the question decoder, the validated rule (`classify`) and `provenance()` of the existing builders.
- Output: `data/processed/dns_events.parquet` (git-ignored) and `results/tables/events_table_report.txt`.
- Checks (from `events_table_report.txt`): 425,141 events, 251,568 with rule_label 1, 173,573 with rule_label 0, equal to the known totals; the rows match `dns_queries.parquet` one to one on (ts, qname, session, label). The script exits with an error and saves nothing if either check fails.
- The report also lists each session's start time and duration, needed for the time windows of step 2.
- New `tests/test_events_table.py` (5 tests) for the label rule and the schema.
- IP addresses are grouping keys only, never model features.

## Step 2: aggregation and alerts (2026-12-18)
- `src/experiments/export_artifacts.py`: fitting moved into `fit_artifacts(cfg, models, df)` so the alert layer uses the same detector, calibrators and policy-B thresholds as the dashboard. `main()` behaves as before.
- New `src/response/aggregation.py`. Detector: Logistic Regression. Reason, from existing tables: on UFU it keeps recall 0.9995 +/- 0.0003 (Random Forest 0.7080, XGBoost 0.7146) and 0.9818 without the literal "dnscat." text (RF 0.0295, XGBoost 0.1140) (`cross_dataset_seeds_report.txt`); under synthetic mimicry 0.2 its recall is 0.9985 against 0.7312 for XGBoost, and it met the 0.5% target in 5 of 5 seeds against 0 of 5 for XGBoost (`seed_stability_summary.csv`).
- Calibration chosen on validation events: sigmoid, Brier 0.000361 against 0.000362 uncalibrated (difference 1.44e-06, negligible); tau (policy B) 0.51 (`alerts_report.txt`).
- Split by session: validation = 6 light-day attack sessions + `benign` + `benign_1`; test = 6 heavy-day attack sessions + `benign_heavy_1/2/3` + `benign_2`.
- Grid (validation only): window 10/30/60/120/300 s, N 1/2/3/5/10/20/50, p 0.05 to 0.9. Rule: zero false-alert windows, then fewest missed sessions, then smallest mean delay. Chosen for both groupings: W = 10 s, N = 5, p = 0.9. Best with the default 60 s window: N = 20, p = 0.9, mean validation delay 37.2 s.
- Test results (`alerts_summary.csv`, `alerts_sessions.csv`): 6 of 6 attack sessions detected for both groupings, mean delay 6.6 s (max 9.3 s), 0 false-alert windows in 18.4 benign hours (src_dst) and 17.2 benign hours (src_only).
- Leakage check: 60% of events have a name that is in the training split. Event-level decisions are almost the same for seen and unseen names (test malicious rate on rule_label 0: 0.0005 seen, 0.0007 unseen; rule_label 1: 1.0 both) (`alerts_events.csv`). Windowed on unseen names only, mean delay rises to 11.2 s and 94% of attack windows alert.
- The script and the report state that this is a demonstration: one client, the destination IP separates the classes, names cut to 41 visible characters (not 53, which was an old error).
- The window timeline is written to `data/processed/alerts_windows.parquet` (git-ignored, about 1 MB) because the CSV was 7.6 MB.
- New `tests/test_aggregation.py` (7 tests on synthetic events).

## Step 3: response planner, dry-run only (2026-12-18)
- New `src/response/planner.py`. Consecutive alert windows of the same session and host (gap at most 300 s) are merged into one incident. Each incident gets one recommendation, as JSON and as text: host, destination, evidence (events, MALICIOUS and REVIEW counts, share, alert windows, first and last event, duration, rule), suggested analyst actions (investigate, check the process, check the destination, block only after approval, record and roll back) and example Windows netsh and Linux iptables rules with rollback lines, rendered as plain text and marked "NOT EXECUTED".
- Output: `results/tables/response_plan.json` and `response_plan.txt`. 24 recommendations: one incident for each of the 12 attack sessions (6 validation, 6 test) in each of the two groupings, every one pointing at 192.168.20.72. No incident in benign sessions.
- New `tests/test_response_guard.py`: parses every module of `src/response` and fails on imports of subprocess, os, socket, network or process modules and on calls such as system(), eval() or exec(); a second test checks that the guard catches such code.
- New `tests/test_planner.py` (4 tests on synthetic alert windows).

## Step 4: dashboard page (2026-12-18)
- New page "Alerts and response (dry-run)" in `dashboard/app.py`: red banner "Recommendations only. Nothing is blocked.", testbed caveat, summary table (`alerts_summary.csv`), grouping and session selectors, window timeline (events, MALICIOUS and REVIEW per window, alert windows marked), alert-window table and the recommendations of `response_plan.json` with their example rules marked NOT EXECUTED.
- The window timeline needs `data/processed/alerts_windows.parquet` (not versioned); without it the page shows how to rebuild it instead of failing.
- Figures now fall back to `docs/figures` when `results/figures` (git-ignored) is empty, so a fresh clone shows them.
- New `tests/test_dashboard.py`: every one of the 7 pages runs under `streamlit.testing.v1.AppTest` without an exception, and the alert page shows the dry-run banner (8 tests).
- Headless boot check: `python -m streamlit run dashboard/app.py --server.headless true --server.port 8599` answered `ok` on `/_stcore/health` after about 2 s and served the root page (HTTP 200); the server was then stopped. Nobody looked at the rendered page in a browser.
- With only about 2 GB of free memory the dashboard tests took 774 s instead of about 11 s; the code did not change between the two runs.

## Step 5: docs and figures (2026-12-18)
- New figure `docs/figures/alerts_timeline.png` from `src/experiments/plot_alerts.py`: (a) first 5 minutes of the test attack session heavy_text, (b) the test benign session benign_heavy_1 with the alert count threshold. Drawing it exposed a near-miss: one benign window with 11 MALICIOUS of 14 events (share 0.79) made of punycode names (`xn--...`); the same names give 14 of 18 (share 0.78) in a validation window.
- `docs/DEXAI_report.md`: summary bullets for the "dnscat." dependence and the alert layer; new section 5.8 (alert layer and dry-run response, with the testbed caveat, test table, near-miss and leakage check); all seven figures now shown next to their sections; limitations (one client, training names, dry-run only); future work; deviation from v2.0 (dry-run recommendations only, automatic blocking out of scope).
- `README.md`: findings 5 and 6 and the new figure; module map with `src/response`; seven dashboard pages; full reproduce order; roadmap; repository tree.
- `docs/HANDOFF.md`: module map, reproduce order, open tasks, things not to do, new section 14.
- New `docs/PRESENTATION_OUTLINE.md`: 10 slides, each with three or four bullets, numbers with their source file, and the figure to show. No pptx built.

## Step 6: final verification (2026-12-18)
- Full suite in the working copy: 71 passed.
- Fresh clone of https://github.com/simou-blh/dexai-dns-exfiltration-detection.git at 1bce9eb into a temporary folder, new venv with Python 3.13.18, `pip install -r requirements.txt` (exit 0), `python -m pytest -q`: 71 passed in 22.90 s, without any dataset, model or processed file. The temporary folder was then deleted.
- Leak check: only `data/raw/.gitkeep` and `data/raw/README.md` (the two allowed placeholders).
- README status line added. `git status` clean and `main` equal to `origin/main` after the last push (checked after this commit).

## Synthetic encoding robustness (2026-12-18)
- New `src/experiments/encoding_robustness.py`: generates encoded names offline as strings (base64url reference, base32, hexadecimal, dictionary words; with and without a numeric chunk label; cut to 41 characters) and scores them with the frozen models in `models/dexai_artifacts.joblib`. No traffic is produced. All outputs carry a SYNTHETIC label.
- New `tests/test_encoding_robustness.py` (13 tests): length and character checks, label size, determinism, layouts, encoders, and a check that the module imports no network or process modules.
- Outputs: `results/tables/encoding_robustness.csv`, `encoding_robustness_summary.csv`, `encoding_robustness_report.txt`.
- Result (recall at 0.5, mean of 5 seeds): base32 0.995 to 1.000 for all models; hexadecimal 0.998 to 0.9997 (LogReg), 0.11 to 0.17 (trees); dictionary words without a number 0.025 (LogReg), 0.000 (RF, XGBoost).
- `docs/DEXAI_report.md`: summary bullet, section 5.9, limitation. `README.md`: module list and reproduce order.
## Conformal policy C (2026-12-18)
- New `src/reliability/conformal.py` (split conformal, LAC score, optional Mondrian) and `tests/test_conformal.py` (11 tests: quantile, set-to-decision mapping, marginal and per-class coverage on synthetic data, threshold equivalence, report counts).
- `src/experiments/cross_dataset_seeds.py`: UFU loading moved into `ufu_views(cfg, cic)` so the conformal experiment reuses it; results unchanged.
- New `src/experiments/conformal.py`: policies A, B, C (alpha 0.005), C_mondrian, C with alpha 0.01 and 0.05; fitted on CIC validation only; tested on clean CIC, the SYNTHETIC stress scenarios and UFU; 5 seeds. Outputs `results/tables/conformal_runs.csv`, `conformal_summary.csv`, `conformal_report.txt`.
- Result: set coverage on clean CIC 0.9950 to 0.9955 (guaranteed level 0.995); on UFU 0.37 to 0.56 (no guarantee under shift). UFU without "dnscat.", LogReg: missed 0.018 (A), 0.017 (B), 0.0001 (C); benign to REVIEW 0.000, 0.001, 0.607.
- `docs/literature_review.md`: CONFIDERAI read in full (arXiv v3); new section 4b on what is the same and what differs. `docs/DEXAI_report.md`: method, section 5.5 (policy C), summary bullet, H3, future work. `README.md`, `docs/HANDOFF.md` (section 15).
## Session-level detector (2026-12-18)
- New `src/data/build_ufu_events.py`: UFU events (time, addresses, name, label) from the PCAPs, one capture at a time, streamed to Parquet; counts match `ufu_query_table_summary.csv` for all 10 captures (`results/tables/ufu_events_report.txt`).
- New `src/sessions/features.py` and `tests/test_session_features.py` (7 tests): windows per capture, grouping, feature values, no address or timestamp in feature lists, capture split disjoint.
- New `src/experiments/session_detector.py` and `tests/test_session_detector.py` (5 tests). Outputs `results/tables/session_detection_runs.csv`, `session_detection_summary.csv`, `session_features_summary.csv`, `session_report.txt`.
- Result (60 s windows, 5 seeds): CIC test 1.000 recall, 0 FPR for all detectors. UFU (41 characters): per-query share LogReg 1.000 / 0.006; session LogReg 0.999 / 0.604; session RF and XGBoost recall 0.000. SYNTHETIC dictionary-word sessions: session LogReg 0.999 at the CIC tunnel speed, 0.000 at one query in ten; per-query 0.000.
- Docs: report section 5.10, summary bullet, limitation, future work; README module map and reproduce order; HANDOFF section 16.
- Datasets: read-only checks added to `docs/dataset_candidates.md`; nothing downloaded.
## Encoding-robust detectors (2026-12-18)
- bd05936: `src/robust/` and `src/experiments/robust_validation.py` (leave-one-encoding-out on CIC + SYNTHETIC hex/base32; never reads UFU; 8 tests).
- 3a33827: `robust_selection.json` and the validation tables, committed before any UFU score.
- 5305a32: `src/experiments/robust_final.py` committed alone before its first successful run (the first attempt crashed while loading UFU and wrote nothing).
- 5a269c2: `load_ufu_lowmem` (same rows as `load_ufu`, test added), memory freed between models, final results `robust_final_runs.csv`, `robust_final_summary.csv`, `robust_final_report.txt`. No locked choice changed.
- Result: on UFU without "dnscat." the selected RF and XGBoost reach recall 1.000 (current 0.030 and 0.114) at FPR 0.001; selected LogReg FPR 0.037 (current 0.017); selected trees miss dictionary-word names with a number (0.021 and 0.039). Caveat: hex was chosen knowing dnscat2 is hex.
## Relative session baselines (2026-12-18)
- 96d5112: own-history and peer z-scores in `src/sessions/features.py`, reported in `session_detector.py`; UFU session tables slimmed to the columns used; 1 test.
- f2fb2b8: rerun, 5 seeds. Own baseline: attack z-scores about 0; UFU LogReg 0.578 recall (unstable over seeds), FPR 0.0009. Peers: not evaluable on UFU (never 4 sources in one minute).
- Docs: report sections 5.10 (addendum) and 5.11, summary, limitations, future work; README finding 7, module map, commands; HANDOFF sections 17 and 18.
- Tests: 117 passed before every commit; leak check showed only the two allowed placeholders.
## Consolidation (2026-12-18)
- 671a55b: dashboard pages Robust detectors, Conformal (policy C), Session detector, each opening with its caveat (tests check them); `plot_robust_tradeoff.py` and `docs/figures/robust_tradeoff.png`.
- `docs/FINDINGS.md` (8 findings, each with number, source file and limit) and `docs/blind_test_protocol.md` (Korving-F iodine/dns2tcp; frozen blob ids; no download). README and HANDOFF link them.
## Korving-F blind test (2026-12-18)
- 1281136: licence record, protocol amendments, download, table and scoring scripts, 11 tests, all before the download.
- cd9e153: results as produced by the single scoring run (gate 45 of 45 rows identical, count check passed for 136 scenarios).
- Result: iodine recall about 0.21, dns2tcp 0.008 to 0.044 (41-character view); dnscat2 (not blind) 1.000 for the selected models. Short polling names are missed.
- Docs: report section 5.12, summary, limitations, future work; FINDINGS 9; README finding 8 and commands; protocol status; dataset_korving (downstream encoding); HANDOFF section 20.
## Two-layer detector (2026-12-18)
- 56bc211, 6a93db1: window tables, layers, selection, outer test, summary rules and Bubnov scripts, all before any result. Correction: the Korving blind scoring merged four pairs of dnscat2 scenarios with equal ids; raw results unchanged.
- 483c897: locked selection (Logistic Regression in both layers, all folds). fd2c7ec: raw outer results, one run.
- Result: all tunnels alerted for all four held-out tools; target met with suffix grouping, missed for iodine and dns2tcp with source-only grouping. Volume alone does as well at full speed.
## Bubnov v2 blind test (2026-12-18)
- a5da784: final detector frozen, exact reproduction checked. 52ca2de: amendment B1 (file layout), before any score. 48f254d: raw results of the single scoring run.
- Result: dnscapy 0.978, tuns 0.567 (expected at least 0.90), regular FPR 0.031. Layer B not testable on names only.
- Docs: report 5.13 and 5.14, FINDINGS 10 and 11, README findings 9 and 10 and commands, HANDOFF 21 and 22. Tests: 165 passed before every commit of the final code.
## Tu et al. blind test (2026-12-18)
- 3fc3016: dataset record, locked protocol, scripts. 3c5ad1e: summary rules. 1e605a5: amendment C1 (TCP queries), before any score. 282d99e: raw results of the single scoring run.
- Result: 10 of 11 blind tunnels, campus FPR 11.4% (target under 1%, not met). Several written expectations failed, see report section 5.15.
- Docs: report 5.15, summary and limitations; FINDINGS 12 and a caveat in 10; README 11 and commands; HANDOFF 23. Tests: 172 passed; leak check showed only the two allowed placeholders.
## Detector v3 (2026-12-18)
- a542daf: plan and expectations. 13f8414, ce5338c: code, summary rules and tests, before any score. A reboot stopped the two DomainRadar streams; the download now resumes from parts on disk. The Zenodo text says 461,338 CESNET names, the file has 461,388 (MD5 ok).
- c37c7c9: locked selection (Logistic Regression in both layers for the final detector). 0d75c1f: raw results of the single outer run.
- Result: target met for 5 of 8 tools, FPR under 2% in 23 of 24 folds. Several expectations failed, see report section 5.16.
- a19b2e8: final fit and DNSTunnel2026 reader, scorer and summary, tested on made-up records only. The dataset is not downloaded.
- Docs: report 5.16, summary and limitations; FINDINGS 13; README 12 and commands; HANDOFF 24. Tests: 192 passed; leak check showed only the two allowed placeholders.
- Freeze: `v3_final_reference.csv` reproduced exactly for all five seeds by `blind_dnstunnel2026 --check-only`; protocol for DNSTunnel2026 written before any download.
## DNSTunnel2026 and project freeze (2026-12-19)
- 5fcbe2d: download checked (MD5), reader stopped because the published names are masked; nothing scored.
- Final summary: script, two tables, dashboard page "Final results", report 5.17 and 5.18, FINDINGS 14, README 13, HANDOFF 25. Models frozen.

## Detector v4, long-window layer (2026-12-19)
- a88f8cf: plan and expectations. 3cddda1: code, SYNTHETIC generator, tests; one change before any score (plan section 9). 3ad09a3: locked selection. d11142a: raw results of the single outer test.
- The first run of the table builder stopped (too few shared domains in UFU); fixed, second run complete. Nothing else failed.
- Targets A and B missed; v4 not adopted; nothing changed after the result. Docs: report 5.19, FINDINGS 15, README 14, HANDOFF 26, dashboard page "Final results", blind-test candidates.

## Detector v5 and GraphTunnel blind test (2026-12-19)
- 7ccc6c8 plan; 138345a code and tests; f66fb90 locked selection; 7be9c04 raw outer test; 9d416b4 blind protocol and code before the download; 4054979 raw blind results.
- v5: outer test 7 of 8 tools and 5 of 6 word-tunnel cells; blind target missed (1.11% false positives). v3: blind target met.
- No heavy step failed. Errors found by the tests before any score: test fixtures, and a v3 scorer that stopped when a group had no window.
- Docs: report 5.20 and 5.21, FINDINGS 16 and 17, README 15 and 16, HANDOFF 27, `dataset_graphtunnel.md`, dashboard page "Final results", `final_blind_tests.csv`.

## Own-traffic false-positive test, prepared (2026-12-19)
- Protocol and expectations, capture script, reader (time and name only), scorer that runs once on the first 48 recorded hours, verdict script, tests on made-up packets. No capture exists yet; v3 and v5 unchanged.

## Detector v6 and amended own-traffic protocol (2026-12-19)
- v6: rarely repeated names, persistence, capacity metric (measured, not selected), adversarial SYNTHETIC tunnels, capacity search. Selection, outer test and raw results committed separately.
- Own-traffic protocol amended before any capture: v6, injected tunnels with a fixed seed, new frozen ids. No capture exists yet.

## Dashboard redesign, Live Monitor, host attribution (2026-12-19)
- Seven-page dashboard, offline and local only. Live Monitor for recorded, uploaded or logged DNS names, scored by the frozen v3 and v6. Host attribution with text-only recommendations. Live capture script written but not run. No model file changed.

## Animated dashboard background (2026-12-19)
- DNS scene with three states behind every page, and a labelled DEMO switch. No model, protocol or capture file changed.
- Fix: an error while reading the background state never reaches the page; regression test added.

## Dashboard polish (2026-12-19)
- Neutral dark look, scene moved to the page margins, state badge in the page, legend on the Overview, tests that the state follows real decisions. No model, protocol or capture file changed.
- Scene layout of 19b11ec restored; the neutral look, the badge and the state logic stay.
