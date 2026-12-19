# DEXAI: handoff document for the next agent

Read this file first. It summarises everything done from project creation to 2026-12-18 (sections 12 to 20 are the newest work and override older statements), the decisions behind it, the numbers, the traps, and what remains. Source of truth for the research design: the v2.0 specification (not in the repo). Source of truth for results: `results/tables/*` and `docs/DEXAI_report.md`.

## 1. Project and user context
- Project: DEXAI, "Confidence-Aware and Explainable AI for Reliable DNS Data Exfiltration Detection Under Traffic Distribution Shifts". Research prototype, defensive security only.
- User: Windows 10/11, PowerShell, VS Code, Git. Project root: `D:\projects\algerian president award\DEXAI` (path contains spaces; always quote paths).
- Python 3.13.18 (Astral/uv build) in `.venv`. Python 3.14 is installed but NOT used (dependency wheels risk). Activate with `.\.venv\Scripts\Activate.ps1`.
- Remote: https://github.com/simou-blh/dexai-dns-exfiltration-detection.git (branch `main`). The repository was renamed from `dexai` on GitHub; the local remote was updated on 2026-12-18 with `git remote set-url origin https://github.com/simou-blh/dexai-dns-exfiltration-detection.git`. A GitHub-created LICENSE was merged in.
- The user replies in Algerian Darija; ask/answer to them in Darija written in ARABIC letters. Code, docs and reports stay in English.

## 2. How the user wants you to work (important)
- Every command must be valid Windows PowerShell, copy-paste ready. No bash, `touch`, `mkdir -p`, `source`.
- Give ONE command per line/block. The user once pasted two commands on one line and broke a run. Put `git add`, `git commit`, `git push` as separate blocks, and only after the experiment has finished.
- Response format that works: first "Analysis" of the output the user pasted (facts only, no speculation presented as fact), then "What to do" with ready commands, then the next step. The user explicitly asked to stop padding and to analyse the pasted output.
- Helper functions are lost when a new PowerShell window opens. `New-DexaiFile` never overwrites (used at project creation); `Write-DexaiFile` overwrites (used later). Redefine the helper at the top of any block that needs it.
- Here-strings: `@'` must end its line, and `'@` must start its own line.
- Do not state numbers from memory; use the tables. One earlier claim ("RF SHAP 36x slower") was corrected to 24x from the benchmark.
- Never claim novelty. The spec says originality stays provisional until a literature review is done.

## 3. Environment and repo layout
Installed (see `requirements.txt`, exact versions in `requirements.lock.txt`): pandas 3.1, numpy 2.5, scikit-learn 1.10, xgboost 3.4, shap 0.54, streamlit 1.68, plotly, matplotlib, pyarrow, joblib, pyyaml, psutil, pytest, jupyter, dpkt 1.9.8 (added for PCAP parsing). seaborn left out.
sklearn 1.10 prints a FutureWarning about `C` in LogisticRegression; experiment scripts silence it.

config.yaml central config (seed 42, paths, label fields now filled, thresholds grid)
src/data/ inspect_raw, inspect_quality, inspect_overlap, inspect_domains,
                       inspect_pcap, inspect_pcap_failures, inspect_exfil_rule,
                       inspect_hosts, inspect_ufu_payload (read-only audits)
                       build_query_table.py -> data/processed/dns_queries.parquet
                       build_features.py -> data/processed/dns_features.parquet
                       build_ufu_table.py -> data/processed/ufu_queries.parquet
src/models/ logistic_regression.py, random_forest.py, xgboost_model.py (builders)
src/reliability/ calibration.py (Calibrator: none/sigmoid/isotonic), selective_classification.py, conformal.py (SplitConformal, policy C)
src/evaluation/ detection_metrics, calibration_metrics (Brier, ECE), selective_metrics, performance_metrics
src/explainability/ shap_analysis.py
src/experiments/ baseline, distribution_shift, stress_shift, reliability, explainability,
                       benchmark, ablation, export_artifacts (fit_artifacts), seed_stability,
                       cross_dataset, cross_dataset_seeds (ufu_views), conformal, plot_cross_dataset,
src/response/ aggregation.py (time-window alerts), planner.py (dry-run text only)
src/sessions/ features.py (session windows, own-history and peer z-scores)
src/robust/ features.py (bigram score, shortcut check, synthetic hex/base32 training names), models.py (variants)
src/data/build_events_table.py -> data/processed/dns_events.parquet (one row per query, with IPs)
dashboard/app.py Streamlit, 10 pages (new: Robust detectors, Conformal (policy C), Session detector, each with its caveat)
tests/ 45 tests (environment, reliability, explainability, performance, cross-dataset)
docs/ DEXAI_report.md, dataset_cic_bell_dns_exf_2021.md, dataset_ufu_do53_exf.md,
                       literature_review.md (literature_review_plan.md is superseded), HANDOFF.md
docs/figures/ versioned copies of the result figures (referenced by README and report)
results/tables/ all result CSV/TXT (versioned); results/figures/ (PNG, NOT versioned)

Git-ignored: `data/raw|processed|external`, `models/*`, `results/figures|reports` contents, `*.parquet`, `*.joblib`, `.env`, `.venv`. Raw data and parquet files exist only on the user's machine.

## 4. Chronological summary
1. Initialisation: venv, structure, config, README, stubs, 33 import/config tests, first commit `661e2e2`, push (merge commit `3156ee6` with GitHub LICENSE).
2. Phase 1 dataset audit of CIC-Bell-DNS-EXF-2021 (CSV): `b884c84`, `79ae85f`, `0ddab61`, `ff3343a`.
3. Read the dataset page: labels are by timestamp, tool is DNSExfiltrator, attacker domain cicresearch.ca. Found the CSVs lack the exfiltration queries.
4. Added `dpkt` (`87274e8`), audited the PCAPs (`fe21cbf`, `5bda8f2`), validated a packet-level label rule (`2ea43ca`), built the query table (`0bf1cd5`).
5. Dedup, features, split (`d380ce9`); baselines (`668d4ae`); natural shift (`f6d2b37`); synthetic stress (`da2495e`).
6. Calibration and selective classification (`877151b`); SHAP (`815fc7d`); benchmark and ablation (`fc19a69`); dashboard (`f2f4862`).
7. Report, dataset doc, README (`1147093`); fresh-clone reproducibility check passed (42 tests); literature plan (`c17887f`).

## 5. Key decision: the provided CSVs are NOT used
Evidence (all in `results/tables/phase1_*`):
- 36 CSVs (stateful and stateless), no label column. Row totals reconcile with the page: stateful+stateless = 641,640 benign (page says 641,642; 2-row gap unexplained), 323,698 heavy, 53,978 light.
- Stateful table: about 99% of attack rows are duplicates; 225 identical feature rows appear under both labels; 27 columns vs 16 in the spec; several set/list-as-string columns.
- Stateless: with timestamp excluded, 294,300 of 294,353 attack-folder rows (100%) have a feature vector that also occurs in benign. `timestamp` alone separates classes (each file is a separate time block).
- Dataset page: labels come from timestamps; several attack files extend beyond documented windows (heavy_text by about 7h50m, assuming files in UTC and page times in UTC-4).
- Only 1 CSV row contains `cicresearch` although thousands of exfiltration queries exist.
- PCAP finding: every capture has snaplen 96, so DNS payloads are cut (visible qname 41 chars; an earlier version said 53, which counted our 12-character marker); dpkt's full parser raises NeedData and the authors' extractor evidently dropped those packets. A manual question-section decoder recovers them.

## 6. Label rule and tables
Rule (validated): UDP dst port 53 query, first label is `init` or all digits, and the name is truncated OR ends with `cicresearch.ca` -> label 1, else 0. Result: 251,568 matches in attack PCAPs, 0 in benign PCAPs; chunk indices contiguous in heavy files; matches reproduce the documented attack windows.
- `build_query_table`: 18 PCAPs (top-level `benign.pcap` is byte-identical to `Attack_Light_Benign\Benign\benign.pcap`, excluded) -> 425,141 queries (label 1: 251,568; label 0: 173,573).
- `build_features`: dedup by qname keeping earliest (benign -39.0%, attack about 0%) -> 357,450 rows (251,564 positive, 105,886 benign). Stratified 60/20/20: 214,470 / 71,490 / 71,490, seed 42.
- Column families: `feat_*` (8 lexical, case-sensitive), `art_*` (visible length, n_labels, longest label, first-label length, first-label-is-digit, truncated flag: ARTIFACTS, never model inputs), provenance columns (never features): ts, source_file, pcap_group, folder_kind, intensity, attack_type, session, capture_date_utc, split_id.
- Main model features: case-insensitive set `ci_*` computed on the lowercased name, 6 features: entropy, digit_ratio, special_ratio, unique_char_ratio, vowel_ratio, max_digit_run (upper/lower ratios dropped because DNS is case-insensitive and uppercase alone gives AUC 1.0).
- Known weaknesses: every positive has visible length 41; `unique_char_ratio` may act as a length proxy; 598 of 21,177 benign test queries have visible length >= 25 and carry all clean false positives.

## 7. Results (numbers from results/tables)
- Baseline (threshold 0.5): all 18 configurations accuracy >= 0.9998; artifact-only features also about 1.0 (ablation proves the shortcut).
- Natural shifts (9 scenarios x 2 feature sets x 3 models): lowest F1 0.99958, max FPR 0.0015, recall >= 0.9997, ECE <= 0.0006. H1 NOT supported by natural shift. Scenarios: light_to_heavy, heavy_to_light, leave_out_<6 attack types>, benign_session_shift. Day-1 benign (benign_1/2) excluded from light/heavy scenarios (reused in both groups by the authors).
- Synthetic stress (clearly labelled, test-time perturbation of features only): mimicry 0.2 recall LogReg 0.9985 / RF 0.9879 / XGB 0.7257; mimicry 0.4: 0.1877 / 0.0592 / 0.0; noise 1.0 XGB ECE 0.2052. Errors mostly false negatives, with high confidence retained.
- Calibration (fitted on clean val only): isotonic best on clean val Brier but worse than uncalibrated under shift (RF noise 0.5: Brier 0.0949 vs 0.0431; ECE 0.101 vs 0.017). Sigmoid about equal to uncalibrated.
- Selective classification (target selective risk 0.5%): policy A (tau from clean val) never abstains (tau 0.5 everywhere). Policy B (val + perturbed val copies; noise 0.5, mimicry 0.2) with uncalibrated scores at mimicry 0.2: XGB review 54.4%, accepted FN 288 vs 13,800, selective risk 0.0090; RF review 54.4%, selective risk 0.0004. Abstention fails when too far from tuning (XGB mimicry >= 0.4; RF noise 1.0 risk 0.090). Isotonic often worsens selective risk (tied 0/1 scores).
- SHAP (case-insensitive features): entropy share 0.50-0.66, max_digit_run 0.16-0.24. XGB importance stable over 9 training scenarios (Spearman 0.94-1.0; with 6 features 0.943 = one adjacent swap) but under mimicry unique_char_ratio share rises 0.07 -> 0.32 (Spearman 0.77).
- Ablation (exploratory, on perturbed test data): dropping unique_char_ratio raises XGB mimicry-0.2 recall 0.726 -> 0.958 and noise-0.5 F1 0.918 -> 0.971; dropping entropy hurts most.
- Cost: calibrator fit 2-16 ms, apply about 0.02-0.03 ms/1000; decision about 0.07 ms/1000; train LogReg 0.12 s, XGB 0.73 s, RF 6.8 s; single query 0.26 / 0.72 / 28 ms; sizes 1.3 KB / 252 KB / 2.7 MB; end-to-end 8.5-13.3 ms/1000 (75k-117k q/s on a 12-core AMD, 16 GB); SHAP per 1000 rows: LogReg about 0.02 ms, XGB 57 ms, RF 1,376 ms. RSS memory column is noisy.
- Hypotheses: H1 supported only under synthetic stress; H2 partial; H3 conditional on shift-aware tau and costs coverage; H4 supported for natural shifts, not under mimicry; H5 supported (SHAP excepted).

## 8. Deviations from the v2.0 spec (also in the report)
- Features come from the query name in PCAPs, not the 30 CSV features; labels from a packet rule, not folders/time windows. Stateful features dropped (need DNSDB). Cross-dataset: UFU-Do53-EXF done (section 12); BCCC-CIC-Bell-DNS-2024 rejected (derived from the primary dataset); UFU DoH not used. Isolation Forest NOT done. Synthetic stress and ablation added. Notebooks folder is empty (all work is scripts).

## 9. Reproduce
Order (project root, venv active): build_query_table, build_features, baseline, distribution_shift, stress_shift, reliability, explainability, benchmark, ablation, export_artifacts, seed_stability, then for UFU: build_ufu_table, inspect_ufu_payload, cross_dataset, cross_dataset_seeds, conformal, plot_cross_dataset; synthetic encodings: encoding_robustness (after export_artifacts); sessions: build_ufu_events, session_detector; encoding-robust detectors: robust_validation (writes the LOCKED selection, see section 17), then robust_final; host audit: inspect_hosts; alert layer: build_events_table, `python -m src.response.aggregation`, `python -m src.response.planner`, plot_alerts. Then `python -m streamlit run dashboard/app.py`. Requires raw PCAPs in `data/raw/CIC-Bell-DNS-EXF-2021/PCAP/` (layout in `docs/dataset_cic_bell_dns_exf_2021.md`) and the UFU Do53 captures in `data/raw/UFU-EXF/Do53/` (see `docs/dataset_ufu_do53_exf.md`). `python -m pytest -q` -> 117 passed in the working copy (2026-12-18, commit f2fb2b8); 71 passed in a fresh clone with only requirements.txt installed (2026-12-18, commit 1bce9eb).

## 10. Open tasks (priority order)
1. Presentation slides. The outline with numbers and sources is in `docs/PRESENTATION_OUTLINE.md`. The user has NOT yet chosen format (pptx or interactive deck) or language; do not build a pptx until asked.
1b. Alert layer on harder data: several clients behind one resolver, a detector trained on captures kept out of the evaluation, explicit handling of internationalised (punycode) names.
2. Systematic literature review: IEEE Xplore, ACM DL, Scopus with hit counts; the two blocked papers (see docs/literature_review.md).
3. Stronger evaluation: several tools with data-carrying tunnels (github.com/ggyggy666/DNS-Tunnel-Datasets), leave-one-tool-out.
4. Optional: REVIEW rate as drift alarm; conformal variants for shift (weighted/adaptive); per-domain aggregation; Isolation Forest.
5. Waiting for the user: datasets for leave-one-tool-out. Korving-F is done (MIT licence confirmed; blind test run, section 20). GraphTunnel: no licence; evaluation only, never redistributed; a permission email was drafted for the user (not sent). Belgrade and Bubnov file contents are behind a Cloudflare browser check; do not try to bypass it. See `docs/dataset_candidates.md`, section "Read-only checks".

## 11. Things not to do
- Do not use `art_*` columns, timestamps, source_file or visible length as model features.
- Do not present synthetic-stress results as real-traffic results.
- Do not fit calibrators or choose thresholds on the test split.
- Do not claim the project is the first to combine calibration, selective classification and SHAP.
- Do not commit raw data, parquet or model files.
- Do not call the UFU traffic "exfiltrated data": its dnscat2 packets are empty.
- Do not quote single-seed cross-dataset numbers for the tree models (XGBoost recall ranges from 0.60 to 0.83). Use the five-seed means.
- Do not add code that executes commands or touches the network to `src/response` (tests/test_response_guard.py fails). Recommendations stay text; automatic blocking is out of scope.
- Do not present the alert-layer numbers as a benchmark: one client, and the destination separates the classes.
- Do not rerun robust_validation and commit a new robust_selection.json now that UFU has been scored: the selection was locked in 3a33827 before the first UFU score. Any new selection must be locked against a new, unseen test set.
- Do not use longest_label (= art_longest_label) in a chosen model; it failed the shortcut check and is ablation only.
- Do not rerun the Korving-F scoring with changed models and call it blind: it was scored once (cd9e153). A fix for short polling names needs a new unseen dataset.
- Do not compare the iodine cells raw/base32/base64/base128 as query-name encodings: the option `-O` sets the answer encoding.
- Do not call the robust UFU result blind: hex was chosen as a training encoding while it was known that dnscat2 uses hex.

## 12. Session of 2026-12-17
- The README was redesigned on GitHub by the user (`2fd3590`); the local handoff commit was rebased on top of it. Keep that design.
- New scripts: `seed_stability`, `build_ufu_table`, `inspect_ufu_payload`, `cross_dataset`, `cross_dataset_seeds`, `plot_cross_dataset`. Figures are now versioned in `docs/figures/`.
- Cross-dataset (CIC -> UFU-Do53-EXF, dnscat2), five seeds, threshold 0.5: recall LogReg 0.9995, RF 0.708 +/- 0.031, XGB 0.715 +/- 0.100; without the "dnscat." text 0.982 / 0.030 / 0.114; FPR 0.017 / 0.027 / 0.039. H1 is now supported by real traffic.
- REVIEW (policy B, uncalibrated) on UFU: missed 0.0004 / 0 / 0.040; tunnel queries to REVIEW 0.0001 / 0.960 / 0.905; benign to REVIEW 0.001 / 0.195 / 0.363.
- Calibration: fitting on shift-aware validation data fixes isotonic under synthetic stress, but does not transfer to UFU (XGB Brier 0.086 -> 0.324, FPR 0.52).
- Uncalibrated XGBoost never reaches the 0.5% target on validation (0 of 5 seeds); tau 0.999 is the fallback of `select_threshold`.
- UFU audit: 3,446,975 dnscat2 queries and 3,446,973 answers, all 17 bytes = zero data.
- Correction: visible names in CIC are 41 characters, not 53 (the old number counted our own "<truncated>" marker).
- Literature: docs/literature_review.md. Prior art to credit: Mahdavifar's "suspicious" class, CONFIDERAI (conformal + rules on DNS tunnelling), GraphTunnel (CNN 99.71% -> 57.14% F1 on unseen data).
- Memory: the UFU experiments need several GB of free RAM (16 GB machine); close other programs first.

## 13. Phase 2 host audit and commits of 2026-12-18
- `src/data/inspect_hosts.py` (read-only) counts UDP/53 queries by source, destination and rule label over the 18 distinct CIC PCAPs. Output: `results/tables/phase2_hosts.csv`, `phase2_hosts_report.txt`.
- Result: ONE client, 192.168.20.38, sends all 425,141 queries. All 251,568 label-1 queries go to 192.168.20.72 and all 173,573 label-0 queries go to 8.8.8.8. Attack PCAPs also contain a few label-0 queries to 8.8.8.8 (0 to 235 per file); benign PCAPs contain no label-1 query.
- Consequence: the destination address alone separates the classes in this testbed. Never use an IP as a model feature. Any grouping by (src_ip, dst_ip) is a demonstration of an alert layer, not a benchmark, and the docs must say so.
- The pending work of sessions 2026-12-17 was committed and pushed as: c5c2a5e (seed stability), 09c7ad9 (UFU table and payload audit), 26ae16c (cross-dataset), 8b692f1 (host audit), 3025534 (dashboard tab), 91a6fc6 (docs and figures), then this handoff update.
- Commit rules from the user: explicit paths only (never `git add .` or `-A`); run `python -m pytest -q` and `git ls-files | Select-String -Pattern 'data/raw|\.parquet|\.joblib|\.env$|\.venv'` before each commit; push after each commit; never force-push. The leak check always prints `data/raw/.gitkeep` and `data/raw/README.md`: these two placeholders hold no data and have been tracked since the first commit (661e2e2). Every other match is a real problem.

## 14. Alert layer and dry-run response (2026-12-18)
- Step log with commit hashes: `docs/CHANGELOG_AGENT.md`. Report section 5.8.
- `build_events_table`: 425,141 events, 251,568 rule matches, identical to dns_queries row by row (`events_table_report.txt`).
- `src/response/aggregation.py`: Logistic Regression + sigmoid (Brier difference with uncalibrated only 1.44e-06), policy-B tau 0.51. Validation sessions: light-day attacks + `benign` + `benign_1`; test: heavy-day attacks + `benign_heavy_1/2/3` + `benign_2`. Grid chosen W = 10 s, N = 5, p = 0.9 for both groupings. Test: 6/6 sessions detected, mean delay 6.6 s (max 9.3 s), 0 false-alert windows in 18.4 (src_dst) and 17.2 (src_only) benign hours (`alerts_summary.csv`).
- Thin margin: a benign punycode burst (`xn--...` names) in `benign_heavy_1` reached 11 MALICIOUS of 14 events (share 0.79); only p = 0.9 kept it quiet. The same names appear in validation (14 of 18, share 0.78).
- Leakage: 60% of event names are in the training split (the detector was trained on a random split of unique names from all captures). Unseen-only windows: mean delay 11.2 s, 94% of attack windows alerted; seen-only windows: 1 false alert.
- Window timeline: `data/processed/alerts_windows.parquet` (git-ignored; the CSV was 7.6 MB). The dashboard page shows a rebuild hint when it is missing.
- `src/response/planner.py`: 24 recommendations (one incident per attack session and grouping), all to 192.168.20.72; example netsh/iptables rules as text, marked NOT EXECUTED. `tests/test_response_guard.py` forbids command/network code in `src/response`.
- Figure `docs/figures/alerts_timeline.png` (`python -m src.experiments.plot_alerts`).
- The machine had only about 2 GB of free RAM at one point; the dashboard tests then took 774 s instead of about 12 s.

## 15. Conformal policy C and synthetic encodings (2026-12-18)
- `src/reliability/conformal.py`: split conformal (LAC score 1 - p(true class)), optional Mondrian (one q per class). Set {1} -> MALICIOUS, {0} -> BENIGN, empty or both -> REVIEW. In the binary case it equals a threshold 1 - q. 11 tests in `tests/test_conformal.py`.
- `src/experiments/conformal.py`: policies A, B, C (alpha 0.005), C_mondrian, C with alpha 0.01 and 0.05, uncalibrated, fitted on CIC validation; tested on all synthetic scenarios and on UFU (with and without "dnscat."), 5 seeds. Tables `conformal_runs.csv`, `conformal_summary.csv`, `conformal_report.txt`. Report section 5.5 (policy C).
- Result: clean CIC test set coverage 0.9950 to 0.9955 (guarantee holds); all clean REVIEW comes from empty sets (about alpha of traffic). Under shift the guarantee fails: set coverage 0.37 to 0.56 on UFU. On UFU without "dnscat.", LogReg C misses 0.0001 of tunnel names (B 0.017) but sends 0.607 of benign names to REVIEW (B 0.001).
- CONFIDERAI is cited with the differences in `docs/literature_review.md` section 4b. Do not present policy C as a new method.
- `src/experiments/encoding_robustness.py`: SYNTHETIC names generated in memory (no traffic) with base64url, base32, hex and dictionary words, cut to 41 chars, scored by the frozen `models/dexai_artifacts.joblib`. Dictionary words without a number: recall LogReg 0.025, RF and XGB 0.000. Hex: trees 0.11 to 0.17. Report section 5.9. Always label these results SYNTHETIC.
- The conformal run needs the UFU parquet and several GB of free RAM; it ran with about 1.6 GB free and finished, but slowly.
## 16. Session-level detector (2026-12-18)
- User decisions: group by (capture, source, time window) only; no registered domain and no tldextract; headline features without length and numeric-first share (full set = ablation); UFU events rebuilt from PCAPs; CIC split by capture file; 5 seeds; SYNTHETIC dictionary-word sessions injected offline.
- `src/data/build_ufu_events.py` -> `data/processed/ufu_events/<capture>.parquet` (git-ignored), streamed in chunks of 500,000 rows, stops if a capture's query count differs from `ufu_query_table_summary.csv`. 21,694,467 events, label 1 (dnscat2 query in an exfiltration capture) 3,447,029. File08: one tunnel client (10.0.30.164) polling about 1 query/s for 39 days; 559 other sources send 6,638 background queries.
- `src/sessions/features.py` (features, windows, capture split), `src/experiments/session_detector.py`. `--cic-only` skips UFU for a quick check (outputs tagged `_cic_only`, not versioned).
- Result (60 s, `session_detection_summary.csv`): CIC test perfect for all. UFU 41 chars: per-query share LogReg recall 1.000 / FPR 0.006; session LogReg 0.999 / 0.604; session trees recall 0. SYNTHETIC words same timing: session LogReg 0.999, per-query 0; one query in ten: 0 for all. Report section 5.10.
- Needs several GB of free RAM for the UFU part (it ran with about 2 to 3 GB free).
## 17. Encoding-robust detectors, locked selection and final test (2026-12-18)
- `src/robust/`, `src/experiments/robust_validation.py` (bd05936): leave-one-encoding-out on CIC + SYNTHETIC hex/base32 names, 5 seeds; a test checks that it never reads UFU. Selection written to `results/tables/robust_selection.json` and committed in 3a33827 (05:43) BEFORE any UFU score. `robust_final.py` committed alone in 5305a32 before its first successful run.
- The first final run crashed (Windows access violation inside pandas `drop_duplicates` while loading UFU, about 2.4 GB free). Fix: `load_ufu_lowmem` in `cross_dataset.py` gives the same rows as `load_ufu` (dedup in Arrow, seeded sample by position; test in `tests/test_cross_dataset.py`), peak about 1.9 GB. `load_ufu` itself is unchanged. Run of 5a269c2: about 11 minutes, about 1.3 GB RSS.
- Selected: LogReg C 0.1 + aug; RF depth 10 + aug + bigram; XGBoost depth 3, 100 trees + aug + bigram (monotone variant equal on every test).
- Results (`robust_final_report.txt`, report section 5.11): UFU without "dnscat." recall RF 0.030 -> 1.000, XGB 0.114 -> 1.000, FPR 0.027/0.039 -> 0.001; LogReg FPR 0.017 -> 0.037. SYNTHETIC dictionary words with a chunk number: RF 0.945 -> 0.021, XGB 0.990 -> 0.039 (new weakness). Current-model rows reproduce cross_dataset_seeds exactly.
- Caveat to keep in every summary: hex was chosen knowing dnscat2 is hex, so UFU is not a blind test.

## 18. Relative session baselines (2026-12-18)
- 96d5112 (code), f2fb2b8 (results). (a) `relative_own`: z-scores of rate and distinct names against the source's previous 30 windows + entropy features. (b) peers: leave-one-out z against other sources in the same capture and window (>= 3 others), untrained at z >= 2.
- (a) attack z-scores are about 0 (the baseline is the attack itself). UFU 60 s LogReg recall 0.578, seeds 0.001 to 0.995, FPR 0.0009; 0 without "dnscat.". SYNTHETIC words: 0.051 (same timing), 0.177 (one in ten).
- (b) not evaluable: UFU never has 4 sources in one minute; 0 sessions scored at 10 and 60 s, 33 at 300 s.
- The session run kept memory down by storing only the needed columns of UFU session tables (`slim`) and was run with `LOKY_MAX_CPU_COUNT=4`; it finished in about 13 minutes with about 5 GB free at the start.

## 19. Consolidation (2026-12-18)
- No model tuned or re-selected. Dashboard pages for the robust selection, encoding table, policy C and sessions (671a55b); figure `docs/figures/robust_tradeoff.png` from `plot_robust_tradeoff`; one-page `docs/FINDINGS.md`; `docs/blind_test_protocol.md` for Korving-F (not downloaded).

## 20. Korving-F blind test (2026-12-18)
- Order kept: scripts 1281136, CIC gate (45 of 45 rows identical), download pinned to 9b47c3f (272 files match their git blob ids), count check, one scoring run, raw results cd9e153, then interpretation (report section 5.12).
- Recall, 41-character view: iodine about 0.21 for every model; dns2tcp 0.008 to 0.044; dnscat2 (not blind) 1.000 for the selected models, 0.846 / 0.783 for current RF / XGBoost.
- Cause (post hoc, from counts, no rescoring): short polling names (79% of iodine, 99% of dns2tcp names) are missed; recall equals the share of long names.
- Read the blind_korving CSVs with `keep_default_na=False`: the iodine record type `null` is otherwise parsed as missing.
- Data: `data/raw/korving_f/` and `data/processed/korving_names.parquet`, both git-ignored.

## 21. Two-layer detector (2026-12-18)
- Plan `docs/two_layer_plan.md` (d38a9ae), code 56bc211 and 6a93db1, locked selection 483c897, single outer run fd2c7ec, interpretation in report section 5.13. The outer script refuses to run again while its output files exist.
- Pipeline: `build_tunnel_events` (isolated) -> `build_tunnel_windows` -> `two_layer_select` -> commit -> `two_layer_outer` -> commit -> `two_layer_summary`; `two_layer_final` writes the validation reference of the final detector (all four tools).
- Result, suffix grouping: target met for all four tools; source-only: missed for iodine (CIC 1.32%) and dns2tcp (UFU 1.81%). Always report next to it that volume alone (`no_layer_a`) does as well at full speed.
- Korving-F scenario ids are not unique (four dnscat2 ids in both groups): use `<group>/<id>`.

## 22. Bubnov v2 blind test (2026-12-18)
- Order kept: freeze a5da784, download with published hashes, layout stop, amendment B1 52ca2de, one scoring run, raw results 48f254d, interpretation in report section 5.14.
- Layer A: dnscapy 0.978, tuns 0.567 (expectation of 0.90 missed), FPR 0.031 on non-empty regular names. Cause: short numbered polls such as `r45773.tunnel`.
- Bubnov v2 is now seen. Any change made because of it needs another unseen dataset. The tunnel layer (Layer B) has never had a blind test; it needs captures with time and client, and benign traffic from a real network.

## 23. Tu et al. blind test, both layers (2026-12-18)
- Order kept: protocol and scripts 3fc3016, summary rules 3c5ad1e, download (65 captures match their blob ids), builder stop, amendment C1 (TCP) 1e605a5, one scoring run, raw results 282d99e, interpretation in report section 5.15.
- Result, suffix grouping: 10 of 11 blind tunnels, 50 of 50 seen tunnels, campus FPR 11.4% (daily 9.5%, ALEXA 52.5%). Target not met. Volume only: 11 of 11 at 2.0%. Count rule: 11 of 11 at 0%.
- Cause: Layer A flags long machine-generated host names (89.7% of those with 30 or more characters) and none of the plain-number names of `dnsshell_txt_down`.
- Always quote this result next to the leave-one-tool-out FPR of section 5.13.
- Permission: no licence file; email sent 2026-12-18, no reply yet. Data in `data/raw/tu/` and `data/processed/tu_events/`, git-ignored, never redistributed. If the authors refuse, stop using it and update `docs/dataset_tu.md`.
- These captures are now seen. A fix (more varied benign names, thresholds set on more networks) needs a plan first and another unseen network to test it. The enterprise benign and 150-command sets would have to come from the authors.

## 24. Detector v3 (2026-12-18)
- Plan `docs/v3_plan.md` (a542daf), code 13f8414 and ce5338c, locked selection c37c7c9, single outer run 0d75c1f, interpretation in report section 5.16. The outer script refuses to run again while its output files exist.
- Pipeline: `stream_domainradar cesnet|umbrella` (isolated, resumable, raw parts deleted) -> `build_v3_tables` -> `v3_select` -> commit -> `v3_outer` -> commit -> `v3_summary` -> `v3_final`. Selection and outer test take about 17 minutes each, peak 4.6 GB at loading; finished blocks are kept in `data/processed/v3/inner` and `outer`.
- Result, AND rule, suffix grouping: 5 of 8 tools meet the target, 23 of 24 folds under 2% FPR, Tu campus 0.69% on average. All 42 missed tunnels are in the folds without CIC.
- The choice of AND is fixed and is not changed after this result.
- The Tu captures are used in training: if the authors refuse, retrain without them and report only the folds that hold out Tu (`docs/v3_plan.md`, section 9).
- Blind test on DNSTunnel2026: see section 25.

## 25. DNSTunnel2026 and project freeze (2026-12-19)
- **The project is frozen by the user: no more model changes** (no refit, tuning or re-selection).
- The user approved the download. Size and MD5 match, then the reader stopped: the file has `fqdn_id` and `domain_id` (masked numbers), no names. Stop recorded in 5fcbe2d, protocol section 8. No score exists; do not describe v3 as blind-tested.
- The raw file was deleted on 2026-12-19 at the user's request. The other two files of the record were not downloaded.
- Decided by the user: the project stays frozen, with no volume-only test on the masked ids.
- Final tables: `src/experiments/final_summary.py` -> `final_blind_tests.csv`, `final_v3_tools.csv`; shown in README, FINDINGS, report section 5.18 and the dashboard page "Final results".

## 26. Detector v4, long-window layer (2026-12-19)
- The user unfroze the project for v4 only. **v3 files and models are unchanged, and v3 remains the final detector.**
- Plan `docs/v4_plan.md` (a88f8cf), code 3cddda1, locked selection 3ad09a3, single outer run d11142a, interpretation in report section 5.19. The outer script refuses to run again while its output files exist.
- Pipeline: `build_v4_tables units` (4 min) -> `names` -> `v4_select` (4 min) -> commit -> `v4_outer` (17 min, one checkpoint per seed; give a time limit in seconds to stop between seeds, exit code 3) -> commit -> `v4_summary`.
- **Result: both targets missed, v4 not adopted.** Slow word tunnels (SYNTHETIC, 24 h): UFU 49% and Tu 10% at 1 per minute, 0% at 1 per 10 minutes. False positives 9 to 48% in the folds without CIC.
- The count of distinct subdomains in 24 h beats v4 on slow tunnels but has 10.6% false positives on Tu. Do not add it to v3 on the strength of this test: the result has been seen. That needs a new plan and unseen data.
- Lesson: the inner selection scored only tunnels alerted, so it could not show that thresholds do not transfer. A future selection should also measure false positives on a third network.
- False positives are counted per source, domain and active hour; never compare them with the window rates of v3.
- Nothing was downloaded for a blind test. Candidates are in `docs/dataset_candidates.md`. A licence request to the Domainator authors is drafted and was given to the user; it has not been sent.

## 27. Detector v5 and the GraphTunnel blind test (2026-12-19)
- User rule since 2026-12-19: **no emails, ever, not even drafts.** Public data are downloaded directly, cited and never redistributed. This replaces the licence request mentioned in section 26.
- v5 plan `docs/v5_plan.md` (7ccc6c8), code 138345a, locked selection f66fb90, raw outer test 7be9c04. Blind protocol and code 9d416b4, raw blind results 4054979. Interpretation: report sections 5.20 and 5.21.
- **v5 is one rule, not a model:** names queried only once in 24 h per source and registered domain, alert at max(20, 99.5th percentile of the first hours of the network).
- **Blind result: v5 missed (1.11% false positives, limit 1%; all tunnels alerted). v3 passed (23 of 24 tunnels, 0.38%, limit 2%).** Do not round v5 to a pass, and do not tune its floor, percentile or baseline on GraphTunnel.
- On that test two fixed limits did better than v5. They were comparisons; adopting one now would be a choice made on the blind test.
- GraphTunnel is now seen. Still unseen: Domainator (attacks only). A fair next test needs benign traffic of real users.
- The false-positive unit of v5 is one source, domain and hour; that of v3 is a 60-second window.
- Pipeline: `build_v5_tables` (2 min) -> `v5_select [seconds]` (8 min, resumable) -> commit -> `v5_outer` (1 min) -> commit -> `v5_summary` -> `src.v5.final` -> `download_graphtunnel` -> `build_graphtunnel_events` -> `blind_graphtunnel v5`, then `v3` -> commit -> `blind_graphtunnel_summary`. Scoring scripts refuse to run twice.

## 28. Final false-positive test on the owner's own traffic (prepared 2026-12-19)
- **v3 and v5 are frozen by the user: no changes after GraphTunnel, and none after this test.**
- Protocol `docs/blind_test_protocol_own.md`, committed before any capture. Targets: v3 under 2% of windows, v5 under 1% of units. Every alert is a false positive and is never relabelled.
- The owner records with `scripts/own_capture.ps1` (administrator window; `start`, `stop`, `status`, `test`). Log: `data/raw/own_capture/queries.csv`, time and name only, git-ignored, never redistributed. **Do not open it, print names from it, or publish a domain.**
- When `status` says there is enough: `python -I scripts/run_isolated.py src.experiments.blind_own` (once), commit `blind_own_{v3,v5,counts}.csv`, then `python -m src.experiments.blind_own_summary`, then report section 5.22.
- The pktmon part needs administrator rights and was not run by the agent. The script checks itself with one test query before it logs anything.

## 29. Detector v6 (2026-12-19), waiting for the capture
- Plan `docs/v6_plan.md`; selection, outer test and capacity search each run once, raw results committed. Final rule: `rare_5`, 4 of 6 h (`results/tables/v6_final_reference.json`). Development only; details in report section 5.22.
- The capacity metric `info` failed the shortcut check fixed in the plan (rho 0.705 on UFU, limit 0.70). It is a comparison in the final test, never the decision.
- **Section 28 changes as follows:** the protocol was amended before any capture. The same scoring command now scores v3, v5 and v6 and injects the SYNTHETIC tunnels (seed 20261219). Raw tables to commit: `blind_own_{v3,v5,v6,tunnels,counts}.csv`. Then `python -m src.experiments.blind_own_summary`, then report section 5.23.
- v3, v5 and v6 are frozen. Never refit, tune or re-select after the result.

## 30. Dashboard, Live Monitor and host attribution (2026-12-19, while the own-traffic capture runs)
- **No model file, protocol or capture script was changed.** v3, v5 and v6 stay frozen. `data/raw/own_capture/` was not opened.
- Dashboard: `dashboard/app.py` (menu), `ui.py` (look), `home.py`, `monitor.py`, `study.py`. Seven pages. `.streamlit/config.toml`: this computer only, no usage statistics.
- `src/live/engine.py` gives BENIGN, MALICIOUS or REVIEW from the frozen v3 (3 of 5 seeds alert; 1 or 2 are REVIEW) and v6 (persistent; over the limit but not yet persistent is REVIEW). This vote is for display only: the protocols score v3 as the mean of the seeds. "Confidence" is a rule margin, not a probability. A checked copy of both detectors is in `data/processed/live/detectors.joblib` (git-ignored); it is rebuilt when a frozen file differs.
- `scripts/live_capture.ps1`: **do not start it before the owner says that the own capture has ended.** It needs `-OwnCaptureStopped` and takes the same lock as `own_capture.ps1`, because pktmon is shared by the whole PC. It has only been parsed, never run. The log rotates in `data/live/<label>/` (git-ignored; time and name only).
- `src/live/watch.py` scores a log in the background. The first 24 recorded hours are the baseline of v6.
- Host attribution: `src/response/attribution.py`, demonstration `python -m src.experiments.attribution_demo`. On development data, 5 of 6 placed tunnels were traced to the right host (the sixth, 16 fixed names, is a known miss), and 5 hosts without a placed tunnel were named too. This is a demonstration, not a test.
- The own-traffic protocol advises against project work during the capture. The owner asked for this work. It ran offline, except for the push; the browser used to check the pages could not look up names. Any DNS names it caused stay in the capture and count as ordinary traffic.

## 31. Animated background of the dashboard (2026-12-19)
- `dashboard/background.py` chooses the state, `dashboard/assets/network_bg.js` draws it. The script is mounted with Streamlit components v2, because `components.html` is deprecated. One canvas, fixed behind the app, takes no clicks.
- State: any MALICIOUS gives UNDER ATTACK, otherwise any REVIEW gives REVIEW NEEDED, otherwise SAFE. Without any decision the badge says NO DECISIONS YET, because no data is not the same as safe. The state covers all decisions of the chosen traffic; for a live log these are the last 72 hours.
- The default traffic is the recorded demonstration, which contains tunnels, so the dashboard opens with UNDER ATTACK and the note "recorded traffic, not live".
- REVIEW never shows data on the link to the attacker. No state shows a block. Coded names in the scene are made up (`.test`).
- The requested reference file `dashboard/assets/network_bg_reference.html` was not found, so the scene was made from the written description.
- Checked in headless Edge: seven pages in three states, gradual change, 30 frames a second, no frame in a hidden tab, one still picture with reduced motion. After a change to the script, restart the dashboard.
- Bug fixed the same day: a dashboard started before this change kept the old `dashboard.monitor` in memory and showed `AttributeError: ... has no attribute 'latest'`. The lookup now falls back to NO DECISIONS YET and writes the reason to the console. After a code change, restart the dashboard.

## 32. Dashboard polish (2026-12-19)
- Look: nearly black and neutral (`BASE` to `#0a0d14`). Colour comes from the scene, the state (`--dx-accent`: cyan, red, amber) and the data. Chart colours: cyan, orange, violet, checked for colour-blind readers.
- Scene: at the owner's request the layout of commit 19b11ec was restored the same day (the version with all nodes in the margins is in 35403e0). Only its colours are new. The smoked cards (80% dark, 6 px blur) dim the scene more than the cards of 19b11ec did. Moving names and wires can pass behind text that has no card.
- The state badge is a part of the page, above the title (`background.place`, `ui.state_badge`).
- With DEMO Off the state was checked through the real upload control and the real frozen detectors: recorded demonstration UNDER ATTACK, ordinary CSV SAFE, REVIEW-only CSV REVIEW. Both CSV files are SYNTHETIC and made by `tests/test_background.py`. These tests are skipped where the frozen detectors are not stored.
