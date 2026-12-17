# DEXAI: handoff document for the next agent

Read this file first. It summarises everything done from project creation to the latest commit (`c17887f`), the decisions behind it, the numbers, the traps, and what remains. Source of truth for the research design: the v2.0 specification (not in the repo). Source of truth for results: `results/tables/*` and `docs/DEXAI_report.md`.

## 1. Project and user context
- Project: DEXAI, "Confidence-Aware and Explainable AI for Reliable DNS Data Exfiltration Detection Under Traffic Distribution Shifts". Research prototype, defensive security only.
- User: Windows 10/11, PowerShell, VS Code, Git. Project root: `D:\projects\algerian president award\DEXAI` (path contains spaces; always quote paths).
- Python 3.13.18 (Astral/uv build) in `.venv`. Python 3.14 is installed but NOT used (dependency wheels risk). Activate with `.\.venv\Scripts\Activate.ps1`.
- Remote: https://github.com/simou-blh/dexai.git (branch `main`). A GitHub-created LICENSE was merged in.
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
## 3. Environment and repo layout
Installed (see `requirements.txt`, exact versions in `requirements.lock.txt`): pandas 3.1, numpy 2.5, scikit-learn 1.10, xgboost 3.4, shap 0.54, streamlit 1.68, plotly, matplotlib, pyarrow, joblib, pyyaml, psutil, pytest, jupyter, dpkt 1.9.8 (added for PCAP parsing). seaborn left out.
sklearn 1.10 prints a FutureWarning about `C` in LogisticRegression; experiment scripts silence it.

config.yaml central config (seed 42, paths, label fields now filled, thresholds grid)
src/data/ inspect_raw, inspect_quality, inspect_overlap, inspect_domains,
                       inspect_pcap, inspect_pcap_failures, inspect_exfil_rule (read-only audits)
                       build_query_table.py -> data/processed/dns_queries.parquet
                       build_features.py -> data/processed/dns_features.parquet
src/models/ logistic_regression.py, random_forest.py, xgboost_model.py (builders)
src/reliability/ calibration.py (Calibrator: none/sigmoid/isotonic), selective_classification.py
src/evaluation/ detection_metrics, calibration_metrics (Brier, ECE), selective_metrics, performance_metrics
src/explainability/ shap_analysis.py
src/experiments/ baseline, distribution_shift, stress_shift, reliability, explainability,
                       benchmark, ablation, export_artifacts
dashboard/app.py Streamlit, 6 pages
tests/ 42 tests (environment, reliability, explainability, performance)
docs/ DEXAI_report.md, dataset_cic_bell_dns_exf_2021.md, literature_review_plan.md, HANDOFF.md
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
- PCAP finding: every capture has snaplen 96, so DNS payloads are cut (visible qname 53 chars); dpkt's full parser raises NeedData and the authors' extractor evidently dropped those packets. A manual question-section decoder recovers them.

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
- Features come from the query name in PCAPs, not the 30 CSV features; labels from a packet rule, not folders/time windows. Stateful features dropped (need DNSDB). Cross-dataset (BCCC-CIC-Bell-DNS-2024, UFU Do53/DoH) NOT done. Isolation Forest NOT done. Synthetic stress and ablation added. Notebooks folder is empty (all work is scripts).

## 9. Reproduce
Order (project root, venv active): build_query_table, build_features, baseline, distribution_shift, stress_shift, reliability, explainability, benchmark, ablation, export_artifacts, then `python -m streamlit run dashboard/app.py`. Requires raw PCAPs in `data/raw/CIC-Bell-DNS-EXF-2021/PCAP/` (layout in `docs/dataset_cic_bell_dns_exf_2021.md`). `python -m pytest -q` -> 42 passed (verified in a fresh clone).

## 10. Open tasks (priority order)
1. Presentation (about 10 slides). Outline: title; problem; CSV audit; PCAP label rebuild; method; natural shifts (easy task); synthetic stress; calibration and abstention; SHAP and cost; limitations and next steps. The user has NOT yet chosen format (pptx vs interactive deck), language (EN/FR/Arabic) or whether to include figures. Ask. Use the `pptx` skill if making .pptx.
2. Literature review: `docs/literature_review_plan.md` has the decision rule and an empty table. Do NOT fill from memory; the user must supply paper abstracts/methods, or you must fetch the real papers. Then rewrite section 2 of the report.
3. Copy figures from `results/figures/` (reliability_diagrams.png, risk_coverage.png, shap_global.png, shap_stability.png, shap_local.png) to a versioned folder (for example `docs/figures/`) and reference them in the report, because `results/figures` is git-ignored.
4. Update README "Status" and `docs/DEXAI_report.md` when the above is done; proofreading pass.
5. Optional: multiple split seeds with confidence intervals; calibration fitted on shift-aware validation data; cross-dataset evaluation; Isolation Forest; second feature set without `unique_char_ratio` chosen on validation data (not test); explain the 2-row benign gap and the repeated chunk indices in light attack PCAPs.

## 11. Things not to do
- Do not use `art_*` columns, timestamps, source_file or visible length as model features.
- Do not present synthetic-stress results as real-traffic results.
- Do not fit calibrators or choose thresholds on the test split.
- Do not claim the project is the first to combine calibration, selective classification and SHAP.
- Do not commit raw data, parquet or model files.