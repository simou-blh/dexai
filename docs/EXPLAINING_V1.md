# DEXAI explained (version 1)

This guide explains the whole DEXAI project from scratch: what DNS exfiltration is, how it can be detected, what this project built, every step taken and why, what each piece of code does, how to use it, and what the results really mean. It is written to be read from top to bottom by someone who wants to understand the project, not only run it.

Every number in this guide comes from a file in `results/tables/` or from the project report; the file is named next to the number. Where something is uncertain or limited, this guide says so.

Contents

1. DNS in two minutes
2. How DNS exfiltration works
3. How DNS exfiltration can be detected
4. What DEXAI is trying to answer
5. The story of the project, step by step
6. How the model works: the journey of one query
7. Calibration, REVIEW and SHAP, in plain words
8. How the settings were chosen (and why "optimal" needs care)
9. The results, in one place
10. What every part of the code does
11. How to use the project
12. The rules the project follows
13. Limits: what DEXAI does not show
14. Glossary

---

## 1. DNS in two minutes

Computers find each other with numbers (IP addresses such as `142.250.74.14`), but people use names (`www.google.com`). DNS, the Domain Name System, is the phone book that turns names into numbers.

When your browser opens `www.google.com`, your computer sends a small **DNS query** ("what is the address of www.google.com?") to a **resolver** (for example Google's public resolver `8.8.8.8`). The resolver asks other DNS servers on your behalf and returns the answer.

Two facts matter for security:

- **DNS is almost always allowed.** Without it nothing on the internet works, so firewalls let it through.
- **The resolver forwards questions about any domain to whoever owns that domain.** If someone owns `attacker.com`, every question about `anything.attacker.com` eventually reaches the attacker's own DNS server.

## 2. How DNS exfiltration works

"Exfiltration" means taking data out of a network without permission. DNS exfiltration hides the data inside query names:

1. Malware on an infected computer reads a file, for example `secret.txt`.
2. It encodes the bytes as text that is allowed in a DNS name, for example with base64 or hexadecimal.
3. It cuts that text into small pieces, because one DNS label can hold at most 63 characters.
4. It sends one query per piece, such as `12.qmfzzty0ihrlc3qgzgf0ysbmb3i.attacker.com`, where `12` is the piece number.
5. The attacker's DNS server receives every query, puts the pieces back in order and decodes the file.

Nothing looks like a normal file transfer: there are only many DNS questions. Tools that do this include **DNSExfiltrator** (used to make the main dataset of this project) and **dnscat2** (used to make the second dataset).

A related idea is a **DNS tunnel**: a two-way channel inside DNS queries and answers. dnscat2 builds such a tunnel. It can carry data, but it can also sit idle and only send "keep-alive" messages.

## 3. How DNS exfiltration can be detected

There are three broad ways:

- **Rules and signatures.** Look for a known domain (`cicresearch.ca`) or a known pattern (`dnscat.` at the start). Exact and cheap, but useless against a new domain or a new tool.
- **Statistics of one query name.** Names that carry encoded data look random: many different characters, many digits, few vowels. Normal names (`mail.yahoo.com`) look like words. A machine-learning model can learn this difference from examples. **This is what DEXAI does.**
- **Behaviour over time.** One computer sending thousands of queries to the same unusual domain within minutes is suspicious even if each name looks innocent. DEXAI adds a small layer of this kind at the end (section 5, phase 7).

The project computes six numbers for every name. Here they are for three names, computed with the project's own function `lexical()` in `src/data/build_features.py` (dots removed, lowercase):

| Name | Entropy | Digit ratio | Unique-char ratio | Vowel ratio | Longest digit run |
|---|---|---|---|---|---|
| `www.google.com` | 2.626 | 0.0 | 0.583 | 0.333 | 0 |
| `mail.yahoo.com` | 2.855 | 0.0 | 0.667 | 0.5 | 0 |
| `12.qmfzzty0ihrlc3qgzgf0ysbmb3i` (made-up exfiltration-like name) | 4.073 | 0.207 | 0.621 | 0.087 | 2 |

**Entropy** measures how unpredictable the characters are (higher = more random). The encoded name has much higher entropy and far fewer vowels. The sixth feature, the special-character ratio, is 0 for all three.

## 4. What DEXAI is trying to answer

Many published detectors report accuracy close to 100% on public datasets. DEXAI asks a different question:

> When the traffic changes (another tool, another day, another kind of file), can we still trust the detector's decisions, and does the detector know when it is unsure?

To answer it, DEXAI combines four things:

1. **A detector**: a machine-learning model that gives each query a probability of being exfiltration.
2. **Calibration**: making that probability honest, so "90% sure" is right about 90% of the time.
3. **Selective classification**: three answers instead of two. BENIGN, MALICIOUS, or **REVIEW** ("I'm not sure, a human should look").
4. **Explanations (SHAP)**: which features pushed a decision.

Five hypotheses were tested (H1 to H5): performance can drop under change (H1), calibration improves probabilities (H2), abstaining reduces accepted errors (H3), some features stay informative (H4), and the cost is acceptable (H5). Section 9 gives the verdicts.

DEXAI does not claim to be the first to use any of these ideas. A "suspicious" class, conformal prediction for DNS tunnelling (CONFIDERAI), SHAP on this dataset and cross-dataset failure (GraphTunnel) all exist already (`docs/literature_review.md`).

## 5. The story of the project, step by step

This is everything that was done, in order. Commit hashes are given so each step can be found in the Git history (`git show <hash>`).

### Phase 0: setting up (commit `661e2e2`)
- Created the folder structure, a Python 3.13 virtual environment, `config.yaml` (all paths and parameters, random seed 42), `requirements.txt` and the first tests.

### Phase 1: checking the data before trusting it
The main dataset is **CIC-Bell-DNS-EXF-2021** from the Canadian Institute for Cybersecurity. It contains packet captures (PCAP files) of normal traffic and of exfiltration with DNSExfiltrator towards the domain `cicresearch.ca`, at two intensities ("light" and "heavy") and for six kinds of files (audio, compressed, executable, image, text, video). It also ships ready-made CSV feature files.

1. **The CSV files could not be used** (commits `b884c84`, `79ae85f`, `0ddab61`, `ff3343a`). They have no label column. With the timestamp removed, 294,300 of 294,353 rows from the attack folders have exactly the same feature values as some benign row (`phase1_overlap_report.txt`), and only one row mentions `cicresearch.ca` although thousands of exfiltration queries exist. A model trained on them would learn the time of capture, not the attack.
2. **The packets were cut** (commits `87274e8`, `fe21cbf`, `5bda8f2`). Every capture stores only the first 96 bytes of each packet, so long query names are truncated and only **41 characters** of each name are visible. The standard parser rejects these cut packets, which is why the authors' CSVs miss the attacks. We wrote a small decoder that reads the visible part. (An earlier version of our docs said 53 characters; that counted our own `.<truncated>` marker and was corrected.)
3. **New labels from the packets** (commit `2ea43ca`). Rule: a query is exfiltration (label 1) if its first label is `init` or a number, and the name is either cut off or ends with `cicresearch.ca`. It matches 251,568 queries in attack captures and 0 in benign captures, and the matches fall inside the documented attack times.
4. **The query table** (commit `0bf1cd5`): 18 captures (a 19th file is a byte-for-byte duplicate and is skipped) give 425,141 queries, 251,568 of them label 1 (`events_table_report.txt`).
5. **Features and split** (commit `d380ce9`): duplicate names were removed (keeping the first occurrence), leaving 357,450 unique names, 251,564 exfiltration and 105,886 benign. They were split at random, keeping the class balance, into 214,470 for training, 71,490 for validation and 71,490 for testing (`phase1_features_report.txt`).
   - Upper- and lower-case ratios were dropped: DNS ignores case, and in this dataset upper case alone separates the classes perfectly, which would be a shortcut, not knowledge.
   - Columns describing the capture itself (visible length, truncation flag, label counts) are kept as `art_*` columns for checks only and are **never** given to a model.

### Phase 2: first models and first tests of change
- **Baselines** (commit `668d4ae`): Logistic Regression, Random Forest and XGBoost. Every configuration reaches test accuracy of at least 0.99983 (`baseline_metrics.csv`).
- **Natural shifts** (commit `f6d2b37`): train on light attacks and test on heavy ones (and the reverse), leave one file type out, test on other benign days. The lowest F1 is 0.99958 and the highest false-positive rate 0.0015 (`shift_metrics.csv`). Inside this dataset nothing seems to go wrong.
- **Synthetic stress** (commit `da2495e`): because the natural shifts were too easy, we changed the feature values of the test rows on purpose. "Noise" adds random noise; "mimicry" moves attack rows part of the way toward the average benign row. **This is not real traffic**, only a controlled experiment. At mimicry 0.2, recall over five seeds is 0.9985 for Logistic Regression, 0.9675 for Random Forest and 0.7312 for XGBoost (`seed_stability_summary.csv`).

### Phase 3: reliability
- **Calibration and REVIEW** (commit `877151b`), explained in section 7. Two ways of choosing the REVIEW threshold: policy A uses clean validation data; policy B also uses stressed copies of the validation data, so it expects change.

### Phase 4: explanations, cost and interface
- **SHAP** (commit `815fc7d`): entropy carries 0.50 to 0.66 of the importance, followed by the longest digit run (`explainability_importance.csv`).
- **Cost and ablation** (commit `fc19a69`): the whole pipeline handles 1,000 queries in 8.5 to 13.3 ms (75,192 to 117,073 queries per second on one machine); SHAP for Random Forest adds 1,376 ms per 1,000 queries (`benchmark_pipeline.csv`). The ablation removes one feature at a time.
- **Dashboard** (commit `f2f4862`): a Streamlit web interface, plus `export_artifacts` to save the fitted models.
- **Report and docs** (commits `1147093`, `c17887f`).

### Phase 5: the real test with another tool (2026-12-17)
- **Five seeds** (commit `c5c2a5e`): every experiment repeated with seeds 42 to 46 to see how much results move.
- **Second dataset** (commit `09c7ad9`): **UFU-Do53-EXF** (2026), made with **dnscat2**. We parsed its captures and cut its names to the same 41 characters. An audit showed that its 3,446,975 tunnel queries and 3,446,973 answers carry 0 bytes of data (`ufu_payload_audit.txt`): the tunnel was idle. So this dataset tests "can we recognise another tool's tunnel", not "can we catch stolen data".
- **Cross-dataset experiment** (commit `26ae16c`): train and tune everything on CIC, test on UFU. This is the most important result of the project (section 9).
- **Literature review** (commit `91a6fc6`): 13 works; prior art is credited and no novelty is claimed.

### Phase 6: who talks to whom (2026-12-18, commit `8b692f1`)
- `inspect_hosts.py` counted queries by sender and receiver. **One computer (192.168.20.38) sends every query.** All 251,568 exfiltration queries go to 192.168.20.72 and all 173,573 others go to 8.8.8.8 (`phase2_hosts_report.txt`). In this lab, the destination address alone gives the answer. That is why addresses are never model inputs and why the alert results below are only a demonstration.

### Phase 7: from single decisions to alerts (2026-12-18)
- **Event table** (commit `783f644`): one row per query, keeping repeats, with sender and receiver addresses. It reproduces exactly 425,141 queries and 251,568 exfiltration queries, row for row equal to the earlier table.
- **Alert layer** (commits `1f737c2`, `2c4b0d2`): decisions are counted in time windows per computer and an alert is raised when enough of them are MALICIOUS (section 6, step 7).
- **Dry-run planner** (commit `7631e2d`): for each alert it writes a recommendation for a human analyst, with example firewall rules as text marked "NOT EXECUTED". A test makes sure no code in this part can run a command or use the network.
- **Dashboard page** (commit `7e7b75b`): "Alerts and response (dry-run)" with the banner "Recommendations only. Nothing is blocked."
- **Figure, docs, outline, final check** (commits `0cea8e5`, `c9af54c`, `1bce9eb`, `6d04720`): a fresh copy of the repository installs and passes all 71 tests.

The detailed log of phase 6 and 7 is in `docs/CHANGELOG_AGENT.md`; the full history is in `docs/HANDOFF.md`.

## 6. How the model works: the journey of one query

Take the query `12.qmfzzty0ihrlc3qgzgf0ysbmb3i…` captured on the network.

**Step 1: read the packet.** `src/data/build_query_table.py` (or `build_events_table.py`) opens the capture, keeps UDP packets sent to port 53 (DNS), and decodes the question section. Only the first 41 characters are visible.

**Step 2: label it (for training and scoring only).** The packet rule says: first label `12` is a number and the name is cut, so label = 1 (exfiltration). The model never sees this rule or the label when it predicts.

**Step 3: compute the six features** from the lowercased name with dots removed (`lexical()` in `src/data/build_features.py`): entropy 4.073, digit ratio 0.207, special ratio 0.0, unique-character ratio 0.621, vowel ratio 0.087, longest digit run 2.

**Step 4: the model gives a raw score.**
- **Logistic Regression** multiplies each feature by a learned weight, adds them up and squashes the sum into a number between 0 and 1. It is simple and can extrapolate: "more random than anything seen" still pushes the score up.
- **Random Forest** asks 200 trees of yes/no questions ("entropy above 3.9?") and averages their votes.
- **XGBoost** builds 200 small trees (depth 6, learning rate 0.1) one after another, each correcting the previous ones.
- Tree models cut the feature space at fixed values learned from the training data; they cannot extrapolate beyond what they saw. This matters in section 9.

Settings are in `config.yaml`; builders are in `src/models/`.

**Step 5: calibrate the score.** `src/reliability/calibration.py` maps the raw score to an honest probability, with a sigmoid curve or an isotonic step function fitted on validation data (never on test data).

**Step 6: decide.** `decide()` in `src/reliability/selective_classification.py`:
- confidence = the larger of p and 1 − p (how sure the model is of its answer);
- if confidence is below the threshold tau → **REVIEW**;
- otherwise **MALICIOUS** if p ≥ 0.5, else **BENIGN**.

**Step 7: aggregate into alerts** (`src/response/aggregation.py`). Decisions of the same computer are counted in windows of 10 seconds. An alert is raised when a window has at least 5 MALICIOUS decisions and they are at least 90% of all its queries. REVIEW decisions never count toward an alert.

**Step 8: recommend, never act** (`src/response/planner.py`). Consecutive alert windows become one incident, and the planner writes who sent the traffic, where it went, the evidence, what an analyst should check, and example firewall rules as plain text.

## 7. Calibration, REVIEW and SHAP, in plain words

**Calibration.** A weather forecast that says "70% chance of rain" is calibrated if it rains on about 70% of such days. A model can be accurate but badly calibrated: it says "99% sure" even when it is wrong. Two measures are used:
- **Brier score**: the average squared gap between the probability and what happened (0 is perfect).
- **ECE (expected calibration error)**: groups predictions by confidence (10 groups) and measures the gap between stated confidence and actual accuracy.

**REVIEW (selective classification).** Instead of forcing an answer, the system can abstain. The threshold tau is chosen on validation data as the smallest value for which the error among accepted answers ("selective risk") is at most 0.5%. Lower tau = more automatic answers but more errors; higher tau = fewer errors but more work for humans. **Coverage** is the share of queries answered automatically. REVIEW means "a human should look", never "this is an attack".

If no threshold reaches the 0.5% target, the code uses the largest value in the list (0.999). This happened for uncalibrated XGBoost in all 5 seeds, so its REVIEW results come without the intended guarantee (`seed_stability_summary.csv`).

**SHAP.** For one prediction, SHAP splits the score into contributions of each feature: "entropy pushed this toward MALICIOUS by this much, vowel ratio by that much". It shows what the model relies on, not what causes an attack.

## 8. How the settings were chosen (and why "optimal" needs care)

DEXAI does not chase the highest possible score. Inside CIC every model is already near 100%, so "optimal" there means little. What the project does is choose every setting in a way that cannot cheat:

1. **Three separate sets.** Models learn from the training set; calibrators and thresholds are fitted on the validation set; the test set is used once, at the end. The test set never influences any choice.
2. **No shortcuts as features.** Timestamps, IP addresses, capture file names, visible length and the truncation flag are never model inputs, because they describe how the lab was recorded rather than what an attack looks like. The ablation shows that these artefacts alone would also give about 1.0 (`docs/HANDOFF.md`, section 7).
3. **Duplicates removed** before splitting, so the same name cannot be both in training and in testing within the CIC split.
4. **Five seeds**, so a lucky split cannot produce a result by chance.
5. **Tested on another tool** with all settings frozen on CIC.

Choices made from evidence:

- **Logistic Regression for the alert layer.** On dnscat2 traffic it keeps recall 0.9995, against 0.7080 (Random Forest) and 0.7146 (XGBoost); without the "dnscat." text 0.9818 against 0.0295 and 0.1140 (`cross_dataset_seeds_report.txt`). It also met the 0.5% target in 5 of 5 seeds, XGBoost in 0 of 5 (`seed_stability_summary.csv`).
- **Sigmoid calibration for the alert layer**: lower Brier on validation events, but only by 0.0000014 (0.000361 against 0.000362), so the choice hardly matters (`alerts_report.txt`).
- **Alert settings by grid search on validation sessions only.** Validation = the six light-day attack captures plus `benign` and `benign_1`; test = the six heavy-day attack captures plus `benign_heavy_1/2/3` and `benign_2`. Windows of 10 to 300 s, minimum counts N from 1 to 50 and shares p from 0.05 to 0.9 were tried. Rule: no false alert on validation first, then fewest missed attacks, then shortest delay. Result: 10 s, N = 5, p = 0.9 (`alerts_report.txt`).

## 9. The results, in one place

**Inside CIC (same dataset, same tool).** Test accuracy at least 0.99983 for every configuration (`baseline_metrics.csv`); natural shifts lowest F1 0.99958 (`shift_metrics.csv`).

**Another tool (CIC → UFU, five seeds, threshold 0.5)** (`cross_dataset_seeds_report.txt`):

| Model | Recall on dnscat2 | Recall without "dnscat." | False-positive rate |
|---|---|---|---|
| Logistic Regression | 0.9995 ± 0.0003 | 0.9818 ± 0.0092 | 0.0166 ± 0.0044 |
| Random Forest | 0.7080 ± 0.0309 | 0.0295 ± 0.0134 | 0.0273 ± 0.0014 |
| XGBoost | 0.7146 ± 0.1001 | 0.1140 ± 0.0517 | 0.0391 ± 0.0103 |

Why: dnscat2 writes hexadecimal, so its names have lower entropy (3.881 against 4.470) and more digits (digit ratio 0.538 against 0.253) than the training attacks (`cross_dataset_report.txt`). The trees had never seen such values; the linear model still added up the evidence.

**REVIEW on dnscat2** (`cross_dataset_seeds_report.txt`): Random Forest misses 0.0000 and XGBoost 0.0402 of the tunnel queries, but sends 0.9598 and 0.9046 of them to REVIEW, along with 0.1948 and 0.3634 of benign queries. A safety net, but an expensive one.

**Calibration** helps only for the change it was fitted on: under synthetic mimicry it cuts the XGBoost Brier score from 0.1612 to 0.0039 (`seed_stability_summary.csv`), but on dnscat2 it raises it from 0.0863 to 0.3236 and the false-positive rate from 0.0391 to 0.5211 (`cross_dataset_seeds_report.txt`).

**Alert layer, test sessions** (`alerts_summary.csv`): all 6 attack sessions flagged, mean delay 6.6 s (max 9.3 s), 0 false-alert windows in 17.2 hours of benign traffic (grouping by sender). One benign window of Japanese site names in "xn--" form had 11 of 14 queries flagged (share 0.79) and stayed quiet only because of the 90% rule (`docs/DEXAI_report.md`, section 5.8). 60% of names in the alert test were also in the training data; on unseen names only, the mean delay is 11.2 s.

**Hypotheses** (`docs/DEXAI_report.md`, section 6): H1 supported (on another tool, not inside CIC); H2 conditional; H3 supported but costly; H4 partly; H5 supported except SHAP.

## 10. What every part of the code does

| Path | What it does |
|---|---|
| `config.yaml` | All paths, the random seed (42), model settings, threshold grid and dataset descriptions |
| `src/data/inspect_raw.py`, `inspect_quality.py`, `inspect_overlap.py`, `inspect_domains.py` | Read-only audits of the CSV files (labels, duplicates, overlap between classes, domains). `inspect_quality.py` also holds shared helpers (`ROOT`, `OUT_DIR`, `load_config`) |
| `src/data/inspect_pcap.py`, `inspect_pcap_failures.py` | Open PCAP files, find why parsing fails (cut packets), decode the visible question (`manual_question`) |
| `src/data/inspect_exfil_rule.py` | Tests the packet-level label rule (`classify`) |
| `src/data/build_query_table.py` | PCAPs → `data/processed/dns_queries.parquet`, one row per query with its label |
| `src/data/build_features.py` | Removes duplicate names, computes features (`lexical`), splits train/validation/test → `dns_features.parquet` |
| `src/data/build_ufu_table.py`, `inspect_ufu_payload.py` | Same for the UFU dataset, and the audit showing the dnscat2 messages carry no data |
| `src/data/inspect_hosts.py` | Counts queries by sender and receiver address |
| `src/data/build_events_table.py` | One row per query with addresses → `dns_events.parquet`, with checks against the known totals |
| `src/models/` | Builders for the three models, with settings from `config.yaml` |
| `src/reliability/calibration.py` | `Calibrator`: none, sigmoid or isotonic |
| `src/reliability/selective_classification.py` | `decide` (BENIGN/MALICIOUS/REVIEW) and `select_threshold` |
| `src/evaluation/` | Metric functions: detection (accuracy, recall, FPR…), calibration (Brier, ECE), selective (coverage, risk), performance (timing) |
| `src/explainability/shap_analysis.py` | SHAP values for each model type |
| `src/experiments/baseline.py` | Phase 2 baselines |
| `src/experiments/distribution_shift.py` | Natural shift scenarios |
| `src/experiments/stress_shift.py` | Synthetic noise and mimicry; also `case_insensitive_frame` (the six features) |
| `src/experiments/reliability.py` | Calibration and REVIEW under stress, policies A and B |
| `src/experiments/explainability.py` | SHAP importance, stability and local example |
| `src/experiments/benchmark.py`, `ablation.py` | Cost measurements; drop-one-feature test |
| `src/experiments/seed_stability.py` | Repeats the key experiments with five seeds |
| `src/experiments/cross_dataset.py`, `cross_dataset_seeds.py` | CIC → UFU test (one seed with details; five seeds) |
| `src/experiments/export_artifacts.py` | `fit_artifacts`: fits models, calibrators and thresholds; saves them for the dashboard |
| `src/experiments/plot_cross_dataset.py`, `plot_alerts.py` | Draw the figures in `docs/figures/` |
| `src/response/aggregation.py` | Scores every event, time windows, alert rule, grid search, test evaluation, leakage check |
| `src/response/planner.py` | Merges alert windows into incidents and writes the dry-run recommendations |
| `dashboard/app.py` | The seven-page web interface |
| `tests/` | 71 automatic tests: setup, metrics, reliability, explanations, cross-dataset helpers, label rule, alerts, planner, no-execution guard, every dashboard page |
| `results/tables/` | Every result table and text report (versioned) |
| `docs/` | Report, dataset notes, literature review, handoff, changelog, presentation outline, figures, this guide |

Not in Git (too large or not ours to share): `data/raw` (datasets), `data/processed` (parquet tables), `models/` (fitted models), `results/figures` (a copy of the figures lives in `docs/figures`).

## 11. How to use the project

**1. Install** (Windows PowerShell, Python 3.13):

```powershell
git clone https://github.com/simou-blh/dexai-dns-exfiltration-detection.git
cd dexai-dns-exfiltration-detection
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pytest -q
```

The tests need no data (71 should pass).

**2. Look at the results without any data.** All tables are in `results/tables/`, the figures in `docs/figures/`, and the full write-up in `docs/DEXAI_report.md`. The dashboard also starts without data and shows what it can:

```powershell
python -m streamlit run dashboard/app.py
```

**3. Reproduce everything.** Download the CIC-Bell-DNS-EXF-2021 PCAPs into `data/raw/CIC-Bell-DNS-EXF-2021/PCAP/` and the UFU-Do53-EXF captures into `data/raw/UFU-EXF/Do53/` (see the two `docs/dataset_*.md` files for sources and licences), then run the commands in the README "Reproduce the results" block, in that order. The UFU steps need several GB of free memory.

**4. Use the dashboard.**
- *Overview*: dataset size and the main findings.
- *Detection*: type query names (one per line) or upload a CSV with a `qname` column; pick a model and a calibration; see each name's probability and decision, move the REVIEW threshold, and see a SHAP explanation for one row. Needs `python -m src.experiments.export_artifacts` first.
- *Reliability*, *Selective classification*, *Explainability*, *Experiments*: the result tables and figures of each experiment.
- *Alerts and response (dry-run)*: pick a session, see its timeline of windows, its alerts and the recommendations. Needs `python -m src.response.aggregation` and `python -m src.response.planner` first.

**5. What the project is not for.** It does not watch a live network, it does not block anything, and it should not be pointed at traffic you are not authorised to inspect.

## 12. The rules the project follows

- Public datasets only, with their source and licence recorded; no capture of anyone's real DNS traffic.
- No real attacks generated; the "stress" experiments only change numbers in a table.
- The test set never chooses anything.
- IP addresses, timestamps, file names and capture artefacts are never model features.
- Synthetic results are always labelled as synthetic.
- No claim of novelty; prior work is credited.
- REVIEW and alerts are for humans; recommendations are text only, and a test forbids code that runs commands or uses the network in `src/response`.
- Raw data, processed data and model files are never committed to Git.

## 13. Limits: what DEXAI does not show

- Only two tools (DNSExfiltrator and dnscat2), both in laboratory conditions, and the dnscat2 tunnel was idle.
- One computer in the CIC lab, and the destination separates the classes, so the alert results are a demonstration, not an estimate for a real network.
- The detector behind the alert layer was trained on names drawn from all captures, so 60% of the test names had been seen.
- Names are cut at 41 characters in CIC, and the models only know that view.
- Each query is judged alone; methods that look at many queries together can generalise better.
- The firewall rules in the recommendations were never run or tested.
- It is a research prototype and protects no network.

## 14. Glossary

| Term | Meaning |
|---|---|
| Ablation | Removing one feature at a time to see how much it matters |
| Calibration | Making predicted probabilities match how often the model is right |
| Brier score | Average squared difference between probability and outcome (lower is better) |
| Coverage | Share of queries decided automatically (not sent to REVIEW) |
| Cross-dataset test | Training on one dataset and testing on another, collected differently |
| ECE | Expected calibration error: gap between confidence and accuracy, averaged over confidence groups |
| Entropy | How unpredictable the characters of a name are |
| False-positive rate (FPR) | Share of benign queries wrongly called malicious |
| Isotonic / sigmoid | Two ways to calibrate: a step function or an S-shaped curve |
| Leakage | When information about the answer slips into training or tuning, making results look better than they are |
| PCAP | A file of captured network packets |
| Punycode (`xn--`) | How names in non-Latin scripts (for example Japanese) are written in DNS; they look random to these features |
| Recall | Share of real attacks that are detected |
| Resolver | The DNS server that answers a computer's questions (here 8.8.8.8) |
| REVIEW | "Not sure, a human should look"; never an attack label |
| Seed | The number that fixes the random choices, so a run can be repeated |
| Selective risk | Error rate among the queries decided automatically |
| SHAP | A method that splits one prediction into feature contributions |
| Snap length | How many bytes of each packet a capture keeps (96 here) |
| Tau (τ) | The confidence threshold below which the decision is REVIEW |
| Validation set | Data used to choose settings; kept apart from training and testing |
