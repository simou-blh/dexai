# Blind-test protocol: Korving-F dns-tunnel-dataset (iodine, dns2tcp)

Status: **executed on 2026-12-18.** Scripts committed in 1281136 before the download, raw results in cd9e153, interpretation in report section 5.12. The text below is the protocol as fixed beforehand.

Original status: written before any download; nothing from this dataset had been downloaded, opened or scored. This protocol is fixed in the same commit that adds it. Any later change must be a new commit that says why, and must be made before the first Korving score is computed.

## 1. Purpose
Test the frozen DEXAI detectors on tunnel tools that played no part in training, selection or design: **iodine** and **dns2tcp**. This is the blind test that UFU could not be: hex was chosen as a training encoding knowing that dnscat2 uses hex (report section 5.11). dnscat2 scenarios in Korving-F are scored too, but reported separately as **not blind** (same tool as UFU).

## 2. Preconditions (all required before the download)
1. The licence of the data is confirmed in writing (licence file, or an answer from the author) and recorded in `docs/dataset_candidates.md`. **Done 2026-12-18:** MIT `LICENSE.txt` at commit 9b47c3f and the author's email; see `docs/dataset_korving.md`.
2. The user gives an explicit go.
3. The scoring script (`src/experiments/blind_korving.py`, step 5.1) and its tests are committed and pushed **before** the download.

## 3. What is frozen
Frozen state: commit `671a55b` (2026-12-18) plus this protocol. Models are refit on CIC from this code, data and seeds, so they are deterministic. Git blob ids at `671a55b` (`git rev-parse 671a55b:<path>`):

| File | Blob id |
|---|---|
| `config.yaml` | `f46279e288cf44696b8c05537ee321135cc0e160` |
| `results/tables/robust_selection.json` (locked in 3a33827) | `c764c4fdea7db4524b9783f1a0407ee18269d04b` |
| `results/tables/robust_final_summary.csv` (reference results) | `68b67012b98bb526f0c127059435b637d197c582` |
| `src/robust/features.py` | `c8a62342f6b739fa1ede9625cae00e9d4e9e32e4` |
| `src/robust/models.py` | `4decfdcb202acc080617352702ae3e71d1459d82` |
| `src/experiments/robust_final.py` | `ccb64eca3abbbdc576824c90979ce3d151b61557` |
| `src/sessions/features.py` (name features) | `58c80b1f1b21625ec527613676533f0646c7132a` |

The scoring script checks these blob ids at start-up and stops if any differs.

Frozen choices, from `robust_final.models_to_run`:
- Models: current Logistic Regression, Random Forest and XGBoost (`config.yaml`); selected per family (`robust_selection.json`); best monotone and best unconstrained XGBoost. The `logreg+longest_label` ablation is scored but marked ABLATION and never quoted as a result.
- Training: CIC training split of each seed (+ SYNTHETIC hex/base32 names for `aug` configs), exactly as in `robust_final`; bigram model fitted on CIC training benign names.
- Seeds 42 to 46. Threshold 0.5. No calibration in the main result.
- Features: names lowercased for the `ci_*` features, cut to 41 visible characters (`VISIBLE = 41`).

**Not allowed after the download:** refitting with Korving data, changing a threshold, configuration, feature, seed or view, choosing a "best" model from Korving results, or dropping a scenario after seeing its score.

## 4. Pre-registered views and metrics
Data unit: distinct query name per scenario (tool, encoding, record type, DNS server), taken from the `.pcap` files (UDP/TCP port 53, queries only, QR = 0), decoded with the existing question-section decoder. Server logs (`.log`, `.json`) are used only to check counts, never as a second copy of the names.

Views (both reported, decided now):
- **V1 matched** (main): the full name cut to its first 41 characters, as for UFU.
- **V2 no domain**: the tunnel's base domain (from the scenario's `.metadata`, e.g. `example.attack`) removed first, then cut to 41 characters. This is the analogue of UFU without `dnscat.`: a constant string must not carry the result.

Rules for names:
- Bytes outside printable ASCII (iodine RAW and BASE128) are decoded as Latin-1 and kept as they are; no new cleaning. The share of such names is reported per scenario.
- Names already present in the CIC training or validation splits are removed (expected: none).
- If a scenario has more than 100,000 distinct names, a random sample of 100,000 is drawn with seed 42, before any model is applied.
- Names that are not tunnel traffic (background lookups) are identified only by the base domain in `.metadata`. They are dropped and counted, never scored as attacks.

Metrics:
- **Primary:** recall at threshold 0.5 per tool and encoding, mean and standard deviation over the five seeds, for each model in section 3. Also per DNS server, as a secondary breakdown.
- **False-positive rate:** Korving-F states no benign traffic. FPR is **not** estimated on Korving. The reference FPRs remain the CIC test and UFU benign values in `robust_final_summary.csv`. Background names found in the captures, if any, are reported as a count only.
- **Secondary (current models only):** shares of MALICIOUS / REVIEW / BENIGN under policy B and policy C, with thresholds and conformal quantiles fitted on CIC validation exactly as in `src/experiments/conformal.py`, never on Korving.
- **Exploratory, labelled as such:** session-level scores (`session_detector`, 60 s) on scenario captures. No benign sessions, so recall only.

Every cell is reported, including failures and cells with few names (the count is shown next to each value).

## 5. Exact steps
1. **Before the download.** Write `src/experiments/blind_korving.py` (parse, views, scoring as above; outputs `results/tables/blind_korving_runs.csv`, `blind_korving_summary.csv`, `blind_korving_report.txt`). Write tests on a small hand-made pcap and `.metadata` fixture: query-only filter, base-domain removal, 41-character cut, Latin-1 handling, sampling, blob-id check, and that it never fits on Korving names. Run `python -m pytest -q` and the leak check. Commit and push.
2. **Reproducibility gate.** Run the CIC part only (`--cic-only`). The CIC-test rows must equal `robust_final_summary.csv` (difference < 1e-9). If not, stop: the models are not the frozen ones.
3. **Download** (only after section 2). Each archive goes into its own new empty folder under `data/external/korving_f/` (git-ignored). Record file names, sizes and SHA-256 in `results/tables/blind_korving_files.csv`. Downloaded files are untrusted: no script from the archive is run, and Python that reads them runs with `-I`.
4. **Count check.** Per scenario: queries in the pcap against lines in the server log. A difference of more than 1% stops the run, and the reason is written down before anything is scored.
5. **Score once.** `python -m src.experiments.blind_korving`. One run. If it crashes, fix the crash only (memory, parsing), document the change in a commit, and rerun. Never change a choice from section 3 or 4.
6. **Commit the results unchanged.** Commit the tables and report as produced, before writing any interpretation.
7. **Write-up.** New report section, `docs/FINDINGS.md`, HANDOFF and changelog. iodine and dns2tcp are the blind result. dnscat2 is labelled "not blind". State the limits in section 6.

## 6. Known limitations, fixed in advance
- No benign traffic in the same lab: only recall can be measured on Korving; precision and FPR stay those of CIC and UFU.
- Korving names are not cut by the capture (`tcpdump -s 0`), while the models were trained on 41 visible characters. V1 applies the same cut; longer names lose information the models never saw.
- Lab traffic with one tunnel per scenario; file-transfer scenarios are automated, command-and-control scenarios partly manual.
- If iodine RAW/BASE128 names contain bytes that the `ci_*` features treat oddly, that is a property of the frozen detector and is reported, not fixed.
- Session-level results are exploratory and cannot measure false alarms.

## 7. Expectations recorded before the test
Recorded now so that the results can be compared with them, not to choose anything:
- base32 scenarios (iodine, dns2tcp): high recall for all models, as for SYNTHETIC base32 (`encoding_robustness_summary.csv`).
- base64 and base128 scenarios: unknown. The selected trees were trained with hex and base32 only.
- The current tree models may depend on the base domain, as they did on `dnscat.`. V2 shows whether they do.

## 8. Amendments made before the download (2026-12-18)
Made after the licence was confirmed and before any archive was downloaded, opened or scored. The only dataset files read so far are the repository tree (names and sizes) and the 136 `.metadata` scenario descriptors (about 2 KB each, no traffic), read to define the cells below.

- **A1 Location.** Data go to `data/raw/korving_f/<group>/<id>/` (git-ignored), as the user asked, instead of `data/external/`. One folder per scenario; archives are read as streams, never extracted to disk.
- **A2 Cells.** From the descriptors: iodine (96 file-transfer scenarios; encodings raw, base32, base64, base128; record types cname, mx, null, private, srv, txt), dns2tcp (32; record types KEY and TXT, compression on and off; file transfer and command-and-control), dnscat2 (8, not blind). DNS servers BIND9, CoreDNS, Dnsmasq, PowerDNS. Tunnel domain `example.attack` everywhere.
- **A3 dns2tcp has no encoding option.** Its primary cell is the tool itself ("dns2tcp"); record type and compression are the breakdown.
- **A4 Count check made precise.** The capture is taken on the DNS server on every interface, so each client query also appears as the server's forwarded query: packet counts and log lines differ by design. The check therefore compares distinct names: at least 99% of the distinct tunnel names in the pcap that are written only with `[A-Za-z0-9._+-]` must appear in the server log text of the same archive (query log or Filebeat JSON). Names with other bytes (iodine raw and base128) are left out of the check, because logs escape them. A failing scenario stops the build (`src/data/build_korving_table.py`).
- **A5 CIC names.** Names are removed if they occur anywhere in the CIC table (all splits), as `robust_final` did for UFU; this includes the training and validation splits named in section 4.
- **A6 Distinct names.** Exact strings per scenario; after the cut, duplicates within a scenario and view are dropped (as for UFU). A cell's recall pools the names of its scenarios.
- **A7 Secondary policies.** Computed with `conformal.run_seed` (same fitting on CIC as `conformal.py`), on at most 200,000 names per view, tool and encoding (seeded sample, seed 42), for memory.
- **A8 Session-level analysis dropped.** It needs session models that exist only inside `session_detector.main`, Korving has no benign sessions, and report section 5.10 already shows no transfer. Dropped before any data were seen.
- **A9 Isolated Python.** The scripts that read the archives run with `python -I` through a launcher that puts only the project root on `sys.path`.
- **A10 Scripts.** Download: `src/data/download_korving.py` (pinned commit, SHA-256 per file). Name table and count check: `src/data/build_korving_table.py`. Scoring: `src/experiments/blind_korving.py` (frozen-file check, CIC gate against `robust_final_runs.csv`, then scoring). Tests: `tests/test_korving.py`.
