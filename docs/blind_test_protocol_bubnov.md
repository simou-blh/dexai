# Blind-test protocol: Bubnov v2 (dnscapy, tuns)

Status: **done; scored once (raw results 48f254d, report section 5.14).** Amended once (section 8) after the download and before any score. **Sections 1 to 6 were written before any download.** Only the public metadata (file names, sizes, hashes, descriptions, licence) has been read. Changes must be committed, with the reason, before the first score.

## 1. Data and licence
- Y. Bubnov, "DNS Tunneling Queries for Binary Classification", Mendeley Data, version 2, 2021-10-04, doi:10.17632/mzn9hvdcxg.2. Licence **CC BY 4.0** (Mendeley public API, read 2026-12-18).
- Multilabel files: domain names with classes 0 regular, 1 dns2tcp, 2 dnscapy, 3 iodine, 4 tuns. Only these three files are downloaded, into `data/raw/bubnov_v2/` (git-ignored):

| File | Bytes | SHA-256 (published) |
|---|---|---|
| `dtqbc-m-train.csv` | 5,190,155 | `d004806631bc38981d79d63d914e7074e1c9076887c5cff67d59537009155599` |
| `dtqbc-m-val.csv` | 2,607,067 | `e173cfb286222d59621b754edd223660c53aad770e579abe90b35e07e401e50d` |
| `dtqbc-m-test.csv` | 3,989,244 | `48f109f501e01696e78d22623e4f7938784071219acbf8924ea2211f3473a4f8` |

A file whose hash differs stops the test.

## 2. What it can test
- **Blind: dnscapy and tuns**, tools absent from training, selection and design.
- Seen tools in a new lab: iodine and dns2tcp. Reported apart, not called blind.
- **Per-name layer only.** No time or client is described, so the tunnel layer cannot be tested here.

## 3. What is frozen
The final detector of `docs/two_layer_plan.md`: Layer A trained on all four tools with the configuration selected there, seeds 42 to 46, name threshold 0.5. Before the download, a commit adds (a) the blob ids of its code and selection file to section 7, (b) the scoring script with tests, (c) a check that the script reproduces the final Layer A validation scores exactly. The frozen models of `robust_final` are scored too, for comparison. Nothing is fitted, tuned or chosen on Bubnov data.

## 4. Scoring rules
- The three files are pooled; their own split is ignored. Exact duplicate names per class are dropped. Names that occur in class 0 and in a tunnel class are dropped and counted.
- Names occurring in our training data are dropped and counted.
- The name column is the only text column and the class column the only integer column. If the files differ from this, stop, amend and commit before scoring.
- Same suffix rule, subdomain part and 41-character cut as in training.
- Main metric: recall per class at 0.5, mean and standard deviation over five seeds. FPR on class 0, for all names and for names with a non-empty subdomain part. Also Brier, ECE and REVIEW share, and recall by length of the subdomain part (under 13, 13 to 29, 30 or more), saved in the same run.
- One scoring run. Raw tables are committed before interpretation.

## 5. Expectations, written now
- tuns: recall at least 0.90. I expect long base32-like names.
- dnscapy: unknown; my guess is 0.5 to 0.9, lower if it sends many short names.
- iodine and dns2tcp: at least 0.80 on long names, clearly lower on short polling names.
- Class 0: FPR under 0.05 on non-empty subdomain parts. If most regular names have no subdomain part, the FPR over all names is flattering and will be described so.

## 6. Limits
Names only; regular names come from another source than the tunnels; capture conditions and possible name cuts are not documented.

## 7. Frozen blob ids
Added 2026-12-18, after the outer test (raw results fd2c7ec) and before any download. The scoring script stops if one of these files, or one of the frozen `robust_final` files of the Korving protocol, has changed.

| File | git blob id |
|---|---|
| `src/tunnel/layers.py` | `effe1c3c7578336179a0aa018dc95503b5e23cda` |
| `src/tunnel/pipeline.py` | `fb170c637ecf7e7d20f20de3ecb729bf22c3ef3e` |
| `src/tunnel/windows.py` | `a565d354966d797434fbe2eb10250316f3bbb89d` |
| `src/tunnel/final.py` | `68debe178705e016f0c492d65ffaff9d66fd6b78` |
| `src/robust/features.py` | `c8a62342f6b739fa1ede9625cae00e9d4e9e32e4` |
| `src/sessions/features.py` | `58c80b1f1b21625ec527613676533f0646c7132a` |
| `src/data/build_features.py` | `705d726d4fe1cb76c3530a3a9c42abbd384849a8` |
| `src/experiments/encoding_robustness.py` | `b0a3a5e5ae6980d6c81e3d88d6a3b3e5a0fa30f6` |
| `src/reliability/selective_classification.py` | `6dd6bb8c48911734262336a0721d41ebb64af6ab` |
| `src/evaluation/selective_metrics.py` | `b75924f696a35394bafc7dd1ccd242e607d385f4` |
| `src/experiments/two_layer_outer.py` | `ca1e7f6877230304bb45bc769777520261c10223` |
| `src/experiments/blind_bubnov.py` | `5d1aa72a28c5bb7a22d8efd8b762efaf7e232af2` |
| `src/data/download_bubnov.py` | `c021601e19f72817b2b40b75031bd6fbbe0073b4` |
| `results/tables/two_layer_selection.json` | `42a263cbd27f25a5db1a46ad90abefe09f416909` |
| `results/tables/two_layer_final_reference.csv` | `3ea72e988ff368229fe7fbeee2a7517a9df43e67` |

## 8. Amendment B1 (2026-12-18, after the download, before any score)
All three files matched their published SHA-256. The scoring script then stopped by itself, before fitting or scoring anything, because the layout differs from section 4. Only the file structure, counts per class and about six sample rows per file were looked at.
- **Layout:** 20 comma-separated columns with a header, not two. Only `label` and `qname` are read; the other columns (counts, lengths, entropies, answer fields) are never loaded into a feature.
- **Trailing dot:** every name ends with the root dot. It is removed, because no training name has one.
- **iodine names are damaged at the source:** 98.9% of the rows contain non-ASCII text, where the publisher replaced undecodable bytes by U+FFFD. The original bytes cannot be recovered. Names are scored as published, so the iodine result (a seen tool, not blind) says little about real iodine names. dnscapy, tuns, dns2tcp and regular names are plain ASCII.
- The expectations of section 5 are unchanged. Only the blob id of `src/experiments/blind_bubnov.py` changes in section 7.
