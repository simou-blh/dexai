# Blind-test protocol: Bubnov v2 (dnscapy, tuns)

Status: **written before any download.** Only the public metadata (file names, sizes, hashes, descriptions, licence) has been read. Changes must be committed, with the reason, before the first score.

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
To be added after the final detector is fixed and before the download.
