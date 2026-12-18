# Blind-test protocol: Tu et al. captures (both layers)

Status: **done; scored once (raw results 282d99e, report section 5.15).** Amended once (section 8) after the download and before any score. **Sections 1 to 6 were written before any capture was downloaded**, when only the file tree (names, sizes, blob ids) and the README had been read. Changes must be committed, with the reason, before the first score.

## 1. Data
[dataset_tu.md](dataset_tu.md): commit `5d71ddeddf84f8a7c7a024ce40a92891235bc3ce`, 65 distinct captures. No licence; permission asked, no reply yet; never redistributed. A file whose git blob id differs stops the test.

## 2. What it can test
- **Blind, both layers: cobaltstrike (6 captures), det (1), dnsshell (2), ozymandns (2).** These tools were absent from training, selection and design. This is the first blind test of the tunnel layer.
- Seen tools in a new lab, always reported apart: iodine (36), dnscat2 (9), dns2tcp (4), DNSExfiltrator (1).
- Campus benign: ALEXA and the three daily captures, reported apart and together.
- **Not possible: enterprise benign FPR and the 150-command attack set.** The repository does not contain them.

## 3. What is frozen
The final detector of commit e4541fc: Layer A and Layer B fitted on our four tools with selection 483c897, five seeds (42 to 46), name threshold 0.5, alert thresholds from our own validation windows. It is refitted from the same code and data and must match `two_layer_final_reference.csv` exactly for every seed, or nothing is scored. Two baselines of report section 5.13 are scored next to it: the count rule and the volume-only model (Layer B without name features), with thresholds from the same validation windows, written to `blind_tu_baseline_thresholds.csv` before the download. Nothing is fitted, tuned or chosen on these captures.

## 4. Rules
- Events: UDP queries to port 53; everything else is skipped. One capture at a time, isolated Python, nothing extracted or executed. Names lower case, `dnscat.` prefix removed, as in training. Query type is not a feature.
- Tunnel queries of an attack capture: the suffix group (same suffix rule as in training) with the most distinct names. Client: the earliest sender among the addresses that sent at least half of those names. The rest is background, counted and left out. If that group holds under 90% of the distinct names of a capture, this is reported next to the result.
- Windows: 60 seconds, eligible from 5 queries, all eligible windows scored (no sampling). Groupings: source and suffix (main), source only. **One capture is one tunnel; alerted = at least one window alerts; no eligible window = missed.**
- Per name: distinct names per tool, score at least 0.5. Names that occur in our training data are dropped from this result and counted. Also by length of the subdomain part (under 13, 13 to 29, 30 or more) and REVIEW share.
- FPR: alerting share of eligible benign windows, per layer and grouping; alerts per client-hour; per-name FPR on non-empty subdomain parts.
- A long capture has many windows and so many chances to alert, so window recall is always given next to tunnels alerted.
- Summary: mean over five seeds, with the lowest and highest seed. One scoring run. Raw tables are committed before interpretation.

## 5. Expectations, written now
Main grouping, two-layer detector:
- **Blind tools, tunnels alerted: at least 9 of 11 (80%).** det, dnsshell and ozymandns: all 5. cobaltstrike: at least 4 of 6. It is the risk, because its beacons may be slow and repeat names.
- **Campus benign FPR: I do not expect the 1% target to hold everywhere.** Daily captures: 0.5 to 3%. ALEXA: over 5%, because visiting many subdomains of one site looks like a tunnel to a detector that leans on new names per query.
- Seen tools: at least 95% of the 50 tunnels alerted.
- Volume-only model: about the same tunnels alerted, and an FPR at least as high as the two-layer detector.
- Count rule: fewer blind tunnels alerted than the two-layer detector.
- Source-only grouping: same recall, higher FPR than the main grouping.

Per name (Layer A):
- det and ozymandns: at least 0.90 (long encoded names). dnsshell: 0.5 to 0.9. cobaltstrike: 0.4 to 0.9, lower on short beacons.
- Seen tools: dnscat2 and DNSExfiltrator at least 0.95; dns2tcp at least 0.85; iodine at least 0.70.
- Campus benign, non-empty subdomain part: FPR 3 to 10%, as Bubnov gave 3.1% and real host names are more varied.

The target of 80% tunnels alerted at FPR under 1% counts as met only if both hold on the blind tools and on all campus benign windows together.

## 6. Limits known now
Few blind tunnels: 11 captures of 4 tools, from one simulated environment, so one tunnel is 9 points. Attack and benign traffic come from different networks. The benign captures were filtered by hand by the authors, which may remove hard cases. The attack captures are mostly heartbeats.

## 7. Frozen blob ids
The detector files are identical to commit e4541fc (checked). The last three files are new (`build_tu_events.py` as amended in section 8) and belong to this test only.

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
| `src/data/build_tunnel_events.py` | `2df3eebd61cc73cd8874039dc7e43ba40bc1d596` |
| `src/data/download_tu.py` | `219de4940be255eec8590f8954b3f24d91872e7a` |
| `src/data/build_tu_events.py` | `8f5d835ea9f3961c15619c8b5cd3468a41f19470` |
| `src/experiments/blind_tu.py` | `f2999b0b3d3844b3cf9ab067bec2349efb0e1bad` |

## 8. Amendment C1 (2026-12-18, after the download, before any score)
All 65 captures matched their blob ids. The event builder then stopped by itself: ALEXA has no UDP query. Only packet structure (link type, ports, lengths) and the counts in `blind_tu_counts.csv` were looked at; no name was printed and no model was run on these data.
- **TCP queries to port 53 are read too**, by the same rule for every capture; a segment sent twice is read once. Only ALEXA has any: all of its 68,710 queries are TCP, from one client. Leaving it out would have removed the benign capture expected to be the hardest.
- Queries whose name contains a compression pointer cannot be read and are dropped: 10,888 of 809,281 in the daily captures (1.3%), none elsewhere.
- Facts for the reading of the results: the tunnel group holds over 99.9% of the distinct names in every attack capture, so the 90% rule is never triggered. Attack captures hold 5,200 to 62,500 queries sent in 1 minute to 2.2 hours, almost all with a new name each time. These tunnels are fast. ALEXA has 9,683 distinct names, not the 100,000 of the README.
- The expectations of section 5 are unchanged. Only the blob id of `src/data/build_tu_events.py` changes in section 7.
