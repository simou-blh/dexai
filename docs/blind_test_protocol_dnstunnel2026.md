# Blind-test protocol: DNSTunnel2026 (detector v3)

Status: **stopped before any score (2026-12-19, section 8): the published file has no names, only masked ids, so the main rule cannot be tested on it.** Sections 1 to 7 were written before the download, from the public description only.

## 1. Data
- E. Buber, E. Kugu, O. K. Sahingoz, DNSTunnel2026, Zenodo, 2026-10-12, doi:10.5281/zenodo.23326431, **CC BY 4.0**. Paper: IEEE Access 14, 182005-182027, 2026, doi:10.1109/ACCESS.2026.3755333.
- One file is used: `raw_records_2025-02-26_2025-02-28.masked.csv.gz` (1,761,117,130 bytes, MD5 `c2ea9f7d91b3429921e2e76324760b76`). Their feature file and name attributes are not used.
- DNS logs of 25 companies, with a time, the full name, a masked company number and a tunnel label. The tunnels were made by the authors with the tool SmoothFlow, which sends file pieces in names, waiting 0.1, 0.5, 1, 5, 10 or 15 seconds between queries, with seven name-length settings. Some tunnels repeat queries or use safe-looking domains.
- The published 37,447,179 benign and 31,135 tunnel samples may count windows and not queries. The real counts are reported; they are not a reason to stop.

## 2. What it can test, and how it differs from training
- A new tool, benign traffic of 25 real companies, and slow tunnels: none of them was used to train, select or design v3.
- **There is no client in the data, only the company.** A window joins all clients of a company that use one domain. v3 was trained on windows of single clients. The source-only grouping would join all traffic of a company, so it is not scored.
- **Slow tunnels are partly out of reach by design.** A window needs 5 queries in 60 seconds: a tunnel that waits 15 seconds sends 4. It is counted as missed unless it has a window with at least 5 queries.

## 3. What is frozen
Detector v3 fitted on all eight tools, the three networks and the public names, with the entry `final` of `v3_selection.json` and five seeds (42 to 46). Before scoring it is refitted from the same code and data and must match `v3_final_reference.csv` exactly, and the files of section 7 must be unchanged, or nothing is scored. Nothing is fitted, tuned or chosen on this dataset.

## 4. Rules
- The file is read as a stream in isolated Python. Reading stops, and needs an amendment before any score, if a column, a label or a time cannot be read, or if the times have no seconds. Rows without a name are dropped and counted.
- Names lower case, no final dot. Same suffix rule, 41-character cut and 60-second windows as in training, aligned to the clock minute. Grouping by company and suffix. All eligible windows are scored.
- **Tunnel:** one company and suffix with at least one record labelled as tunnel. Tunnel window: at least one such record in it. All other records stay in the window. **Alerted: at least one tunnel window alerts. No eligible window = missed.**
- **Benign window:** no tunnel record in it. FPR = alerting share of eligible benign windows, for all companies together and per company.
- **AND is the main rule.** OR, name only, volume only and the count rule are scored next to it and do not change the verdict.
- By speed, from the median gap between the queries of a tunnel: up to 2 seconds, 2 to 12, over 12.
- Per name (score at least 0.5; unit: one name in one company): by label and length, names that occur in our training data apart.
- Mean over five seeds with lowest and highest seed, 95% Wilson intervals for tunnels. One scoring run. Raw tables are committed before interpretation. No name, domain or company number of the dataset is published; companies are renumbered.

**Target: at least 80% of all tunnels alerted and FPR under 2% on all eligible benign windows, AND rule.** Both must hold.

## 5. Expectations, written now
AND rule, unless another rule is named:
- **I expect the target to be missed**, on slow tunnels, on false alarms, or on both.
- Tunnels alerted, all together: 50 to 80%. By median gap: up to 2 seconds at least 80%; 2 to 12 seconds under 50%; over 12 seconds under 10%. Reason: with tunnels slowed to one tenth (SYNTHETIC), v3 alerted between 8 and 100% of them, depending on the tool. If the authors used few domains with mixed speeds, one fast part is enough for an alert and the total will be higher.
- **FPR on all benign windows: 1 to 5%, more likely over 2% than under.** The held-out Tu campus gave 0.2 to 2.7%, and windows of a whole company hold more names per domain than windows of one client. At least 5 of the 25 companies over 2%.
- OR and name only: FPR over 5%. Volume only: FPR higher than AND. Count rule: fewest tunnels alerted.
- Per name: tunnel names with 30 or more characters at least 90% flagged; under 13 characters at most 50%. Benign names with a subdomain part: 5 to 25% flagged, most of them long.

## 6. Limits known now
The tunnels are synthetic and come from one tool, so this is one blind tool, not many. Benign labels come from the authors' rules and may hide real tunnels or miss odd traffic. Windows per company are busier than windows per client. Many domains of one company are not independent, so intervals are given for tunnels only.

## 7. Frozen blob ids
Files of this list must be identical to the commit that adds this protocol.

| File | git blob id |
|---|---|
| `src/v3/core.py` | `50e3b01e4fccb290608479010f9420c2642b56af` |
| `src/v3/pipeline.py` | `f88e73d535c2af277ec572adb685a4ea547cba42` |
| `src/v3/final.py` | `f8595a422e0bc0e0bb2b10a385b5ba20a2b2fd08` |
| `src/tunnel/layers.py` | `effe1c3c7578336179a0aa018dc95503b5e23cda` |
| `src/tunnel/windows.py` | `a565d354966d797434fbe2eb10250316f3bbb89d` |
| `src/robust/features.py` | `c8a62342f6b739fa1ede9625cae00e9d4e9e32e4` |
| `src/experiments/encoding_robustness.py` | `b0a3a5e5ae6980d6c81e3d88d6a3b3e5a0fa30f6` |
| `src/sessions/features.py` | `58c80b1f1b21625ec527613676533f0646c7132a` |
| `src/data/build_features.py` | `705d726d4fe1cb76c3530a3a9c42abbd384849a8` |
| `src/data/build_v3_tables.py` | `0339281e5d244bc84f6e6d673a919b2bc15f0405` |
| `src/data/build_tunnel_windows.py` | `3d14fa59249a56869c396f7770f6d33d2b072c7d` |
| `src/data/stream_domainradar.py` | `eede866e927710911645599c3c2c830fe66a82ec` |
| `src/data/build_dnstunnel2026.py` | `5a9ad860b8496e1dbd275ce8b084402039493e0f` |
| `src/experiments/blind_dnstunnel2026.py` | `5f750bb1e724fc229f356ff146b4017d1a049771` |
| `src/experiments/blind_dnstunnel2026_summary.py` | `21b509237b784db407cefb17b65522b1871fab1f` |
| `src/experiments/blind_bubnov.py` | `5d1aa72a28c5bb7a22d8efd8b762efaf7e232af2` |
| `src/experiments/blind_korving.py` | `46e512ddfc30ffbf72c54e012fe65d5831d619a2` |
| `src/experiments/two_layer_summary.py` | `c94420f9e3a189cf9205e5f14267fac8002bb7d3` |
| `results/tables/v3_selection.json` | `3edb5c01505342e73c2929bcd51f2813a0374a53` |
| `results/tables/v3_counts.csv` | `a1a7b96adfe3d33ad5f9c052b32b271e7142b19a` |
| `results/tables/v3_final_reference.csv` | `a2a1e7870be8ccba4e0deb1e1112ae27d45270f9` |

## 8. Stop (2026-12-19, after the download, before any score)
Size and MD5 match. The reader then stopped by the rule of section 4: the columns differ from the public description. Only the structure and these counts were looked at; no model was run.
- Columns in the file: `id`, `company`, `domain_id`, `fqdn_id`, `tld`, `dns_type`, `status`, `time`, `is_tunnel_data`. The description promises `FQDN` and `Domain` as text. **In all 77,702,354 records the full name is only a masked number (`a_` and digits).**
- 74,619,123 records are labelled benign and 3,083,231 tunnel; 25 companies; 405 pairs of company and domain with a tunnel record; times from 2025-02-26 to 2025-02-27, to the second.
- **Consequence:** the name layer reads the characters of a name and has no input here. AND, OR and name only cannot be scored, so the target of section 4 can be neither met nor missed. The expectations of section 5 stay untested.
- The volume layer and the count rule need only the number of distinct names, queries and times, which the ids do give. Scoring them would be a different, smaller test. It needs an amendment and the user's decision, and has not been done.
- The other two files of the record were not downloaded or opened.
- **Closed by the user on 2026-12-19:** no amendment and no smaller test. The raw file was deleted from `data/raw/` the same day; it can be fetched again from Zenodo and checked with the MD5 of section 1.
