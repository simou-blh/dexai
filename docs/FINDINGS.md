# DEXAI: key findings

DEXAI detects DNS exfiltration from single query names and asks whether its decisions stay reliable when the traffic changes. Training data: CIC-Bell-DNS-EXF-2021 (tool: DNSExfiltrator). Independent tests: UFU-Do53-EXF (tool: dnscat2) and, as blind tests, Korving-F (tools: iodine, dns2tcp), Bubnov v2 (tools: dnscapy, tuns; names only) and Tu et al. (tools: cobaltstrike, det, dnsshell, ozymandns; campus benign traffic). Numbers are means of five seeds at threshold 0.5 unless stated. SYNTHETIC marks generated names, not traffic. Details: [DEXAI_report.md](DEXAI_report.md).

**1. A near-perfect lab score did not mean a reliable detector.**
All models exceed 99.9% accuracy on held-out CIC traffic. On the other tool's tunnel, Random Forest finds 70.8% and XGBoost 71.5% of tunnel names; Logistic Regression keeps 99.95%.
*Source:* `results/tables/cross_dataset_seeds.csv`. *Limit:* the UFU tunnel is one tool polling without data (see 8), so this is one traffic pattern, not a population of attacks.

**2. The tree models leaned on one constant string.**
dnscat2 starts its names with `dnscat.` by default. Without that text, Random Forest finds 3.0% and XGBoost 11.4% of tunnel names; Logistic Regression still finds 98.2%.
*Source:* `results/tables/cross_dataset_seeds.csv` (view `no_prefix`). *Limit:* removing the prefix is a text edit on recorded names, which only simulates the tool running on its own domain.

**3. Training on synthetic hex and base32 names fixes that, but the test is not blind, and something else breaks.**
With choices locked on CIC + SYNTHETIC names before UFU was scored, Random Forest and XGBoost find 100% of tunnel names without `dnscat.`, and their UFU false-positive rate drops from 2.7 to 3.9% to 0.1%. Logistic Regression's FPR rises from 1.7% to 3.7%. The same trees now miss SYNTHETIC dictionary-word names with a chunk number (Random Forest 94.5% -> 2.1%, XGBoost 99.0% -> 3.9%).
*Source:* `results/tables/robust_final_summary.csv`, figure `docs/figures/robust_tradeoff.png`. *Limit:* hex was chosen as a training encoding while we knew dnscat2 uses hex, so the UFU gain shows that the right augmentation transfers, not robustness to an unknown encoding.

**4. Names made of ordinary words defeat every lexical model (SYNTHETIC).**
Dictionary-word names without a number are found at 2.5% by Logistic Regression and 0% by both tree models; with a chunk number, 95 to 100%.
*Source:* `results/tables/encoding_robustness_summary.csv`. *Limit:* generated strings scored offline, cut to 41 characters; no real tool was run.

**5. REVIEW (abstention) prevents most silent misses, at a high price.**
With thresholds tuned on CIC only (policy B), Random Forest misses no UFU tunnel name, but 96.0% of them go to REVIEW instead of raising an alert, and so do 19.5% of benign names. XGBoost misses 4.0%, with 90.5% of tunnel and 36.3% of benign names in REVIEW.
*Source:* `results/tables/cross_dataset_seeds.csv` (calibration `none`). *Limit:* policy B is tuned on SYNTHETIC feature perturbations; the REVIEW load is not a measured analyst cost.

**6. The conformal guarantee holds only on unchanged traffic.**
Split conformal (policy C, alpha 0.005) covers the true class for 99.5% of clean CIC test names, as promised. On UFU, set coverage falls to 37 to 56%, and Logistic Regression sends 60.7% of benign names to REVIEW.
*Source:* `results/tables/conformal_summary.csv`. *Limit:* plain split conformal, already applied to DNS tunnelling by CONFIDERAI; not a new method. Shift-aware variants were not tested.

**7. Grouping queries into sessions did not fix the cross-lab problem.**
A per-source, per-minute session detector flags 60.4% of benign UFU sessions, because benign traffic there is far busier than in CIC (1,218 against 91 queries per minute). Rates relative to the host's own past remove those false alarms (FPR 0.09%) but also the volume signal: tunnel sessions look normal against their own history, and recall swings from 0.1% to 99.5% between seeds. A comparison with peer hosts could not be tested.
*Source:* `results/tables/session_detection_summary.csv`, `session_features_summary.csv`. *Limit:* UFU never has 4 sources active in the same minute; CIC has one client; 18 CIC captures to split.

**8. Two public datasets do not contain what their labels suggest.**
The CIC-Bell-DNS-EXF-2021 CSV files lack the exfiltration queries, so labels were rebuilt from the packet captures (251,568 tunnel queries, a rule with 0 matches in benign captures). The 3,446,975 dnscat2 queries of UFU-Do53-EXF carry 0 data bytes in either direction.
*Source:* `results/tables/phase1_domains_report.txt` (the attacker domain appears in 1 CSV row), `phase1_exfil_rule_report.txt`, `ufu_payload_audit.txt`. *Limit:* the CIC labels come from our own packet rule; CIC captures are cut at 96 bytes, so names are visible up to 41 characters only.

**9. The blind test on two new tools failed.**
With every model frozen before the download, the detectors find about 21% of distinct iodine names and 1 to 4% of dns2tcp names. The training change of finding 3 made almost no difference (iodine, Random Forest: 20.6% before, 20.9% after). Most names these tools send are short polling messages (8 characters before the domain for 79% of iodine names, 10 for 99% of dns2tcp names), and recall follows the share of long names almost exactly.
*Source:* `results/tables/blind_korving_runs.csv`, `blind_korving_summary.csv`; report section 5.12. *Limit:* no benign traffic, so recall only; it counts distinct names, not tunnels noticed; the short-name explanation was found after the test.

**10. Judging a minute of traffic instead of one name notices every lab tunnel, mostly because of volume.**
A two-layer detector, tested on each of four tools while that tool was left out of training and selection, alerts 100% of tunnels at a false-positive rate of 0.32 to 0.76% (CIC) and 0.04 to 0.12% (UFU) on benign windows. Counting distinct names alone alerts 0 to 100% of tunnels, depending on the tool, at 1.64% on UFU. A version without the name layer does as well at full speed; the name layer helps when tunnels are slowed down (SYNTHETIC, 1 query in 100: 92% against 3% of DNSExfiltrator tunnels).
*Source:* `results/tables/two_layer_summary.csv`, `two_layer_margin.csv`; report section 5.13. *Limit:* not blind, as finding 9 shaped the design. Grouping by source only misses the 1% target for two tools. The CIC figure rests on about 286 windows per seed (95% interval up to 2.7%). Lab tunnels never repeat a name, and benign lab traffic repeats often. **The low false-positive rate did not hold on a new network (finding 12).**

**11. On two new tools in a blind test, the name layer works for one and half-fails for the other.**
Frozen before the download, it flags 97.8% of dnscapy names but 56.7% of tuns names (expected: at least 90%), with 3.1% false positives on regular names that have a subdomain. It finds every long tuns name and 28% of the short numbered ones. Older models already find 94 to 99.6% of dnscapy names, and at most 39.5% of tuns names.
*Source:* `results/tables/blind_bubnov_runs.csv`, `blind_bubnov_lengths.csv`; report section 5.14. *Limit:* names only, so the tunnel layer is not tested here (see finding 12); the false-positive rate is 11.7% on regular names of 13 to 29 characters.

**12. The first blind test of the full detector failed: it finds new tunnels but raises far too many false alarms on a new network.**
Frozen before the download, it alerts 10 of 11 tunnels of four new tools (cobaltstrike 6/6, det 1/1, ozymandns 2/2, dnsshell 1/2) and all 50 tunnels of tools seen in training. But it also alerts 11.4% of benign campus windows (target: under 1%; 3.4 to 19.0% between seeds). The name layer flags 90% of long, machine-generated host names. A plain count of distinct names alerts all 11 blind tunnels with no false alarm here.
*Source:* `results/tables/blind_tu_summary_tunnels.csv`, `blind_tu_summary_benign.csv`, `blind_tu_summary_names.csv`; report section 5.15. *Limit:* few, fast tunnels from one lab; the count rule failed on other data (finding 10); the enterprise and 150-command sets are not public.

**13. Requiring both layers to agree removes most of those false alarms, but the target is still missed.**
Tested with one of eight tools and one of three networks held out together, detector v3 keeps false positives under 2% in 23 of 24 folds (campus: 0.69% on average, highest 2.73%; CIC and UFU: none). Five of eight tools reach 80% of tunnels alerted in every fold. dns2tcp (57%), dnsshell and ozymandns (1 of 2 each) do not. All misses occur when CIC is the missing network, because the thresholds then come from two busier networks.
*Source:* `results/tables/v3_summary.csv`, `v3_summary_folds.csv`, `v3_summary_captures.csv`; report section 5.16. *Limit:* not blind, as finding 12 shaped the design; three networks only; three tools have one or two tunnels. Slowed-down tunnels are often missed (SYNTHETIC). Its blind result is finding 17.

**14. DNSTunnel2026 could not be used as a blind test.**
DNSTunnel2026 was reserved unseen, with protocol and expectations committed first. Its published file holds masked numbers instead of names in all 77.7 million records, although its description promises the names. The name layer has nothing to read, so the test stopped before any score.
*Source:* `docs/blind_test_protocol_dnstunnel2026.md`, section 8; report section 5.17. *Limit:* volume and counts could still be tested on the masked ids; this was not done.

**15. A long-window layer did not solve slow tunnels, and a simple count did better.**
Detector v4 adds a layer that follows each source and domain for up to 24 hours. On SYNTHETIC word-based tunnels of 24 hours it alerts 49% (UFU held out) and 10% (Tu held out) at 1 query per minute, and 0% at 1 per 10 minutes; target 80%. It alerts every recorded tunnel of all eight tools, but also 9 to 48% of benign units in the folds without CIC. Counting distinct subdomains over 24 hours alerts 100% of the slow tunnels, with 0.22% false positives on UFU but 10.6% on Tu. v4 is not adopted.
*Source:* `results/tables/v4_summary_adversary.csv`, `v4_summary_tools.csv`, `v4_summary_cells.csv`; report section 5.19. *Limit:* not blind; slow tunnels are SYNTHETIC; false positives are counted per source, domain and hour, not per 60-second window.

**16. Counting never-repeated names keeps slow tunnels visible, but the blind target was missed by a little.**
Detector v5 is one rule: per source and registered domain, count the names queried only once in 24 hours, and alert at the 99.5th percentile of the network's first hours (at least 20). In the development test it alerts every 24-hour word tunnel (SYNTHETIC) except on Tu at 1 per 10 minutes (87.5%), with 0.09 to 0.15% false positives. In the blind test on GraphTunnel it alerts 24 of 24 recorded tunnels and 100% of the 24-hour word tunnels, but 29 of 2,612 benign units (1.11%, interval 0.77 to 1.59%; limit 1%). The target is missed.
*Source:* `results/tables/blind_graphtunnel_summary_v5.csv`, `v5_summary_*.csv`; report sections 5.20 and 5.21. *Limit:* slow tunnels are SYNTHETIC; the 29 alerts come from 6 source-domain pairs; the benign traffic is a script. Sending every name twice, or using a small fixed set of names, often escapes.

**17. Detector v3 passed its first blind test.**
On GraphTunnel the frozen v3 alerts 23 of 24 tunnels of ten tools, with the same result for all five seeds, and 0.38% of 3,815 benign windows (limits: 80% and 2%). It misses DNS-shell. Both layers are needed: the name layer alone finds 75% of the tunnels, and the volume layer alone raises 21% false positives.
*Source:* `results/tables/blind_graphtunnel_summary_v3.csv`; report section 5.21. *Limit:* fast laboratory tunnels, one benign script. v3 cannot see a tunnel that sends fewer than 5 queries a minute.

## Detector v6: persistence and rarely repeated names (development, not blind)
- **False positives under 1% in all four networks held out** (0.04 to 0.73% on ordinary traffic), because an alert now needs several high hours.
- **SYNTHETIC tunnels built to escape v5:** 80%, 100%, 49% and 80% alerted with CIC, UFU, Tu and GraphTunnel held out (v5: 20 to 52%). The 80% target is missed on Tu. A set of 16 fixed names still escapes the final rule.
- **Price:** short tunnels are missed (3 to 5% of the recorded ones are alerted), and a burst of up to three hours in every six can carry about 396 KB a day unseen. Against steady tunnels the room is 13 to 39 KB a day, 3 to 5 times less than with v5.
- The capacity metric would have helped, but it failed the length check we had fixed before, so it was not used.
- The blind test on the owner's own traffic is prepared and not done yet. Source: report section 5.22.

## Final summary (models frozen 2026-12-19)
Three values: Logistic Regression / Random Forest / XGBoost.

| Dataset | Blind? | Detector | Tool | Found | False positives | Outcome |
|---|---|---|---|---|---|---|
| UFU-Do53-EXF | independent data, thresholds fixed before | first models: LogReg / RF / XGBoost | dnscat2 | 99.95 / 70.8 / 71.5% of names | 1.7 / 2.7 / 3.9% of names | trees fail |
| UFU-Do53-EXF | **no** (hex chosen knowing dnscat2 uses it) | robust models, without "dnscat." | dnscat2 | 99.99 / 100 / 100% of names | 3.7 / 0.1 / 0.1% of names | trees repaired |
| Korving-F | yes | robust models | iodine | 20.8 / 20.9 / 20.9% of names | no benign traffic | **failed** |
| Korving-F | yes | robust models | dns2tcp | 1.0 / 2.9 / 1.1% of names | no benign traffic | **failed** |
| Bubnov v2 | yes | v2, name layer only | dnscapy | 97.8% of names | 3.1% of names | expectation met |
| Bubnov v2 | yes | v2, name layer only | tuns | 56.7% of names | 3.1% of names | **expectation (90%) missed** |
| Tu et al. | yes | v2, both layers | cobaltstrike, det, dnsshell, ozymandns | 10 of 11 tunnels | 11.4% of campus windows | **target missed** |
| DNSTunnel2026 | **not scored** | v3, both layers | SmoothFlow | none | none | names are masked in the published file |
| GraphTunnel | yes | **v3, both layers (AND)** | 10 tools, 3 of them new | 23 of 24 tunnels | 0.38% of windows | **target met** |
| GraphTunnel | yes | v5, 24-hour count | same | 24 of 24 tunnels | 1.11% of source-domain-hours | **target missed (limit 1%)** |

Detector v3, one tool and one network held out together (**not blind**):

| Held-out tool (tunnels) | Alerted without CIC | without UFU | without Tu campus | Highest false-positive rate | Target |
|---|---|---|---|---|---|
| DNSExfiltrator (13) | 100% | 100% | 100% | 0.24% | met |
| cobaltstrike (6) | 100% | 100% | 100% | 0.18% | met |
| det (1) | 100% | 100% | 100% | 0.20% | met |
| iodine (132) | 84.4% | 100% | 100% | 0.19% | met |
| dnscat2 (21) | 81.0% | 100% | 100% | 0.24% | met |
| dns2tcp (36) | 57.2% | 100% | 100% | 1.01% | **missed** |
| dnsshell (2) | 50% | 100% | 100% | 2.73% | **missed** |
| ozymandns (2) | 50% | 100% | 100% | 0.77% | **missed** |

Detector v4, SYNTHETIC word-based tunnels of 24 hours (**not blind**; target: 80% alerted, false positives under 1% per source, domain and hour; **missed, v4 is not adopted**):

| Missing network | Rate | v4 | Count rule | v3 | False positives: v4 / count rule / v3 |
|---|---|---|---|---|---|
| UFU | 1 per minute | 48.7% | 100% | 0% | 0.12 / 0.22 / 0.00% |
| UFU | 1 per 10 minutes | 0% | 100% | 0% | same |
| Tu | 1 per minute | 10.1% | 100% | 0% | 0.23 / 10.6 / 0.44% |
| Tu | 1 per 10 minutes | 0% | 100% | 0% | same |
| CIC | 1 per minute | 84.2% | 100% | 0% | 19.9 / 0.00 / 0.00% |
| CIC | 1 per 10 minutes | 95.6% | 100% | 0% | same |

Detector v5, SYNTHETIC word-based tunnels of 24 hours (target: 95% alerted, false positives under 1% per source, domain and hour):

| Network | Blind? | 1 per minute | 1 per 10 minutes | False positives |
|---|---|---|---|---|
| CIC held out | no | 100% | 100% | 0.09% |
| UFU held out | no | 100% | 100% | 0.12% |
| Tu held out | no | 100% | 87.5% | 0.15% |
| GraphTunnel | **yes** | 100% | 100% | **1.11%** |

- **Detector v3 has passed one blind test** (GraphTunnel: 23 of 24 fast laboratory tunnels, 0.38% false positives). The benign traffic there is a script that queries popular domains, not people. In the development test above, v3 missed its target for three of eight tools.
- v2 failed its blind test on false alarms (Tu et al.), and v5 missed its target by a little (GraphTunnel: 1.11% false positives, limit 1%).
- "Names" and "tunnels" are different units: a detector can miss most names of a tunnel and still notice it. Rows with different units must not be compared.
- All tunnels come from laboratories. Three tools have one or two tunnels, so one tunnel is 50 or 100 points.
- v3 depends on the networks that set its thresholds, and it often misses slow tunnels (SYNTHETIC test).
- The Tu captures have no licence yet. They are never redistributed, and no trained model is published.
Source: `results/tables/final_blind_tests.csv` and `final_v3_tools.csv`, written by `python -m src.experiments.final_summary`.

Cost (for context): calibration and REVIEW add about 0.1 ms per 1,000 queries; SHAP is the only expensive part (`results/tables/benchmark_*.csv`).
