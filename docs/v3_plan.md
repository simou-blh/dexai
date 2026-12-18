# Detector v3: plan fixed before any code or download (2026-12-18)

Approved by the user on 2026-12-18. Reason for v3: the blind test of report section 5.15 failed on false alarms, because the name layer flagged long machine-generated host names. The Tu et al. captures are now seen. Any later change is a new commit that gives the reason and says whether results had been seen.

## 1. Target
Grouping by source and suffix, AND rule, for **every one of the 8 tools**: at least **80% of tunnels alerted in the worst of its three network folds**, and **FPR under 2% on eligible benign windows of every held-out network**. Strict reading: the FPR limit must hold in each of the 24 outer folds (mean over seeds). The mean over folds is reported too. A missed target is reported as missed.

## 2. Data
- **Networks** (benign windows and names): CIC (6 captures), UFU (6), Tu campus (ALEXA and three daily captures; one network, also reported apart).
- **Public host names** (names only, no windows): DomainRadar, two sources: CESNET network names and Cisco Umbrella names ([dataset_domainradar.md](dataset_domainradar.md), CC BY 4.0).
- **Tunnels**: iodine 132, dns2tcp 36, dnscat2 21, DNSExfiltrator 13, cobaltstrike 6, dnsshell 2, ozymandns 2, det 1. One capture or scenario is one tunnel.
- Facts known before this plan: names with 30 or more characters before the suffix and at least 20% digits are 65% of ALEXA names, 6% of Tu daily names, 0.2% of UFU names and almost none of CIC's.
- Units as in [two_layer_plan.md](two_layer_plan.md), section 3: same suffix rule, 41-character cut, 60-second windows, eligible from 5 queries, at most 300 eligible windows per tunnel and 5,000 per benign capture (seed 42). Sampled benign windows are weighted back to the number of eligible windows.

## 3. The two layers
- **Name model**: the same ten name features and length shortcut check as Layer A. Training names: at most 30,000 per tool (even over tunnels) and 30,000 per benign source (CIC, UFU, Tu daily, Tu ALEXA, CESNET, Umbrella; even over captures), plus SYNTHETIC hex and base32 names as before. Classes, tools and sources are weighted equally. The character model is fitted on the benign training names only. Candidates, simplest first: Logistic Regression C 0.1, C 1, XGBoost 200 trees depth 3.
- **Name layer of a window** (fixed formula, nothing fitted): sum of the name scores over the distinct names, divided by (distinct names + 5). It rises with the share and with the number of suspicious names. A name with an empty subdomain part scores 0.
- **Volume layer of a window**: model on log distinct names, distinct/total ratio and log query rate, fitted on tunnel windows and benign windows of the training networks; tools and networks weighted equally. Candidates, simplest first: Logistic Regression C 1, XGBoost 100 trees depth 3 with increasing constraints.
- No address, time, length, query type, suffix or network is a feature.

## 4. Rules
- **Percentiles.** Each benign training window is scored by models fitted without its network. Each layer's score is replaced by the share of these windows (networks weighted equally) with a lower score.
- **AND** (main rule, fixed now): the lower of the two percentiles. **OR**: the higher. Also: name layer only, volume layer only, count rule (distinct names). The main rule is not changed after the test, whatever the comparison shows.
- **Threshold** of every rule: the lowest value with FPR at most 1% on the windows above, in each training network separately.

## 5. Outer test
- 24 folds: one tool and one network held out together; five seeds (42 to 46). All captures of the held-out tool are left out, from every lab.
- Names of the held-out network are removed from all training names (exact full name). When a training network is scored for percentiles and thresholds, its names are removed as well.
- Run once, after the selection is committed. Raw tables are committed before interpretation.
- Reported: tunnels alerted, window recall, FPR per network, per fold and per capture, alerts per client-hour, 95% Wilson intervals, per-name recall and FPR, results per lab, source-only grouping, slow tunnels at 1/10 and 1/100 (SYNTHETIC).
- Ablations, AND rule: without the public names; stricter overlap check (training names that share a suffix with the held-out network removed as well, thresholds unchanged).

## 6. Inner selection
- Three seeds (42 to 44), to save time. Inside each outer fold, with training tools S (7) and networks a, b: hold out one more tool h of S and one of the two networks n; fit on the other six tools, the other network and the public names.
- Measure: window recall of h (mean over its tunnels) for the AND rule, at the threshold with 1% FPR on n.
- Score of a configuration: mean over networks and seeds, then the worst tool; ties (three decimals) go to the higher mean over tools, then to the simpler name model, then the simpler volume model.
- The final detector uses the same rule over all inner runs. All choices go to `results/tables/v3_selection.json`, committed before the outer test.

## 7. Final detector and blind test
Fitted on all 8 tools, the three networks and the public names; percentiles and thresholds from leave-one-network-out scores. Then frozen. The final blind test is **DNSTunnel2026** (doi:10.5281/zenodo.23326431, CC BY 4.0), reserved and unseen: only its public description has been read. A separate protocol is committed first, and the user decides on the download.

## 8. Expectations, written now
Main grouping, AND rule, worst network fold:
- iodine, dns2tcp, dnscat2, DNSExfiltrator, cobaltstrike, det, ozymandns: at least 95% of tunnels alerted.
- **dnsshell: 1 of 2 (50%), target missed.** One of its tunnels sends plain numbers, which the name layer scores as harmless, and AND cannot alert without it.
- FPR: CIC under 2%, UFU under 1%. Tu campus 0.5 to 3%: ALEXA under 5% (52.5% before), daily 0.5 to 3%. I expect at least one fold over 2%.
- So I expect the full target to be missed.
- OR: highest recall and FPR over 5% on Tu campus. Volume only: all tunnels, FPR 1 to 5% on Tu campus. Count rule: misses most DNSExfiltrator and dnscat2 tunnels.
- Source-only grouping: FPR over 2% on Tu campus.
- Without the public names: higher per-name FPR on Tu campus.
- Per-name recall lower than before for short and digit-only names, because more digit-heavy benign names are in training.

## 9. Limits known now
Not a blind test: the Tu failure shaped the design. Only three networks, so each threshold rests on two. det, dnsshell and ozymandns have one or two tunnels. Nearly all tunnels are fast. The Tu captures have no licence: if the authors refuse, the results fall back to the folds that hold out Tu campus, retrained without Tu tunnels. No trained model is published.
