# Two-layer detector: plan fixed before any model was fitted (2026-12-18)

Approved by the user on 2026-12-18. Korving-F is no longer unseen (blind test cd9e153), so it may be used for training. Any later change is a new commit that gives the reason and says whether results had been seen.

## 1. Target
In leave-one-tool-out, for **every** tool: at least **80% of tunnels alerted**, with FPR **under 1% on benign windows with at least 5 queries, in CIC and in UFU separately**. A missed target is reported as missed.

## 2. Facts checked before fixing the rules (counts only, no model)
- Only Korving-F tunnels show a query suffix. CIC names are cut at 41 characters; UFU's dnscat2 ran without a domain.
- CIC loses the query type for exactly the attack names, so qtype cannot be a feature there.
- Benign traffic exists only in CIC (6 captures, 905 eligible suffix windows) and UFU (6 captures, 63,580). One CIC false alarm therefore weighs 0.2 to 0.5 points of FPR in a test split: CIC results are given with counts and 95% Wilson intervals.
- Benign UFU windows reach 218 to 416 distinct names per suffix and minute (99th percentile per capture). CIC tunnels send about 117 and UFU's about 60. A count rule alone cannot separate these.

## 3. Units
- **Suffix**: the last two labels if the last label is 2 to 24 letters or punycode, else no suffix ("-"). This uses the name only, never the label. Names without a suffix form one group per source. The group kind is never a feature.
- **Subdomain part**: the name without its suffix, cut to 41 characters. The literal `dnscat.` is removed from UFU tunnel names everywhere. A name with an empty subdomain part scores 0 in Layer A.
- **Window**: (capture, source, suffix, 60 s). Eligible: at least 5 queries. Only eligible windows can alert. In Korving-F the source is the tunnel client; queries forwarded by the DNS server are ignored.
- **Tunnel**: one CIC attack capture (12), one UFU exfiltration capture (4), one Korving-F scenario (iodine 96, dns2tcp 32, dnscat2 8). Alerted = at least one window alerts.
- For memory: at most 300 eligible windows per tunnel and 5,000 per benign capture, drawn with seed 42. Background queries in exfiltration captures are not benign test data; they are left out.
- **Source-only variant**: the same pipeline with key (capture, source, 60 s), always reported next to the main one.

## 4. Layer A (per name)
- Features: the six `ci_*` features and `bigram_llh` of the subdomain part, plus new candidates `max_consonant_run`, `alternation` (letter/digit switches per position) and `rare_bigram_share` (share of transitions below the 5th percentile of benign training transitions). New candidates with |Spearman rho| >= 0.7 against the length of the subdomain part on benign training names are dropped. No length, address, time or `art_*` feature.
- Training names: at most 60,000 per tool (even over its tunnels) and 60,000 benign per lab with a non-empty subdomain part, plus SYNTHETIC hex and base32 names (as many as the mean per tool). Classes and tools are weighted equally.
- Configurations: Logistic Regression C 0.1 or 1; XGBoost 200 trees, depth 3 or 6. Name threshold 0.5.

## 5. Layer B (per window)
- Features: log flagged distinct names, share of flagged distinct names, mean Layer A score, log distinct names, distinct/total ratio, log query rate over the active time.
- Configurations: Logistic Regression C 1; XGBoost 100 trees depth 3; the same with increasing constraints on the three Layer A features.
- To avoid optimistic inputs, the training windows of tool t are scored by a Layer A fitted without tool t, and Layer A and Layer B use different benign captures.
- Ablations: short-name share (8 to 12 characters) added; qtype mix added (UFU and Korving-F only).

## 6. Splits, selection, thresholds
- Benign captures per lab and seed: 2 for Layer A, 1 for Layer B, 1 for validation, 2 for test. One permutation (seed 42) rotated by one position per seed, so five seeds test every capture.
- Outer folds: DNSExfiltrator, dnscat2 (UFU and Korving-F together), iodine, dns2tcp; seeds 42 to 46.
- Inner selection, on the three training tools only: fit on two, score the third. Score = worst inner tool's window recall (mean over its tunnels), averaged over seeds; ties go to the simpler configuration. The choices are written to `results/tables/two_layer_selection.json` and committed **before** the outer test.
- Alert threshold: the lowest score with FPR <= 0.5% on the eligible validation windows of **each** lab. The same rule sets the thresholds of all baselines.

## 7. Baselines and reports
- **Count rule**: alert if distinct names in the window >= N, N chosen by the threshold rule above. Reported per tool: how far the final detector beats it, as the difference in tunnels alerted and in window recall, both at the locked thresholds (with both FPRs) and at equal test FPR of 1%.
- Also: Layer A alone (number of flagged names), Layer B without the Layer A features, training without SYNTHETIC names.
- Per tool: tunnels alerted, window recall, per-name recall, per-name FPR on non-empty subdomain parts, FPR on eligible and on all windows, alerts per client-hour, Brier, ECE and REVIEW share (threshold rule of policy B, fitted on inner held-out windows).
- Slow tunnels, SYNTHETIC: test tunnels thinned at random to 1/10 and 1/100 of their queries.
- Outer test run once; raw tables committed before interpretation.

## 8. Limits known now
- iodine and dns2tcp are not blind: their failure shaped this design. dnscat2 and the hex names have the history given in report section 5.11.
- Tool and lab are confounded: Korving-F has no benign traffic.
- 12 DNSExfiltrator tunnels, all from one client. Lab tunnels are fast; a met target says nothing about slow ones.
- In CIC the no-suffix group holds only attack names, because only those are cut. The source-only variant shows how much this helps.
