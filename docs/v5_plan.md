# Detector v5: plan and expectations fixed before any v5 code (2026-12-19)

Requested by the user on 2026-12-19. Goal: keep the 100% of the count rule on slow word tunnels and bring false positives under 1%. v1 to v4 stay unchanged. The v4 results are known, so **the outer test here is development, and the blind test of section 7 is the final judgement**. Any later change is a new commit that gives the reason and says which results had been seen.

## 1. Facts measured before this plan (benign traffic only, no tunnel, no model)
- A **never-repeated name** is a full name whose queries in the network in the last 24 h all lie within one minute (retries and A/AAAA pairs count once). Units are those of v4: one source, one registered domain, one active hour, at least 5 queries in 24 h.
- 24 h count per unit, highest value: CIC 24; UFU 9, except three domains with up to 139,663; Tu daily 131 (99.5% of units at 22 or less); Tu ALEXA, a crawl of popular sites, 151 (99.5%: 128).
- Units at 60 or more: CIC none, UFU about 0.1%, Tu daily 0.1%, ALEXA 2.9%. A tunnel at 1 per 10 minutes sends 144 names in 24 h and 36 in 6 h.
- High-churn domains (20 or more such names) barely overlap: one is shared by UFU and Tu, none with CIC. **A whitelist learned on one network will help little on another.**
- These counts come from all three networks and shaped the floor and the candidates below. One more reason why the outer test is not independent.

## 2. Features
- For 1, 6 and 24 h: `n_W`, the number of never-repeated names the source sent to the domain in the last W hours.
- **Per-network baseline.** A site is one place of recording, its captures in time order: CIC, UFU, Tu daily, Tu ALEXA. Its baseline is the first half of its recorded hours, at most 24. `Q_W` is the 99.5th percentile of `n_W` over the baseline units of the site. Baseline units are never scored.
- **Feature:** `excess_W` = log2 of `n_W` over max(20, `Q_W`), and 0 below 1. The floor of 20 names is there because some networks have a percentile of 0, and fewer names carry very little data.
- This is a change of setting: v5 needs some hours of traffic of the new network, without labels, assumed clean. v3 and v4 did not. Section 5 tests a baseline that is not clean.
- **No repeat ratio, no byte count, no popularity, no length, address, query type or clock time.** Shortcut check: |Spearman rho| under 0.7 with mean name length in every benign training site, or the feature is dropped; and a test that the features stay identical when every name is replaced by a code of fixed length.

## 3. Whitelist
- Registered domains with `n_24` of 20 or more in at least two hours of the benign traffic of the **training networks only**. Units of these domains never alert.
- Thresholds must not profit from it: for a training network, the whitelist comes from the other training networks.
- Cost, reported: a tunnel inside a whitelisted domain is not seen. Tenants of cloud suffixes in the Public Suffix List count as separate domains.

## 4. Detector, candidates and selection
- Candidates, simplest first: alert if `n_24` reaches m × max(20, `Q_24`), m = 1, 2, 3; the same for any of the three windows; Logistic Regression (C 1) and XGBoost (100 trees, depth 3, increasing in each feature) on the three features, with the lowest threshold that keeps 0.5% FPR in every training network.
- **Training tunnels for the models:** recorded, and replayed at 1 per minute and 1 per 10 minutes for up to 24 h (SYNTHETIC timing). **Every replay is mixed with 0.5 to 3 ordinary repeated lookups per tunnel query to the same domain.** Weights as in v4. No word-based name in training or selection.
- **Selection, seeds 42 to 44, inside every outer fold:** train on one network without one more tool, then measure on the other network (its own baseline, not used for training or threshold) **both** the share of tunnels of that tool alerted, mean of the three versions, **and** the FPR. For the final detector, two networks train and the third is measured.
- Order: FPR under 1% in every measured network; then worst tool; then mean; then lowest worst FPR; then the simpler one. If no candidate passes, the lowest worst FPR wins.
- A tunnel counts as alerted in Tu only if it alerts against the baseline of both Tu sites.
- v5 is this long layer alone. v3 keeps the minute scale; both are scored side by side in the blind test.

## 5. Outer test, run once
- 24 folds (8 tools × 3 networks), seeds 42 to 46. FPR = share of benign units after the baseline that alert, per network; also per site, and alerted (source, domain) pairs per day.
- **New SYNTHETIC word tunnels, seed 2027:** the cells of v4 (four styles, 1 per minute or per 10 minutes, 6 or 24 h), alone, with one ordinary lookup per payload name, or with three.
- **Hard set, apart:** five domains in turn; 64 fixed names; every name sent again 10 minutes to 2 hours later (`double`); a popular domain of a Tu daily client; and a **dirty baseline** that already holds one word tunnel at 1 per 10 minutes.
- Compared on the same units: count rule of v4 (distinct names in 24 h, 1%); v5 without whitelist; never-repeated names in 24 h without baseline (0.5%). v3 and v4 are quoted from their own tests.
- **Target A:** for each tool, at least 80% of recorded tunnels alerted in the worst network and FPR under 1% in every fold.
- **Target B:** word tunnels of 24 h, each rate, each of the three networks held out: at least 95% alerted and FPR under 1%.

## 6. Expectations, written now
- Selected: the 24 h rule with m = 2, not a model. Target A and Target B met.
- Word tunnels: 1 per minute 100% for 6 and 24 h; 1 per 10 minutes 24 h at least 95%, 6 h under 10% (36 names are too few). Ordinary lookups change nothing.
- FPR: CIC under 0.5%, UFU 0.1 to 0.4%, Tu 0.2 to 0.9%; ALEXA alone 1 to 6%.
- Whitelist: less than 0.1 points of FPR. Count rule: 100% of slow tunnels, over 5% FPR on Tu.
- Hard set: five domains alerted at 1 per minute, missed at 1 per 10 minutes; fixed set and `double` missed. **Sending each name twice defeats v5 completely.** Shared domain at least 80% at 24 h. Dirty baseline: no effect on Tu daily, 1-per-10-minutes tunnels missed on CIC.

## 7. Blind test
- **GraphTunnel** (Gao et al., IEEE TIFS 2024, doi:10.1109/TIFS.2024.3443596, github.com/ggyggy666/DNS-Tunnel-Datasets). The only candidate with readable names in both benign and tunnel captures. No licence file; the README asks for citation. Used for evaluation only and never redistributed, as decided by the user.
- Seen before today: file names, sizes, README, and the 24-byte headers of four files. None of its files is identical to one of Tu et al.
- Protocol, expectations and code are committed before the download, after the outer test. One scoring run. v3 (final, frozen) is scored on the same captures; this would be its first blind result.
- Domainator is attack-only and stays unseen for later.

## 8. Limits known now
Slow and word-based tunnels are SYNTHETIC. The GraphTunnel benign traffic is a crawl of popular domains by a machine, about 14 hours in two days, not real users. Tu daily remains the only long traffic of real users. Counting never-repeated names per domain is an old idea; no novelty is claimed.
