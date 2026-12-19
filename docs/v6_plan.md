# Detector v6: plan and expectations fixed before any v6 code (2026-12-19)

Requested by the user on 2026-12-19, two-day budget. v1 to v5 stay unchanged. **GraphTunnel is now seen and becomes development data.** The final judgement is the test on the owner's own traffic (section 7). Any later change is a new commit that gives the reason and says which results had been seen.

## 1. The three gaps of v5
1. False positives: 1.11% on GraphTunnel, limit 1%.
2. Evasion: sending each name twice, or reusing a small set of names, defeats v5 completely.
3. No test on the traffic of a real user recorded for this purpose.

## 2. Unit and counts
Unit, baseline and whitelist are those of v5: one source, one registered domain, one active hour, at least 5 queries in 24 h; baseline = first half of the recorded hours, at most 24, assumed clean and never scored.
- A **visit** is a query of a name; queries of one name that follow each other by less than a minute are a run, and a run counts one visit per minute it lasts.
- **`rare_r`**: names the source sent to the domain in the last 24 h that had 1 to r visits in the whole network in those 24 h. r = 1, 2, 3 or 5. `rare_1` is the count of v5.
- **`info`: estimated distinct information, in bits per day.** With D distinct names and V visits of the unit in 24 h: `info = 25.85 × D + (V − D) × H`. 25.85 bits is what two random words of a 7,776-word list carry. H is the entropy in bits of the names over the visits: the choice of which known name is sent again also carries data.
- It is an estimate for a word encoder. It uses no name content and no length, so a tunnel with long random names carries more than `info` says. Repeats within a minute count once, so fast reuse is underestimated.
- Limits per network: `max(20, 99.5th percentile of the baseline)` for `rare_r`, `max(517 bits, 99.5th percentile)` for `info` (517 = 20 names).
- Never a feature: address, clock time, length, query type, suffix, network. Shortcut check of v5: a count with |Spearman rho| of 0.7 or more with mean name length in a benign site is dropped.

## 3. Persistence
- A unit is **high** when its statistic reaches m times the limit. It **alerts** when it is high and at least k units of the same source and domain in the last N clock hours, itself included, are high.
- Hours without a query to the domain are no units and cannot count.
- **Known cost, accepted now:** a tunnel that is active in fewer than k hours is never alerted by v6, whatever its volume. v3 covers the scale of minutes. Section 6 measures what passes both.

## 4. Candidates and selection
- Statistic: `rare_r` alone (r = 1, 2, 3, 5), `info` alone, or `rare_r` **or** `info`: 9. m = 1 or 2. (k, N) = (2, 3), (2, 6), (3, 6), (4, 6), (3, 12), (6, 12), (6, 24), (12, 24). Together 144 rules. Nothing is trained.
- **Development networks: CIC, UFU, Tu, GraphTunnel.** The whitelist used on a network comes from the other networks only.
- **Development tunnels, all SYNTHETIC:** the adversarial set of section 5 with seed 2029, and the mixed replays of v5 of the 8 recorded tools at 1 per minute and 1 per 10 minutes (seeds 42 to 44). Word names take part in the selection this time; the later tests use other seeds.
- A tunnel counts as alerted in a network only if it alerts against the limits of every site of it.
- **Order:** FPR under **0.5%** in every measured network (half of the target, because v5 went from 0.15% in development to 1.11% blind); then the highest share of adversarial tunnels in the worst network; then of replayed tools; then the lowest worst FPR; then the simpler rule. If none is under 0.5%, the lowest worst FPR wins.
- Rules without persistence (k = 1) are measured for comparison and can never be chosen.

## 5. Adversarial set
Two random words per name, 24 h, 20 tunnels per cell, times jittered by 30%, each with 0 to 1 ordinary lookup per tunnel query:
- `once`: every name new, in one of the four word styles of v4. `twice` and `three_times`: every name sent again 10 minutes to 2 hours later, once or twice. `set_64` and `set_16`: a fixed set of names used again and again.
- Queries sent: 1 per minute, 1 per 5 minutes, 1 per 10 minutes. The repeats are part of this rate.
- 15 cells, 300 tunnels.

## 6. Outer test, run once after the selection is committed
- **Leave one network out:** the rule is selected again on three networks and measured on the fourth. Adversarial seed 2030, replay seeds 45 and 46. v5 and v6 on the same units; the recorded short tunnels of the 8 tools are reported apart.
- Targets in development: FPR under 1% in each held-out network; at least 80% of the 300 adversarial tunnels alerted in each.
- **Capacity report:** the most bytes per day that stay under the limits of v6, for each network and strategy (new names, names repeated, fixed set), found by search with the real detector, for two-word names (25.85 bits) and for names filled to the DNS limit (about 1,100 bits). Also the paths v6 does not close: a burst in fewer than k hours, many domains in turn, a whitelisted domain. A byte figure is a limit of this rule, not a guarantee.

## 7. Final blind test: the owner's own traffic
- The log and script prepared earlier today stay (`scripts/own_capture.ps1`; time and name only, git-ignored). No capture exists yet. The protocol `docs/blind_test_protocol_own.md` is amended **before the capture**: v6 is added, and the adversarial set is injected only at the final scoring, with **seed 20261219** fixed there.
- **Targets for v6: FPR under 1% of units, and at least 80% of the injected tunnels alerted.** v3 and v5 keep their own targets and are scored on the same data. One scoring run, raw results committed before the interpretation, no refit afterwards.

## 8. Expectations, written now
- Selected: `rare_2` or `rare_3` **or** `info`, m = 1, persistence of 3 to 6 hours.
- Persistence lowers FPR by a third to a half, not more: a domain that uses new names all day is persistent by nature.
- FPR of v6 held out: CIC, UFU and Tu under 0.5%; GraphTunnel 0.4 to 1.2%.
- `once`, `twice`, `three_times`: over 95% at 1 per minute and 1 per 5 minutes, 60 to 100% at 1 per 10 minutes. `set_64`: alerted at 1 per minute, missed at 1 per 10 minutes. `set_16`: mostly missed below 1 per minute. Together 70 to 85%, so the 80% target is about even.
- v5 on the same set: 25 to 40%.
- Recorded short tunnels: v6 misses almost all of them, because they last less than k hours.
- Capacity: 20 to 150 names a day, so 60 to 500 bytes with words, 3 to 20 KB with names filled to the limit.

## 9. Limits known now
Every slow and adversarial tunnel is SYNTHETIC and written by the project itself. An attacker who knows v6 can use several domains, bursts or a whitelisted domain. One PC is one example. Counting rare names, persistence and capacity bounds are known ideas; no novelty is claimed.
