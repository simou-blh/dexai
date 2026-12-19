# Detector v4: plan and expectations fixed before any code (2026-12-19)

Approved by the user on 2026-12-19, with: 0.5% + 0.5% false-positive budget, real tunnel names replayed slowly in training, and a licence request to the Domainator authors (drafted, sent by the user only). v3 stays frozen and is the comparison. Goal: notice low-and-slow tunnels that use ordinary words. Any later change is a new commit that gives the reason and says whether results had been seen.

## 1. Facts measured before this plan (counts only, no model)
- Benign recordings: CIC up to 9.4 h (1 client), UFU 6 to 24 h and one of 117 h (2 to 101 clients), Tu daily 51.5 h once the three consecutive files are joined (about 60 clients), Tu ALEXA 9.6 h (1 client).
- Real tunnels are short: median 3 minutes (Tu) and 1 minute (Korving-F). **Only SYNTHETIC data can test slow tunnels.**
- Distinct subdomains per (source, domain) exceeded by 1% of benign groups: in 1 h CIC 67, UFU 5,232, Tu daily 75; in 6 h 161, 35, 63; in 24 h UFU 16, Tu daily 64. A tunnel sends 60 / 360 / 1,440 names at 1 per minute and 6 / 36 / 144 at 1 per 10 minutes.

## 2. Long-window layer
- **Unit:** one source, one registered domain, one hour of the capture in which the source queried the domain, if it sent at least 5 queries to it in the 24 h up to the end of that hour. Windows look back 1, 6 and 24 h; when a capture is shorter, they hold what exists.
- Registered domain: Public Suffix List (version of 2026-12-17, both sections, MPL 2.0, kept in the repository). Names whose last label is not a possible top-level domain form one group per source, as in v3.
- **Features** (10): for each window, log of new subdomains (not queried by anyone in the network in the 24 h before), log of total subdomain bytes (each name cut at 41 characters), and repeat ratio (share of queries that are not new); and once, for 24 h, domain popularity: the share of the other active clients that queried the domain. With one client it is 0, so rarity says nothing there.
- Never a feature: destination address, query type, clock time, source, domain, network.
- **Shortcut check:** a feature is dropped if |Spearman rho| with the mean name length of the unit is 0.7 or more in any benign training network.
- **Training:** tunnels of the training tools as recorded, and the same query sequences replayed at 1 per minute and 1 per 10 minutes for up to 24 h with 20% random spacing (SYNTHETIC timing, real names). Tools weigh the same; in a tool the three versions weigh the same, and in a version every tunnel. Networks weigh the same. No word-based name is used in training or selection.
- Candidates, simplest first: Logistic Regression (C 1); XGBoost, 100 trees, depth 3, with fixed directions (more new names and bytes up, more repeats and popularity down).

## 3. The detector
- **v4 alerts if the short layers or the long layer alert.** Short layers: those of v3, same configurations and data, AND rule, threshold for 0.5% FPR instead of 1%. Long layer: threshold for 0.5% of units. Thresholds are the lowest values that keep the budget in every training network, on benign data scored without its own network.
- Compared with: v3 unchanged (1%); long layer alone (1%); **count rule**: distinct subdomains per source and domain in 24 h (1%); v4 without popularity (ablation).

## 4. SYNTHETIC adversarial set (seed 2026)
- Words from the EFF large word list (CC BY 4.0, 7,776 words, kept in the repository). 25 tunnels per cell.
- **Main set:** four styles (one word; two words with a hyphen; three words as labels; service name plus word) × 1 per minute or 1 per 10 minutes with 30% random spacing × 6 or 24 h × alone or with as many ordinary repeated lookups (www, mail, api, cdn, bare domain) to the same domain.
- **Hard set, reported apart:** five domains in turn; a fixed set of 64 names; and a popular benign domain shared with real clients of UFU or Tu, inside the traffic of a client that uses it.
- For a domain of its own, mixing with the client's other traffic changes nothing, because units are per domain. Only lookups to the same domain matter, so these are what is mixed.
- The generator is committed before any model is trained. It is scored once, in the outer test.

## 5. Evaluation
- Outer: the 24 folds of v3 (tool × network), seeds 42 to 46. Selection of the long layer: inside the folds as in v3 (one more tool held out, one network to train, one to set the threshold), seeds 42 to 44, score = worst tool, then mean, then the simpler model; the measure is the mean share of tunnels alerted over the three versions. Locked and committed before the outer test, which runs once.
- **False positives:** share of benign units of the held-out network alerted by any layer. A short alert marks the units of its source, suffix and hour. Also per capture, and alerted (source, domain) pairs per client and day.
- A tunnel is alerted if at least one unit or window alerts. Also the time to the first alert.
- A gate: the short layers must reproduce the v3 outer results exactly, or nothing is reported.
- **Target A:** for every one of the 8 tools, at least 80% of recorded tunnels alerted in the worst of its three network folds, and FPR under 1% in each fold.
- **Target B:** on the main adversarial set, 24 h, at each rate and for UFU and Tu held out separately, at least 80% alerted (mean over tool folds and seeds), with the same FPR limit on that network.

## 6. Expectations, written now
| Main adversarial set | v4 | Count rule | v3 |
|---|---|---|---|
| 1 per minute, 24 h | at least 95% | at least 90% | 0% |
| 1 per minute, 6 h | 80 to 95% | 70 to 95% | 0% |
| 1 per 10 minutes, 24 h | 30 to 75% | 10 to 60% | 0% |
| 1 per 10 minutes, 6 h | under 20% | under 10% | 0% |

- v3 can only act if 5 queries fall in one minute, so it stays at or near 0%.
- **Target B met at 1 per minute, missed at 1 per 10 minutes. Target A missed:** dns2tcp, dnsshell and ozymandns stay near 50 to 57%, and the tighter budget may lower iodine and dnscat2.
- FPR: CIC and UFU under 1%, Tu 0.5 to 2%; at least one fold over 1%.
- The count rule comes close to v4. If it matches v4, the long layer is not worth its complexity, and this is reported.
- Total bytes may fail the shortcut check. Hard set: mostly missed at 1 per 10 minutes; the fixed set of names missed at both rates.

## 7. Limits known now
Not a blind test. Slow and word-based tunnels are SYNTHETIC. UFU benign traffic is made in a laboratory; Tu daily is the only long benign traffic of real users, has no licence yet, and is 51 h from one campus. CIC cannot show 24 h behaviour. Every tunnel has one client, so popularity may be a laboratory artefact: hence its ablation. Long windows against low-throughput exfiltration are published (arXiv:1709.08395); no novelty is claimed.

## 8. Blind-test candidates (public pages read 2026-12-19, nothing downloaded)
| Dataset | Licence | Use |
|---|---|---|
| Petrov et al., Domainator (github.com/dreamingdust/domainator-dataset, ARES 2025) | none found; request drafted | best attack set: Saitama, RogueRobin, Symbiote, pcaps; no benign traffic |
| TI-2016 (doi:10.21227/9ync-vv09) | not visible, IEEE login | best benign set: campus, 4,000 hosts, 10 days, about 85 GB |
| Žiža et al. v4 (doi:10.17632/c4n7fckkz3.4) | CC BY 4.0 | ISP traffic, tunnel with random waits; readable names not confirmed |
| GraphTunnel | none found | a few more tools |
| Kaggle, Daumel | to confirm | built from other pcaps, may overlap training data |

Not suitable: DNSTunnel2026 (masked), LANL (anonymised names), User DNS Fingerprint (features only), DNS Threats (no times). No public set with word-based tunnels was found.

## 9. Changes after approval
- **Change 1 (2026-12-19, before any model was trained or any score seen).** The `shared_domain` cells of the hard set need 25 (client, domain) pairs whose domain is used by at least three clients in 24 h. UFU has only 6 such pairs, so the table builder stopped. The pairs are now reused with new start hours when there are fewer than 25. The UFU cells of `shared_domain` therefore rest on 6 pairs and say little; Tu has 2,825. The hard set is not part of Target B.
- Precision of wording: an adversarial tunnel inside a real client's traffic counts as alerted only in an hour that does not alert without the tunnel.
