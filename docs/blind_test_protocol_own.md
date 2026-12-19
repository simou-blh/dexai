# Blind-test protocol: the owner's own traffic (detectors v3, v5 and v6)

Written and committed on 2026-12-19, before any capture. **Amended the same day, still before any capture**, at the owner's request: detector v6 and the injected tunnels are added. The targets and rules of v3 and v5 are unchanged. v3 and v5 were not changed after GraphTunnel; v6 was developed with GraphTunnel as seen data (`docs/v6_plan.md`). All three are frozen now, and nothing will be changed after this test.

## 1. Data
- DNS queries of one Windows PC in normal use by the project owner, recorded with `scripts/own_capture.ps1`. The log holds two columns, time and name. No address, port, query type or answer is stored. Windows keeps the DNS packets (port 53, at most 400 bytes) in a temporary file for up to 15 minutes; the file is then reduced to times and names and deleted.
- **The log is private.** It stays in `data/raw/own_capture/` (git-ignored) and is never redistributed. Only counts and rates are published: no name, no domain, no times of day. The owner can delete it after the test.
- Addresses are never features, here or anywhere. Both detectors need a client only to group queries; here there is one client.
- Nobody has seen this traffic as data. The project's own downloads and tests should not run during the capture.

## 2. Rules
- **Length: the first 48 recorded hours.** An hour counts from the first query, and is recorded when it holds at least one query. Time asleep or switched off does not count, so the capture can take several days. Later hours are dropped. Scoring refuses to run with fewer hours. This fixes the end of the test in advance.
- The owner uses the PC as usual. Nothing is removed from the log, and no name is inspected before scoring.
- **Every query counts as benign, so every alert is a false positive.** An alert is never relabelled afterwards, whatever its cause. A real tunnel or malware on the PC would therefore count against the detectors.
- **v3:** AND rule, 60-second windows by suffix, at least 5 queries, all 48 hours. Mean of five seeds.
- **v5:** 24-hour count of never-repeated names per registered domain, limit max(20, 99.5th percentile of the baseline). Baseline: the first 24 recorded hours, not scored. The other 24 are scored, one unit per domain and active hour with at least 5 queries in 24 h.
- **v6:** names with at most 5 visits in 24 h, per registered domain, limit max(20, 99.5th percentile of the baseline); alert when the limit is reached in at least 4 of the last 6 clock hours. Same baseline and same units as v5. Baseline hours count as history for the persistence.
- **Injected tunnels (SYNTHETIC):** the adversarial set of `docs/v6_plan.md`, section 5, generated only by the scoring run, with **seed 20261219**: 5 kinds, 3 rates, 20 each, 300 tunnels. Each has a domain of its own under `.test` and the PC as source. Its 24 hours are laid on the 24 recorded hours after the baseline, in order, because a tunnel on this PC cannot send while the PC is off. The baseline stays free of tunnels. A tunnel counts as detected if one of its units alerts.
- False positives come from the real units only. The run stops if the injection changes one of them.
- Reported next to them, without changing the verdict: the other rules of v3; v5 without whitelist; the fixed limits 58 and 83; v6 without whitelist, without persistence, and with the capacity metric (`rare_3 or info`, 6 of 12 h); the share of injected tunnels detected by every method, per kind and rate.
- Before scoring, the three detectors must be reproduced exactly and the files of section 7 must be unchanged. **One scoring run.** Raw tables are committed before the interpretation.
- If the capture tool fails on this PC, it may be repaired before scoring. That is an amendment here, with the reason and the new ids. The detectors and the scoring rules cannot be amended.

## 3. Targets
- **v3: under 2% of windows.**
- **v5: under 1% of units.**
- **v6: under 1% of units, and at least 80% of the 300 injected tunnels detected.** Both are needed.

Each detector is judged alone. The injected tunnels are SYNTHETIC and written by the project; they show what the rule can see, not what real attackers do.

## 4. Expectations, written now
- **v3 meets its target: 0 to 1.5%.** On the campus traffic of Tu et al., held out, it gave 0.69% on average, and 0.38% on GraphTunnel. The risk is cloud, antivirus and telemetry names that are long and machine-made.
- **v5: 0.2 to 4%, slightly more likely to miss than to meet.** One PC gives only a few hundred to a few thousand units. One domain that uses new names all day can raise ten or more alerts and break the limit alone. It gave 1.11% on GraphTunnel and 0.5% on the Tu campus traffic in development.
- v5 limit between 20 and 60 names. At most 5 domains raise alerts. The whitelist removes at most one of them.
- The fixed limit 83 gives fewer false positives than v5. The volume-only and OR rules of v3 give over 5%.
- **v6, false positives: 0.2 to 2.5%, about even.** Persistence removes short bursts, not a domain that uses new names all day.
- **v6, injected tunnels: 55 to 80%, more likely to miss than to meet.** `set_16` stays at 0%: 16 names never reach the limit of 20. So 80% needs all 12 other cells. This is possible only with a limit under about 48 names and a PC that is on for long stretches; with 59 names (Tu ALEXA) development gave 55%.
- If the PC sleeps a lot, the 1-per-10-minutes cells fail first, because fewer names fall into 24 clock hours.
- v5 detects 20 to 50% of the injected tunnels. v3 detects under 5%: they send fewer than 5 queries a minute.

## 5. Limits known now
- One PC, one person, about two days of use: this is an example of real traffic, not a sample of users or of companies. Units of one domain are not independent, so the interval is too narrow.
- **Encrypted DNS is invisible.** Browsers with "secure DNS", and VPNs, do not use port 53. The owner is asked to turn them off during the capture; otherwise the test covers less traffic than was used.
- Windows and browsers keep answers in a cache, so repeated names are rarer than in captures taken at a resolver. This can raise the count of v5.
- A few seconds are lost every 15 minutes when the file changes, and up to 15 minutes if the PC crashes and the file cannot be read.

## 6. Order
Protocol and code commit, check of the three detectors without data, capture, one scoring run, commit of the raw tables, summary, interpretation.

## 7. Frozen blob ids
Files of this list must be identical to the commit that adds this protocol.

| File | git blob id |
|---|---|
| `src/v5/core.py` | `13553c4279bbbf4ccd59bb4e28aa358d4c996625` |
| `src/v5/pipeline.py` | `962135087668e81c880a6b00e8faf86fad3c3b11` |
| `src/v5/synthetic.py` | `3507b565b896b023ce2946d8c1d316e511597494` |
| `src/v5/final.py` | `e2965bb2d0b524b26a2239755c4e0d936b234e06` |
| `src/v4/longwin.py` | `86d445dd7db601cadca88f86f1a53188dcd9cdad` |
| `src/v4/adversary.py` | `740dd7ea79609017f3ffc339ce665b71e8d6b870` |
| `src/v4/lists/public_suffix_list.dat` | `8e45cb18c9dca23c4af690227dffe20242e7e784` |
| `src/v3/core.py` | `50e3b01e4fccb290608479010f9420c2642b56af` |
| `src/v3/pipeline.py` | `f88e73d535c2af277ec572adb685a4ea547cba42` |
| `src/v3/final.py` | `f8595a422e0bc0e0bb2b10a385b5ba20a2b2fd08` |
| `src/tunnel/layers.py` | `effe1c3c7578336179a0aa018dc95503b5e23cda` |
| `src/tunnel/windows.py` | `a565d354966d797434fbe2eb10250316f3bbb89d` |
| `src/robust/features.py` | `c8a62342f6b739fa1ede9625cae00e9d4e9e32e4` |
| `src/data/build_v5_tables.py` | `eb0d9d2acf07fc0ca41011839c618ca637ce645d` |
| `src/data/build_tu_events.py` | `8f5d835ea9f3961c15619c8b5cd3468a41f19470` |
| `results/tables/v5_selection.json` | `6bb945838bc51c8f358b8a266924b6b0095bf01d` |
| `results/tables/v5_final_reference.json` | `a56060230e57a74572ee270f35bfc447c1ecadb9` |
| `results/tables/v3_selection.json` | `3edb5c01505342e73c2929bcd51f2813a0374a53` |
| `results/tables/v3_final_reference.csv` | `a2a1e7870be8ccba4e0deb1e1112ae27d45270f9` |
| `src/data/own_capture_log.py` | `d4e0dd2d3dba2f7d13a3066dcd8b24e70da13706` |
| `src/data/inspect_pcap_failures.py` | `eaa964fd4285ac9102ea484ea15e3853b56b78ea` |
| `src/experiments/blind_own.py` | `549f4368217dd5173f170dc5e59b041d1136ddcc` |
| `src/experiments/blind_own_summary.py` | `3473f8efc8c4ac25533791914eb6052f05665e95` |
| `src/v6/core.py` | `c27ae0013607cc3fefbbdae2091608f70c8a5f3e` |
| `src/v6/adversary.py` | `8fe112448f1cba085e6171b6b6bda91630c39a95` |
| `src/v6/select.py` | `5b31aebff38c67ee914d271881b155b94178ebc3` |
| `src/v6/final.py` | `b8485729fa153734c2531996601af6848fc3ff79` |
| `src/data/build_v6_tables.py` | `96e65139c5223863abd0c2ffbbdb918cfe0d43d0` |
| `src/v4/lists/eff_large_wordlist.txt` | `43f88a929ca6835602d6d090bbb8828ceddffe90` |
| `results/tables/v6_selection.json` | `d904e1ae40196fa0231330dc479f7297bedfc56e` |
| `results/tables/v6_final_reference.json` | `8ab4b88430a3640a55991da4729c94921fd04ffb` |
