# Blind-test protocol: GraphTunnel (detectors v5 and v3)

Written and committed before any capture is downloaded, after the v5 outer test. This test is the final judgement on v5, and the first blind result v3 can get.

## 1. Data
- G. Gao et al., GraphTunnel, IEEE TIFS 19, 7705-7719, 2024, doi:10.1109/TIFS.2024.3443596. Data: github.com/ggyggy666/DNS-Tunnel-Datasets, commit `e3dccb8a9481cc984592bcc6a018a376dc8e5fac`.
- **No licence file.** The README offers the download and asks for citation. By decision of the user (2026-12-19) it is used for evaluation only, cited, and never redistributed. No name, domain or address of the dataset is published.
- Seen before: file names, sizes, README and the 24-byte headers of four files. No file is identical to one of Tu et al. No packet has been read.
- `normal`: 68 captures from 2023-08-05 15:03 to 2023-08-06 about 15:28, queries for the top million domains of Cloudflare. `wildcard`: 13 captures of 2023-10-11, names found by guessing subdomains of wildcard domains. Tunnels: one file or one folder of parts per tool and record type.
- **Tools new to this project: dnspot, tcp-over-dns, AndIodine (iodine for Android)**, and tuns, seen before as names only. The others are known tools in new recordings.

## 2. Rules
- Same packet reader as for Tu et al. (queries to port 53, UDP and TCP). Names lower case. A tunnel is the suffix group with the most names and its earliest main sender.
- A folder of parts is skipped when the same capture exists in one file. Two tunnels with exactly the same distinct names are one recording and count once.
- Reading stops, and needs an amendment before any score, if a capture has no readable query or an unknown tool name.
- **v5:** one 24-hour count of never-repeated names per source and registered domain; alert at max(20, 99.5th percentile of the baseline). The baseline is the first half of the recorded hours of `normal` (no labels used); those units are not scored. Tunnels, word tunnels and `wildcard` are judged against the same level.
- Also scored on this network, all SYNTHETIC: replays of the blind tunnels at 1 per minute and 1 per 10 minutes mixed with ordinary lookups, and new word tunnels (seed 2028), in the cells of the v5 plan without `shared_domain`.
- **v3:** AND rule, 60-second windows by source and suffix, all eligible windows of `normal`. The other rules are scored next to it and do not change the verdict.
- Other methods, for comparison only: v5 without whitelist; never-repeated names with a fixed threshold (58); count rule of v4 (83 distinct names in 24 h).
- One scoring run per detector. Raw tables are committed before interpretation.

## 3. Targets
- **v5: at least 80% of recorded tunnels alerted, at least 95% of 24-hour word tunnels alerted at each rate (main set), and under 1% of the scored `normal` units.** All three must hold.
- **v3: at least 80% of recorded tunnels (mean of five seeds) and under 2% of `normal` windows.**
- `wildcard` is reported apart and is not part of a target: guessing subdomains is not ordinary traffic.

## 4. Expectations, written now
- **I expect v5 to miss its target because of false positives: 1 to 10% of `normal` units.** The most similar benign traffic seen so far, the ALEXA crawl of Tu et al., gives 5.8% with this detector: a crawler meets new subdomains all the time, and its count grows after a short baseline. The selection allowed this, because it counted ALEXA together with the much larger campus traffic.
- v5, recorded tunnels: at least 95%. Word tunnels: 100% at 1 per minute, 24 and 6 h. At 1 per 10 minutes, 24 h: 100% if the level stays under about 130, which I expect (level between 20 and 100); 6 h: 0 to 10%.
- v5, `wildcard`: over 20% of units. Whitelist: changes the FPR by less than 0.5 points. Count rule: FPR above v5.
- v3: 75 to 95% of tunnels, FPR under 2%. It misses tunnels with short names. Word tunnels are not scored with v3: they never send 5 queries in a minute.

## 5. What this test cannot show
The benign traffic comes from a script in a laboratory and not from people, over about 14 recorded hours with a night in between. All tunnels are fast. Slow and word-based tunnels are SYNTHETIC. So a failure on false positives says little about offices or campuses, and a success on tunnels says little about real attackers.

## 6. Order
Protocol and code commit, check of both detectors without data, download, event tables, one run of v5, one run of v3, commit of the raw tables, summary, interpretation.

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
| `src/data/download_graphtunnel.py` | `9016565623eecf28085426ee39cf425bff5dfbf0` |
| `src/data/build_graphtunnel_events.py` | `a6071d42f94b6cf38f0bce010a6ad5783c6eded7` |
| `src/experiments/blind_graphtunnel.py` | `9feac2dbd9b4a788edef9a186667ab47653da6c8` |
| `src/experiments/blind_graphtunnel_summary.py` | `e1086bc256c40c98c8e68ed4f8615ec5547df40c` |
| `results/tables/v5_selection.json` | `6bb945838bc51c8f358b8a266924b6b0095bf01d` |
| `results/tables/v5_final_reference.json` | `a56060230e57a74572ee270f35bfc447c1ecadb9` |
| `results/tables/v3_selection.json` | `3edb5c01505342e73c2929bcd51f2813a0374a53` |
| `results/tables/v3_final_reference.csv` | `a2a1e7870be8ccba4e0deb1e1112ae27d45270f9` |
