# Candidate datasets for a leave-one-tool-out evaluation

Status: research only (2026-12-18). Nothing has been downloaded. Facts come from the dataset pages listed under each entry; "not stated" means the page we could read did not say it. Licence answers must be checked again on the actual files before any download.

## What the experiment needs

The planned experiment trains on every tool but one and tests on the held-out tool, with the same six lexical features and the same 41-character cut. A dataset is only useful if it has:

1. **Query names** (raw packets or name lists), not only precomputed features. Names longer than 41 characters are fine because we cut them; names already cut shorter are not.
2. **The tool behind each malicious name**, so that one tool can be held out.
3. **A licence that allows research use**, recorded in the docs.
4. **Plain DNS** (port 53). In DNS over HTTPS (DoH) the names are inside encrypted HTTPS and cannot be read.

Benign traffic matters too. If every tool comes from a different dataset with its own benign traffic, "held-out tool" and "held-out dataset" get mixed up. A dataset that records several tools in one setup avoids this.

## Summary

| Dataset | Tools | Licence | Format | Names | Tool label per name | Fits? |
|---|---|---|---|---|---|---|
| Korving-F dns-tunnel-dataset (TalTech, 2022/2023) | iodine, dns2tcp, dnscat2 (several encodings, 4 DNS servers) | MIT per README badge; LICENSE file not retrieved | pcap (port 53), DNS server query logs (.log, .json), asciinema | Yes (pcap and server logs); length/truncation not stated | Yes, per scenario folder | **Best candidate** (no benign traffic stated) |
| DNS-Tunnel-Datasets (Gao et al., GraphTunnel, IEEE TIFS 2024) | dnscat2, dnspot, iodine, DNS-shell, tuns; held-out set: tcp-over-dns, CobaltStrike, dns2tcp, ozymandns; AndIodine (Android) | **None found** (README asks for citation only) | pcap (large files split) | Yes (pcap); truncation not stated | Folders by tool group; per-tool split inside not described | **Strong, but licence unclear** |
| DNS Tunneling Queries for Binary Classification (Bubnov, Mendeley 2019) | dns2tcp, dnscapy, iodine, tuns | CC BY 4.0 | Labelled domain names (file format not visible) | Yes; full or cut not stated | **Not stated** (labels are 0/1 only) | Only if tool labels exist |
| DNS Exfiltration Dataset (Ziza, Vuletic, Tadic, Belgrade; Mendeley v4) | DNSExfiltrator, iodine; separate file with a **modified DNSExfiltrator** (random timing, lower entropy) | CC BY 4.0 | CSV (dataset.csv, dataset_modified.csv), about 35 million aggregated records | **Not stated** (features from "textual characteristics of the request") | Not stated | Only if raw names are included |
| DNS Threats Dataset (Palau et al., CTU / Zenodo 10.5281/zenodo.6508640) | iodine, dnscat2, dnsExfiltrator (8,000 tunnel domains) | Not stated on the CTU page | gzipped CSV, classes benign / DGA / tunnelling | Domain names, per README; truncation not stated | **No** (class only) | Weak |
| BCCC-CIC-Bell-DNS-2024 (Shafi, Habibi Lashkari, Mohanty, 2024) | None named; derived from CIC-Bell-DNS-2021 and CIC-Bell-DNS-EXF-2021 | Not stated; request form | CSV features from ALFlowLyzer | Not stated | No | **No**: derived from our main dataset, not independent |
| CIRA-CIC-DoHBrw-2020 (MontazeriShatoori et al., 2020) | dns2tcp, dnscat2, iodine over DoH | Redistribution allowed with citation | pcap and CSV (28 statistical features) | **No**: names sent inside TLS-encrypted HTTPS | Per tool and resolver | **No** for name features |
| DNS Data Exfiltration Dataset: Syntactic and Flow-based Features (Rocha, UFU, Mendeley 2026) | dnscat2 ("such as") | CC BY 4.0 | Flow and syntactic features, 109,359 records; pcapng on Google Drive per GitHub README | Not stated | Not stated | Low value: same tool as UFU-Do53-EXF |
| Kaggle "DNS exfiltration dataset" (daumel) | Not readable (page needs login or JavaScript) | Not readable | Not readable | Not readable | Not readable | Unknown |

Already in use: CIC-Bell-DNS-EXF-2021 (DNSExfiltrator; redistribution allowed with citation; names visible to 41 characters) and UFU-Do53-EXF (dnscat2; CC BY-NC 4.0; full names; tunnel carries no data).

## Details

### Korving-F dns-tunnel-dataset
- Source: https://github.com/Korving-F/dns-tunnel-dataset; paper DOI 10.34190/iccws.18.1.962 (ICCWS); made for a Master's thesis at TalTech.
- Tools: "IODINE / DNS2TCP / DNSCAT", with encodings RAW, BASE32, BASE64, BASE128, through BIND 9, CoreDNS, Dnsmasq and PowerDNS. Two scenario groups: file transfer (fully automated) and command-and-control (dnscat2, partly manual).
- Files: `.pcap` ("traffic on port 53"), `.log` ("query logs as produced by the DNS Server"), `.json` (the same logs via Filebeat), `.cast`; per-scenario `*_full_dataset.tar.gz` in the repository.
- Licence: the README badge says MIT; the LICENSE file returned 404 and the MIT statement seen on the page may belong to a related project (DACA). **Must be confirmed.**
- Benign traffic: not stated. Benign names would have to come from another source, which mixes "tool" with "source".
- Note: iodine's RAW and BASE128 encodings use characters outside the usual DNS alphabet; how our lexical features treat them needs a check.

### DNS-Tunnel-Datasets (GraphTunnel)
- Source: https://github.com/ggyggy666/DNS-Tunnel-Datasets; paper: GraphTunnel, IEEE TIFS 2024 (https://ieeexplore.ieee.org/document/10636232).
- Contents: `normal` (2,012,494 benign records from the top one million domains on Cloudflare), `tunnel` (962,859 records: dnscat2, dnspot, iodine, DNS-shell, tuns and their record types), `unknownTunnel` (tcp-over-dns, CobaltStrike, dns2tcp, ozymandns), `crossEndPoint` (AndIodine), `wildcard` (639,208).
- Licence: **none found**; the README only asks users to cite the dataset and paper. Without a licence, reuse rights are unclear. We could ask the authors, or use it for evaluation only without redistributing anything.
- Strength: many tools and benign traffic recorded by the same group, already split into seen and unseen tools.

### DNS Tunneling Queries for Binary Classification
- Source: https://data.mendeley.com/datasets/mzn9hvdcxg/1 (DOI 10.17632/mzn9hvdcxg.1), Yakov Bubnov, 2019, CC BY 4.0.
- "Labeled domain names": regular (0) from the OpenDNS repository and tunnel (1) from passing a 2 MiB file over SSH through dns2tcp, dnscapy, iodine and tuns.
- The tool of each name is not stated. Without it, the data can only serve as one more test set, not as a leave-one-tool-out split.

### DNS Exfiltration Dataset (Belgrade)
- Source: https://data.mendeley.com/datasets/c4n7fckkz3/4, CC BY 4.0; paper: Ziza, Tadic, Vuletic, Int. J. Inf. Secur. 2023, doi 10.1007/s10207-023-00723-w (behind a login; not read).
- Over 50 million requests recorded on an ISP DNS server (addresses anonymised), aggregated to about 35 million records; DNSExfiltrator and iodine in `dataset.csv`; a modified DNSExfiltrator (random waiting times, lower entropy) in `dataset_modified.csv`.
- It is not known whether the raw names are in the CSV. If they are, this is the only candidate with a real "DNSExfiltrator variant" and real ISP benign traffic. **The file description must be checked first.**

### DNS Threats Dataset (CTU)
- Source: https://mcfp.felk.cvut.cz/publicDatasets/DNS-Threats-Dataset; Zenodo 10.5281/zenodo.6508640; paper: Palau et al., ASAI 2019.
- Classes: benign, DGA, tunnelling (iodine, dnscat2, dnsExfiltrator). No tool per row, licence not stated on the CTU page (the Zenodo record may state one).

### BCCC-CIC-Bell-DNS-2024
- Source: https://www.yorku.ca/research/bccc/ucs-technical/cybersecurity-datasets-cds/malicious-dns-and-attacks-bccc-cic-bell-dns-2024/; paper: Computers and Electrical Engineering, 2024.
- The page says it was "generated ... from two existing datasets: CIC-Bell-DNS-2021 and CIC-Bell-DNS-EXF-2021", as ALFlowLyzer CSV features. It adds no new tool and is not independent of our main dataset. Rejected, as before.

### CIRA-CIC-DoHBrw-2020
- Source: https://www.unb.ca/cic/datasets/dohbrw-2020.html. Tools dns2tcp, DNSCat2, iodine through AdGuard, Cloudflare, Google and Quad9 DoH resolvers. Redistribution allowed with citation.
- Query names travel inside "TLS-encrypted HTTPS requests", so the six name features cannot be computed. Out of scope for this experiment.

## Recommendation

1. **Korving-F** as the main source for iodine, dns2tcp and dnscat2, after confirming its licence. Same lab setup for all three tools, names available.
2. **GraphTunnel DNS-Tunnel-Datasets** for more tools and matching benign traffic, only if the licence question is settled (ask the authors) or if we agree to use it for evaluation only without redistribution.
3. **Belgrade DNS Exfiltration Dataset**: check whether `dataset.csv` has raw names; if yes, add DNSExfiltrator and its modified variant.
4. With our two current datasets, a first leave-one-tool-out run could cover DNSExfiltrator (CIC), dnscat2 (UFU, Korving), iodine and dns2tcp (Korving). Benign traffic would then come from CIC and UFU, which must be stated as a limitation.

Not recommended: BCCC-CIC-Bell-DNS-2024 (derived), CIRA-CIC-DoHBrw-2020 (encrypted names), DNS Threats Dataset (no tool labels), Rocha UFU dataset (same tool as UFU-Do53-EXF), Kaggle (unreadable).

## Read-only checks (2026-12-18)
Nothing was downloaded or saved. GitHub metadata came from the public API; Mendeley metadata from its public API; for GraphTunnel only the first 24 bytes (pcap header) of four captures were read into memory.

| Dataset | Finding |
|---|---|
| Korving-F | **MIT not confirmed for the data.** GitHub detects no licence and the repository has no LICENSE file. The README's licence section reads "DACA is licensed under the MIT license", "Copyright 2022, Frank Korving": it names DACA, the generation framework. Captures were taken with `tcpdump -s 0`, so names are not cut. Each scenario folder holds a `.metadata` file with the tool, record type and domain (`example.attack`), and a `*_full_dataset.tar.gz`; 1,310 files in total. |
| GraphTunnel | **No licence** (GitHub detects none; README asks for citation only). Per-tool files: `tunnel/` (dnscat2 cname/mx/txt, dns2tcp-key, dnspot, iodine NULL/a/cname/mx/private/srv/txt, tuns, DNS-shell), `unkownTunnel/` (cobaltstrike, dns2tcp key/txt, ozymandns, tcp-over-dns CNAME/TXT), `crossEndPoint/` (AndIodine), `normal/` (68 captures), `wildcard/`. Tunnel captures have snap length 262,144 (names not cut); benign captures are pcapng (snap length not in the first bytes). Use for evaluation only, never redistributed, after the authors answer. |
| Belgrade | CC BY 4.0. Files: `dataset.csv` (8.25 GB), `dataset_modified.csv` (10 MB), `dataset_description.txt` (1.6 KB), `english_words.txt`. The file contents are behind a Cloudflare browser check, so the columns could not be read by script. Still unknown whether raw names are included. |
| Bubnov | CC BY 4.0. Files: `training.csv` (1.9 MB), `validating.csv` (0.6 MB). The description gives labels 0 and 1 only; no tool column is described. Header not readable by script (same Cloudflare check). |

## Korving-F licence confirmed (2026-12-18)
- `LICENSE.txt` now exists at commit `9b47c3fcc570769dcebe762df1d50dfe77dadedf` ("Add MIT License to the project", 2026-12-18T06:14:06Z): the standard **MIT License** text, "Copyright (c) 2022 Frank Korving". The GitHub API reports `spdx_id` MIT.
- The author confirmed by email, received 2026-12-18: "I just added the license files to the projects... please feel free to use the datasets as you see fit."
- The earlier finding ("MIT not confirmed for the data") is superseded. Details and citation: [dataset_korving.md](dataset_korving.md).

## Next blind dataset (2026-12-18, metadata only)
- **Bubnov v2** (doi:10.17632/mzn9hvdcxg.2, CC BY 4.0) now has files labelled per tool: dns2tcp, dnscapy, iodine, tuns. This supersedes "Not stated" in the first table, which describes version 1. Chosen; protocol in [blind_test_protocol_bubnov.md](blind_test_protocol_bubnov.md).
- **Tu et al.** (https://github.com/Utah1A/DNS-tunnelling-detection-by-fusing-encoding-feature-and-behavioral-feature, paper doi:10.1016/j.cose.2023.103357): pcaps of iodine, dnscat2, dns2tcp, ozymandns, DNS shell, Cobalt Strike, DET and dnsexfiltrator, plus benign captures. It could test the tunnel layer. **No licence found** (GitHub detects none, no LICENSE file): not downloaded; permission to be asked. **Update 2026-12-18:** chosen as the next blind test, for evaluation only, at commit `5d71ddeddf84f8a7c7a024ce40a92891235bc3ce`. Still no licence file; the README calls the data publicly available and asks for citation. Permission email sent on 2026-12-18, no reply yet. Never redistributed. The enterprise benign and 150-command sets described in the README are not in the repository. Details: [dataset_tu.md](dataset_tu.md), [blind_test_protocol_tu.md](blind_test_protocol_tu.md).
- BCCC-CIC-Bell-DNS-2024 stays rejected: derived from our main dataset.

## Open questions before any download
- Korving-F: the actual licence text; the length of the names; whether the logs and pcaps hold the same names.
- GraphTunnel: licence or written permission; per-tool file layout; snap length.
- Belgrade: columns of `dataset.csv` (`dataset_description.txt`).
- Bubnov: whether a tool column exists.
- For every dataset: size on disk, and whether any captures contain personal data.

## Sources for v3 (2026-12-18, licences read on the publishers' pages)
| Source | Licence | Decision |
|---|---|---|
| DomainRadar, benign CESNET and Umbrella names (doi:10.5281/zenodo.13330074) | CC BY 4.0 | training names, see [dataset_domainradar.md](dataset_domainradar.md) |
| Tranco | mixes five providers, some CC BY-NC or CC BY-SA | not used |
| Cisco Umbrella list, direct | none stated on its page | not used |
| CrUX | CC BY 4.0 | reserve; websites only |
| n0kovo_subdomains | GPL-3.0 | not used; a guessing wordlist |
| **DNSTunnel2026** (doi:10.5281/zenodo.23326431) | CC BY 4.0 | **reserved as the final blind test ([protocol](blind_test_protocol_dnstunnel2026.md)). Downloaded 2026-12-19 and not usable: the published names are masked, so nothing was scored. Raw file deleted the same day.** DNS logs of 25 enterprises with timestamps and a company identifier; synthetic tunnels |

## Blind-test candidates for slow tunnels (2026-12-19, public pages only, nothing downloaded)
| Dataset | Licence | Use |
|---|---|---|
| Petrov et al., Domainator (github.com/dreamingdust/domainator-dataset, ARES 2025) | none found; request drafted, not sent | attack traffic: Saitama, RogueRobin, Symbiote, pcaps; no benign traffic |
| TI-2016 (doi:10.21227/9ync-vv09) | not visible, IEEE login needed | benign campus traffic, 4,000 hosts, 10 days, about 85 GB |
| Žiža et al. v4 (doi:10.17632/c4n7fckkz3.4) | CC BY 4.0 | ISP traffic, tunnel with random waits; readable names not confirmed |
| GraphTunnel | none found | a few more tools |
| Kaggle, Daumel | to confirm | built from other pcaps, may overlap training data |

No public set with word-based tunnels was found. A fair test needs both an attack set and long benign traffic.

**Update 2026-12-19:** GraphTunnel was downloaded and used as the blind test of v5 and v3 ([protocol](blind_test_protocol_graphtunnel.md), [dataset](dataset_graphtunnel.md)); it is now seen. No licence requests are sent. Domainator remains unseen.
