# Dataset: Korving-F dns-tunnel-dataset

Used only for the blind test in [blind_test_protocol.md](blind_test_protocol.md). Not used for training, tuning or selection.

## Source
- Repository: https://github.com/Korving-F/dns-tunnel-dataset (default branch `master`).
- Pinned commit: `9b47c3fcc570769dcebe762df1d50dfe77dadedf` ("Add MIT License to the project", 2026-12-18T06:14:06Z). Every download uses this commit.
- Made with DACA (https://github.com/Korving-F/DACA), as part of a Master's thesis at TalTech.

## Licence
- `LICENSE.txt` at the pinned commit: **MIT License**, "Copyright (c) 2022 Frank Korving" (standard MIT text, 1,057 bytes). The GitHub API reports `"spdx_id": "MIT"` for the repository.
- The author confirmed by email, received 2026-12-18, that the licence files were added and that the datasets may be used: "I just added the license files to the projects... please feel free to use the datasets as you see fit."
- Before this commit the repository had no LICENSE file and the README's MIT line named DACA only (see [dataset_candidates.md](dataset_candidates.md)).
- MIT requires the copyright and permission notice in copies of the material. This repository distributes no Korving-F data, only derived result tables, and credits the source here and in the report.

## Citation
F. Korving and R. Vaarandi, "DACA: Automated Attack Scenarios and Dataset Generation," in *Proceedings of the 18th International Conference on Cyber Warfare and Security (ICCWS)*, vol. 18, no. 1, pp. 550-559, Academic Conferences and Publishing International, 2023. doi:10.34190/iccws.18.1.962 (metadata from Crossref).

## Contents (from the repository tree and the scenario descriptors, before download)
- 136 scenario folders, each with a `.metadata` descriptor and one `<id>_full_dataset.tar.gz` (704.5 MB in total; largest 20.2 MB). Archives hold `dns.pcap` (captured on the DNS server with `tcpdump -i any -s 0 port 53`, so names are not cut), the DNS server's query log and Filebeat JSON, and terminal recordings.
- Scenario ids are not unique: four dnscat2 ids occur in both groups (132 ids, 136 scenarios). Use group plus id as the key; the `blind_korving` tables use the id alone, so their dnscat2 rows are merged pairs.
- Tunnel domain in every scenario: `example.attack`.
- DNS servers: BIND9, CoreDNS, Dnsmasq, PowerDNS (34 scenarios each).

| Group | Tool | Scenarios | Variants |
|---|---|---|---|
| file transfer | iodine | 96 | encoding raw, base32, base64, base128 x record type cname, mx, null, private, srv, txt x 4 servers |
| file transfer | dns2tcp | 16 | record type KEY, TXT x compression on/off x 4 servers |
| command and control | dns2tcp | 16 | as above |
| file transfer | dnscat2 | 4 | one per server |
| command and control | dnscat2 | 4 | one per server |

- **The iodine "encoding" is the downstream one.** It is the client option `-O`, which sets the encoding of the answers. It does not describe the query names (noticed after the blind test).
- Distinct tunnel names after parsing: iodine 600,184, dns2tcp 118,495, dnscat2 9,608 (`results/tables/blind_korving_counts.csv`).
- No benign traffic is described. Background queries in the captures, if any, are counted and dropped.
- Local copy: `data/raw/korving_f/<group>/<id>/` (git-ignored), with file sizes and SHA-256 in `results/tables/blind_korving_files.csv`.
