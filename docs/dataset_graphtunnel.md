# GraphTunnel DNS tunnel captures

- Source: https://github.com/ggyggy666/DNS-Tunnel-Datasets, commit `e3dccb8a9481cc984592bcc6a018a376dc8e5fac`.
- Cite: Gao et al., "GraphTunnel: Robust DNS Tunnel Detection Based on DNS Recursive Resolution Graph", IEEE TIFS 19, 7705-7719, 2024, doi:10.1109/TIFS.2024.3443596.
- **No licence file.** The README offers the download and asks for citation. Downloaded on 2026-12-19 by decision of the project owner, for evaluation only. **Never redistributed:** captures in `data/raw/graphtunnel/` and event tables in `data/processed/graphtunnel/` are git-ignored; only counts and rates are committed.
- Used once, as the blind test of detectors v5 and v3 ([protocol](blind_test_protocol_graphtunnel.md)). **It is now seen** and cannot serve as a blind test again.

| Part | Captures read | Content |
|---|---|---|
| `normal` | 68 | 1,006,247 queries, 974,410 names, 2 sources, 14 clock hours on 2023-08-05 and 08-06; a script that queries popular domains |
| `wildcard` | 13 | 373,570 queries in one hour, 2023-10-11; guessed subdomains of wildcard domains |
| tunnels | 27 files, 25 recordings | 10 tools, each 0.4 to 4.5 hours, one client |

- `tunnel/dns2tcp-key` and `unkownTunnel/dns2tcp-key` hold the same names: one recording, counted once. That leaves 24 tunnels.
- Folders of parts were not downloaded when the same capture exists as one file. Every file matched its git blob id.
