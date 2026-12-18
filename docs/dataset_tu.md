# Tu et al. DNS tunnelling captures

- Source: https://github.com/Utah1A/DNS-tunnelling-detection-by-fusing-encoding-feature-and-behavioral-feature, pinned to commit `5d71ddeddf84f8a7c7a024ce40a92891235bc3ce` (2024-05-08).
- Cite: Tu Y., Liu S., Sun Q., "DNS tunnelling detection by fusing encoding feature and behavioral feature", Computers & Security 132, 2023, doi:10.1016/j.cose.2023.103357.

## Permission status
- **No licence file**, and GitHub detects no licence. The README calls the dataset "publicly available" and asks users to cite the paper. That is not an explicit licence.
- The project owner sent the authors a permission email on 2026-12-18. No reply yet.
- The project owner decided to use the data for evaluation in the meantime. If the authors refuse or set conditions, use stops and this file is updated.
- **Change on 2026-12-18:** after the blind test (report section 5.15) the project owner approved using the captures for **training** detector v3 as well ([v3_plan.md](v3_plan.md)), still without a licence and with the paper cited. **No model trained on them is published.** If the authors refuse, v3 falls back to the folds that hold out the Tu campus network, retrained without the Tu tunnels.
- **The captures are never redistributed**: they stay in `data/raw/tu/` (git-ignored), and so do all derived event tables. Only counts and rates are committed, with no name and no address. According to the README the addresses belong to isolated networks.

## Contents at this commit (file tree and README only, read before any download)
66 captures, 1.24 GB. `dnscat_cname_up` and `dnscat_cname_down` are the same file (same blob id), so there are 65 distinct captures.

| Folder | Tool or source | Files | Distinct | Our status |
|---|---|---|---|---|
| base_malicious_dataset | cobaltstrike (a, aaaa, txt; up and down) | 6 | 6 | **blind** |
| | det (a, up) | 1 | 1 | **blind** |
| | dns_shell = dnshell v1.7 (txt; up and down) | 2 | 2 | **blind** |
| | ozymandns (txt; up and down) | 2 | 2 | **blind** |
| | iodine (base32, base64, base128; six record types; up and down) | 36 | 36 | seen tool |
| | dnscat2 | 10 | 9 | seen tool |
| | dns2tcp | 4 | 4 | seen tool |
| | dnsexfiltrator (txt, up) | 1 | 1 | seen tool |
| base_benign_dataset | ALEXA: visits to about 100,000 subdomains of the Alexa top 1,000 sites, from the campus laboratory | 1 | 1 | campus benign |
| | daily_dns_00001 to 00003: hand-filtered laboratory traffic, 2021-08-01 to 08-03 | 3 | 3 | campus benign |

**The generalization sets are not in the repository.** The README describes an enterprise benign set (office network of a security company) and an attack set made with 150 commands. Neither exists in any of the three commits; there is one branch, no tag and no release. They can only come from the authors.

The README says the attack captures were contributed as open source, were collected in a simulated environment, and are mostly heartbeat packets without an attack payload. It also says the captures may hold some packets that are not DNS.
