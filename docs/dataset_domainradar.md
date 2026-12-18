# DomainRadar benign domain names (training names for v3)

- Source: R. Hranický, A. Horák, O. Ondryáš, "A Dataset of Information (DNS, IP, WHOIS/RDAP, TLS, GeoIP) for a Large Corpus of Benign, Phishing, and Malware Domain Names 2024", Zenodo, 2024-08-16, doi:10.5281/zenodo.13330074. Related article: "A multi-dimensional DNS domain intelligence dataset for cybersecurity research", Data in Brief, 2025, doi:10.1016/j.dib.2025.112062.
- **Licence: CC BY 4.0** (Zenodo record, read 2026-12-18).
- Used: `benign_cesnet.json` (6,437,047,412 bytes, MD5 `cea8cbe33ec308f76c5ecf3ef6a6219e`; 461,338 names seen in CESNET network traffic) and `benign_umbrella.json` (6,075,400,719 bytes, MD5 `41e340c0714d7455494c0f893193cb5e`; 368,956 names from the Cisco Umbrella list). The authors removed names that VirusTotal considered risky. The phishing and malware files are not used.
- Handling: the files are streamed; only the top-level `domain_name` of each record is kept. The MD5 of the whole stream must match and the number of names must equal the published count. The raw files are not stored on disk. The names stay in `data/processed/` (git-ignored).
- Limits: one entry per name, with no time, client or frequency, so it serves the name layer only.
