# DomainRadar benign domain names (training names for v3)

- Source: R. Hranický, A. Horák, O. Ondryáš, "A Dataset of Information (DNS, IP, WHOIS/RDAP, TLS, GeoIP) for a Large Corpus of Benign, Phishing, and Malware Domain Names 2024", Zenodo, 2024-08-16, doi:10.5281/zenodo.13330074. Related article: "A multi-dimensional DNS domain intelligence dataset for cybersecurity research", Data in Brief, 2025, doi:10.1016/j.dib.2025.112062.
- **Licence: CC BY 4.0** (Zenodo record, read 2026-12-18).
- Used: `benign_cesnet.json` (6,437,047,412 bytes, MD5 `cea8cbe33ec308f76c5ecf3ef6a6219e`; 461,388 names seen in CESNET network traffic) and `benign_umbrella.json` (6,075,400,719 bytes, MD5 `41e340c0714d7455494c0f893193cb5e`; 368,956 names from the Cisco Umbrella list). The authors removed names that VirusTotal considered risky. The phishing and malware files are not used.
- Count note (2026-12-18): the Zenodo description says 461,338 CESNET names. The file holds 461,388 records, all with a different name; size and MD5 match the published values. The description appears to contain a typing error, so the check uses the count of the file.
- Handling: the files are fetched in parts to `data/raw/` (git-ignored; changed from pure streaming after a reboot stopped it); only the top-level `domain_name` of each record is kept. The MD5 of the whole file and the number of names must match. The raw parts are deleted after extraction. The names stay in `data/processed/` (git-ignored).
- Limits: one entry per name, with no time, client or frequency, so it serves the name layer only.
