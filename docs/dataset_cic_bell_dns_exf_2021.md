# Dataset Documentation: CIC-Bell-DNS-EXF-2021

Filled from the dataset page and from our own inspection reports in
`results/tables/phase1_*`. Items not verified are marked "unknown".

## 1. Provenance
- Name: CIC-Bell-DNS-EXF-2021
- Source: https://www.unb.ca/cic/datasets/dns-exf-2021.html (download: cicresearch.ca/CICDataset/CICBellEXFDNS2021/)
- Authors / institution: Canadian Institute for Cybersecurity (UNB) with Bell Canada Cyber Threat Intelligence
- Citation required: Mahdavifar et al., "Lightweight Hybrid Detection of Data Exfiltration using DNS based on Machine Learning", IEEE ICCNS 2021, plus the dataset itself
- License: redistribution allowed with the citations above
- Date downloaded: unknown (record locally)
- Version / checksum: unknown

## 2. Files used
- PCAP: 18 distinct captures (a 19th, top-level benign.pcap, is byte-identical to Attack_Light_Benign/Benign/benign.pcap and is excluded). About 271 MB in total.
- CSV (36 files, stateful and stateless): inspected, NOT used for modelling (see section 7).

## 3. Collection conditions (from the dataset page)
- Attack tool: DNSExfiltrator, base64URL, 500 ms throttling, attacker domain cicresearch.ca
- Light and heavy file transfers (audio, compressed, exe, image, text, video) over five days; benign queries to Alexa-top domains
- Captured with TCPDump on the victim side; the authors label by timestamp
- Capture snap length measured by us: 96 bytes in every file (query names are cut at 41 characters)
- Day-1 benign traffic is reused in both the light and the heavy groups in the authors' tables

## 4. Schema used by this project
- Unit: one row per UDP/53 DNS query packet (425,141 rows before deduplication)
- Visible query name (qname) plus provenance columns (never features): ts, source_file, pcap_group, folder_kind, intensity, attack_type, session
- Label (ours): 1 if the first label is "init" or numeric AND the name is cut off or ends with cicresearch.ca; else 0
- Class distribution after deduplication by qname: 251,564 positive, 105,886 benign

## 5. Data quality
- Benign duplicates by qname: 39.0%; attack duplicates: about 0%
- No qname appears under both labels
- Rule validated per file: 251,568 matches in attack PCAPs, 0 in benign PCAPs; chunk indices contiguous in heavy files
- Attack folders also contain 879 background queries labelled 0 (Microsoft/Google lookups)

## 6. Leakage and artifacts
- Visible length is 41 for every positive (truncation artifact); truncation flag, label-rule tokens and length columns are never model inputs
- Time blocks and files are perfectly confounded with class; timestamps are never features
- Benign names reused across sessions were removed by global deduplication

## 7. Why the provided CSVs were not used
- 100% of attack-folder stateless rows (294,300 of 294,353) have feature vectors also present in benign rows
- Only 1 CSV row refers to cicresearch.ca although thousands of exfiltration queries exist in the PCAPs
- Labels are time-window based; some attack files extend well beyond the documented attack windows
- Stateful features need DNSDB lookups and cannot be reproduced; stateful attack rows are about 99% duplicates

## 8. Compatibility with other datasets
- UFU-Do53-EXF: compatible after cutting its names to 41 characters; used as independent test data (see `dataset_ufu_do53_exf.md`).
- BCCC-CIC-Bell-DNS-2024: derived from this dataset, so not independent; not used.