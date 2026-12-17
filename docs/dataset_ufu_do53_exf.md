# Dataset Documentation: UFU-Do53-EXF

## Provenance
- Authors: Cristiano L. M. Borges and Rodrigo S. Miani, Federal University of Uberlandia
- Paper: https://arxiv.org/abs/2611.36105 (SBSeg 2026, doi 10.5753/sbseg.2026.26992)
- Data: https://github.com/CborgesUFU/DNS-360-Dataset, folder `data/PCAP/UFU-Do53-EXF`
- License: CC BY-NC 4.0 (credit the authors, cite the paper, no commercial use)
- Downloaded 2026-12-17; all 34 archive parts match the Git checksums of the repository

## Content
- Ten full-length captures, 7.2 GB: six benign (Tranco domains), four "exfiltration" (dnscat2)
- 21,694,467 UDP/53 queries; labels are the authors' capture scenarios
- Tables: `results/tables/ufu_query_table_report.txt`, `ufu_payload_audit.txt`

## What we found
- **The tunnel carries no data.** An encrypted dnscat2 message has 17 bytes of overhead
  ([protocol](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md): header 5, signature 6,
  nonce 2, sequence and acknowledgement 4). All 3,446,975 message queries and the 3,446,973 answers
  we parsed have exactly 17 bytes. We infer the size from the documented format; nothing was decrypted.
- Names start with the constant text "dnscat.", so one string match would find every tunnel query.
- 152 unique background names (ubuntu.com, snapcraft.io and others) sit in the exfiltration captures.
- 80% of the benign names carry an AWS search suffix such as `.ec2.internal`, added by the laboratory machines.

## How we use it
- Scoring only; it never influences training, calibration or thresholds of the CIC models
- Names cut to 41 characters, as in the CIC captures; duplicates and names seen in CIC removed
- Setup: join the parts, extract them into `data/raw/UFU-EXF/Do53/`, then run `python -m src.data.build_ufu_table`

It tests whether a detector recognises the tunnel of another tool. It does not test detection of stolen data.
