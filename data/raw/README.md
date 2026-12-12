# Raw datasets

Place original, unmodified dataset files here. Files in this folder are ignored
by Git (only this README and `.gitkeep` are tracked). Never edit raw files;
write derived data to `data/processed/`.

Suggested layout (create the folders when you obtain each dataset):

    data/raw/CIC-Bell-DNS-EXF-2021/        primary dataset
    data/raw/BCCC-CIC-Bell-DNS-2024/       candidate independent evaluation
    data/raw/UFU-EXF/                      candidate: UFU-Do53-EXF / UFU-DoH-EXF

Sources (see config.yaml):

1. CIC-Bell-DNS-EXF-2021 - https://www.unb.ca/cic/datasets/dns-exf-2021.html
2. BCCC-CIC-Bell-DNS-2024 - https://www.yorku.ca/research/bccc/ucs-technical/cybersecurity-datasets-cds/malicious-dns-and-attacks-bccc-cic-bell-dns-2024/
3. UFU-Do53-EXF / UFU-DoH-EXF - https://arxiv.org/abs/2611.36105

Check each dataset's license and terms of use, and record provenance in
`docs/` using the dataset documentation template.