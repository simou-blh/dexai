# Literature review (scoping review, 2026-12-17)

A targeted review, not a systematic one: web searches plus the references of the
v2.0 specification. It is enough to position the project and to rule out several
novelty claims. It is not enough to claim that no equivalent work exists.

"Read" says what we had access to: **full** = text of the paper, **part** = part
of the text, the rest through an automated summary, **abstract** = abstract only,
**no** = could not be opened (never cite these for a claim).
"-" means not reported in the text we read.

## 1. Evidence table

| # | Work | Read | Data | Shift / unseen data | Calibration | Abstention | Explainability |
|---|---|---|---|---|---|---|---|
| 1 | Mahdavifar et al., IEEE ICCNS 2021, and the CIC-Bell-DNS-EXF-2021 page | dataset page | CIC-Bell-DNS-EXF-2021; shuffled 70/30 split | - | - | **Partial**: probability bins benign / suspicious / malicious; "suspicious" windows go to a second, stateful stage | - |
| 2 | Gao et al., GraphTunnel, IEEE TIFS 19, 2024 | full | Own data (10 tools), CIC-Bell-DNS-EXF-2021, Korving and Vaarandi | **Yes**: unseen tools and an unseen dataset | - | - | - |
| 3 | Fahim et al., Dolos, IEEE EuroS&P 2024 | part | Several benign corpora; 9 defences | **Yes**: an evasion attack that imitates benign queries | - | - | - |
| 4 | Narteni et al., CONFIDERAI, arXiv 2309.01778 | part | DNS tunnelling (P2P, SSH) and other data | - | Conformal calibration set | **Related**: conformal prediction sets | **Yes**: rule-based model |
| 5 | Carlevaro et al., Machine Learning 2024, arXiv 2403.10368 | part | SSH-over-DNS tunnelling, private | - | Conformal calibration set | **Related**: empty and double prediction sets express uncertainty | - |
| 6 | Dong et al., Electronics 15(3):709, 2026 | part | Four DNS traffic sets and public benchmarks | **Yes**: classes held out as unknown | - | **Yes**: an "unknown" class above a threshold | - |
| 7 | Tomic et al., arXiv 2604.09849, 2026 | part | National ISP log with synthetic exfiltration | Threshold transfer from validation to test | **Yes**: Brier score reported | - | - |
| 8 | Hanintya (Telkom University), matching Procedia CS 2025 title | abstract | CIC-Bell-DNS-EXF-2021 | - | - | - | **Yes**: SHAP, PFI, ALE, LIME, Anchor on a DNN |
| 9 | De Bernardi et al., Computers 14(9):375, 2025 | part | DNS2TCP tunnels (P2P, SSH, wget) | - | - | - | **Yes**: rules from an autoencoder |
| 10 | Ali et al., DNS-HyXNet, arXiv 2512.09565, 2025 | part | DNS-Tunnel-Datasets and CIC-Bell-DNS-EXF-2021, separately | - | - | - | - |
| 11 | Borges and Miani, UFU-Do53-EXF / UFU-DoH-EXF, SBSeg 2026, arXiv 2611.36105 | full | dnscat2 over Do53; custom DoH client | No: random 80/20; cross-tool evaluation is named as future work | - | - | - |
| 12 | Jin and Lee, Electronics 15(17):3761, 2026 | part | General intrusion detection (no DNS) | **Yes**: source-only cross-dataset transfer | **Yes**: sigmoid by default, isotonic as sensitivity; Brier, ECE | - | - |
| 13 | Ozery et al., NDSS 2024 | part | Over 250 billion real queries | Real traffic | - | - | Threshold method described as interpretable |

Not opened (publisher blocked access), so not used as evidence: the Procedia CS
version of no. 8 (S187705092502705X) and "AI-driven DNS tunneling detection using
temporal aware heterogeneous GNN" (S2590005626005825). BCCC-CIC-Bell-DNS-2024 is
derived from CIC-Bell-DNS-EXF-2021 according to its page, so it would **not** be
an independent test set for this project.

## 2. What this rules out
DEXAI must not claim to be the first to:
- use a three-way decision for DNS exfiltration: the dataset's own authors have a
  "suspicious" class (1), and unknown-class rejection exists (6);
- combine uncertainty with explainability for DNS tunnelling: conformal
  prediction on rule-based models has been tested on it (4);
- report a calibration metric for DNS exfiltration (7);
- apply SHAP to CIC-Bell-DNS-EXF-2021 (8);
- show that a detector trained on this dataset can fail elsewhere. GraphTunnel
  (2) reports a CNN falling from 99.71% F1 on CIC-Bell-DNS-EXF-2021 to 57.14% on
  an unseen dataset;
- calibrate an intrusion detector and test it across datasets (12, outside DNS).

## 3. What we did not find
In the text we could read, no DNS exfiltration or tunnelling paper:
- measures **post-hoc calibration and abstention under a real cross-tool,
  cross-dataset shift**, with every threshold fixed on the source data;
- reports that the CSV features of CIC-Bell-DNS-EXF-2021 lack the exfiltration
  queries because the captures are cut at 96 bytes;
- reports that the dnscat2 packets of UFU-Do53-EXF carry no data.

The honest wording is "we did not find", never "we are the first".

## 4. How the literature supports the design
- Near-perfect scores on this dataset are normal (2, 10), so a high in-domain
  score is not a contribution.
- Dolos (3) encodes data to look like benign queries and evades detectors. It is
  the real counterpart of our synthetic "mimicry" test, which remains a
  simplified feature-space model and not a reproduction of Dolos.
- Borges and Miani (11) warn that random splits do not show generalisation and
  ask for splits by tool. Our cross-dataset experiment does this.

## 5. Search log (2026-12-17, general web search)
DNS exfiltration/tunnelling combined with: calibration, abstention, reject option
and selective classification; conformal prediction and uncertainty; cross-dataset,
unseen tools and distribution shift; SHAP and explainability; label, duplicate and
leakage problems of CIC-Bell-DNS-EXF-2021.

Still to do for a systematic review: the same queries in IEEE Xplore, ACM DL and
Scopus with recorded hit counts, the two blocked papers, and the remaining text of
the papers marked "part" or "abstract".

## 6. Links
1. https://www.unb.ca/cic/datasets/dns-exf-2021.html
2. https://doi.org/10.1109/TIFS.2024.3443596
3. https://ieeexplore.ieee.org/abstract/document/10628994
4. https://arxiv.org/abs/2309.01778
5. https://arxiv.org/abs/2403.10368
6. https://www.mdpi.com/2079-9292/15/3/709
7. https://arxiv.org/abs/2604.09849
8. https://repositori.telkomuniversity.ac.id/pustaka/files/243338/ (abstract, in Indonesian)
9. https://www.mdpi.com/2073-431x/14/9/375
10. https://arxiv.org/abs/2512.09565
11. https://arxiv.org/abs/2611.36105
12. https://www.mdpi.com/2079-9292/15/17/3761
13. https://www.ndss-symposium.org/wp-content/uploads/2024-388-paper.pdf
