# Agent changelog

One section per step of the work plan of 2026-12-18 (events, alerts, dry-run response). Numbers come from the files named in each section.

## Step 0: sync (2026-12-18)
- Committed and pushed the pending work of 2026-12-17 in logical commits: c5c2a5e (five-seed stability), 09c7ad9 (UFU-Do53-EXF table and dnscat2 payload audit), 26ae16c (cross-dataset CIC -> UFU), 8b692f1 (phase 2 host audit), 3025534 (dashboard tab), 91a6fc6 (report, literature review, README, figures), 008ff72 (handoff).
- Host audit (`results/tables/phase2_hosts_report.txt`): one client, 192.168.20.38, sends all 425,141 queries; all 251,568 rule matches go to 192.168.20.72 and all 173,573 other queries to 8.8.8.8.
- The leak check `git ls-files | Select-String -Pattern 'data/raw|\.parquet|\.joblib|\.env$|\.venv'` always lists `data/raw/.gitkeep` and `data/raw/README.md`. Both are placeholders tracked since 661e2e2 and hold no data; they are allowed, every other match blocks a commit.
- The GitHub repository was renamed. Remote updated with `git remote set-url origin https://github.com/simou-blh/dexai-dns-exfiltration-detection.git`; the README clone command and the handoff now use the new address (4931443).
- Tests: 45 passed before every commit.

## Step 1: events table (2026-12-18)
- New `src/data/build_events_table.py`: one row per UDP/53 query in the 18 distinct CIC PCAPs (the duplicate top-level `benign.pcap` is skipped), not deduplicated. Columns: ts, src_ip, dst_ip, qname (visible name), rule_label, session, pcap_group, folder_kind. It reuses the packet readers, the question decoder, the validated rule (`classify`) and `provenance()` of the existing builders.
- Output: `data/processed/dns_events.parquet` (git-ignored) and `results/tables/events_table_report.txt`.
- Checks (from `events_table_report.txt`): 425,141 events, 251,568 with rule_label 1, 173,573 with rule_label 0, equal to the known totals; the rows match `dns_queries.parquet` one to one on (ts, qname, session, label). The script exits with an error and saves nothing if either check fails.
- The report also lists each session's start time and duration, needed for the time windows of step 2.
- New `tests/test_events_table.py` (5 tests) for the label rule and the schema.
- IP addresses are grouping keys only, never model features.
