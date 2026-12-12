# Test fixtures

Small, hand-written, synthetic conn.log files. They contain no captured traffic.
Addresses come from documentation-only ranges (RFC 5737: 192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24; RFC 3849: 2001:db8::/32), so they are safe to publish.

Files use the `.jsonl` extension because `.gitignore` excludes `*.log`.

| File | Purpose |
|---|---|
| `valid_small.jsonl` | 8 valid records: IPv4 and IPv6, TCP/UDP/ICMP, one missing `orig_bytes`, one out-of-order `ts`, one with `missed_bytes` |
| `mixed_bad.jsonl` | 13 lines: 2 usable records, 2 blank lines, 9 unusable lines (each a different failure), plus invalid optional values |
| `port_scan_small.jsonl` | 17 records in scrambled order: 192.0.2.66 hits 12 TCP ports on 203.0.113.5 in 11 s (plus one ICMP record that must be ignored); 192.0.2.10 makes 4 normal connections |
| `burst_transfer_small.jsonl` | 31 records in scrambled order. Expected: 3 alerts. 192.0.2.30 makes 25 connections in 4.8 s (burst). 192.0.2.40 uploads 600,000 + 500,000 bytes 60 s apart (one transfer alert; the second connection has `missed_bytes` 400,000, so a warning). External 203.0.113.9 downloads 2,000,000 bytes from internal 192.0.2.50 (counted via `resp_bytes`). No alert for: internal-to-internal 5 MB, an external host uploading 5 MB *into* the network, and external-to-external 9 MB |
| `config_test.json` | Test-only config: port scan 10 ports / 60 s, burst 20 connections / 10 s, outbound 1,000,000 bytes / 300 s, `max_evidence_uids` 5, internal 192.0.2.0/24 and 2001:db8::/32 |

Most edge cases (threshold ±1, window edges, episodes, grouping, ordering,
direction) are built as records inside `test_port_scan.py`,
`test_connection_burst.py` and `test_outbound_transfer.py`, so each test
shows its exact timestamps and byte counts.

Empty files, TSV headers, byte-order marks and CRLF line endings are created
inside the tests themselves.
