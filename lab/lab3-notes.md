# Lab3 notes: observed values (milestone 6D)

Run as written in `lab/lab3-run.md`, against the plan and pre-run amendment in
`lab/lab3-plan.md`. All values below are copied from Adree's local output.
Raw files stay in `lab-data/lab3/` (git-ignored).

## Freeze

nad 0.5.1. SHA256 recorded before the run and again after scoring, identical.
The `config.json` hashed here is the pre-Lab3 baseline, now kept as
`lab/config-baseline.json` (same hash); `config.json` has since been replaced
by the validated settings.

| File | SHA256 |
|---|---|
| `config.json` | `6E68CF8660C6F1D9B69FA645BE5D41D9693D22D51DE08E74F244ED0FDA20B3E0` |
| `lab/config-lab3.json` | `6C09B8AD0673B0DCF0A1FECBAF0A27BA65AEDEE199BE39DF2C9ABBDCDE9F6CCE` |

## Pre-flight

All checks passed: network `true 172.30.0.0/24`; 7 containers up; ping to
1.1.1.1 `Network unreachable`; HTTP `hello`; fractional sleep ok;
`head -c 1000000` gave 1000000; a 1,000-byte socat upload was logged by the
sink as `172.30.0.30  1000`; bridge `nadlab3br` UP.

Deviation: in the chat, the zero-device path in the pre-flight commands
was replaced in transit, so the first two attempts read a non-existent file
and the sink logged 0 bytes (pre-capture, test lines deleted). Re-run as
`cd /dev && head -c ... zero` passed. `scenario3.sh` on disk was checked and
contains the correct path; the capture run was not affected.

## Capture quality

| Item | Value |
|---|---|
| tcpdump | 37,774 captured, 37,774 received by filter, **0 dropped by kernel** |
| pcap size | 113,320,635 B |
| Zeek records | 669, 0 unparseable |
| missed_bytes | 0 connections, 0 bytes |
| conn_state | SF on all 669 |
| time span | 484.9 s; shortest quiet gap between phases 69 s |

## Ground truth (from `ground_truth.tsv`, whole seconds)

| Phase | Source | Start | End | Category |
|---|---|---|---|---|
| normal | 172.30.0.10 | 1796962428 | 1796962443 | benign |
| burst_near | 172.30.0.11 | 1796962514 | 1796962516 | near_miss |
| burst | 172.30.0.12 | 1796962586 | 1796962590 | positive |
| polling | 172.30.0.40 | 1796962660 | 1796962683 | benign |
| upload_near | 172.30.0.30 | 1796962754 | 1796962758 | near_miss |
| upload_split | 172.30.0.31 | 1796962828 | 1796962915 | positive |

## Measured signals vs predictions and delivery checks

Peaks are each phase's own traffic (`sweep.py` section 1, run once per config).

| Phase | Predicted | Measured | Delivery check | Delivered |
|---|---|---|---|---|
| normal | 5 connections | 5 (peak 2 / 5 s, 4 / 10 s) | 5 connections | yes |
| burst_near | 108 per 5 s and 10 s, about 2.1 s | 108 / 5 s, 108 / 10 s; 102 / 2 s | 105 to 110 per 5 s | yes |
| burst | 150 in about 3 s | 150 / 5 s; 93 / 2 s | at least 135 per 5 s | yes |
| polling | 85 to 95 / 5 s, 170 to 185 / 10 s, about 23 s | 88 / 5 s, 174 / 10 s, 400 over 23 s | at most 110 / 5 s and at least 110 / 10 s | yes |
| upload_near | 45,000,000 on one connection | 45,000,000 (Zeek) = 45,000,000 (sink) | 44,000,000 to below 50,000,000, missed 0 | yes |
| upload_split | 5 x 13,000,000 within about 90 s | 5 x 13,000,000 (Zeek = sink), 65,000,000 over 85.0 s | at least 60,000,000 in 300 s, each below 50,000,000, missed 0 | yes |

Receiver cross-check: all 6 sink lines equal Zeek `orig_bytes` for the same
connection. The lab2 iperf3 overshoot (1.19375x) does not occur with the
byte-exact stream.

Burst rate: burst_near reached 102 in 2 s (about 51/s, as in lab2); burst
reached 93 in 2 s (about 46/s), slightly slower, but all 150 fell within 5 s.

## Order of work

The measured-signals step ran `sweep.py`, whose table 3 already shows detector
outcomes, before the formal scoring loop. Predictions, delivery checks and
both configs were fixed before the capture (hashes above), so seeing table 3
first could not change them; nothing was tuned from it.

## Scoring (`nad detect` + `nad evaluate`, tolerance 1 s)

| Input | Config | Alerts | Should alert | Should be quiet | Unmatched |
|---|---|---:|---|---|---:|
| capture | baseline | 4 | 2 detected of 2 | 2 quiet of 4 (burst_near, polling ALERTED) | 0 |
| capture | candidate | 2 | 2 detected of 2 | 4 quiet of 4 | 0 |
| fixture | baseline | 1 | 1 detected, scan_slow MISSED | 2 quiet of 2 | 0 |
| fixture | candidate | 2 | 2 detected of 2 (scan_slow detected independently) | 2 quiet of 2 | 0 |

Alert ids: capture burst `connection_burst-eed5cb20b62e` and upload_split
`outbound_transfer-ead234582c3d` (same id under both configs); baseline-only
`connection_burst-74aae4283910` (burst_near), `connection_burst-a0f9ac1b949d`
(polling); fixture scan `port_scan-e48c5d3b91e9`, scan_slow
`port_scan-34cb694d284b` (candidate only).

## Cleanup

Lab containers and network `nad-lab3` removed after scoring; `lab-data/lab3`
kept.
