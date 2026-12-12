# Lab 2 capture notes

Observed results of the lab2 run planned in `lab2-plan.md`. The prediction
table in the plan was written before the run and has not been changed; the
differences are recorded here. Raw pcap and Zeek logs stay in
`lab-data/lab2/` (git-ignored).

## Capture

| Item | Value |
|---|---|
| tcpdump | 23,872 packets captured, 23,872 received by filter, **0 dropped by kernel** |
| pcap size | 415,483,696 bytes |
| Zeek conn.log | 1,969 records, 0 unparseable lines, span 1,206.2 s |
| missed_bytes | 0 connections with missed_bytes > 0 (total 0) |
| ground_truth.tsv | 13 phases, all recorded |

The capture-quality changes worked in this run: no kernel drops and no
missed bytes, versus about 47% drops in lab1. Byte counts in lab2 are
therefore observed, not inferred from sequence numbers.

Packet count is low for about 400 MB of payload because packets between
containers on one host are usually segmentation-offloaded (large packets
up to about 64 KB), so this is not by itself a sign of loss.

### Incident: capture file at an unexpected path

`docker cp nad2-capture:/tmp/lab2.pcap` failed. `docker inspect` showed the
`-w` argument had reached tcpdump as a different, host-style path, so
tcpdump wrote the file relative to its working folder `/root` (`docker diff`:
`A /root/...`). Recovered by `docker commit` of the stopped container and a
script-file `find` + `cp` inside a throwaway container. Recovered size
415,483,696 bytes, readable by Zeek. Cause of the rewrite not established.
Fix in the plan: pass a relative file name (`-w lab2.pcap`), which cannot be
rewritten as a path, and copy from `/root/lab2.pcap`. Lesson: Windows
PowerShell 5.1 also mangles `"` inside arguments to native programs, so
multi-line container commands go in a script file, not `sh -c '...'`.

## Ground truth vs conn.log (check_lab.py)

| Phase | Category | Source | Conns | orig_bytes | resp_bytes |
|---|---|---|---|---|---|
| normal | benign | .10 | 5 | 405 | 445 |
| burst_near | near_miss | .10 | 90 | 7,290 | 8,010 |
| burst | positive | .10 | 150 | 12,150 | 13,350 |
| polling | benign | .40 | 400 | 34,800 | 35,600 |
| upload | positive | .10 | 2 | 75,104,814 | 318 |
| download | benign | .10 | 2 | 578 | 75,104,573 |
| internal_copy | benign | .10 | 2 | 75,104,797 | 319 |
| upload_near | near_miss | .30 | 2 | 50,070,045 | 339 |
| upload_split | positive | .31 | 10 | 62,917,292 | 1,620 |
| external_pull | positive | .100 | 2 | 578 | 75,104,573 |
| scan_small | near_miss | .20 | 80 | 0 | 0 |
| scan_slow | slow | .20 | 200 | 0 | 0 |
| scan | positive | .20 | 1,024 | 0 | 0 |

Connection counts match the scenarios exactly (each iperf3 run is one
control and one data connection).

### Finding: iperf3 sent more than `-n` asked for (rate-capped runs)

| Run | Asked (`-n`) | Data connection payload | 128 KiB blocks |
|---|---|---|---|
| lab1 transfer, no `-b` | 50 MiB = 400 blocks | 52,428,837 | 400 (+37 B) |
| lab2 upload_split, `-b 100M`, each | 12 MiB = 96 blocks | ~12,582,912 each (phase total fits 5 x 96 blocks + 5 control conns) | 96 |
| lab2 upload_near, `-b 100M` | 40 MiB = 320 blocks | 50,069,541 | 382 (+37 B) |
| lab2 upload / internal_copy / download / external_pull, `-b 100M` | 60 MiB = 480 blocks | about 75,104,256 to 75,104,293 | 573 |

Both larger rate-capped runs sent 1.19375 x the requested amount (whole
128 KiB blocks, iperf3's default TCP block size). The cause is not
established; it appears with `-b` on the 40 and 60 MiB runs but not on the
12 MiB runs. Zeek's ip_bytes agree with the payload counts and missed_bytes
is 0, so the extra bytes did cross the wire: this is the generator, not a
Zeek or detector counting error. The scenario script discarded iperf3's
own report (`> /dev/null`), so it cannot be cross-checked; future runs
should keep it (`--json` to a file in `/out`).

Consequence: **upload_near was not a near miss.** It sent 50,069,541 bytes,
69,541 bytes (0.14%) **above** the 50,000,000 threshold, instead of the
planned 41,943,040.

## Detector run: nad 0.4.0, proposed thresholds

Config: shipped `config.json` (internal 172.30.0.0/26; port scan 100 / 60 s;
burst 100 / 10 s; outbound 50,000,000 B / 300 s). Command:
`nad detect lab-data\lab2\conn.log --alerts-out lab-data\lab2\alerts-proposed.json`.

Result: **8 alerts** (connection_burst=3, outbound_transfer=4, port_scan=1).

| # | Alert | Host | Key values | Matches phase |
|---|---|---|---|---|
| 1 | connection_burst-290b50b4ca85 | .10 | 150 conns in 2.93 s | burst |
| 2 | connection_burst-703dd3cc8757 | .40 | 400 conns over 29.0 s, peak 143 / 10 s | polling (benign) |
| 3 | outbound_transfer-919874f3505d | .10 | 75,104,871 B, 3 conns, peak 75,124,254 | upload |
| 4 | outbound_transfer-497bf757197a | .30 | 50,069,541 B, 1 conn | upload_near |
| 5 | outbound_transfer-b228decfa326 | .31 | 62,916,786 B, 9 conns, 84.0 s | upload_split |
| 6 | outbound_transfer-faae53b8e8fa | .50 | 75,104,256 B, external_originated=1 | external_pull |
| 7 | connection_burst-9ef1dcc780bc | .20 | 1,024 conns in 0.043 s, related to #8 | scan |
| 8 | port_scan-f432929518d2 | .20 -> .100 | 1,024 distinct ports, related to #7 | scan |

All alerts: missed_bytes 0, no capture-loss warnings.

### Compared with the pre-registered predictions

| # | Phase | Predicted | Observed | Agrees |
|---|---|---|---|---|
| 1 | normal | none | none | yes |
| 2 | burst_near | none | none | yes |
| 3 | burst | burst | #1 | yes |
| 4 | polling | probably burst (benign) | #2, peak 143 | yes (predicted about 130) |
| 5 | upload | outbound .10 | #3 | yes |
| 6 | download | nothing of its own, at most a few hundred bytes added to #5 | none; 578 B of .10's request traffic absorbed into #3 | yes |
| 7 | internal_copy | none | none | yes |
| 8 | upload_near | none | **#4** | **no**: input was 50.07 MB, not 41.9 MB (generator overshoot above) |
| 9 | upload_split | outbound .31 | #5 | yes |
| 10 | external_pull | outbound .50, external_originated | #6 | yes |
| 11 | scan_small | none | none | yes |
| 12 | scan_slow | none (expected miss) | none | yes (a known false negative, by design) |
| 13 | scan | port_scan + burst, linked | #8 + #7, linked | yes |

Predicted 7 alerts; observed 8. The extra alert is the upload_near case.
Given the bytes actually sent, the detector applied its rule correctly; the
prediction was wrong because the scenario did not produce its intended input.

One plan note was also wrong: it expected 2 `SF` connections in the scan
because ports 8080 and 5201 are open. Both are above 1024, outside the
scanned range `1-1024`, so all 1,024 were `REJ`. That is a planning error, not
a detector result.

### Arithmetic checks

- #3 peak 75,124,254 = burst_near 7,290 + burst 12,150 + upload phase
  75,104,814. The normal phase (405 B) was already outside the 300 s window.
- #3 total 75,104,871 = upload phase 75,104,814 - 521 + download phase 578.
  So the episode is the upload data connection plus the two download
  connections' request bytes; the upload control connection (inferred 521 B)
  was not needed to reach the threshold. The 75 MB received during
  download and the 75 MB sent to internal .50 were not counted, as designed.
- #4, #5: peak - total = 504 and 506 B, the first control connection in
  each phase (in the window, not needed for the episode). #5 therefore lists
  9 of the phase's 10 connections.
- #6: phase resp_bytes 75,104,573 - alert 75,104,256 = 317 B, the control
  connection.
- #2: 400 / 29.0 s = 13.8 connections per second.

## Caveats

- Still one run per scenario. These are outcome checks against a plan, not
  detection or false-positive rates.
- All lab traffic is synthetic and quiet; real networks have much more
  benign activity near these thresholds.
- The upload_near result means the byte threshold was **not** tested with
  an input below it. The threshold sweep (step 6C) uses the observed
  values to show which thresholds would separate the cases.
