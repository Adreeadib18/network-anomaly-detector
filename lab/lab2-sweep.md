# lab2 threshold sweep: results and candidate settings (milestone 6C)

Source: `python lab/sweep.py lab-data/lab2/conn.log lab-data/lab2/ground_truth.tsv`
(nad 0.5.1, config.json as shipped then, now `lab/config-baseline.json`). 1,969 usable records, 13 phases, tolerance 1 s,
shortest quiet gap between phases 69 s. Raw output stays in `lab-data/` (git-ignored).

**Status: every setting below is tuned on lab2. None is validated until a fresh
capture (lab3) is run with phases designed before looking at its results.**

## Predictions vs result

| Prediction (written before the run) | Result |
|---|---|
| connection_burst, 10 s: thin separating range, about 144 to 150 | 144 to 150 (width 7): matched |
| outbound_transfer, 300 s: about 50,070,046 to 62,917,292 | same: matched |
| port_scan, scan_slow per-window counts | not predicted; measured 60 / 60 s, 200 / 300 s |
| windows longer than the phase gap merge neighbouring phases | confirmed: at 300 s / 81, scan_small, scan_slow and scan form one episode |

## Findings per rule

### connection_burst

| Window | Separating range | Real detector at the range edges |
|---:|---|---|
| 2 s | 91 to 106 (width 16) | burst detected, burst_near and polling quiet |
| 5 s | 91 to 150 (width 60) | burst detected, burst_near and polling quiet |
| 10 s (configured) | 144 to 150 (width 7) | configured 100 alerts on polling |
| 30 s | none (polling reaches 400) | |

The configured 10 s / 100 is why polling (400 connections over 29 s, peak 143 / 10 s)
alerted. A 7-connection range is too thin to choose from. At 5 s the burst
(150 in 2.93 s, about 51/s) and polling (about 14/s) separate by a wide margin.

Candidate: **5 s / 120** (about mid-range; roughly 24 connections/s sustained for 5 s).
Chosen over an allowlist for the poller: an allowlist hides the next host that
behaves the same way, while a shorter window changes what the rule measures.
Trade-off: a burst spread evenly over 10 s at under 24/s no longer alerts.

### outbound_transfer

| Window | Separating range |
|---:|---|
| 60 s | none (upload_split reaches only 37,750,383 B in any 60 s) |
| 300 s (configured) | 50,070,046 to 62,917,292 |
| 900 s | 50,070,046 to 62,917,292 |

upload_near was meant to be just under 50 MB but its data connection carried
50,069,541 B (phase total 50,070,045 B), so its alert at 50,000,000 is the rule
working as configured, not a detection error. Raising the threshold to about
56 MB to silence it would fit the threshold to a lab mistake.

Candidate: **keep 300 s / 50,000,000**. Gap: the rule has no true near-miss
below the threshold yet.

### port_scan

| Window | Positives only | Including scan_slow |
|---:|---|---|
| 60 s (configured) | 81 to 1,024 | none: scan_slow 60 < scan_small 80 |
| 300 s | 81 to 1,024 | 81 to 200 |
| 600 s | 81 to 1,024 | 81 to 200 |

At 60 s no threshold catches scan_slow (1 s scan delay, 60 ports per minute)
while keeping scan_small (80 ports) quiet; this is a limit of the window, not the
threshold. At 300 s the range 81 to 200 contains the existing threshold 100.

Candidate: **300 s / 100**. Any scan that reaches 100 ports within 60 s also
reaches 100 within 300 s, so it detects everything 60 s / 100 did, plus slow
scans down to about one new port every 3 s. Costs: longer, more merged episodes,
and more exposure to benign multi-port traffic, which lab2 cannot measure
(every benign phase used one port).

Caveats from table 3:

- 300 s / 100 itself was not in the default run (pending local check below).
- At 300 s / 81 the alert was attributed to scan_small and scan_slow was
  "covered": all three scan phases came from 172.30.0.20 with 69 s gaps, so one
  episode spans them. Real traffic like that is one scanning episode; for clean
  evaluation lab3 uses separate scanner hosts.
- At 300 s / 201 scan_slow was still detected, although its own value is 200:
  ports from a neighbouring scan phase were inside the window. Rows at 200 and
  201 are not evidence of headroom.

## Check pending on lab2

```
python lab/sweep.py lab-data/lab2/conn.log lab-data/lab2/ground_truth.tsv --window port_scan=300 --threshold port_scan=100,120,140 --threshold connection_burst=120 --out lab-data/lab2/sweep-check.md
```

Result (one rule varied at a time, others as configured):

| Rule | Window | Threshold | Should alert | Quiet | Departures |
|---|---:|---:|---|---|---|
| port_scan | 300 s | 100 | 4 + 2 covered of 6 | 4 of 7 | polling, upload_near, scan_small ALERTED; scan_slow, scan covered |
| port_scan | 300 s | 120 | same as 100 | same | same |
| port_scan | 300 s | 140 | same as 100 | same | same |
| connection_burst | 5 s | 120 | 5 of 6 | 6 of 7 | upload_near ALERTED; scan_slow MISSED (port_scan still 60 s) |

connection_burst 5 s / 120 behaves as predicted: burst detected, burst_near and
polling quiet.

port_scan at 300 s catches every should-alert scan (none missed), but at every
threshold from 81 to 140 the single alert is attributed to scan_small, because
scan_small's 80 ports plus the first ports of scan_slow (same source, 69 s later)
reach the threshold inside one 300 s window. Only at 200 (zero headroom over
scan_slow's own 200) does scan_small stay quiet. So lab2 **cannot show** whether
300 s / 100 keeps a standalone 80-port scan quiet; it shows only that phase-only
counting says it should (80 < 100). From a defender's view the merged alert is
reasonable (one host scanning twice within 5 minutes), but by the lab2 labels
it is a scan_small false positive and is recorded as such.

Decision: take **300 s / 100** into lab3 rather than 300 s / 200 (fits lab2's
exact scan_slow size) or 60 s / 100 (provably blind to scan_slow). Falsifiable
prediction for lab3: with scan_small on its own source host, it stays quiet.
If it alerts on its own, this choice is wrong and gets revisited.

Combined settings frozen in `lab/config-lab3.json`.

### Combined run on lab2 (`nad detect --config lab/config-lab3.json`, then `nad evaluate`)

Prediction written before the run: should alert 4 detected + 2 covered of 6,
quiet 5 of 7, 0 not matched. Result: **matched exactly.**

- 7 alerts: connection_burst 2, outbound_transfer 4, port_scan 1.
- Fixed compared with config.json: polling quiet (was ALERTED); scan_slow
  caught (covered, was MISSED).
- New compared with config.json: scan_small ALERTED, because one port_scan
  episode (340.9 s, 1,298 connections, 1,024 distinct ports) spans scan_small,
  scan_slow and scan from the same source.
- Unchanged: upload_near ALERTED (sent 50,069,541 B on its data connection,
  over the threshold).
- The 1,024-port scan also raised connection_burst (1,024 connections in
  0.043 s); the two alerts link to each other under "Related".

Presentation issue found (not a detection error): for outbound_transfer,
`peak_bytes_in_window` can exceed `bytes_sent_total` (upload: 75,124,254 vs
75,104,871; upload_near: 50,070,045 vs 50,069,541). The total counts only the
episode's connections, which start at the shortest suffix that reaches the
threshold; the peak window can also hold earlier, smaller connections from the
same host (for upload_near, the iperf3 control connection). Behaviour matches
the windowing design, but an analyst could read it as a bug. To clarify in
the alert text or docs before 6.5.

## Plan carried into lab3 (6D)

- Settings under test: port_scan 300 s / 100, connection_burst 5 s / 120,
  outbound_transfer 300 s / 50,000,000, internal 172.30.0.0/26.
- Separate source hosts for scan_small, scan_slow and scan; where a host is
  reused, cooldown longer than 300 s.
- Near-misses designed against the new settings: burst_near about 100
  connections in 5 s; a faster poller about 18/s (would have alerted under the
  old 10 s / 100); upload_near about 45 MB measured on the wire (keep iperf3
  `--json` output).
- New benign look-alike: one client using about 20 different services.
- Write predictions before the run; report detected / covered / missed / quiet
  counts as measured, without accuracy claims beyond this lab.
