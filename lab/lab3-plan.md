# Milestone 6D: Lab3 validation plan

**Status: predictions only. Lab3 has not been run.** Lab2 was used to select the candidate settings; it is not independent validation. The local 6C suite passed 180 tests in 2.023 s, as reported by Adree. That is a regression check, not a Lab3 result.

> **After Lab3:** the candidate settings became the default `config.json`. The
> baseline used below is preserved byte-for-byte as `lab/config-baseline.json`
> (same SHA256, `6E68CF86...B3E0`). To reproduce this plan, use that file
> wherever it says baseline `config.json`. `lab/config-lab3.json` is unchanged.

## Freeze the comparison before collecting data

| Rule | Baseline `config.json` | Candidate `lab/config-lab3.json` |
|---|---|---|
| Port scan | 100 distinct destination ports in 60 s | 100 distinct destination ports in 300 s |
| Connection burst | 100 connections in 10 s | 120 connections in 5 s |
| Outbound transfer | 50,000,000 payload bytes in 300 s | Unchanged |

Freeze recorded from Adree’s local PowerShell output before collecting Lab3 data: NAD `0.5.1`.

| File (in the order passed to `Get-FileHash`) | SHA256 |
|---|---|
| `config.json` | `6E68CF8660C6F1D9B69FA645BE5D41D9693D22D51DE08E74F244ED0FDA20B3E0` |
| `lab/config-lab3.json` | `6C09B8AD0673B0DCF0A1FECBAF0A27BA65AEDEE199BE39DF2C9ABBDCDE9F6CCE` |

Keep both configs unchanged while scoring. Use fresh inputs, not Lab2 records with changed labels or shifted timestamps. Evaluate each input against both configs with the same ground truth.

## Scenarios and predictions

Use two inputs and report them separately: a fresh, isolated capture for benign application traffic and test-file transfers, and a fresh offline Zeek-format fixture for the port-scan cases. The fixture tests detector behavior without generating scanning traffic. Treat the transfer destination as external under the lab CIDR convention, not as a public internet host. Use separate source hosts for phases that could otherwise aggregate; if a source must be reused, leave more than 300 s between the last relevant connection of the earlier phase and the first of the next. In the offline fixture, give each scan phase its own source.

| Input | Phase / category | Intended rule and expected signal | Baseline prediction | Candidate prediction |
|---|---|---|---|---|
| Capture | `normal` / benign | None; low-volume requests to one test service | Quiet | Quiet |
| Capture | `burst_near` / near_miss | Connection burst; 105 to 110 connections within 5 s, to one service | Alerted | Quiet |
| Capture | `burst` / positive | Connection burst; at least 135 connections within 5 s, to one service | Detected | Detected |
| Capture | `polling` / benign | Connection burst; roughly 90 per 5 s and 180 per 10 s during steady polling | Alerted | Quiet |
| Capture | `upload_near` / near_miss | Outbound transfer; about 45,000,000 payload bytes, strictly below 50,000,000 including control traffic counted by NAD | Quiet | Quiet |
| Capture | `upload_split` / positive | Outbound transfer; at least 60,000,000 payload bytes across connections from one sender within 300 s; each connection below 50,000,000 | Detected | Detected |
| Fixture | `scan_small` / near_miss | Port scan; 80 distinct ports to one destination; fewer than 100 connections total | Quiet | Quiet |
| Fixture | `scan_slow` / slow | Port scan; 150 to 200 distinct ports to one destination within 300 s, but fewer than 100 in every 60 s window | Missed | Detected independently, not covered |
| Fixture | `scan` / positive | Port scan; at least 150 distinct ports to one destination within 60 s; keep connection peaks below both burst thresholds to isolate the port rule | Detected | Detected |
| Fixture | `multiport_client` / benign | Port scan; successful connections to about 20 distinct services on one destination, with counts below both burst thresholds | Quiet | Quiet |

## Before scoring

1. Record phase names, categories, intended rules, hosts, and observed start and end timestamps in separate Lab2-format ground-truth TSVs. Write labels before looking at alerts. Ensure the evaluator's 1 s tolerance does not make phase boundaries ambiguous.
2. For the capture, preserve the original pcap, Zeek `conn.log`, capture counters and transfer tool JSON reports. Record parse errors and missed bytes. Inspect measured signals from the logs before interpreting outcomes. The tool report cross-checks the transfer size; the detector's decision is based on Zeek payload bytes, not the requested size or IP-layer bytes.
3. If a phase does not deliver its specified signal, record the actual value and mark the planned test inconclusive. Preserve that run. For example, an `upload_near` at or above 50,000,000 bytes does not test below-threshold behavior. Correct the input in a separate run without changing the config or retrospectively relabeling the original phase.

## Pre-run amendment: capture method (written before any Lab3 capture data)

Configs, hashes, phases, categories and predictions above are unchanged. This
section fixes how the capture phases are generated and when a phase counts as
delivered. Run steps: `lab/lab3-run.md`.

**Transfers use a byte-exact stream instead of iperf3.** In Lab2, rate-capped
iperf3 runs of 40 and 60 MiB sent 1.19375x the requested size (cause unknown),
which pushed `upload_near` over the threshold. Lab3 sends exactly N x 1,000,000
bytes of zeros over one TCP connection (`head -c` in a loop, piped into
`socat`), paced to about 100 Mbit/s as in Lab2. The target runs a sink on port
9000 that logs bytes received per connection to `sink_bytes.tsv`; this replaces
the "transfer tool JSON reports" in step 2 above. There is no control
connection, so the phase total should equal the payload.

| Host | IP | Phase | What it does |
|---|---|---|---|
| nad3-target | 172.30.0.100 | (target) | HTTP 8080, byte sink 9000 (`lab/target3.sh`) |
| nad3-ws | 172.30.0.10 | normal | 5 HTTP requests, 3 s apart |
| nad3-near | 172.30.0.11 | burst_near | 108 sequential HTTP requests |
| nad3-burst | 172.30.0.12 | burst | 150 sequential HTTP requests |
| nad3-poller | 172.30.0.40 | polling | 400 health checks, 0.035 s pause |
| nad3-laptop | 172.30.0.30 | upload_near | 1 stream of 45,000,000 B |
| nad3-backup | 172.30.0.31 | upload_split | 5 streams of 13,000,000 B, 20 s apart (65,000,000 B) |

Every phase has its own source, so no rule can merge two phases. 70 s quiet gap
after each phase.

**Expected measured signals (predictions).** Rates are from Lab2 (sequential
curl about 51/s; with a 0.05 s pause, 13.8/s). With a 0.035 s pause the poller
should run at about 17/s.

| Phase | Predicted signal |
|---|---|
| burst_near | 108 connections, all within about 2.1 s, so 108 per 5 s and per 10 s |
| burst | 150 connections in about 3 s |
| polling | about 85 to 95 per 5 s and 170 to 185 per 10 s; about 23 s long |
| upload_near | Zeek `orig_bytes` 45,000,000 on one connection; sink logs 45000000 |
| upload_split | 5 connections of 13,000,000; 65,000,000 within about 90 s |

**Delivery checks** (decided now; a phase that fails its check is inconclusive,
recorded with its measured value, and not relabelled):

| Phase | Delivered if |
|---|---|
| normal | 5 connections |
| burst_near | peak in 5 s between 105 and 110 |
| burst | peak in 5 s at least 135 |
| polling | peak in 5 s at most 110 and peak in 10 s at least 110 (so it tests both configs) |
| upload_near | phase `orig_bytes` from .30 below 50,000,000 and at least 44,000,000, `missed_bytes` 0 |
| upload_split | total at least 60,000,000 within 300 s, every connection below 50,000,000, `missed_bytes` 0 |
| all | tcpdump `0 packets dropped by kernel`; sink bytes equal Zeek `orig_bytes` per connection |

## Score and report

From the project root in PowerShell, record the freeze information now:

```powershell
nad --version
Get-FileHash config.json, lab\config-lab3.json -Algorithm SHA256
```

After both input sets exist, run the same detector and evaluator against each one. Use `lab-data\lab3\capture` for the capture inputs and `lab-data\lab3\fixture` for the offline fixture; each should contain `conn.log` and `ground_truth.tsv`.

```powershell
foreach ($dir in @('lab-data\lab3\capture', 'lab-data\lab3\fixture')) {
    foreach ($run in @('baseline', 'candidate')) {
        $config = if ($run -eq 'baseline') { 'config.json' } else { 'lab\config-lab3.json' }
        $alerts = Join-Path $dir "alerts-$run.json"
        nad detect (Join-Path $dir 'conn.log') --config $config --alerts-out $alerts
        if ($LASTEXITCODE -ne 0) { throw "Detection failed: $dir / $run" }
        nad evaluate $alerts (Join-Path $dir 'ground_truth.tsv') --out (Join-Path $dir "evaluation-$run.json")
        if ($LASTEXITCODE -ne 0) { throw "Evaluation failed: $dir / $run" }
    }
}
```

Record planned vs. measured signals, predicted vs. actual outcomes, related alerts, and unmatched alerts. For the candidate, `covered` does not satisfy the standalone `scan_slow` prediction. If all inputs meet their specifications, the predicted candidate results are: capture **2 detected, 4 quiet**; fixture **2 detected, 2 quiet**; zero unmatched alerts in each. These are scenario counts, not estimates of detection or false-positive rates. The offline fixture does not validate packet capture quality or Zeek's handling of live port-scan traffic. If a threshold is changed after reviewing Lab3, evaluate that change on another fresh input before claiming validation.
