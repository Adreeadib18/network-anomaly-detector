# Lab3 validation report (milestone 6D)

## Question

Lab2 was used to choose candidate settings (`lab/lab2-sweep.md`). Do those
settings, frozen before any Lab3 data existed, behave as predicted on fresh
inputs, and do they fix the baseline's known problems without losing
detections?

| Rule | Baseline `config.json` | Candidate `lab/config-lab3.json` |
|---|---|---|
| port_scan | 100 ports / 60 s | 100 ports / 300 s |
| connection_burst | 100 connections / 10 s | 120 connections / 5 s |
| outbound_transfer | 50,000,000 B / 300 s | unchanged |

"Baseline `config.json`" means the file as it was during Lab3. It is now
`lab/config-baseline.json` (same SHA256); see Decision.

## Method

- Predictions, delivery checks and both config hashes were written down
  before collection (`lab/lab3-plan.md`, including its pre-run amendment).
- Two fresh inputs, scored separately with the same detector (nad 0.5.1) and
  evaluator:
  - **Capture:** isolated Docker network (`--internal`), 6 phases of HTTP
    traffic and byte-exact uploads, one source host per phase.
  - **Offline fixture:** synthetic Zeek records for 4 port-scan cases, so no
    scanning traffic was generated. One source host per phase.
- Each phase had a delivery check. Every phase passed, so no test was
  inconclusive (`lab/lab3-notes.md`).
- Capture quality: 0 kernel drops, 0 missed bytes, receiver byte counts equal
  Zeek's on every upload connection.

## Results

| Input | Phase | Category | Signal (measured) | Baseline | Candidate | Prediction met |
|---|---|---|---|---|---|---|
| capture | normal | benign | 5 connections | quiet | quiet | yes / yes |
| capture | burst_near | near_miss | 108 / 5 s | ALERTED | quiet | yes / yes |
| capture | burst | positive | 150 / 5 s | detected | detected | yes / yes |
| capture | polling | benign | 88 / 5 s, 174 / 10 s | ALERTED | quiet | yes / yes |
| capture | upload_near | near_miss | 45,000,000 B | quiet | quiet | yes / yes |
| capture | upload_split | positive | 65,000,000 B in 85 s | detected | detected | yes / yes |
| fixture | scan_small | near_miss | 80 ports (as designed) | quiet | quiet | yes / yes |
| fixture | scan_slow | slow | 160 ports in 238.5 s (candidate alert); under 100 / 60 s by design | MISSED | detected (own alert) | yes / yes |
| fixture | scan | positive | at least 150 ports / 60 s (as designed) | detected | detected | yes / yes |
| fixture | multiport_client | benign | about 20 services (as designed) | quiet | quiet | yes / yes |

Totals, candidate: capture 2 detected, 4 quiet; fixture 2 detected, 2 quiet;
0 unmatched alerts. This is exactly the prediction in `lab3-plan.md`. All 20
per-phase predictions (10 phases x 2 configs) were met.

## What this shows

- **connection_burst 5 s / 120** separates a real burst (150 in 5 s) from a
  steady fast poller (88 / 5 s) and a burst just under the threshold (108),
  which 10 s / 100 could not: the baseline raised 2 false alerts here.
- **outbound_transfer 50,000,000 / 300 s** now has a true below-threshold
  case. 45,000,000 B stayed quiet and a 65,000,000 B transfer split into
  five 13,000,000 B pieces was detected. Lab2's upload_near alert was an
  input defect (iperf3 sent more than requested), not a threshold problem.
- **port_scan 300 s / 100** detects a slow scan the 60 s window misses, while
  an 80-port scan and a 20-service client stay quiet when each is on its own
  host. This confirms the falsifiable prediction from Lab2.

## Limits

- **One run per scenario.** These are outcome counts, not detection or
  false-positive rates.
- **Margins are modest:**
  - burst_near is 12 connections below 120, and burst is 30 above it.
  - polling is 32 below 120.
  - upload_near is 5,000,000 B (10%) below 50,000,000, and upload_split is
    15,000,000 B above it.
  - Real traffic varies more than these lab scripts do.
- **The port-scan result is synthetic.** It tests the detector's logic on
  Zeek-format records. It does not test how Zeek logs live scan traffic or
  capture quality under scanning. Live scans exist only in Lab2, which was
  the tuning data.
- **Known trade-offs, deliberately not tested as passes:**
  - A burst spread evenly over 10 s at under about 24 connections/s no longer
    alerts.
  - One host doing a small scan followed by other scans within 300 s is
    merged into one episode (seen in Lab2). This is intended behaviour, but
    the small scan alone is not separately judged.
- **Lab traffic is simple:** one target, one service per phase, zero-filled
  payloads, a Docker bridge. Benign traffic on a real network will include
  patterns these phases do not.

## Decision

The candidate settings passed their pre-registered test on fresh inputs, so
they are the recommended configuration for this tool. Any further threshold
change made after seeing Lab3 must be checked on another fresh input before
it is called validated.

Applied: `config.json` now uses these settings (same rule values as
`lab/config-lab3.json`, which is kept unchanged as the frozen Lab3 file). The
old defaults are in `lab/config-baseline.json`.
