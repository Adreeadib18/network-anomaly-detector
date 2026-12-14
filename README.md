# Network Anomaly Detector

A learning project: a Python command-line tool (`nad`) that analyses Zeek JSON
`conn.log` files generated from recorded lab traffic and flags activity worth
investigating.

> **Status: Milestone 9 (live dashboard), nad 0.8.0.** `nad summary` describes a
> conn.log. `nad detect` runs three rules: **port scan**, **connection
> burst** and **large outbound transfer**. `nad evaluate` compares alerts with
> lab ground truth. `nad report` turns saved alerts (and optionally an
> evaluation) into one offline HTML page. `nad watch` follows a conn.log that
> Zeek is still writing and prints alerts as they appear; with `--dashboard`
> it also shows them on a local, read-only browser page. Alerts are investigation indicators, not proof of an
> attack. Default thresholds were **tuned on one lab capture and validated on
> fresh lab inputs** (see [Validation status](#validation-status)). They are
> lab results, not rates measured on a real network.

## Scope

1. Possible port scanning (many distinct destination ports on one target in a time window): **implemented**
2. Connection bursts (many connections from one originator in a time window): **implemented**
3. Large outbound transfers (an internal host sending a lot of data to external hosts): **implemented**

Rule-based only, with no machine learning. `nad` never captures packets
itself: it reads conn.log files, either finished ones or (with `nad watch`) one
that Zeek is writing in an isolated lab. The dashboard is either a static HTML
report generated from saved output or, with `nad watch --dashboard`, the same
page served read-only on 127.0.0.1.

## Setup (Windows PowerShell)

Requires Python 3.11+. No third-party runtime dependencies.

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## Usage

```powershell
# Describe a log (nothing is flagged)
.\.venv\Scripts\python.exe -m network_anomaly_detector summary path\to\conn.log

# Run the detection rules (reads .\config.json by default)
.\.venv\Scripts\python.exe -m network_anomaly_detector detect path\to\conn.log
.\.venv\Scripts\python.exe -m network_anomaly_detector detect path\to\conn.log --config my-config.json
.\.venv\Scripts\python.exe -m network_anomaly_detector detect path\to\conn.log --json
.\.venv\Scripts\python.exe -m network_anomaly_detector detect path\to\conn.log --alerts-out reports\alerts.json

# Compare saved alerts with a lab ground-truth file
.\.venv\Scripts\python.exe -m network_anomaly_detector evaluate reports\alerts.json path\to\ground_truth.tsv
.\.venv\Scripts\python.exe -m network_anomaly_detector evaluate reports\alerts.json path\to\ground_truth.tsv --out reports\evaluation.json

# Build the offline HTML dashboard (--evaluation is optional)
.\.venv\Scripts\python.exe -m network_anomaly_detector report reports\alerts.json --evaluation reports\evaluation.json --out reports\report.html

# Follow a conn.log Zeek is still writing; Ctrl+C stops and saves the final alerts
.\.venv\Scripts\python.exe -m network_anomaly_detector watch path\to\conn.log --alerts-out reports\alerts.json
.\.venv\Scripts\python.exe -m network_anomaly_detector watch path\to\conn.log --interval 5

# Same, plus a live page at http://127.0.0.1:8765 (this computer only)
.\.venv\Scripts\python.exe -m network_anomaly_detector watch path\to\conn.log --dashboard
.\.venv\Scripts\python.exe -m network_anomaly_detector watch path\to\conn.log --dashboard --port 8800
```

Generate the input with Zeek's JSON output, e.g.
`zeek -C -r capture.pcap LogAscii::use_json=T`.

Exit codes: `0` success, whether or not alerts were raised (including empty
logs or logs with skipped lines); `2` usage error, an input, config, alert,
ground-truth or evaluation file that is missing, unreadable or invalid, or an
output file that cannot be written. `nad report` also exits `0` with a warning
when the evaluation links alert ids that are not in the alerts file (the two
files probably come from different runs). `nad watch` exits `0` when stopped
with Ctrl+C, and `2` if `--dashboard` cannot use its port.

## Live watch (`nad watch`)

`nad watch` follows a growing JSON conn.log, like `tail -f`:

- Every `--interval` seconds (default 2) it reads only the bytes added since
  the last check. A last line that Zeek has not finished writing is held back
  until its newline arrives, so it is never counted as invalid JSON.
- When new records arrive it re-runs the rules on **all** records read so far
  and prints each alert the first time its id appears. Ids are built from the
  episode's first connection, so an alert keeps its id as its episode grows.
- On Ctrl+C it prints a short summary and, with `--alerts-out`, writes the
  final alert document. That document is **identical to `nad detect`** on the
  same file (tested by feeding fixtures and the demo log in chunks that cut
  lines in half). The `--alerts-out` folder is checked before watching starts.
- If the file gets shorter (replaced or truncated) it starts again from the
  beginning with a warning. If it briefly cannot be read it warns once and
  keeps trying. A missing file at start, a TSV log or a bad config exit `2`.

Limits, by design for lab use:

- **Alerts are not instant.** Zeek writes a conn.log line when a connection
  *ends* (or times out), so an alert appears only after the connections that
  trigger it have been logged.
- **Live output is provisional; the final document is authoritative.** The
  printed text shows an alert as it was when first seen; its counts can grow
  afterwards. A connection that starts earlier but is logged later can also
  move an episode's start, giving it a new id, so an alert printed live may be
  replaced by another in the final result. The summary line shows both counts.
- Every record is kept in memory and the rules re-run on all of them each
  time new lines arrive. That is fine for a lab session, not for a
  long-running sensor.
- The log is read from the start. Disable Zeek log rotation for the session
  (`lab/lab8-run.md` shows how): a rotated file is only detected if the new file is
  smaller than what was already read.

## Live dashboard (`nad watch --dashboard`)

`--dashboard` starts a small web server inside `nad watch` and prints its
address (default `http://127.0.0.1:8765`, change it with `--port`). The page
is the `nad report` page in live mode: it asks the server for the current
alerts every 3 seconds and redraws only when they change. New alerts flash
briefly; filters, the open page and the cursor in a filter box survive a
refresh. The header shows "Live · updated N s ago", records read, restarts
and any read error. When `nad watch` stops, the server stops too and the page
shows "Connection lost · showing the last data". The Evaluation tab is hidden
in live mode (run `nad evaluate` and `nad report` on the saved file).

Safety:

- Bound to **127.0.0.1 only**, so other computers cannot connect.
- Read-only: `GET`/`HEAD` on `/` and `/api/alerts`; every other method gets
  `405`, every other path `404`. There are no buttons that change anything.
- Requests whose `Host` header is not `127.0.0.1:PORT` or `localhost:PORT`
  get `403`, so a web page using DNS rebinding cannot read the data. No CORS
  headers are sent, so other sites cannot read it either.
- Content Security Policy as for `nad report`, except the page may fetch from
  its own origin (`connect-src 'self'`). `nosniff`, `no-referrer`,
  `no-store`, and `frame-ancestors 'none'` on every response.
- Same limits as `nad watch`: the page is provisional, the `--alerts-out`
  file is final.

The page shows host addresses from the log. Do not post screenshots of it
from real networks; redact lab screenshots before publishing.

## Dashboard (`nad report`)

`nad report` writes one self-contained HTML file. Open it in a browser; it
needs no server and no internet connection.

- **Overview:** alert counts per rule, a timeline of alert episodes, the
  detection settings used, and the most recent alerts.
- **Alerts:** a table filterable by rule, host and "warnings only"; click a
  row for the alert's detail page (observed values, threshold, warnings,
  evidence uids, related alerts).
- **Hosts:** each alert's subject host with its alerts; click one to filter
  the alert list.
- **Evaluation:** phase outcomes from `nad evaluate --out`, when given.
- Light and dark themes (follows the system setting; toggle in the header).

How it is built: the alert and evaluation JSON are embedded in the page, with
`<`, `>` and `&` escaped so log content cannot end the script block. The page
renders log values as text only (never as HTML), and its Content Security
Policy (`default-src 'none'`) blocks every network request. The same inputs
always produce the same file.

## Configuration (`config.json`)

```json
{
  "schema_version": 1,
  "internal_networks": ["172.30.0.0/26"],
  "max_evidence_uids": 20,
  "rules": {
    "port_scan":         { "enabled": true, "distinct_ports_threshold": 100, "window_seconds": 300 },
    "connection_burst":  { "enabled": true, "connections_threshold": 120, "window_seconds": 5 },
    "outbound_transfer": { "enabled": true, "bytes_threshold": 50000000, "window_seconds": 300 }
  }
}
```

| Key | Meaning |
|---|---|
| `internal_networks` | CIDR ranges this tool treats as internal. Empty means internal/external is reported as unknown. **Required** while `outbound_transfer` is enabled. Set this to your own network's ranges; the default is the lab's. |
| `max_evidence_uids` | Cap on uids listed per alert (default 20). The full count is always reported. |
| `port_scan.distinct_ports_threshold` | Alert when a pair reaches this many distinct ports in one window (`>=`). **Default: 100.** |
| `port_scan.window_seconds` | Sliding window length. **Default: 300.** |
| `connection_burst.connections_threshold` | Alert when one originator starts this many connections in one window (`>=`). **Default: 120.** |
| `connection_burst.window_seconds` | **Default: 5.** |
| `outbound_transfer.bytes_threshold` | Alert when one internal host sends this many payload bytes to external hosts in one window (`>=`). **Default: 50,000,000 (50 MB).** |
| `outbound_transfer.window_seconds` | **Default: 300.** |

These defaults were chosen on the lab2 capture and then checked on fresh lab3
inputs (`lab/lab3-validation.md`). The earlier defaults (port scan 100 / 60 s,
burst 100 / 10 s) are kept in `lab/config-baseline.json` so the lab runs can
be reproduced. On another network, expect to re-tune them.

All three rules must be present in the file (set `"enabled": false` to turn
one off). Validation is strict: unknown keys (such as a typo), wrong types and
out-of-range values stop the run with a clear error instead of silently
falling back to defaults.

## Window behaviour (all rules)

- Records are sorted by `(ts, uid)`, because conn.log is not in `ts` order.
- **Sliding window:** for an item at time `t` the window is
  `[t - window_seconds, t]`, **both ends inclusive**. It slides, so activity
  that crosses a fixed clock boundary is still seen whole.
- **Trigger:** the window's value (distinct ports, connections, bytes) `>=` threshold.
- **Episode start:** at the trigger, the shortest run of most recent items in
  the window that still reaches the threshold. Older items that were not
  needed (a port that is hit again later, small traffic before one big
  transfer) are left out. For a plain connection count every item in the
  window is needed, so they are all included.
- **No duplicate alerts:** one alert per episode. An episode keeps absorbing
  the group's later items until a quiet gap **longer than** `window_seconds`
  (a gap of exactly `window_seconds` keeps it open). A new trigger after that
  is a new alert.
- **Peak:** the highest window value while the episode was open.

## Detection logic: possible port scan

- **Grouping:** per (originator, target) pair. Different targets, or different
  originators, are never combined.
- **What counts:** distinct `(protocol, responder port)` values, so 53/tcp and
  53/udp are two ports. TCP and UDP only; ICMP and records without a port are
  excluded. Repeated connections to one port count once.
- **Evidence:** first/last seen, originator/target with internal/external
  classification, peak distinct ports in a window, total distinct ports,
  connection count, `conn_state` breakdown (e.g. many `REJ` or `S0`), a sample
  of ports, and supporting uids (capped).
- **Known limitations:** a slow scan below the rate (e.g. 1 port every 5 s,
  at most 61 ports in a 300 s window, with the default settings) is not
  detected. A horizontal scan (one port across many hosts) is not what this
  rule looks for. Busy legitimate services (e.g. some UDP or ephemeral-port
  protocols) could trigger it. Steady traffic to the same target after a scan
  keeps the episode open and extends its end time, and with a 300 s window a
  small scan followed by other scans of the same target within 300 s is
  merged into one alert.

## Detection logic: connection burst

- **Grouping:** per originator. Every record counts: any target, any port,
  any protocol (ICMP included). Each conn.log record is one connection.
- **Evidence:** peak connections in a window, total connections, distinct
  and top targets, distinct and top services (e.g. `8080/tcp`), protocol and
  `conn_state` breakdowns, supporting uids (capped, in time order).
- **Known limitations:** volume alone says nothing about intent. Health
  checks, monitoring agents, browsers opening many connections, DNS
  resolvers and NAT gateways (many users behind one address) can all exceed a
  fixed threshold. A low-and-slow pattern below the rate is not detected;
  with the default 5 s window that includes a burst spread evenly at under
  about 24 connections per second.

## Detection logic: large outbound transfer

- **Grouping:** per internal host; bytes to all external destinations are summed.
- **What is measured:** payload bytes **sent by the internal host**:
  - internal host originated the connection to an external host: `orig_bytes`
  - external host originated the connection to an internal host (for example a
    download from an internal server): `resp_bytes`
- **Ignored:** internal-to-internal and external-to-external traffic, data an
  external host sends into the network, and records whose byte count is
  missing or zero.
- **Evidence:** peak bytes in a window, total bytes, bytes per destination
  (top 10), connections by direction, IP-level bytes (`ip_bytes_sent_total`,
  and how many connections lacked them), `missed_bytes` totals, and uids
  sorted **largest first**, so the cap never hides the big transfer.
  `bytes_sent_total` is the alert's own traffic; `peak_bytes_in_window` is
  everything this host sent in the busiest window. The peak can therefore be
  larger than the total: the window can still hold earlier small traffic that
  was not needed to reach the threshold and so is not part of the alert. This
  is expected, not a counting error, and the alert summary says so when it
  happens.
- **Warnings:** when any connection in the episode has `missed_bytes > 0`
  the alert carries a WARNING: the capture lost data, and the byte total is
  inferred rather than observed.
- **Known limitations:**
  - For TCP, Zeek derives `orig_bytes`/`resp_bytes` from sequence numbers.
    Zeek's docs note these "might be inaccurate (e.g., due to large
    connections)". They can stay close to the true size even when packets were
    lost, which is why `ip_bytes` and `missed_bytes` are shown next to them.
  - `missed_bytes` is per connection, not per direction.
  - A connection's bytes are counted at its start (`ts`), even if the data
    flowed for minutes, so a long transfer is placed at its start.
  - The rule only knows what `internal_networks` says. A wrong or missing
    range gives wrong results, and without one the rule refuses to run.
  - Backups, software updates, cloud sync and video calls are normal large
    outbound flows.

## Related alerts

A fast port scan is also a connection burst, so both rules can fire on the
same activity. Both alerts are kept. When alerts from **different rules** are
about the **same host** (originator, or internal host for transfers) and
their time ranges overlap, each lists the other in `related_alert_ids`
(shown as `Related:` in the terminal).

### Alert JSON

`--json` and `--alerts-out` produce one document with `schema_version`,
`tool`, `input`, `config` (the values actually used), `alert_count` and
`alerts`. Each alert has `alert_id` (deterministic), `rule`, `title`, `summary`,
`first_seen`/`last_seen` (epoch and UTC), `duration_seconds`, `hosts`,
`observed`, `threshold`, `evidence` (`uids`, `uid_count`, `uids_truncated`),
`warnings`, `related_alert_ids` and `note`. Alerts are ordered by
`first_seen`, then rule, then id. The output contains no wall-clock timestamps, so the same input
and config always give identical output.

## How the reader handles input

- One JSON object per line (Zeek JSON Lines). Blank lines are ignored.
- A record is usable only with a valid `ts`, `uid`, `id.orig_h` and `id.resp_h`.
  Otherwise the line is skipped and the reason is counted (for example
  `invalid_json`, `missing:uid`, `invalid:ts`).
- Other fields are optional. Missing, null or invalid values become "unknown";
  invalid ones are counted so they are never silently dropped.
- Booleans, NaN, negative counts and out-of-range ports are rejected.
- Zeek's default TSV format is detected and rejected with a hint to use JSON.
- File order is kept. Zeek writes a conn.log entry when a connection ends,
  while `ts` is its first packet, so records are often out of `ts` order;
  the summary reports how often, and the detectors sort by `ts`.

## Zeek fields used

| Field | Meaning (per Zeek docs) |
|---|---|
| `ts` | Time of the connection's first packet (Unix seconds) |
| `uid` | Unique connection ID, used as evidence in alerts |
| `id.orig_h` / `id.resp_h` | Originator (who started the connection) / responder |
| `id.resp_p` | Responder port. For ICMP Zeek stores type/code here, so ICMP is excluded from port counts |
| `proto` | Transport protocol (`tcp`, `udp`, `icmp`) |
| `conn_state` | Connection outcome, e.g. `SF` normal, `REJ` rejected, `S0` no reply |
| `orig_bytes` / `resp_bytes` | Payload bytes sent by the originator / responder. For TCP derived from sequence numbers; may be inaccurate |
| `orig_ip_bytes` / `resp_ip_bytes` | IP-level bytes (headers included) the originator / responder sent, counted from packets Zeek actually saw |
| `missed_bytes` | Bytes missed in content gaps (capture loss), for the whole connection |

The originator is not necessarily an internal host. Internal/external
classification comes from this tool's own `internal_networks` setting,
not Zeek's `local_orig`/`local_resp` (which by default mark all private
address space as local).

## Evaluating against lab ground truth (`nad evaluate`)

The lab script (`lab/scenario.sh`) records each scripted phase in
`ground_truth.tsv`: phase, source, start and end (whole epoch seconds), and
in the lab2 format also target and category. `nad evaluate` matches the
alerts from `nad detect --alerts-out` to those phases:

- **Attribution.** An alert belongs to a phase when its subject host (the
  originator, or the internal host for transfers) is the phase's source or
  target, and its `first_seen` falls in `[start - tolerance, end + 1 + tolerance)`
  (default tolerance 1 s; `end + 1` because ground-truth seconds are rounded
  down). `first_seen` is where the alert's episode began, so an alert belongs
  to the phase that started it. If several phases fit, the one whose exact
  interval is closest wins and the alert is marked ambiguous.
- **Truth classes.** `positive` and `slow` phases should be flagged (`slow`
  is the targeted behaviour spread below the rule's rate, a known blind
  spot). `near_miss` and `benign` phases should stay quiet. lab1 files have
  no category column; known phase names get a default category, unknown ones
  are reported as `unlabelled` and not scored.
- **Outcomes.** Should alert, first match wins: `detected` (its own alert
  from the rule the phase targets), `covered` (inside an earlier alert of the
  targeted rule for the same host, e.g. a second upload within the outbound
  window), `detected_other_rule` (only another rule fired), `MISSED`. Should be quiet: `quiet` (an earlier
  alert may still extend into it; this is shown as "inside ..."), `ALERTED`.
  Alerts matching no phase are listed separately.

One run per scenario gives outcome counts, not detection or false-positive
rates. The evaluator also cannot tell whether a scenario produced the input
it intended: in lab2 the `upload_near` phase sent more bytes than planned
(see `lab/lab2-notes.md`), so its `ALERTED` outcome is a scenario problem,
not a rule error.

## Validation status

Unit tests (220) use synthetic fixtures with documentation-only IP ranges.
They cover threshold ±1, inclusive window edges, episode gaps, grouping,
input order, traffic direction, capture-loss warnings, evidence caps,
related-alert links, for `nad report` the embedded data, offline page,
hostile log text and input errors, for `nad watch` partial lines,
truncation, a vanishing file, each alert printed once, and a final result
equal to `nad detect`, and for `--dashboard` the loopback bind, security
headers, refused hosts/methods/paths, a port already in use, and an API that
follows the log and ends equal to the saved file. All 220 pass on Windows
(Python 3.14). The dashboard's in-browser behaviour (filters, tooltips, theme
toggle, live refresh) has no automated test.

Live Zeek (lab8, nad 0.7.0): `nad watch` followed the conn.log that Zeek
wrote live on the isolated lab3 network while the six lab3 burst and
transfer phases ran. Its saved alerts were byte-identical (SHA256) to
`nad detect` on the finished log, and `nad evaluate` gave 2 of 2 positive
phases detected by the intended rule, 4 of 4 benign/near-miss phases quiet,
0 unmatched alerts. Alert delay after each phase was not recorded. One run;
details in `lab/lab8-run.md`.

Dashboard replay (nad 0.8.0): `nad watch --dashboard` on the lab8 replay log
(420 records; its port-scan connections come from the synthetic lab3
fixture, so no scan traffic was generated). The page showed the 2 port-scan
alerts, hid the Evaluation tab, and switched to "Connection lost" after
watch stopped. The `--alerts-out` file was byte-identical (SHA256) to
`nad detect` on the same log. A second session fed the same fixture into an
empty log (20 lines every 3 s) with the page open: each port-scan alert
appeared once the 100th distinct port was logged (printed live with 100
ports, 160 in the final result, same alert ids as `nad detect`), new rows
flashed, a host filter kept its text, focus and URL through the refresh,
and a second `--dashboard` on the busy port exited `2` with a clear error.
Manual runs, not a browser test suite. A deliberate-bug check (10 injected mistakes, such as
`>=` changed to `>`, the wrong byte field for external-originated connections,
or summing connections instead of bytes) was caught by the suite. The same
check on the evaluator (10 injected mistakes) caught 9; the survivor removes
a guard that only matters when two phases on the same host overlap in time.
The lab threshold-sweep helper (`lab/sweep.py`) has its own tests; 10 of 10
injected mistakes were caught, after adding a bystander host and a second
window to the test data (3 had survived the first version of the tests).

Earlier runs below used the first, untuned defaults ("proposed thresholds":
port scan 100 / 60 s, burst 100 / 10 s, outbound 50 MB / 300 s), kept in
`lab/config-baseline.json`.

Held-out validation (lab3, nad 0.5.1): the current defaults were chosen on
lab2 (`lab/lab2-sweep.md`), then frozen (SHA256 recorded) with predictions
written before any lab3 data existed (`lab/lab3-plan.md`). Two fresh inputs:
an isolated capture (benign traffic, bursts, byte-exact uploads; 0 kernel
drops, 0 missed bytes) and a synthetic Zeek-format port-scan fixture, so no
scan traffic was generated. All 20 predictions (10 phases x 2 configs) were
met. Current defaults: capture 2 detected, 4 quiet; fixture 2 detected,
2 quiet; 0 unmatched alerts. The old defaults raised 2 false burst alerts
(a near-miss burst and a steady poller) and missed the slow scan. These are
one run per scenario with modest margins, not detection or false-positive
rates, and the port-scan result is synthetic. Details in
`lab/lab3-validation.md` and `lab/lab3-notes.md`.

Validation capture (lab2, nad 0.4.0, proposed thresholds): 13 scripted
phases including near misses, benign look-alikes and a slow scan, with
outcomes predicted before the run (`lab/lab2-plan.md`). Capture had 0
kernel drops and 0 missed bytes. 8 alerts against 7 predicted: 12 of 13
phases matched the prediction, the benign health-check poller raised a
burst alert (predicted), the slow scan was missed (predicted), and the
`upload_near` scenario turned out to send 50,069,541 bytes instead of the
planned 41,943,040, so it alerted. Details in `lab/lab2-notes.md`.

Lab run with all three rules (lab1, nad 0.4.0, proposed thresholds): 4
alerts, each matching a scripted activity. One burst for the 150-request
HTTP burst, one outbound transfer covering both iperf3 uploads (with a
capture-loss WARNING), and the scan reported as both a port scan and a
burst, linked as related. Normal traffic raised no alert. This is a sanity
check on one clean, small capture, not a detection or false-positive rate,
and it cannot justify the thresholds: each upload was about 52.4 MB, only
about 5% above the 50 MB threshold. Details in `lab/lab1-notes.md`.

First lab run (lab1, nad 0.3.0, proposed thresholds): the port-scan rule
raised 1 alert for the one scripted scan (172.30.0.20 -> 172.30.0.100,
1,024 distinct ports, all `REJ`) and none for the normal, burst or transfer
traffic. This is a single easy case, not a measured detection rate, and it
does not justify the threshold of 100. See `lab/lab1-notes.md`.

## Data handling

Packet captures and raw logs stay in `lab-data/` (git-ignored). Test fixtures
are synthetic and use documentation-only IP ranges. See `lab/` for how lab
traffic was generated.

Alert files, evaluations and HTML reports contain host addresses and
connection uids from the log. Write them to `reports/` (git-ignored apart from
its README) and do not publish reports made from real networks.

## Versions used

- Zeek 9.0.1 (`zeek/zeek:lts` Docker image)
