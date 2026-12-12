# Lab 1 capture notes

Observed facts from the lab1 recording. Raw pcap and Zeek logs stay in
`lab-data/lab1/` (git-ignored). All addresses are private lab addresses on an
isolated Docker network (`--internal`, verified `true 172.30.0.0/24`; a ping to
1.1.1.1 from the lab returned `Network unreachable`).

## Tools

- Zeek: 9.0.1 (`zeek/zeek:lts`), run with `-C -r lab1.pcap LogAscii::use_json=T`
- Lab image: `nicolaka/netshoot@sha256:7c6d613e96cbd29bc74f2d1d35035eeb2ec5e7b1cfbbc3277bd697bc3db7b40a`

## Ground truth

| Phase | Source | Start (epoch) | End (epoch) | Detail |
|---|---|---|---|---|
| normal | 172.30.0.10 | 1796382949 | 1796382964 | 5 HTTP requests to 172.30.0.100:8080, 3 s apart |
| burst | 172.30.0.10 | 1796383059 | 1796383063 | 150 sequential HTTP requests to 172.30.0.100:8080 |
| transfer | 172.30.0.10 | 1796383107 | 1796383108 | iperf3 upload of 50 MB to 172.30.0.100:5201 |
| transfer | 172.30.0.10 | 1796383169 | 1796383170 | iperf3 upload of 50 MB to 172.30.0.100:5201 (second run, unplanned but real) |
| scan | 172.30.0.20 | 1796383496 | 1796383496 | nmap -sT -Pn -n -p 1-1024 172.30.0.100 |

## Capture quality

tcpdump on exit: 3857 packets captured, 7301 received by filter,
**3444 dropped by kernel** (about 47%). pcap size: 3,798,521 bytes.

## Zeek conn.log summary (check_lab.py)

- 1183 records, 0 unparseable lines, span 546.6 s
- 172.30.0.20: 1024 connections, 1024 distinct ports on 172.30.0.100, all `REJ`
- 172.30.0.10: 159 connections (5 normal + 150 burst + 2 x 2 iperf3), 2 distinct ports, all `SF`

Connection counts match the ground truth exactly.

## Transfer connections (port 5201)

| uid | state | orig_bytes | orig_ip_bytes | missed_bytes |
|---|---|---|---|---|
| CI9WT83EhKWDovWlz3 | SF | 52,428,837 | 1,820,973 | 50,610,472 |
| CUXYsk1CK7ZuLu3lrg | SF | 499 | 1,287 | 0 |
| CP3f3146NmHEkycDy9 | SF | 52,428,837 | 1,640,565 | 50,790,776 |
| CGz0af2muOvniE7Uul | SF | 498 | 1,234 | 0 |

`orig_bytes` (derived from TCP sequence numbers) still reports about 50 MiB per
upload, despite heavy capture loss. `orig_ip_bytes` only counts packets Zeek
actually saw, so it is far lower. `missed_bytes` records the gap.

## Implications for the detector

- The outbound rule should measure `orig_bytes` (payload, sequence-number based)
  and report `orig_ip_bytes` and `missed_bytes` alongside it as data-quality evidence.
- Using `orig_ip_bytes` alone would have badly under-counted this transfer.
- `orig_bytes` is still an inference, not a measurement: Zeek's docs warn it
  "might be inaccurate (e.g., due to large connections)".
- A non-zero `missed_bytes` should be flagged in the alert.

## Detector run: nad 0.3.0, port_scan rule

Config: `internal_networks` 172.30.0.0/26, `distinct_ports_threshold` 100,
`window_seconds` 60 (proposed values, not tuned). Command:
`nad detect lab-data\lab1\conn.log`. Local test suite: 90 tests, OK.

Result: 1 alert (`port_scan-4d8a8216a228`).

| Field | Value |
|---|---|
| Originator -> target | 172.30.0.20 (internal) -> 172.30.0.100 (external) |
| First / last seen | 2026-12-04T11:24:56.193Z -> 11:24:56.229Z (0.036 s) |
| Peak distinct ports in window / total | 1,024 / 1,024 |
| Connections, conn_state | 1,024, all `REJ` |

Compared with ground truth (scan phase, epoch 1796383496 = 11:24:56Z):

| Ground-truth phase | Expected from port_scan rule | Outcome |
|---|---|---|
| scan (172.30.0.20) | alert | alert raised, same second as ground truth |
| normal, burst, 2 x transfer (172.30.0.10) | no alert | no alert |

Caveats:

- One scan in one capture. This is a sanity check, not a detection rate.
- The two cases are far apart: the scan peaks at 1,024 distinct ports, while
  172.30.0.10 only ever reached 2 (8080 and 5201). Any threshold from 3 to
  1,024 gives the same outcome, so lab1 cannot justify the value 100.
- The scan was fast (all 1,024 ports in 0.036 s) and every port was refused,
  which is the easiest case for this rule.

## Detector run: nad 0.4.0, all three rules

Config: shipped `config.json` (`internal_networks` 172.30.0.0/26; port scan
100 ports / 60 s; burst 100 connections / 10 s; outbound 50,000,000 bytes /
300 s; all proposed, not tuned). Command:
`nad detect lab-data\lab1\conn.log --alerts-out lab-data\lab1\alerts-m5.json`.

Result: 4 alerts (`connection_burst=2, outbound_transfer=1, port_scan=1`).

| # | Alert | Host | When (UTC, 2026-12-04) | Key values |
|---|---|---|---|---|
| 1 | `connection_burst-18ce5aaf819b` | 172.30.0.10 | 11:17:39.824 -> 11:17:43.317 (3.49 s) | 150 connections, all to 172.30.0.100 8080/tcp, all `SF` |
| 2 | `outbound_transfer-1d28707fcabd` | 172.30.0.10 | 11:18:27.041 -> 11:19:29.488 (62.4 s) | 104,858,172 bytes in 3 connections; WARNING: missed_bytes 101,401,248 |
| 3 | `connection_burst-062e43aba80d` | 172.30.0.20 | 11:24:56.193 -> 11:24:56.229 (0.036 s) | 1,024 connections, 1,024 services, all `REJ`; related to #4 |
| 4 | `port_scan-4d8a8216a228` | 172.30.0.20 -> 172.30.0.100 | same as #3 | 1,024 distinct ports; related to #3 |

Compared with ground truth:

| Ground-truth phase | Expected | Outcome |
|---|---|---|
| normal, 5 HTTP requests (.10) | no alert | no alert |
| burst, 150 HTTP requests (.10, epoch 1796383059-063) | connection_burst | #1, starts at epoch 1796383059.824 |
| 2 x iperf3 upload (.10, epoch 1796383107 and 1796383169) | outbound_transfer, one alert (gap 62 s < 300 s window) | #2, starts at the first upload's data connection (1796383107.041) |
| scan (.20, epoch 1796383496) | port_scan, plus connection_burst by design | #4 and #3, linked through `related_alert_ids` |

Checks on alert #2 (arithmetic on the values above):

- `bytes_sent_total` = 52,428,837 + 52,428,837 + 498 (the second iperf3
  control connection). The first control connection (499 bytes,
  `CUXYsk1CK7ZuLu3lrg`) was not needed to reach the threshold, so the episode
  starts at the first data connection.
- 52,428,837 = 50 MiB (52,428,800, the `-n 50M` iperf3 amount) + 37 bytes, so the
  sequence-number-based `orig_bytes` is consistent with what was sent.
- `peak_bytes_in_window` (104,871,226) is 13,054 bytes higher than the total.
  The 300 s window at the second upload also held the first control connection
  (499) and the earlier HTTP requests to 172.30.0.100 (12,555 = 155 x 81 bytes,
  consistent with 155 requests of 81 bytes each). Those were in the window but
  not in the episode.
- `ip_bytes_sent_total` is 3,462,772, about 3.3% of the reported total. Zeek
  saw only a small part of the transfer's packets, so the alert relies on
  inferred byte counts. The WARNING is correct here, and a rule based on
  `orig_ip_bytes` would not have fired.

Caveats:

- One capture, one example per behaviour. This is a sanity check, not a
  detection rate or false-positive rate.
- The cases are far apart, so lab1 cannot justify any threshold. For .10's
  burst, any burst threshold from 5 to 150 gives the same outcome (5 normal
  requests about 3 s apart can put at most 4 in a 10 s window). For the transfer, any byte threshold
  from about 13 KB to 104.87 MB does. The 50 MB value is only about 5% below
  one upload.
- The capture lost most of the transfer's payload (see Capture quality). A
  cleaner capture is needed before byte-based results can be trusted.
- Lab traffic is unrealistically clean: no other hosts, no background noise.
