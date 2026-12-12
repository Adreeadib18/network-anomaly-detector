# Lab 2 plan: validation capture

Written **before** the lab2 run. The expected outcomes below are predictions
made with the proposed thresholds. They are recorded first so the results
cannot be explained after the fact. Do not edit this table after the run;
record differences in `lab2-notes.md` instead.

## Goals

1. A capture without packet loss, so byte counts are observed rather than
   inferred (lab1 lost about 47% of packets and about 97% of transfer payload).
2. Cases **near** each threshold, not only far above it.
3. Benign activity that looks like the target behaviour (possible false positives).
4. A case each rule is expected to miss (a documented limitation).
5. Coverage of rule branches lab1 never exercised: an external host pulling
   data from an internal server, internal-to-internal transfers, inbound
   downloads, and a transfer split into small pieces.

## Hosts

All on an isolated Docker network (`--internal`), subnet 172.30.0.0/24.
Config convention as in lab1: 172.30.0.0/26 internal, .100 external.

| Container | IP | Role |
|---|---|---|
| nad2-target | 172.30.0.100 | "External" server: HTTP 8080, iperf3 5201. Also runs `external_pull` |
| nad2-fileserver | 172.30.0.50 | Internal file server: iperf3 5201 |
| nad2-ws | 172.30.0.10 | Workstation |
| nad2-laptop | 172.30.0.30 | Laptop (near-miss upload) |
| nad2-backup | 172.30.0.31 | Backup client (split upload) |
| nad2-scanner | 172.30.0.20 | Scanner |
| nad2-poller | 172.30.0.40 | Monitoring host (health checks) |

Different scenarios use different source hosts where they could otherwise
add up inside one window (for example a near-miss upload and a split upload).

## Scenarios and expected outcomes (proposed thresholds)

Thresholds: port scan 100 ports / 60 s; burst 100 connections / 10 s;
outbound 50,000,000 bytes / 300 s. Each phase is followed by a 70 s quiet gap.
1 MiB = 1,048,576 bytes.

| # | Phase | Host | Category | What happens | Expected alerts |
|---|---|---|---|---|---|
| 1 | normal | ws .10 | benign | 5 HTTP requests, 3 s apart | none |
| 2 | burst_near | ws .10 | near_miss | 90 sequential HTTP requests | none (90 < 100) |
| 3 | burst | ws .10 | positive | 150 sequential HTTP requests | connection_burst |
| 4 | polling | poller .40 | benign | 400 health checks, 0.05 s pause | **probably connection_burst** (see note) |
| 5 | upload | ws .10 | positive | 60 MiB = 62,914,560 B to .100 | outbound_transfer |
| 6 | download | ws .10 | benign | 60 MiB **from** .100 (inbound) | none of its own; must not add to #5's bytes beyond a few hundred bytes of client traffic |
| 7 | internal_copy | ws .10 | benign | 60 MiB to internal .50 | none (internal to internal) |
| 8 | upload_near | laptop .30 | near_miss | 40 MiB = 41,943,040 B to .100 | none (< 50,000,000) |
| 9 | upload_split | backup .31 | positive | 5 x 12 MiB, 20 s apart, 62,914,560 B in total | outbound_transfer (no single piece is enough) |
| 10 | external_pull | target .100 | positive | .100 downloads 60 MiB from internal .50 | outbound_transfer for .50, `external_originated` |
| 11 | scan_small | scanner .20 | near_miss | nmap ports 1-80 | none (80 ports, 80 connections) |
| 12 | scan_slow | scanner .20 | slow | nmap ports 1-200, 1 s between probes | none: **expected miss** (about 61 ports per 60 s window) |
| 13 | scan | scanner .20 | positive | nmap ports 1-1024 | port_scan + connection_burst, linked |

Predicted totals: 7 alerts (3 connection_burst, 1 port_scan, 3 outbound_transfer).
Among them, 1 benign trigger (#4) and 1 deliberate miss (#12).

Notes on uncertain predictions:

- **#4 polling:** in lab1, a sequential curl took about 23 ms (150 in
  3.49 s). With a 0.05 s pause that is roughly 13 per second, or about 130 in
  10 s, which is above 100. The real rate is measured by the run. If it
  alerts, it is the benign case the burst rule cannot tell apart from a burst.
- **#3 / #5 on ws:** HTTP bytes from phases 1-3 can still be in the outbound
  window when #5 starts, so `peak_bytes_in_window` may exceed
  `bytes_sent_total` (as in lab1).
- **#13 scan:** ports 8080 and 5201 are open on .100, so expect 2 `SF` and
  1,022 `REJ` rather than all `REJ`.

## Capture-quality changes (versus lab1)

| Change | Why |
|---|---|
| tcpdump writes to the capture container's own disk (`/tmp`), then `docker cp` | Writing straight to a Windows folder is slow and a likely cause of lab1's drops |
| tcpdump kernel buffer `-B 131072` (128 MiB) | Absorbs short bursts of packets |
| iperf3 capped at 100 Mbit/s (`-b 100M`) | Unlimited container-to-container speed can outrun the capture |
| bridge given a fixed name (`nadlab2br`) | The capture interface name is known in advance |

These are the likely causes, not proven ones. **Acceptance check:** tcpdump
reports `0 packets dropped by kernel`, and `check_lab.py` reports 0
connections with missed_bytes. If not, lower `RATE` in `scenario.sh` (for
example to `20M`) and repeat the whole run with a fresh folder.

## Running it (PowerShell, from the project folder)

Budget: about 22 minutes of scenarios, plus setup. The pcap will be roughly
450 MB (about 400 MiB of iperf3 payload); it stays in `lab-data/`, which is
git-ignored. Never commit it.

### 1. Remove lab1 leftovers

The lab2 network reuses 172.30.0.0/24, and Docker refuses overlapping subnets.

```powershell
docker rm -f nad-target nad-workstation nad-scanner
docker network ls --format "{{.Name}}" | ForEach-Object { docker network inspect $_ --format "{{.Name}} {{range .IPAM.Config}}{{.Subnet}}{{end}}" }
```

If any network shows `172.30.0.0/24`, remove it: `docker network rm <name>`.
(`No such container` errors from the first line are fine.)

### 2. Network, folder and containers

```powershell
$IMG = "nicolaka/netshoot@sha256:7c6d613e96cbd29bc74f2d1d35035eeb2ec5e7b1cfbbc3277bd697bc3db7b40a"
New-Item -ItemType Directory -Force lab-data\lab2 | Out-Null
Get-ChildItem lab-data\lab2      # must be empty: ground truth is appended to

docker network create --internal --subnet 172.30.0.0/24 -o com.docker.network.bridge.name=nadlab2br nad-lab2
docker network inspect nad-lab2 --format "{{.Internal}} {{range .IPAM.Config}}{{.Subnet}}{{end}}"

$LAB = "${PWD}\lab"
$OUT = "${PWD}\lab-data\lab2"
docker run -d --name nad2-target --network nad-lab2 --ip 172.30.0.100 -v "${LAB}:/lab:ro" -v "${OUT}:/out" $IMG sh /lab/target.sh
docker run -d --name nad2-fileserver --network nad-lab2 --ip 172.30.0.50 $IMG iperf3 -s
$hosts = @(("nad2-ws","172.30.0.10"), ("nad2-scanner","172.30.0.20"), ("nad2-laptop","172.30.0.30"), ("nad2-backup","172.30.0.31"), ("nad2-poller","172.30.0.40"))
foreach ($h in $hosts) {
    docker run -d --name $h[0] --network nad-lab2 --ip $h[1] -v "${LAB}:/lab:ro" -v "${OUT}:/out" $IMG sleep infinity
}
docker ps --filter "name=nad2-" --format "{{.Names}} {{.Status}}"
```

Expected: `true 172.30.0.0/24`, then 7 containers `Up`. The target mounts
`/out` too, because it runs the `external_pull` phase.

### 3. Pre-flight checks (before the capture, so they are not recorded)

```powershell
docker exec nad2-ws ping -c 1 -W 2 1.1.1.1                       # isolation
docker exec nad2-ws curl -s http://172.30.0.100:8080/            # HTTP
docker exec nad2-poller sh -c "sleep 0.05 && echo fractional-sleep-ok"
docker exec nad2-target iperf3 -c 172.30.0.50 -n 1M -b 100M      # fileserver reachable
docker run --rm --network host $IMG ip -br link show nadlab2br   # capture can see the bridge
```

| Check | Expected |
|---|---|
| ping | `Network unreachable` (non-zero exit). **If it gets a reply, stop: the lab is not isolated.** |
| curl | `hello` |
| sleep | `fractional-sleep-ok` (if it errors, `polling` would fail; tell me before running) |
| iperf3 | a short report ending in `iperf Done.` |
| ip link | one line starting `nadlab2br` with `UP` |

If the last check says the device does not exist, Docker Desktop's host
network cannot see the bridge. Stop and tell me; don't fall back to a
capture method that writes straight to the Windows folder.

### 4. Start the capture

```powershell
docker run -d --name nad2-capture --network host --cap-add NET_ADMIN --cap-add NET_RAW $IMG tcpdump -i nadlab2br -n -B 131072 -w lab2.pcap
Start-Sleep 5
docker logs nad2-capture
docker inspect nad2-capture --format "{{json .Config.Cmd}}"
```

The file name is relative on purpose: in the first lab2 run an absolute
`-w /tmp/lab2.pcap` reached tcpdump as a different path (see
`lab2-notes.md`). tcpdump writes to its working folder, `/root`. The
`inspect` line must end with `"-w","lab2.pcap"]`.

Expected: `listening on nadlab2br, link-type EN10MB (Ethernet) ...`.

### 5. Run the scenarios

```powershell
powershell -ExecutionPolicy Bypass -File lab\run_lab2.ps1
```

Each phase prints `recorded: <phase> (<category>) ...`, then cools down for
70 s. Nmap and iperf3 output is normal. If a phase fails, the script stops;
note which one and send me the error. Don't edit `ground_truth.tsv` by hand.

### 6. Stop the capture and copy the pcap

```powershell
docker stop nad2-capture
docker logs nad2-capture
docker cp nad2-capture:/root/lab2.pcap "${PWD}\lab-data\lab2\lab2.pcap"
if (Test-Path lab-data\lab2\lab2.pcap) {
    (Get-Item lab-data\lab2\lab2.pcap).Length
    docker rm nad2-capture
} else {
    Write-Host "Copy failed; capture container kept. Run: docker diff nad2-capture" -ForegroundColor Red
}
```

Never remove or restart `nad2-capture` before the copy has succeeded:
removing deletes the capture, restarting overwrites it.

`docker logs` should now end with three lines: packets captured, received
by filter, **dropped by kernel**. Write all three down.

### 7. Zeek, summary and a first detector run

```powershell
docker run --rm -v "${PWD}\lab-data\lab2:/data" -w /data zeek/zeek:lts zeek -C -r lab2.pcap LogAscii::use_json=T
python lab\check_lab.py lab-data\lab2
nad detect lab-data\lab2\conn.log --alerts-out lab-data\lab2\alerts-proposed.json
```

`alerts-proposed.json` is the input for step 6B (the evaluation script).
Compare the alerts with the table above, but don't change thresholds yet.

### 8. Clean up the lab (keep `lab-data\lab2`)

```powershell
docker rm -f nad2-target nad2-fileserver nad2-ws nad2-scanner nad2-laptop nad2-backup nad2-poller
docker network rm nad-lab2
```

## What to record in lab2-notes.md

- tcpdump's three counters and the pcap size
- the `capture quality` block from `check_lab.py`
- the ground-truth phase table from `check_lab.py`
- the `nad detect` header line and alert list
- anything that went differently from this plan (failed phases, re-runs)
