# Lab8: `nad watch` on live Zeek output (milestone 8)

Goal: check that `nad watch` follows a conn.log while Zeek writes it, and
that its final result equals `nad detect` on the finished file. Part A needs
no Docker. Part B reuses the lab3 network, containers and phases
(`lab/lab3-run.md`, `lab/run_lab3.ps1`) on the isolated `nad-lab3` network.
No scan traffic is generated; the port-scan rule is exercised in Part A with
the synthetic lab3 fixture.

Run everything from the project folder. Everything written goes to
`lab-data\lab8` or `reports\` (both git-ignored).

## Part A: replay a finished log (about 3 minutes)

Window 1:

```powershell
.\.venv\Scripts\Activate.ps1
New-Item -ItemType Directory -Force lab-data\lab8 | Out-Null
New-Item -ItemType File -Force lab-data\lab8\replay.log | Out-Null
python -m network_anomaly_detector watch lab-data\lab8\replay.log --interval 1 --alerts-out reports\replay-watch.json
```

Window 2 (appends the lab3 fixture 50 lines per second):

```powershell
$lines = Get-Content lab-data\lab3\fixture\conn.log
for ($i = 0; $i -lt $lines.Count; $i += 50) {
    Add-Content lab-data\lab8\replay.log $lines[$i..([Math]::Min($i + 49, $lines.Count - 1))] -Encoding ascii
    Start-Sleep 1
}
"done: $($lines.Count) lines"
```

When window 2 prints `done`, wait 2 seconds and press Ctrl+C in window 1. Then:

```powershell
python -m network_anomaly_detector detect lab-data\lab8\replay.log --alerts-out reports\replay-detect.json
(Get-FileHash reports\replay-watch.json).Hash -eq (Get-FileHash reports\replay-detect.json).Hash
```

Prediction (not yet run): alerts appear in window 1 while lines are still
being added; the `Stopped.` line shows equal live and final counts; with the
current `config.json` the two port-scan phases (`scan_slow`, `scan`) alert, as
in lab3; the hash comparison prints `True`.

## Part B: live Zeek in the isolated lab (about 15 minutes)

### B1. Network and containers

Same as `lab/lab3-run.md` steps 1 and 2, with output going to `lab-data\lab8`:

```powershell
docker rm -f nad3-target nad3-ws nad3-near nad3-burst nad3-laptop nad3-backup nad3-poller nad3-capture nad8-zeek
docker network rm nad-lab3

$IMG = "nicolaka/netshoot@sha256:7c6d613e96cbd29bc74f2d1d35035eeb2ec5e7b1cfbbc3277bd697bc3db7b40a"
New-Item -ItemType Directory -Force lab-data\lab8\live\zeek | Out-Null
Get-ChildItem lab-data\lab8\live -Recurse -File     # must be empty: ground truth is appended to

docker network create --internal --subnet 172.30.0.0/24 -o com.docker.network.bridge.name=nadlab3br nad-lab3
docker network inspect nad-lab3 --format "{{.Internal}} {{range .IPAM.Config}}{{.Subnet}}{{end}}"

$LAB = "${PWD}\lab"
$OUT = "${PWD}\lab-data\lab8\live"
docker run -d --name nad3-target --network nad-lab3 --ip 172.30.0.100 -v "${LAB}:/lab:ro" -v "${OUT}:/out" $IMG sh /lab/target3.sh
$hosts = @(("nad3-ws","172.30.0.10"), ("nad3-near","172.30.0.11"), ("nad3-burst","172.30.0.12"), ("nad3-laptop","172.30.0.30"), ("nad3-backup","172.30.0.31"), ("nad3-poller","172.30.0.40"))
foreach ($h in $hosts) {
    docker run -d --name $h[0] --network nad-lab3 --ip $h[1] -v "${LAB}:/lab:ro" -v "${OUT}:/out" $IMG sleep infinity
}
docker ps --filter "name=nad3-" --format "{{.Names}} {{.Status}}"
```

`No such container` / `not found` errors in the first two lines are fine.
Expected: `true 172.30.0.0/24` and 7 containers `Up`.

### B2. Isolation check (stop if it fails)

```powershell
docker exec nad3-ws ping -c 1 -W 2 1.1.1.1
```

Expected: `Network unreachable`. **If it gets a reply, stop: the lab is not isolated.**

### B3. Start Zeek on the lab bridge

```powershell
docker run -d --name nad8-zeek --network host --cap-add NET_ADMIN --cap-add NET_RAW -v "${PWD}\lab-data\lab8\live\zeek:/data" -w /data zeek/zeek:lts zeek -C -i nadlab3br LogAscii::use_json=T Log::default_rotation_interval=0secs
Start-Sleep 5
docker logs nad8-zeek
docker exec nad3-ws curl -s http://172.30.0.100:8080/
while (-not (Test-Path lab-data\lab8\live\zeek\conn.log)) { Start-Sleep 2 }
"conn.log exists"
```

Expected in `docker logs`: a line `listening on nadlab3br` (prediction; send
me the output if it shows an error instead). Zeek listens only on the lab
bridge `nadlab3br`. Rotation is turned off so
`conn.log` stays one file. The `curl` makes the first connection, so
`conn.log` gets created (prediction: within about 10 seconds; if the loop
runs for over a minute, press Ctrl+C and send me `docker logs nad8-zeek`).

### B4. Watch (window 1) and run the phases (window 2)

Window 1:

```powershell
.\.venv\Scripts\Activate.ps1
python -m network_anomaly_detector watch lab-data\lab8\live\zeek\conn.log --alerts-out reports\lab8-watch.json
```

Window 2:

```powershell
powershell -ExecutionPolicy Bypass -File lab\run_lab3.ps1
```

Ignore its last line about stopping the capture; there is no tcpdump here.
While it runs, note roughly how long after a phase's `recorded:` line an
alert appears in window 1.

### B5. Stop in the right order

Zeek writes still-open connections when it stops, so stop Zeek first, then nad:

```powershell
docker stop nad8-zeek
Start-Sleep 5
```

Then press Ctrl+C in window 1. Then:

```powershell
docker rm nad8-zeek
python -m network_anomaly_detector detect lab-data\lab8\live\zeek\conn.log --alerts-out reports\lab8-detect.json
(Get-FileHash reports\lab8-watch.json).Hash -eq (Get-FileHash reports\lab8-detect.json).Hash
python -m network_anomaly_detector evaluate reports\lab8-watch.json lab-data\lab8\live\ground_truth.tsv
```

### Part B results (Windows, `nad` 0.7.0)

**Passed.** The SHA-256 hash comparison returned `True`: the final alert JSON
saved by `nad watch` was byte-for-byte identical to the JSON produced by
`nad detect` on the completed Zeek log.

`nad evaluate` matched **2 alerts across 6 phases** using a **1-second
matching tolerance**:

| Phase | Expected behavior | Observed result |
| --- | --- | --- |
| `normal` | Quiet (benign) | Quiet |
| `burst_near` | Quiet (near miss) | Quiet |
| `burst` | Alert | Detected by `connection_burst` |
| `polling` | Quiet (benign) | Quiet |
| `upload_near` | Quiet (near miss) | Quiet |
| `upload_split` | Alert | Detected by `outbound_transfer` |

Both positive phases were detected by the intended rule. All four benign or
near-miss phases stayed quiet. There were **0 missed detections** and **0
unmatched alerts**. This verifies final-output parity for this lab run; the
1-second tolerance is an evaluation setting, not a measurement of live alert
latency.

Re-checked on 2026-12-14 from the saved files (no lab re-run):
`reports\lab8-watch.json` and `reports\lab8-detect.json` (both 5,003 bytes)
still hash-match, and `nad evaluate` on the watch file again gives 2 of 2
detected by the intended rule (`connection_burst-693847692151`,
`outbound_transfer-8fa70c1b6742`), 4 of 4 quiet, 0 unmatched. The B3
`docker logs` output, the window 1 `Stopped.` line and the alert-delay notes
were not kept, so live alert delay is not recorded.

Part A: `reports\replay-watch.json` exists, but `replay-detect.json` was not
saved, so the Part A hash check was not recorded.

### B6. Clean up (keep `lab-data\lab8`)

```powershell
docker rm -f nad3-target nad3-ws nad3-near nad3-burst nad3-laptop nad3-backup nad3-poller
docker network rm nad-lab3
```

Send me: the Part A hash result and `Stopped.` line, the B3 `docker logs`
output, the full window 1 output from B4/B5, the hash result, the evaluate
output, and your alert-delay notes.
