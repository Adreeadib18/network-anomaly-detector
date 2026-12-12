# Lab3 capture: run steps (milestone 6D)

Design, predictions and delivery checks: `lab/lab3-plan.md`. Run everything
from the project folder in PowerShell. Budget: about 11 minutes of phases plus
setup. The pcap should be roughly 120 MB; it stays in `lab-data/`
(git-ignored). Never commit it.

> **After Lab3:** `config.json` now holds the validated candidate settings. To
> repeat these steps as run, use `lab\config-baseline.json` (the pre-Lab3
> `config.json`, same SHA256) wherever a command passes `config.json`.

## 1. Remove leftovers

Lab3 reuses 172.30.0.0/24, and Docker refuses overlapping subnets.

```powershell
docker rm -f nad2-target nad2-fileserver nad2-ws nad2-scanner nad2-laptop nad2-backup nad2-poller nad2-capture
docker network rm nad-lab2
docker network ls --format "{{.Name}}" | ForEach-Object { docker network inspect $_ --format "{{.Name}} {{range .IPAM.Config}}{{.Subnet}}{{end}}" }
```

`No such container` / `not found` errors are fine. If any network still shows
`172.30.0.0/24`, remove it with `docker network rm <name>`.

## 2. Network, folder and containers

```powershell
$IMG = "nicolaka/netshoot@sha256:7c6d613e96cbd29bc74f2d1d35035eeb2ec5e7b1cfbbc3277bd697bc3db7b40a"
New-Item -ItemType Directory -Force lab-data\lab3\capture | Out-Null
Get-ChildItem lab-data\lab3\capture      # must be empty: ground truth is appended to

docker network create --internal --subnet 172.30.0.0/24 -o com.docker.network.bridge.name=nadlab3br nad-lab3
docker network inspect nad-lab3 --format "{{.Internal}} {{range .IPAM.Config}}{{.Subnet}}{{end}}"

$LAB = "${PWD}\lab"
$OUT = "${PWD}\lab-data\lab3\capture"
docker run -d --name nad3-target --network nad-lab3 --ip 172.30.0.100 -v "${LAB}:/lab:ro" -v "${OUT}:/out" $IMG sh /lab/target3.sh
$hosts = @(("nad3-ws","172.30.0.10"), ("nad3-near","172.30.0.11"), ("nad3-burst","172.30.0.12"), ("nad3-laptop","172.30.0.30"), ("nad3-backup","172.30.0.31"), ("nad3-poller","172.30.0.40"))
foreach ($h in $hosts) {
    docker run -d --name $h[0] --network nad-lab3 --ip $h[1] -v "${LAB}:/lab:ro" -v "${OUT}:/out" $IMG sleep infinity
}
docker ps --filter "name=nad3-" --format "{{.Names}} {{.Status}}"
docker logs nad3-target
```

Expected: `true 172.30.0.0/24`, 7 containers `Up`, and the target log
`target ready: sink on 9000, http on 8080`.

## 3. Pre-flight checks (before the capture, so they are not recorded)

```powershell
docker exec nad3-ws ping -c 1 -W 2 1.1.1.1
docker exec nad3-ws curl -s http://172.30.0.100:8080/
docker exec nad3-poller sh -c "sleep 0.035 && echo fractional-sleep-ok"
docker exec nad3-laptop sh -c "head -c 1000000 /dev/zero | wc -c"
docker exec nad3-laptop sh -c "head -c 1000 /dev/zero | socat -u - TCP:172.30.0.100:9000"
Start-Sleep 2
Get-Content lab-data\lab3\capture\sink_bytes.tsv
docker run --rm --network host $IMG ip -br link show nadlab3br
```

| Check | Expected |
|---|---|
| ping | `Network unreachable` (non-zero exit). **If it gets a reply, stop: the lab is not isolated.** |
| curl | `hello` |
| sleep | `fractional-sleep-ok` |
| head | `1000000` |
| socat + sink | one line: `<epoch>  172.30.0.30  1000` |
| ip link | one line starting `nadlab3br` with `UP` |

If the sink line is missing, shows `?` instead of the address, or a byte count
other than 1000, stop and send me the output. Otherwise delete the test line so
the run starts clean:

```powershell
Remove-Item lab-data\lab3\capture\sink_bytes.tsv
Get-ChildItem lab-data\lab3\capture      # empty again
```

## 4. Start the capture

```powershell
docker run -d --name nad3-capture --network host --cap-add NET_ADMIN --cap-add NET_RAW $IMG tcpdump -i nadlab3br -n -B 131072 -w lab3.pcap
Start-Sleep 5
docker logs nad3-capture
docker inspect nad3-capture --format "{{json .Config.Cmd}}"
```

Expected: `listening on nadlab3br, link-type EN10MB (Ethernet) ...`, and the
inspect line ends with `"-w","lab3.pcap"]`.

## 5. Run the phases

```powershell
powershell -ExecutionPolicy Bypass -File lab\run_lab3.ps1
```

Each phase prints `recorded: <phase> (<category>) ...`, then cools down 70 s.
If a phase fails, the script stops; send me the error. Don't edit
`ground_truth.tsv` or `sink_bytes.tsv` by hand.

## 6. Stop the capture and copy the pcap

```powershell
docker stop nad3-capture
docker logs nad3-capture
docker cp nad3-capture:/root/lab3.pcap "${PWD}\lab-data\lab3\capture\lab3.pcap"
if (Test-Path lab-data\lab3\capture\lab3.pcap) {
    (Get-Item lab-data\lab3\capture\lab3.pcap).Length
    docker rm nad3-capture
} else {
    Write-Host "Copy failed; capture container kept. Run: docker diff nad3-capture" -ForegroundColor Red
}
```

Never remove or restart `nad3-capture` before the copy has succeeded. Write
down the three tcpdump counters (captured, received by filter, dropped by kernel).

## 7. Zeek, capture quality and measured signals (before any scoring)

```powershell
docker run --rm -v "${PWD}\lab-data\lab3\capture:/data" -w /data zeek/zeek:lts zeek -C -r lab3.pcap LogAscii::use_json=T
python lab\check_lab.py lab-data\lab3\capture
python lab\sweep.py lab-data\lab3\capture\conn.log lab-data\lab3\capture\ground_truth.tsv --config config.json --out lab-data\lab3\capture\signals-10s.md
python lab\sweep.py lab-data\lab3\capture\conn.log lab-data\lab3\capture\ground_truth.tsv --config lab\config-lab3.json --out lab-data\lab3\capture\signals-5s.md
Get-Content lab-data\lab3\capture\sink_bytes.tsv
Get-Content lab-data\lab3\capture\conn.log | ConvertFrom-Json | Where-Object { $_.'id.resp_p' -eq 9000 } | Select-Object ts, 'id.orig_h', orig_bytes, missed_bytes, conn_state | Format-Table
```

Section 1 of each `signals-*.md` lists each phase's own peak at that config's
windows (`Conns / 10 s` in one, `Conns / 5 s` in the other). Use only those
measured values for the delivery checks in `lab3-plan.md`. The threshold
ranges further down are not used to choose anything: Lab3 is a test set.

Send me: the tcpdump counters, the full `check_lab.py` output, section 1 of
both `signals-*.md`, the sink lines and the port-9000 table.

## 8. Score (only after step 7 is recorded)

Run the scoring loop in `lab3-plan.md` ("Score and report"). It covers both
`lab-data\lab3\capture` and `lab-data\lab3\fixture`, with both configs.

## 9. Clean up the lab (keep `lab-data\lab3`)

```powershell
docker rm -f nad3-target nad3-ws nad3-near nad3-burst nad3-laptop nad3-backup nad3-poller
docker network rm nad-lab3
```
