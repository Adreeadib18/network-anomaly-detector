# Runs the lab2 scenarios in a fixed order (see lab/lab2-plan.md).
# Run from the project folder AFTER the lab2 containers and the capture are up.
# Stops at the first failing phase. Takes about 22-25 minutes.
#
# Usage: powershell -ExecutionPolicy Bypass -File lab\run_lab2.ps1

# Not "Stop": in Windows PowerShell 5.1 that can turn normal stderr output from
# docker/nmap into errors. Failures are caught through $LASTEXITCODE instead.
$ErrorActionPreference = "Continue"

$phases = @(
    @("nad2-ws",      "normal"),
    @("nad2-ws",      "burst_near"),
    @("nad2-ws",      "burst"),
    @("nad2-poller",  "polling"),
    @("nad2-ws",      "upload"),
    @("nad2-ws",      "download"),
    @("nad2-ws",      "internal_copy"),
    @("nad2-laptop",  "upload_near"),
    @("nad2-backup",  "upload_split"),
    @("nad2-target",  "external_pull"),
    @("nad2-scanner", "scan_small"),
    @("nad2-scanner", "scan_slow"),
    @("nad2-scanner", "scan")
)

$i = 0
foreach ($p in $phases) {
    $i++
    $container = $p[0]
    $phase = $p[1]
    Write-Host ""
    Write-Host ("[{0}/{1}] {2} on {3}  ({4:HH:mm:ss})" -f $i, $phases.Count, $phase, $container, (Get-Date))
    docker exec $container sh /lab/scenario.sh $phase
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Phase '$phase' failed (exit $LASTEXITCODE). Stopping; the capture is still running." -ForegroundColor Red
        exit 1
    }
}
Write-Host ""
Write-Host "All phases done. Next: stop the capture (see lab/lab2-plan.md)." -ForegroundColor Green
