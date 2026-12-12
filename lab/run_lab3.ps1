# Runs the lab3 capture phases in a fixed order (see lab/lab3-run.md).
# Run from the project folder AFTER the lab3 containers and the capture are up.
# Stops at the first failing phase. Takes about 11 minutes.
#
# Usage: powershell -ExecutionPolicy Bypass -File lab\run_lab3.ps1

# Not "Stop": in Windows PowerShell 5.1 that can turn normal stderr output
# into errors. Failures are caught through $LASTEXITCODE instead.
$ErrorActionPreference = "Continue"

$phases = @(
    @("nad3-ws",      "normal"),
    @("nad3-near",    "burst_near"),
    @("nad3-burst",   "burst"),
    @("nad3-poller",  "polling"),
    @("nad3-laptop",  "upload_near"),
    @("nad3-backup",  "upload_split")
)

$i = 0
foreach ($p in $phases) {
    $i++
    $container = $p[0]
    $phase = $p[1]
    Write-Host ""
    Write-Host ("[{0}/{1}] {2} on {3}  ({4:HH:mm:ss})" -f $i, $phases.Count, $phase, $container, (Get-Date))
    docker exec $container sh /lab/scenario3.sh $phase
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Phase '$phase' failed (exit $LASTEXITCODE). Stopping; the capture is still running." -ForegroundColor Red
        exit 1
    }
}
Write-Host ""
Write-Host "All phases done. Next: stop the capture (lab/lab3-run.md, step 6)." -ForegroundColor Green
