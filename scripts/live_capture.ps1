<#
Live Monitor: logs the DNS queries of this PC, or of an authorized Windows server you own.
Time and name only, in data\live\<label> (ignored by git).

  start -OwnCaptureStopped   run in an ADMINISTRATOR window and leave it open
  stop                       run in any other window
  test  -OwnCaptureStopped   one check with a test query; logs nothing

pktmon is shared by the whole PC, so this must NOT run while scripts\own_capture.ps1 runs.
It takes the same lock and refuses to start in that case. The switch confirms that the
48-hour capture has been stopped and saved. Packets (port 53, at most 400 bytes) stay in a
temporary file for about one minute and are then deleted.
#>
param(
    [Parameter(Mandatory = $true, Position = 0)][ValidateSet("start", "stop", "test")][string]$Action,
    [ValidatePattern("^[a-z0-9][a-z0-9-]{0,30}$")][string]$Label = "this-pc",
    [ValidateRange(20, 900)][int]$ChunkSeconds = 60,
    [switch]$OwnCaptureStopped
)
$root = Split-Path -Parent $PSScriptRoot
$dir = Join-Path $root "data\live\$Label"
$tmp = Join-Path $dir "tmp"
$flag = Join-Path $dir "stop.flag"
$python = Join-Path $root ".venv\Scripts\python.exe"
$run = Join-Path $root "scripts\run_isolated.py"

if ($Action -eq "stop") {
    if (-not (Test-Path $dir)) { Write-Host "Nothing to stop."; exit 0 }
    Set-Content -Path $flag -Value "stop"
    Write-Host "Stop requested."
    exit 0
}
if (-not $OwnCaptureStopped) {
    Write-Host "Not started. This would disturb the 48-hour capture. When that capture has ended, add -OwnCaptureStopped." -ForegroundColor Yellow
    exit 1
}
$lock = $null
$mine = $false
try {
    $lock = New-Object Threading.Mutex($false, "Global\DEXAI-own-capture")
    $mine = $lock.WaitOne(0)
} catch [Threading.AbandonedMutexException] { $mine = $true } catch { $mine = $false }
if (-not $mine) { Write-Host "Not started: another DEXAI capture is running." -ForegroundColor Yellow; exit 1 }

$started = $false
try {
    $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host "Please open PowerShell with 'Run as administrator' and start again." -ForegroundColor Yellow; exit 1
    }
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    Get-ChildItem $tmp -File | Remove-Item -Force
    Remove-Item $flag -Force -ErrorAction SilentlyContinue
    $started = $true
    pktmon stop | Out-Null
    pktmon filter remove | Out-Null
    pktmon filter add DEXAI-DNS --port 53 | Out-Null
    $etl = Join-Path $tmp "chunk.etl"
    $pcap = Join-Path $tmp "chunk.pcapng"
    $name = "selftest-" + [guid]::NewGuid().ToString("N").Substring(0, 8) + ".example.com"
    $first = $true
    while (-not (Test-Path $flag)) {
        pktmon start --capture --pkt-size 400 --file-name $etl | Out-Null
        if ($first) {
            Start-Sleep -Seconds 2
            Resolve-DnsName -Name $name -Type A -DnsOnly -ErrorAction SilentlyContinue | Out-Null
            Start-Sleep -Seconds 3
        } else {
            $until = (Get-Date).AddSeconds($ChunkSeconds)
            while ((Get-Date) -lt $until -and -not (Test-Path $flag)) { Start-Sleep -Seconds 2 }
        }
        pktmon stop | Out-Null
        pktmon etl2pcap $etl --out $pcap | Out-Null
        if ($first) {
            $seen = $false
            if (Test-Path $pcap) { & $python -I $run src.live.collect expect $pcap $name; $seen = $LASTEXITCODE -eq 0 }
            if (-not $seen) { Write-Host "The check FAILED: a test query was not seen. Nothing is logged." -ForegroundColor Red; exit 1 }
            Write-Host "The check passed." -ForegroundColor Green
            if ($Action -eq "test") { exit 0 }
            Write-Host "Logging DNS times and names. Leave this window open. To end: live_capture.ps1 stop"
            $first = $false
        } elseif (Test-Path $pcap) {
            $n = & $python -I $run src.live.collect add $pcap $Label
            Write-Host ("{0:HH:mm:ss}  +{1} queries" -f (Get-Date), $n)
        }
        Remove-Item $etl, $pcap -Force -ErrorAction SilentlyContinue
    }
} finally {
    if ($started) {
        pktmon stop | Out-Null
        pktmon filter remove | Out-Null
        Remove-Item $flag -Force -ErrorAction SilentlyContinue
        Get-ChildItem $tmp -File -ErrorAction SilentlyContinue | Remove-Item -Force
    }
    $lock.ReleaseMutex()
}
