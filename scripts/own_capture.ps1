<#
Logs the DNS queries of this PC: time and name only, in data\raw\own_capture (ignored by git).

  start    run in an ADMINISTRATOR window and leave it open   (-KeepAwake: no automatic sleep)
  stop     run in any other window
  status   queries and hours logged so far
  test     one-minute check that the capture works; logs nothing

Windows pktmon keeps DNS packets (port 53, at most 400 bytes) in a temporary file for up to
15 minutes. Each file is reduced to times and names and then deleted. Starting again after
a stop, a reboot or a crash continues the same log.
#>
param(
    [Parameter(Mandatory = $true, Position = 0)][ValidateSet("start", "stop", "status", "test")][string]$Action,
    [switch]$KeepAwake
)
$root = Split-Path -Parent $PSScriptRoot
$dir = Join-Path $root "data\raw\own_capture"
$tmp = Join-Path $dir "tmp"
$flag = Join-Path $dir "stop.flag"
$python = Join-Path $root ".venv\Scripts\python.exe"
$run = Join-Path $root "scripts\run_isolated.py"
$chunkMinutes = 15
$utc = { [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }

function Invoke-Reader { & $python -I $run src.data.own_capture_log @args }

function Start-Chunk([string]$etl) {
    pktmon start --capture --pkt-size 400 --file-name $etl | Out-Null
    return $LASTEXITCODE -eq 0
}

function ConvertTo-Pcap([string]$etl) {
    $pcap = [IO.Path]::ChangeExtension($etl, ".pcapng")
    pktmon etl2pcap $etl --out $pcap | Out-Null
    if (Test-Path $pcap) { return $pcap }
    return $null
}

function Save-Chunk([string]$etl) {
    # file name: <start>_<end or 0>.etl; the packets are deleted only after the names are saved
    $start, $end = [IO.Path]::GetFileNameWithoutExtension($etl) -split "_"
    if ($end -eq "0") { $end = [DateTimeOffset]::new((Get-Item $etl).LastWriteTimeUtc).ToUnixTimeSeconds() }
    $pcap = ConvertTo-Pcap $etl
    if ($null -eq $pcap) { Write-Warning "Could not convert a chunk; it is kept and tried again at the next start."; return }
    $n = Invoke-Reader append $pcap $dir $start $end
    if ($LASTEXITCODE -eq 0) {
        Remove-Item $etl, $pcap -Force
        Write-Host ("{0:HH:mm}  +{1} queries" -f (Get-Date), $n)
    } else { Write-Warning "Could not read a chunk; it is kept and tried again at the next start."; Remove-Item $pcap -Force }
}

function Test-Capture {
    $name = "selftest-" + [guid]::NewGuid().ToString("N").Substring(0, 8) + ".example.com"
    $etl = Join-Path $tmp "selftest.etl"
    Remove-Item (Join-Path $tmp "selftest.*") -Force -ErrorAction SilentlyContinue
    if (-not (Start-Chunk $etl)) { Write-Warning "pktmon did not start."; return $false }
    Start-Sleep -Seconds 2
    Resolve-DnsName -Name $name -Type A -DnsOnly -ErrorAction SilentlyContinue | Out-Null
    Start-Sleep -Seconds 3
    pktmon stop | Out-Null
    $pcap = ConvertTo-Pcap $etl
    $ok = $false
    if ($null -ne $pcap) { Invoke-Reader expect $pcap $name; $ok = $LASTEXITCODE -eq 0 }
    Remove-Item (Join-Path $tmp "selftest.*") -Force -ErrorAction SilentlyContinue
    return $ok
}

if ($Action -eq "status") { Invoke-Reader status $dir; exit 0 }
if ($Action -eq "stop") {
    if (-not (Test-Path $dir)) { Write-Host "Nothing to stop."; exit 0 }
    Set-Content -Path $flag -Value "stop"
    Write-Host "Stop requested. The capture window saves the last part and ends within a few seconds."
    exit 0
}

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Please open PowerShell with 'Run as administrator' and start again." -ForegroundColor Yellow; exit 1
}
if (-not (Test-Path $python)) { Write-Host "Python environment not found: $python" -ForegroundColor Yellow; exit 1 }
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$lock = New-Object Threading.Mutex($false, "Global\DEXAI-own-capture")
$mine = $false
try { $mine = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $mine = $true }
if (-not $mine) { Write-Host "A capture is already running." -ForegroundColor Yellow; exit 1 }

$etl = $null
try {
    pktmon stop | Out-Null                       # a session left over from a crash
    pktmon filter remove | Out-Null
    pktmon filter add DEXAI-DNS --port 53 | Out-Null
    Write-Host "Checking the capture..."
    if (-not (Test-Capture)) {
        Write-Host "The check FAILED: a test query was not seen. Nothing is being logged. Turn off any VPN and try again." -ForegroundColor Red
        exit 1
    }
    Write-Host "The check passed." -ForegroundColor Green
    if ($Action -eq "test") { exit 0 }

    Get-ChildItem $tmp -Filter "*_*.etl" | Sort-Object Name | ForEach-Object { Save-Chunk $_.FullName }
    Remove-Item $flag -Force -ErrorAction SilentlyContinue
    if ($KeepAwake) {
        $api = Add-Type -Name Power -Namespace Dexai -PassThru -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint f);'
        $api::SetThreadExecutionState([uint32]2147483649) | Out-Null      # no automatic sleep while this window is open
    }
    Write-Host "Logging DNS times and names. Leave this window open. To end: own_capture.ps1 stop (or Ctrl+C here)."
    while (-not (Test-Path $flag)) {
        $etl = Join-Path $tmp ("{0}_0.etl" -f (& $utc))
        if (-not (Start-Chunk $etl)) { Write-Host "pktmon did not start; stopping." -ForegroundColor Red; $etl = $null; break }
        $until = (Get-Date).AddMinutes($chunkMinutes)
        while ((Get-Date) -lt $until -and -not (Test-Path $flag)) { Start-Sleep -Seconds 2 }
        pktmon stop | Out-Null
        $done = $etl; $etl = $null
        Save-Chunk $done
    }
} finally {
    pktmon stop | Out-Null
    if ($null -ne $etl -and (Test-Path $etl)) { Save-Chunk $etl }
    pktmon filter remove | Out-Null
    Remove-Item $flag -Force -ErrorAction SilentlyContinue
    $lock.ReleaseMutex()
    if ($Action -eq "start") { Invoke-Reader status $dir }
}
