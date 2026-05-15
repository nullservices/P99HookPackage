# verify.ps1 — report on what's currently installed
[CmdletBinding()]
param([string]$EQPath)

function Test-EQInstall([string]$p) {
    return $p -and (Test-Path $p) -and (Test-Path (Join-Path $p "eqgame.exe"))
}
function Find-EQInstall {
    @("H:\P99","C:\P99","D:\P99","E:\P99","F:\P99",
      "C:\Program Files (x86)\Sony\EverQuest","C:\EverQuest") |
        Where-Object { Test-EQInstall $_ } | Select-Object -First 1
}

if (-not $EQPath) { $EQPath = Find-EQInstall }
if (-not $EQPath) { $EQPath = Read-Host "Paste path to your P99 EverQuest folder" }
if (-not (Test-EQInstall $EQPath)) { Write-Host "ERROR: Not a valid EQ install: $EQPath" -ForegroundColor Red; exit 1 }

Write-Host ""
Write-Host "==[ Installation State ]==" -ForegroundColor Cyan
Write-Host "  EQ install: $EQPath"
Write-Host ""

$dst     = Join-Path $EQPath "dsetup.dll"
$dst_p99 = Join-Path $EQPath "dsetup_p99.dll"

$dsetup    = if (Test-Path $dst)     { Get-Item $dst }     else { $null }
$dsetupP99 = if (Test-Path $dst_p99) { Get-Item $dst_p99 } else { $null }

$KNOWN_PROXY_SIZES = @(115712, 120320, 121344, 126464, 126976)
$P99_DSETUP_SIZE   = 5123952

if (-not $dsetup) {
    Write-Host "  dsetup.dll:     MISSING" -ForegroundColor Red
} elseif ($dsetup.Length -in $KNOWN_PROXY_SIZES) {
    Write-Host "  dsetup.dll:     OUR PROXY ($($dsetup.Length) bytes) ✓" -ForegroundColor Green
} elseif ($dsetup.Length -eq $P99_DSETUP_SIZE) {
    Write-Host "  dsetup.dll:     P99 ORIGINAL ($($dsetup.Length) bytes) — proxy NOT active" -ForegroundColor Yellow
} else {
    Write-Host "  dsetup.dll:     UNKNOWN ($($dsetup.Length) bytes)" -ForegroundColor Yellow
}

if (-not $dsetupP99) {
    Write-Host "  dsetup_p99.dll: MISSING — bypass won't work" -ForegroundColor Red
} elseif ($dsetupP99.Length -eq $P99_DSETUP_SIZE) {
    Write-Host "  dsetup_p99.dll: P99 ANTI-CHEAT ($($dsetupP99.Length) bytes) ✓" -ForegroundColor Green
} else {
    Write-Host "  dsetup_p99.dll: UNKNOWN ($($dsetupP99.Length) bytes)" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "==[ Overall Status ]==" -ForegroundColor Cyan
if ($dsetup -and $dsetup.Length -in $KNOWN_PROXY_SIZES -and $dsetupP99 -and $dsetupP99.Length -eq $P99_DSETUP_SIZE) {
    Write-Host "  ACTIVE — proxy installed and P99 anti-cheat sidelined as dsetup_p99.dll" -ForegroundColor Green
} elseif ($dsetup -and $dsetup.Length -eq $P99_DSETUP_SIZE) {
    Write-Host "  INACTIVE — P99 anti-cheat is loaded directly; nothing is bypassed" -ForegroundColor Yellow
} else {
    Write-Host "  BROKEN — check the files above" -ForegroundColor Red
}
Write-Host ""

$logPath = Join-Path $env:TEMP "dsetup_hook.log"
if (Test-Path $logPath) {
    $logInfo = Get-Item $logPath
    Write-Host "  Log file: $logPath ($($logInfo.Length) bytes, last write $($logInfo.LastWriteTime))"
} else {
    Write-Host "  Log file: not present (hasn't run yet, or was cleared)"
}
Write-Host ""
