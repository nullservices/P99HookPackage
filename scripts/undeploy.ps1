# undeploy.ps1 — restore the original P99 dsetup.dll, remove the proxy
[CmdletBinding()]
param([string]$EQPath)

$ErrorActionPreference = "Stop"

function Write-Hdr($m) { Write-Host ""; Write-Host "==[ $m ]==" -ForegroundColor Cyan }
function Write-Ok($m)  { Write-Host "  [OK] $m" -ForegroundColor Green }
function Write-Warn($m){ Write-Host "  [!!] $m" -ForegroundColor Yellow }
function Write-Err($m) { Write-Host "  [XX] $m" -ForegroundColor Red }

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
if (-not (Test-EQInstall $EQPath)) { Write-Err "Not a valid EQ install: $EQPath"; exit 1 }

Write-Hdr "P99HookPackage uninstall"
Write-Host "  Target: $EQPath"

$dst     = Join-Path $EQPath "dsetup.dll"
$dst_p99 = Join-Path $EQPath "dsetup_p99.dll"

if (-not (Test-Path $dst)) {
    Write-Warn "dsetup.dll not present — nothing to remove."
} elseif ((Get-Item $dst).Length -gt 1MB) {
    Write-Warn "Existing dsetup.dll is large (>1MB). It is probably P99's stock anti-cheat, not our proxy."
    Write-Warn "Leaving as-is. If you wanted to revert: nothing to revert."
} else {
    Remove-Item $dst -Force
    Write-Ok "Removed proxy dsetup.dll"
}

if (Test-Path $dst_p99) {
    Move-Item $dst_p99 $dst -Force
    Write-Ok "Restored dsetup_p99.dll -> dsetup.dll"
} else {
    Write-Warn "No dsetup_p99.dll to restore. You may need to run P99's patcher to get the stock dsetup.dll."
}

Write-Hdr "Final state"
Get-ChildItem (Join-Path $EQPath "dsetup*.dll") -ErrorAction SilentlyContinue |
    Format-Table Name, Length, LastWriteTime
Write-Ok "Uninstall complete."
