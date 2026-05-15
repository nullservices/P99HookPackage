# deploy.ps1 — install the proxy DLL into a P99 install
#
# Usage: invoked by ..\INSTALL.bat. Standalone usage:
#   powershell -ExecutionPolicy Bypass -File deploy.ps1
#   powershell -ExecutionPolicy Bypass -File deploy.ps1 -EQPath "H:\P99"

[CmdletBinding()]
param(
    [string]$EQPath
)

$ErrorActionPreference = "Stop"

# ── Helpers ─────────────────────────────────────────────────────────────
function Write-Hdr($msg)  { Write-Host ""; Write-Host "==[ $msg ]==" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "  [OK] $msg" -ForegroundColor Green }
function Write-Warn($msg) { Write-Host "  [!!] $msg" -ForegroundColor Yellow }
function Write-Err($msg)  { Write-Host "  [XX] $msg" -ForegroundColor Red }

function Test-EQInstall([string]$p) {
    if (-not $p) { return $false }
    if (-not (Test-Path $p)) { return $false }
    return (Test-Path (Join-Path $p "eqgame.exe"))
}

function Find-EQInstall {
    $candidates = @(
        "H:\P99",
        "C:\P99",
        "D:\P99",
        "E:\P99",
        "F:\P99",
        "C:\Program Files (x86)\Sony\EverQuest",
        "C:\Program Files\Sony\EverQuest",
        "C:\EverQuest"
    )
    # Also include any Desktop\*\P99* folders
    $desktops = @(
        [Environment]::GetFolderPath('Desktop'),
        (Join-Path $env:USERPROFILE 'OneDrive\Desktop'),
        (Join-Path $env:USERPROFILE 'Documents')
    )
    foreach ($d in $desktops) {
        if (Test-Path $d) {
            $candidates += Get-ChildItem $d -Directory -Filter "*P99*" -ErrorAction SilentlyContinue |
                           Select-Object -ExpandProperty FullName
        }
    }
    foreach ($c in $candidates) {
        if (Test-EQInstall $c) { return $c }
    }
    return $null
}

# ── Locate package paths ────────────────────────────────────────────────
$pkgRoot  = Split-Path (Split-Path $PSCommandPath -Parent) -Parent
$proxyDll = Join-Path $pkgRoot "dlls\dsetup.dll"

if (-not (Test-Path $proxyDll)) {
    Write-Err "Proxy DLL not found at: $proxyDll"
    Write-Err "Package is incomplete. Re-copy P99HookPackage from source."
    exit 1
}
$proxyInfo = Get-Item $proxyDll
Write-Hdr "P99HookPackage deploy"
Write-Host "  Proxy DLL: $proxyDll  ($($proxyInfo.Length) bytes)"

# ── Locate EQ install ───────────────────────────────────────────────────
if (-not $EQPath) {
    $EQPath = Find-EQInstall
    if ($EQPath) {
        Write-Ok "Auto-detected EQ install: $EQPath"
        $confirm = Read-Host "Use this path? [Y/n]"
        if ($confirm -and $confirm -ne 'Y' -and $confirm -ne 'y') {
            $EQPath = $null
        }
    }
}
if (-not $EQPath) {
    Write-Warn "Could not auto-detect EQ install. Where is eqgame.exe?"
    $EQPath = Read-Host "Paste the full path to your P99 EverQuest folder"
}
if (-not (Test-EQInstall $EQPath)) {
    Write-Err "Not a valid EQ install (no eqgame.exe at: $EQPath)"
    exit 1
}
Write-Ok "EQ install: $EQPath"

# ── Existing DLL inspection ─────────────────────────────────────────────
$dst         = Join-Path $EQPath "dsetup.dll"
$dst_p99     = Join-Path $EQPath "dsetup_p99.dll"
$dst_backup  = Join-Path $EQPath ("dsetup.dll.original-" + (Get-Date -Format "yyyyMMdd-HHmmss"))

Write-Hdr "Inspecting current state"

$existing       = if (Test-Path $dst)     { Get-Item $dst }     else { $null }
$existing_p99   = if (Test-Path $dst_p99) { Get-Item $dst_p99 } else { $null }

if ($existing)     { Write-Host "  Existing dsetup.dll:     $($existing.Length) bytes" }
                else { Write-Host "  Existing dsetup.dll:     (not present)" }
if ($existing_p99) { Write-Host "  Existing dsetup_p99.dll: $($existing_p99.Length) bytes" }
                else { Write-Host "  Existing dsetup_p99.dll: (not present)" }

# ── Decide action based on what's there ─────────────────────────────────
$KNOWN_PROXY_SIZES = @(115712, 120320, 121344, 126464, 126976)  # our build versions
$P99_DSETUP_SIZE   = 5123952                                    # P99 anti-cheat

if (-not $existing -and -not $existing_p99) {
    Write-Err "Neither dsetup.dll nor dsetup_p99.dll exists in the EQ folder."
    Write-Err "Run P99's patcher first to get the stock dsetup.dll, then re-run this."
    exit 1
}

if ($existing -and $existing.Length -eq $P99_DSETUP_SIZE) {
    # Stock P99 anti-cheat is present — rename it
    Write-Hdr "Setting up dsetup_p99.dll from P99's original"
    if ($existing_p99) {
        Write-Warn "dsetup_p99.dll already exists. Backing it up first."
        Copy-Item $dst_p99 ($dst_p99 + ".bak") -Force
    }
    Move-Item $dst $dst_p99 -Force
    Write-Ok "Renamed P99 dsetup.dll -> dsetup_p99.dll"
} elseif ($existing -and $existing.Length -in $KNOWN_PROXY_SIZES) {
    Write-Warn "Existing dsetup.dll is a previous version of OUR proxy ($($existing.Length) bytes)."
    Write-Warn "Will overwrite with this package's version."
    if (-not $existing_p99) {
        Write-Err "dsetup_p99.dll is missing! Cannot proceed without P99's anti-cheat present."
        Write-Err "Either copy P99's original dsetup.dll to '$dst_p99' manually, or"
        Write-Err "uninstall first (UNINSTALL.bat) and re-run P99's patcher."
        exit 1
    }
} elseif ($existing) {
    Write-Warn "Existing dsetup.dll is $($existing.Length) bytes (unknown). Backing up."
    Copy-Item $dst $dst_backup -Force
    Write-Ok "Backed up to: $(Split-Path $dst_backup -Leaf)"
    if (-not $existing_p99) {
        Move-Item $dst $dst_p99 -Force
        Write-Ok "Renamed unknown dsetup.dll -> dsetup_p99.dll (in case it IS P99's)"
    }
}

# ── Install our proxy ───────────────────────────────────────────────────
Write-Hdr "Installing proxy"
Copy-Item $proxyDll $dst -Force
$installed = Get-Item $dst
Write-Ok "Installed: $($installed.Length) bytes -> $dst"

# ── Verify final state ──────────────────────────────────────────────────
Write-Hdr "Final state"
Write-Host ""
Get-ChildItem (Join-Path $EQPath "dsetup*.dll") | Format-Table Name, Length, LastWriteTime
Write-Host ""

if (-not (Test-Path $dst_p99)) {
    Write-Err "dsetup_p99.dll is NOT present. The bypass will not work."
    Write-Err "Run P99's patcher to restore the stock dsetup.dll, then re-run this installer."
    exit 1
}

Write-Ok "Installation complete."
Write-Host ""
Write-Host "Next steps:"
Write-Host "  - Launch the game (LAUNCH.bat opens log + game together)"
Write-Host "  - Log file: $env:TEMP\dsetup_hook.log"
Write-Host "  - Uninstall: run UNINSTALL.bat to revert"
Write-Host ""
