# taillog.ps1 — clear and tail the dsetup_hook log
$logPath = Join-Path $env:TEMP "dsetup_hook.log"

Write-Host "Log: $logPath" -ForegroundColor Cyan
Write-Host "Press Ctrl+C to stop watching. Game keeps running." -ForegroundColor DarkGray
Write-Host ""

Remove-Item $logPath -Force -ErrorAction SilentlyContinue
New-Item -ItemType File -Force -Path $logPath | Out-Null

Get-Content $logPath -Wait -Tail 300
