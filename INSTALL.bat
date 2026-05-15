@echo off
rem INSTALL.bat — install the P99 hook proxy
rem
rem Right-click this file → Run as administrator (recommended).
rem Or: just double-click. It'll re-elevate itself if needed.

setlocal

rem ── Self-elevate to admin if not already ──
net session >nul 2>&1
if errorlevel 1 (
    echo Requesting administrator rights...
    powershell -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

rem ── Run the deploy script ──
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "scripts\deploy.ps1"

echo.
pause
endlocal
