@echo off
rem UNINSTALL.bat — remove the proxy, restore the original dsetup.dll

setlocal
net session >nul 2>&1
if errorlevel 1 (
    powershell -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "scripts\undeploy.ps1"

echo.
pause
endlocal
