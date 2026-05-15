@echo off
rem VERIFY.bat — print current installation state
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "scripts\verify.ps1"
echo.
pause
