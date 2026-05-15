@echo off
rem LAUNCH.bat — open the dsetup_hook log tail in one window, then launch eqgame

setlocal

rem ── Open the log tail in a new window ──
start "dsetup_hook log" powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\taillog.ps1"

rem ── Brief pause so the log window has time to open ──
ping -n 2 127.0.0.1 >nul

rem ── Find eqgame.exe and launch it ──
set "EQGAME="
for %%d in (H C D E F) do (
    if exist "%%d:\P99\eqgame.exe" set "EQGAME=%%d:\P99\eqgame.exe"
)

if "%EQGAME%"=="" (
    echo Could not auto-find eqgame.exe.
    set /p EQGAME="Paste full path to eqgame.exe: "
)

if not exist "%EQGAME%" (
    echo eqgame.exe not found at: %EQGAME%
    pause
    exit /b 1
)

echo Launching: %EQGAME%
start "EverQuest" "%EQGAME%"

endlocal
