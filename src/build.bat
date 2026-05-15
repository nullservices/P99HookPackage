@echo off
rem build.bat — compile dsetup.dll (proxy + API-hook shim)
rem Run from a regular cmd prompt. Resolves MSVC vars internally.

setlocal
set VCVARS="C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars32.bat"
if not exist %VCVARS% (
    echo ERROR: vcvars32.bat not found at %VCVARS%
    echo Edit build.bat and update VCVARS to your Visual Studio path.
    exit /b 1
)

call %VCVARS%
if errorlevel 1 (
    echo ERROR: vcvars32.bat failed
    exit /b 1
)

cd /d "%~dp0"

rem Sources: main + api hooks + inline hook engine + logger.
rem We use /MT (static CRT) so the DLL doesn't depend on msvcrt versions.
rem /GS- disables stack-cookie checks — they're harmless but pull in CRT bits
rem we don't want; for our small file the safety is moot.

cl /nologo /LD /MT /O2 /GS- /W3 ^
   /DWIN32 /D_WINDOWS /D_USRDLL ^
   dsetup_hook.c api_hooks.c spoof_hooks.c inline_hook.c log.c ^
   /link /DEF:dsetup.def /OUT:dsetup.dll ^
         /SUBSYSTEM:WINDOWS,5.01 /MACHINE:X86 ^
         kernel32.lib user32.lib advapi32.lib iphlpapi.lib

if errorlevel 1 (
    echo BUILD FAILED.
    exit /b 1
)

echo.
echo Built dsetup.dll  -^>  %CD%\dsetup.dll
dir dsetup.dll
endlocal
