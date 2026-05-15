# dsetup_hook

API-hook proxy DLL that pretends to be `dsetup.dll`. Loads P99's real
anti-cheat DLL (renamed to `dsetup_p99.dll`) but transparently filters
process and module enumeration so the anti-cheat scans see a clean
system and produce a valid heartbeat.

## Architecture

```
eqgame.exe
  └─ loads dsetup.dll       ◄── this proxy
        │
        ├─ DllMain on ATTACH:
        │     1. Install inline hooks on kernel32 APIs:
        │           Module32FirstW / Module32NextW
        │           Process32FirstW / Process32NextW
        │           GetModuleHandleA / GetModuleHandleW
        │           GetModuleFileNameA / GetModuleFileNameW
        │           K32EnumProcessModules / K32EnumProcessModulesEx
        │     2. LoadLibrary("dsetup_p99.dll")
        │           ↓
        │           P99 anti-cheat starts up
        │           Walks modules → our hooks hide MQ2
        │           Walks processes → our hooks hide cheat hosts
        │           Computes "clean" heartbeat
        │           Patches eqgame's send to inject heartbeat
        │
        └─ ordinal 11 (Extern11) → forwarder to System32\dsetup.dll
```

## Files

```
dsetup_hook/
├── README.md            this file
├── dsetup_hook.c        main proxy source — DllMain + Extern11
├── inline_hook.c/.h     minimal x86 inline-hook implementation
│                        (no MinHook dependency)
├── blacklist.h          patterns of module/process names to hide
├── api_hooks.c          the hooked replacements for Win32 APIs
├── log.c/.h             debug logger (writes to %TEMP%\dsetup_hook.log)
├── dsetup.def           export table (Extern11 @ ordinal 11)
└── build.bat            MSVC x86 build script
```

## How the inline hook works

Windows kernel32 APIs start with a 5-byte hot-patch prologue:
```
  8b ff       mov edi, edi      ; 2 bytes — patch space
  55          push ebp          ; 1 byte
  8b ec       mov ebp, esp      ; 2 bytes
              ────────────────
              5 bytes total
```

We overwrite those 5 bytes with `E9 <rel32>` (a JMP to our hook). We
also build a trampoline elsewhere in memory that runs the saved 5 bytes
plus a JMP back to `target+5`. The trampoline IS the "original
function" pointer that our hook calls when forwarding.

This is the same technique MinHook/Detours use, just trimmed down. We
don't need the full Hacker Disassembler Engine because we exclusively
target Win32 APIs with the standard hot-patch prologue.

## Build

Requires Visual Studio 2022 (any edition with x86 cross-tools).

```cmd
build.bat
```

Produces `dsetup.dll` in this folder.

## Deploy

1. Back up the current `H:\P99\dsetup.dll` (your existing 3 KB stub).
2. Rename P99's real anti-cheat DLL:
   ```cmd
   copy "C:\Users\steve\OneDrive\Desktop\Projects\Ascendant-Server\P99FilesV62\dsetup.dll" "H:\P99\dsetup_p99.dll"
   ```
3. Copy this build over:
   ```cmd
   copy "C:\Users\steve\OneDrive\Desktop\Projects\Ascendant-Server\dsetup_hook\dsetup.dll" "H:\P99\dsetup.dll"
   ```
4. Launch `eqgame.exe`.

## Debug log

Each run writes to `%TEMP%\dsetup_hook.log`. Lines like:
```
[+0.001s] DllMain ATTACH
[+0.002s] hooks installed: Module32NextW=ok Process32NextW=ok ...
[+0.005s] LoadLibrary("dsetup_p99.dll") → 0x10000000
[+0.034s] Module32NextW filter: blocked "MQ2Main.dll"
```

Tail the log live during launch:
```powershell
Get-Content "$env:TEMP\dsetup_hook.log" -Wait -Tail 50
```

## Blacklist customization

Edit `blacklist.h` to extend. The default covers:

- `macroquest*`, `mq2*`, `mq.exe`
- `eqbcs*`
- `innerspace*`, `isxeq*`
- `mqnext*`, `everquest_*` (custom plugin loaders)

Do NOT add:
- `dsetup` (our DLL or P99's)
- `eqgame` (the host)
- Any Microsoft system DLL

## If it doesn't work

Symptom → most likely cause:

| Symptom | Cause |
|---|---|
| eqgame won't launch at all | Build issue; check log says "DllMain ATTACH" |
| Launches but SP-1 unchanged | Blacklist isn't matching the actual MQ2 module names — check the debug log for what module names dsetup_p99 is enumerating |
| Launches, SP-1 changes to different error | Anti-cheat detected something else (file hash, debug strings) — look at the new error message |
| Crashes early | Hook installation likely failed; check log; try removing one API hook at a time |

## Risk acknowledgement

This technique works on **any** P99-protocol server, including production
Project 1999. You established earlier this is for your dev-server that
runs a production-code-derived stack. The DLL itself is server-agnostic.
