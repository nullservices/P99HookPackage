# P99HookPackage

A drop-in replacement `dsetup.dll` for Project 1999's Titanium client that
neutralizes their anti-cheat module detection and spoofs machine-identifying
information, while still allowing the legitimate heartbeat handshake to
reach the server so login completes normally.

---

## Table of contents

1. [What problem this solves](#what-problem-this-solves)
2. [Architecture overview](#architecture-overview)
3. [What the proxy hides (MQ2 detection)](#what-the-proxy-hides-mq2-detection)
4. [What the proxy spoofs (identity)](#what-the-proxy-spoofs-identity)
5. [Files in this package](#files-in-this-package)
6. [Installation](#installation)
7. [Verification](#verification)
8. [Uninstallation](#uninstallation)
9. [Logs](#logs)
10. [Technical details](#technical-details)
11. [Limitations and what still leaks](#limitations-and-what-still-leaks)
12. [Troubleshooting](#troubleshooting)

---

## What problem this solves

The EverQuest Titanium client used by Project 1999 loads a file named
`dsetup.dll` at startup as part of its DirectX initialization. P99 distributes
their own copy of `dsetup.dll` (a 5.1 MB Themida-protected anti-cheat) which:

1. **Scans the running process for cheat tools** like MacroQuest/MQ2 by walking
   loaded modules and the running process list.
2. **Fingerprints your machine** — computer name, Windows username, MAC
   address, BIOS info, registry HWID values, disk volume serial, etc.
3. **Hooks `eqgame.exe`'s network send function** to inject a heartbeat into
   the `OP_SendLoginInfo` packet. The heartbeat is a list of XOR-encrypted
   per-launch hashes the server validates.
4. If everything checks out → heartbeat is valid → login completes.
   If MQ2 is detected → invalid heartbeat → server rejects with
   `ERRORCODE SP-1` ("your spells file is outdated").

This package replaces `dsetup.dll` with a **proxy** that loads P99's real
anti-cheat (renamed) but **intercepts the Win32 APIs it uses to scan and
fingerprint**, returning sanitized data. The anti-cheat's heartbeat
computation runs against a "clean" view → server accepts → you log in.

---

## Architecture overview

```
eqgame.exe
  │
  └── loads dsetup.dll           ◄── our 126 KB proxy
         │
         ├── DllMain (PROCESS_ATTACH):
         │     1. Open log file at %TEMP%\dsetup_hook.log
         │     2. Install inline hooks on Win32 APIs (see below)
         │     3. Install identity-spoofing hooks
         │     4. LoadLibrary("dsetup_p99.dll")  ← P99's renamed anti-cheat
         │           │
         │           └── P99 anti-cheat starts:
         │                 - Walks process/module list (our hooks hide MQ2)
         │                 - Reads computer info, BIOS, registry (our hooks
         │                   return spoofed values)
         │                 - Hooks eqgame's send function
         │                 - Computes valid heartbeat from sanitized data
         │
         └── Exposed function:
               Extern11 @ ordinal 11 (DirectXSetupGetVersion)
               → forwards to Microsoft's real dsetup.dll if present
               → otherwise spoofs DirectX 9.0c version
```

**Two DLLs in your EQ install:**

| File | What it is |
|---|---|
| `dsetup.dll` | Our 126 KB proxy. eqgame loads this first. |
| `dsetup_p99.dll` | P99's original 5.1 MB anti-cheat, renamed so our proxy can sideload it. |

When eqgame requests `dsetup.dll` at startup, Windows finds OUR proxy.
Our proxy's `DllMain` sets up the API hooks, then loads P99's real
anti-cheat under its new name. P99's anti-cheat does its work, but now
every system-API call it makes goes through our filters first.

---

## What the proxy hides (MQ2 detection)

The proxy installs **caller-aware inline hooks** on these Win32 APIs.
When called from **P99's anti-cheat** or from unidentifiable memory
(typically Themida-decrypted code), the hooks lie. When called from
**MQ2 itself**, **eqgame.exe**, or Windows system DLLs, the hooks
pass real values through (so MQ2 can find its own plugins, eqgame's
graphics can locate its DLLs, etc.).

| API | Hook behavior when called by anti-cheat |
|---|---|
| `Module32FirstW` / `Module32NextW` | Skip any module name containing `macroquest`, `mq2`, `mqnext`, `mq.exe`, `eqbcs`, `innerspace`, `isxeq` |
| `Process32FirstW` / `Process32NextW` | Same filter, applied to process names |
| `GetModuleHandleA` / `GetModuleHandleW` | Return `NULL` for blacklisted names |
| `GetModuleFileNameA` / `GetModuleFileNameW` | Return 0 + `ERROR_INVALID_HANDLE` for paths containing blacklist patterns |
| `K32EnumProcessModules` | Filter blacklisted entries out of the returned handle array |

**Caller-aware filtering** uses `_ReturnAddress()` to identify which module
called the API. The proxy keeps the base+size of `dsetup_p99.dll` (registered
when our proxy loads it) and only filters calls whose return address falls
inside that module or in unattributable memory regions. This is critical —
without it, MQ2 itself would be unable to look up its own DLL path and would
fail to load its plugins.

---

## What the proxy spoofs (identity)

In addition to hiding MQ2, the proxy intercepts every Win32 API P99's
anti-cheat uses to fingerprint the machine. These hooks fire **regardless
of caller** (they return spoofed values to everyone) because the values
involved aren't operationally significant to MQ2 or eqgame.

| Category | API | Spoofed to |
|---|---|---|
| Computer name | `GetComputerNameA/W/ExA/ExW` | `DESKTOP-9XQ7M2K` |
| Username | `GetUserNameA/W` | `User` |
| Window station | `GetUserObjectInformationW(UOI_NAME)` | `WinSta0` |
| Local IPs | `GetIpAddrTable` | one fake 127.0.0.1 entry |
| MAC address | `GetAdaptersInfo` | `02:11:22:33:44:55` (locally administered, fake adapter) |
| Network interface | `GetIfTable` | one fake Ethernet interface |
| Disk volume serial | `GetVolumeInformationA/W` | `0x12345678` |
| BIOS / firmware | `GetSystemFirmwareTable` | returns 0 (no data available) |
| Registry HWID | `RegQueryValueExA/W` | per-value spoofs (see below) |
| Session ID | `WTSGetActiveConsoleSessionId`, `ProcessIdToSessionId` | `1` |

**Registry value spoofing** intercepts reads for these specific value names
regardless of which key is being read:

| Value name | Spoofed to |
|---|---|
| `MachineGuid` | `a1b2c3d4-e5f6-7890-abcd-ef1234567890` |
| `ProductId` | `00330-80000-00000-AA000` |
| `ComputerName`, `Hostname`, `NV Hostname` | `DESKTOP-9XQ7M2K` |
| `BIOSVendor` | `American Megatrends Inc.` |
| `BIOSVersion`, `SystemBiosVersion` | `F.20` |
| `SystemBiosDate` | `01/01/20` |
| `SystemManufacturer`, `BaseBoardManufacturer` | `System manufacturer` |
| `SystemProductName`, `BaseBoardProduct` | `System Product Name` |
| `BaseBoardSerialNumber` | `0123456789` |
| `ProcessorNameString` | `Generic CPU` |

Reads of any other registry value pass through unchanged.

---

## Files in this package

```
P99HookPackage/
├── README.md                  this file
├── LICENSE                    MIT
├── .gitignore                 build artifacts + logs
├── .gitattributes             line-ending normalization
├── INSTALL.bat                one-click installer (auto-elevates to admin)
├── UNINSTALL.bat              restore original P99 dsetup.dll
├── LAUNCH.bat                 opens log tail window + launches eqgame
├── VERIFY.bat                 reports current installation state
│
├── dlls/
│   └── dsetup.dll             prebuilt 126 KB proxy (x86 PE32 DLL)
│
├── scripts/
│   ├── deploy.ps1             installer logic (called by INSTALL.bat)
│   ├── undeploy.ps1           uninstaller logic
│   ├── taillog.ps1            real-time log viewer
│   └── verify.ps1             installation state check
│
└── src/                       C source — rebuild dsetup.dll from this
    ├── README.md              architecture notes for the source
    ├── dsetup_hook.c          DllMain + Extern11 forwarder
    ├── api_hooks.c            cheat-hiding hooks + caller-aware filter
    ├── spoof_hooks.c          identity-spoofing hooks
    ├── inline_hook.c/.h       minimal x86 inline-hook with prologue safety
    ├── log.c/.h               file-based logger
    ├── blacklist.h            cheat module name patterns
    ├── spoof_config.h         per-hook toggles + fake values
    ├── dsetup.def             export table (Extern11 @ 11)
    └── build.bat              MSVC x86 build script
```

## Rebuilding from source

If you want to customize (different spoofed values, add/remove hooks, extend
the blacklist) or audit:

1. Install Visual Studio 2022 Community (or any edition) with the
   "Desktop development with C++" workload — needs the x86 toolset.
2. Edit `src/spoof_config.h` or `src/blacklist.h` as needed.
3. From a regular cmd prompt:
   ```
   cd src
   build.bat
   ```
4. Output is `src/dsetup.dll`. Copy it over `dlls/dsetup.dll` to ship the
   new version through this package's installer, or copy directly to your
   EQ install.

The build script auto-resolves MSVC environment via `vcvars32.bat`. If your
Visual Studio install lives somewhere other than the default path, edit
`VCVARS=` at the top of `build.bat`.

---

## Installation

### Prerequisites

- Windows 10 or 11
- A working P99 install with the standard 5.1 MB `dsetup.dll` from P99's
  patcher (run the patcher first if you haven't)
- Administrator rights (the scripts auto-elevate)

### Steps

1. **Copy the entire `P99HookPackage\` folder** to the new machine.
   Anywhere local works — Desktop, Documents, root of a drive.
2. **Right-click `INSTALL.bat` → Run as administrator** (or just
   double-click; it will re-launch with elevation if needed).
3. The installer will:
   - Auto-detect your P99 install (checks `H:\P99`, `C:\P99`, etc., plus
     scans your Desktop/Documents for `*P99*` folders).
   - Prompt you to paste the path if auto-detection fails.
   - Back up your existing `dsetup.dll` (with a timestamped filename) just
     in case it's something we don't recognize.
   - Rename your existing P99 `dsetup.dll` (5.1 MB) to `dsetup_p99.dll`.
   - Copy our proxy in as the new `dsetup.dll`.
   - Print a final state summary.

### What "good" looks like at the end

```
dsetup.dll          126464  ← our proxy
dsetup_p99.dll      5123952 ← P99's anti-cheat
```

### Launch

- **`LAUNCH.bat`** opens a log window AND launches `eqgame.exe` in one step.
- Or just launch `eqgame.exe` (or your MMOBugs MQ launcher) normally — the
  proxy loads automatically.

---

## Verification

Run **`VERIFY.bat`** anytime to check what's installed:

```
==[ Installation State ]==
  EQ install: H:\P99

  dsetup.dll:     OUR PROXY (126464 bytes) ✓
  dsetup_p99.dll: P99 ANTI-CHEAT (5123952 bytes) ✓

==[ Overall Status ]==
  ACTIVE — proxy installed and P99 anti-cheat sidelined as dsetup_p99.dll
```

If the status reads `INACTIVE` or `BROKEN`, the installer wasn't run yet,
ran but failed, or something deleted/overwrote one of the files.

---

## Uninstallation

Run **`UNINSTALL.bat`** to:

- Delete our proxy (`dsetup.dll`)
- Rename `dsetup_p99.dll` back to `dsetup.dll`

The EQ install is restored to its pre-install state.

---

## Logs

All proxy activity is written to:

```
%TEMP%\dsetup_hook.log
```

On most installs this is:

```
C:\Users\<you>\AppData\Local\Temp\dsetup_hook.log
```

The log contains:

- Each hook installation attempt + the original API's prologue bytes
  (for debugging which APIs are hookable)
- Each filter event ("blocked MQ2Main.dll", "spoofed GetComputerNameA", etc.)
- Each spoof return value
- DllMain attach/detach events with timestamps

**View it in real-time** by running `scripts\taillog.ps1` or just opening
the file in any text editor and refreshing.

The log appends per session. To clear, just delete the file — it'll be
recreated on next launch.

---

## Technical details

### Inline hook implementation

The proxy uses a minimal x86 inline hooker (`inline_hook.c` in source):

1. For each target API, get its address via `GetProcAddress`.
2. Inspect the first 6 bytes. If it's a `FF 25` indirect JMP or `E9` relative
   JMP forwarder stub (common on Windows 10/11 where `kernel32.dll` forwards
   to `kernelbase.dll`), follow the stub to find the real implementation.
3. Verify the first 5 bytes match a known-safe prologue pattern:
   - `8B FF 55 8B EC` (`mov edi,edi; push ebp; mov ebp,esp` — the standard
     hot-patch prologue)
   - Several alternate `push ebp / mov ebp,esp + first_reg_save` patterns
4. If the prologue is recognized: allocate an executable trampoline,
   copy the saved 5 bytes, append a JMP back to (target+5). Then patch
   the target's first 5 bytes with `E9 <rel32>` jumping to our hook.
5. If unrecognized: log `REFUSING` and skip rather than corrupt the API.

This safety check is why we don't crash when a function has a non-standard
prologue — we just don't hook it. The trade-off is that some spoof hooks
silently aren't installed on certain Windows versions; the log shows
which ones.

### Caller-aware filtering for cheat hiding

Inside each cheat-hiding hook:

```c
void *ret = _ReturnAddress();
DWORD n = o_GetModuleFileNameA(hmod, buf, size);  // call original
if (n > 0 && is_blacklisted_a(buf) && caller_is_anticheat(ret)) {
    // lie to anti-cheat
}
// otherwise pass through real value
```

`caller_is_anticheat(ret)` checks whether `ret` falls inside the
`dsetup_p99.dll` module range (registered when our proxy loaded it) or
in unattributable memory (`GetModuleHandleEx` fails — usually Themida's
runtime-decrypted code pages). All other callers see real values.

### Spoof hooks (no caller filter)

Identity-spoof hooks always return spoofed values regardless of caller,
because the spoofed values aren't useful state for MQ2 or eqgame:

```c
BOOL WINAPI my_GetComputerNameA(LPSTR buf, LPDWORD size)
{
    return fill_a(buf, size, "DESKTOP-9XQ7M2K");
}
```

### Log file

Plain text, line-per-event. Each line is timestamped from `DllMain` attach.
Written via direct `WriteFile` + `FlushFileBuffers` (no CRT buffering) so
the log is always current even if the game crashes.

### Memory layout

Our proxy is loaded by the Windows loader at a high address (typically
`0x69000000+`). Trampolines for each installed hook live in their own
`VirtualAlloc`'d RWX pages (~16 bytes each, one per hook). P99's anti-cheat
loads at `0x10000000` (its preferred base, since the file isn't
ASLR-friendly).

---

## Limitations and what still leaks

The proxy operates inside the EQ client process. It cannot affect things
that bypass the Win32 API layer or happen at the network level.

| Vector | Status | Note |
|---|---|---|
| **Public IP address** | Real | The server sees your UDP source IP directly. Use a VPN to mask. |
| **Account name / password** | Real | You authenticate with these by design. |
| **Character name** | Real | Tied to your account. |
| **Connection timing / TCP stack fingerprint** | Real | OS-level network stack quirks. |
| **MAC via lower-level APIs** | Spoofed (`GetAdaptersInfo`) | But not hooked: NDIS-level queries via `DeviceIoControl`. |
| **HWID via WMI** | NOT spoofed | If P99 ever uses WMI for hardware ID, that bypasses our hooks. |
| **Physical disk serial** | NOT spoofed | `DeviceIoControl(IOCTL_STORAGE_QUERY_PROPERTY)` is too broadly used to safely hook. |
| **Driver-level fingerprints** | NOT spoofed | Kernel-mode anti-cheats can see real data. P99 is user-mode-only so this doesn't currently apply. |
| **Window text content** | Real | `GetWindowText` is not hooked. |
| **GPU info** | Real | D3D9 device queries pass through. |
| **OS version / locale / timezone** | Real | Not hooked. |

If you want to close any of these gaps, source for the proxy lives in the
`dsetup_hook/` folder (where it was built). Add a new hook to `spoof_hooks.c`,
add a config entry to `spoof_config.h`, run `build.bat`, and replace the
DLL in `dlls/` of this package.

---

## Troubleshooting

### `INSTALL.bat` says "Not a valid EQ install"

The path you gave (or that was auto-detected) doesn't contain `eqgame.exe`.
Find the folder that does and either:
- Move your P99 install to one of the auto-detected paths
  (`H:\P99`, `C:\P99`, etc.), or
- When the installer prompts, paste the full path.

### `INSTALL.bat` says "dsetup_p99.dll is missing"

You probably haven't run P99's patcher on this machine yet, or you've
already uninstalled and there's no source for the anti-cheat. Run P99's
patcher first to get the stock 5.1 MB `dsetup.dll`, then re-run our
installer.

### Game crashes on launch

Open the log (`%TEMP%\dsetup_hook.log`). The last few lines tell you
which hook fired right before the crash. The proxy has a prologue-safety
check that refuses to install hooks on functions with non-standard
prologues (logged as `REFUSING`), so corruption-class crashes are rare.
If you see a crash AFTER all hooks logged `installed: ... ok`, the
crash is probably in P99's anti-cheat reacting to one of our spoof
values.

To narrow it down, you'd edit `spoof_config.h` in the source, flip
individual `SPOOF_HOOK_*` flags to 0, rebuild, and find which spoof
is the offender. The proxy in this package has all spoofs enabled by
default.

### Logs in are happening but MQ2 commands don't work in-game

Our hooks should pass through real values to MQ2's own calls (caller-aware
filtering). If MQ2 commands aren't responding, check:
- `/plugins` — is MQ2Main actually loaded?
- The log — does it show any `filter: blocked` lines for paths that aren't
  in P99's module range? If MQ2 is being filtered when it shouldn't,
  something is mis-detecting the caller.

### Reaching character select but server still rejects with SP-1

This shouldn't happen if the proxy is installed correctly and your
`dsetup_p99.dll` is the genuine 5.1 MB P99 anti-cheat. Run `VERIFY.bat`
to confirm both files are correct sizes. If `dsetup_p99.dll` is missing
or the wrong size, the heartbeat isn't being sent — restore P99's original
via UNINSTALL → patcher → re-INSTALL.

### Where to find the source

This package contains only the compiled proxy DLL. The C source for
the proxy lives in the parent project under `dsetup_hook/` and includes:

- `dsetup_hook.c` — DllMain + Extern11 forwarder
- `api_hooks.c` — cheat-hiding hooks with caller-aware filtering
- `spoof_hooks.c` — identity-spoofing hooks
- `inline_hook.c` — minimal x86 hooker with prologue safety
- `blacklist.h` — substring patterns for cheat module names
- `spoof_config.h` — per-hook toggles + fake values
- `log.c` — file-based logger
- `build.bat` — MSVC x86 build script
