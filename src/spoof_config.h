/*
 * spoof_config.h — per-hook spoof control + fake values.
 *
 * The robust inline-hook installer (inline_hook.c) refuses to patch
 * functions with unrecognized prologues — so even with all spoofs enabled,
 * the worst case is "this hook didn't install" rather than a crash.
 */
#ifndef SPOOF_CONFIG_H
#define SPOOF_CONFIG_H

/* Master switch — set to 0 to skip ALL spoof hooks. */
#define SPOOF_ENABLED 1

/* ── Per-hook enables ─────────────────────────────────────────────────── */
/* Basic identity */
#define SPOOF_HOOK_GetComputerNameA          1
#define SPOOF_HOOK_GetComputerNameW          1
#define SPOOF_HOOK_GetComputerNameExA        1
#define SPOOF_HOOK_GetComputerNameExW        1
#define SPOOF_HOOK_GetUserNameA              1
#define SPOOF_HOOK_GetUserNameW              1
#define SPOOF_HOOK_GetUserObjectInformationW 1

/* Network */
#define SPOOF_HOOK_GetIpAddrTable            1
#define SPOOF_HOOK_GetAdaptersInfo           1
#define SPOOF_HOOK_GetIfTable                1

/* Disk */
#define SPOOF_HOOK_GetVolumeInformationW     1
#define SPOOF_HOOK_GetVolumeInformationA     1

/* Hardware / firmware */
#define SPOOF_HOOK_GetSystemFirmwareTable    1

/* Registry */
#define SPOOF_HOOK_RegQueryValueExA          1
#define SPOOF_HOOK_RegQueryValueExW          1

/* Session */
#define SPOOF_HOOK_WTSGetActiveConsoleSessionId 1
#define SPOOF_HOOK_ProcessIdToSessionId      1

/* ── Computer name (GetComputerName / RegQueryValueEx ComputerName) ──── */
#define SPOOF_COMPUTER_NAME_A   "DESKTOP-9XQ7M2K"
#define SPOOF_COMPUTER_NAME_W   L"DESKTOP-9XQ7M2K"

/* ── Windows username ────────────────────────────────────────────────── */
#define SPOOF_USER_NAME_A       "User"
#define SPOOF_USER_NAME_W       L"User"

/* ── Window station name (UOI_NAME) ──────────────────────────────────── */
#define SPOOF_WINSTA_NAME_W     L"WinSta0"

/* ── IP table (GetIpAddrTable) ───────────────────────────────────────── */
/* 1 = empty, 0 = one fake 127.0.0.1 entry */
#define SPOOF_IP_TABLE_EMPTY    0

/* ── Volume serial number ────────────────────────────────────────────── */
#define SPOOF_VOLUME_SERIAL     0x12345678

/* ── Fake MAC address (6 bytes) ──────────────────────────────────────── */
/* 0x02 in first byte = locally administered (looks legit, not a real OUI) */
#define SPOOF_MAC_BYTE0 0x02
#define SPOOF_MAC_BYTE1 0x11
#define SPOOF_MAC_BYTE2 0x22
#define SPOOF_MAC_BYTE3 0x33
#define SPOOF_MAC_BYTE4 0x44
#define SPOOF_MAC_BYTE5 0x55

/* ── Fake MachineGuid (string format, lowercase, dashed) ─────────────── */
#define SPOOF_MACHINE_GUID_A   "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
#define SPOOF_MACHINE_GUID_W   L"a1b2c3d4-e5f6-7890-abcd-ef1234567890"

/* ── Fake Windows ProductId (5x5 format) ─────────────────────────────── */
#define SPOOF_PRODUCT_ID_A     "00330-80000-00000-AA000"
#define SPOOF_PRODUCT_ID_W     L"00330-80000-00000-AA000"

/* ── Generic placeholders for BIOS / system / motherboard strings ────── */
#define SPOOF_BIOS_VENDOR_A    "American Megatrends Inc."
#define SPOOF_BIOS_VENDOR_W    L"American Megatrends Inc."
#define SPOOF_BIOS_VERSION_A   "F.20"
#define SPOOF_BIOS_VERSION_W   L"F.20"
#define SPOOF_SYS_MFG_A        "System manufacturer"
#define SPOOF_SYS_MFG_W        L"System manufacturer"
#define SPOOF_SYS_PRODUCT_A    "System Product Name"
#define SPOOF_SYS_PRODUCT_W    L"System Product Name"

/* ── Session ID (return value from WTSGetActiveConsoleSessionId etc.) ── */
#define SPOOF_SESSION_ID        1

/* ── Logging ─────────────────────────────────────────────────────────── */
#define SPOOF_LOG_HITS          1

#endif
