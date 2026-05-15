/*
 * spoof_hooks.c — identity-spoofing hooks.
 *
 * Comprehensive set: computer/user identity, network adapters + MAC,
 * registry HWID values, BIOS/firmware, disk volume serial, session ID.
 */
#include <windows.h>
#include <iphlpapi.h>
#include <ctype.h>
#include <wchar.h>
#include <string.h>

#include "inline_hook.h"
#include "spoof_config.h"
#include "log.h"

#if SPOOF_LOG_HITS
  #define SLOG(...)  log_printf(__VA_ARGS__)
#else
  #define SLOG(...)  ((void)0)
#endif

/* ─── Trampolines ───────────────────────────────────────────────────── */
typedef BOOL  (WINAPI *PFN_GetComputerNameA)(LPSTR, LPDWORD);
typedef BOOL  (WINAPI *PFN_GetComputerNameW)(LPWSTR, LPDWORD);
typedef BOOL  (WINAPI *PFN_GetComputerNameExA)(COMPUTER_NAME_FORMAT, LPSTR, LPDWORD);
typedef BOOL  (WINAPI *PFN_GetComputerNameExW)(COMPUTER_NAME_FORMAT, LPWSTR, LPDWORD);
typedef BOOL  (WINAPI *PFN_GetUserNameA)(LPSTR, LPDWORD);
typedef BOOL  (WINAPI *PFN_GetUserNameW)(LPWSTR, LPDWORD);
typedef BOOL  (WINAPI *PFN_GetUserObjectInformationW)(HANDLE, int, PVOID, DWORD, LPDWORD);
typedef DWORD (WINAPI *PFN_GetIpAddrTable)(PMIB_IPADDRTABLE, PULONG, BOOL);
typedef DWORD (WINAPI *PFN_GetAdaptersInfo)(PIP_ADAPTER_INFO, PULONG);
typedef DWORD (WINAPI *PFN_GetIfTable)(PMIB_IFTABLE, PULONG, BOOL);
typedef BOOL  (WINAPI *PFN_GetVolumeInformationW)(LPCWSTR, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPWSTR, DWORD);
typedef BOOL  (WINAPI *PFN_GetVolumeInformationA)(LPCSTR, LPSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPSTR, DWORD);
typedef UINT  (WINAPI *PFN_GetSystemFirmwareTable)(DWORD, DWORD, PVOID, DWORD);
typedef LONG  (WINAPI *PFN_RegQueryValueExA)(HKEY, LPCSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LONG  (WINAPI *PFN_RegQueryValueExW)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef DWORD (WINAPI *PFN_WTSGetActiveConsoleSessionId)(void);
typedef BOOL  (WINAPI *PFN_ProcessIdToSessionId)(DWORD, DWORD *);

static PFN_GetComputerNameA             o_GetComputerNameA;
static PFN_GetComputerNameW             o_GetComputerNameW;
static PFN_GetComputerNameExA           o_GetComputerNameExA;
static PFN_GetComputerNameExW           o_GetComputerNameExW;
static PFN_GetUserNameA                 o_GetUserNameA;
static PFN_GetUserNameW                 o_GetUserNameW;
static PFN_GetUserObjectInformationW    o_GetUserObjectInformationW;
static PFN_GetIpAddrTable               o_GetIpAddrTable;
static PFN_GetAdaptersInfo              o_GetAdaptersInfo;
static PFN_GetIfTable                   o_GetIfTable;
static PFN_GetVolumeInformationW        o_GetVolumeInformationW;
static PFN_GetVolumeInformationA        o_GetVolumeInformationA;
static PFN_GetSystemFirmwareTable       o_GetSystemFirmwareTable;
static PFN_RegQueryValueExA             o_RegQueryValueExA;
static PFN_RegQueryValueExW             o_RegQueryValueExW;
static PFN_WTSGetActiveConsoleSessionId o_WTSGetActiveConsoleSessionId;
static PFN_ProcessIdToSessionId         o_ProcessIdToSessionId;

/* ─── Buffer helpers ────────────────────────────────────────────────── */
static BOOL fill_a(LPSTR buf, LPDWORD size, const char *src)
{
    DWORD need = (DWORD)strlen(src) + 1;
    if (*size < need) {
        *size = need;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    memcpy(buf, src, need);
    *size = need - 1;
    return TRUE;
}

static BOOL fill_w(LPWSTR buf, LPDWORD size, const wchar_t *src)
{
    DWORD need = (DWORD)wcslen(src) + 1;
    if (*size < need) {
        *size = need;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    memcpy(buf, src, need * sizeof(wchar_t));
    *size = need - 1;
    return TRUE;
}

/* ─── Computer name ──────────────────────────────────────────────────── */
static BOOL WINAPI my_GetComputerNameA(LPSTR b, LPDWORD s)
{ SLOG("spoof: GetComputerNameA -> \"%s\"", SPOOF_COMPUTER_NAME_A); return fill_a(b, s, SPOOF_COMPUTER_NAME_A); }

static BOOL WINAPI my_GetComputerNameW(LPWSTR b, LPDWORD s)
{ SLOG("spoof: GetComputerNameW -> \"%ls\"", SPOOF_COMPUTER_NAME_W); return fill_w(b, s, SPOOF_COMPUTER_NAME_W); }

static BOOL WINAPI my_GetComputerNameExA(COMPUTER_NAME_FORMAT t, LPSTR b, LPDWORD s)
{ SLOG("spoof: GetComputerNameExA(t=%d) -> \"%s\"", t, SPOOF_COMPUTER_NAME_A); return fill_a(b, s, SPOOF_COMPUTER_NAME_A); }

static BOOL WINAPI my_GetComputerNameExW(COMPUTER_NAME_FORMAT t, LPWSTR b, LPDWORD s)
{ SLOG("spoof: GetComputerNameExW(t=%d) -> \"%ls\"", t, SPOOF_COMPUTER_NAME_W); return fill_w(b, s, SPOOF_COMPUTER_NAME_W); }

/* ─── Username ───────────────────────────────────────────────────────── */
static BOOL WINAPI my_GetUserNameA(LPSTR b, LPDWORD s)
{ SLOG("spoof: GetUserNameA -> \"%s\"", SPOOF_USER_NAME_A); return fill_a(b, s, SPOOF_USER_NAME_A); }

static BOOL WINAPI my_GetUserNameW(LPWSTR b, LPDWORD s)
{ SLOG("spoof: GetUserNameW -> \"%ls\"", SPOOF_USER_NAME_W); return fill_w(b, s, SPOOF_USER_NAME_W); }

/* ─── Window station name ────────────────────────────────────────────── */
#define UOI_NAME 2
static BOOL WINAPI my_GetUserObjectInformationW(HANDLE h, int idx, PVOID b, DWORD n, LPDWORD pNeed)
{
    if (idx == UOI_NAME && b && n > 0) {
        DWORD need = (DWORD)((wcslen(SPOOF_WINSTA_NAME_W) + 1) * sizeof(wchar_t));
        SLOG("spoof: GetUserObjectInformationW(UOI_NAME) -> \"%ls\"", SPOOF_WINSTA_NAME_W);
        if (n < need) { if (pNeed) *pNeed = need; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        wcscpy_s((wchar_t *)b, n / sizeof(wchar_t), SPOOF_WINSTA_NAME_W);
        if (pNeed) *pNeed = need;
        return TRUE;
    }
    return o_GetUserObjectInformationW(h, idx, b, n, pNeed);
}

/* ─── IP table ───────────────────────────────────────────────────────── */
static DWORD WINAPI my_GetIpAddrTable(PMIB_IPADDRTABLE t, PULONG sz, BOOL o)
{
    (void)o;
#if SPOOF_IP_TABLE_EMPTY
    DWORD need = sizeof(MIB_IPADDRTABLE);
    if (!t || *sz < need) { *sz = need; return ERROR_INSUFFICIENT_BUFFER; }
    t->dwNumEntries = 0;
    SLOG("spoof: GetIpAddrTable -> 0 entries");
    return NO_ERROR;
#else
    DWORD need = (DWORD)(FIELD_OFFSET(MIB_IPADDRTABLE, table) + sizeof(MIB_IPADDRROW));
    if (!t || *sz < need) { *sz = need; return ERROR_INSUFFICIENT_BUFFER; }
    t->dwNumEntries = 1;
    t->table[0].dwAddr      = 0x0100007F;
    t->table[0].dwIndex     = 1;
    t->table[0].dwMask      = 0x000000FF;
    t->table[0].dwBCastAddr = 0x01;
    t->table[0].dwReasmSize = 0xFFFF;
    t->table[0].unused1     = 0;
    t->table[0].wType       = 0;
    *sz = need;
    SLOG("spoof: GetIpAddrTable -> 1 fake loopback");
    return NO_ERROR;
#endif
}

/* ─── Adapter info / MAC ─────────────────────────────────────────────── */
static const BYTE FAKE_MAC[6] = {
    SPOOF_MAC_BYTE0, SPOOF_MAC_BYTE1, SPOOF_MAC_BYTE2,
    SPOOF_MAC_BYTE3, SPOOF_MAC_BYTE4, SPOOF_MAC_BYTE5
};

static DWORD WINAPI my_GetAdaptersInfo(PIP_ADAPTER_INFO pAdapterInfo, PULONG pOutBufLen)
{
    DWORD need = sizeof(IP_ADAPTER_INFO);
    if (!pAdapterInfo || *pOutBufLen < need) {
        *pOutBufLen = need;
        return ERROR_BUFFER_OVERFLOW;
    }
    memset(pAdapterInfo, 0, sizeof(*pAdapterInfo));
    pAdapterInfo->Next = NULL;
    pAdapterInfo->ComboIndex = 0;
    strncpy_s(pAdapterInfo->AdapterName, MAX_ADAPTER_NAME_LENGTH + 4,
              "{00000000-0000-0000-0000-000000000001}", _TRUNCATE);
    strncpy_s(pAdapterInfo->Description, MAX_ADAPTER_DESCRIPTION_LENGTH + 4,
              "Generic Network Adapter", _TRUNCATE);
    pAdapterInfo->AddressLength = 6;
    memcpy(pAdapterInfo->Address, FAKE_MAC, 6);
    pAdapterInfo->Index = 1;
    pAdapterInfo->Type = MIB_IF_TYPE_ETHERNET;
    pAdapterInfo->DhcpEnabled = 1;
    /* IPAddressList: single fake LAN-ish IP */
    strcpy_s(pAdapterInfo->IpAddressList.IpAddress.String, 16, "192.168.1.100");
    strcpy_s(pAdapterInfo->IpAddressList.IpMask.String, 16, "255.255.255.0");
    strcpy_s(pAdapterInfo->GatewayList.IpAddress.String, 16, "192.168.1.1");
    *pOutBufLen = need;
    SLOG("spoof: GetAdaptersInfo -> 1 fake adapter (MAC %02x:%02x:%02x:%02x:%02x:%02x)",
         FAKE_MAC[0], FAKE_MAC[1], FAKE_MAC[2], FAKE_MAC[3], FAKE_MAC[4], FAKE_MAC[5]);
    return NO_ERROR;
}

static DWORD WINAPI my_GetIfTable(PMIB_IFTABLE t, PULONG sz, BOOL order)
{
    (void)order;
    DWORD need = sizeof(DWORD) + sizeof(MIB_IFROW);
    if (!t || *sz < need) {
        *sz = need;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    memset(t, 0, need);
    t->dwNumEntries = 1;
    t->table[0].dwIndex = 1;
    t->table[0].dwType = MIB_IF_TYPE_ETHERNET;
    t->table[0].dwPhysAddrLen = 6;
    memcpy(t->table[0].bPhysAddr, FAKE_MAC, 6);
    t->table[0].dwOperStatus = MIB_IF_OPER_STATUS_OPERATIONAL;
    wcscpy_s((wchar_t *)t->table[0].wszName, MAX_INTERFACE_NAME_LEN,
             L"\\DEVICE\\TCPIP_{00000000-0000-0000-0000-000000000001}");
    *sz = need;
    SLOG("spoof: GetIfTable -> 1 fake interface");
    return NO_ERROR;
}

/* ─── Volume serial ──────────────────────────────────────────────────── */
static BOOL WINAPI my_GetVolumeInformationW(LPCWSTR r, LPWSTR vn, DWORD vs,
                                            LPDWORD ser, LPDWORD mc, LPDWORD ff,
                                            LPWSTR fsn, DWORD fns)
{
    BOOL ok = o_GetVolumeInformationW(r, vn, vs, ser, mc, ff, fsn, fns);
    if (ok && ser) {
        SLOG("spoof: GetVolumeInformationW(%ls) %lx -> %lx",
             r ? r : L"(NULL)", *ser, (DWORD)SPOOF_VOLUME_SERIAL);
        *ser = SPOOF_VOLUME_SERIAL;
    }
    return ok;
}

static BOOL WINAPI my_GetVolumeInformationA(LPCSTR r, LPSTR vn, DWORD vs,
                                            LPDWORD ser, LPDWORD mc, LPDWORD ff,
                                            LPSTR fsn, DWORD fns)
{
    BOOL ok = o_GetVolumeInformationA(r, vn, vs, ser, mc, ff, fsn, fns);
    if (ok && ser) {
        SLOG("spoof: GetVolumeInformationA(%s) %lx -> %lx",
             r ? r : "(NULL)", *ser, (DWORD)SPOOF_VOLUME_SERIAL);
        *ser = SPOOF_VOLUME_SERIAL;
    }
    return ok;
}

/* ─── System firmware (BIOS/SMBIOS) ──────────────────────────────────── */
static UINT WINAPI my_GetSystemFirmwareTable(DWORD provider, DWORD tableId,
                                             PVOID buf, DWORD bufSize)
{
    (void)provider; (void)tableId;
    /* Return 0 bytes — anti-cheat sees no firmware tables available. */
    (void)buf; (void)bufSize;
    SLOG("spoof: GetSystemFirmwareTable -> 0");
    return 0;
}

/* ─── Registry — value-name-based interception ──────────────────────── */
/* For each query, check if the value name matches a known fingerprint key.
 * If so, return a spoofed value. Otherwise forward to the real function. */
struct reg_spoof_a { const char *name; DWORD type; const char *value; };
struct reg_spoof_w { const wchar_t *name; DWORD type; const wchar_t *value_w; const char *value_a; };

static const struct reg_spoof_a REG_SPOOF_A[] = {
    { "MachineGuid",            REG_SZ, SPOOF_MACHINE_GUID_A },
    { "ProductId",              REG_SZ, SPOOF_PRODUCT_ID_A },
    { "ComputerName",           REG_SZ, SPOOF_COMPUTER_NAME_A },
    { "Hostname",               REG_SZ, SPOOF_COMPUTER_NAME_A },
    { "NV Hostname",            REG_SZ, SPOOF_COMPUTER_NAME_A },
    { "BIOSVendor",             REG_SZ, SPOOF_BIOS_VENDOR_A },
    { "BIOSVersion",            REG_SZ, SPOOF_BIOS_VERSION_A },
    { "SystemBiosVersion",      REG_SZ, SPOOF_BIOS_VERSION_A },
    { "SystemBiosDate",         REG_SZ, "01/01/20" },
    { "SystemManufacturer",     REG_SZ, SPOOF_SYS_MFG_A },
    { "SystemProductName",      REG_SZ, SPOOF_SYS_PRODUCT_A },
    { "BaseBoardManufacturer",  REG_SZ, SPOOF_SYS_MFG_A },
    { "BaseBoardProduct",       REG_SZ, SPOOF_SYS_PRODUCT_A },
    { "BaseBoardSerialNumber",  REG_SZ, "0123456789" },
    { "ProcessorNameString",    REG_SZ, "Generic CPU" },
    { NULL, 0, NULL }
};

static const struct reg_spoof_w REG_SPOOF_W[] = {
    { L"MachineGuid",            REG_SZ, SPOOF_MACHINE_GUID_W, NULL },
    { L"ProductId",              REG_SZ, SPOOF_PRODUCT_ID_W,   NULL },
    { L"ComputerName",           REG_SZ, SPOOF_COMPUTER_NAME_W, NULL },
    { L"Hostname",               REG_SZ, SPOOF_COMPUTER_NAME_W, NULL },
    { L"NV Hostname",            REG_SZ, SPOOF_COMPUTER_NAME_W, NULL },
    { L"BIOSVendor",             REG_SZ, SPOOF_BIOS_VENDOR_W,  NULL },
    { L"BIOSVersion",            REG_SZ, SPOOF_BIOS_VERSION_W, NULL },
    { L"SystemBiosVersion",      REG_SZ, SPOOF_BIOS_VERSION_W, NULL },
    { L"SystemBiosDate",         REG_SZ, L"01/01/20",          NULL },
    { L"SystemManufacturer",     REG_SZ, SPOOF_SYS_MFG_W,      NULL },
    { L"SystemProductName",      REG_SZ, SPOOF_SYS_PRODUCT_W,  NULL },
    { L"BaseBoardManufacturer",  REG_SZ, SPOOF_SYS_MFG_W,      NULL },
    { L"BaseBoardProduct",       REG_SZ, SPOOF_SYS_PRODUCT_W,  NULL },
    { L"BaseBoardSerialNumber",  REG_SZ, L"0123456789",        NULL },
    { L"ProcessorNameString",    REG_SZ, L"Generic CPU",       NULL },
    { NULL, 0, NULL, NULL }
};

static LONG WINAPI my_RegQueryValueExA(HKEY hKey, LPCSTR name, LPDWORD rsvd,
                                       LPDWORD type, LPBYTE data, LPDWORD count)
{
    if (name) {
        for (int i = 0; REG_SPOOF_A[i].name; i++) {
            if (_stricmp(name, REG_SPOOF_A[i].name) == 0) {
                DWORD need = (DWORD)strlen(REG_SPOOF_A[i].value) + 1;
                SLOG("spoof: RegQueryValueExA(\"%s\") -> \"%s\"",
                     name, REG_SPOOF_A[i].value);
                if (type) *type = REG_SPOOF_A[i].type;
                if (!data) {
                    if (count) *count = need;
                    return ERROR_SUCCESS;
                }
                if (!count || *count < need) {
                    if (count) *count = need;
                    return ERROR_MORE_DATA;
                }
                memcpy(data, REG_SPOOF_A[i].value, need);
                *count = need;
                return ERROR_SUCCESS;
            }
        }
    }
    return o_RegQueryValueExA(hKey, name, rsvd, type, data, count);
}

static LONG WINAPI my_RegQueryValueExW(HKEY hKey, LPCWSTR name, LPDWORD rsvd,
                                       LPDWORD type, LPBYTE data, LPDWORD count)
{
    if (name) {
        for (int i = 0; REG_SPOOF_W[i].name; i++) {
            if (_wcsicmp(name, REG_SPOOF_W[i].name) == 0) {
                DWORD need = (DWORD)((wcslen(REG_SPOOF_W[i].value_w) + 1) * sizeof(wchar_t));
                SLOG("spoof: RegQueryValueExW(\"%ls\") -> \"%ls\"",
                     name, REG_SPOOF_W[i].value_w);
                if (type) *type = REG_SPOOF_W[i].type;
                if (!data) {
                    if (count) *count = need;
                    return ERROR_SUCCESS;
                }
                if (!count || *count < need) {
                    if (count) *count = need;
                    return ERROR_MORE_DATA;
                }
                memcpy(data, REG_SPOOF_W[i].value_w, need);
                *count = need;
                return ERROR_SUCCESS;
            }
        }
    }
    return o_RegQueryValueExW(hKey, name, rsvd, type, data, count);
}

/* ─── Session ID ─────────────────────────────────────────────────────── */
static DWORD WINAPI my_WTSGetActiveConsoleSessionId(void)
{
    SLOG("spoof: WTSGetActiveConsoleSessionId -> %d", SPOOF_SESSION_ID);
    return SPOOF_SESSION_ID;
}

static BOOL WINAPI my_ProcessIdToSessionId(DWORD pid, DWORD *sid)
{
    (void)pid;
    if (sid) *sid = SPOOF_SESSION_ID;
    SLOG("spoof: ProcessIdToSessionId(%lu) -> %d", pid, SPOOF_SESSION_ID);
    return TRUE;
}

/* ─── Install ────────────────────────────────────────────────────────── */
#define SHOOK(modname, fname) do { \
    HMODULE m = GetModuleHandleA(modname); \
    if (!m) m = LoadLibraryA(modname); \
    if (!m) { log_printf("spoof: GetModuleHandle(\"" modname "\") failed"); break; } \
    void *target = (void *)GetProcAddress(m, #fname); \
    if (!target) { log_printf("spoof: missing " #fname); break; } \
    if (install_jmp_hook(target, (void *)&my_##fname, (void **)&o_##fname)) \
        log_printf("spoof: hook " #fname " ok"); \
    else \
        log_printf("spoof: hook " #fname " FAILED (skipped — see prologue log)"); \
} while (0)

void install_spoof_hooks(void)
{
#if !SPOOF_ENABLED
    log_printf("spoof: SPOOF_ENABLED=0, skipping all spoof hooks");
    return;
#else
  #if SPOOF_HOOK_GetComputerNameA
    SHOOK("kernel32.dll", GetComputerNameA);
  #endif
  #if SPOOF_HOOK_GetComputerNameW
    SHOOK("kernel32.dll", GetComputerNameW);
  #endif
  #if SPOOF_HOOK_GetComputerNameExA
    SHOOK("kernel32.dll", GetComputerNameExA);
  #endif
  #if SPOOF_HOOK_GetComputerNameExW
    SHOOK("kernel32.dll", GetComputerNameExW);
  #endif
  #if SPOOF_HOOK_GetUserNameA
    SHOOK("advapi32.dll", GetUserNameA);
  #endif
  #if SPOOF_HOOK_GetUserNameW
    SHOOK("advapi32.dll", GetUserNameW);
  #endif
  #if SPOOF_HOOK_GetUserObjectInformationW
    SHOOK("user32.dll",   GetUserObjectInformationW);
  #endif
  #if SPOOF_HOOK_GetIpAddrTable
    SHOOK("iphlpapi.dll", GetIpAddrTable);
  #endif
  #if SPOOF_HOOK_GetAdaptersInfo
    SHOOK("iphlpapi.dll", GetAdaptersInfo);
  #endif
  #if SPOOF_HOOK_GetIfTable
    SHOOK("iphlpapi.dll", GetIfTable);
  #endif
  #if SPOOF_HOOK_GetVolumeInformationW
    SHOOK("kernel32.dll", GetVolumeInformationW);
  #endif
  #if SPOOF_HOOK_GetVolumeInformationA
    SHOOK("kernel32.dll", GetVolumeInformationA);
  #endif
  #if SPOOF_HOOK_GetSystemFirmwareTable
    SHOOK("kernel32.dll", GetSystemFirmwareTable);
  #endif
  #if SPOOF_HOOK_RegQueryValueExA
    SHOOK("advapi32.dll", RegQueryValueExA);
  #endif
  #if SPOOF_HOOK_RegQueryValueExW
    SHOOK("advapi32.dll", RegQueryValueExW);
  #endif
  #if SPOOF_HOOK_WTSGetActiveConsoleSessionId
    /* Lives in kernel32 on Win7+, wtsapi32 on older */
    {
        HMODULE m = GetModuleHandleA("kernel32.dll");
        void *t = (void *)GetProcAddress(m, "WTSGetActiveConsoleSessionId");
        if (!t) {
            m = LoadLibraryA("wtsapi32.dll");
            if (m) t = (void *)GetProcAddress(m, "WTSGetActiveConsoleSessionId");
        }
        if (t && install_jmp_hook(t, (void *)&my_WTSGetActiveConsoleSessionId,
                                  (void **)&o_WTSGetActiveConsoleSessionId))
            log_printf("spoof: hook WTSGetActiveConsoleSessionId ok");
        else
            log_printf("spoof: hook WTSGetActiveConsoleSessionId FAILED");
    }
  #endif
  #if SPOOF_HOOK_ProcessIdToSessionId
    SHOOK("kernel32.dll", ProcessIdToSessionId);
  #endif

    log_printf("spoof: complete (computer=\"%s\", user=\"%s\", "
               "MAC=%02x:%02x:%02x:%02x:%02x:%02x, "
               "MachineGuid=\"%s\")",
               SPOOF_COMPUTER_NAME_A, SPOOF_USER_NAME_A,
               FAKE_MAC[0], FAKE_MAC[1], FAKE_MAC[2], FAKE_MAC[3], FAKE_MAC[4], FAKE_MAC[5],
               SPOOF_MACHINE_GUID_A);
#endif
}
