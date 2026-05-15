/*
 * api_hooks.c — hooked replacements for module/process enumeration APIs.
 *
 * Each hook filters out modules/processes whose names match the cheat
 * blacklist (blacklist.h) and forwards everything else through to the
 * original implementation via the saved trampoline.
 */
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <ctype.h>
#include <wctype.h>
#include <string.h>
#include <intrin.h>

#include "inline_hook.h"
#include "blacklist.h"
#include "log.h"

/* ─── Trampolines (set during install_api_hooks) ────────────────────── */

typedef BOOL    (WINAPI *PFN_Module32FirstW)(HANDLE, LPMODULEENTRY32W);
typedef BOOL    (WINAPI *PFN_Module32NextW) (HANDLE, LPMODULEENTRY32W);
typedef BOOL    (WINAPI *PFN_Process32FirstW)(HANDLE, LPPROCESSENTRY32W);
typedef BOOL    (WINAPI *PFN_Process32NextW) (HANDLE, LPPROCESSENTRY32W);
typedef HMODULE (WINAPI *PFN_GetModuleHandleA)(LPCSTR);
typedef HMODULE (WINAPI *PFN_GetModuleHandleW)(LPCWSTR);
typedef DWORD   (WINAPI *PFN_GetModuleFileNameA)(HMODULE, LPSTR,  DWORD);
typedef DWORD   (WINAPI *PFN_GetModuleFileNameW)(HMODULE, LPWSTR, DWORD);
typedef BOOL    (WINAPI *PFN_EnumProcessModules)(HANDLE, HMODULE *, DWORD, LPDWORD);

static PFN_Module32FirstW    o_Module32FirstW;
static PFN_Module32NextW     o_Module32NextW;
static PFN_Process32FirstW   o_Process32FirstW;
static PFN_Process32NextW    o_Process32NextW;
static PFN_GetModuleHandleA  o_GetModuleHandleA;
static PFN_GetModuleHandleW  o_GetModuleHandleW;
static PFN_GetModuleFileNameA o_GetModuleFileNameA;
static PFN_GetModuleFileNameW o_GetModuleFileNameW;
static PFN_EnumProcessModules o_EnumProcessModules;

/* ─── Blacklist matching ────────────────────────────────────────────── */

static BOOL str_contains_ci_a(const char *haystack, const char *needle)
{
    if (!haystack || !needle) return FALSE;
    size_t nh = strlen(haystack), nn = strlen(needle);
    if (nn == 0 || nn > nh) return FALSE;
    for (size_t i = 0; i + nn <= nh; i++) {
        size_t j = 0;
        for (; j < nn; j++) {
            int a = (unsigned char)haystack[i + j];
            int b = (unsigned char)needle[j];
            if (tolower(a) != tolower(b)) break;
        }
        if (j == nn) return TRUE;
    }
    return FALSE;
}

static BOOL str_contains_ci_w(const wchar_t *haystack, const char *needle)
{
    /* needle is ASCII (from blacklist.h); compare lowercased */
    if (!haystack || !needle) return FALSE;
    size_t nh = wcslen(haystack), nn = strlen(needle);
    if (nn == 0 || nn > nh) return FALSE;
    for (size_t i = 0; i + nn <= nh; i++) {
        size_t j = 0;
        for (; j < nn; j++) {
            int a = (int)haystack[i + j];
            int b = (unsigned char)needle[j];
            if (towlower(a) != tolower(b)) break;
        }
        if (j == nn) return TRUE;
    }
    return FALSE;
}

static BOOL is_blacklisted_a(const char *name)
{
    if (!name) return FALSE;
    for (int i = 0; BLACKLIST_PATTERNS[i]; i++) {
        if (str_contains_ci_a(name, BLACKLIST_PATTERNS[i])) return TRUE;
    }
    return FALSE;
}

static BOOL is_blacklisted_w(const wchar_t *name)
{
    if (!name) return FALSE;
    for (int i = 0; BLACKLIST_PATTERNS[i]; i++) {
        if (str_contains_ci_w(name, BLACKLIST_PATTERNS[i])) return TRUE;
    }
    return FALSE;
}

/* ─── Caller identification ──────────────────────────────────────────── */
/* Look up which module owns the given return address. If it's
 * dsetup_p99.dll or untrackable (Themida-decrypted code), the call should
 * be blinded. If it's eqgame.exe, MQ2Main.dll, or a system DLL, the call
 * is from non-anti-cheat code and should see the real values.
 *
 * Cached per-process: once we identify dsetup_p99's module range, we
 * compare addresses directly (no string compare on the hot path). */
static BYTE *g_p99_base = NULL;
static DWORD g_p99_size = 0;

void api_hooks_register_p99(HMODULE m)
{
    if (!m) return;
    g_p99_base = (BYTE *)m;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)m;
    if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(g_p99_base + dos->e_lfanew);
        if (nt->Signature == IMAGE_NT_SIGNATURE) {
            g_p99_size = nt->OptionalHeader.SizeOfImage;
        }
    }
    log_printf("api_hooks: p99 module range = %p .. %p",
               g_p99_base, g_p99_base + g_p99_size);
}

static BOOL caller_is_anticheat(void *ret)
{
    BYTE *r = (BYTE *)ret;
    /* In-range of dsetup_p99 → definitely anti-cheat */
    if (g_p99_base && r >= g_p99_base && r < g_p99_base + g_p99_size)
        return TRUE;
    /* Untrackable (no owning module) → likely Themida-decrypted code → blind */
    HMODULE m = NULL;
    if (!GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCSTR)ret, &m))
        return TRUE;
    /* Everything else (eqgame.exe, MQ2Main.dll, system DLLs) → not anti-cheat */
    return FALSE;
}

/* ─── Hooked replacements ───────────────────────────────────────────── */

static BOOL WINAPI my_Module32FirstW(HANDLE snap, LPMODULEENTRY32W lpme)
{
    void *ret = _ReturnAddress();
    BOOL ok = o_Module32FirstW(snap, lpme);
    if (!caller_is_anticheat(ret)) return ok;
    while (ok && is_blacklisted_w(lpme->szModule)) {
        log_printf("Module32FirstW filter: blocked \"%ls\" (caller=%p)",
                   lpme->szModule, ret);
        ok = o_Module32NextW(snap, lpme);
    }
    return ok;
}

static BOOL WINAPI my_Module32NextW(HANDLE snap, LPMODULEENTRY32W lpme)
{
    void *ret = _ReturnAddress();
    BOOL ok = o_Module32NextW(snap, lpme);
    if (!caller_is_anticheat(ret)) return ok;
    while (ok && is_blacklisted_w(lpme->szModule)) {
        log_printf("Module32NextW filter: blocked \"%ls\" (caller=%p)",
                   lpme->szModule, ret);
        ok = o_Module32NextW(snap, lpme);
    }
    return ok;
}

static BOOL WINAPI my_Process32FirstW(HANDLE snap, LPPROCESSENTRY32W lppe)
{
    void *ret = _ReturnAddress();
    BOOL ok = o_Process32FirstW(snap, lppe);
    if (!caller_is_anticheat(ret)) return ok;
    while (ok && is_blacklisted_w(lppe->szExeFile)) {
        log_printf("Process32FirstW filter: blocked \"%ls\" (caller=%p)",
                   lppe->szExeFile, ret);
        ok = o_Process32NextW(snap, lppe);
    }
    return ok;
}

static BOOL WINAPI my_Process32NextW(HANDLE snap, LPPROCESSENTRY32W lppe)
{
    void *ret = _ReturnAddress();
    BOOL ok = o_Process32NextW(snap, lppe);
    if (!caller_is_anticheat(ret)) return ok;
    while (ok && is_blacklisted_w(lppe->szExeFile)) {
        log_printf("Process32NextW filter: blocked \"%ls\" (caller=%p)",
                   lppe->szExeFile, ret);
        ok = o_Process32NextW(snap, lppe);
    }
    return ok;
}

static HMODULE WINAPI my_GetModuleHandleA(LPCSTR name)
{
    void *ret = _ReturnAddress();
    if (name && is_blacklisted_a(name) && caller_is_anticheat(ret)) {
        log_printf("GetModuleHandleA filter: NULL for \"%s\" (caller=%p)",
                   name, ret);
        SetLastError(ERROR_MOD_NOT_FOUND);
        return NULL;
    }
    return o_GetModuleHandleA(name);
}

static HMODULE WINAPI my_GetModuleHandleW(LPCWSTR name)
{
    void *ret = _ReturnAddress();
    if (name && is_blacklisted_w(name) && caller_is_anticheat(ret)) {
        log_printf("GetModuleHandleW filter: NULL for \"%ls\" (caller=%p)",
                   name, ret);
        SetLastError(ERROR_MOD_NOT_FOUND);
        return NULL;
    }
    return o_GetModuleHandleW(name);
}

static DWORD WINAPI my_GetModuleFileNameA(HMODULE hmod, LPSTR buf, DWORD size)
{
    void *ret = _ReturnAddress();
    DWORD n = o_GetModuleFileNameA(hmod, buf, size);
    if (n > 0 && is_blacklisted_a(buf) && caller_is_anticheat(ret)) {
        log_printf("GetModuleFileNameA filter: blocked \"%s\" (caller=%p)",
                   buf, ret);
        if (size > 0) buf[0] = 0;
        SetLastError(ERROR_INVALID_HANDLE);
        return 0;
    }
    return n;
}

static DWORD WINAPI my_GetModuleFileNameW(HMODULE hmod, LPWSTR buf, DWORD size)
{
    void *ret = _ReturnAddress();
    DWORD n = o_GetModuleFileNameW(hmod, buf, size);
    if (n > 0 && is_blacklisted_w(buf) && caller_is_anticheat(ret)) {
        log_printf("GetModuleFileNameW filter: blocked \"%ls\" (caller=%p)",
                   buf, ret);
        if (size > 0) buf[0] = 0;
        SetLastError(ERROR_INVALID_HANDLE);
        return 0;
    }
    return n;
}

static BOOL WINAPI my_EnumProcessModules(HANDLE hp, HMODULE *modules,
                                         DWORD cb, LPDWORD needed)
{
    void *ret = _ReturnAddress();
    if (!o_EnumProcessModules(hp, modules, cb, needed)) return FALSE;
    if (!caller_is_anticheat(ret)) return TRUE;

    DWORD count = cb / sizeof(HMODULE);
    DWORD count_in_buf = (*needed / sizeof(HMODULE));
    if (count_in_buf > count) count_in_buf = count;

    DWORD write = 0;
    for (DWORD i = 0; i < count_in_buf; i++) {
        wchar_t name[MAX_PATH] = {0};
        if (o_GetModuleFileNameW(modules[i], name, MAX_PATH) > 0) {
            if (is_blacklisted_w(name)) {
                log_printf("EnumProcessModules filter: removed \"%ls\" (caller=%p)",
                           name, ret);
                continue;
            }
        }
        modules[write++] = modules[i];
    }
    *needed = write * sizeof(HMODULE);
    return TRUE;
}

/* ─── Install all hooks ─────────────────────────────────────────────── */

#define HOOK(modname, fname) do { \
    HMODULE m = GetModuleHandleA(modname); \
    if (!m) { log_printf("install: GetModuleHandle(\"" modname "\") failed"); break; } \
    void *target = (void *)GetProcAddress(m, #fname); \
    if (!target) { log_printf("install: missing " #fname); break; } \
    if (install_jmp_hook(target, (void *)&my_##fname, (void **)&o_##fname)) \
        log_printf("install: hook " #fname " ok"); \
    else \
        log_printf("install: hook " #fname " FAILED"); \
} while (0)

void install_api_hooks(void)
{
    HOOK("kernel32.dll", Module32FirstW);
    HOOK("kernel32.dll", Module32NextW);
    HOOK("kernel32.dll", Process32FirstW);
    HOOK("kernel32.dll", Process32NextW);
    HOOK("kernel32.dll", GetModuleHandleA);
    HOOK("kernel32.dll", GetModuleHandleW);
    HOOK("kernel32.dll", GetModuleFileNameA);
    HOOK("kernel32.dll", GetModuleFileNameW);

    /* K32EnumProcessModules lives in kernel32 on Win7+, psapi.dll on older. */
    {
        HMODULE k = GetModuleHandleA("kernel32.dll");
        void *target = (void *)GetProcAddress(k, "K32EnumProcessModules");
        if (!target) {
            HMODULE p = LoadLibraryA("psapi.dll");
            target = (void *)GetProcAddress(p, "EnumProcessModules");
        }
        if (target && install_jmp_hook(target, (void *)&my_EnumProcessModules,
                                       (void **)&o_EnumProcessModules))
            log_printf("install: hook EnumProcessModules ok");
        else
            log_printf("install: hook EnumProcessModules FAILED");
    }
}
