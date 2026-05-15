/*
 * dsetup_hook.c — proxy DLL entry point.
 *
 *   eqgame.exe loads us as "dsetup.dll" (its DirectX setup import target).
 *   On DLL_PROCESS_ATTACH we:
 *     1. Open the debug log
 *     2. Install API hooks (filter MQ2 modules/processes)
 *     3. LoadLibrary the renamed P99 anti-cheat ("dsetup_p99.dll") which
 *        installs its own send-hook and starts producing valid heartbeats
 *        based on a now-clean module/process view.
 *
 *   The single export Extern11 (ordinal 11) forwards to the real Microsoft
 *   dsetup.dll in System32 so eqgame's ordinal-11 call returns a sane
 *   DirectX version.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string.h>

#include "log.h"

void install_api_hooks(void);                  /* api_hooks.c */
void api_hooks_register_p99(HMODULE m);        /* api_hooks.c */
void install_spoof_hooks(void);                /* spoof_hooks.c */

/* ─── State ──────────────────────────────────────────────────────────── */
static HMODULE g_p99_dsetup        = NULL;
static HMODULE g_real_ms_dsetup    = NULL;
typedef BOOL (WINAPI *PFN_DirectXSetupGetVersion)(DWORD *, DWORD *);
static PFN_DirectXSetupGetVersion g_real_GetVersion = NULL;

/* ─── Load real Microsoft dsetup (for Extern11 forwarder) ───────────── */
static void load_real_ms_dsetup(void)
{
    if (g_real_ms_dsetup) return;
    char path[MAX_PATH];
    UINT n = GetSystemDirectoryA(path, sizeof(path));
    if (n == 0 || n >= sizeof(path) - 16) return;
    strcat_s(path, sizeof(path), "\\dsetup.dll");
    g_real_ms_dsetup = LoadLibraryA(path);
    if (g_real_ms_dsetup) {
        g_real_GetVersion = (PFN_DirectXSetupGetVersion)
            GetProcAddress(g_real_ms_dsetup, "DirectXSetupGetVersion");
        log_printf("real MS dsetup.dll loaded: %p, GetVersion=%p",
                   g_real_ms_dsetup, g_real_GetVersion);
    } else {
        log_printf("WARN: real MS dsetup.dll failed to load");
    }
}

/* ─── Load P99's renamed anti-cheat ─────────────────────────────────── */
static void load_p99_dsetup(void)
{
    if (g_p99_dsetup) return;

    /* Load from the EQ install directory (where our DLL also lives).
     * GetModuleFileName on our own HMODULE gives us our DLL's path; we
     * sit alongside dsetup_p99.dll. */
    char path[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, path, sizeof(path));
    if (n == 0) {
        log_printf("WARN: GetModuleFileName(NULL) failed");
        return;
    }
    /* Strip the exe filename, leaving the directory + trailing backslash. */
    char *last = strrchr(path, '\\');
    if (last) *(last + 1) = 0;
    strcat_s(path, sizeof(path), "dsetup_p99.dll");

    log_printf("attempting LoadLibrary(\"%s\")", path);
    g_p99_dsetup = LoadLibraryA(path);
    if (g_p99_dsetup) {
        log_printf("P99 dsetup_p99.dll loaded at %p", g_p99_dsetup);
        /* Tell the API hooks to only filter calls coming FROM this module. */
        api_hooks_register_p99(g_p99_dsetup);
    } else {
        DWORD err = GetLastError();
        log_printf("ERROR: dsetup_p99.dll failed to load (LastError=%lu)", err);
    }
}

/* ─── Exported: Extern11 (ordinal 11) ───────────────────────────────── */
/* eqgame.exe imports DSETUP.dll ordinal 11 = DirectXSetupGetVersion. */
__declspec(dllexport)
BOOL WINAPI Extern11(DWORD *version, DWORD *revision)
{
    load_real_ms_dsetup();
    if (g_real_GetVersion) {
        return g_real_GetVersion(version, revision);
    }
    /* Fallback: spoof DirectX 9.0c. */
    if (version)  *version  = 0x00090000;
    if (revision) *revision = 0x00000904;
    return TRUE;
}

/* ─── DllMain ────────────────────────────────────────────────────────── */
BOOL APIENTRY DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinst);

        log_open();
        log_printf("DllMain ATTACH (hinst=%p)", hinst);

        install_api_hooks();
        log_printf("API hooks installed");

        install_spoof_hooks();
        log_printf("Spoof hooks installed");

        load_real_ms_dsetup();
        log_printf("MS dsetup loaded");

        load_p99_dsetup();
        log_printf("P99 dsetup loaded");

        log_printf("DllMain ATTACH complete");
    } else if (reason == DLL_PROCESS_DETACH) {
        log_printf("DllMain DETACH");
        log_close();
    }
    return TRUE;
}
