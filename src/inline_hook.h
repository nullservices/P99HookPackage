/*
 * inline_hook.h — minimal x86 inline-hook for Windows hot-patchable APIs.
 *
 * Suitable ONLY for functions that start with the standard 5-byte
 * hot-patch prologue (`8b ff 55 8b ec`) — which is essentially every
 * documented kernel32 / psapi function on Windows 7+.
 */
#ifndef INLINE_HOOK_H
#define INLINE_HOOK_H

#include <windows.h>

/* Install a 5-byte JMP hook over `target`, redirecting to `hook_fn`.
 * `*trampoline_out` receives a pointer that calls the original code
 * (5 saved bytes + JMP back to target+5).
 *
 * Returns TRUE on success.
 *
 * Caveat: if `target` doesn't begin with a clean 5-byte boundary of
 * instructions, this will fail or corrupt. For known Win32 APIs this is
 * safe.
 */
BOOL install_jmp_hook(void *target, void *hook_fn, void **trampoline_out);

#endif
