/*
 * inline_hook.c — robust x86 inline-hook for Windows hot-patchable APIs.
 *
 * Improvements over the naive version:
 *
 *   1. Follows 5-byte JMP forwarder stubs (E9 rel32) to the real
 *      implementation. On Windows 10/11, kernel32.dll often forwards
 *      to kernelbase.dll via these stubs; patching the stub with our
 *      own JMP overwrites the forwarder rel32 with our rel32, and the
 *      trampoline ends up containing a relative jump computed against
 *      the original stub address — which goes nowhere useful when
 *      executed from the trampoline.
 *
 *   2. Verifies the prologue is one of:
 *        - 8B FF 55 8B EC          mov edi,edi; push ebp; mov ebp,esp
 *        - other recognized 5-byte sequences
 *      If we don't recognize it, we refuse to patch (logged as fail).
 *
 *   3. Logs the original prologue bytes so we can audit what was hooked.
 */
#include "inline_hook.h"
#include "log.h"
#include <string.h>
#include <stdint.h>

/* Standard hot-patch prologue on Windows kernel APIs (mov edi,edi; push ebp;
 * mov ebp,esp).  This is the safe target for 5-byte inline hooks. */
static const BYTE PROLOGUE_HOTPATCH[5] = { 0x8B, 0xFF, 0x55, 0x8B, 0xEC };

/* Alternate prologue seen on some functions: push ebp; mov ebp,esp; push esi
 * (5 bytes total: 55 8B EC 56 ??) — also safe if we copy these 5 bytes. */
static int prologue_is_safe(const BYTE *p)
{
    /* mov edi,edi; push ebp; mov ebp,esp — the canonical case */
    if (p[0] == 0x8B && p[1] == 0xFF &&
        p[2] == 0x55 && p[3] == 0x8B && p[4] == 0xEC) return 1;

    /* push ebp; mov ebp,esp; push ebx — common in 5-byte-prologue functions */
    if (p[0] == 0x55 && p[1] == 0x8B && p[2] == 0xEC && p[3] == 0x53) return 1;

    /* push ebp; mov ebp,esp; sub esp,imm8 — also common */
    if (p[0] == 0x55 && p[1] == 0x8B && p[2] == 0xEC && p[3] == 0x83 &&
        p[4] == 0xEC) return 1;

    /* push ebp; mov ebp,esp; push esi */
    if (p[0] == 0x55 && p[1] == 0x8B && p[2] == 0xEC && p[3] == 0x56) return 1;

    /* push ebp; mov ebp,esp; push edi */
    if (p[0] == 0x55 && p[1] == 0x8B && p[2] == 0xEC && p[3] == 0x57) return 1;

    return 0;
}

/* If target points to a JMP forwarder, follow it. Handles two stub shapes:
 *
 *   E9 XX XX XX XX                  — 5-byte relative JMP (rel32)
 *   FF 25 XX XX XX XX               — 6-byte indirect JMP through *(DWORD*)
 *
 * The second form is common when kernel32 forwards to another DLL (e.g.
 * kernelbase.dll). Returns the final non-stub address. */
static BYTE *resolve_jmp_stubs(BYTE *target, int max_follow)
{
    while (max_follow-- > 0) {
        if (target[0] == 0xE9) {
            DWORD rel;
            memcpy(&rel, target + 1, 4);
            BYTE *next = target + 5 + (DWORD_PTR)(int32_t)rel;
            log_printf("hook: following E9 stub at %p -> %p", target, next);
            target = next;
            continue;
        }
        if (target[0] == 0xFF && target[1] == 0x25) {
            DWORD ptr_addr;
            memcpy(&ptr_addr, target + 2, 4);
            /* In 32-bit, the operand is an absolute address whose contents
             * are the destination. */
            BYTE *next = *(BYTE **)((DWORD_PTR)ptr_addr);
            log_printf("hook: following FF25 stub at %p (via *%p) -> %p",
                       target, (void *)(DWORD_PTR)ptr_addr, next);
            if (!next) break;  /* unbound import — bail out */
            target = next;
            continue;
        }
        break;
    }
    return target;
}

BOOL install_jmp_hook(void *target, void *hook_fn, void **trampoline_out)
{
    BYTE *t = (BYTE *)target;

    /* Step 1: follow stub forwarders. */
    t = resolve_jmp_stubs(t, 3);

    /* Step 2: log + verify prologue. */
    log_printf("hook: target %p prologue = %02x %02x %02x %02x %02x %02x %02x %02x",
               t, t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7]);

    if (!prologue_is_safe(t)) {
        log_printf("hook: REFUSING %p — unrecognized prologue", t);
        *trampoline_out = NULL;
        return FALSE;
    }

    /* Step 3: allocate trampoline. */
    BYTE *tramp = (BYTE *)VirtualAlloc(
        NULL, 16, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!tramp) {
        log_printf("hook: VirtualAlloc failed for trampoline");
        return FALSE;
    }

    /* Step 4: copy 5 bytes of safe prologue to trampoline, then JMP back. */
    memcpy(tramp, t, 5);
    tramp[5] = 0xE9;
    DWORD rel_back = (DWORD)(t + 5 - (tramp + 10));
    memcpy(tramp + 6, &rel_back, 4);

    /* Step 5: make target writable. */
    DWORD old_prot = 0;
    if (!VirtualProtect(t, 5, PAGE_EXECUTE_READWRITE, &old_prot)) {
        log_printf("hook: VirtualProtect(target) failed");
        VirtualFree(tramp, 0, MEM_RELEASE);
        return FALSE;
    }

    /* Step 6: install JMP at target. */
    t[0] = 0xE9;
    DWORD rel_to_hook = (DWORD)((BYTE *)hook_fn - (t + 5));
    memcpy(t + 1, &rel_to_hook, 4);

    /* Step 7: restore protection + flush ICache. */
    DWORD junk;
    VirtualProtect(t, 5, old_prot, &junk);
    FlushInstructionCache(GetCurrentProcess(), t, 5);
    FlushInstructionCache(GetCurrentProcess(), tramp, 16);

    *trampoline_out = tramp;
    log_printf("hook: installed target=%p -> hook=%p, trampoline=%p", t, hook_fn, tramp);
    return TRUE;
}
