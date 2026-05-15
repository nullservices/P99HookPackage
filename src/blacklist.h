/*
 * blacklist.h — substring patterns for MQ2 / cheat tool detection
 *
 * Case-insensitive substring match. Each entry, if found inside a module
 * name or process name, causes that module/process to be hidden from
 * enumeration calls.
 *
 * Do NOT add "dsetup", "eqgame", or Microsoft DLL names — that would
 * break the game.
 */
#ifndef BLACKLIST_H
#define BLACKLIST_H

static const char *const BLACKLIST_PATTERNS[] = {
    /* Core MacroQuest / MQ2 / MQNext */
    "macroquest",
    "mq2",
    "mqnext",
    "mq.exe",

    /* Common MQ2 plugin DLLs that don't include "mq2" in the name */
    "eqbcs",
    "eqbc",

    /* InnerSpace + IsxEQ */
    "innerspace",
    "isxeq",
    "lavishscript",

    /* Other known injection frameworks */
    "boxr",
    "redguides",

    /* Sentinel */
    NULL,
};

#endif
