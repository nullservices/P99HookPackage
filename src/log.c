/*
 * log.c — minimal file-based logger.
 *
 * Writes to %TEMP%\dsetup_hook.log. No CRT dependency beyond stdio that
 * already comes with kernel32 (we use WriteFile/CreateFileA directly to
 * avoid any allocator interaction that hooked APIs could see).
 */
#include "log.h"
#include <stdio.h>
#include <stdarg.h>

static HANDLE g_log_file = INVALID_HANDLE_VALUE;
static DWORD  g_start_tick = 0;

void log_open(void)
{
    char path[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("TEMP", path, sizeof(path));
    if (n == 0 || n >= sizeof(path) - 32) {
        /* fall back to C:\ */
        strcpy_s(path, sizeof(path), "C:\\");
    }
    strcat_s(path, sizeof(path), "\\dsetup_hook.log");

    g_log_file = CreateFileA(
        path,
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);

    g_start_tick = GetTickCount();

    if (g_log_file != INVALID_HANDLE_VALUE) {
        /* Header */
        SYSTEMTIME st;
        GetLocalTime(&st);
        char hdr[200];
        int hlen = sprintf_s(hdr, sizeof(hdr),
            "\r\n===== dsetup_hook started %04d-%02d-%02d %02d:%02d:%02d "
            "PID=%lu =====\r\n",
            st.wYear, st.wMonth, st.wDay,
            st.wHour, st.wMinute, st.wSecond,
            GetCurrentProcessId());
        DWORD written;
        WriteFile(g_log_file, hdr, hlen, &written, NULL);
    }
}

void log_printf(const char *fmt, ...)
{
    if (g_log_file == INVALID_HANDLE_VALUE) return;

    char buf[1024];
    DWORD elapsed = GetTickCount() - g_start_tick;
    int prefix = sprintf_s(buf, sizeof(buf), "[+%lu.%03lus] ",
                           elapsed / 1000, elapsed % 1000);

    va_list ap;
    va_start(ap, fmt);
    int body = vsprintf_s(buf + prefix, sizeof(buf) - prefix, fmt, ap);
    va_end(ap);

    int total = prefix + body;
    if (total < 0 || total >= (int)sizeof(buf) - 2) return;

    /* append CRLF */
    buf[total++] = '\r';
    buf[total++] = '\n';

    DWORD written;
    WriteFile(g_log_file, buf, total, &written, NULL);
    FlushFileBuffers(g_log_file);
}

void log_close(void)
{
    if (g_log_file != INVALID_HANDLE_VALUE) {
        CloseHandle(g_log_file);
        g_log_file = INVALID_HANDLE_VALUE;
    }
}
