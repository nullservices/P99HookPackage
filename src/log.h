#ifndef LOG_H
#define LOG_H

#include <windows.h>

void log_open(void);
void log_printf(const char *fmt, ...);
void log_close(void);

#endif
