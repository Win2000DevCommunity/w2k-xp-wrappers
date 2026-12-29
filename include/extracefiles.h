/*===========================================================================
  extracefiles.h -- event trace sessions that go on in a new file when one is full
                    (Windows XP's EVENT_TRACE_FILE_MODE_NEWFILE), on Windows 2000.

  Windows XP's kernel gives such a session the next file itself. Windows 2000's can go on
  with another file when it is told to (UpdateTrace), and does not limit the size of this
  kind. So:
      StartTrace (modules/exadvapi/exadvapi_tracestart.c) begins the session with its first
          file and notes what the files are called;
      ExWrapper's service (modules/exsvchost/exsvchost_tracefiles.c) looks after the noted
          sessions and tells them their next files.
  Each session has a value of its name in one key. Like the sessions, the key does not
  outlive the system's run (REG_OPTION_VOLATILE).
===========================================================================*/
#ifndef EXTRACEFILES_H
#define EXTRACEFILES_H

#include "excore.h"

#define EXTF_SESSIONS_KEY               L"SOFTWARE\\ExWrapper\\TraceFiles"
#define EXTF_NAME_CHARACTERS            1024        /* the most Windows 2000's kernel takes, with the NUL */

/* A session's value, REG_BINARY: as long as its pattern is, with the NUL. */
typedef struct {
    DWORD Number;                                   /* the file it writes now */
    WCHAR Pattern[EXTF_NAME_CHARACTERS];            /* "C:\Logs\trace%d.etl" */
} EXTF_SESSION;
#define EXTF_SESSION_BYTES(patternCharacters)       (sizeof(DWORD) + ((patternCharacters) + 1) * sizeof(WCHAR))

/* The name of file `number`: its number stands in place of the pattern's %d, %i, %u, %x or
   %X, which may have a width ("%5d", "%05d"); "%%" is a percent sign. (Windows XP hands the
   pattern to swprintf.) FALSE when it has no such place or more than one, or asks for
   anything else, or there is no room. */
static __inline BOOL ExTraceFileName(LPCWSTR pattern, DWORD number, WCHAR *name, DWORD room)
{
    DWORD length = 0, places = 0;
    for (; *pattern != 0; pattern++) {
        WCHAR digits[10], filler = ' ', kind;
        DWORD width = 0, count = 0, base, left = number;
        if (*pattern != '%' || pattern[1] == '%') {
            if (*pattern == '%') pattern++;
            if (length + 1 >= room) return FALSE;
            name[length++] = *pattern;
            continue;
        }
        pattern++;
        if (*pattern == '0') filler = '0';
        for (; *pattern >= '0' && *pattern <= '9'; pattern++) {
            width = width * 10 + (DWORD)(*pattern - '0');
            if (width >= room) return FALSE;
        }
        kind = *pattern;
        if (kind != 'd' && kind != 'i' && kind != 'u' && kind != 'x' && kind != 'X') return FALSE;
        base = kind == 'x' || kind == 'X' ? 16 : 10;
        do {
            DWORD digit = left % base;
            digits[count++] = (WCHAR)(digit < 10 ? '0' + digit : (kind == 'x' ? 'a' : 'A') + digit - 10);
            left /= base;
        } while (left != 0);
        if (length + (width > count ? width : count) >= room) return FALSE;
        for (; width > count; width--) name[length++] = filler;
        while (count != 0) name[length++] = digits[--count];
        places++;
    }
    name[length] = 0;
    return places == 1;
}

#endif /* EXTRACEFILES_H */
