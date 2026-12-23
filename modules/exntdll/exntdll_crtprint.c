/*============================================================================
 * exntdll_crtprint.c -- the C runtime's _vsnwprintf (bounded wide formatted
 *                       output): one code for ntdll and the kernel, as on
 *                       Windows XP, whose ntdll and ntoskrnl both carry the
 *                       run-time library's own code for it.
 *
 * ExNtdll builds this file for the augmented ntdll; ExNtos.sys builds it too
 * (EXNTOS_KERNEL_BUILD) and publishes it as the kernel's _vsnwprintf
 * (modules/exntos/exntos_exports.c) -- the name Windows XP's kernel exports
 * and Windows 2000's does not (Kaspersky Anti-Virus's drivers format their
 * names and messages with it). Both format through the shared engine,
 * core/exformat.c (ExCore.dll in user mode; built into ExNtos.sys, without
 * floating point, in the kernel).
 *============================================================================*/
#ifdef EXNTOS_KERNEL_BUILD
#include "exntos.h"
typedef int           INT;
typedef int           BOOL;
typedef unsigned int  SIZE_T;
typedef UCHAR         BYTE;
#define WINAPI        __stdcall
/* core/exformat.c, built into the driver. */
INT WINAPI ExCoreFormatW(WCHAR *buffer, INT limit, const WCHAR *format, CHAR *args);
#else
#include "excore.h"
#endif

/*===========================================================================
  _vsnwprintf -- bounded wide formatted output (the ntdll CRT export).

  Formats through the shared engine with the C runtime's contract. XP's ntdll
  carries the CRT's own code: _vsnwprintf (ntdll.dll 5.1.2600.5512, 0x7c96fc31)
  builds a string stream over the buffer, runs the wide output engine on it and
  then writes the terminator as two zero BYTES. ExNtdll keeps that stream's
  arithmetic, which decides everything a caller can see (checked against XP's
  code, case by case, by test/host/exntdll_loaderlock_hosttest.py):
    * the room left is a byte count in an int: count * 2, wrapped to 32 bits;
    * each character takes 2 ("room -= 2; if (room >= 0) store it"): the first
      character that does not fit fails the output, and no character is tried
      after it. A negative room thus takes no character -- except 0x80000000
      (count 0x40000000 or 0xC0000000), which the first "less 2" wraps to
      0x7FFFFFFE: 0x40000000 characters fit then;
    * writing U+FFFF also fails the output, right after storing it: it is the
      wide end-of-file value (WEOF), the very value a failed store returns;
    * each byte of the terminator takes 1 ("room -= 1; if (room >= 0) store
      it"), whether the output failed or not;
    * the result is the output's length, or -1 when the output failed.
  So: a result shorter than the room is NUL-terminated; one exactly as long is
  written without the terminator, and its length returned; a longer one fills
  the room, unterminated, and -1 is returned.
  Two differences, neither visible in the string a caller gets: the engine
  renders the whole result into the room, so after a U+FFFF the characters
  beyond the terminator are the rest of the output where XP leaves the buffer
  untouched; and a NULL buffer only measures (the full length is returned),
  which is what XP's engine does too -- XP then writes the terminator through
  the NULL pointer when the room allows, and faults.
  Because the engine never writes past the room, the result is always safe
  regardless of the exact rendering of any argument.
===========================================================================*/
#define EXNT_WIDE_END_OF_FILE 0xFFFF
#define EXNT_SIGN_BIT         0x80000000u

/* How many characters a CRT string stream with roomInBytes takes. */
static INT CrtStreamCharactersThatFit(ULONG roomInBytes)
{
    if (!(roomInBytes & EXNT_SIGN_BIT))
        return (INT)(roomInBytes / sizeof(WCHAR));
    if (roomInBytes == EXNT_SIGN_BIT)
        return 0x40000000;                       /* "less 2" wraps it to 0x7FFFFFFE */
    return 0;                                    /* negative: nothing fits */
}

int __cdecl ExNtdll_vsnwprintf(WCHAR *buffer, SIZE_T count, const WCHAR *format, char *args)
{
    ULONG roomInBytes = (ULONG)(count * sizeof(WCHAR));    /* 32-bit wrap, as the CRT's int */
    INT   fit, full, written, position, terminatorByte;
    BOOL  failed;
    BYTE *terminator;

    if (buffer == NULL)
        return ExCoreFormatW(NULL, 0, format, args);        /* measure */

    fit = CrtStreamCharactersThatFit(roomInBytes);
    full = ExCoreFormatW(buffer, fit, format, args);
    written = full < fit ? full : fit;
    failed = FALSE;
    for (position = 0; position < written; position++) {
        if (buffer[position] == EXNT_WIDE_END_OF_FILE) {      /* stored, then taken for a failure */
            written = position + 1;
            failed = TRUE;
            break;
        }
    }
    roomInBytes -= (ULONG)written * sizeof(WCHAR);
    if (!failed && full > fit) {                             /* the first character that did not fit */
        roomInBytes -= sizeof(WCHAR);
        failed = TRUE;
    }

    terminator = (BYTE *)(buffer + written);
    for (terminatorByte = 0; terminatorByte < 2; terminatorByte++) {
        roomInBytes -= 1;
        if (!(roomInBytes & EXNT_SIGN_BIT))
            *terminator++ = 0;
    }
    return failed ? -1 : full;
}
