/*===========================================================================
  exnls_duration.c -- Windows Vista's GetDurationFormat and
                      GetDurationFormatEx.

  A duration -- a count of 100-nanosecond ticks, or a SYSTEMTIME read as
  days, hours, minutes, seconds and milliseconds -- written with a picture
  ("h:mm:ss", "d' days 'hh:mm", "ss.fff") or the locale's own
  (LOCALE_SDURATION). Windows 2000 has neither function. This is the port
  of Windows Vista SP2's code (kernel32 6.0.6002.18005, read with
  Microsoft's symbols):

    GetDurationFormat (77EA1D58) / GetDurationFormatEx (77EA1DD9)
        the locale (by LCID or by name) must be one this machine serves,
        the buffer size not negative, a buffer given for a non-zero size,
        and the duration given once -- a SYSTEMTIME or a tick count, not
        both (ERROR_INVALID_PARAMETER); no flag but LOCALE_USE_CP_ACP
        (ERROR_INVALID_FLAGS);
    GetDurationFormatWorker (77EA1C85)
        a SYSTEMTIME is ((wDay * 24 + wHour) * 60 + wMinute) * 60 + wSecond
        seconds and wMilliseconds milliseconds; no picture: the locale's
        LOCALE_SDURATION (Vista's data, exnls_vista_locales.c);
    ParseDuration (77EA1916)
        a first pass notes which units the picture holds -- f, s, m, h or
        H, d (a 'd' ends the pass: every smaller unit is then bounded) --
        skipping quoted text; the second writes the picture: quoted text
        as it is ('' a quote), a run of a unit letter as that unit's value
        with at least as many digits as the run is long, any other
        character as it is. A unit counts whole units of its size, kept
        below the next unit's size only when a larger unit is in the
        picture (hours below 24 with days, minutes and seconds below 60
        with hours or minutes above them, the fraction below one second
        with seconds or more); "f" is the fraction of a second, its run
        the number of decimals (at most 9: the 7 of a tick, then zeros);
    NlsPadInt64ToUnicodeStr (77EA16D8)
        a value in decimal, zeros before it up to the run's length (at most
        64), a fraction cut or padded after its 7 digits.

  Two deviations, both where Vista's code writes past a buffer:
    * a picture that ends with literal text exactly filling the caller's
      buffer: Vista then writes the terminating NUL one character past the
      buffer and returns one more than the buffer's size; here the
      terminating NUL must fit, like every other character
      (ERROR_INSUFFICIENT_BUFFER);
    * a unit run of 44 to 64 letters: Vista formats the number into a
      64-character stack buffer at an offset of the run's length, which a
      run that long overflows (its stack cookie then ends the process);
      here the number is formatted in full.
  A picture whose quoted text is not closed ends at its NUL (Vista's first
  pass reads one character past it).
===========================================================================*/
#include "exnls_private.h"

/* Flags: LOCALE_USE_CP_ACP alone is accepted (GetDurationFormatEx 77EA1E0C). */
#define DURATION_ACCEPTED_FLAGS      EXNLS_LOCALE_USE_CP_ACP

/* Durations count 100-nanosecond ticks. */
#define TICKS_PER_MILLISECOND        10000ULL
#define TICKS_PER_SECOND             10000000ULL
#define TICKS_PER_MINUTE             600000000ULL
#define TICKS_PER_HOUR               36000000000ULL
#define TICKS_PER_DAY                864000000000ULL
#define HOURS_PER_DAY                24ULL
#define MINUTES_PER_HOUR             60ULL
#define SECONDS_PER_MINUTE           60ULL
#define FRACTION_DIGITS              7          /* a tick is 10^-7 seconds              */
#define LONGEST_FRACTION_RUN         9          /* "fffffffff": nanoseconds             */
#define LONGEST_RUN                  64         /* NlsPadInt64ToUnicodeStr's limit      */
#define LONGEST_DECIMAL              20         /* digits of the largest ULONGLONG      */

/* The units ParseDuration's first pass notes; their numeric order is the
   units' order, which the second pass compares ("a larger unit is in the
   picture"). */
#define UNIT_FRACTION                0x01
#define UNIT_SECONDS                 0x02
#define UNIT_MINUTES                 0x04
#define UNIT_HOURS                   0x08
#define UNIT_DAYS                    0x10

#define QUOTE                        0x0027     /* '  */
#define LETTER_DAYS                  0x0064     /* d  */
#define LETTER_FRACTION              0x0066     /* f  */
#define LETTER_HOURS                 0x0068     /* h  */
#define LETTER_HOURS_CAPITAL         0x0048     /* H  */
#define LETTER_MINUTES               0x006D     /* m  */
#define LETTER_SECONDS               0x0073     /* s  */

#define ERROR_INSUFFICIENT_BUFFER_CODE 122UL

/* SYSTEMTIME, as GetDurationFormat reads it. */
typedef struct _DURATION_SYSTEMTIME {
    WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds;
} DURATION_SYSTEMTIME;

/* 64-bit unsigned division by shifting and subtracting: the freestanding
   build links no C runtime (no __aulldiv). The divisors here are below
   2^40, so the running remainder never overflows. */
static ULONGLONG DivideTicks(ULONGLONG dividend, ULONGLONG divisor, ULONGLONG *remainder)
{
    ULONGLONG quotient = 0, rest = 0;
    int step;
    for (step = 0; step < 64; step++) {
        rest = (rest << 1) | (dividend >> 63);
        dividend <<= 1;
        quotient <<= 1;
        if (rest >= divisor) {
            rest -= divisor;
            quotient |= 1;
        }
    }
    if (remainder != NULL) *remainder = rest;
    return quotient;
}

/* NlsPadInt64ToUnicodeStr (77EA16D8): `value` in decimal, at least `run`
   digits (zeros before it); a fraction has its 7 digits cut to `run`, or
   zeros after them up to `run`. Written to `out` with a NUL after it when
   `out` is given (`room` counts both); the digits' count, or -1 with the
   error set. */
static int WriteUnit(ULONGLONG value, DWORD run, BOOL fraction, WCHAR *out, int room)
{
    WCHAR digits[LONGEST_RUN + LONGEST_DECIMAL + LONGEST_FRACTION_RUN + 1];
    WCHAR reversed[LONGEST_DECIMAL];
    DWORD minimum = fraction ? FRACTION_DIGITS : run;
    int length = 0, reversedLength = 0, written, i;

    if (run > LONGEST_RUN) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return -1;
    }
    /* _ui64tow, base 10. */
    do {
        ULONGLONG digit;
        value = DivideTicks(value, 10, &digit);
        reversed[reversedLength++] = (WCHAR)('0' + (int)digit);
    } while (value != 0);
    /* Zeros before the number, up to its minimum width. */
    for (i = reversedLength; (DWORD)i < minimum; i++) digits[length++] = '0';
    while (reversedLength > 0) digits[length++] = reversed[--reversedLength];
    if (fraction) {
        if (run < FRACTION_DIGITS) {
            length = length + (int)run - FRACTION_DIGITS;          /* the first decimals only */
        } else {
            for (i = FRACTION_DIGITS; (DWORD)i < run; i++) digits[length++] = '0';
        }
    }
    /* Copied out, the NUL after it included in the room needed. */
    for (written = 0; written < length; written++) {
        if (out != NULL) {
            if (room <= 0) { SetLastError(ERROR_INSUFFICIENT_BUFFER_CODE); return -1; }
            *out++ = digits[written];
            room--;
        }
    }
    if (out != NULL) {
        if (room <= 0) { SetLastError(ERROR_INSUFFICIENT_BUFFER_CODE); return -1; }
        *out = 0;
    }
    return written;
}

/* ParseDuration's first pass: the units the picture holds. */
static DWORD UnitsInPicture(LPCWSTR picture)
{
    DWORD units = 0;
    for (; *picture != 0; picture++) {
        switch (*picture) {
        case LETTER_DAYS:          return units | UNIT_DAYS;      /* every smaller unit is bounded */
        case LETTER_FRACTION:      units |= UNIT_FRACTION; break;
        case LETTER_SECONDS:       units |= UNIT_SECONDS;  break;
        case LETTER_MINUTES:       units |= UNIT_MINUTES;  break;
        case LETTER_HOURS:
        case LETTER_HOURS_CAPITAL: units |= UNIT_HOURS;    break;
        case QUOTE:
            /* Quoted text holds no unit; an unclosed quote ends the picture. */
            do picture++; while (*picture != 0 && *picture != QUOTE);
            if (*picture == 0) return units;
            break;
        default:
            break;
        }
    }
    return units;
}

/* One character into the result (ParseDuration's literal path). */
static BOOL WriteCharacter(WCHAR character, WCHAR **out, int *written, int size)
{
    if (*out != NULL) {
        if (*written >= size) { SetLastError(ERROR_INSUFFICIENT_BUFFER_CODE); return FALSE; }
        *(*out)++ = character;
    }
    (*written)++;
    return TRUE;
}

/* ParseDuration (77EA1916): the characters written, the NUL included (with
   no buffer: needed), or 0 with the error set. */
static int FormatDuration(ULONGLONG ticks, LPCWSTR picture, LPWSTR buffer, int size)
{
    WCHAR *out = size != 0 ? buffer : NULL;
    DWORD units = UnitsInPicture(picture);
    int written = 0;

    while (*picture != 0) {
        WCHAR letter = *picture;
        ULONGLONG unitTicks, bound, value;
        DWORD run;
        int digits;

        switch (letter) {
        case QUOTE:
            /* Quoted text as it is; '' is a quote; an unclosed quote runs to the NUL. */
            for (picture++; *picture != 0; picture++) {
                if (*picture == QUOTE) {
                    if (picture[1] != QUOTE) break;
                    picture++;
                }
                if (!WriteCharacter(*picture, &out, &written, size)) return 0;
            }
            if (*picture == QUOTE) picture++;
            continue;
        case LETTER_DAYS:
            unitTicks = TICKS_PER_DAY;
            bound = 0;
            break;
        case LETTER_HOURS:
        case LETTER_HOURS_CAPITAL:
            unitTicks = TICKS_PER_HOUR;
            bound = units >= UNIT_DAYS ? HOURS_PER_DAY : 0;
            break;
        case LETTER_MINUTES:
            unitTicks = TICKS_PER_MINUTE;
            bound = units >= UNIT_HOURS ? MINUTES_PER_HOUR : 0;
            break;
        case LETTER_SECONDS:
            unitTicks = TICKS_PER_SECOND;
            bound = units >= UNIT_MINUTES ? SECONDS_PER_MINUTE : 0;
            break;
        case LETTER_FRACTION:
            unitTicks = 1;
            bound = units >= UNIT_SECONDS ? TICKS_PER_SECOND : 0;
            break;
        default:
            if (!WriteCharacter(letter, &out, &written, size)) return 0;
            picture++;
            continue;
        }
        /* The run of the letter ('h' and 'H' are one letter). */
        if (letter == LETTER_HOURS_CAPITAL) letter = LETTER_HOURS;
        for (run = 0; *picture == letter || (letter == LETTER_HOURS && *picture == LETTER_HOURS_CAPITAL); run++)
            picture++;
        value = DivideTicks(ticks, unitTicks, NULL);
        if (bound != 0) DivideTicks(value, bound, &value);
        if (letter == LETTER_FRACTION && run > LONGEST_FRACTION_RUN) run = LONGEST_FRACTION_RUN;
        digits = WriteUnit(value, run, letter == LETTER_FRACTION, out, out != NULL ? size - written : 0);
        if (digits < 0) return 0;
        written += digits;
        if (out != NULL) out += digits;
    }
    /* The terminating NUL must fit (see the file header). */
    if (out != NULL) {
        if (written >= size) { SetLastError(ERROR_INSUFFICIENT_BUFFER_CODE); return 0; }
        *out = 0;
    }
    return written + 1;
}

/* GetDurationFormatWorker (77EA1C85) after Vista's checks (CheckDuration). */
static int DurationWorker(const EXNLS_VISTA_LOCALE *entry, const DURATION_SYSTEMTIME *time, ULONGLONG ticks,
                          LPCWSTR picture, LPWSTR buffer, int size)
{
    if (time != NULL) {
        ticks = ((((ULONGLONG)time->wDay * HOURS_PER_DAY + time->wHour) * MINUTES_PER_HOUR + time->wMinute) *
                 SECONDS_PER_MINUTE + time->wSecond) * TICKS_PER_SECOND +
                (ULONGLONG)time->wMilliseconds * TICKS_PER_MILLISECOND;
    }
    if (picture == NULL)
        picture = ExNlsVistaString(g_exNlsVistaRecords[entry->record].text[EXNLS_VISTA_DURATION]);
    return FormatDuration(ticks, picture, buffer, size);
}

/* The checks both forms make (77EA1D6B .. 77EA1D99), in Vista's order. */
static BOOL CheckDuration(const EXNLS_VISTA_LOCALE *entry, DWORD flags, const void *time, ULONGLONG ticks,
                          LPWSTR buffer, int size)
{
    if (entry == NULL || size < 0 || (buffer == NULL && size != 0) || (time != NULL && ticks != 0)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (flags & ~DURATION_ACCEPTED_FLAGS) {
        SetLastError(EXNLS_ERROR_INVALID_FLAGS);
        return FALSE;
    }
    return TRUE;
}

int WINAPI ExNlsGetDurationFormat(LCID locale, DWORD flags, const void *time, ULONGLONG ticks, LPCWSTR picture,
                                  LPWSTR buffer, int size)
{
    LCID resolved = ExNlsResolveLocale(locale);
    const EXNLS_VISTA_LOCALE *entry = resolved != 0 ? ExNlsVistaLocaleByLcid(resolved) : NULL;
    if (!CheckDuration(entry, flags, time, ticks, buffer, size)) return 0;
    return DurationWorker(entry, (const DURATION_SYSTEMTIME *)time, ticks, picture, buffer, size);
}

int WINAPI ExNlsGetDurationFormatEx(LPCWSTR localeName, DWORD flags, const void *time, ULONGLONG ticks,
                                    LPCWSTR picture, LPWSTR buffer, int size)
{
    LCID locale = ExNlsLocaleFromName(localeName);
    const EXNLS_VISTA_LOCALE *entry = locale != 0 ? ExNlsVistaLocaleByLcid(locale) : NULL;
    if (!CheckDuration(entry, flags, time, ticks, buffer, size)) return 0;
    return DurationWorker(entry, (const DURATION_SYSTEMTIME *)time, ticks, picture, buffer, size);
}
