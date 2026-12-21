/*===========================================================================
  exnls_ordinal.c -- Windows Vista's CompareStringOrdinal.

  CompareStringOrdinal compares two strings code unit by code unit -- no
  locale, no sorting weights -- optionally ignoring case the way the file
  system does (the operating system's upper-case table, not a language's).
  Programs use it for identifiers, file names and registry names; Vista's
  .NET-era and C++ code calls it wherever an "ordinal, case-insensitive"
  comparison is wanted. Windows 2000 has neither it nor the ntdll routine
  behind it. This is the port of Windows Vista SP2's code (read with
  Microsoft's symbols):

    kernel32 CompareStringOrdinal (6.0.6002.18005, 77E37C30)
        bIgnoreCase must be FALSE or TRUE, and neither string NULL
        (ERROR_INVALID_PARAMETER); a count of -1 is the string's length up
        to its NUL (StringCchLengthW, at most 0x7FFFFFFE characters), any
        other negative count is ERROR_INVALID_PARAMETER (IntToULong); then
        the comparison, its sign turned into CSTR_LESS_THAN (1),
        CSTR_EQUAL (2) or CSTR_GREATER_THAN (3).
    ntdll RtlCompareUnicodeStrings (6.0.6002.18005, 77F0BEF2)
        the code units of the shorter length compared in order; at the
        first pair that differs, ignoring case, both are upper-cased --
        'a'..'z' by subtracting 0x20, everything above 'z' through the
        upper-case table, everything below 'a' kept -- and compared again;
        the first difference decides (its value is the result), else the
        lengths do.

  The upper-case step is Windows 2000's own: ntdll's RtlUpcaseUnicodeChar
  (5.0.2195, 77F9DA38) applies exactly Vista's rule -- the same 'a'..'z'
  shortcut, the same three-level table lookup -- to the upper-case table of
  this machine's l_intl.nls, which every Windows 2000 language edition
  carries. So a comparison ignores case exactly as this machine's file
  system and registry do.
===========================================================================*/
#include "exnls_private.h"

#define CSTR_LESS_THAN                1
#define CSTR_EQUAL                    2
#define CSTR_GREATER_THAN             3

/* StringCchLengthW's limit as Vista passes it (STRSAFE_MAX_CCH - 1). */
#define ORDINAL_MAXIMUM_LENGTH        0x7FFFFFFEUL

/* The characters Vista upper-cases without the table. */
#define FIRST_SMALL_LETTER            0x0061      /* 'a' */
#define LAST_SMALL_LETTER             0x007A      /* 'z' */
#define SMALL_TO_CAPITAL              0x0020

/* The length of one string as CompareStringOrdinal takes it: -1 is "up to
   the NUL" (StringCchLengthW, 77E3A1CB: no NUL within the limit is an
   error), another negative count is an error (IntToULong, 77E3A13D). */
static BOOL OrdinalLength(LPCWSTR text, int count, DWORD *length)
{
    DWORD measured;
    if (count != -1) {
        if (count < 0) return FALSE;
        *length = (DWORD)count;
        return TRUE;
    }
    for (measured = 0; measured < ORDINAL_MAXIMUM_LENGTH; measured++) {
        if (text[measured] == 0) {
            *length = measured;
            return TRUE;
        }
    }
    return FALSE;
}

/* One code unit upper-cased as Vista's RtlCompareUnicodeStrings does it,
   with Windows 2000's own table (through ntdll's RtlUpcaseUnicodeChar,
   whose rule is the same; without it -- an ntdll that lacks the export,
   which Windows 2000's does not -- the 'a'..'z' rule alone). */
static WCHAR UpcaseUnit(const EXNLS_NTDLL_ROUTINES *ntdll, WCHAR unit)
{
    if (unit < FIRST_SMALL_LETTER) return unit;
    if (unit <= LAST_SMALL_LETTER) return (WCHAR)(unit - SMALL_TO_CAPITAL);
    return ntdll->RtlUpcaseUnicodeChar != NULL ? ntdll->RtlUpcaseUnicodeChar(unit) : unit;
}

/* RtlCompareUnicodeStrings (77F0BEF2): negative, zero or positive. */
static LONG CompareUnicodeStrings(LPCWSTR first, DWORD firstLength, LPCWSTR second, DWORD secondLength,
                                  BOOL ignoreCase)
{
    const EXNLS_NTDLL_ROUTINES *ntdll = ignoreCase ? ExNlsNtdllRoutines() : NULL;
    DWORD shorter = firstLength < secondLength ? firstLength : secondLength;
    DWORD index;

    for (index = 0; index < shorter; index++) {
        WCHAR firstUnit = first[index], secondUnit = second[index];
        if (firstUnit == secondUnit) continue;
        if (ignoreCase) {
            firstUnit = UpcaseUnit(ntdll, firstUnit);
            secondUnit = UpcaseUnit(ntdll, secondUnit);
            if (firstUnit == secondUnit) continue;
        }
        return (LONG)firstUnit - (LONG)secondUnit;
    }
    return (LONG)(firstLength - secondLength);
}

int WINAPI ExNlsCompareStringOrdinal(LPCWSTR first, int firstCount, LPCWSTR second, int secondCount,
                                     BOOL ignoreCase)
{
    DWORD firstLength, secondLength;
    LONG difference;

    /* Vista's checks, in Vista's order. */
    if ((ignoreCase != FALSE && ignoreCase != TRUE) || first == NULL || second == NULL ||
        !OrdinalLength(first, firstCount, &firstLength) || !OrdinalLength(second, secondCount, &secondLength)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    difference = CompareUnicodeStrings(first, firstLength, second, secondLength, ignoreCase);
    if (difference < 0) return CSTR_LESS_THAN;
    return difference > 0 ? CSTR_GREATER_THAN : CSTR_EQUAL;
}
