/*===========================================================================
  exnls_private.h -- shared declarations of ExNls.dll, Windows XP's invariant
                     locale for Windows 2000.

  ExNls is deliberately self-contained: it links nothing but kernel32.dll
  (and reaches two ntdll registry routines through GetProcAddress). The
  augmented kernel32 forwards its locale functions here, and user32.dll and
  gdi32.dll -- which csrss.exe loads during boot -- import those functions,
  so this module is loaded into csrss.exe, winlogon.exe and lsass.exe as well
  as every program. It must therefore never import advapi32, ExCore or any
  other module, never import (by name) a kernel32 function that kernel32
  forwards back here, and do no work in DllMain beyond looking up the
  genuine routines.
===========================================================================*/
#ifndef EXWRAPPER_EXNLS_PRIVATE_H
#define EXWRAPPER_EXNLS_PRIVATE_H

#include "excore.h"   /* the basic Win32 types only; nothing of ExCore.dll is linked */

/*---------------------------------------------------------------------------
  The Win32 locale types (winnls.h).
---------------------------------------------------------------------------*/
typedef DWORD LCID;
typedef DWORD LCTYPE;
typedef WORD *LPWORD;
typedef DWORD CALID;
typedef DWORD CALTYPE;

typedef struct _NUMBERFMTW {
    UINT   NumDigits;       /* digits after the decimal separator        */
    UINT   LeadingZero;     /* 1: "0.5", 0: ".5"                         */
    UINT   Grouping;        /* 3 = groups of three ("3;0")               */
    LPWSTR lpDecimalSep;
    LPWSTR lpThousandSep;
    UINT   NegativeOrder;   /* LOCALE_INEGNUMBER                         */
} NUMBERFMTW;

typedef struct _NUMBERFMTA {
    UINT   NumDigits;
    UINT   LeadingZero;
    UINT   Grouping;
    LPSTR  lpDecimalSep;
    LPSTR  lpThousandSep;
    UINT   NegativeOrder;
} NUMBERFMTA;

typedef struct _CURRENCYFMTW {
    UINT   NumDigits;
    UINT   LeadingZero;
    UINT   Grouping;
    LPWSTR lpDecimalSep;
    LPWSTR lpThousandSep;
    UINT   NegativeOrder;   /* LOCALE_INEGCURR                           */
    UINT   PositiveOrder;   /* LOCALE_ICURRENCY                          */
    LPWSTR lpCurrencySymbol;
} CURRENCYFMTW;

typedef struct _CURRENCYFMTA {
    UINT   NumDigits;
    UINT   LeadingZero;
    UINT   Grouping;
    LPSTR  lpDecimalSep;
    LPSTR  lpThousandSep;
    UINT   NegativeOrder;
    UINT   PositiveOrder;
    LPSTR  lpCurrencySymbol;
} CURRENCYFMTA;

typedef BOOL (CALLBACK *DATEFMT_ENUMPROCW)(LPWSTR format);
typedef BOOL (CALLBACK *DATEFMT_ENUMPROCA)(LPSTR format);
typedef BOOL (CALLBACK *DATEFMT_ENUMPROCEXW)(LPWSTR format, CALID calendar);
typedef BOOL (CALLBACK *DATEFMT_ENUMPROCEXA)(LPSTR format, CALID calendar);
typedef BOOL (CALLBACK *TIMEFMT_ENUMPROCW)(LPWSTR format);
typedef BOOL (CALLBACK *TIMEFMT_ENUMPROCA)(LPSTR format);
typedef BOOL (CALLBACK *CALINFO_ENUMPROCW)(LPWSTR info);
typedef BOOL (CALLBACK *CALINFO_ENUMPROCA)(LPSTR info);
typedef BOOL (CALLBACK *CALINFO_ENUMPROCEXW)(LPWSTR info, CALID calendar);
typedef BOOL (CALLBACK *CALINFO_ENUMPROCEXA)(LPSTR info, CALID calendar);

/*---------------------------------------------------------------------------
  Locales, flags and error codes.
---------------------------------------------------------------------------*/
/* LOCALE_INVARIANT: LANG_INVARIANT, SUBLANG_NEUTRAL, SORT_DEFAULT. Windows XP
   recognises exactly this value (kernel32 compares the LCID with 0x007F; any
   other spelling -- 0x047F, a sort ID -- is an invalid locale there too). */
#define EXNLS_LOCALE_INVARIANT        0x007FUL

/* English (United States): the locale whose sorting IS Windows' default sort
   table, with no language exceptions and no compressions. Windows XP's
   invariant locale sorts with that same default table, so every sorting,
   case-mapping and character-classification request for the invariant
   locale is answered through 0x0409 -- with Windows 2000's own default table.
   English (United States) belongs to the Western Europe and United States
   language group, which every Windows 2000 installation has and which cannot
   be removed, so 0x0409 is valid on every language edition. Its ANSI code
   page, 1252, is also the invariant locale's. */
#define EXNLS_LOCALE_DEFAULT_SORT     0x0409UL

/* The invariant locale's ANSI code page (LOCALE_IDEFAULTANSICODEPAGE). Code
   page 1252 belongs to the same always-present language group. */
#define EXNLS_INVARIANT_ANSI_CODE_PAGE 1252U

/* GetLocaleInfo / formatting flags. */
#define EXNLS_LOCALE_NOUSEROVERRIDE   0x80000000UL
#define EXNLS_LOCALE_USE_CP_ACP       0x40000000UL
#define EXNLS_LOCALE_RETURN_NUMBER    0x20000000UL
#define EXNLS_LOCALE_TYPE_FLAGS       (EXNLS_LOCALE_NOUSEROVERRIDE | EXNLS_LOCALE_USE_CP_ACP | \
                                       EXNLS_LOCALE_RETURN_NUMBER)
#define EXNLS_LOCALE_FONTSIGNATURE    0x00000058UL   /* binary: a LOCALESIGNATURE of 16 WCHARs */
#define EXNLS_FONTSIGNATURE_UNITS     16

/* IsValidLocale flags. */
#define EXNLS_LCID_INSTALLED          0x00000001UL
#define EXNLS_LCID_SUPPORTED          0x00000002UL

/* GetDateFormat flags. */
#define EXNLS_DATE_SHORTDATE          0x00000001UL
#define EXNLS_DATE_LONGDATE           0x00000002UL
#define EXNLS_DATE_USE_ALT_CALENDAR   0x00000004UL
#define EXNLS_DATE_YEARMONTH          0x00000008UL
#define EXNLS_DATE_LTRREADING         0x00000010UL
#define EXNLS_DATE_RTLREADING         0x00000020UL

/* GetTimeFormat flags. */
#define EXNLS_TIME_NOMINUTESORSECONDS 0x00000001UL
#define EXNLS_TIME_NOSECONDS          0x00000002UL
#define EXNLS_TIME_NOTIMEMARKER       0x00000004UL
#define EXNLS_TIME_FORCE24HOURFORMAT  0x00000008UL

/* Calendars and calendar types. */
#define EXNLS_CAL_GREGORIAN           1UL
#define EXNLS_ENUM_ALL_CALENDARS      0xFFFFFFFFUL
#define EXNLS_CAL_NOUSEROVERRIDE      0x80000000UL
#define EXNLS_CAL_USE_CP_ACP          0x40000000UL
#define EXNLS_CAL_RETURN_NUMBER       0x20000000UL
#define EXNLS_CAL_TYPE_FLAGS          (EXNLS_CAL_NOUSEROVERRIDE | EXNLS_CAL_USE_CP_ACP | EXNLS_CAL_RETURN_NUMBER)
#define EXNLS_CAL_ICALINTVALUE        0x01UL
#define EXNLS_CAL_IYEAROFFSETRANGE    0x03UL
#define EXNLS_CAL_SERASTRING          0x04UL
#define EXNLS_CAL_ITWODIGITYEARMAX    0x30UL
#define EXNLS_CAL_LAST_TYPE           0x30UL

/* Error codes (winerror.h) the locale functions report. */
#define EXNLS_ERROR_INVALID_FLAGS     1004UL
#define EXNLS_ERROR_NOT_ENOUGH_MEMORY 8UL
#define EXNLS_ERROR_PROC_NOT_FOUND    127UL

/*---------------------------------------------------------------------------
  kernel32 imports. Only routines kernel32 does NOT forward to ExNls are
  imported by name; the redirected ones are reached through ExNlsNative().
---------------------------------------------------------------------------*/
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) int     WINAPI MultiByteToWideChar(UINT, DWORD, LPCSTR, int, LPWSTR, int);
__declspec(dllimport) int     WINAPI WideCharToMultiByte(UINT, DWORD, LPCWSTR, int, LPSTR, int, LPCSTR, PBOOL);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID  WINAPI HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE, DWORD, LPVOID);
__declspec(dllimport) VOID    WINAPI GetLocalTime(LPSYSTEMTIME);
__declspec(dllimport) BOOL    WINAPI DisableThreadLibraryCalls(HMODULE);

/*---------------------------------------------------------------------------
  The genuine Windows 2000 routines behind the redirected kernel32 exports
  (exnls_native.c).

  The ORDER is a contract with tools/augment_sysrepl_office.py
  (KERNEL32_REDIRECTS): kernel32 keeps the original code of redirect N at the
  ordinal-only alias KERNEL32_FIRST_ALIAS + N. CopyFileExW and CopyFileExA
  (ExKernel) are redirects 0 and 1, so the locale functions start at alias
  1102. Never reorder; append only, in both places.
---------------------------------------------------------------------------*/
#define EXNLS_FIRST_ALIAS_ORDINAL 1102

typedef enum _EXNLS_NATIVE_ROUTINE {
    ExNlsNativeCompareStringW = 0,
    ExNlsNativeCompareStringA,
    ExNlsNativeLCMapStringW,
    ExNlsNativeLCMapStringA,
    ExNlsNativeGetLocaleInfoW,
    ExNlsNativeGetLocaleInfoA,
    ExNlsNativeIsValidLocale,
    ExNlsNativeGetStringTypeExA,
    ExNlsNativeGetStringTypeA,
    ExNlsNativeGetNumberFormatW,
    ExNlsNativeGetNumberFormatA,
    ExNlsNativeGetCurrencyFormatW,
    ExNlsNativeGetCurrencyFormatA,
    ExNlsNativeGetDateFormatW,
    ExNlsNativeGetDateFormatA,
    ExNlsNativeGetTimeFormatW,
    ExNlsNativeGetTimeFormatA,
    ExNlsNativeGetCalendarInfoW,
    ExNlsNativeGetCalendarInfoA,
    ExNlsNativeEnumDateFormatsW,
    ExNlsNativeEnumDateFormatsA,
    ExNlsNativeEnumDateFormatsExW,
    ExNlsNativeEnumDateFormatsExA,
    ExNlsNativeEnumTimeFormatsW,
    ExNlsNativeEnumTimeFormatsA,
    ExNlsNativeEnumCalendarInfoW,
    ExNlsNativeEnumCalendarInfoA,
    ExNlsNativeEnumCalendarInfoExW,
    ExNlsNativeEnumCalendarInfoExA,
    ExNlsNativeGetStringTypeExW,        /* appended: alias 1131 */
    ExNlsNativeRoutineCount
} EXNLS_NATIVE_ROUTINE;

/* Look every genuine routine up (DllMain does it; a call that arrives first
   does it itself). Idempotent and thread-safe. */
void ExNlsResolveNativeRoutines(void);

/* The genuine routine, or NULL (then SetLastError(ERROR_PROC_NOT_FOUND)
   has been called): kernel32 forwards the name here but has no alias. */
void *ExNlsNative(EXNLS_NATIVE_ROUTINE routine);

/* The two ntdll routines IsValidLocale(LCID_INSTALLED) reads the registry
   with, looked up alongside the kernel32 routines (NULL if absent). */
typedef struct _EXNLS_NTDLL_REGISTRY {
    NTSTATUS (WINAPI *NtOpenKey)(HANDLE *key, DWORD access, void *attributes);
    NTSTATUS (WINAPI *NtQueryValueKey)(HANDLE key, void *valueName, DWORD informationClass,
                                       void *information, ULONG length, ULONG *resultLength);
    NTSTATUS (WINAPI *NtClose)(HANDLE handle);
} EXNLS_NTDLL_REGISTRY;
const EXNLS_NTDLL_REGISTRY *ExNlsNtdllRegistry(void);

/*---------------------------------------------------------------------------
  Windows XP's invariant locale data (exnls_invariant_data.c).
---------------------------------------------------------------------------*/
typedef struct _EXNLS_ITEM {
    DWORD        type;      /* LCTYPE or CALTYPE                                    */
    const WCHAR *text;      /* the string GetLocaleInfoW / GetCalendarInfoW returns  */
    BOOL         isNumber;  /* LOCALE_RETURN_NUMBER / CAL_RETURN_NUMBER accepted     */
    DWORD        number;    /* ...and the number it returns                         */
} EXNLS_ITEM;

/* The locale item for an LCTYPE (flags already removed), or NULL when Windows
   XP knows no such type. LOCALE_FONTSIGNATURE is not in this table. */
const EXNLS_ITEM *ExNlsInvariantLocaleItem(DWORD localeType);

/* The invariant locale's LOCALE_FONTSIGNATURE, 16 WCHARs of binary data. */
extern const WCHAR g_exNlsInvariantFontSignature[EXNLS_FONTSIGNATURE_UNITS];

/* The Gregorian calendar item for a CALTYPE (flags removed), or NULL when
   Windows XP knows no such type. CAL_ITWODIGITYEARMAX has no entry: its
   value is the user's two-digit-year setting, which kernel32 keeps per
   calendar, and is read from the genuine routines. */
const EXNLS_ITEM *ExNlsInvariantCalendarItem(DWORD calendarType);

/* The invariant locale's formats. */
extern const WCHAR g_exNlsInvariantShortDate[];   /* LOCALE_SSHORTDATE  */
extern const WCHAR g_exNlsInvariantLongDate[];    /* LOCALE_SLONGDATE   */
extern const WCHAR g_exNlsInvariantYearMonth[];   /* LOCALE_SYEARMONTH  */
extern const WCHAR g_exNlsInvariantTimeFormat[];  /* LOCALE_STIMEFORMAT */
extern const NUMBERFMTW   g_exNlsInvariantNumberFormat;
extern const CURRENCYFMTW g_exNlsInvariantCurrencyFormat;

/*---------------------------------------------------------------------------
  Shared helpers (exnls_localeinfo.c).
---------------------------------------------------------------------------*/
/* Length of a NUL-terminated wide string. */
int ExNlsWideLength(const WCHAR *text);

/* Copy a NUL-terminated wide string the way kernel32 returns locale strings:
   size 0 asks for the length (terminator included); a smaller buffer fails
   with ERROR_INSUFFICIENT_BUFFER. */
int ExNlsReturnWideString(const WCHAR *text, LPWSTR buffer, int size);

/* The same in ANSI, converted with codePage. */
int ExNlsReturnAnsiString(const WCHAR *text, UINT codePage, LPSTR buffer, int size);

/* The code page an ANSI form converts with: CP_ACP when the caller passed
   LOCALE_USE_CP_ACP (CAL_USE_CP_ACP), else the invariant locale's 1252. */
UINT ExNlsAnsiCodePage(DWORD flags);

/* An ANSI string as a NUL-terminated wide string in a heap block (free with
   ExNlsFree), or NULL with the error set. A NULL input gives NULL with
   ERROR_INVALID_PARAMETER. */
LPWSTR ExNlsAnsiToWide(LPCSTR text, UINT codePage);
void   ExNlsFree(void *block);

#endif /* EXWRAPPER_EXNLS_PRIVATE_H */
