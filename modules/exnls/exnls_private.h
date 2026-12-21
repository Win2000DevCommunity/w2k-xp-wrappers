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
__declspec(dllimport) LCID    WINAPI GetUserDefaultLCID(void);
__declspec(dllimport) LCID    WINAPI GetSystemDefaultLCID(void);
__declspec(dllimport) WORD    WINAPI GetUserDefaultUILanguage(void);
__declspec(dllimport) WORD    WINAPI GetSystemDefaultUILanguage(void);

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

/* The ntdll routines ExNls uses (no advapi32 here: this module runs in
   csrss.exe), looked up alongside the kernel32 routines (each NULL if
   absent): IsValidLocale(LCID_INSTALLED) and EnumSystemLocalesEx read the Nls
   registry keys, GetUserDefaultLocaleName looks at the calling thread's
   token, and the sorting engine maps the sort-table sections Windows 2000's
   own kernel32 maps (exnls_sorttables.c). */
typedef struct _EXNLS_NTDLL_ROUTINES {
    NTSTATUS (WINAPI *NtOpenKey)(HANDLE *key, DWORD access, void *attributes);
    NTSTATUS (WINAPI *NtQueryValueKey)(HANDLE key, void *valueName, DWORD informationClass,
                                       void *information, ULONG length, ULONG *resultLength);
    NTSTATUS (WINAPI *NtEnumerateValueKey)(HANDLE key, ULONG index, DWORD informationClass,
                                           void *information, ULONG length, ULONG *resultLength);
    NTSTATUS (WINAPI *NtOpenThreadToken)(HANDLE thread, DWORD access, BOOLEAN openAsSelf, HANDLE *token);
    NTSTATUS (WINAPI *NtOpenSection)(HANDLE *section, DWORD access, void *attributes);
    NTSTATUS (WINAPI *NtMapViewOfSection)(HANDLE section, HANDLE process, void **baseAddress,
                                          ULONG_PTR zeroBits, SIZE_T commitSize, LARGE_INTEGER *sectionOffset,
                                          SIZE_T *viewSize, DWORD inheritDisposition, ULONG allocationType,
                                          ULONG pageProtection);
    NTSTATUS (WINAPI *NtUnmapViewOfSection)(HANDLE process, void *baseAddress);
    NTSTATUS (WINAPI *NtClose)(HANDLE handle);
    /* The operating system's upper case of one code unit (l_intl.nls's
       table), as the file system compares names: CompareStringOrdinal. */
    WCHAR    (WINAPI *RtlUpcaseUnicodeChar)(WCHAR character);
} EXNLS_NTDLL_ROUTINES;
const EXNLS_NTDLL_ROUTINES *ExNlsNtdllRoutines(void);

/* A native object name (UNICODE_STRING) and the OBJECT_ATTRIBUTES that name
   an object by it, as ntdll's Nt* routines take them. */
typedef struct _NLS_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} NLS_UNICODE_STRING;

typedef struct _NLS_OBJECT_ATTRIBUTES {
    ULONG               Length;
    HANDLE              RootDirectory;
    NLS_UNICODE_STRING *ObjectName;
    ULONG               Attributes;
    PVOID               SecurityDescriptor;
    PVOID               SecurityQualityOfService;
} NLS_OBJECT_ATTRIBUTES;

#define NLS_OBJ_CASE_INSENSITIVE      0x00000040UL

/* `name` counts the NUL-terminated `text` (which it points at). */
void ExNlsInitCountedString(NLS_UNICODE_STRING *name, const WCHAR *text);

/* Fill `attributes` to name the object at the full native path `path`
   (case-insensitive, no root directory); `name` receives the counted string
   and must outlive every use of `attributes`. */
void ExNlsInitObjectAttributes(NLS_OBJECT_ATTRIBUTES *attributes, NLS_UNICODE_STRING *name,
                               const WCHAR *path);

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

/*---------------------------------------------------------------------------
  Windows Vista's locale names and the locale data Windows Vista added
  (exnls_vista_locales.c, generated by tools/gen_exnls_vista_locales.py from
  Windows Vista SP2's locale.nls).
---------------------------------------------------------------------------*/
/* The Vista-only strings of a locale record, in table order. */
typedef enum _EXNLS_VISTA_TEXT {
    EXNLS_VISTA_DURATION = 0,           /* LOCALE_SDURATION              0x5D */
    EXNLS_VISTA_KEYBOARDS,              /* LOCALE_SKEYBOARDSTOINSTALL    0x5E */
    EXNLS_VISTA_SHORTESTDAYNAME1,       /* LOCALE_SSHORTESTDAYNAME1..7   0x60..0x66 (Monday..Sunday) */
    EXNLS_VISTA_SHORTESTDAYNAME2,
    EXNLS_VISTA_SHORTESTDAYNAME3,
    EXNLS_VISTA_SHORTESTDAYNAME4,
    EXNLS_VISTA_SHORTESTDAYNAME5,
    EXNLS_VISTA_SHORTESTDAYNAME6,
    EXNLS_VISTA_SHORTESTDAYNAME7,
    EXNLS_VISTA_ISO639LANGNAME2,        /* LOCALE_SISO639LANGNAME2       0x67 */
    EXNLS_VISTA_ISO3166CTRYNAME2,       /* LOCALE_SISO3166CTRYNAME2      0x68 */
    EXNLS_VISTA_NAN,                    /* LOCALE_SNAN                   0x69 */
    EXNLS_VISTA_POSINFINITY,            /* LOCALE_SPOSINFINITY           0x6A */
    EXNLS_VISTA_NEGINFINITY,            /* LOCALE_SNEGINFINITY           0x6B */
    EXNLS_VISTA_SCRIPTS,                /* LOCALE_SSCRIPTS               0x6C */
    EXNLS_VISTA_PARENT,                 /* LOCALE_SPARENT                0x6D */
    EXNLS_VISTA_CONSOLEFALLBACKNAME,    /* LOCALE_SCONSOLEFALLBACKNAME   0x6E */
    EXNLS_VISTA_TEXT_COUNT
} EXNLS_VISTA_TEXT;

/* One locale record (shared by a locale and its alternate sorts). */
typedef struct _EXNLS_VISTA_RECORD {
    WORD  text[EXNLS_VISTA_TEXT_COUNT]; /* offsets in g_exNlsVistaText                       */
    WORD  geoId;                        /* LOCALE_IGEOID (Windows XP's type)                  */
    DWORD sortLocale;                   /* the locale whose sort it uses (dwEffectiveId)      */
} EXNLS_VISTA_RECORD;

/* One locale: LCID (sort ID included), name, record. */
typedef struct _EXNLS_VISTA_LOCALE {
    DWORD lcid;
    WORD  name;                         /* offset in g_exNlsVistaText: LOCALE_SNAME           */
    WORD  record;                       /* index in g_exNlsVistaRecords                       */
} EXNLS_VISTA_LOCALE;

/* One neutral language: "en" is LANGID 0x0009. */
typedef struct _EXNLS_VISTA_NEUTRAL {
    WORD langId;
    WORD name;                          /* offset in g_exNlsVistaText                         */
} EXNLS_VISTA_NEUTRAL;

extern const WCHAR              g_exNlsVistaText[];
extern const EXNLS_VISTA_RECORD g_exNlsVistaRecords[];
extern const EXNLS_VISTA_LOCALE g_exNlsVistaLocales[];       /* by LCID                        */
extern const int                g_exNlsVistaLocaleCount;
extern const WORD               g_exNlsVistaLocaleNameOrder[]; /* g_exNlsVistaLocales by name   */
extern const EXNLS_VISTA_NEUTRAL g_exNlsVistaNeutrals[];     /* by LANGID                      */
extern const int                g_exNlsVistaNeutralCount;
extern const WORD               g_exNlsVistaNeutralNameOrder[];
/* CAL_SSHORTESTDAYNAME1..7 of calendar ID 1..g_exNlsVistaCalendarCount
   (Monday first); offset 0 (an empty name) means the locale's own. */
extern const WORD               g_exNlsVistaCalendarShortestDayNames[][7];
extern const int                g_exNlsVistaCalendarCount;

/*---------------------------------------------------------------------------
  Locale names (exnls_names.c).
---------------------------------------------------------------------------*/
/* The longest locale name Windows Vista accepts (LOCALE_NAME_MAX_LENGTH is
   85 with the terminator). */
#define EXNLS_LOCALE_NAME_MAX_LENGTH  85

/* A string of the Vista table. */
#define ExNlsVistaString(offset) (&g_exNlsVistaText[(offset)])

/* The locale an LCID names, resolved the way Windows 2000's own
   GetLocaleInfoW resolves it (LOCALE_SYSTEM_DEFAULT, LOCALE_USER_DEFAULT and
   LOCALE_NEUTRAL, a language-only LCID to its default sublanguage), or 0 when
   Windows 2000 cannot serve it. The invariant locale stays 0x007F. */
LCID ExNlsResolveLocale(LCID locale);

/* The Vista locale of a resolved LCID, or NULL (a locale Windows Vista does
   not name). */
const EXNLS_VISTA_LOCALE *ExNlsVistaLocaleByLcid(LCID locale);

/* The LCID a locale name stands for in Windows Vista's named functions --
   NULL: the user's locale; "": the invariant locale; "!x-sys-default-locale":
   the system locale; else a Vista locale name Windows 2000 can serve -- or 0
   (an unknown name, or one of a locale this machine cannot serve). */
LCID ExNlsLocaleFromName(LPCWSTR localeName);

/* GetLocaleInfoW / GetLocaleInfoA for the locale types Windows XP and Vista
   added after Windows 2000 (LOCALE_IGEOID and 0x5C..0x6F). TRUE when
   localeType (flags removed) is one of them: *result is then the answer and
   the error is set as Windows Vista sets it. */
BOOL ExNlsVistaLocaleInfoW(LCID locale, LCTYPE localeType, LPWSTR data, int size, int *result);
BOOL ExNlsVistaLocaleInfoA(LCID locale, LCTYPE localeType, LPSTR data, int size, int *result);

/* GetCalendarInfoW / GetCalendarInfoA for the calendar types Windows Vista
   added (CAL_SSHORTESTDAYNAME1..7; exnls_namedex.c), the same way. */
BOOL ExNlsVistaCalendarInfoW(LCID locale, CALID calendar, CALTYPE calendarType, LPWSTR data, int size,
                             LPDWORD value, int *result);
BOOL ExNlsVistaCalendarInfoA(LCID locale, CALID calendar, CALTYPE calendarType, LPSTR data, int size,
                             LPDWORD value, int *result);

/*---------------------------------------------------------------------------
  ExNls's own LCID entry points (what the augmented kernel32 exports), which
  the named functions call as Windows Vista's named functions call their LCID
  twins' workers: each answers the invariant locale itself and passes any
  other locale to Windows 2000's routine.
---------------------------------------------------------------------------*/
int  WINAPI ExNlsGetLocaleInfoW(LCID locale, LCTYPE localeType, LPWSTR data, int size);
int  WINAPI ExNlsCompareStringW(LCID locale, DWORD flags, LPCWSTR first, int firstCount,
                                LPCWSTR second, int secondCount);
int  WINAPI ExNlsLCMapStringW(LCID locale, DWORD flags, LPCWSTR source, int sourceCount,
                              LPWSTR destination, int destinationCount);
int  WINAPI ExNlsGetNumberFormatW(LCID locale, DWORD flags, LPCWSTR value, const NUMBERFMTW *format,
                                  LPWSTR out, int size);
int  WINAPI ExNlsGetCurrencyFormatW(LCID locale, DWORD flags, LPCWSTR value, const CURRENCYFMTW *format,
                                    LPWSTR out, int size);
int  WINAPI ExNlsGetDateFormatW(LCID locale, DWORD flags, const SYSTEMTIME *date, LPCWSTR format,
                                LPWSTR out, int size);
int  WINAPI ExNlsGetTimeFormatW(LCID locale, DWORD flags, const SYSTEMTIME *time, LPCWSTR format,
                                LPWSTR out, int size);
int  WINAPI ExNlsGetCalendarInfoW(LCID locale, CALID calendar, CALTYPE calendarType, LPWSTR data, int size,
                                  LPDWORD value);
int  WINAPI ExNlsLCIDToLocaleName(LCID locale, LPWSTR name, int size, DWORD flags);
BOOL WINAPI ExNlsEnumDateFormatsExW(DATEFMT_ENUMPROCEXW procedure, LCID locale, DWORD flags);
BOOL WINAPI ExNlsEnumTimeFormatsW(TIMEFMT_ENUMPROCW procedure, LCID locale, DWORD flags);
BOOL WINAPI ExNlsEnumCalendarInfoExW(CALINFO_ENUMPROCEXW procedure, LCID locale, CALID calendar,
                                     CALTYPE calendarType);

/* exnls_enumex.c: the TLS slot of Vista's lParam enumerations, given back
   when ExNls is unloaded. */
void ExNlsEnumExProcessDetach(void);

/*---------------------------------------------------------------------------
  Windows 2000's sorting weights (exnls_sorttables.c), for the searches
  Windows Vista added (exnls_findnls.c).

  A sorting weight is one DWORD of sortkey.nls: bits 0-7 the alphanumeric
  weight, 8-15 the script member, 16-23 the diacritic weight and 24-31 the
  case weight, whose two high bits mark a character that begins a
  compression (0x80: two-character compressions begin with it, 0xC0:
  three-character ones as well).
---------------------------------------------------------------------------*/
#define EXNLS_WEIGHT_ALPHANUMERIC(weight) ((BYTE)(weight))
#define EXNLS_WEIGHT_SCRIPT(weight)       ((BYTE)((weight) >> 8))
#define EXNLS_WEIGHT_DIACRITIC(weight)    ((BYTE)((weight) >> 16))
#define EXNLS_WEIGHT_CASE(weight)         ((BYTE)((weight) >> 24))
#define EXNLS_CASE_COMPRESSION_MARKS      0xC0

/* Script members with a meaning of their own (the rest name scripts:
   punctuation and symbols 6..12, digits 13, letters from 14 on). */
#define EXNLS_SCRIPT_UNSORTABLE           0    /* sorts as nothing (control characters...) */
#define EXNLS_SCRIPT_NONSPACE             1    /* a combining mark: adds to the diacritic  */
#define EXNLS_SCRIPT_EXPANSION            2    /* sorts as the two characters of an entry  */
#define EXNLS_SCRIPT_EASTASIA_SPECIAL     3    /* kana and the marks that repeat or lengthen it */
#define EXNLS_SCRIPT_FIRST_SYMBOL         6
#define EXNLS_SCRIPT_LAST_SYMBOL          12
#define EXNLS_SCRIPT_FIRST_LETTER         14

typedef struct _EXNLS_EXPANSION {        /* sorttbls.nls: what an expansion character sorts as */
    WCHAR first;
    WCHAR second;
} EXNLS_EXPANSION;

typedef struct _EXNLS_COMPRESSION_2 {    /* two characters that sort as one weight */
    WCHAR characters[2];
    DWORD weight;
} EXNLS_COMPRESSION_2;

typedef struct _EXNLS_COMPRESSION_3 {    /* three characters that sort as one weight */
    WCHAR characters[3];
    WCHAR padding;
    DWORD weight;
} EXNLS_COMPRESSION_3;

/* What one locale sorts with, for the life of the process. */
typedef struct _EXNLS_SORT_TABLES {
    LCID                       locale;                 /* its LCID, sort ID included              */
    const DWORD               *weights;                /* the weight of each of the 65536 units   */
    const EXNLS_EXPANSION     *expansions;             /* indexed by an expansion's alphanumeric weight */
    DWORD                      expansionCount;
    BOOL                       hasCompressions;
    BOOL                       hasDoubleCompressions;  /* Hungarian: "ccs" sorts as "cscs"        */
    const EXNLS_COMPRESSION_2 *twoCharacterCompressions;
    DWORD                      twoCharacterCount;
    const EXNLS_COMPRESSION_3 *threeCharacterCompressions;
    DWORD                      threeCharacterCount;
    WCHAR                      lowestCompressionCharacter;   /* every character of every compression */
    WCHAR                      highestCompressionCharacter;  /* lies in this range                   */
    BOOL                       reverseDiacritics;      /* French: diacritics weigh from the end    */
    BOOL                       koreanScriptOrder;      /* Korean: Hangul sorts before other letters */
    const BYTE                *koreanScriptWeights;    /* script member -> its place in that order */
} EXNLS_SORT_TABLES;

/* The tables Windows 2000's CompareStringW sorts `locale` with (an LCID
   ExNlsResolveLocale has resolved; the invariant locale sorts as 0x0409),
   or NULL with the error set when Windows 2000 cannot sort in it. */
const EXNLS_SORT_TABLES *ExNlsSortTables(LCID locale);

/* Unmap every sort table (DLL_PROCESS_DETACH by FreeLibrary). */
void ExNlsReleaseSortTables(void);

/* Windows Vista's comparison flags (exnls_linguistic.c): CompareStringEx and
   LCMapStringEx after their locale checks -- Vista's flag checks,
   NORM_LINGUISTIC_CASING, and LINGUISTIC_IGNORECASE /
   LINGUISTIC_IGNOREDIACRITIC served by Vista's own sorting code ported over
   Windows 2000's tables: LongCompareStringW (exnls_compare.c) and MapSortKey
   (exnls_sortkey.c). */
int ExNlsVistaCompareString(LCID locale, DWORD flags, LPCWSTR first, int firstCount,
                            LPCWSTR second, int secondCount);
int ExNlsVistaMapString(LCID locale, DWORD flags, LPCWSTR source, int sourceCount,
                        LPWSTR destination, int destinationCount);
int ExNlsLinguisticCompareString(LCID locale, DWORD flags, LPCWSTR first, int firstCount,
                                 LPCWSTR second, int secondCount);
int ExNlsLinguisticSortKey(LCID locale, DWORD flags, LPCWSTR source, int sourceCount,
                           BYTE *sortKey, int sortKeyBytes);

#endif /* EXWRAPPER_EXNLS_PRIVATE_H */
