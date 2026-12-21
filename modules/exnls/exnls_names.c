/*===========================================================================
  exnls_names.c -- Windows Vista's locale names on Windows 2000:
                   LocaleNameToLCID, LCIDToLocaleName, IsValidLocaleName,
                   GetUserDefaultLocaleName, GetSystemDefaultLocaleName,
                   ResolveLocaleName (Windows 7), EnumSystemLocalesEx, and
                   the locale types Windows XP and Vista added
                   (LOCALE_IGEOID, LOCALE_SNAME .. LOCALE_SLANGDISPLAYNAME)
                   for GetLocaleInfoW / GetLocaleInfoA.

  WHY
  Windows Vista named every locale ("en-US", "de-DE_phoneb", "sr-Latn-CS")
  and gave every locale function a form that takes the name instead of an
  LCID. Programs built for Vista and later -- the .NET-style runtimes, Qt 5,
  anything that formats or compares by a locale name -- import these names
  from kernel32 and do not start on Windows 2000.

  HOW (the foundation is Windows 2000's own locale engine)
  Windows Vista's kernel32 keeps one locale record per locale in its
  locale.nls and looks a name up there (GetWindowsLocaleDataByName); every
  named function then runs the same worker as its LCID twin. Windows 2000's
  kernel32 has that worker -- GetLocaleInfoW, CompareStringW, the formatting
  functions -- for every locale it knows, by LCID. So ExNls turns a name
  into the LCID Windows Vista gives it, and asks Windows 2000:
    * the names and the data Windows 2000's locale.nls has no field for come
      from Windows Vista SP2's locale.nls (exnls_vista_locales.c, generated
      by tools/gen_exnls_vista_locales.py), read at the same record offsets
      Vista's GetLocaleInfoHelper reads;
    * a name is offered only for a locale Windows 2000 itself can serve
      (ExNlsResolveLocale asks Windows 2000's GetLocaleInfoW), so this
      module never makes up a locale; a Vista locale Windows 2000 lacks
      ("ps-AF", "fil-PH") is an unknown name here, as it would be on a
      system without that locale;
    * every value Windows 2000 has -- the user's own settings included -- is
      Windows 2000's, so GetLocaleInfoEx(L"de-DE", ...) and
      GetLocaleInfoW(0x0407, ...) always agree on one machine.
  The user's and the system's locale are Windows 2000's own
  (GetUserDefaultLCID, GetSystemDefaultLCID), named.

  Every check, error code and buffer rule below is Windows Vista SP2's
  (kernel32 6.0.6002.18005, read with Microsoft's symbols): LocaleNameToLCID
  77DFD8C4, LCIDToLocaleName 77DF55F1, IsValidLocaleName 77E40358,
  GetUserDefaultLocaleName 77E3A241, GetSystemDefaultLocaleName 77DF5619,
  GetNamedLocaleHashNode 77E3A32F, LocaleNameIsSafe 77E1AB12,
  EnumSystemLocalesEx / Internal_EnumSystemLocales 77DF7039,
  GetLocaleInfoHelper 77E3195B, GetLocaleInfoA 77E1BBE3. ResolveLocaleName
  is Windows 7's documented contract over the same data.
===========================================================================*/
#include "exnls_private.h"

/* The locale types (winnls.h) this file serves or reads. */
#define LCTYPE_ILANGUAGE              0x0001UL
#define LCTYPE_IDEFAULTANSICODEPAGE   0x1004UL
#define LCTYPE_SENGLANGUAGE           0x1001UL
#define LCTYPE_SNATIVELANGNAME        0x0004UL
#define LCTYPE_IGEOID                 0x005BUL   /* Windows XP                          */
#define LCTYPE_SNAME                  0x005CUL   /* Windows Vista from here on          */
#define LCTYPE_SDURATION              0x005DUL
#define LCTYPE_SKEYBOARDSTOINSTALL    0x005EUL
#define LCTYPE_UNUSED_5F              0x005FUL   /* no such type: ERROR_INVALID_FLAGS   */
#define LCTYPE_SSHORTESTDAYNAME1      0x0060UL
#define LCTYPE_SSHORTESTDAYNAME7      0x0066UL
#define LCTYPE_SISO639LANGNAME2       0x0067UL
#define LCTYPE_SCONSOLEFALLBACKNAME   0x006EUL
#define LCTYPE_SLANGDISPLAYNAME       0x006FUL

/* Windows Vista's names for the special locales of the named functions. */
static const WCHAR g_systemDefaultLocaleName[] = L"!x-sys-default-locale";  /* LOCALE_NAME_SYSTEM_DEFAULT */

/* EnumSystemLocalesEx flags. */
#define EXNLS_LOCALE_ALL               0x00000000UL
#define EXNLS_LOCALE_WINDOWS           0x00000001UL
#define EXNLS_LOCALE_SUPPLEMENTAL      0x00000002UL
#define EXNLS_LOCALE_ALTERNATE_SORTS   0x00000004UL
#define EXNLS_LOCALE_VISTA_ENUM_FLAGS  0x00000007UL

/* Error codes (winerror.h). */
#define EXNLS_ERROR_BADDB              1009UL   /* the Nls registry keys cannot be read          */
#define EXNLS_ERROR_CANNOT_COPY         266UL   /* GetUserDefaultLocaleName's short buffer        */

/* Primary language and sublanguage parts of an LCID. */
#define LANGUAGE_OF(lcid)     ((WORD)((lcid) & 0xFFFFUL))
#define SORT_OF(lcid)         (((lcid) >> 16) & 0xFUL)
#define SUBLANG_DEFAULT_BITS  0x0400UL           /* SUBLANG_DEFAULT << 10 */

typedef int (WINAPI *PFN_GetLocaleInfoW)(LCID, LCTYPE, LPWSTR, int);

/*---------------------------------------------------------------------------
  Locale names: Windows Vista's spelling rules and comparison.
---------------------------------------------------------------------------*/
/* Windows Vista's LocaleNameIsSafe: letters, digits, '-' and '_' only, at
   most LOCALE_NAME_MAX_LENGTH - 1 of them. */
static BOOL LocaleNameIsSafe(const WCHAR *name)
{
    int length;
    for (length = 0; name[length] != 0; length++) {
        WCHAR c = name[length];
        BOOL allowed = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                       c == '-' || c == '_';
        if (!allowed || length + 1 >= EXNLS_LOCALE_NAME_MAX_LENGTH) return FALSE;
    }
    return TRUE;
}

static WCHAR AsciiUpper(WCHAR c)
{
    return (c >= 'a' && c <= 'z') ? (WCHAR)(c - 'a' + 'A') : c;
}

/* Windows Vista's NlsCompareInvariantNoCase(a, b, LOCALE_NAME_MAX_LENGTH)
   for the names this module compares: <0, 0, >0 ignoring ASCII case, over at
   most 85 characters. (A name reaching it has passed LocaleNameIsSafe or is
   compared with an ASCII constant, so ASCII folding is the whole of it.) */
static int CompareNamesNoCase(const WCHAR *left, const WCHAR *right)
{
    int i;
    for (i = 0; i < EXNLS_LOCALE_NAME_MAX_LENGTH; i++) {
        WCHAR a = AsciiUpper(left[i]), b = AsciiUpper(right[i]);
        if (a != b) return (int)a - (int)b;
        if (a == 0) break;
    }
    return 0;
}

/*---------------------------------------------------------------------------
  The Vista table: by LCID and by name.
---------------------------------------------------------------------------*/
const EXNLS_VISTA_LOCALE *ExNlsVistaLocaleByLcid(LCID locale)
{
    int low = 0, high = g_exNlsVistaLocaleCount - 1;
    while (low <= high) {
        int middle = (low + high) / 2;
        DWORD candidate = g_exNlsVistaLocales[middle].lcid;
        if (candidate == locale) return &g_exNlsVistaLocales[middle];
        if (candidate < locale) low = middle + 1; else high = middle - 1;
    }
    return NULL;
}

/* Windows Vista's GetWindowsLocaleDataByName: binary search of the name
   index, ignoring case. */
static const EXNLS_VISTA_LOCALE *VistaLocaleByName(const WCHAR *name)
{
    int low = 0, high = g_exNlsVistaLocaleCount - 1;
    while (low <= high) {
        int middle = (low + high) / 2;
        const EXNLS_VISTA_LOCALE *entry = &g_exNlsVistaLocales[g_exNlsVistaLocaleNameOrder[middle]];
        int order = CompareNamesNoCase(name, ExNlsVistaString(entry->name));
        if (order == 0) return entry;
        if (order < 0) high = middle - 1; else low = middle + 1;
    }
    return NULL;
}

/* A neutral language of Windows Vista's table by name ("en", "zh-Hant"). */
static const EXNLS_VISTA_NEUTRAL *VistaNeutralByName(const WCHAR *name)
{
    int low = 0, high = g_exNlsVistaNeutralCount - 1;
    while (low <= high) {
        int middle = (low + high) / 2;
        const EXNLS_VISTA_NEUTRAL *entry = &g_exNlsVistaNeutrals[g_exNlsVistaNeutralNameOrder[middle]];
        int order = CompareNamesNoCase(name, ExNlsVistaString(entry->name));
        if (order == 0) return entry;
        if (order < 0) high = middle - 1; else low = middle + 1;
    }
    return NULL;
}

/*---------------------------------------------------------------------------
  LCIDs: resolved as Windows 2000 resolves them, served only if Windows 2000
  can.
---------------------------------------------------------------------------*/
/* TRUE when Windows 2000's own GetLocaleInfoW answers for this exact LCID --
   the test its GetLocHashNode applies (the locale is in its locale.nls, the
   sort ID is one it knows). */
static BOOL WindowsServesLocale(LCID locale)
{
    PFN_GetLocaleInfoW native = (PFN_GetLocaleInfoW)ExNlsNative(ExNlsNativeGetLocaleInfoW);
    WCHAR languageId[8];
    DWORD savedError = GetLastError();
    BOOL served;
    if (native == NULL) return FALSE;
    served = native(locale, LCTYPE_ILANGUAGE, languageId, 8) > 0;
    SetLastError(savedError);
    return served;
}

LCID ExNlsResolveLocale(LCID locale)
{
    if (locale == EXNLS_LOCALE_INVARIANT) return EXNLS_LOCALE_INVARIANT;
    /* Windows 2000's GetLocaleInfoW (kernel32 5.0.2195.7006, 7C5B1245): the
       system locale, the user's locale for LOCALE_USER_DEFAULT and
       LOCALE_NEUTRAL, and a language-only LCID taken to the language's
       default sublanguage, its sort ID kept. */
    if (locale == 0x0800UL) {
        locale = GetSystemDefaultLCID();
    } else if (locale == 0 || locale == 0x0400UL) {
        locale = GetUserDefaultLCID();
    } else if ((LANGUAGE_OF(locale) & 0xFC00U) == 0) {
        locale = (SORT_OF(locale) << 16) | (locale & 0x03FFUL) | SUBLANG_DEFAULT_BITS;
    }
    if ((locale & 0xFFF00000UL) != 0) return 0;
    return WindowsServesLocale(locale) ? locale : 0;
}

/* The Vista table entry of a locale this machine serves: both conditions. */
static const EXNLS_VISTA_LOCALE *ServedVistaLocale(LCID resolvedLocale)
{
    if (resolvedLocale == 0) return NULL;
    return ExNlsVistaLocaleByLcid(resolvedLocale);
}

LCID ExNlsLocaleFromName(LPCWSTR localeName)
{
    const EXNLS_VISTA_LOCALE *entry;

    /* Windows Vista's GetNamedLocaleHashNode: NULL is the user's locale,
       "" the invariant locale, "!x-sys-default-locale" the system's. */
    if (localeName == NULL) return ExNlsResolveLocale(GetUserDefaultLCID());
    if (localeName[0] == 0) return EXNLS_LOCALE_INVARIANT;
    /* The system locale's special name is recognised before the spelling rules
       apply ('!' is no name character): FindNamedLocaleHashNode. */
    if (CompareNamesNoCase(localeName, g_systemDefaultLocaleName) == 0)
        return ExNlsResolveLocale(GetSystemDefaultLCID());
    if (!LocaleNameIsSafe(localeName)) return 0;
    entry = VistaLocaleByName(localeName);
    if (entry == NULL) return 0;
    /* The invariant locale is reached by "" only; Windows 2000 serves any
       other Vista locale only if it knows its LCID. */
    if (entry->lcid == EXNLS_LOCALE_INVARIANT) return EXNLS_LOCALE_INVARIANT;
    return ExNlsResolveLocale(entry->lcid) == entry->lcid ? entry->lcid : 0;
}

/*---------------------------------------------------------------------------
  Returning strings and numbers with the locale functions' buffer rules.
---------------------------------------------------------------------------*/
/* Store a DWORD where the caller's buffer may not be 4-byte aligned. */
static void StoreNumber(void *target, DWORD number)
{
    BYTE *bytes = (BYTE *)target;
    bytes[0] = (BYTE)number;         bytes[1] = (BYTE)(number >> 8);
    bytes[2] = (BYTE)(number >> 16); bytes[3] = (BYTE)(number >> 24);
}

/* A number as GetLocaleInfoHelper returns it: decimal digits, or with
   LOCALE_RETURN_NUMBER the value itself in 2 WCHARs. */
static int ReturnNumberW(DWORD number, LCTYPE localeType, LPWSTR data, int size)
{
    WCHAR digits[12];
    int count = 0, i;

    if (localeType & EXNLS_LOCALE_RETURN_NUMBER) {
        const int numberUnits = (int)(sizeof(DWORD) / sizeof(WCHAR));
        if (size == 0) return numberUnits;
        if (size < numberUnits) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
        StoreNumber(data, number);
        return numberUnits;
    }
    do { digits[count++] = (WCHAR)('0' + number % 10); number /= 10; } while (number != 0);
    if (size == 0) return count + 1;
    if (size < count + 1) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    for (i = 0; i < count; i++) data[i] = digits[count - 1 - i];
    data[count] = 0;
    return count + 1;
}

/*---------------------------------------------------------------------------
  GetLocaleInfoW / GetLocaleInfoA: the types after Windows 2000.
---------------------------------------------------------------------------*/
static BOOL IsTypeAfterWindows2000(DWORD baseType)
{
    return baseType == LCTYPE_IGEOID || (baseType >= LCTYPE_SNAME && baseType <= LCTYPE_SLANGDISPLAYNAME);
}

/* LOCALE_SLANGDISPLAYNAME: Windows Vista reads the language's display name in
   the user interface language from kernel32's MUI string table and, when that
   table has no such entry, falls back (GetFallbackLanguageName 77E9CF94) to
   the English language name under an English user interface and the native
   name under any other. Windows 2000's kernel32 string table carries no such
   entries, so the fallback is the answer, from Windows 2000's own data. */
static int LanguageDisplayName(LCID locale, LPWSTR data, int size)
{
    LCTYPE source = ((GetUserDefaultUILanguage() & 0x03FFU) == 0x09U) ? LCTYPE_SENGLANGUAGE
                                                                      : LCTYPE_SNATIVELANGNAME;
    return ExNlsGetLocaleInfoW(locale, source, data, size);
}

BOOL ExNlsVistaLocaleInfoW(LCID locale, LCTYPE localeType, LPWSTR data, int size, int *result)
{
    DWORD baseType = localeType & ~EXNLS_LOCALE_TYPE_FLAGS;
    const EXNLS_VISTA_LOCALE *entry;
    const EXNLS_VISTA_RECORD *record;
    LCID resolved;

    if (!IsTypeAfterWindows2000(baseType)) return FALSE;
    *result = 0;

    /* GetLocaleInfoW: the locale first, then the buffer -- both
       ERROR_INVALID_PARAMETER. */
    resolved = ExNlsResolveLocale(locale);
    entry = ServedVistaLocale(resolved);
    if (entry == NULL || size < 0 || (data == NULL && size != 0)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return TRUE;
    }
    record = &g_exNlsVistaRecords[entry->record];

    if (baseType == LCTYPE_IGEOID) {
        *result = ReturnNumberW(record->geoId, localeType, data, size);
        return TRUE;
    }
    /* Every other type is a string: LOCALE_RETURN_NUMBER is ERROR_INVALID_FLAGS,
       and so is 0x5F, a gap in Vista's numbering. */
    if ((localeType & EXNLS_LOCALE_RETURN_NUMBER) || baseType == LCTYPE_UNUSED_5F) {
        SetLastError(EXNLS_ERROR_INVALID_FLAGS);
        return TRUE;
    }
    switch (baseType) {
    case LCTYPE_SNAME:
        *result = ExNlsReturnWideString(ExNlsVistaString(entry->name), data, size);
        break;
    case LCTYPE_SDURATION:
        *result = ExNlsReturnWideString(ExNlsVistaString(record->text[EXNLS_VISTA_DURATION]), data, size);
        break;
    case LCTYPE_SKEYBOARDSTOINSTALL:
        *result = ExNlsReturnWideString(ExNlsVistaString(record->text[EXNLS_VISTA_KEYBOARDS]), data, size);
        break;
    case LCTYPE_SLANGDISPLAYNAME:
        *result = LanguageDisplayName(resolved, data, size);
        break;
    default:
        if (baseType >= LCTYPE_SSHORTESTDAYNAME1 && baseType <= LCTYPE_SSHORTESTDAYNAME7) {
            int day = (int)(baseType - LCTYPE_SSHORTESTDAYNAME1);      /* 0 = Monday */
            *result = ExNlsReturnWideString(
                ExNlsVistaString(record->text[EXNLS_VISTA_SHORTESTDAYNAME1 + day]), data, size);
        } else {
            /* LOCALE_SISO639LANGNAME2 .. LOCALE_SCONSOLEFALLBACKNAME, in table order. */
            int item = EXNLS_VISTA_ISO639LANGNAME2 + (int)(baseType - LCTYPE_SISO639LANGNAME2);
            *result = ExNlsReturnWideString(ExNlsVistaString(record->text[item]), data, size);
        }
        break;
    }
    return TRUE;
}

/* The code page GetLocaleInfoA converts with (Vista's NlsGetACPFromLocale):
   the ANSI code page with LOCALE_USE_CP_ACP, else the locale's own -- CP_ACP
   for a locale that has none (a Unicode-only locale). */
static UINT AnsiCodePageOfLocale(LCID resolvedLocale, LCTYPE localeType)
{
    PFN_GetLocaleInfoW native;
    DWORD codePage = 0;
    if (localeType & EXNLS_LOCALE_USE_CP_ACP) return CP_ACP;
    if (resolvedLocale == EXNLS_LOCALE_INVARIANT) return EXNLS_INVARIANT_ANSI_CODE_PAGE;
    native = (PFN_GetLocaleInfoW)ExNlsNative(ExNlsNativeGetLocaleInfoW);
    if (native == NULL ||
        native(resolvedLocale, LCTYPE_IDEFAULTANSICODEPAGE | EXNLS_LOCALE_RETURN_NUMBER,
               (LPWSTR)&codePage, (int)(sizeof(codePage) / sizeof(WCHAR))) == 0)
        return CP_ACP;
    return (UINT)codePage;
}

BOOL ExNlsVistaLocaleInfoA(LCID locale, LCTYPE localeType, LPSTR data, int size, int *result)
{
    DWORD baseType = localeType & ~EXNLS_LOCALE_TYPE_FLAGS;
    WCHAR localBuffer[128];
    WCHAR *wide = localBuffer;
    int units;

    if (!IsTypeAfterWindows2000(baseType)) return FALSE;
    *result = 0;
    if (size < 0 || (data == NULL && size != 0)) { SetLastError(ERROR_INVALID_PARAMETER); return TRUE; }

    /* Windows Vista's GetLocaleInfoA: the wide answer into 128 WCHARs, or into
       a heap block of the size the wide form asks for. */
    ExNlsVistaLocaleInfoW(locale, localeType, localBuffer, 128, &units);
    if (units == 0) {
        int needed;
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) return TRUE;
        SetLastError(0);
        ExNlsVistaLocaleInfoW(locale, localeType, NULL, 0, &needed);
        if (needed == 0) return TRUE;
        wide = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)needed * sizeof(WCHAR));
        if (wide == NULL) { SetLastError(EXNLS_ERROR_NOT_ENOUGH_MEMORY); return TRUE; }
        ExNlsVistaLocaleInfoW(locale, localeType, wide, needed, &units);
    }
    if (units > 0) {
        if (localeType & EXNLS_LOCALE_RETURN_NUMBER) {
            /* A number travels as its two WCHARs: 4 bytes. */
            int bytes = units * (int)sizeof(WCHAR);
            if (size != 0 && size < bytes) { SetLastError(ERROR_INSUFFICIENT_BUFFER); bytes = 0; }
            else if (size != 0) {
                int i;
                for (i = 0; i < bytes; i++) data[i] = ((const char *)wide)[i];
            }
            *result = bytes;
        } else {
            UINT codePage = AnsiCodePageOfLocale(ExNlsResolveLocale(locale), localeType);
            *result = WideCharToMultiByte(codePage, 0, wide, units, data, size, NULL, NULL);
        }
    }
    if (wide != localBuffer) HeapFree(GetProcessHeap(), 0, wide);
    return TRUE;
}

/*---------------------------------------------------------------------------
  LocaleNameToLCID / LCIDToLocaleName / IsValidLocaleName
---------------------------------------------------------------------------*/
LCID WINAPI ExNlsLocaleNameToLCID(LPCWSTR name, DWORD flags)
{
    LCID locale;
    /* Windows Vista: a name and no flag (LOCALE_ALLOW_NEUTRAL_NAMES is
       Windows 7's), else ERROR_INVALID_PARAMETER. The special names work
       here too: "" is 0x007F, "!x-sys-default-locale" the system locale. */
    if (name == NULL || flags != 0 || (locale = ExNlsLocaleFromName(name)) == 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return locale;
}

int WINAPI ExNlsLCIDToLocaleName(LCID locale, LPWSTR name, int size, DWORD flags)
{
    /* Windows Vista: GetLocaleInfoW(Locale, LOCALE_SNAME, ...) when no flag
       is given -- its locale rules, its buffer rules. */
    if (flags != 0) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    return ExNlsGetLocaleInfoW(locale, LCTYPE_SNAME, name, size);
}

BOOL WINAPI ExNlsIsValidLocaleName(LPCWSTR name)
{
    /* Windows Vista: a name, not "!x-sys-default-locale", that names a
       locale; "" (the invariant locale) is valid. */
    if (name == NULL || CompareNamesNoCase(name, g_systemDefaultLocaleName) == 0) return FALSE;
    return ExNlsLocaleFromName(name) != 0;
}

/*---------------------------------------------------------------------------
  GetSystemDefaultLocaleName / GetUserDefaultLocaleName
---------------------------------------------------------------------------*/
/* StringCchCopyW: the string into size WCHARs, cut and terminated when it
   does not fit (FALSE then, and for size 0, which writes nothing). */
static BOOL CopyCountedString(LPWSTR target, int size, const WCHAR *source)
{
    int i;
    if (size <= 0) return FALSE;
    for (i = 0; i < size - 1 && source[i] != 0; i++) target[i] = source[i];
    target[i] = 0;
    return source[i] == 0;
}

/* The name of the locale Windows 2000 gives as the system's / the user's, or
   NULL when Windows Vista has no name for it. */
static const WCHAR *NameOfDefaultLocale(LCID locale)
{
    const EXNLS_VISTA_LOCALE *entry = ServedVistaLocale(ExNlsResolveLocale(locale));
    return entry != NULL ? ExNlsVistaString(entry->name) : NULL;
}

int WINAPI ExNlsGetSystemDefaultLocaleName(LPWSTR name, int size)
{
    const WCHAR *systemName = NameOfDefaultLocale(GetSystemDefaultLCID());
    int length;

    /* Windows Vista: no system locale node is ERROR_BADDB; a negative size
       ERROR_INVALID_PARAMETER; a buffer that does not hold the name and its
       terminator -- size 0 included, which is no size query here --
       ERROR_INSUFFICIENT_BUFFER. */
    if (systemName == NULL) { SetLastError(EXNLS_ERROR_BADDB); return 0; }
    if (size < 0) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    length = ExNlsWideLength(systemName);
    if (length > size || !CopyCountedString(name, size, systemName)) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    return length + 1;
}

/* TRUE when the calling thread impersonates a client (Windows Vista reads
   TEB->IsImpersonating; Windows 2000 answers through the thread's token). */
static BOOL ThreadIsImpersonating(void)
{
    const EXNLS_NTDLL_REGISTRY *ntdll = ExNlsNtdllRegistry();
    HANDLE token = NULL;
    const HANDLE currentThread = (HANDLE)(LONG_PTR)-2;
    const DWORD tokenQuery = 0x0008UL;   /* TOKEN_QUERY */
    if (ntdll->NtOpenThreadToken == NULL || ntdll->NtClose == NULL) return FALSE;
    if (ntdll->NtOpenThreadToken(currentThread, tokenQuery, TRUE, &token) < 0) return FALSE;
    ntdll->NtClose(token);
    return TRUE;
}

int WINAPI ExNlsGetUserDefaultLocaleName(LPWSTR name, int size)
{
    const WCHAR *userName;

    if (size < 0) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    /* The user's locale is the one Windows 2000 gives every process of the
       session (GetUserDefaultLCID, from the per-session NLS cache). Windows
       Vista answers with the system's locale when the user's has no name. */
    userName = NameOfDefaultLocale(GetUserDefaultLCID());
    if (userName == NULL) return ExNlsGetSystemDefaultLocaleName(name, size);
    if (!CopyCountedString(name, size, userName)) {
        /* Windows Vista reports a short buffer two ways: ERROR_CANNOT_COPY when
           the name comes from the session cache (a process of the session that
           does not impersonate -- on Windows 2000 every such process shares the
           one cache), ERROR_INSUFFICIENT_BUFFER when it is read for the
           impersonated client. */
        SetLastError(ThreadIsImpersonating() ? ERROR_INSUFFICIENT_BUFFER : EXNLS_ERROR_CANNOT_COPY);
        return 0;
    }
    return ExNlsWideLength(userName) + 1;
}

/*---------------------------------------------------------------------------
  ResolveLocaleName (Windows 7)
---------------------------------------------------------------------------*/
/* The specific locale a neutral language stands for, as Windows Vista's
   CheckSpecialLocales takes a language-only LCID to a locale (77E39ACC):
   Chinese to Chinese (PRC), Chinese (Traditional) to Taiwan, Irish to
   Ireland, Bosnian and Serbian to their Latin locales, any other language to
   its default sublanguage. A locale whose name carries an alternate sort
   ("es-ES_tradnl" for Spanish's default sublanguage) resolves to the same
   locale with the default sort. NULL when this machine has none of them. */
static const EXNLS_VISTA_LOCALE *DefaultLocaleOfNeutral(WORD languageId)
{
    const EXNLS_VISTA_LOCALE *entry;
    LCID specific;
    const WCHAR *name;
    WCHAR defaultSortName[EXNLS_LOCALE_NAME_MAX_LENGTH];
    int i;

    switch (languageId) {
    case 0x0004: specific = 0x0804; break;   /* zh-Hans -> zh-CN      */
    case 0x7C04: specific = 0x0404; break;   /* zh-Hant -> zh-TW      */
    case 0x003C: specific = 0x083C; break;   /* ga      -> ga-IE      */
    case 0x781A: specific = 0x141A; break;   /* bs      -> bs-Latn-BA */
    case 0x7C1A: specific = 0x081A; break;   /* sr      -> sr-Latn-CS */
    default:     specific = (LCID)(languageId & 0x03FFU) | SUBLANG_DEFAULT_BITS; break;
    }
    entry = ExNlsVistaLocaleByLcid(specific);
    if (entry == NULL) {
        /* A language whose default sublanguage Windows Vista does not define
           (Tamazight: tzm-Latn-DZ is 0x085F): its first locale. */
        for (i = 0; i < g_exNlsVistaLocaleCount; i++) {
            if ((g_exNlsVistaLocales[i].lcid & 0x03FFUL) == (DWORD)(languageId & 0x03FFU) &&
                SORT_OF(g_exNlsVistaLocales[i].lcid) == 0) {
                entry = &g_exNlsVistaLocales[i];
                break;
            }
        }
        if (entry == NULL) return NULL;
    }
    name = ExNlsVistaString(entry->name);
    for (i = 0; name[i] != 0 && name[i] != '_' && i < EXNLS_LOCALE_NAME_MAX_LENGTH - 1; i++)
        defaultSortName[i] = name[i];
    defaultSortName[i] = 0;
    if (name[i] == '_') entry = VistaLocaleByName(defaultSortName);
    if (entry == NULL || ExNlsResolveLocale(entry->lcid) != entry->lcid) return NULL;
    return entry;
}

int WINAPI ExNlsResolveLocaleName(LPCWSTR nameToResolve, LPWSTR localeName, int size)
{
    WCHAR candidate[EXNLS_LOCALE_NAME_MAX_LENGTH];
    const WCHAR *result = L"";
    const EXNLS_VISTA_LOCALE *entry = NULL;
    int length, needed, i;

    /* NULL resolves the user's locale. */
    if (nameToResolve == NULL) {
        const WCHAR *userName = NameOfDefaultLocale(GetUserDefaultLCID());
        if (userName == NULL) userName = NameOfDefaultLocale(GetSystemDefaultLCID());
        if (userName != NULL) result = userName;
    } else if (nameToResolve[0] != 0) {
        /* A language tag holds letters, digits and the separators only. */
        if (!LocaleNameIsSafe(nameToResolve)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
        for (length = 0; nameToResolve[length] != 0; length++) candidate[length] = nameToResolve[length];
        candidate[length] = 0;
        /* The longest prefix, cut at a '-' or '_', that is a locale this
           machine serves or a neutral language with a default locale:
           "en-Latn-RU" -> "en" -> "en-US", "zh-Hant-XX" -> "zh-Hant" -> "zh-TW". */
        for (;;) {
            LCID locale = ExNlsLocaleFromName(candidate);
            if (locale != 0 && locale != EXNLS_LOCALE_INVARIANT) {
                entry = ExNlsVistaLocaleByLcid(locale);
            } else {
                const EXNLS_VISTA_NEUTRAL *neutral = VistaNeutralByName(candidate);
                if (neutral != NULL) entry = DefaultLocaleOfNeutral(neutral->langId);
            }
            if (entry != NULL) break;
            for (i = length - 1; i > 0 && candidate[i] != '-' && candidate[i] != '_'; i--) { }
            if (i <= 0) break;
            candidate[i] = 0;
            length = i;
        }
        if (entry != NULL) result = ExNlsVistaString(entry->name);
    }
    /* No match resolves to "" (the invariant locale's name); the invariant's
       own name, "", resolves to itself. Size 0 asks for the size. */
    needed = ExNlsWideLength(result) + 1;
    if (size == 0) return needed;
    if (localeName == NULL || size < needed) {
        if (localeName != NULL && size > 0) CopyCountedString(localeName, size, result);
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    CopyCountedString(localeName, size, result);
    return needed;
}

/*---------------------------------------------------------------------------
  EnumSystemLocalesEx
---------------------------------------------------------------------------*/
typedef BOOL (CALLBACK *LOCALE_ENUMPROCEX)(LPWSTR name, DWORD flags, LPARAM parameter);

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

/* KEY_VALUE_FULL_INFORMATION (KeyValueFullInformation, class 1). */
typedef struct _NLS_KEY_VALUE_FULL_INFORMATION {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataOffset;
    ULONG DataLength;
    ULONG NameLength;
    WCHAR Name[1];
} NLS_KEY_VALUE_FULL_INFORMATION;

#define NLS_OBJ_CASE_INSENSITIVE     0x00000040UL
#define NLS_KEY_READ                 0x00020019UL
#define NLS_KEY_VALUE_FULL_CLASS     1UL
#define NLS_REG_SZ                   1UL
#define NLS_STATUS_NO_MORE_ENTRIES   ((NTSTATUS)0x8000001AL)
#define NLS_ENUM_BUFFER_BYTES        0x214   /* Windows Vista's buffer */
#define NLS_LCID_VALUE_NAME_BYTES    16      /* "00000409": eight hexadecimal digits */

static const WCHAR g_nlsLocaleKey[] =
    L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Nls\\Locale";
static const WCHAR g_nlsAlternateSortsKey[] =
    L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Nls\\Locale\\Alternate Sorts";
static const WCHAR g_nlsLanguageGroupsKey[] =
    L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Nls\\Language Groups";

static HANDLE OpenMachineKey(const WCHAR *path)
{
    const EXNLS_NTDLL_REGISTRY *ntdll = ExNlsNtdllRegistry();
    NLS_UNICODE_STRING keyName;
    NLS_OBJECT_ATTRIBUTES attributes;
    HANDLE key = NULL;
    int length = ExNlsWideLength(path);
    if (ntdll->NtOpenKey == NULL) return NULL;
    keyName.Buffer = (PWSTR)path;
    keyName.Length = (USHORT)(length * sizeof(WCHAR));
    keyName.MaximumLength = (USHORT)((length + 1) * sizeof(WCHAR));
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &keyName;
    attributes.Attributes = NLS_OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    return ntdll->NtOpenKey(&key, NLS_KEY_READ, &attributes) >= 0 ? key : NULL;
}

/* A hexadecimal string of `count` characters (all of them, or up to a NUL
   when count is -1) as a number; FALSE on any other character. */
static BOOL ParseHexadecimal(const WCHAR *text, int count, DWORD *value)
{
    int i;
    *value = 0;
    for (i = 0; count < 0 ? text[i] != 0 : i < count; i++) {
        WCHAR c = text[i];
        DWORD digit;
        if (c >= '0' && c <= '9') digit = (DWORD)(c - '0');
        else if (c >= 'a' && c <= 'f') digit = (DWORD)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') digit = (DWORD)(c - 'A' + 10);
        else return FALSE;
        *value = (*value << 4) | digit;
    }
    return i > 0;
}

/* Windows Vista's installed test: the value's data names a language group
   (hexadecimal) whose value under Nls\Language Groups is "1". */
static BOOL LanguageGroupInstalled(HANDLE languageGroupsKey, const WCHAR *group, ULONG groupBytes)
{
    const EXNLS_NTDLL_REGISTRY *ntdll = ExNlsNtdllRegistry();
    NLS_UNICODE_STRING valueName;
    ULONG information[64];
    ULONG returned = 0;
    struct { ULONG TitleIndex, Type, DataLength; WCHAR Data[1]; } *partial = (void *)information;
    WCHAR groupName[16];
    DWORD groupNumber;
    int units = (int)(groupBytes / sizeof(WCHAR)), i;

    if (groupBytes <= sizeof(WCHAR)) return FALSE;          /* Windows Vista: more than one WCHAR */
    while (units > 0 && group[units - 1] == 0) units--;
    if (units <= 0 || units >= 16) return FALSE;
    for (i = 0; i < units; i++) groupName[i] = group[i];
    groupName[units] = 0;
    if (!ParseHexadecimal(groupName, -1, &groupNumber) || groupNumber == 0) return FALSE;
    valueName.Buffer = groupName;
    valueName.Length = (USHORT)(units * sizeof(WCHAR));
    valueName.MaximumLength = (USHORT)((units + 1) * sizeof(WCHAR));
    if (ntdll->NtQueryValueKey(languageGroupsKey, &valueName, 2 /* KeyValuePartialInformation */,
                               partial, sizeof(information), &returned) < 0)
        return FALSE;
    /* "1" and its terminator. */
    return partial->DataLength > 2 && partial->Data[0] == '1' && partial->Data[1] == 0;
}

BOOL WINAPI ExNlsEnumSystemLocalesEx(LOCALE_ENUMPROCEX enumProc, DWORD flags, LPARAM parameter, LPVOID reserved)
{
    const EXNLS_NTDLL_REGISTRY *ntdll = ExNlsNtdllRegistry();
    HANDLE localeKey, alternateSortsKey, languageGroupsKey;
    HANDLE passKeys[2];
    int passCount = 0, pass;
    BOOL installedOnly, keepGoing = TRUE;
    ULONG information[NLS_ENUM_BUFFER_BYTES / sizeof(ULONG) + 1];
    NLS_KEY_VALUE_FULL_INFORMATION *value = (NLS_KEY_VALUE_FULL_INFORMATION *)information;

    if (reserved != NULL || enumProc == NULL) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags == EXNLS_LOCALE_ALL) flags = EXNLS_LOCALE_VISTA_ENUM_FLAGS;
    if (flags & ~EXNLS_LOCALE_VISTA_ENUM_FLAGS) { SetLastError(EXNLS_ERROR_INVALID_FLAGS); return FALSE; }
    installedOnly = (flags & EXNLS_LOCALE_WINDOWS) != 0;

    /* Windows Vista opens the three Nls keys first; any failure is
       ERROR_BADDB. */
    if (ntdll->NtEnumerateValueKey == NULL || ntdll->NtQueryValueKey == NULL || ntdll->NtClose == NULL) {
        SetLastError(EXNLS_ERROR_BADDB);
        return FALSE;
    }
    localeKey = OpenMachineKey(g_nlsLocaleKey);
    alternateSortsKey = OpenMachineKey(g_nlsAlternateSortsKey);
    languageGroupsKey = OpenMachineKey(g_nlsLanguageGroupsKey);
    if (localeKey == NULL || alternateSortsKey == NULL || languageGroupsKey == NULL) {
        if (localeKey) ntdll->NtClose(localeKey);
        if (alternateSortsKey) ntdll->NtClose(alternateSortsKey);
        if (languageGroupsKey) ntdll->NtClose(languageGroupsKey);
        SetLastError(EXNLS_ERROR_BADDB);
        return FALSE;
    }

    /* The Windows locales (Nls\Locale) first, then the alternate sorts. */
    if (flags & EXNLS_LOCALE_WINDOWS) passKeys[passCount++] = localeKey;
    if (flags & EXNLS_LOCALE_ALTERNATE_SORTS) passKeys[passCount++] = alternateSortsKey;

    for (pass = 0; pass < passCount && keepGoing; pass++) {
        HANDLE key = passKeys[pass];
        ULONG index;
        for (index = 0; keepGoing; index++) {
            ULONG returned = 0;
            NTSTATUS status;
            DWORD locale;
            WCHAR name[EXNLS_LOCALE_NAME_MAX_LENGTH];
            const WCHAR *data;

            status = ntdll->NtEnumerateValueKey(key, index, NLS_KEY_VALUE_FULL_CLASS, value,
                                                NLS_ENUM_BUFFER_BYTES, &returned);
            if (status == NLS_STATUS_NO_MORE_ENTRIES) break;
            if (status < 0) { SetLastError(EXNLS_ERROR_BADDB); keepGoing = FALSE; passCount = -1; break; }
            /* A locale value: eight hexadecimal digits naming a REG_SZ. */
            if (value->NameLength != NLS_LCID_VALUE_NAME_BYTES || value->Type != NLS_REG_SZ ||
                !ParseHexadecimal(value->Name, NLS_LCID_VALUE_NAME_BYTES / sizeof(WCHAR), &locale))
                continue;
            data = (const WCHAR *)((const BYTE *)value + value->DataOffset);
            if (installedOnly && !LanguageGroupInstalled(languageGroupsKey, data, value->DataLength))
                continue;
            /* Spanish's traditional sort (0x040A) is "es-ES_tradnl", an
               alternate sort: Windows Vista leaves it out of the Windows
               locales. */
            if (key == localeKey && locale == 0x040AUL) continue;
            if (ExNlsLCIDToLocaleName(locale, name, EXNLS_LOCALE_NAME_MAX_LENGTH, 0) == 0) continue;
            /* The callback goes on with exactly TRUE; anything else ends the
               enumeration, which still succeeds. */
            if (enumProc(name, key == localeKey ? EXNLS_LOCALE_WINDOWS : EXNLS_LOCALE_ALTERNATE_SORTS,
                         parameter) != TRUE)
                keepGoing = FALSE;
        }
    }
    /* LOCALE_SUPPLEMENTAL: the custom locales of Nls\CustomLocale, which
       Windows 2000 has no way to define -- there are none to report. */

    ntdll->NtClose(localeKey);
    ntdll->NtClose(alternateSortsKey);
    ntdll->NtClose(languageGroupsKey);
    return passCount >= 0;
}
