/*===========================================================================
  exnls_localeinfo.c -- GetLocaleInfoW/A, IsValidLocale and
                        GetCalendarInfoW/A for Windows XP's invariant locale
                        (and, for every locale, the types Windows XP and
                        Vista added after Windows 2000: exnls_names.c,
                        exnls_namedex.c).

  Each function passes every locale but LOCALE_INVARIANT (0x007F) to the
  genuine Windows 2000 routine unchanged. For the invariant locale it answers
  from Windows XP's data (exnls_invariant_data.c) with Windows XP's contract,
  recorded on XP SP3 (test/nlsinvariant_xp.h):

  GetLocaleInfoW (kernel32 5.1.2600.5512 special-cases exactly 0x007F and
  uses a hash node built for it at start-up):
    * a negative size, or a NULL buffer with a non-zero size:
      ERROR_INVALID_PARAMETER;
    * a type Windows XP does not know (LOCALE_* bits removed):
      ERROR_INVALID_FLAGS;
    * LOCALE_FONTSIGNATURE: 16 WCHARs of binary data, no terminator -- even
      with LOCALE_RETURN_NUMBER, which this type ignores;
    * LOCALE_RETURN_NUMBER on a numeric type: the number as a DWORD, result
      2 (WCHARs); on any other type ERROR_INVALID_FLAGS;
    * a string: size 0 asks for the length with the terminator; a smaller
      buffer gives ERROR_INSUFFICIENT_BUFFER;
    * LOCALE_NOUSEROVERRIDE changes nothing (the invariant locale has no
      user data), and neither does LOCALE_USE_CP_ACP on the wide form.
  GetLocaleInfoA converts a string with the locale's code page, 1252 (or
  CP_ACP with LOCALE_USE_CP_ACP); a number is 4 bytes, the signature 32.

  IsValidLocale: LCID_SUPPORTED (or no flag) is TRUE; LCID_INSTALLED reads
  the registry exactly as Windows XP does (Nls\Locale\0000007F, which
  neither Windows XP nor Windows 2000 has: FALSE); any other flag
  combination is FALSE.

  GetCalendarInfoW/A: the invariant locale has the Gregorian calendar only
  (any other calendar: ERROR_INVALID_PARAMETER); CAL_RETURN_NUMBER needs no
  buffer and a value pointer; CAL_ITWODIGITYEARMAX is the user's two-digit
  year setting, which kernel32 keeps per calendar, so it is read through the
  genuine routine (as English's Gregorian calendar, the same setting).
===========================================================================*/
#include "exnls_private.h"

typedef int  (WINAPI *PFN_GetLocaleInfoW)(LCID, LCTYPE, LPWSTR, int);
typedef int  (WINAPI *PFN_GetLocaleInfoA)(LCID, LCTYPE, LPSTR, int);
typedef BOOL (WINAPI *PFN_IsValidLocale)(LCID, DWORD);
typedef int  (WINAPI *PFN_GetCalendarInfoW)(LCID, CALID, CALTYPE, LPWSTR, int, LPDWORD);
typedef int  (WINAPI *PFN_GetCalendarInfoA)(LCID, CALID, CALTYPE, LPSTR, int, LPDWORD);

/*---------------------------------------------------------------------------
  Shared helpers.
---------------------------------------------------------------------------*/
int ExNlsWideLength(const WCHAR *text)
{
    int length = 0;
    while (text[length] != 0) length++;
    return length;
}

int ExNlsReturnWideString(const WCHAR *text, LPWSTR buffer, int size)
{
    int needed = ExNlsWideLength(text) + 1, i;
    if (size == 0) return needed;
    if (size < needed) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    for (i = 0; i < needed; i++) buffer[i] = text[i];
    return needed;
}

int ExNlsReturnAnsiString(const WCHAR *text, UINT codePage, LPSTR buffer, int size)
{
    /* WideCharToMultiByte answers a size query and refuses a short buffer
       (ERROR_INSUFFICIENT_BUFFER) exactly as the locale functions must. */
    return WideCharToMultiByte(codePage, 0, text, ExNlsWideLength(text) + 1, buffer, size, NULL, NULL);
}

UINT ExNlsAnsiCodePage(DWORD flags)
{
    return (flags & EXNLS_LOCALE_USE_CP_ACP) ? CP_ACP : EXNLS_INVARIANT_ANSI_CODE_PAGE;
}

LPWSTR ExNlsAnsiToWide(LPCSTR text, UINT codePage)
{
    LPWSTR wide;
    int units;
    if (text == NULL) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    units = MultiByteToWideChar(codePage, 0, text, -1, NULL, 0);
    if (units == 0) return NULL;
    wide = (LPWSTR)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)units * sizeof(WCHAR));
    if (wide == NULL) { SetLastError(EXNLS_ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (MultiByteToWideChar(codePage, 0, text, -1, wide, units) == 0) {
        DWORD error = GetLastError();
        HeapFree(GetProcessHeap(), 0, wide);
        SetLastError(error);
        return NULL;
    }
    return wide;
}

void ExNlsFree(void *block)
{
    if (block != NULL) HeapFree(GetProcessHeap(), 0, block);
}

/* Store a DWORD where the caller's buffer may not be 4-byte aligned. */
static void StoreNumber(void *target, DWORD number)
{
    BYTE *bytes = (BYTE *)target;
    bytes[0] = (BYTE)number;         bytes[1] = (BYTE)(number >> 8);
    bytes[2] = (BYTE)(number >> 16); bytes[3] = (BYTE)(number >> 24);
}

/*---------------------------------------------------------------------------
  GetLocaleInfoW / GetLocaleInfoA
---------------------------------------------------------------------------*/
static int InvariantGetLocaleInfoW(LCTYPE localeType, LPWSTR data, int size)
{
    DWORD baseType = localeType & ~EXNLS_LOCALE_TYPE_FLAGS;
    const EXNLS_ITEM *item;
    int i;

    if (size < 0 || (data == NULL && size != 0)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }

    if (baseType == EXNLS_LOCALE_FONTSIGNATURE) {
        if (size == 0) return EXNLS_FONTSIGNATURE_UNITS;
        if (size < EXNLS_FONTSIGNATURE_UNITS) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
        for (i = 0; i < EXNLS_FONTSIGNATURE_UNITS; i++) data[i] = g_exNlsInvariantFontSignature[i];
        return EXNLS_FONTSIGNATURE_UNITS;
    }

    item = ExNlsInvariantLocaleItem(baseType);
    if (item == NULL) { SetLastError(EXNLS_ERROR_INVALID_FLAGS); return 0; }

    if (localeType & EXNLS_LOCALE_RETURN_NUMBER) {
        const int numberUnits = (int)(sizeof(DWORD) / sizeof(WCHAR));
        if (!item->isNumber) { SetLastError(EXNLS_ERROR_INVALID_FLAGS); return 0; }
        if (size == 0) return numberUnits;
        if (size < numberUnits) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
        StoreNumber(data, item->number);
        return numberUnits;
    }
    return ExNlsReturnWideString(item->text, data, size);
}

static int InvariantGetLocaleInfoA(LCTYPE localeType, LPSTR data, int size)
{
    DWORD baseType = localeType & ~EXNLS_LOCALE_TYPE_FLAGS;
    const EXNLS_ITEM *item;
    int i;

    if (size < 0 || (data == NULL && size != 0)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }

    if (baseType == EXNLS_LOCALE_FONTSIGNATURE) {
        const int signatureBytes = EXNLS_FONTSIGNATURE_UNITS * (int)sizeof(WCHAR);
        const BYTE *signature = (const BYTE *)g_exNlsInvariantFontSignature;
        if (size == 0) return signatureBytes;
        if (size < signatureBytes) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
        for (i = 0; i < signatureBytes; i++) data[i] = (char)signature[i];
        return signatureBytes;
    }

    item = ExNlsInvariantLocaleItem(baseType);
    if (item == NULL) { SetLastError(EXNLS_ERROR_INVALID_FLAGS); return 0; }

    if (localeType & EXNLS_LOCALE_RETURN_NUMBER) {
        const int numberBytes = (int)sizeof(DWORD);
        if (!item->isNumber) { SetLastError(EXNLS_ERROR_INVALID_FLAGS); return 0; }
        if (size == 0) return numberBytes;
        if (size < numberBytes) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
        StoreNumber(data, item->number);
        return numberBytes;
    }
    return ExNlsReturnAnsiString(item->text, ExNlsAnsiCodePage(localeType), data, size);
}

/* TRUE when Windows XP's invariant locale data answers this type itself
   (the invariant locale keeps Windows XP's answers wherever XP has one --
   LOCALE_IGEOID included; the types Vista added come from exnls_names.c). */
static BOOL InvariantKnowsType(LCTYPE localeType)
{
    DWORD baseType = localeType & ~EXNLS_LOCALE_TYPE_FLAGS;
    return baseType == EXNLS_LOCALE_FONTSIGNATURE || ExNlsInvariantLocaleItem(baseType) != NULL;
}

int WINAPI ExNlsGetLocaleInfoW(LCID locale, LCTYPE localeType, LPWSTR data, int size)
{
    PFN_GetLocaleInfoW native;
    int result;
    if (locale == EXNLS_LOCALE_INVARIANT && InvariantKnowsType(localeType))
        return InvariantGetLocaleInfoW(localeType, data, size);
    /* The types Windows XP and Vista added (LOCALE_IGEOID, LOCALE_SNAME ..
       LOCALE_SLANGDISPLAYNAME), for every locale. */
    if (ExNlsVistaLocaleInfoW(locale, localeType, data, size, &result)) return result;
    if (locale == EXNLS_LOCALE_INVARIANT) return InvariantGetLocaleInfoW(localeType, data, size);
    native = (PFN_GetLocaleInfoW)ExNlsNative(ExNlsNativeGetLocaleInfoW);
    return native ? native(locale, localeType, data, size) : 0;
}

int WINAPI ExNlsGetLocaleInfoA(LCID locale, LCTYPE localeType, LPSTR data, int size)
{
    PFN_GetLocaleInfoA native;
    int result;
    if (locale == EXNLS_LOCALE_INVARIANT && InvariantKnowsType(localeType))
        return InvariantGetLocaleInfoA(localeType, data, size);
    if (ExNlsVistaLocaleInfoA(locale, localeType, data, size, &result)) return result;
    if (locale == EXNLS_LOCALE_INVARIANT) return InvariantGetLocaleInfoA(localeType, data, size);
    native = (PFN_GetLocaleInfoA)ExNlsNative(ExNlsNativeGetLocaleInfoA);
    return native ? native(locale, localeType, data, size) : 0;
}

/*---------------------------------------------------------------------------
  IsValidLocale
---------------------------------------------------------------------------*/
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

typedef struct _NLS_KEY_VALUE_PARTIAL_INFORMATION {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    BYTE  Data[1];
} NLS_KEY_VALUE_PARTIAL_INFORMATION;

#define NLS_OBJ_CASE_INSENSITIVE           0x00000040UL
#define NLS_KEY_READ                       0x00020019UL
#define NLS_KEY_VALUE_PARTIAL_INFORMATION_CLASS 2UL   /* KeyValuePartialInformation */
#define NLS_REG_SZ                         1UL
#define NLS_VALUE_BUFFER_BYTES             128

static void InitCountedString(NLS_UNICODE_STRING *target, const WCHAR *text)
{
    int length = ExNlsWideLength(text);
    target->Buffer = (PWSTR)text;
    target->Length = (USHORT)(length * sizeof(WCHAR));
    target->MaximumLength = (USHORT)((length + 1) * sizeof(WCHAR));
}

/* Read a REG_SZ value of an HKLM key through ntdll (no advapi32 here: this
   module is loaded into csrss.exe). Returns its length in WCHARs (0 when
   missing, empty or not a string), the text NUL-terminated in value. */
static int ReadMachineString(const WCHAR *keyPath, const WCHAR *valueName, WCHAR *value, int valueCapacity)
{
    const EXNLS_NTDLL_REGISTRY *ntdll = ExNlsNtdllRegistry();
    NLS_UNICODE_STRING keyName, name;
    NLS_OBJECT_ATTRIBUTES attributes;
    ULONG information[NLS_VALUE_BUFFER_BYTES / sizeof(ULONG)];
    NLS_KEY_VALUE_PARTIAL_INFORMATION *partial = (NLS_KEY_VALUE_PARTIAL_INFORMATION *)information;
    ULONG returned = 0;
    HANDLE key = NULL;
    int units = 0, i;

    if (ntdll->NtOpenKey == NULL || ntdll->NtQueryValueKey == NULL || ntdll->NtClose == NULL) return 0;
    InitCountedString(&keyName, keyPath);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &keyName;
    attributes.Attributes = NLS_OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (ntdll->NtOpenKey(&key, NLS_KEY_READ, &attributes) < 0) return 0;
    InitCountedString(&name, valueName);
    if (ntdll->NtQueryValueKey(key, &name, NLS_KEY_VALUE_PARTIAL_INFORMATION_CLASS, partial,
                               sizeof(information), &returned) >= 0 &&
        partial->Type == NLS_REG_SZ) {
        units = (int)(partial->DataLength / sizeof(WCHAR));
        while (units > 0 && ((const WCHAR *)partial->Data)[units - 1] == 0) units--;
        if (units >= valueCapacity) units = valueCapacity - 1;
        for (i = 0; i < units; i++) value[i] = ((const WCHAR *)partial->Data)[i];
    }
    value[units] = 0;
    ntdll->NtClose(key);
    return units;
}

/* Windows XP's LCID_INSTALLED test for the invariant locale: the locale's
   language group, named by the "0000007F" value of Nls\Locale (or of
   Nls\Locale\Alternate Sorts), must be installed ("1" under Nls\Language
   Groups). Neither Windows XP nor Windows 2000 registers that value, so this
   is FALSE on both unless an administrator adds it -- in which case both
   follow it alike. */
static BOOL InvariantLocaleIsInstalled(void)
{
    static const WCHAR localeKey[] =
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Nls\\Locale";
    static const WCHAR alternateSortsKey[] =
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Nls\\Locale\\Alternate Sorts";
    static const WCHAR languageGroupsKey[] =
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Nls\\Language Groups";
    static const WCHAR invariantValueName[] = L"0000007F";
    WCHAR group[16], installed[16];
    int length, i;

    DWORD groupNumber = 0;

    length = ReadMachineString(localeKey, invariantValueName, group, 16);
    if (length == 0) length = ReadMachineString(alternateSortsKey, invariantValueName, group, 16);
    if (length == 0) return FALSE;
    /* The value names the language group in hexadecimal; group 0 is none.
       The group's own value under Language Groups has the same name. */
    for (i = 0; i < length; i++) {
        WCHAR c = group[i];
        DWORD digit;
        if (c >= '0' && c <= '9') digit = (DWORD)(c - '0');
        else if (c >= 'a' && c <= 'f') digit = (DWORD)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') digit = (DWORD)(c - 'A' + 10);
        else return FALSE;
        groupNumber = (groupNumber << 4) | digit;
    }
    if (groupNumber == 0) return FALSE;
    if (ReadMachineString(languageGroupsKey, group, installed, 16) != 1) return FALSE;
    return installed[0] == '1';
}

BOOL WINAPI ExNlsIsValidLocale(LCID locale, DWORD flags)
{
    PFN_IsValidLocale native;
    if (locale == EXNLS_LOCALE_INVARIANT) {
        /* Windows XP: exactly one of LCID_INSTALLED / LCID_SUPPORTED, or none. */
        if ((flags & ~(EXNLS_LCID_INSTALLED | EXNLS_LCID_SUPPORTED)) != 0 ||
            flags == (EXNLS_LCID_INSTALLED | EXNLS_LCID_SUPPORTED))
            return FALSE;
        if (flags & EXNLS_LCID_INSTALLED) return InvariantLocaleIsInstalled();
        return TRUE;                                     /* the locale itself always exists */
    }
    native = (PFN_IsValidLocale)ExNlsNative(ExNlsNativeIsValidLocale);
    return native ? native(locale, flags) : FALSE;
}

/*---------------------------------------------------------------------------
  GetCalendarInfoW / GetCalendarInfoA
---------------------------------------------------------------------------*/
/* Validate an invariant-locale request. Returns the calendar item (or NULL
   for CAL_ITWODIGITYEARMAX, *readSetting set), or NULL with the error set. */
static const EXNLS_ITEM *CheckInvariantCalendarRequest(CALID calendar, CALTYPE calendarType, const void *data,
                                                       int size, const DWORD *value, BOOL *readSetting)
{
    DWORD baseType = calendarType & ~EXNLS_CAL_TYPE_FLAGS;
    const EXNLS_ITEM *item;

    *readSetting = FALSE;
    if (calendar != EXNLS_CAL_GREGORIAN) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    if (calendarType & EXNLS_CAL_RETURN_NUMBER) {
        if (data != NULL || size != 0 || value == NULL) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    } else if (size < 0 || (data == NULL && size != 0)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    if (baseType == EXNLS_CAL_ITWODIGITYEARMAX) { *readSetting = TRUE; return NULL; }
    item = ExNlsInvariantCalendarItem(baseType);
    if (item == NULL || ((calendarType & EXNLS_CAL_RETURN_NUMBER) && !item->isNumber)) {
        SetLastError(EXNLS_ERROR_INVALID_FLAGS);
        return NULL;
    }
    return item;
}

int WINAPI ExNlsGetCalendarInfoW(LCID locale, CALID calendar, CALTYPE calendarType, LPWSTR data, int size,
                                 LPDWORD value)
{
    PFN_GetCalendarInfoW native;
    const EXNLS_ITEM *item;
    BOOL readSetting;
    int result;

    /* The calendar types Windows Vista added (CAL_SSHORTESTDAYNAME1..7),
       for every locale. */
    if (ExNlsVistaCalendarInfoW(locale, calendar, calendarType, data, size, value, &result)) return result;
    if (locale != EXNLS_LOCALE_INVARIANT) {
        native = (PFN_GetCalendarInfoW)ExNlsNative(ExNlsNativeGetCalendarInfoW);
        return native ? native(locale, calendar, calendarType, data, size, value) : 0;
    }
    item = CheckInvariantCalendarRequest(calendar, calendarType, data, size, value, &readSetting);
    if (readSetting) {
        native = (PFN_GetCalendarInfoW)ExNlsNative(ExNlsNativeGetCalendarInfoW);
        if (native == NULL) return 0;
        return native(EXNLS_LOCALE_DEFAULT_SORT, EXNLS_CAL_GREGORIAN, calendarType & ~EXNLS_CAL_USE_CP_ACP,
                      data, size, value);
    }
    if (item == NULL) return 0;
    if (calendarType & EXNLS_CAL_RETURN_NUMBER) {
        *value = item->number;
        return (int)(sizeof(DWORD) / sizeof(WCHAR));
    }
    return ExNlsReturnWideString(item->text, data, size);
}

int WINAPI ExNlsGetCalendarInfoA(LCID locale, CALID calendar, CALTYPE calendarType, LPSTR data, int size,
                                 LPDWORD value)
{
    PFN_GetCalendarInfoA native;
    const EXNLS_ITEM *item;
    BOOL readSetting;
    int result;

    if (ExNlsVistaCalendarInfoA(locale, calendar, calendarType, data, size, value, &result)) return result;
    if (locale != EXNLS_LOCALE_INVARIANT) {
        native = (PFN_GetCalendarInfoA)ExNlsNative(ExNlsNativeGetCalendarInfoA);
        return native ? native(locale, calendar, calendarType, data, size, value) : 0;
    }
    item = CheckInvariantCalendarRequest(calendar, calendarType, data, size, value, &readSetting);
    if (readSetting) {
        native = (PFN_GetCalendarInfoA)ExNlsNative(ExNlsNativeGetCalendarInfoA);
        if (native == NULL) return 0;
        return native(EXNLS_LOCALE_DEFAULT_SORT, EXNLS_CAL_GREGORIAN, calendarType, data, size, value);
    }
    if (item == NULL) return 0;
    if (calendarType & EXNLS_CAL_RETURN_NUMBER) {
        *value = item->number;
        return (int)sizeof(DWORD);
    }
    return ExNlsReturnAnsiString(item->text, ExNlsAnsiCodePage(calendarType), data, size);
}
