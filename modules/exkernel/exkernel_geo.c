/*============================================================================
 * exkernel_geo.c -- Windows XP's geographical-location functions for
 *                   Windows 2000: GetGeoInfoW / GetGeoInfoA, GetUserGeoID,
 *                   SetUserGeoID and EnumSystemGeoID.
 *
 * WHAT WINDOWS XP DOES (kernel32 5.1.2600.5512, read with its symbols):
 * the functions read Windows XP's geo.nls -- 260 nations and their locales
 * (GetGeoFileInfo 7C87DAC9 maps it through csrss's NLS section 12) -- and the
 * user's choice under HKCU\Control Panel\International\Geo:
 *
 *   GetGeoInfoW(Location, GeoType, lpGeoData, cchData, LangId)   7C879867
 *     * LangId must name a locale: the system's, LOCALE_INVARIANT (7Fh) or
 *       LOCALE_SYSTEM_DEFAULT (800h) as they are, 0 or LOCALE_USER_DEFAULT
 *       (400h) the user's default locale, a primary language alone its
 *       default sublanguage; anything that is not a locale Windows has (the
 *       sort-ID bits above 0xFFFFF set included) is ERROR_INVALID_PARAMETER --
 *       as is cchData < 0, or lpGeoData NULL with cchData > 0;
 *     * Location GEOID_NOT_AVAILABLE (-1): 0, no error set; a GEOID not in
 *       the table (binary search over its order): ERROR_INVALID_PARAMETER;
 *     * GEO_NATION: the GEOID in decimal, for a nation only (anything else:
 *       0, no error set); GEO_LATITUDE / GEO_LONGITUDE / GEO_ISO2 / GEO_ISO3:
 *       the location's strings; GEO_RFC1766: the locale's ISO 639 language
 *       name, "-", the ISO 3166 code, in lower case ("en-us"); GEO_LCID: the
 *       locale the location has for the language (GetGeoLCID), else the
 *       language's own, as 8 hexadecimal digits; GEO_FRIENDLYNAME /
 *       GEO_OFFICIALNAME: kernel32's string resources of the location (see
 *       below); GEO_TIMEZONES / GEO_OFFICIALLANGUAGES (10, 11): 0, no error
 *       set; any other type: ERROR_INVALID_FLAGS;
 *     * the answer is the string with its NUL: its length when cchData is 0,
 *       ERROR_INSUFFICIENT_BUFFER when it does not fit.
 *   GetGeoInfoA                                                    7C876862
 *     GetGeoInfoW into an 80-character buffer, then WideCharToMultiByte
 *     (CP_ACP) into the caller's buffer.
 *   GetUserGeoID(GeoClass)                                         7C8379A6
 *     GEOCLASS_NATION (16) reads the value "Nation", GEOCLASS_REGION (14)
 *     "Region", of HKCU\Control Panel\International\Geo (opened under the
 *     calling thread's user: RtlOpenCurrentUser), as a number (ntdll's
 *     _wtol); another class, or a value that is not there:
 *     GEOID_NOT_AVAILABLE; a key that cannot be opened: GEOID_NOT_AVAILABLE
 *     and ERROR_BADDB.
 *   SetUserGeoID(GeoId)                                            7C879C7C
 *     the GEOID looked up in the table (the same binary search); a nation is
 *     written as "Nation", a region as "Region" (the key created when
 *     needed), the GEOID in decimal as a REG_SZ; a GEOID not in the table, of
 *     another class, or a key or value that cannot be written: FALSE, the last
 *     error left as it was.
 *   EnumSystemGeoID(GeoClass, ParentGeoId, lpGeoEnumProc)          7C879BF9
 *     lpGeoEnumProc NULL: ERROR_INVALID_PARAMETER; GeoClass other than
 *     GEOCLASS_NATION: ERROR_INVALID_FLAGS; otherwise the procedure is called
 *     with each nation's GEOID in the table's order (ParentGeoId is not
 *     looked at) until it returns FALSE; TRUE.
 *
 * WHAT IS WINDOWS 2000'S HERE: Windows 2000 has neither the functions nor
 * geo.nls. The table is Windows XP SP3's own, every record and in its order
 * (exkernel_geo_data.c, generated from the user's XP SP3 geo.nls by
 * tools/gen_exkernel_geo.py); the locales, the user's default locale and the
 * registry are the machine's own (GetLocaleInfoW, IsValidLocale,
 * GetUserDefaultLCID, Windows 2000's ntdll registry services), so the answers
 * follow the machine's language like XP's.
 *
 * Not yet: GEO_FRIENDLYNAME and GEO_OFFICIALNAME. On Windows XP the location
 * names are string resources of kernel32.dll itself, translated in every
 * language edition (GetStringTableEntry, strings 4 and 5 of the location's
 * block). Windows 2000's kernel32 carries no such strings, so there is no name
 * to give: the answer is Windows XP's own for a location without one,
 * ERROR_INVALID_PARAMETER (DEFERRED_LOWLEVEL.md, "Geographical locations").
 *============================================================================*/
#include "excore.h"
#include "exkernel_geo.h"

typedef USHORT LANGID;                    /* a language: primary | sublanguage << 10 */
typedef DWORD  LCID;                      /* a locale: LANGID | sort ID << 16        */

__declspec(dllimport) VOID WINAPI SetLastError(DWORD dwErrCode);
__declspec(dllimport) LCID WINAPI GetUserDefaultLCID(void);
__declspec(dllimport) LCID WINAPI GetSystemDefaultLCID(void);
__declspec(dllimport) BOOL WINAPI IsValidLocale(LCID locale, DWORD flags);
__declspec(dllimport) INT  WINAPI GetLocaleInfoW(LCID locale, DWORD type, LPWSTR data, INT cchData);
__declspec(dllimport) INT  WINAPI WideCharToMultiByte(UINT codePage, DWORD flags, LPCWSTR wide, INT wideCount,
                                                     LPSTR narrow, INT narrowCount, LPCSTR defaultChar,
                                                     PBOOL usedDefaultChar);

#define ERROR_INVALID_FLAGS_         1004
#define ERROR_INSUFFICIENT_BUFFER_   122
#define ERROR_BADDB_                 1009

/* GEOTYPE (winnls.h). */
#define GEO_NATION                   1
#define GEO_LATITUDE                 2
#define GEO_LONGITUDE                3
#define GEO_ISO2                     4
#define GEO_ISO3                     5
#define GEO_RFC1766                  6
#define GEO_LCID                     7
#define GEO_FRIENDLYNAME             8
#define GEO_OFFICIALNAME             9
#define GEO_TIMEZONES                10
#define GEO_OFFICIALLANGUAGES        11

/* GEOCLASS (winnls.h), and GEOID_NOT_AVAILABLE. */
#define GEOCLASS_NATION              16
#define GEOCLASS_REGION              14
#define GEOID_NOT_AVAILABLE          (-1)

#define LOCALE_INVARIANT_            0x007F
#define LOCALE_SYSTEM_DEFAULT_       0x0800
#define LOCALE_USER_DEFAULT_         0x0400
#define SUBLANG_DEFAULT_BITS         0x0400   /* SUBLANG_DEFAULT << 10                     */
#define PRIMARY_LANGUAGE_MASK        0x03FF
#define SUBLANGUAGE_MASK             0xFC00
#define LCID_BEYOND_SORT_ID          0xFFF00000u
#define LCID_SUPPORTED_              0x00000002
#define LOCALE_SISO639LANGNAME_      0x00000059
#define CP_ACP_                      0

/* Windows XP's work buffer: 80 characters ([ebp-0A4h] in both functions). */
#define GEO_TEXT_CHARACTERS          0x50

/*----------------------------------------------------------------------------
 * The table.
 *--------------------------------------------------------------------------*/

/* Windows XP's binary search over the location records, in the table's
 * order and with its signed comparisons: the record of `geoId`, or NULL. */
static const EXK_GEO_LOCATION *FindLocation(LONG geoId)
{
    LONG low = 0, high = (LONG)g_exkGeoLocationCount - 1, middle = high >> 1;
    while (low <= high) {
        LONG candidate = g_exkGeoLocations[middle].GeoId;
        if (geoId == candidate) return &g_exkGeoLocations[middle];
        if (geoId > candidate) low = middle + 1;
        else high = middle - 1;
        middle = (low + high) >> 1;
    }
    return NULL;
}

/* Windows XP's GetGeoLCID (7C8797E0): the first LCID record of the location,
 * then the run of its records that follows, for the language's. 0: none. */
static LCID GeoLocaleForLanguage(LONG geoId, LANGID langId)
{
    ULONG index = 0;
    while (index < g_exkGeoLcidCount && g_exkGeoLcids[index].GeoId != geoId) index++;
    for (; index < g_exkGeoLcidCount && g_exkGeoLcids[index].GeoId == geoId; index++)
        if (g_exkGeoLcids[index].LangId == langId) return g_exkGeoLcids[index].Lcid;
    return 0;
}

/* Does LangId name a locale, as GetGeoInfoW's opening checks decide? */
static BOOL GeoLanguageIsValid(LANGID langId)
{
    LCID systemLocale = GetSystemDefaultLCID(), locale;
    if ((LCID)langId == systemLocale || langId == LOCALE_INVARIANT_ || langId == LOCALE_SYSTEM_DEFAULT_)
        return TRUE;
    if (langId == 0 || langId == LOCALE_USER_DEFAULT_) locale = GetUserDefaultLCID();
    else if (langId & SUBLANGUAGE_MASK) locale = langId;
    else locale = (LCID)(langId & PRIMARY_LANGUAGE_MASK) | SUBLANG_DEFAULT_BITS;
    if (locale == systemLocale) return TRUE;
    if (locale & LCID_BEYOND_SORT_ID) return FALSE;
    return IsValidLocale(locale, LCID_SUPPORTED_);
}

/* `value` in `base` (10 or 16) into `text`, at least `minimumDigits` digits
 * (zero-padded), upper-case hexadecimal: Windows XP's NlsConvertIntegerToString
 * over RtlIntegerToUnicodeString. */
static void FormatUnsigned(ULONG value, ULONG base, ULONG minimumDigits, WCHAR *text)
{
    static const WCHAR digits[] = L"0123456789ABCDEF";
    WCHAR reversed[16];
    ULONG count = 0, i;
    do {
        reversed[count++] = digits[value % base];
        value /= base;
    } while (value != 0);
    while (count < minimumDigits) reversed[count++] = L'0';
    for (i = 0; i < count; i++) text[i] = reversed[count - 1 - i];
    text[count] = 0;
}

static ULONG WideLength(LPCWSTR text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

/* GetGeoInfoW's common end: the string with its NUL, or its size. */
static INT ReturnGeoString(LPCWSTR text, LPWSTR lpGeoData, INT cchData)
{
    INT needed = (INT)WideLength(text) + 1, i;
    if (cchData == 0) return needed;
    if (cchData < needed) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER_);
        return 0;
    }
    for (i = 0; i < needed - 1; i++) lpGeoData[i] = text[i];
    lpGeoData[needed - 1] = 0;
    return needed;
}

/*----------------------------------------------------------------------------
 * GetGeoInfoW / GetGeoInfoA
 *--------------------------------------------------------------------------*/
INT WINAPI ExKernelGetGeoInfoW(INT Location, DWORD GeoType, LPWSTR lpGeoData,
                               INT cchData, LANGID LangId)
{
    const EXK_GEO_LOCATION *location;
    WCHAR text[GEO_TEXT_CHARACTERS];
    ULONG i;

    for (i = 0; i < GEO_TEXT_CHARACTERS; i++) text[i] = 0;
    if (cchData < 0 || (lpGeoData == NULL && cchData > 0) || !GeoLanguageIsValid(LangId)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (Location == GEOID_NOT_AVAILABLE)
        return 0;                                 /* no location: no answer, no error */
    location = FindLocation(Location);
    if (location == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }

    switch (GeoType) {
    case GEO_NATION:
        if (location->GeoClass != GEOCLASS_NATION) return 0;   /* not a nation: no answer, no error */
        FormatUnsigned((ULONG)location->GeoId, 10, 0, text);
        return ReturnGeoString(text, lpGeoData, cchData);
    case GEO_LATITUDE:  return ReturnGeoString(location->Latitude, lpGeoData, cchData);
    case GEO_LONGITUDE: return ReturnGeoString(location->Longitude, lpGeoData, cchData);
    case GEO_ISO2:      return ReturnGeoString(location->Iso2, lpGeoData, cchData);
    case GEO_ISO3:      return ReturnGeoString(location->Iso3, lpGeoData, cchData);

    case GEO_RFC1766: {
        /* the language's ISO 639 name, its default sublanguage's when the
           locale has none, then "-" and the ISO 3166 code, lower-cased */
        LCID language = (LangId != 0) ? (LCID)LangId : GetUserDefaultLCID();
        ULONG length;
        if (GetLocaleInfoW((LANGID)language, LOCALE_SISO639LANGNAME_, text, GEO_TEXT_CHARACTERS) == 0) {
            LANGID defaultSublanguage = (LANGID)((language & PRIMARY_LANGUAGE_MASK) | SUBLANG_DEFAULT_BITS);
            if (defaultSublanguage != (LANGID)language)
                GetLocaleInfoW(defaultSublanguage, LOCALE_SISO639LANGNAME_, text, GEO_TEXT_CHARACTERS);
        }
        if (text[0] == 0) return 0;               /* no language name: no answer */
        length = WideLength(text);
        text[length++] = L'-';
        for (i = 0; location->Iso2[i] != 0 && length + 1 < GEO_TEXT_CHARACTERS; i++)
            text[length++] = location->Iso2[i];
        text[length] = 0;
        for (i = 0; i < length; i++)              /* _wcslwr: the ASCII letters these names are made of */
            if (text[i] >= L'A' && text[i] <= L'Z') text[i] = (WCHAR)(text[i] + (L'a' - L'A'));
        return ReturnGeoString(text, lpGeoData, cchData);
    }

    case GEO_LCID: {
        /* the location's locale for the language (or its default
           sublanguage), else the language itself as a locale */
        LCID language = (LangId != 0) ? (LCID)LangId : GetUserDefaultLCID();
        LANGID asLanguage = (LANGID)language;
        LANGID defaultSublanguage = (LANGID)((asLanguage & PRIMARY_LANGUAGE_MASK) | SUBLANG_DEFAULT_BITS);
        LCID locale = GeoLocaleForLanguage(location->GeoId, asLanguage);
        if (locale == 0 && defaultSublanguage != asLanguage)
            locale = GeoLocaleForLanguage(location->GeoId, defaultSublanguage);
        if (locale == 0)
            locale = (asLanguage & SUBLANGUAGE_MASK) ? (LCID)asLanguage : (LCID)(asLanguage | SUBLANG_DEFAULT_BITS);
        if (locale == 0) return 0;
        FormatUnsigned(locale, 16, 8, text);
        return ReturnGeoString(text, lpGeoData, cchData);
    }

    case GEO_FRIENDLYNAME:
    case GEO_OFFICIALNAME:
        /* kernel32's own string resources on Windows XP; Windows 2000's
           kernel32 has none (see the file's notes): no name, as XP answers
           for a location without one */
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;

    case GEO_TIMEZONES:
    case GEO_OFFICIALLANGUAGES:
        return 0;                                 /* Windows XP gives no answer and sets no error */

    default:
        SetLastError(ERROR_INVALID_FLAGS_);
        return 0;
    }
}

/*
 * GetGeoInfoA: Windows XP SP3's own (7C876862) -- GetGeoInfoW into an
 * 80-character buffer on the stack, then the answer, terminator included,
 * through WideCharToMultiByte with the ANSI code page into the caller's
 * buffer, whose size in bytes is cchData (0: the size needed). A NULL buffer
 * with a non-zero size is ERROR_INVALID_PARAMETER; a value longer than 80
 * characters fails in GetGeoInfoW (ERROR_INSUFFICIENT_BUFFER), as on XP.
 * ICU's icuuc.dll (Steam, Chromium Embedded) imports it to read the user's
 * region code (GEO_ISO2).
 */
INT WINAPI ExKernelGetGeoInfoA(INT Location, DWORD GeoType, LPSTR lpGeoData, INT cchData, LANGID LangId)
{
    WCHAR wide[GEO_TEXT_CHARACTERS];
    INT count, i;
    for (i = 0; i < GEO_TEXT_CHARACTERS; i++) wide[i] = 0;
    if (lpGeoData == NULL && cchData > 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    count = ExKernelGetGeoInfoW(Location, GeoType, wide, GEO_TEXT_CHARACTERS, LangId);
    if (count == 0) return 0;
    return WideCharToMultiByte(CP_ACP_, 0, wide, count, lpGeoData, cchData, NULL, NULL);
}

/*----------------------------------------------------------------------------
 * The user's choice: HKCU\Control Panel\International\Geo, values "Nation" and
 * "Region", opened as Windows XP's kernel32 opens it (OpenRegKey /
 * CreateRegKey with no base: the calling thread's user, RtlOpenCurrentUser).
 *--------------------------------------------------------------------------*/
#define EXK_GEO_KEY_READ             0x00020019u   /* KEY_READ                */
#define EXK_GEO_KEY_READ_WRITE       0x0002001Fu   /* KEY_READ | KEY_WRITE    */
#define EXK_MAXIMUM_ALLOWED          0x02000000u
#define EXK_GEO_OBJ_CASE_INSENSITIVE 0x00000040u
#define EXK_GEO_REG_SZ               1
#define EXK_GEO_KEY_VALUE_FULL       1             /* KeyValueFullInformation */
#define EXK_GEO_VALUE_BUFFER_BYTES   0x214         /* Windows XP's buffer      */

typedef struct _EXK_GEO_STRING {          /* UNICODE_STRING */
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} EXK_GEO_STRING;

typedef struct _EXK_GEO_OBJECT_ATTRIBUTES {
    ULONG           Length;
    HANDLE          RootDirectory;
    EXK_GEO_STRING *ObjectName;
    ULONG           Attributes;
    PVOID           SecurityDescriptor;
    PVOID           SecurityQualityOfService;
} EXK_GEO_OBJECT_ATTRIBUTES;

typedef struct _EXK_GEO_VALUE_FULL {      /* KEY_VALUE_FULL_INFORMATION's fixed part */
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataOffset;
    ULONG DataLength;
    ULONG NameLength;
} EXK_GEO_VALUE_FULL;

typedef NTSTATUS (WINAPI *PFN_RtlOpenCurrentUser)(ULONG desiredAccess, HANDLE *currentUserKey);
typedef NTSTATUS (WINAPI *PFN_NtOpenKey)(HANDLE *key, ULONG desiredAccess, EXK_GEO_OBJECT_ATTRIBUTES *attributes);
typedef NTSTATUS (WINAPI *PFN_NtCreateKey)(HANDLE *key, ULONG desiredAccess, EXK_GEO_OBJECT_ATTRIBUTES *attributes,
                                           ULONG titleIndex, EXK_GEO_STRING *keyClass, ULONG createOptions,
                                           ULONG *disposition);
typedef NTSTATUS (WINAPI *PFN_NtQueryValueKey)(HANDLE key, EXK_GEO_STRING *valueName, ULONG informationClass,
                                               PVOID information, ULONG length, ULONG *resultLength);
typedef NTSTATUS (WINAPI *PFN_NtSetValueKey)(HANDLE key, EXK_GEO_STRING *valueName, ULONG titleIndex, ULONG type,
                                             PVOID data, ULONG dataSize);
typedef NTSTATUS (WINAPI *PFN_NtClose)(HANDLE handle);
typedef LONG     (__cdecl *PFN_wtol)(LPCWSTR text);

static const WCHAR g_geoKeyName[] = L"Control Panel\\International\\Geo";
static const WCHAR g_nationValue[] = L"Nation";
static const WCHAR g_regionValue[] = L"Region";

static void InitGeoString(EXK_GEO_STRING *string, LPCWSTR text)
{
    string->Buffer = (PWSTR)text;
    string->Length = (USHORT)(WideLength(text) * sizeof(WCHAR));
    string->MaximumLength = (USHORT)(string->Length + sizeof(WCHAR));
}

/* Open (create = FALSE) or create the Geo key under the calling thread's
   user, as Windows XP's OpenRegKey / CreateRegKey do with no base name. */
static NTSTATUS OpenGeoKey(BOOL create, ULONG access, HANDLE *key)
{
    PFN_RtlOpenCurrentUser openCurrentUser = (PFN_RtlOpenCurrentUser)ExCoreGetNtRoutine("RtlOpenCurrentUser");
    PFN_NtOpenKey openKey = (PFN_NtOpenKey)ExCoreGetNtRoutine("NtOpenKey");
    PFN_NtCreateKey createKey = (PFN_NtCreateKey)ExCoreGetNtRoutine("NtCreateKey");
    PFN_NtClose closeHandle = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    EXK_GEO_OBJECT_ATTRIBUTES attributes;
    EXK_GEO_STRING keyName;
    HANDLE userKey = NULL;
    NTSTATUS status;

    *key = NULL;
    if (openCurrentUser == NULL || openKey == NULL || createKey == NULL || closeHandle == NULL)
        return (NTSTATUS)0xC000007AL;             /* STATUS_PROCEDURE_NOT_FOUND */
    status = openCurrentUser(EXK_MAXIMUM_ALLOWED, &userKey);
    if (status < 0) return status;
    InitGeoString(&keyName, g_geoKeyName);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = userKey;
    attributes.ObjectName = &keyName;
    attributes.Attributes = EXK_GEO_OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    status = create ? createKey(key, access, &attributes, 0, NULL, 0, NULL)
                    : openKey(key, access, &attributes);
    closeHandle(userKey);
    if (status < 0) *key = NULL;
    return status;
}

INT WINAPI ExKernelGetUserGeoID(DWORD GeoClass)
{
    PFN_NtQueryValueKey queryValue = (PFN_NtQueryValueKey)ExCoreGetNtRoutine("NtQueryValueKey");
    PFN_NtClose closeHandle = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    PFN_wtol textToLong = (PFN_wtol)ExCoreGetNtRoutine("_wtol");
    ULONG valueBuffer[EXK_GEO_VALUE_BUFFER_BYTES / sizeof(ULONG)];
    EXK_GEO_VALUE_FULL *value = (EXK_GEO_VALUE_FULL *)valueBuffer;
    EXK_GEO_STRING valueName;
    ULONG resultLength = 0, i;
    INT geoId = GEOID_NOT_AVAILABLE;
    HANDLE key;

    if (GeoClass == GEOCLASS_NATION) InitGeoString(&valueName, g_nationValue);
    else if (GeoClass == GEOCLASS_REGION) InitGeoString(&valueName, g_regionValue);
    else return GEOID_NOT_AVAILABLE;

    if (OpenGeoKey(FALSE, EXK_GEO_KEY_READ, &key) < 0) {
        SetLastError(ERROR_BADDB_);
        return GEOID_NOT_AVAILABLE;
    }
    for (i = 0; i < sizeof(valueBuffer) / sizeof(valueBuffer[0]); i++) valueBuffer[i] = 0;
    if (queryValue != NULL && textToLong != NULL &&
        queryValue(key, &valueName, EXK_GEO_KEY_VALUE_FULL, value, sizeof(valueBuffer), &resultLength) >= 0 &&
        value->DataOffset < sizeof(valueBuffer)) {
        /* the data as a number, read as Windows XP reads it (ntdll's _wtol);
           the zeroed buffer ends it even when the value carries no NUL */
        geoId = (INT)textToLong((LPCWSTR)((const BYTE *)valueBuffer + value->DataOffset));
    }
    closeHandle(key);
    return geoId;
}

BOOL WINAPI ExKernelSetUserGeoID(INT GeoId)
{
    PFN_NtSetValueKey setValue = (PFN_NtSetValueKey)ExCoreGetNtRoutine("NtSetValueKey");
    PFN_NtClose closeHandle = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    const EXK_GEO_LOCATION *location = FindLocation(GeoId);
    EXK_GEO_STRING valueName;
    WCHAR text[GEO_TEXT_CHARACTERS];
    BOOL written = FALSE;
    HANDLE key;

    if (location == NULL) return FALSE;           /* not a location Windows XP knows */
    if (location->GeoClass == GEOCLASS_REGION) InitGeoString(&valueName, g_regionValue);
    else if (location->GeoClass == GEOCLASS_NATION) InitGeoString(&valueName, g_nationValue);
    else return FALSE;
    if (setValue == NULL || closeHandle == NULL) return FALSE;

    if (OpenGeoKey(TRUE, EXK_GEO_KEY_READ_WRITE, &key) < 0) return FALSE;
    FormatUnsigned((ULONG)GeoId, 10, 0, text);
    if (setValue(key, &valueName, 0, EXK_GEO_REG_SZ, text,
                 (WideLength(text) + 1) * (ULONG)sizeof(WCHAR)) >= 0)
        written = TRUE;
    closeHandle(key);
    return written;
}

/*----------------------------------------------------------------------------
 * EnumSystemGeoID
 *--------------------------------------------------------------------------*/
typedef BOOL (CALLBACK *GEO_ENUMPROC_)(LONG geoId);

BOOL WINAPI ExKernelEnumSystemGeoID(DWORD GeoClass, LONG ParentGeoId, GEO_ENUMPROC_ lpGeoEnumProc)
{
    ULONG index;
    (void)ParentGeoId;                            /* Windows XP does not look at it */
    if (lpGeoEnumProc == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (GeoClass != GEOCLASS_NATION) {
        SetLastError(ERROR_INVALID_FLAGS_);
        return FALSE;
    }
    for (index = 0; index < g_exkGeoLocationCount; index++) {
        if (g_exkGeoLocations[index].GeoClass != GEOCLASS_NATION) continue;
        if (!lpGeoEnumProc(g_exkGeoLocations[index].GeoId)) break;   /* the procedure asked to stop */
    }
    return TRUE;
}
