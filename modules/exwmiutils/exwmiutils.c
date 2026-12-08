/*===========================================================================
  exwmiutils.c -- wmiutils.dll: the in-process COM server of Windows XP's
  WMI path and query parsers, for Windows 2000.

  This file holds what the two classes share:
    - the DLL entry point and the four COM exports (DllGetClassObject,
      DllCanUnloadNow, DllRegisterServer, DllUnregisterServer);
    - the class factories;
    - small run-time helpers: memory, wide strings, XP's case-insensitive
      comparison, the C run-time number conversions XP's code relies on, a
      growable pointer array and a reference-counted lock.
  The classes themselves are in exwmiutils_path.c and exwmiutils_query.c;
  see exwmiutils_private.h for the overview.

  Registration mirrors Windows XP: HKLM\SOFTWARE\Classes\CLSID\{clsid} with
  the class name as default value and an InprocServer32 key naming this
  DLL's full path (as loaded, so it follows the actual Windows directory of
  every language edition), ThreadingModel "Both". Only the two classes
  Windows 2000 lacks are registered; CLSID_WbemStatusCodeText stays with
  Windows 2000's own wbemcomn.dll.
===========================================================================*/
#include "exwmiutils_private.h"

/* The compiler references _fltused from any module that handles floating
   point (the query parser's real-number constants); this DLL has no C
   run-time to provide it, so the marker is defined here. Only its existence
   matters. */
int _fltused = 0x9875;

/*---------------------------------------------------------------------------
  Imports used only here.
---------------------------------------------------------------------------*/
typedef HANDLE HKEY;
#define WU_HKEY_LOCAL_MACHINE     ((HKEY)(ULONG_PTR)0x80000002UL)
#define WU_KEY_WRITE              0x00020006UL
#define WU_KEY_ALL_ACCESS         0x000F003FUL
#define WU_REG_OPTION_NON_VOLATILE 0UL
#define WU_REG_SZ                 1UL
#define WU_DLL_PROCESS_DETACH     0
#define WU_DLL_PROCESS_ATTACH     1
#define WU_SELFREG_E_CLASS        ((HRESULT)0x80040201L)

__declspec(dllimport) BOOL  WINAPI DisableThreadLibraryCalls(HMODULE module);
__declspec(dllimport) DWORD WINAPI GetModuleFileNameW(HMODULE module, LPWSTR fileName, DWORD size);
__declspec(dllimport) LONG  WINAPI RegCreateKeyExW(HKEY key, LPCWSTR subKey, DWORD reserved, LPWSTR className,
                                                   DWORD options, DWORD access, void *security, HKEY *result,
                                                   DWORD *disposition);
__declspec(dllimport) LONG  WINAPI RegSetValueExW(HKEY key, LPCWSTR valueName, DWORD reserved, DWORD type,
                                                  const BYTE *data, DWORD bytes);
__declspec(dllimport) LONG  WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access,
                                                 HKEY *result);
__declspec(dllimport) LONG  WINAPI RegDeleteKeyW(HKEY key, LPCWSTR subKey);
__declspec(dllimport) LONG  WINAPI RegCloseKey(HKEY key);

/*===========================================================================
  Interface and class identifiers.
===========================================================================*/
const WU_GUID WU_IID_IUnknown         = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
const WU_GUID WU_IID_IClassFactory    = { 0x00000001, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
const WU_GUID WU_IID_IMarshal         = { 0x00000003, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
const WU_GUID WU_IID_IWbemPath        = { 0x3BC15AF2, 0x736C, 0x477E, { 0x9E, 0x51, 0x23, 0x8A, 0xF8, 0x66, 0x7D, 0xCC } };
const WU_GUID WU_IID_IWbemPathKeyList = { 0x9AE62877, 0x7544, 0x4BB0, { 0xAA, 0x26, 0xA1, 0x38, 0x24, 0x65, 0x9E, 0xD6 } };
const WU_GUID WU_IID_IWbemQuery       = { 0x81166F58, 0xDD98, 0x11D3, { 0xA1, 0x20, 0x00, 0x10, 0x5A, 0x1F, 0x51, 0x5A } };
const WU_GUID WU_IID_IWbemQueryXp     = { 0x69A4735B, 0x6328, 0x436B, { 0x8D, 0x7F, 0x0A, 0x64, 0x15, 0x59, 0xC5, 0x85 } };
const WU_GUID WU_CLSID_WbemDefPath    = { 0xCF4CC405, 0xE2C5, 0x4DDD, { 0xB3, 0xCE, 0x5E, 0x75, 0x82, 0xD8, 0xC9, 0xFA } };
const WU_GUID WU_CLSID_WbemQuery      = { 0xEAC8A024, 0x21E2, 0x4523, { 0xAD, 0x73, 0xA7, 0x1A, 0x0A, 0xA2, 0xF5, 0x6A } };

BOOL WuGuidEqual(WU_REFGUID first, WU_REFGUID second)
{
    const BYTE *a = (const BYTE *)first, *b = (const BYTE *)second;
    unsigned int i;
    for (i = 0; i < sizeof(WU_GUID); i++)
        if (a[i] != b[i]) return FALSE;
    return TRUE;
}

/*===========================================================================
  Module lifetime.
===========================================================================*/
static HMODULE      g_moduleHandle;
static LONG volatile g_liveObjectCount;   /* path/query objects and factories  */
static LONG volatile g_serverLockCount;   /* IClassFactory::LockServer(TRUE)s  */

void WuObjectCreated(void)   { InterlockedIncrement(&g_liveObjectCount); }
void WuObjectDestroyed(void) { InterlockedDecrement(&g_liveObjectCount); }

/* DllMain: thread notifications are not needed (as on XP); the query class
   sets up its global locks on attach and tears them down on detach. */
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == WU_DLL_PROCESS_ATTACH) {
        g_moduleHandle = (HMODULE)instance;
        DisableThreadLibraryCalls((HMODULE)instance);
        WuQueryProcessAttach();
    } else if (reason == WU_DLL_PROCESS_DETACH) {
        WuQueryProcessDetach();
    }
    return TRUE;
}

/*===========================================================================
  Class factories. One static-less object per DllGetClassObject call, as on
  XP: a vtable pointer, a reference count and the class it creates.

  Unlike XP's, a factory counts as a live object for DllCanUnloadNow while
  anyone holds it. On XP nothing depends on that, because WMI itself keeps
  wmiutils.dll loaded; on Windows 2000 the DLL serves only providers written
  for XP, and Office's (OSPPWMI) keeps the path parser's factory from its
  Initialize on, between queries that may leave no other object alive -- so
  without this, COM's CoFreeUnusedLibraries could unload the DLL under that
  cached factory and the provider's next query would call into freed code.
===========================================================================*/
typedef HRESULT (*WU_CREATE_OBJECT)(WU_REFGUID iid, void **object);

typedef struct _WU_CLASS_FACTORY WU_CLASS_FACTORY;
typedef struct _WU_CLASS_FACTORY_VTBL {
    HRESULT (WINAPI *QueryInterface)(WU_CLASS_FACTORY *self, WU_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(WU_CLASS_FACTORY *self);
    ULONG   (WINAPI *Release)(WU_CLASS_FACTORY *self);
    HRESULT (WINAPI *CreateInstance)(WU_CLASS_FACTORY *self, WU_UNKNOWN *outer, WU_REFGUID iid, void **object);
    HRESULT (WINAPI *LockServer)(WU_CLASS_FACTORY *self, BOOL lock);
} WU_CLASS_FACTORY_VTBL;

struct _WU_CLASS_FACTORY {
    const WU_CLASS_FACTORY_VTBL *lpVtbl;
    LONG volatile                referenceCount;
    WU_CREATE_OBJECT             createObject;
};

static HRESULT WINAPI FactoryQueryInterface(WU_CLASS_FACTORY *self, WU_REFGUID iid, void **object)
{
    *object = NULL;
    if (!WuGuidEqual(iid, &WU_IID_IUnknown) && !WuGuidEqual(iid, &WU_IID_IClassFactory))
        return WU_E_NOINTERFACE;
    *object = self;
    self->lpVtbl->AddRef(self);
    return WU_S_OK;
}

static ULONG WINAPI FactoryAddRef(WU_CLASS_FACTORY *self)
{
    return (ULONG)InterlockedIncrement(&self->referenceCount);
}

static ULONG WINAPI FactoryRelease(WU_CLASS_FACTORY *self)
{
    LONG remaining = InterlockedDecrement(&self->referenceCount);
    if (remaining == 0) {
        WuFree(self);
        WuObjectDestroyed();
    }
    return (ULONG)remaining;
}

/* No aggregation; the new object answers the interface asked for (and is
   released again if it does not have it). */
static HRESULT WINAPI FactoryCreateInstance(WU_CLASS_FACTORY *self, WU_UNKNOWN *outer, WU_REFGUID iid,
                                            void **object)
{
    *object = NULL;
    if (outer != NULL) return WU_CLASS_E_NOAGGREGATION;
    return self->createObject(iid, object);
}

static HRESULT WINAPI FactoryLockServer(WU_CLASS_FACTORY *self, BOOL lock)
{
    (void)self;
    if (lock) InterlockedIncrement(&g_serverLockCount);
    else      InterlockedDecrement(&g_serverLockCount);
    return WU_S_OK;
}

static const WU_CLASS_FACTORY_VTBL g_classFactoryVtbl = {
    FactoryQueryInterface, FactoryAddRef, FactoryRelease, FactoryCreateInstance, FactoryLockServer
};

HRESULT WINAPI DllGetClassObject(WU_REFGUID clsid, WU_REFGUID iid, void **object)
{
    WU_CREATE_OBJECT createObject;
    WU_CLASS_FACTORY *factory;
    HRESULT hr;

    if (WuGuidEqual(clsid, &WU_CLSID_WbemDefPath))   createObject = WuCreatePathObject;
    else if (WuGuidEqual(clsid, &WU_CLSID_WbemQuery)) createObject = WuCreateQueryObject;
    else return WU_CLASS_E_CLASSNOTAVAILABLE;

    factory = (WU_CLASS_FACTORY *)WuAlloc(sizeof(*factory));
    if (factory == NULL) return WU_CLASS_E_CLASSNOTAVAILABLE;   /* XP's result too */
    factory->lpVtbl         = &g_classFactoryVtbl;
    factory->referenceCount = 0;
    factory->createObject   = createObject;
    WuObjectCreated();                                           /* see the section header */
    hr = factory->lpVtbl->QueryInterface(factory, iid, object);
    if (WU_FAILED(hr)) {
        WuFree(factory);
        WuObjectDestroyed();
    }
    return hr;
}

HRESULT WINAPI DllCanUnloadNow(void)
{
    return (g_liveObjectCount != 0 || g_serverLockCount != 0) ? WU_S_FALSE : WU_S_OK;
}

/*===========================================================================
  Self-registration.
===========================================================================*/
static const WCHAR kClassesClsidKey[] = { 'S','O','F','T','W','A','R','E','\\','C','l','a','s','s','e','s','\\',
                                          'C','L','S','I','D', 0 };
static const WCHAR kInprocServer32[]  = { 'I','n','p','r','o','c','S','e','r','v','e','r','3','2', 0 };
static const WCHAR kThreadingModel[]  = { 'T','h','r','e','a','d','i','n','g','M','o','d','e','l', 0 };
static const WCHAR kBoth[]            = { 'B','o','t','h', 0 };
static const WCHAR kPathParserName[]  = { 'W','b','e','m','D','e','f','a','u','l','t','P','a','t','h',
                                          'P','a','r','s','e','r', 0 };
static const WCHAR kQueryName[]       = { 'W','b','e','m','Q','u','e','r','y', 0 };

/* "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" (StringFromGUID2's form). */
static void FormatGuid(WU_REFGUID guid, WCHAR *text)
{
    static const char kHex[] = "0123456789ABCDEF";
    BYTE bytes[16];
    unsigned int i, out = 0;
    bytes[0] = (BYTE)(guid->Data1 >> 24); bytes[1] = (BYTE)(guid->Data1 >> 16);
    bytes[2] = (BYTE)(guid->Data1 >> 8);  bytes[3] = (BYTE)guid->Data1;
    bytes[4] = (BYTE)(guid->Data2 >> 8);  bytes[5] = (BYTE)guid->Data2;
    bytes[6] = (BYTE)(guid->Data3 >> 8);  bytes[7] = (BYTE)guid->Data3;
    for (i = 0; i < 8; i++) bytes[8 + i] = guid->Data4[i];
    text[out++] = '{';
    for (i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) text[out++] = '-';
        text[out++] = (WCHAR)kHex[bytes[i] >> 4];
        text[out++] = (WCHAR)kHex[bytes[i] & 15];
    }
    text[out++] = '}';
    text[out] = 0;
}

/* SOFTWARE\Classes\CLSID\{clsid} into buffer (room for 64 characters). */
static void ClassKeyPath(WU_REFGUID clsid, WCHAR *buffer)
{
    ULONG length;
    WuStrCopy(buffer, kClassesClsidKey);
    length = WuStrLen(buffer);
    buffer[length++] = '\\';
    FormatGuid(clsid, buffer + length);
}

static BOOL SetStringValue(HKEY key, LPCWSTR name, LPCWSTR value)
{
    return RegSetValueExW(key, name, 0, WU_REG_SZ, (const BYTE *)value,
                          (WuStrLen(value) + 1) * sizeof(WCHAR)) == 0;
}

static BOOL RegisterClass(WU_REFGUID clsid, LPCWSTR className, LPCWSTR modulePath)
{
    WCHAR keyPath[64];
    HKEY classKey = NULL, serverKey = NULL;
    BOOL ok = FALSE;
    ClassKeyPath(clsid, keyPath);
    if (RegCreateKeyExW(WU_HKEY_LOCAL_MACHINE, keyPath, 0, NULL, WU_REG_OPTION_NON_VOLATILE, WU_KEY_WRITE,
                        NULL, &classKey, NULL) != 0)
        return FALSE;
    if (SetStringValue(classKey, NULL, className) &&
        RegCreateKeyExW(classKey, kInprocServer32, 0, NULL, WU_REG_OPTION_NON_VOLATILE, WU_KEY_WRITE, NULL,
                        &serverKey, NULL) == 0) {
        ok = SetStringValue(serverKey, NULL, modulePath) && SetStringValue(serverKey, kThreadingModel, kBoth);
        RegCloseKey(serverKey);
    }
    RegCloseKey(classKey);
    return ok;
}

static void UnregisterClass(WU_REFGUID clsid)
{
    WCHAR keyPath[64];
    HKEY classKey;
    ClassKeyPath(clsid, keyPath);
    if (RegOpenKeyExW(WU_HKEY_LOCAL_MACHINE, keyPath, 0, WU_KEY_ALL_ACCESS, &classKey) == 0) {
        RegDeleteKeyW(classKey, kInprocServer32);
        RegCloseKey(classKey);
    }
    RegDeleteKeyW(WU_HKEY_LOCAL_MACHINE, keyPath);
}

/* XP writes the keys and reports S_OK whatever happens; here a failed write
   is reported (SELFREG_E_CLASS) so an installer can tell. */
HRESULT WINAPI DllRegisterServer(void)
{
    WCHAR modulePath[MAX_PATH + 1];
    DWORD length = GetModuleFileNameW(g_moduleHandle, modulePath, MAX_PATH);
    BOOL ok;
    if (length == 0 || length >= MAX_PATH) return WU_SELFREG_E_CLASS;
    modulePath[length] = 0;
    ok = RegisterClass(&WU_CLSID_WbemDefPath, kPathParserName, modulePath);
    ok = RegisterClass(&WU_CLSID_WbemQuery, kQueryName, modulePath) && ok;
    return ok ? WU_S_OK : WU_SELFREG_E_CLASS;
}

HRESULT WINAPI DllUnregisterServer(void)
{
    UnregisterClass(&WU_CLSID_WbemDefPath);
    UnregisterClass(&WU_CLSID_WbemQuery);
    return WU_S_OK;
}

/*===========================================================================
  Memory.
===========================================================================*/
#define WU_HEAP_ZERO_MEMORY 0x00000008UL

void *WuAlloc(SIZE_T bytes)     { return HeapAlloc(GetProcessHeap(), 0, bytes ? bytes : 1); }
void *WuAllocZero(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), WU_HEAP_ZERO_MEMORY, bytes ? bytes : 1); }
void  WuFree(void *memory)      { if (memory != NULL) HeapFree(GetProcessHeap(), 0, memory); }

/*===========================================================================
  Wide strings.
===========================================================================*/
ULONG WuStrLen(const WCHAR *text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

WCHAR *WuStrDupN(const WCHAR *text, ULONG characters)
{
    WCHAR *copy = (WCHAR *)WuAlloc((characters + 1) * sizeof(WCHAR));
    ULONG i;
    if (copy == NULL) return NULL;
    for (i = 0; i < characters; i++) copy[i] = text[i];
    copy[characters] = 0;
    return copy;
}

WCHAR *WuStrDup(const WCHAR *text)
{
    return text == NULL ? NULL : WuStrDupN(text, WuStrLen(text));
}

void WuStrCopy(WCHAR *destination, const WCHAR *source)
{
    while ((*destination++ = *source++) != 0) { }
}

int WuStrCompare(const WCHAR *first, const WCHAR *second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return (int)*first - (int)*second;
}

WCHAR *WuStrChr(const WCHAR *text, WCHAR character)
{
    for (;; text++) {
        if (*text == character) return (WCHAR *)text;
        if (*text == 0) return NULL;
    }
}

#define WU_LOCALE_INVARIANT      0x007F
#define WU_LOCALE_SYSTEM_DEFAULT 0x0800
#define WU_LCMAP_LOWERCASE       0x00000100UL

/* One character folded the way XP's comparison folds it on XP: ASCII
   directly, anything else with the invariant locale's lower-case mapping.
   Windows 2000 has no invariant locale (it arrived with XP; LCMapStringW
   refuses LCID 0x7F there), but the mapping it stands for is Windows' one
   default casing table, which every locale of Windows 2000 uses (there is no
   linguistic casing before XP) -- so the system default locale gives the same
   result on every language edition. (XP's own DLL, loaded on Windows 2000,
   would compare such characters unfolded; folding them is what XP does.) */
static WCHAR FoldCase(WCHAR character)
{
    WCHAR folded;
    if (character < 0x80)
        return (character >= 'A' && character <= 'Z') ? (WCHAR)(character + 0x20) : character;
    if (LCMapStringW(WU_LOCALE_INVARIANT, WU_LCMAP_LOWERCASE, &character, 1, &folded, 1) != 0 ||
        LCMapStringW(WU_LOCALE_SYSTEM_DEFAULT, WU_LCMAP_LOWERCASE, &character, 1, &folded, 1) != 0)
        return folded;
    return character;
}

int WuStrCompareNoCase(const WCHAR *first, const WCHAR *second)
{
    for (;; first++, second++) {
        int difference;
        if (*first == 0 && *second == 0) return 0;
        difference = (int)FoldCase(*first) - (int)FoldCase(*second);
        if (difference != 0) return difference;
    }
}

#define WU_CT_CTYPE1 0x00000001UL
#define WU_C1_SPACE  0x0008

BOOL WuIsSpace(WCHAR character)
{
    WORD type = 0;
    if (character < 0x100) return character == ' ' || (character >= 0x09 && character <= 0x0D);
    return GetStringTypeW(WU_CT_CTYPE1, &character, 1, &type) && (type & WU_C1_SPACE) != 0;
}

/*===========================================================================
  C run-time conversions. The freestanding build has no 64-bit division
  helpers, so formatting subtracts powers of ten instead of dividing.
===========================================================================*/

/* The digit value of a character as the C run-time's wide conversions see
   it (_wchartodigit): ASCII and the other Unicode decimal digit ranges. */
static int DigitValue(WCHAR character)
{
    static const WCHAR kDigitZeros[] = {
        0x0030, 0x0660, 0x06F0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0C66, 0x0CE6,
        0x0D66, 0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x17E0, 0x1810, 0xFF10 };
    unsigned int i;
    for (i = 0; i < sizeof(kDigitZeros) / sizeof(kDigitZeros[0]); i++) {
        if (character < kDigitZeros[i]) return -1;
        if (character < kDigitZeros[i] + 10) return character - kDigitZeros[i];
    }
    return -1;
}

LONGLONG WuWideToInt64(const WCHAR *text)
{
    ULONGLONG total = 0;
    WCHAR sign;
    int digit;
    while (WuIsSpace(*text)) text++;
    sign = *text;
    if (sign == '-' || sign == '+') text++;
    while ((digit = DigitValue(*text)) >= 0) {
        total = total * 10 + (ULONGLONG)digit;          /* wraps, as the run-time does */
        text++;
    }
    return sign == '-' ? (LONGLONG)(0 - total) : (LONGLONG)total;
}

/* The scanf family: leading white space, an optional sign (a minus negates
   even for an unsigned conversion), then digits; at least one digit must
   match. Values wrap modulo 2^64 like the run-time's. */
BOOL WuScanUnsigned64(const WCHAR *text, ULONGLONG *value)
{
    ULONGLONG total = 0;
    BOOL negative = FALSE, matched = FALSE;
    while (WuIsSpace(*text)) text++;
    if (*text == '-' || *text == '+') { negative = (*text == '-'); text++; }
    while (*text >= '0' && *text <= '9') {
        total = total * 10 + (ULONGLONG)(*text - '0');
        matched = TRUE;
        text++;
    }
    if (!matched) return FALSE;
    *value = negative ? 0 - total : total;
    return TRUE;
}

BOOL WuScanHex64(const WCHAR *text, ULONGLONG *value)
{
    ULONGLONG total = 0;
    BOOL negative = FALSE, matched = FALSE;
    while (WuIsSpace(*text)) text++;
    if (*text == '-' || *text == '+') { negative = (*text == '-'); text++; }
    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) text += 2;   /* "0x" needs a digit after it */
    for (;; text++) {
        unsigned int digit;
        if (*text >= '0' && *text <= '9')      digit = (unsigned int)(*text - '0');
        else if (*text >= 'a' && *text <= 'f') digit = (unsigned int)(*text - 'a' + 10);
        else if (*text >= 'A' && *text <= 'F') digit = (unsigned int)(*text - 'A' + 10);
        else break;
        total = (total << 4) | digit;
        matched = TRUE;
    }
    if (!matched) return FALSE;
    *value = negative ? 0 - total : total;
    return TRUE;
}

/* XP converts the wide text with wcstombs into a 50-byte buffer, then runs
   sscanf "%I64u" on it. In the run-time's "C" locale wcstombs stops at the
   first character above U+00FF; the narrow scan then sees ASCII only. */
BOOL WuScanAnsiUnsigned64(const WCHAR *text, ULONGLONG *value)
{
    WCHAR narrowed[50];
    unsigned int i;
    for (i = 0; i < 49 && text[i] != 0 && text[i] <= 0xFF; i++) narrowed[i] = text[i];
    narrowed[i] = 0;
    return WuScanUnsigned64(narrowed, value);
}

void WuFormatUnsigned64(ULONGLONG value, WCHAR *buffer)
{
    static const ULONGLONG kPowersOfTen[20] = {
        10000000000000000000ULL, 1000000000000000000ULL, 100000000000000000ULL, 10000000000000000ULL,
        1000000000000000ULL, 100000000000000ULL, 10000000000000ULL, 1000000000000ULL, 100000000000ULL,
        10000000000ULL, 1000000000ULL, 100000000ULL, 10000000ULL, 1000000ULL, 100000ULL, 10000ULL,
        1000ULL, 100ULL, 10ULL, 1ULL };
    unsigned int i, out = 0;
    BOOL started = FALSE;
    for (i = 0; i < 20; i++) {
        WCHAR digit = '0';
        while (value >= kPowersOfTen[i]) { value -= kPowersOfTen[i]; digit++; }
        if (digit != '0' || started || i == 19) { buffer[out++] = digit; started = TRUE; }
    }
    buffer[out] = 0;
}

void WuFormatSigned64(LONGLONG value, WCHAR *buffer)
{
    if (value < 0) {
        *buffer++ = '-';
        WuFormatUnsigned64(0 - (ULONGLONG)value, buffer);
    } else {
        WuFormatUnsigned64((ULONGLONG)value, buffer);
    }
}

/*===========================================================================
  Growable pointer array. Grows like XP's CFlexArray (by 100% of the current
  capacity plus one), which only matters for memory, not for behaviour.
===========================================================================*/
void WuArrayInit(WU_POINTER_ARRAY *array)
{
    array->count = 0;
    array->capacity = 0;
    array->items = NULL;
}

void WuArrayFree(WU_POINTER_ARRAY *array)
{
    WuFree(array->items);
    WuArrayInit(array);
}

static BOOL ArrayGrow(WU_POINTER_ARRAY *array)
{
    ULONG newCapacity = (array->capacity + 1) * 2;
    void **items = (void **)WuAlloc(newCapacity * sizeof(void *));
    ULONG i;
    if (items == NULL) return FALSE;
    for (i = 0; i < array->count; i++) items[i] = array->items[i];
    WuFree(array->items);
    array->items = items;
    array->capacity = newCapacity;
    return TRUE;
}

BOOL WuArrayInsertAt(WU_POINTER_ARRAY *array, ULONG index, void *item)
{
    ULONG i;
    while (array->count < index)                       /* pad with empty entries */
        if (!WuArrayInsertAt(array, array->count, NULL)) return FALSE;
    if (array->count == array->capacity && !ArrayGrow(array)) return FALSE;
    for (i = array->count; i > index; i--) array->items[i] = array->items[i - 1];
    array->items[index] = item;
    array->count++;
    return TRUE;
}

BOOL WuArrayAppend(WU_POINTER_ARRAY *array, void *item)
{
    return WuArrayInsertAt(array, array->count, item);
}

void WuArrayRemoveAt(WU_POINTER_ARRAY *array, ULONG index)
{
    ULONG i;
    if (index >= array->count) return;
    for (i = index; i + 1 < array->count; i++) array->items[i] = array->items[i + 1];
    array->count--;
    array->items[array->count] = NULL;
}

/*===========================================================================
  Reference-counted lock.
===========================================================================*/
WU_SHARED_LOCK *WuSharedLockCreate(void)
{
    WU_SHARED_LOCK *lock = (WU_SHARED_LOCK *)WuAlloc(sizeof(*lock));
    if (lock == NULL) return NULL;
    lock->referenceCount = 1;
    InitializeCriticalSection(&lock->section);
    return lock;
}

void WuSharedLockAddRef(WU_SHARED_LOCK *lock)
{
    InterlockedIncrement(&lock->referenceCount);
}

void WuSharedLockRelease(WU_SHARED_LOCK *lock)
{
    if (InterlockedDecrement(&lock->referenceCount) == 0) {
        DeleteCriticalSection(&lock->section);
        WuFree(lock);
    }
}
