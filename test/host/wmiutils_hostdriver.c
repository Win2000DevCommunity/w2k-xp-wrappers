/*===========================================================================
  wmiutils_hostdriver.c -- host-side driver for ExWrapper's wmiutils.dll
                           (modules/exwmiutils): Windows XP's WMI object path
                           parser (CLSID_WbemDefPath) and WQL query parser
                           (CLSID_WbemQuery) for Windows 2000.

  Host-test only; never part of a Windows build. test/host/wmiutils_hosttest.py
  runs this program. The module and the comparative test program
  test/wmiutilstest.c (the very program run on Windows against XP's DLL) are
  compiled 32-bit (-m32, the ILP32 data model of the i386 Windows 2000 target)
  under AddressSanitizer + UndefinedBehaviorSanitizer, with the Windows calling
  convention kept (__stdcall = the stdcall attribute), so the COM vtables are
  called exactly as on Windows.

  Below are host stand-ins for the Windows 2000 services the module imports:
  the process heap, critical sections, the interlocked functions, LCMapStringW
  and GetStringTypeW (Windows 2000's case mapping -- without the invariant
  locale, which only XP has -- and space test), the
  OLE Automation BSTR/VARIANT functions with VariantChangeTypeEx's string to
  double conversion, CoCreateFreeThreadedMarshaler (an aggregated object whose
  IMarshal delegates to its outer object, like COM's), CoCreateInstance (to
  this module's own class factories, or "class not registered"), and an
  in-memory registry for DllRegisterServer / DllUnregisterServer.

  Commands (argv):
    run <cases> <section> <registered>
        DllMain(PROCESS_ATTACH), the test script's section (0 = all) through
        WmiutilsTestRun -- the report goes to standard output --, the class
        factories released, DllMain(PROCESS_DETACH). <registered> 1 lets
        CoCreateInstance reach this DLL's classes (as after regsvr32), 0 makes
        it fail with REGDB_E_CLASSNOTREG (an unregistered DLL).
    register <modulePath>
        DllRegisterServer with GetModuleFileNameW answering <modulePath>; the
        registry is printed, then DllUnregisterServer and the registry again.
    lifetime
        DllCanUnloadNow with no objects, with the class factories held, with a
        live object of each class, under IClassFactory::LockServer, and after
        everything is released.
    threads <count> <rounds>
        <count> threads each parse and analyse queries and build paths on
        their own objects, and share one query object and one path object,
        <rounds> times; prints "OK" (the sanitizers report any race damage).
===========================================================================*/
#include <locale.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "exwmiutils_private.h"

/*---------------------------------------------------------------------------
  The module's entry points.
---------------------------------------------------------------------------*/
BOOL    WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved);
HRESULT WINAPI DllGetClassObject(WU_REFGUID clsid, WU_REFGUID iid, void **object);
HRESULT WINAPI DllCanUnloadNow(void);
HRESULT WINAPI DllRegisterServer(void);
HRESULT WINAPI DllUnregisterServer(void);

/* test/wmiutilstest.c's host entry and the services it expects. */
typedef HRESULT (WINAPI *PFN_DLL_GET_CLASS_OBJECT)(WU_REFGUID clsid, WU_REFGUID iid, void **object);
int WmiutilsTestRun(PFN_DLL_GET_CLASS_OBJECT getClassObject, char *script, unsigned long length,
                    unsigned long onlySection);

void *WmiutAlloc(unsigned long bytes) { return calloc(1, bytes ? bytes : 1); }
void  WmiutFree(void *memory) { free(memory); }
void  WmiutWrite(const char *text, unsigned long length) { fwrite(text, 1, length, stdout); }

/*===========================================================================
  kernel32
===========================================================================*/
HANDLE WINAPI GetProcessHeap(void) { return (HANDLE)1; }

PVOID WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes)
{
    (void)heap;
    return (flags & 8 /* HEAP_ZERO_MEMORY */) ? calloc(1, bytes) : malloc(bytes);
}

BOOL WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory)
{
    (void)heap; (void)flags;
    free(memory);
    return TRUE;
}

/* A critical section keeps a recursive mutex in its DebugInfo slot. */
VOID WINAPI InitializeCriticalSection(WU_CRITICAL_SECTION *section)
{
    pthread_mutex_t *mutex = (pthread_mutex_t *)malloc(sizeof(*mutex));
    pthread_mutexattr_t attributes;
    pthread_mutexattr_init(&attributes);
    pthread_mutexattr_settype(&attributes, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(mutex, &attributes);
    pthread_mutexattr_destroy(&attributes);
    memset(section, 0, sizeof(*section));
    section->DebugInfo = mutex;
}

VOID WINAPI DeleteCriticalSection(WU_CRITICAL_SECTION *section)
{
    pthread_mutex_destroy((pthread_mutex_t *)section->DebugInfo);
    free(section->DebugInfo);
    section->DebugInfo = NULL;
}

VOID WINAPI EnterCriticalSection(WU_CRITICAL_SECTION *section)
{
    pthread_mutex_lock((pthread_mutex_t *)section->DebugInfo);
}

VOID WINAPI LeaveCriticalSection(WU_CRITICAL_SECTION *section)
{
    pthread_mutex_unlock((pthread_mutex_t *)section->DebugInfo);
}

LONG WINAPI InterlockedIncrement(LONG volatile *value) { return __sync_add_and_fetch(value, 1); }
LONG WINAPI InterlockedDecrement(LONG volatile *value) { return __sync_sub_and_fetch(value, 1); }
BOOL WINAPI DisableThreadLibraryCalls(HMODULE module) { (void)module; return TRUE; }

/* The invariant locale's lower-case mapping for the scripts the tests use
   (Latin-1, Latin Extended-A, Greek, Cyrillic); other characters map to
   themselves. */
static WCHAR InvariantLowerCase(WCHAR c)
{
    if (c >= 'A' && c <= 'Z') return (WCHAR)(c + 0x20);
    if (c >= 0xC0 && c <= 0xDE && c != 0xD7) return (WCHAR)(c + 0x20);
    if (c >= 0x100 && c <= 0x137 && (c & 1) == 0) return (WCHAR)(c + 1);
    if (c >= 0x139 && c <= 0x148 && (c & 1) == 1) return (WCHAR)(c + 1);
    if (c >= 0x14A && c <= 0x177 && (c & 1) == 0) return (WCHAR)(c + 1);
    if (c == 0x178) return 0xFF;
    if (c >= 0x179 && c <= 0x17E && (c & 1) == 1) return (WCHAR)(c + 1);
    if (c >= 0x391 && c <= 0x3A9 && c != 0x3A2) return (WCHAR)(c + 0x20);
    if (c >= 0x400 && c <= 0x40F) return (WCHAR)(c + 0x50);
    if (c >= 0x410 && c <= 0x42F) return (WCHAR)(c + 0x20);
    return c;
}

#define HOST_LCMAP_LOWERCASE 0x00000100UL
#define HOST_LOCALE_INVARIANT 0x007F

/* Windows 2000's LCMapStringW: its default casing table for every locale it
   has -- and no invariant locale (LCID 0x7F arrived with Windows XP), which
   it refuses. */
int WINAPI LCMapStringW(LCID locale, DWORD flags, LPCWSTR source, int sourceLength, LPWSTR destination,
                        int destinationLength)
{
    int i;
    if (locale == HOST_LOCALE_INVARIANT) return 0;
    if (flags != HOST_LCMAP_LOWERCASE || sourceLength < 0 || destinationLength < sourceLength) return 0;
    for (i = 0; i < sourceLength; i++) destination[i] = InvariantLowerCase(source[i]);
    return sourceLength;
}

/* CT_CTYPE1 with C1_SPACE for the Unicode spaces above U+00FF. */
BOOL WINAPI GetStringTypeW(DWORD infoType, LPCWSTR source, int length, WORD *types)
{
    int i;
    if (infoType != 1 /* CT_CTYPE1 */ || length < 0) return FALSE;
    for (i = 0; i < length; i++) {
        WCHAR c = source[i];
        BOOL space = c == 0x1680 || (c >= 0x2000 && c <= 0x200B) || c == 0x2028 || c == 0x2029 || c == 0x3000;
        types[i] = space ? 0x0008 /* C1_SPACE */ : 0;
    }
    return TRUE;
}

static WCHAR g_modulePath[MAX_PATH + 1];

DWORD WINAPI GetModuleFileNameW(HMODULE module, LPWSTR fileName, DWORD size)
{
    DWORD length = 0;
    (void)module;
    while (g_modulePath[length] != 0) length++;
    if (size == 0) return 0;
    if (length >= size) {                         /* truncated, as Windows 2000 does */
        memcpy(fileName, g_modulePath, (size - 1) * sizeof(WCHAR));
        fileName[size - 1] = 0;
        return size;
    }
    memcpy(fileName, g_modulePath, (length + 1) * sizeof(WCHAR));
    return length;
}

/*===========================================================================
  advapi32: an in-memory registry (keys are full paths, compared without
  regard to ASCII case).
===========================================================================*/
#define HOST_REG_MAX_KEYS   32
#define HOST_REG_MAX_VALUES 8
#define HOST_REG_TEXT       300

typedef struct HOST_REG_VALUE { char name[64]; char data[HOST_REG_TEXT]; DWORD type; } HOST_REG_VALUE;
typedef struct HOST_REG_KEY {
    BOOL           used;
    char           path[HOST_REG_TEXT];
    HOST_REG_VALUE values[HOST_REG_MAX_VALUES];
    int            valueCount;
} HOST_REG_KEY;

static HOST_REG_KEY g_registry[HOST_REG_MAX_KEYS];

/* Handles: 0x80000002 is HKEY_LOCAL_MACHINE, (index + 1) an opened key. */
static const char *RegistryHandlePath(HANDLE key)
{
    ULONG_PTR value = (ULONG_PTR)key;
    if (value == 0x80000002UL) return "HKLM";
    if (value >= 1 && value <= HOST_REG_MAX_KEYS && g_registry[value - 1].used) return g_registry[value - 1].path;
    return NULL;
}

static void NarrowInto(char *out, size_t size, LPCWSTR text)
{
    size_t i = 0;
    for (; text != NULL && text[i] != 0 && i + 1 < size; i++) out[i] = text[i] < 0x80 ? (char)text[i] : '?';
    out[i] = 0;
}

static int RegistryFind(const char *path)
{
    int i;
    for (i = 0; i < HOST_REG_MAX_KEYS; i++)
        if (g_registry[i].used && strcasecmp(g_registry[i].path, path) == 0) return i;
    return -1;
}

/* "<parent path>\<subKey>" into out (HOST_REG_TEXT bytes). */
static BOOL RegistryJoin(char *out, HANDLE parent, LPCWSTR subKey)
{
    const char *parentPath = RegistryHandlePath(parent);
    size_t length;
    if (parentPath == NULL) return FALSE;
    length = strlen(parentPath);
    if (length + 2 >= HOST_REG_TEXT) return FALSE;
    memcpy(out, parentPath, length);
    out[length++] = '\\';
    NarrowInto(out + length, HOST_REG_TEXT - length, subKey);
    return TRUE;
}

LONG WINAPI RegCreateKeyExW(HANDLE key, LPCWSTR subKey, DWORD reserved, LPWSTR className, DWORD options,
                            DWORD access, void *security, HANDLE *result, DWORD *disposition)
{
    char path[HOST_REG_TEXT];
    int index, i;
    (void)reserved; (void)className; (void)options; (void)access; (void)security;
    if (!RegistryJoin(path, key, subKey)) return 6;                      /* ERROR_INVALID_HANDLE */
    index = RegistryFind(path);
    if (index < 0) {
        for (i = 0; i < HOST_REG_MAX_KEYS && g_registry[i].used; i++) { }
        if (i == HOST_REG_MAX_KEYS) return 8;                             /* ERROR_NOT_ENOUGH_MEMORY */
        memset(&g_registry[i], 0, sizeof(g_registry[i]));
        g_registry[i].used = TRUE;
        snprintf(g_registry[i].path, sizeof(g_registry[i].path), "%s", path);
        index = i;
    }
    if (disposition != NULL) *disposition = 1;
    *result = (HANDLE)(ULONG_PTR)(index + 1);
    return 0;
}

LONG WINAPI RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options, DWORD access, HANDLE *result)
{
    char path[HOST_REG_TEXT];
    int index;
    (void)options; (void)access;
    if (!RegistryJoin(path, key, subKey)) return 6;
    index = RegistryFind(path);
    if (index < 0) return 2;                                              /* ERROR_FILE_NOT_FOUND */
    *result = (HANDLE)(ULONG_PTR)(index + 1);
    return 0;
}

LONG WINAPI RegSetValueExW(HANDLE key, LPCWSTR valueName, DWORD reserved, DWORD type, const BYTE *data,
                           DWORD bytes)
{
    ULONG_PTR handle = (ULONG_PTR)key;
    HOST_REG_KEY *entry;
    char name[64];
    int i;
    (void)reserved;
    if (handle < 1 || handle > HOST_REG_MAX_KEYS || !g_registry[handle - 1].used) return 6;
    entry = &g_registry[handle - 1];
    NarrowInto(name, sizeof(name), valueName);
    for (i = 0; i < entry->valueCount && strcasecmp(entry->values[i].name, name) != 0; i++) { }
    if (i == entry->valueCount) {
        if (i == HOST_REG_MAX_VALUES) return 8;
        entry->valueCount++;
    }
    snprintf(entry->values[i].name, sizeof(entry->values[i].name), "%s", name);
    entry->values[i].type = type;
    /* REG_SZ: the byte count must cover the text and its terminator. */
    {
        const WCHAR *text = (const WCHAR *)data;
        DWORD characters = bytes / sizeof(WCHAR);
        if (characters == 0 || text[characters - 1] != 0) snprintf(entry->values[i].data, HOST_REG_TEXT, "<unterminated>");
        else NarrowInto(entry->values[i].data, HOST_REG_TEXT, text);
    }
    return 0;
}

/* Windows 2000's RegDeleteKey refuses a key that still has subkeys. */
LONG WINAPI RegDeleteKeyW(HANDLE key, LPCWSTR subKey)
{
    char path[HOST_REG_TEXT], prefix[HOST_REG_TEXT + 2];
    int index, i;
    if (!RegistryJoin(path, key, subKey)) return 6;
    index = RegistryFind(path);
    if (index < 0) return 2;
    snprintf(prefix, sizeof(prefix), "%s\\", path);
    for (i = 0; i < HOST_REG_MAX_KEYS; i++)
        if (g_registry[i].used && strncasecmp(g_registry[i].path, prefix, strlen(prefix)) == 0) return 5;
    g_registry[index].used = FALSE;
    return 0;
}

LONG WINAPI RegCloseKey(HANDLE key) { (void)key; return 0; }

static int ComparePaths(const void *first, const void *second)
{
    return strcasecmp(*(const char *const *)first, *(const char *const *)second);
}

static void PrintRegistry(void)
{
    const char *paths[HOST_REG_MAX_KEYS];
    int count = 0, i, j;
    for (i = 0; i < HOST_REG_MAX_KEYS; i++) if (g_registry[i].used) paths[count++] = g_registry[i].path;
    qsort(paths, count, sizeof(paths[0]), ComparePaths);
    for (i = 0; i < count; i++) {
        const HOST_REG_KEY *entry = &g_registry[RegistryFind(paths[i])];
        printf("KEY %s\n", entry->path);
        for (j = 0; j < entry->valueCount; j++)
            printf("VALUE %s|%s|%lu|%s\n", entry->path, entry->values[j].name[0] ? entry->values[j].name : "@",
                   (unsigned long)entry->values[j].type, entry->values[j].data);
    }
}

/*===========================================================================
  oleaut32
===========================================================================*/
BSTR WINAPI SysAllocString(const WCHAR *text)
{
    size_t length = 0;
    unsigned char *block;
    if (text == NULL) return NULL;
    while (text[length] != 0) length++;
    block = (unsigned char *)malloc(4 + (length + 1) * sizeof(WCHAR));
    if (block == NULL) return NULL;
    *(unsigned int *)block = (unsigned int)(length * sizeof(WCHAR));      /* the BSTR length prefix */
    memcpy(block + 4, text, (length + 1) * sizeof(WCHAR));
    return (BSTR)(block + 4);
}

VOID WINAPI SysFreeString(BSTR text)
{
    if (text != NULL) free((unsigned char *)text - 4);
}

VOID WINAPI VariantInit(WU_VARIANT *value)
{
    value->vt = WU_VT_EMPTY;
    value->reserved1 = value->reserved2 = value->reserved3 = 0;
}

HRESULT WINAPI VariantClear(WU_VARIANT *value)
{
    if (value->vt == WU_VT_BSTR) SysFreeString(value->value.bstrVal);
    value->vt = WU_VT_EMPTY;
    return WU_S_OK;
}

#define HOST_DISP_E_TYPEMISMATCH ((HRESULT)0x80020005L)
#define HOST_DISP_E_BADVARTYPE   ((HRESULT)0x80020008L)

/* VariantChangeTypeEx for the one conversion the module asks for: a BSTR in
   the en-US locale to VT_R8. The numbers the WQL lexer can hand over are
   made of digits, '.', 'E', 'e', '+' and '-'; OLE accepts
   [+|-] digits [. digits] [(E|e) [+|-] digits] with at least one mantissa
   digit, and so does this stand-in. */
HRESULT WINAPI VariantChangeTypeEx(WU_VARIANT *destination, WU_VARIANT *source, LCID locale, USHORT flags,
                                   VARTYPE type)
{
    char narrow[128];
    const WCHAR *text;
    size_t i = 0, length = 0;
    int mantissaDigits = 0, exponentDigits = 0;
    double number;
    (void)flags;
    if (locale != 0x0409 || source->vt != WU_VT_BSTR || type != WU_VT_R8) return HOST_DISP_E_BADVARTYPE;
    text = source->value.bstrVal;
    while (text[length] != 0) {
        if (length + 1 >= sizeof(narrow) || text[length] > 0x7F) return HOST_DISP_E_TYPEMISMATCH;
        narrow[length] = (char)text[length];
        length++;
    }
    narrow[length] = 0;
    if (narrow[i] == '+' || narrow[i] == '-') i++;
    while (narrow[i] >= '0' && narrow[i] <= '9') { i++; mantissaDigits++; }
    if (narrow[i] == '.') {
        i++;
        while (narrow[i] >= '0' && narrow[i] <= '9') { i++; mantissaDigits++; }
    }
    if (mantissaDigits == 0) return HOST_DISP_E_TYPEMISMATCH;
    if (narrow[i] == 'e' || narrow[i] == 'E') {
        i++;
        if (narrow[i] == '+' || narrow[i] == '-') i++;
        while (narrow[i] >= '0' && narrow[i] <= '9') { i++; exponentDigits++; }
        if (exponentDigits == 0) return HOST_DISP_E_TYPEMISMATCH;
    }
    if (narrow[i] != 0) return HOST_DISP_E_TYPEMISMATCH;
    number = strtod(narrow, NULL);
    if (destination == source) SysFreeString(source->value.bstrVal);
    destination->vt = WU_VT_R8;
    destination->value.dblVal = number;
    return WU_S_OK;
}

/*===========================================================================
  ole32
===========================================================================*/

/* The free-threaded marshaler, aggregated: CoCreateFreeThreadedMarshaler
   returns its own (inner) IUnknown; the IMarshal it hands out delegates its
   IUnknown methods to the outer object, as COM's does. */
typedef struct HOST_FTM HOST_FTM;
typedef struct HOST_FTM_VTBL {
    HRESULT (WINAPI *QueryInterface)(void *self, WU_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(void *self);
    ULONG   (WINAPI *Release)(void *self);
} HOST_FTM_VTBL;
struct HOST_FTM {
    const HOST_FTM_VTBL *innerVtbl;       /* the non-delegating IUnknown */
    const HOST_FTM_VTBL *marshalVtbl;     /* IMarshal (only its IUnknown part is needed) */
    WU_UNKNOWN          *outer;
    LONG volatile        referenceCount;
};

#define FTM_FROM_MARSHAL(p) ((HOST_FTM *)((char *)(p) - sizeof(const HOST_FTM_VTBL *)))

static HRESULT WINAPI FtmInnerQueryInterface(void *self, WU_REFGUID iid, void **object)
{
    HOST_FTM *ftm = (HOST_FTM *)self;
    if (WuGuidEqual(iid, &WU_IID_IUnknown)) {
        *object = ftm;
        __sync_add_and_fetch(&ftm->referenceCount, 1);
        return WU_S_OK;
    }
    if (WuGuidEqual(iid, &WU_IID_IMarshal)) {
        *object = &ftm->marshalVtbl;
        ftm->outer->lpVtbl->AddRef(ftm->outer);
        return WU_S_OK;
    }
    *object = NULL;
    return WU_E_NOINTERFACE;
}
static ULONG WINAPI FtmInnerAddRef(void *self) { return (ULONG)__sync_add_and_fetch(&((HOST_FTM *)self)->referenceCount, 1); }
static ULONG WINAPI FtmInnerRelease(void *self)
{
    HOST_FTM *ftm = (HOST_FTM *)self;
    LONG remaining = __sync_sub_and_fetch(&ftm->referenceCount, 1);
    if (remaining == 0) free(ftm);
    return (ULONG)remaining;
}
static HRESULT WINAPI FtmMarshalQueryInterface(void *self, WU_REFGUID iid, void **object)
{
    HOST_FTM *ftm = FTM_FROM_MARSHAL(self);
    return ftm->outer->lpVtbl->QueryInterface(ftm->outer, iid, object);
}
static ULONG WINAPI FtmMarshalAddRef(void *self) { HOST_FTM *ftm = FTM_FROM_MARSHAL(self); return ftm->outer->lpVtbl->AddRef(ftm->outer); }
static ULONG WINAPI FtmMarshalRelease(void *self) { HOST_FTM *ftm = FTM_FROM_MARSHAL(self); return ftm->outer->lpVtbl->Release(ftm->outer); }

static const HOST_FTM_VTBL g_ftmInnerVtbl = { FtmInnerQueryInterface, FtmInnerAddRef, FtmInnerRelease };
static const HOST_FTM_VTBL g_ftmMarshalVtbl = { FtmMarshalQueryInterface, FtmMarshalAddRef, FtmMarshalRelease };

HRESULT WINAPI CoCreateFreeThreadedMarshaler(WU_UNKNOWN *outer, WU_UNKNOWN **marshaler)
{
    HOST_FTM *ftm = (HOST_FTM *)calloc(1, sizeof(*ftm));
    *marshaler = NULL;
    if (ftm == NULL) return WU_E_OUTOFMEMORY;
    ftm->innerVtbl = &g_ftmInnerVtbl;
    ftm->marshalVtbl = &g_ftmMarshalVtbl;
    ftm->outer = outer;
    ftm->referenceCount = 1;
    *marshaler = (WU_UNKNOWN *)ftm;
    return WU_S_OK;
}

#define HOST_REGDB_E_CLASSNOTREG ((HRESULT)0x80040154L)
static int g_classesRegistered;
static LONG volatile g_coCreateInstanceCalls;

typedef struct HOST_CLASS_FACTORY HOST_CLASS_FACTORY;
typedef struct HOST_CLASS_FACTORY_VTBL {
    HRESULT (WINAPI *QueryInterface)(HOST_CLASS_FACTORY *self, WU_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(HOST_CLASS_FACTORY *self);
    ULONG   (WINAPI *Release)(HOST_CLASS_FACTORY *self);
    HRESULT (WINAPI *CreateInstance)(HOST_CLASS_FACTORY *self, WU_UNKNOWN *outer, WU_REFGUID iid, void **object);
    HRESULT (WINAPI *LockServer)(HOST_CLASS_FACTORY *self, BOOL lock);
} HOST_CLASS_FACTORY_VTBL;
struct HOST_CLASS_FACTORY { const HOST_CLASS_FACTORY_VTBL *lpVtbl; };

/* An in-process server registered for the class answers through its own
   class factory, as COM's CoCreateInstance does. */
HRESULT WINAPI CoCreateInstance(WU_REFGUID clsid, WU_UNKNOWN *outer, DWORD context, WU_REFGUID iid, void **object)
{
    HOST_CLASS_FACTORY *factory = NULL;
    HRESULT hr;
    __sync_add_and_fetch(&g_coCreateInstanceCalls, 1);
    *object = NULL;
    if (!(context & 1 /* CLSCTX_INPROC_SERVER */) || !g_classesRegistered) return HOST_REGDB_E_CLASSNOTREG;
    hr = DllGetClassObject(clsid, &WU_IID_IClassFactory, (void **)&factory);
    if (WU_FAILED(hr)) return HOST_REGDB_E_CLASSNOTREG;
    hr = factory->lpVtbl->CreateInstance(factory, outer, iid, object);
    factory->lpVtbl->Release(factory);
    return hr;
}

/*===========================================================================
  Commands.
===========================================================================*/
#define DLL_PROCESS_DETACH_CODE 0
#define DLL_PROCESS_ATTACH_CODE 1
static const HINSTANCE kModuleHandle = (HINSTANCE)0x28000000;

static void WidenInto(WCHAR *out, size_t size, const char *text)
{
    size_t i = 0;
    for (; text[i] != 0 && i + 1 < size; i++) out[i] = (WCHAR)(unsigned char)text[i];
    out[i] = 0;
}

static int CommandRun(const char *casesPath, unsigned long section, int registered)
{
    FILE *file = fopen(casesPath, "rb");
    char *script;
    long size;
    int result;
    if (file == NULL) { perror(casesPath); return 2; }
    fseek(file, 0, SEEK_END);
    size = ftell(file);
    fseek(file, 0, SEEK_SET);
    script = (char *)malloc((size_t)size + 1);
    if (script == NULL || fread(script, 1, (size_t)size, file) != (size_t)size) { fclose(file); return 2; }
    fclose(file);
    script[size] = 0;
    g_classesRegistered = registered;
    DllEntry(kModuleHandle, DLL_PROCESS_ATTACH_CODE, NULL);
    result = WmiutilsTestRun(DllGetClassObject, script, (unsigned long)size, section);
    fflush(stdout);
    DllEntry(kModuleHandle, DLL_PROCESS_DETACH_CODE, NULL);
    free(script);
    return result;
}

static int CommandRegister(const char *modulePath)
{
    HRESULT hr;
    WidenInto(g_modulePath, sizeof(g_modulePath) / sizeof(g_modulePath[0]), modulePath);
    DllEntry(kModuleHandle, DLL_PROCESS_ATTACH_CODE, NULL);
    hr = DllRegisterServer();
    printf("REGISTER 0x%08lx\n", (unsigned long)hr);
    PrintRegistry();
    hr = DllUnregisterServer();
    printf("UNREGISTER 0x%08lx\n", (unsigned long)hr);
    PrintRegistry();
    DllEntry(kModuleHandle, DLL_PROCESS_DETACH_CODE, NULL);
    return 0;
}

static int CommandLifetime(void)
{
    HOST_CLASS_FACTORY *pathFactory = NULL, *queryFactory = NULL;
    WU_UNKNOWN *path = NULL, *query = NULL;
    DllEntry(kModuleHandle, DLL_PROCESS_ATTACH_CODE, NULL);
    printf("idle=0x%08lx\n", (unsigned long)DllCanUnloadNow());
    DllGetClassObject(&WU_CLSID_WbemDefPath, &WU_IID_IClassFactory, (void **)&pathFactory);
    DllGetClassObject(&WU_CLSID_WbemQuery, &WU_IID_IClassFactory, (void **)&queryFactory);
    printf("factories=0x%08lx\n", (unsigned long)DllCanUnloadNow());
    pathFactory->lpVtbl->CreateInstance(pathFactory, NULL, &WU_IID_IWbemPath, (void **)&path);
    printf("path=0x%08lx\n", (unsigned long)DllCanUnloadNow());
    path->lpVtbl->Release(path);
    printf("path-released=0x%08lx\n", (unsigned long)DllCanUnloadNow());
    queryFactory->lpVtbl->CreateInstance(queryFactory, NULL, &WU_IID_IWbemQuery, (void **)&query);
    printf("query=0x%08lx\n", (unsigned long)DllCanUnloadNow());
    query->lpVtbl->Release(query);
    printf("query-released=0x%08lx\n", (unsigned long)DllCanUnloadNow());
    queryFactory->lpVtbl->LockServer(queryFactory, TRUE);
    printf("locked=0x%08lx\n", (unsigned long)DllCanUnloadNow());
    queryFactory->lpVtbl->LockServer(queryFactory, FALSE);
    printf("unlocked=0x%08lx\n", (unsigned long)DllCanUnloadNow());
    printf("unknown-class=0x%08lx\n",
           (unsigned long)DllGetClassObject(&WU_IID_IUnknown, &WU_IID_IClassFactory, (void **)&path));
    pathFactory->lpVtbl->Release(pathFactory);
    queryFactory->lpVtbl->Release(queryFactory);
    printf("factories-released=0x%08lx\n", (unsigned long)DllCanUnloadNow());
    DllEntry(kModuleHandle, DLL_PROCESS_DETACH_CODE, NULL);
    return 0;
}

/*---------------------------------------------------------------------------
  threads: the vtables used through minimal local declarations.
---------------------------------------------------------------------------*/
typedef struct HOST_QUERY HOST_QUERY;
typedef struct HOST_QUERY_VTBL {
    HRESULT (WINAPI *QueryInterface)(HOST_QUERY *self, WU_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(HOST_QUERY *self);
    ULONG   (WINAPI *Release)(HOST_QUERY *self);
    HRESULT (WINAPI *Empty)(HOST_QUERY *self);
    HRESULT (WINAPI *SetLanguageFeatures)(HOST_QUERY *self, ULONG flags, ULONG count, ULONG *features);
    HRESULT (WINAPI *TestLanguageFeatures)(HOST_QUERY *self, ULONG flags, ULONG *count, ULONG *features);
    HRESULT (WINAPI *Parse)(HOST_QUERY *self, LPCWSTR language, LPCWSTR query, ULONG flags);
    HRESULT (WINAPI *GetAnalysis)(HOST_QUERY *self, ULONG type, ULONG flags, void **analysis);
    HRESULT (WINAPI *FreeMemory)(HOST_QUERY *self, void *memory);
} HOST_QUERY_VTBL;
struct HOST_QUERY { const HOST_QUERY_VTBL *lpVtbl; };

typedef struct HOST_PATH HOST_PATH;
typedef struct HOST_PATH_VTBL {
    HRESULT (WINAPI *QueryInterface)(HOST_PATH *self, WU_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(HOST_PATH *self);
    ULONG   (WINAPI *Release)(HOST_PATH *self);
    HRESULT (WINAPI *SetText)(HOST_PATH *self, ULONG mode, LPCWSTR text);
    HRESULT (WINAPI *GetText)(HOST_PATH *self, LONG flags, ULONG *chars, LPWSTR text);
} HOST_PATH_VTBL;
struct HOST_PATH { const HOST_PATH_VTBL *lpVtbl; };

static HOST_CLASS_FACTORY *g_threadPathFactory, *g_threadQueryFactory;
static HOST_QUERY *g_sharedQuery;
static HOST_PATH *g_sharedPath;
static int g_threadRounds;
static LONG volatile g_threadFailures;

static const char *const kThreadQueries[] = {
    "SELECT * FROM Win32_Process WHERE Handle = 4 OR Name LIKE \"a%\"",
    "SELECT ID, Name FROM OfficeSoftwareProtectionProduct WHERE PartialProductKey <> NULL",
    "ASSOCIATORS OF {Win32_Service.Name=\"Spooler\"} WHERE ResultClass = Win32_Service",
    "SELECT * FROM A WHERE NOT (B = 1 AND C = 2) ORDER BY D DESC",
    "SELECT * FROM",
};
static const char *const kThreadPaths[] = {
    "\\\\.\\root\\cimv2:Win32_Service.Name=\"Spooler\"",
    "Win32_Process.Handle=4",
    "root\\default:StdRegProv",
    "\\\\server\\root:A.B=1,C=\"x\"",
};

/* Parse, then take and release every analysis. On a query object other
   threads share, the reserved analysis (the parse tree itself) is skipped:
   another thread's Parse replaces it between GetAnalysis and FreeMemory, and
   FreeMemory then rightly no longer knows the pointer. */
static void ExerciseQuery(HOST_QUERY *query, const char *text, BOOL shared)
{
    WCHAR wide[256];
    static const WCHAR kWql[] = { 'W', 'Q', 'L', 0 };
    void *analysis;
    ULONG types[] = { 1, 2, 4, 0x8000000 };
    unsigned int i;
    WidenInto(wide, 256, text);
    query->lpVtbl->Parse(query, kWql, wide, 0);
    for (i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        if (shared && types[i] == 0x8000000) continue;
        analysis = NULL;
        if (WU_SUCCEEDED(query->lpVtbl->GetAnalysis(query, types[i], 0, &analysis)) && analysis != NULL &&
            WU_FAILED(query->lpVtbl->FreeMemory(query, analysis)))
            __sync_add_and_fetch(&g_threadFailures, 1);
    }
}

static void ExercisePath(HOST_PATH *path, const char *text)
{
    WCHAR wide[256], out[512];
    ULONG chars = 512;
    WidenInto(wide, 256, text);
    if (WU_FAILED(path->lpVtbl->SetText(path, 4, wide)) ||
        WU_FAILED(path->lpVtbl->GetText(path, 0, &chars, out)))
        __sync_add_and_fetch(&g_threadFailures, 1);
}

static void *ThreadMain(void *argument)
{
    unsigned int seed = (unsigned int)(ULONG_PTR)argument;
    int round;
    for (round = 0; round < g_threadRounds; round++) {
        HOST_QUERY *query = NULL;
        HOST_PATH *path = NULL;
        const char *queryText = kThreadQueries[(seed + (unsigned int)round) % 5];
        const char *pathText = kThreadPaths[(seed + (unsigned int)round) % 4];
        g_threadQueryFactory->lpVtbl->CreateInstance(g_threadQueryFactory, NULL, &WU_IID_IWbemQuery, (void **)&query);
        g_threadPathFactory->lpVtbl->CreateInstance(g_threadPathFactory, NULL, &WU_IID_IWbemPath, (void **)&path);
        if (query == NULL || path == NULL) { __sync_add_and_fetch(&g_threadFailures, 1); break; }
        ExerciseQuery(query, queryText, FALSE);
        ExerciseQuery(g_sharedQuery, queryText, TRUE);
        ExercisePath(path, pathText);
        ExercisePath(g_sharedPath, pathText);
        query->lpVtbl->Release(query);
        path->lpVtbl->Release(path);
    }
    return NULL;
}

static int CommandThreads(int count, int rounds)
{
    pthread_t threads[64];
    int i;
    if (count < 1 || count > 64) return 2;
    g_classesRegistered = 1;
    g_threadRounds = rounds;
    DllEntry(kModuleHandle, DLL_PROCESS_ATTACH_CODE, NULL);
    DllGetClassObject(&WU_CLSID_WbemDefPath, &WU_IID_IClassFactory, (void **)&g_threadPathFactory);
    DllGetClassObject(&WU_CLSID_WbemQuery, &WU_IID_IClassFactory, (void **)&g_threadQueryFactory);
    g_threadQueryFactory->lpVtbl->CreateInstance(g_threadQueryFactory, NULL, &WU_IID_IWbemQuery, (void **)&g_sharedQuery);
    g_threadPathFactory->lpVtbl->CreateInstance(g_threadPathFactory, NULL, &WU_IID_IWbemPath, (void **)&g_sharedPath);
    for (i = 0; i < count; i++) pthread_create(&threads[i], NULL, ThreadMain, (void *)(ULONG_PTR)i);
    for (i = 0; i < count; i++) pthread_join(threads[i], NULL);
    g_sharedQuery->lpVtbl->Release(g_sharedQuery);
    g_sharedPath->lpVtbl->Release(g_sharedPath);
    g_threadPathFactory->lpVtbl->Release(g_threadPathFactory);
    g_threadQueryFactory->lpVtbl->Release(g_threadQueryFactory);
    printf("%s unload=0x%08lx failures=%ld\n", g_threadFailures ? "FAILED" : "OK",
           (unsigned long)DllCanUnloadNow(), (long)g_threadFailures);
    DllEntry(kModuleHandle, DLL_PROCESS_DETACH_CODE, NULL);
    return g_threadFailures ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc >= 5 && strcmp(argv[1], "run") == 0)
        return CommandRun(argv[2], strtoul(argv[3], NULL, 10), atoi(argv[4]));
    if (argc >= 3 && strcmp(argv[1], "register") == 0) return CommandRegister(argv[2]);
    if (argc >= 2 && strcmp(argv[1], "lifetime") == 0) return CommandLifetime();
    if (argc >= 4 && strcmp(argv[1], "threads") == 0) return CommandThreads(atoi(argv[2]), atoi(argv[3]));
    fprintf(stderr, "usage: %s run <cases> <section> <registered> | register <modulePath> | lifetime |"
                    " threads <count> <rounds>\n", argv[0]);
    return 2;
}
