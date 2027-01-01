/*===========================================================================
  win32_hostshim.c -- the Win32 services the ExWrapper modules under host test
                      use (ExAdvapi's CryptoAPI provider, ExBcrypt's CNG
                      surface, ExKernel's Side-by-Side layer), implemented on
                      Linux so those sources can be unit-tested on the build
                      host.

  Host-test only; never part of a Windows build. One shared file, so every
  host suite stands on the same stand-ins; file-system services live beside it
  in win32_fileshim.c for the suites that need files. The ExCore runtime itself
  is not imitated here: suites link the real core/excore.c (built with
  EXCORE_HOSTED). The "native" CryptoAPI functions stand in for the Windows 2000
  providers: they serve PROV_RSA_FULL with a recognisable fake handle and report
  every other provider type as not defined -- exactly the situation on Windows
  2000 -- and they count their calls so the tests can prove which provider
  handled a request.
===========================================================================*/
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "exadvapi_crypto.h"

/* ---- error state ------------------------------------------------------- */
static __thread DWORD g_lastError;
DWORD GetLastError(void) { return g_lastError; }
VOID SetLastError(DWORD error) { g_lastError = error; }

/* ---- heap -------------------------------------------------------------- */
HANDLE GetProcessHeap(void) { return (HANDLE)1; }
PVOID HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes)
{
    (void)heap;
    return (flags & 8) ? calloc(1, bytes) : malloc(bytes);
}
BOOL HeapFree(HANDLE heap, DWORD flags, PVOID memory) { (void)heap; (void)flags; free(memory); return TRUE; }
PVOID HeapReAlloc(HANDLE heap, DWORD flags, PVOID memory, SIZE_T bytes)
{
    (void)heap; (void)flags;
    return realloc(memory, bytes);
}

/* ---- strings ----------------------------------------------------------- */
/* CompareStringW over the host: an ordinal comparison, ASCII letters folded
   with NORM_IGNORECASE (1) -- what the SxS layer's system-directory test
   asks of it. A length of -1 means NUL-terminated. Returns CSTR_LESS_THAN
   (1), CSTR_EQUAL (2) or CSTR_GREATER_THAN (3). */
int CompareStringW(DWORD locale, DWORD flags, const WCHAR *first, int firstLength,
                   const WCHAR *second, int secondLength)
{
    int i;
    (void)locale;
    if (firstLength < 0)  for (firstLength = 0; first[firstLength]; firstLength++) {}
    if (secondLength < 0) for (secondLength = 0; second[secondLength]; secondLength++) {}
    for (i = 0; i < firstLength && i < secondLength; i++) {
        WCHAR a = first[i], b = second[i];
        if ((flags & 1) && a >= 'A' && a <= 'Z') a = (WCHAR)(a + 32);
        if ((flags & 1) && b >= 'A' && b <= 'Z') b = (WCHAR)(b + 32);
        if (a != b) return a < b ? 1 : 3;
    }
    return firstLength == secondLength ? 2 : (firstLength < secondLength ? 1 : 3);
}

/* ---- synchronization (one lock is all the provider uses) --------------- */
static pthread_mutex_t g_lock;
VOID InitializeCriticalSection(void *section)
{
    pthread_mutexattr_t attributes;
    (void)section;
    pthread_mutexattr_init(&attributes);
    pthread_mutexattr_settype(&attributes, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&g_lock, &attributes);
}
VOID EnterCriticalSection(void *section) { (void)section; pthread_mutex_lock(&g_lock); }
VOID LeaveCriticalSection(void *section) { (void)section; pthread_mutex_unlock(&g_lock); }
LONG InterlockedIncrement(LONG volatile *value) { return __sync_add_and_fetch(value, 1); }
LONG InterlockedDecrement(LONG volatile *value) { return __sync_sub_and_fetch(value, 1); }
/* Full barrier, like the Windows original (__sync_lock_test_and_set is acquire-only). */
LONG InterlockedExchange(LONG volatile *target, LONG value) { return __atomic_exchange_n(target, value, __ATOMIC_SEQ_CST); }
LONG InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand)
{ return __sync_val_compare_and_swap(target, comparand, exchange); }
VOID Sleep(DWORD milliseconds) { (void)milliseconds; }
/* ExSpinLockAcquire's yield between rounds (include/excore.h): give the
   processor to any ready thread, as Windows' SwitchToThread does. */
BOOL SwitchToThread(void) { return sched_yield() == 0; }
/* ... and its question whether the lock's holder can still be there. (Weak: a
   suite that links ExCore itself has ExCore's.) */
__attribute__((weak)) BOOL ExCoreIsOnlyThread(void) { return 0; }

/* ---- randomness (RtlGenRandom) ------------------------------------------ */
BOOLEAN ExAdvapiSystemFunction036(PVOID buffer, ULONG length)
{
    FILE *source = fopen("/dev/urandom", "rb");
    size_t got;
    if (source == NULL) return 0;
    got = fread(buffer, 1, length, source);
    fclose(source);
    return got == length;
}

/* ---- code-page conversion (ExCore converts through these) ------------------
   CP_UTF8 is decoded for real (manifests are UTF-8); any other code page is
   treated as Latin-1, which is all the tests pass through the ANSI paths. */
#define HOST_CP_UTF8 65001u
INT MultiByteToWideChar(UINT codePage, DWORD flags, LPCSTR source, INT sourceLength,
                        LPWSTR destination, INT capacity)
{
    const unsigned char *in = (const unsigned char *)source;
    INT length = (sourceLength < 0) ? (INT)strlen(source) + 1 : sourceLength, i = 0, written = 0;
    (void)flags;
    while (i < length) {
        unsigned long codePoint = in[i];
        int extra = 0;
        if (codePage == HOST_CP_UTF8) {
            if (codePoint >= 0xF0)      { codePoint &= 0x07; extra = 3; }
            else if (codePoint >= 0xE0) { codePoint &= 0x0F; extra = 2; }
            else if (codePoint >= 0xC0) { codePoint &= 0x1F; extra = 1; }
            if (extra != 0 && i + extra >= length) return 0;               /* truncated sequence */
            while (extra-- > 0) codePoint = (codePoint << 6) | (in[++i] & 0x3F);
        }
        i++;
        if (codePoint >= 0x10000) {                                       /* surrogate pair */
            if (destination != NULL) {
                if (written + 2 > capacity) return 0;
                destination[written]     = (WCHAR)(0xD800 + ((codePoint - 0x10000) >> 10));
                destination[written + 1] = (WCHAR)(0xDC00 + ((codePoint - 0x10000) & 0x3FF));
            }
            written += 2;
        } else {
            if (destination != NULL) {
                if (written + 1 > capacity) return 0;
                destination[written] = (WCHAR)codePoint;
            }
            written++;
        }
    }
    return written;
}
INT WideCharToMultiByte(UINT codePage, DWORD flags, LPCWSTR source, INT sourceLength, LPSTR destination,
                        INT capacity, LPCSTR defaultChar, PBOOL usedDefaultChar)
{
    INT length = 0, i;
    (void)codePage; (void)flags; (void)defaultChar; (void)usedDefaultChar;
    if (sourceLength < 0) { while (source[length] != 0) length++; length++; } else length = sourceLength;
    if (destination == NULL) return length;
    if (length > capacity) return 0;
    for (i = 0; i < length; i++) destination[i] = (CHAR)(source[i] < 0x100 ? source[i] : '?');
    return length;
}

/* ---- process / thread identity and clocks (ExBcrypt's DRBG fallback) ---- */
DWORD GetTickCount(void) { return 0x00012345u; }
DWORD GetCurrentProcessId(void) { return 4242u; }
DWORD GetCurrentThreadId(void) { return 77u; }
BOOL QueryPerformanceCounter(void *counter) { memset(counter, 0, 8); return TRUE; }

/* ---- loaded modules -----------------------------------------------------
   No real Windows module is ever loaded in a test process. A suite that needs
   one to "be loaded" registers it here by base name, in one of two forms:
     * HostRegisterModule: a module known by its exports -- e.g. the SxS suite
       registers ExNtdll.dll with the engine routines it links in, so ExKernel's
       GetModuleHandleW/GetProcAddress binding finds them;
     * HostRegisterImage: a module whose HMODULE is a real PE image in memory --
       e.g. a synthetic kernel32.dll whose import table the SxS loader
       integration interposes on, exactly as it does on Windows. VirtualProtect
       succeeds inside a registered image and nowhere else.
   By default nothing is registered: GetModuleHandle returns NULL, so the import
   redirectors (ExBcrypt's, ExCore's) find nothing to patch. */
typedef struct { const char *name; void *address; } HOST_EXPORT;
typedef struct {
    WCHAR              baseName[64];
    const HOST_EXPORT *exports;          /* export-table module, or NULL   */
    BYTE              *imageBase;        /* in-memory PE image, or NULL    */
    SIZE_T             imageSize;
} HOST_MODULE;
static HOST_MODULE g_hostModules[8];
static int         g_hostModuleCount;

static WCHAR HostLower(WCHAR c) { return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + 32) : c; }

static HOST_MODULE *HostFindModule(const char *baseName)
{
    int i, j;
    for (i = 0; i < g_hostModuleCount; i++) {
        for (j = 0; baseName[j] != 0 && HostLower(g_hostModules[i].baseName[j]) == HostLower((WCHAR)baseName[j]); j++) { }
        if (baseName[j] == 0 && g_hostModules[i].baseName[j] == 0) return &g_hostModules[i];
    }
    return NULL;
}

static HOST_MODULE *HostAddModule(const char *baseName)
{
    HOST_MODULE *module = HostFindModule(baseName);
    int j;
    if (module != NULL) return module;
    if (g_hostModuleCount >= 8) return NULL;
    module = &g_hostModules[g_hostModuleCount++];
    memset(module, 0, sizeof(*module));
    for (j = 0; baseName[j] != 0 && j < 63; j++) module->baseName[j] = (WCHAR)baseName[j];
    return module;
}

/* Register (or with exports == NULL, unregister) a module that counts as loaded. */
void HostRegisterModule(const char *baseName, const HOST_EXPORT *exports)
{
    HOST_MODULE *module;
    if (exports == NULL) {
        module = HostFindModule(baseName);
        if (module != NULL) *module = g_hostModules[--g_hostModuleCount];
        return;
    }
    module = HostAddModule(baseName);
    if (module != NULL) { module->exports = exports; module->imageBase = NULL; }
}

/* Register an in-memory PE image as the loaded module `baseName`. */
void HostRegisterImage(const char *baseName, void *imageBase, SIZE_T imageSize)
{
    HOST_MODULE *module = HostAddModule(baseName);
    if (module != NULL) { module->exports = NULL; module->imageBase = (BYTE *)imageBase; module->imageSize = imageSize; }
}

HMODULE GetModuleHandleW(LPCWSTR name)
{
    const WCHAR *base = name;
    int i, j;
    if (name == NULL) return NULL;
    for (j = 0; name[j] != 0; j++) if (name[j] == '\\' || name[j] == '/') base = name + j + 1;
    for (i = 0; i < g_hostModuleCount; i++) {
        for (j = 0; base[j] != 0 && HostLower(base[j]) == HostLower(g_hostModules[i].baseName[j]); j++) { }
        if (base[j] == 0 && g_hostModules[i].baseName[j] == 0)
            return g_hostModules[i].imageBase != NULL ? (HMODULE)g_hostModules[i].imageBase
                                                      : (HMODULE)&g_hostModules[i];
    }
    return NULL;
}
HMODULE LoadLibraryW(LPCWSTR name) { return GetModuleHandleW(name); }
HMODULE GetModuleHandleA(LPCSTR name) { (void)name; return NULL; }
HMODULE LoadLibraryA(LPCSTR name) { (void)name; return NULL; }
FARPROC GetProcAddress(HMODULE module, LPCSTR name)
{
    const HOST_EXPORT *export;
    char ordinalName[16];
    int i;
    if (module == NULL || name == NULL) return NULL;
    /* A lookup by ordinal (MAKEINTRESOURCE: a value below 0x10000) finds an
       export registered under the name "#<ordinal>", e.g. advapi32's
       ordinal-only aliases of the genuine CryptoAPI routines. */
    if ((ULONG_PTR)name < 0x10000) {
        snprintf(ordinalName, sizeof(ordinalName), "#%u", (unsigned)(ULONG_PTR)name);
        name = ordinalName;
    }
    for (i = 0; i < g_hostModuleCount; i++) {          /* only export-table modules answer */
        if ((HMODULE)&g_hostModules[i] != module || g_hostModules[i].exports == NULL) continue;
        for (export = g_hostModules[i].exports; export->name != NULL; export++)
            if (strcmp(export->name, name) == 0) return (FARPROC)export->address;
    }
    return NULL;
}
DWORD GetModuleFileNameW(HMODULE module, LPWSTR name, DWORD size) { (void)module; (void)name; (void)size; return 0; }
BOOL VirtualProtect(PVOID address, SIZE_T size, DWORD protect, DWORD *old)
{
    int i;
    (void)protect;
    for (i = 0; i < g_hostModuleCount; i++) {
        BYTE *base = g_hostModules[i].imageBase;
        if (base != NULL && (BYTE *)address >= base && (BYTE *)address + size <= base + g_hostModules[i].imageSize) {
            if (old != NULL) *old = 0x02u;                 /* PAGE_READONLY, as an import table is */
            return TRUE;
        }
    }
    return FALSE;
}

/* ---- the running executable's path (ExCore's ExCoreGetProcessImagePath reads
        the PEB on Windows; host builds ask the harness instead) -------------- */
static WCHAR g_processImagePath[520];
void HostSetProcessImagePath(const char *path)
{
    size_t i;
    for (i = 0; path[i] != 0 && i < 519; i++) g_processImagePath[i] = (WCHAR)(unsigned char)path[i];
    g_processImagePath[i] = 0;
}
LPCWSTR HostProcessImagePath(DWORD *lengthInCharacters)
{
    DWORD length = 0;
    while (g_processImagePath[length] != 0) length++;
    if (lengthInCharacters != NULL) *lengthInCharacters = length;
    return length != 0 ? g_processImagePath : NULL;
}

/* ---- thread-local storage (the SxS engine's activation stack, the loader's
        reentrancy flag) ---------------------------------------------------- */
static __thread PVOID g_tlsValues[64];
static LONG           g_tlsNext;
DWORD TlsAlloc(void) { LONG index = __sync_fetch_and_add(&g_tlsNext, 1); return index < 64 ? (DWORD)index : 0xFFFFFFFFu; }
BOOL  TlsFree(DWORD index) { (void)index; return TRUE; }
PVOID TlsGetValue(DWORD index) { return index < 64 ? g_tlsValues[index] : NULL; }
BOOL  TlsSetValue(DWORD index, PVOID value) { if (index >= 64) return FALSE; g_tlsValues[index] = value; return TRUE; }

/* ---- the "native Windows 2000" CryptoAPI --------------------------------- */
#define NATIVE_PROVIDER_HANDLE ((HCRYPTPROV)0x5000)
int g_nativeCalls;

static BOOL NativeHandleCall(ULONG_PTR handle)
{
    __sync_fetch_and_add(&g_nativeCalls, 1);
    if (handle == NATIVE_PROVIDER_HANDLE) return TRUE;
    SetLastError(ERROR_INVALID_HANDLE);
    return FALSE;
}

BOOL CryptAcquireContextW(HCRYPTPROV *provider, LPCWSTR container, LPCWSTR name, DWORD type, DWORD flags)
{
    (void)container; (void)name; (void)flags;
    __sync_fetch_and_add(&g_nativeCalls, 1);
    if (type == PROV_RSA_FULL) { *provider = NATIVE_PROVIDER_HANDLE; return TRUE; }
    SetLastError(NTE_PROV_TYPE_NOT_DEF);
    return FALSE;
}
BOOL CryptAcquireContextA(HCRYPTPROV *provider, LPCSTR container, LPCSTR name, DWORD type, DWORD flags)
{ (void)container; (void)name; return CryptAcquireContextW(provider, NULL, NULL, type, flags); }
BOOL CryptReleaseContext(HCRYPTPROV h, DWORD f) { (void)f; return NativeHandleCall(h); }
BOOL CryptContextAddRef(HCRYPTPROV h, DWORD *r, DWORD f) { (void)r; (void)f; return NativeHandleCall(h); }
/* Like the real Windows 2000 provider, the native PROV_RSA_FULL handle really
   produces random bytes (ExBcrypt's BCryptGenRandom draws its entropy here). */
BOOL CryptGenRandom(HCRYPTPROV h, DWORD l, BYTE *b)
{ return NativeHandleCall(h) && ExAdvapiSystemFunction036(b, l); }
BOOL CryptGetProvParam(HCRYPTPROV h, DWORD p, BYTE *d, DWORD *l, DWORD f) { (void)p; (void)d; (void)l; (void)f; return NativeHandleCall(h); }
BOOL CryptSetProvParam(HCRYPTPROV h, DWORD p, const BYTE *d, DWORD f) { (void)p; (void)d; (void)f; return NativeHandleCall(h); }
BOOL CryptHashSessionKey(HCRYPTHASH h, HCRYPTKEY k, DWORD f) { (void)k; (void)f; return NativeHandleCall(h); }
BOOL CryptDeriveKey(HCRYPTPROV h, ALG_ID a, HCRYPTHASH x, DWORD f, HCRYPTKEY *k) { (void)a; (void)x; (void)f; (void)k; return NativeHandleCall(h); }
BOOL CryptCreateHash(HCRYPTPROV h, ALG_ID a, HCRYPTKEY k, DWORD f, HCRYPTHASH *o) { (void)a; (void)k; (void)f; (void)o; return NativeHandleCall(h); }
BOOL CryptHashData(HCRYPTHASH h, const BYTE *d, DWORD l, DWORD f) { (void)d; (void)l; (void)f; return NativeHandleCall(h); }
BOOL CryptGetHashParam(HCRYPTHASH h, DWORD p, BYTE *d, DWORD *l, DWORD f) { (void)p; (void)d; (void)l; (void)f; return NativeHandleCall(h); }
BOOL CryptSetHashParam(HCRYPTHASH h, DWORD p, const BYTE *d, DWORD f) { (void)p; (void)d; (void)f; return NativeHandleCall(h); }
BOOL CryptDuplicateHash(HCRYPTHASH h, DWORD *r, DWORD f, HCRYPTHASH *o) { (void)r; (void)f; (void)o; return NativeHandleCall(h); }
BOOL CryptDestroyHash(HCRYPTHASH h) { return NativeHandleCall(h); }
BOOL CryptGenKey(HCRYPTPROV h, ALG_ID a, DWORD f, HCRYPTKEY *k) { (void)a; (void)f; (void)k; return NativeHandleCall(h); }
BOOL CryptImportKey(HCRYPTPROV h, const BYTE *b, DWORD l, HCRYPTKEY p, DWORD f, HCRYPTKEY *k) { (void)b; (void)l; (void)p; (void)f; (void)k; return NativeHandleCall(h); }
BOOL CryptExportKey(HCRYPTKEY h, HCRYPTKEY e, DWORD t, DWORD f, BYTE *b, DWORD *l) { (void)e; (void)t; (void)f; (void)b; (void)l; return NativeHandleCall(h); }
BOOL CryptDuplicateKey(HCRYPTKEY h, DWORD *r, DWORD f, HCRYPTKEY *o) { (void)r; (void)f; (void)o; return NativeHandleCall(h); }
BOOL CryptGetKeyParam(HCRYPTKEY h, DWORD p, BYTE *d, DWORD *l, DWORD f) { (void)p; (void)d; (void)l; (void)f; return NativeHandleCall(h); }
BOOL CryptSetKeyParam(HCRYPTKEY h, DWORD p, const BYTE *d, DWORD f) { (void)p; (void)d; (void)f; return NativeHandleCall(h); }
BOOL CryptGetUserKey(HCRYPTPROV h, DWORD s, HCRYPTKEY *k) { (void)s; (void)k; return NativeHandleCall(h); }
BOOL CryptDestroyKey(HCRYPTKEY h) { return NativeHandleCall(h); }
BOOL CryptEncrypt(HCRYPTKEY h, HCRYPTHASH x, BOOL f, DWORD g, BYTE *d, DWORD *l, DWORD b) { (void)x; (void)f; (void)g; (void)d; (void)l; (void)b; return NativeHandleCall(h); }
BOOL CryptDecrypt(HCRYPTKEY h, HCRYPTHASH x, BOOL f, DWORD g, BYTE *d, DWORD *l) { (void)x; (void)f; (void)g; (void)d; (void)l; return NativeHandleCall(h); }
BOOL CryptSignHashA(HCRYPTHASH h, DWORD s, LPCSTR d, DWORD f, BYTE *o, DWORD *l) { (void)s; (void)d; (void)f; (void)o; (void)l; return NativeHandleCall(h); }
BOOL CryptSignHashW(HCRYPTHASH h, DWORD s, LPCWSTR d, DWORD f, BYTE *o, DWORD *l) { (void)s; (void)d; (void)f; (void)o; (void)l; return NativeHandleCall(h); }
BOOL CryptVerifySignatureA(HCRYPTHASH h, const BYTE *s, DWORD l, HCRYPTKEY k, LPCSTR d, DWORD f) { (void)s; (void)l; (void)k; (void)d; (void)f; return NativeHandleCall(h); }
BOOL CryptVerifySignatureW(HCRYPTHASH h, const BYTE *s, DWORD l, HCRYPTKEY k, LPCWSTR d, DWORD f) { (void)s; (void)l; (void)k; (void)d; (void)f; return NativeHandleCall(h); }
