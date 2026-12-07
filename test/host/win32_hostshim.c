/*===========================================================================
  win32_hostshim.c -- the handful of Win32 services that ExAdvapi's CryptoAPI
                      sources use, implemented on Linux so those sources can
                      be unit-tested on the build host.

  Host-test only; never part of a Windows build. The "native" CryptoAPI
  functions here stand in for the Windows 2000 providers: they serve
  PROV_RSA_FULL with a recognisable fake handle and report every other
  provider type as not defined -- exactly the situation on Windows 2000 --
  and they count their calls so the tests can prove which provider handled a
  request.
===========================================================================*/
#include <pthread.h>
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

/* ---- ANSI -> Unicode (ExCore); the tests only pass ASCII ---------------- */
INT ExCoreAnsiToWide(LPCSTR source, INT sourceLength, LPWSTR destination, INT capacity)
{
    INT i, length = (sourceLength < 0) ? (INT)strlen(source) + 1 : sourceLength;
    if (length > capacity) return 0;
    for (i = 0; i < length; i++) destination[i] = (WCHAR)(unsigned char)source[i];
    return length;
}

/* ---- module services used by the import redirector (not exercised) ----- */
HMODULE GetModuleHandleW(LPCWSTR name) { (void)name; return NULL; }
DWORD GetModuleFileNameW(HMODULE module, LPWSTR name, DWORD size) { (void)module; (void)name; (void)size; return 0; }
BOOL VirtualProtect(PVOID address, SIZE_T size, DWORD protect, DWORD *old) { (void)address; (void)size; (void)protect; (void)old; return FALSE; }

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
BOOL CryptGenRandom(HCRYPTPROV h, DWORD l, BYTE *b) { (void)l; (void)b; return NativeHandleCall(h); }
BOOL CryptGetProvParam(HCRYPTPROV h, DWORD p, BYTE *d, DWORD *l, DWORD f) { (void)p; (void)d; (void)l; (void)f; return NativeHandleCall(h); }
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
