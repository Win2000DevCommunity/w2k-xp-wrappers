/*===========================================================================
  exadvapi_cryptoapi.c -- the CryptoAPI entry points that give Windows 2000
                          the PROV_RSA_AES provider (exadvapi_aesprov.c) for
                          every program, the way Windows XP SP3 has it.

  HOW PROGRAMS REACH THESE ENTRY POINTS
  -------------------------------------
  On Windows XP SP3 the "Microsoft Enhanced RSA and AES Cryptographic
  Provider" (type PROV_RSA_AES, 24) is an ordinary CryptoAPI provider: any
  program, and any DLL acting for it, acquires it by type and then passes its
  handles to the rest of CryptoAPI -- advapi32 itself, but also crypt32
  (CryptImportPublicKeyInfo, CryptHashCertificate, the message functions),
  wintrust and others, which call advapi32 in turn. Windows 2000 has no
  provider of that type, and a new provider cannot simply be registered: its
  advapi32 loads only CSP DLLs that carry Microsoft's signature.

  So the augmented advapi32 that ExWrapper installs forwards every CryptoAPI
  export that takes or returns a provider, key or hash handle to the entry
  point of the same name here (tools/augment_sysrepl_office.py). Every caller
  in every process -- Office 2010's licensing client MSO.DLL, its Software
  Protection service osppsvc.exe, crypt32 acting on their behalf, and any
  other XP-era software -- therefore reaches this dispatcher, exactly as it
  would reach rsaenh.dll through advapi32 on Windows XP.

  ROUTING
  -------
  Each ExAdvapiCrypt* function below has exactly the signature and contract
  of the advapi32 function of the same name. It routes by handle:

    * CryptAcquireContext always asks the native Windows 2000 CryptoAPI
      first. Only when the native answer is "this provider type / provider is
      not defined" AND the request is one the PROV_RSA_AES provider serves
      (an ephemeral CRYPT_VERIFYCONTEXT context of type 24) does it create a
      context of the new provider. If some future update or third-party
      package registers a real type-24 provider, the native one wins.
    * Every other function looks at the handle it was given. Handles issued
      by the PROV_RSA_AES provider are recognised through its registry and
      served by it; every other value goes, unchanged, to the genuine
      Windows 2000 routine. A native handle is therefore never touched by our
      code, and our handles never reach a native provider. While no
      PROV_RSA_AES context has ever been created in a process, the routing
      test is a single interlocked read (the provider's registry is empty).
    * Functions that take two handles (a hash and a key, a context and a
      wrapping key) never mix the two worlds: a native primary handle with
      one of our secondary handles is refused with the standard CryptoAPI
      error, because the native provider could not interpret our handle.

  REACHING THE GENUINE ROUTINES
  -----------------------------
  ExAdvapi cannot import the CryptoAPI names from advapi32: in the augmented
  advapi32 those names ARE the forwarders to this file. The augmentation
  keeps every original routine at an ordinal-only alias (advapi32 ordinals
  1100..1128, see EX_NATIVE_CRYPTO_ROUTINE in exadvapi_crypto.h); the
  resolver below looks each one up by that ordinal. Ordinal-only aliases add
  nothing to advapi32's export name table, so the import hints compiled into
  the system's own binaries stay valid (tools/extend_pe_exports.py explains
  why the Windows 2000 loader needs that).

  On an advapi32 that does not forward CryptoAPI (a plain Windows 2000, or
  a host test), there are no aliases and the names themselves are the
  genuine routines; the resolver then uses the names. The one unsafe mix --
  a name that forwards here but no alias -- is detected (the name resolves to
  our own entry point) and refused with NTE_PROVIDER_DLL_FAIL instead of
  recursing.

  The image is never matched by name and no path is involved, so this works
  on every language edition of Windows 2000 and wherever Windows is installed.
===========================================================================*/
#include "exadvapi_crypto.h"

__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName);

/* Longest provider/container/description string accepted by the ANSI entry
   points (converted on the stack; well under one page). */
#define EX_ANSI_CONVERSION_CHARACTERS 520

/*---------------------------------------------------------------------------
  ANSI -> Unicode through the system's active code page (ExCore), so the
  conversion is right on every language edition. NULL stays NULL.
---------------------------------------------------------------------------*/
static BOOL ConvertOptionalAnsi(LPCSTR source, WCHAR *buffer, LPCWSTR *result)
{
    if (source == NULL) { *result = NULL; return TRUE; }
    if (ExCoreAnsiToWide(source, -1, buffer, EX_ANSI_CONVERSION_CHARACTERS) == 0) return FALSE;
    *result = buffer;
    return TRUE;
}

/*---------------------------------------------------------------------------
  Refusals. FailWith reports an error the CryptoAPI way (last error + FALSE).
  NATIVE() wraps every call handed to the system's own CryptoAPI.

  In the diagnostic trace build (-DEXADVAPI_CRYPTO_TRACE) both also log each
  refusal with the name of the entry point that produced it, so a test run of
  a program shows every request that neither the native providers nor the
  PROV_RSA_AES provider would serve. (The provider's own refusals are logged
  by exadvapi_aesprov.c.) The thread's last error is preserved. In the
  production build both reduce to the plain behavior and log nothing.
---------------------------------------------------------------------------*/
#ifdef EXADVAPI_CRYPTO_TRACE
static BOOL FailWithFrom(const char *function, DWORD error)
{
    ExAesProvTraceFailure(function, error);
    SetLastError(error);
    return FALSE;
}
#  define FailWith(error) FailWithFrom(__func__, (error))

static BOOL TraceNativeOutcome(const char *function, BOOL succeeded)
{
    if (!succeeded) {
        DWORD error = GetLastError();
        ExAesProvTraceFailure(function, error);
        SetLastError(error);
    }
    return succeeded;
}
#  define NATIVE(call) TraceNativeOutcome(__func__, (call))
#else
static BOOL FailWith(DWORD error)
{
    SetLastError(error);
    return FALSE;
}
#  define NATIVE(call) (call)
#endif

/*===========================================================================
  The genuine Windows 2000 routines.
===========================================================================*/

/* Per routine: its advapi32 name (used only where advapi32 does not forward
   CryptoAPI) and our own entry point of the same name -- the address the
   name resolves to when advapi32 DOES forward it, which must never be called
   as "the native routine". Indexed by EX_NATIVE_CRYPTO_ROUTINE; the alias
   ordinal is EX_NATIVE_CRYPTO_FIRST_ALIAS_ORDINAL + index. */
typedef struct _EX_NATIVE_CRYPTO_ENTRY {
    const char *name;
    const void *dispatcherEntry;
} EX_NATIVE_CRYPTO_ENTRY;

/* Forward declarations of the dispatcher entry points the table names. */
BOOL WINAPI ExAdvapiCryptAcquireContextA(HCRYPTPROV *, LPCSTR, LPCSTR, DWORD, DWORD);
BOOL WINAPI ExAdvapiCryptContextAddRef(HCRYPTPROV, DWORD *, DWORD);
BOOL WINAPI ExAdvapiCryptGetProvParam(HCRYPTPROV, DWORD, BYTE *, DWORD *, DWORD);
BOOL WINAPI ExAdvapiCryptSetProvParam(HCRYPTPROV, DWORD, const BYTE *, DWORD);
BOOL WINAPI ExAdvapiCryptCreateHash(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *);
BOOL WINAPI ExAdvapiCryptHashData(HCRYPTHASH, const BYTE *, DWORD, DWORD);
BOOL WINAPI ExAdvapiCryptHashSessionKey(HCRYPTHASH, HCRYPTKEY, DWORD);
BOOL WINAPI ExAdvapiCryptGetHashParam(HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD);
BOOL WINAPI ExAdvapiCryptSetHashParam(HCRYPTHASH, DWORD, const BYTE *, DWORD);
BOOL WINAPI ExAdvapiCryptDuplicateHash(HCRYPTHASH, DWORD *, DWORD, HCRYPTHASH *);
BOOL WINAPI ExAdvapiCryptDestroyHash(HCRYPTHASH);
BOOL WINAPI ExAdvapiCryptGenKey(HCRYPTPROV, ALG_ID, DWORD, HCRYPTKEY *);
BOOL WINAPI ExAdvapiCryptDeriveKey(HCRYPTPROV, ALG_ID, HCRYPTHASH, DWORD, HCRYPTKEY *);
BOOL WINAPI ExAdvapiCryptImportKey(HCRYPTPROV, const BYTE *, DWORD, HCRYPTKEY, DWORD, HCRYPTKEY *);
BOOL WINAPI ExAdvapiCryptExportKey(HCRYPTKEY, HCRYPTKEY, DWORD, DWORD, BYTE *, DWORD *);
BOOL WINAPI ExAdvapiCryptDuplicateKey(HCRYPTKEY, DWORD *, DWORD, HCRYPTKEY *);
BOOL WINAPI ExAdvapiCryptGetKeyParam(HCRYPTKEY, DWORD, BYTE *, DWORD *, DWORD);
BOOL WINAPI ExAdvapiCryptSetKeyParam(HCRYPTKEY, DWORD, const BYTE *, DWORD);
BOOL WINAPI ExAdvapiCryptGetUserKey(HCRYPTPROV, DWORD, HCRYPTKEY *);
BOOL WINAPI ExAdvapiCryptDestroyKey(HCRYPTKEY);
BOOL WINAPI ExAdvapiCryptEncrypt(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *, DWORD);
BOOL WINAPI ExAdvapiCryptDecrypt(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *);
BOOL WINAPI ExAdvapiCryptSignHashA(HCRYPTHASH, DWORD, LPCSTR, DWORD, BYTE *, DWORD *);
BOOL WINAPI ExAdvapiCryptSignHashW(HCRYPTHASH, DWORD, LPCWSTR, DWORD, BYTE *, DWORD *);
BOOL WINAPI ExAdvapiCryptVerifySignatureA(HCRYPTHASH, const BYTE *, DWORD, HCRYPTKEY, LPCSTR, DWORD);
BOOL WINAPI ExAdvapiCryptVerifySignatureW(HCRYPTHASH, const BYTE *, DWORD, HCRYPTKEY, LPCWSTR, DWORD);

static const EX_NATIVE_CRYPTO_ENTRY NativeCryptoEntries[ExNativeCryptoRoutineCount] = {
    { "CryptAcquireContextA",  (const void *)ExAdvapiCryptAcquireContextA },
    { "CryptAcquireContextW",  (const void *)ExAdvapiCryptAcquireContextW },
    { "CryptReleaseContext",   (const void *)ExAdvapiCryptReleaseContext },
    { "CryptContextAddRef",    (const void *)ExAdvapiCryptContextAddRef },
    { "CryptGenRandom",        (const void *)ExAdvapiCryptGenRandom },
    { "CryptGetProvParam",     (const void *)ExAdvapiCryptGetProvParam },
    { "CryptSetProvParam",     (const void *)ExAdvapiCryptSetProvParam },
    { "CryptCreateHash",       (const void *)ExAdvapiCryptCreateHash },
    { "CryptHashData",         (const void *)ExAdvapiCryptHashData },
    { "CryptHashSessionKey",   (const void *)ExAdvapiCryptHashSessionKey },
    { "CryptGetHashParam",     (const void *)ExAdvapiCryptGetHashParam },
    { "CryptSetHashParam",     (const void *)ExAdvapiCryptSetHashParam },
    { "CryptDuplicateHash",    (const void *)ExAdvapiCryptDuplicateHash },
    { "CryptDestroyHash",      (const void *)ExAdvapiCryptDestroyHash },
    { "CryptGenKey",           (const void *)ExAdvapiCryptGenKey },
    { "CryptDeriveKey",        (const void *)ExAdvapiCryptDeriveKey },
    { "CryptImportKey",        (const void *)ExAdvapiCryptImportKey },
    { "CryptExportKey",        (const void *)ExAdvapiCryptExportKey },
    { "CryptDuplicateKey",     (const void *)ExAdvapiCryptDuplicateKey },
    { "CryptGetKeyParam",      (const void *)ExAdvapiCryptGetKeyParam },
    { "CryptSetKeyParam",      (const void *)ExAdvapiCryptSetKeyParam },
    { "CryptGetUserKey",       (const void *)ExAdvapiCryptGetUserKey },
    { "CryptDestroyKey",       (const void *)ExAdvapiCryptDestroyKey },
    { "CryptEncrypt",          (const void *)ExAdvapiCryptEncrypt },
    { "CryptDecrypt",          (const void *)ExAdvapiCryptDecrypt },
    { "CryptSignHashA",        (const void *)ExAdvapiCryptSignHashA },
    { "CryptSignHashW",        (const void *)ExAdvapiCryptSignHashW },
    { "CryptVerifySignatureA", (const void *)ExAdvapiCryptVerifySignatureA },
    { "CryptVerifySignatureW", (const void *)ExAdvapiCryptVerifySignatureW } };

/* Resolution state per routine. A routine resolves to the same address in
   every thread, so concurrent first calls may each resolve it; one of them
   (elected by an interlocked compare-exchange) records the result, and the
   address is published by the interlocked store of the state that follows
   it, so a thread that reads RESOLVED also reads the address. */
#define NATIVE_UNRESOLVED   0
#define NATIVE_RECORDING    1
#define NATIVE_RESOLVED     2
#define NATIVE_UNREACHABLE  3

static LONG volatile g_nativeCryptoState[ExNativeCryptoRoutineCount];
static void         *g_nativeCryptoAddress[ExNativeCryptoRoutineCount];

__declspec(dllimport) LONG WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand);
__declspec(dllimport) LONG WINAPI InterlockedExchange(LONG volatile *target, LONG value);

/* Look the routine up in advapi32. Returns FALSE only when advapi32 is not
   loaded (a transient condition worth retrying); otherwise TRUE with
   *address = the genuine routine, or NULL when it cannot be reached safely. */
static BOOL LookUpNativeCryptoRoutine(EX_NATIVE_CRYPTO_ROUTINE routine, void **address)
{
    static const WCHAR advapiName[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    HMODULE advapi = GetModuleHandleW(advapiName);
    DWORD aliasOrdinal = EX_NATIVE_CRYPTO_FIRST_ALIAS_ORDINAL + (DWORD)routine;
    void *found;

    if (advapi == NULL) return FALSE;

    /* 1. The ordinal-only alias of the untouched original (augmented advapi32). */
    found = (void *)GetProcAddress(advapi, (LPCSTR)(ULONG_PTR)aliasOrdinal);

    /* 2. No alias: an advapi32 that does not forward CryptoAPI, whose name
          IS the genuine routine -- unless the name forwards back to us, which
          means a forwarding advapi32 without its aliases (never call it). */
    if (found == NULL) {
        found = (void *)GetProcAddress(advapi, NativeCryptoEntries[routine].name);
        if (found == NativeCryptoEntries[routine].dispatcherEntry) found = NULL;
    }
    *address = found;
    return TRUE;
}

void *ExAdvapiNativeCryptoRoutine(EX_NATIVE_CRYPTO_ROUTINE routine)
{
    void *address;
    LONG state;

    if ((unsigned)routine >= (unsigned)ExNativeCryptoRoutineCount) return NULL;
    state = InterlockedCompareExchange(&g_nativeCryptoState[routine], NATIVE_UNRESOLVED, NATIVE_UNRESOLVED);
    if (state == NATIVE_RESOLVED)    return g_nativeCryptoAddress[routine];
    if (state == NATIVE_UNREACHABLE) return NULL;

    /* advapi32 is loaded in every process that can reach us: we are only
       ever entered through its forwarders, and ExAdvapi imports it. */
    if (!LookUpNativeCryptoRoutine(routine, &address)) return NULL;
    if (InterlockedCompareExchange(&g_nativeCryptoState[routine], NATIVE_RECORDING, NATIVE_UNRESOLVED) ==
        NATIVE_UNRESOLVED) {
        g_nativeCryptoAddress[routine] = address;
        InterlockedExchange(&g_nativeCryptoState[routine], address != NULL ? NATIVE_RESOLVED : NATIVE_UNREACHABLE);
    }
    return address;
}

/* Call the genuine routine `name` with the parenthesized `arguments`, or
   refuse with NTE_PROVIDER_DLL_FAIL when it cannot be reached safely. */
#define NATIVE_ROUTINE(name) ((PFN_##name)ExAdvapiNativeCryptoRoutine(ExNative##name))
#define CALL_NATIVE(name, arguments) \
    (NATIVE_ROUTINE(name) != NULL ? NATIVE(NATIVE_ROUTINE(name) arguments) : FailWith(NTE_PROVIDER_DLL_FAIL))

/*===========================================================================
  Provider contexts.
===========================================================================*/
BOOL WINAPI ExAdvapiCryptAcquireContextW(HCRYPTPROV *providerHandle, LPCWSTR container, LPCWSTR provider,
                                         DWORD providerType, DWORD flags)
{
    DWORD nativeError;
    if (CALL_NATIVE(CryptAcquireContextW, (providerHandle, container, provider, providerType, flags)))
        return TRUE;
    nativeError = GetLastError();
    if (!ExAesProvServesRequest(container, provider, providerType, flags, nativeError)) {
        EXAES_TRACE("acquire-not-served", providerType, flags);
        return FailWith(nativeError);
    }
    return ExAesProvAcquireContext(providerHandle, flags);
}

BOOL WINAPI ExAdvapiCryptAcquireContextA(HCRYPTPROV *providerHandle, LPCSTR container, LPCSTR provider,
                                         DWORD providerType, DWORD flags)
{
    WCHAR containerBuffer[EX_ANSI_CONVERSION_CHARACTERS], providerBuffer[EX_ANSI_CONVERSION_CHARACTERS];
    LPCWSTR containerWide, providerWide;
    DWORD nativeError;
    if (CALL_NATIVE(CryptAcquireContextA, (providerHandle, container, provider, providerType, flags)))
        return TRUE;
    nativeError = GetLastError();
    if (!ConvertOptionalAnsi(container, containerBuffer, &containerWide) ||
        !ConvertOptionalAnsi(provider, providerBuffer, &providerWide) ||
        !ExAesProvServesRequest(containerWide, providerWide, providerType, flags, nativeError)) {
        EXAES_TRACE("acquire-not-served", providerType, flags);
        return FailWith(nativeError);
    }
    return ExAesProvAcquireContext(providerHandle, flags);
}

BOOL WINAPI ExAdvapiCryptReleaseContext(HCRYPTPROV providerHandle, DWORD flags)
{
    if (ExAesProvIsProvider(providerHandle)) return ExAesProvReleaseContext(providerHandle, flags);
    return CALL_NATIVE(CryptReleaseContext, (providerHandle, flags));
}

BOOL WINAPI ExAdvapiCryptContextAddRef(HCRYPTPROV providerHandle, DWORD *reserved, DWORD flags)
{
    if (ExAesProvIsProvider(providerHandle)) return ExAesProvContextAddRef(providerHandle, reserved, flags);
    return CALL_NATIVE(CryptContextAddRef, (providerHandle, reserved, flags));
}

BOOL WINAPI ExAdvapiCryptGenRandom(HCRYPTPROV providerHandle, DWORD length, BYTE *buffer)
{
    if (ExAesProvIsProvider(providerHandle)) return ExAesProvGenRandom(providerHandle, length, buffer);
    return CALL_NATIVE(CryptGenRandom, (providerHandle, length, buffer));
}

BOOL WINAPI ExAdvapiCryptGetProvParam(HCRYPTPROV providerHandle, DWORD parameter, BYTE *data,
                                      DWORD *dataLength, DWORD flags)
{
    if (ExAesProvIsProvider(providerHandle))
        return ExAesProvGetProvParam(providerHandle, parameter, data, dataLength, flags);
    return CALL_NATIVE(CryptGetProvParam, (providerHandle, parameter, data, dataLength, flags));
}

BOOL WINAPI ExAdvapiCryptSetProvParam(HCRYPTPROV providerHandle, DWORD parameter, const BYTE *data, DWORD flags)
{
    if (ExAesProvIsProvider(providerHandle))
        return ExAesProvSetProvParam(providerHandle, parameter, data, flags);
    return CALL_NATIVE(CryptSetProvParam, (providerHandle, parameter, data, flags));
}

/*===========================================================================
  Hashes.
===========================================================================*/
BOOL WINAPI ExAdvapiCryptCreateHash(HCRYPTPROV providerHandle, ALG_ID algorithm, HCRYPTKEY keyHandle,
                                    DWORD flags, HCRYPTHASH *hashHandle)
{
    if (ExAesProvIsProvider(providerHandle))
        return ExAesProvCreateHash(providerHandle, algorithm, keyHandle, flags, hashHandle);
    if (ExAesProvIsKey(keyHandle)) return FailWith(NTE_BAD_KEY);
    return CALL_NATIVE(CryptCreateHash, (providerHandle, algorithm, keyHandle, flags, hashHandle));
}

BOOL WINAPI ExAdvapiCryptHashData(HCRYPTHASH hashHandle, const BYTE *data, DWORD length, DWORD flags)
{
    if (ExAesProvIsHash(hashHandle)) return ExAesProvHashData(hashHandle, data, length, flags);
    return CALL_NATIVE(CryptHashData, (hashHandle, data, length, flags));
}

BOOL WINAPI ExAdvapiCryptHashSessionKey(HCRYPTHASH hashHandle, HCRYPTKEY keyHandle, DWORD flags)
{
    if (ExAesProvIsHash(hashHandle)) return ExAesProvHashSessionKey(hashHandle, keyHandle, flags);
    if (ExAesProvIsKey(keyHandle)) return FailWith(NTE_BAD_KEY);
    return CALL_NATIVE(CryptHashSessionKey, (hashHandle, keyHandle, flags));
}

BOOL WINAPI ExAdvapiCryptGetHashParam(HCRYPTHASH hashHandle, DWORD parameter, BYTE *data,
                                      DWORD *dataLength, DWORD flags)
{
    if (ExAesProvIsHash(hashHandle)) return ExAesProvGetHashParam(hashHandle, parameter, data, dataLength, flags);
    return CALL_NATIVE(CryptGetHashParam, (hashHandle, parameter, data, dataLength, flags));
}

BOOL WINAPI ExAdvapiCryptSetHashParam(HCRYPTHASH hashHandle, DWORD parameter, const BYTE *data, DWORD flags)
{
    if (ExAesProvIsHash(hashHandle)) return ExAesProvSetHashParam(hashHandle, parameter, data, flags);
    return CALL_NATIVE(CryptSetHashParam, (hashHandle, parameter, data, flags));
}

BOOL WINAPI ExAdvapiCryptDuplicateHash(HCRYPTHASH hashHandle, DWORD *reserved, DWORD flags,
                                       HCRYPTHASH *newHashHandle)
{
    if (ExAesProvIsHash(hashHandle)) return ExAesProvDuplicateHash(hashHandle, reserved, flags, newHashHandle);
    return CALL_NATIVE(CryptDuplicateHash, (hashHandle, reserved, flags, newHashHandle));
}

BOOL WINAPI ExAdvapiCryptDestroyHash(HCRYPTHASH hashHandle)
{
    if (ExAesProvIsHash(hashHandle)) return ExAesProvDestroyHash(hashHandle);
    return CALL_NATIVE(CryptDestroyHash, (hashHandle));
}

/*===========================================================================
  Keys.
===========================================================================*/
BOOL WINAPI ExAdvapiCryptGenKey(HCRYPTPROV providerHandle, ALG_ID algorithm, DWORD flags, HCRYPTKEY *keyHandle)
{
    if (ExAesProvIsProvider(providerHandle)) return ExAesProvGenKey(providerHandle, algorithm, flags, keyHandle);
    return CALL_NATIVE(CryptGenKey, (providerHandle, algorithm, flags, keyHandle));
}

BOOL WINAPI ExAdvapiCryptDeriveKey(HCRYPTPROV providerHandle, ALG_ID algorithm, HCRYPTHASH hashHandle,
                                   DWORD flags, HCRYPTKEY *keyHandle)
{
    if (ExAesProvIsProvider(providerHandle))
        return ExAesProvDeriveKey(providerHandle, algorithm, hashHandle, flags, keyHandle);
    if (ExAesProvIsHash(hashHandle)) return FailWith(NTE_BAD_HASH);
    return CALL_NATIVE(CryptDeriveKey, (providerHandle, algorithm, hashHandle, flags, keyHandle));
}

BOOL WINAPI ExAdvapiCryptImportKey(HCRYPTPROV providerHandle, const BYTE *blob, DWORD blobLength,
                                   HCRYPTKEY unwrapKeyHandle, DWORD flags, HCRYPTKEY *keyHandle)
{
    if (ExAesProvIsProvider(providerHandle))
        return ExAesProvImportKey(providerHandle, blob, blobLength, unwrapKeyHandle, flags, keyHandle);
    if (ExAesProvIsKey(unwrapKeyHandle)) return FailWith(NTE_BAD_KEY);
    return CALL_NATIVE(CryptImportKey, (providerHandle, blob, blobLength, unwrapKeyHandle, flags, keyHandle));
}

BOOL WINAPI ExAdvapiCryptExportKey(HCRYPTKEY keyHandle, HCRYPTKEY wrapKeyHandle, DWORD blobType, DWORD flags,
                                   BYTE *blob, DWORD *blobLength)
{
    if (ExAesProvIsKey(keyHandle))
        return ExAesProvExportKey(keyHandle, wrapKeyHandle, blobType, flags, blob, blobLength);
    if (ExAesProvIsKey(wrapKeyHandle)) return FailWith(NTE_BAD_KEY);
    return CALL_NATIVE(CryptExportKey, (keyHandle, wrapKeyHandle, blobType, flags, blob, blobLength));
}

BOOL WINAPI ExAdvapiCryptDuplicateKey(HCRYPTKEY keyHandle, DWORD *reserved, DWORD flags, HCRYPTKEY *newKeyHandle)
{
    if (ExAesProvIsKey(keyHandle)) return ExAesProvDuplicateKey(keyHandle, reserved, flags, newKeyHandle);
    return CALL_NATIVE(CryptDuplicateKey, (keyHandle, reserved, flags, newKeyHandle));
}

BOOL WINAPI ExAdvapiCryptGetKeyParam(HCRYPTKEY keyHandle, DWORD parameter, BYTE *data, DWORD *dataLength,
                                     DWORD flags)
{
    if (ExAesProvIsKey(keyHandle)) return ExAesProvGetKeyParam(keyHandle, parameter, data, dataLength, flags);
    return CALL_NATIVE(CryptGetKeyParam, (keyHandle, parameter, data, dataLength, flags));
}

BOOL WINAPI ExAdvapiCryptSetKeyParam(HCRYPTKEY keyHandle, DWORD parameter, const BYTE *data, DWORD flags)
{
    if (ExAesProvIsKey(keyHandle)) return ExAesProvSetKeyParam(keyHandle, parameter, data, flags);
    return CALL_NATIVE(CryptSetKeyParam, (keyHandle, parameter, data, flags));
}

BOOL WINAPI ExAdvapiCryptGetUserKey(HCRYPTPROV providerHandle, DWORD keySpec, HCRYPTKEY *keyHandle)
{
    if (ExAesProvIsProvider(providerHandle)) return ExAesProvGetUserKey(providerHandle, keySpec, keyHandle);
    return CALL_NATIVE(CryptGetUserKey, (providerHandle, keySpec, keyHandle));
}

BOOL WINAPI ExAdvapiCryptDestroyKey(HCRYPTKEY keyHandle)
{
    if (ExAesProvIsKey(keyHandle)) return ExAesProvDestroyKey(keyHandle);
    return CALL_NATIVE(CryptDestroyKey, (keyHandle));
}

/*===========================================================================
  Encryption, decryption, signatures.
===========================================================================*/
BOOL WINAPI ExAdvapiCryptEncrypt(HCRYPTKEY keyHandle, HCRYPTHASH hashHandle, BOOL final, DWORD flags,
                                 BYTE *data, DWORD *dataLength, DWORD bufferLength)
{
    if (ExAesProvIsKey(keyHandle))
        return ExAesProvEncrypt(keyHandle, hashHandle, final, flags, data, dataLength, bufferLength);
    if (ExAesProvIsHash(hashHandle)) return FailWith(NTE_BAD_HASH);
    return CALL_NATIVE(CryptEncrypt, (keyHandle, hashHandle, final, flags, data, dataLength, bufferLength));
}

BOOL WINAPI ExAdvapiCryptDecrypt(HCRYPTKEY keyHandle, HCRYPTHASH hashHandle, BOOL final, DWORD flags,
                                 BYTE *data, DWORD *dataLength)
{
    if (ExAesProvIsKey(keyHandle))
        return ExAesProvDecrypt(keyHandle, hashHandle, final, flags, data, dataLength);
    if (ExAesProvIsHash(hashHandle)) return FailWith(NTE_BAD_HASH);
    return CALL_NATIVE(CryptDecrypt, (keyHandle, hashHandle, final, flags, data, dataLength));
}

BOOL WINAPI ExAdvapiCryptSignHashW(HCRYPTHASH hashHandle, DWORD keySpec, LPCWSTR description, DWORD flags,
                                   BYTE *signature, DWORD *signatureLength)
{
    if (ExAesProvIsHash(hashHandle))
        return ExAesProvSignHash(hashHandle, keySpec, description, flags, signature, signatureLength);
    return CALL_NATIVE(CryptSignHashW, (hashHandle, keySpec, description, flags, signature, signatureLength));
}

BOOL WINAPI ExAdvapiCryptSignHashA(HCRYPTHASH hashHandle, DWORD keySpec, LPCSTR description, DWORD flags,
                                   BYTE *signature, DWORD *signatureLength)
{
    WCHAR descriptionBuffer[EX_ANSI_CONVERSION_CHARACTERS];
    LPCWSTR descriptionWide;
    if (!ExAesProvIsHash(hashHandle))
        return CALL_NATIVE(CryptSignHashA, (hashHandle, keySpec, description, flags, signature, signatureLength));
    if (!ConvertOptionalAnsi(description, descriptionBuffer, &descriptionWide))
        return FailWith(ERROR_INVALID_PARAMETER);
    return ExAesProvSignHash(hashHandle, keySpec, descriptionWide, flags, signature, signatureLength);
}

BOOL WINAPI ExAdvapiCryptVerifySignatureW(HCRYPTHASH hashHandle, const BYTE *signature, DWORD signatureLength,
                                          HCRYPTKEY publicKeyHandle, LPCWSTR description, DWORD flags)
{
    if (ExAesProvIsHash(hashHandle))
        return ExAesProvVerifySignature(hashHandle, signature, signatureLength, publicKeyHandle, description, flags);
    if (ExAesProvIsKey(publicKeyHandle)) return FailWith(NTE_BAD_KEY);
    return CALL_NATIVE(CryptVerifySignatureW,
                       (hashHandle, signature, signatureLength, publicKeyHandle, description, flags));
}

BOOL WINAPI ExAdvapiCryptVerifySignatureA(HCRYPTHASH hashHandle, const BYTE *signature, DWORD signatureLength,
                                          HCRYPTKEY publicKeyHandle, LPCSTR description, DWORD flags)
{
    WCHAR descriptionBuffer[EX_ANSI_CONVERSION_CHARACTERS];
    LPCWSTR descriptionWide;
    if (!ExAesProvIsHash(hashHandle)) {
        if (ExAesProvIsKey(publicKeyHandle)) return FailWith(NTE_BAD_KEY);
        return CALL_NATIVE(CryptVerifySignatureA,
                           (hashHandle, signature, signatureLength, publicKeyHandle, description, flags));
    }
    if (!ConvertOptionalAnsi(description, descriptionBuffer, &descriptionWide))
        return FailWith(ERROR_INVALID_PARAMETER);
    return ExAesProvVerifySignature(hashHandle, signature, signatureLength, publicKeyHandle, descriptionWide, flags);
}
