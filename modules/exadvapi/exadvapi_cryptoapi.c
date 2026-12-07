/*===========================================================================
  exadvapi_cryptoapi.c -- CryptoAPI entry points that add the PROV_RSA_AES
                          provider (exadvapi_aesprov.c) to Windows 2000, and
                          the in-memory import redirection that hands them to
                          the programs that need that provider.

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
      served by it; every other value goes, unchanged, to the native advapi32
      function. A native handle is therefore never touched by our code.
    * Functions that take two handles (a hash and a key, a context and a
      wrapping key) never mix the two worlds: a native primary handle with
      one of our secondary handles is refused with the standard CryptoAPI
      error, because the native provider could not interpret our handle.

  The native functions are reached through ExAdvapi's own import table (see
  exadvapi_crypto.h). NOTE for future maintainers: those imports resolve to
  the system advapi32's genuine CryptoAPI because tools/augment_advapi32.py
  does NOT forward these names to ExAdvapi. If CryptoAPI is ever forwarded
  system-wide, the native calls here must be switched to ordinal-only aliases
  of the genuine routines (as exadvapi_token.c does for GetTokenInformation),
  or they would call straight back into this file.

  HOW PROGRAMS REACH THESE ENTRY POINTS
  -------------------------------------
  The system advapi32.dll is not changed for this feature. Instead, when
  ExAdvapi is loaded into a program that is known to need PROV_RSA_AES, its
  DLL_PROCESS_ATTACH handler rewrites that program's own advapi32 CryptoAPI
  import slots, in memory, to point here (ExAdvapiInstallCryptoApiRedirects).
  Nothing is written to disk and no other process is affected.

  Today that list holds one program: Office 2010's Software Protection
  service, osppsvc.exe, whose XML license engine needs PROV_RSA_AES (see the
  header of exadvapi_aesprov.c for the full diagnosis). Every CryptoAPI call
  site in osppsvc.exe was inventoried with Ghidra: all of them sit in the
  image itself, and no handle is passed to another module (osppsvc.exe does
  not import crypt32 at all), which is what makes a per-image redirection
  complete and safe. Add a program to ProgramsNeedingAesProvider only after
  the same check.

  The image is matched by its file name alone, never by its directory, so
  the match holds on every language edition of Windows 2000 and whatever
  drive or folder the program was installed to.
===========================================================================*/
#include "exadvapi_crypto.h"

__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR fileName, DWORD size);
__declspec(dllimport) BOOL    WINAPI VirtualProtect(PVOID address, SIZE_T size, DWORD newProtect, DWORD *oldProtect);

#define PAGE_READWRITE_ 0x04UL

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
  a redirected program shows every request that neither the native providers
  nor the PROV_RSA_AES provider would serve. (The provider's own refusals are
  logged by exadvapi_aesprov.c.) The thread's last error is preserved. In the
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
  Provider contexts.
===========================================================================*/
BOOL WINAPI ExAdvapiCryptAcquireContextW(HCRYPTPROV *providerHandle, LPCWSTR container, LPCWSTR provider,
                                         DWORD providerType, DWORD flags)
{
    DWORD nativeError;
    if (CryptAcquireContextW(providerHandle, container, provider, providerType, flags)) return TRUE;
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
    if (CryptAcquireContextA(providerHandle, container, provider, providerType, flags)) return TRUE;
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
    return NATIVE(CryptReleaseContext(providerHandle, flags));
}

BOOL WINAPI ExAdvapiCryptContextAddRef(HCRYPTPROV providerHandle, DWORD *reserved, DWORD flags)
{
    if (ExAesProvIsProvider(providerHandle)) return ExAesProvContextAddRef(providerHandle, reserved, flags);
    return NATIVE(CryptContextAddRef(providerHandle, reserved, flags));
}

BOOL WINAPI ExAdvapiCryptGenRandom(HCRYPTPROV providerHandle, DWORD length, BYTE *buffer)
{
    if (ExAesProvIsProvider(providerHandle)) return ExAesProvGenRandom(providerHandle, length, buffer);
    return NATIVE(CryptGenRandom(providerHandle, length, buffer));
}

BOOL WINAPI ExAdvapiCryptGetProvParam(HCRYPTPROV providerHandle, DWORD parameter, BYTE *data,
                                      DWORD *dataLength, DWORD flags)
{
    if (ExAesProvIsProvider(providerHandle))
        return ExAesProvGetProvParam(providerHandle, parameter, data, dataLength, flags);
    return NATIVE(CryptGetProvParam(providerHandle, parameter, data, dataLength, flags));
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
    return NATIVE(CryptCreateHash(providerHandle, algorithm, keyHandle, flags, hashHandle));
}

BOOL WINAPI ExAdvapiCryptHashData(HCRYPTHASH hashHandle, const BYTE *data, DWORD length, DWORD flags)
{
    if (ExAesProvIsHash(hashHandle)) return ExAesProvHashData(hashHandle, data, length, flags);
    return NATIVE(CryptHashData(hashHandle, data, length, flags));
}

BOOL WINAPI ExAdvapiCryptGetHashParam(HCRYPTHASH hashHandle, DWORD parameter, BYTE *data,
                                      DWORD *dataLength, DWORD flags)
{
    if (ExAesProvIsHash(hashHandle)) return ExAesProvGetHashParam(hashHandle, parameter, data, dataLength, flags);
    return NATIVE(CryptGetHashParam(hashHandle, parameter, data, dataLength, flags));
}

BOOL WINAPI ExAdvapiCryptSetHashParam(HCRYPTHASH hashHandle, DWORD parameter, const BYTE *data, DWORD flags)
{
    if (ExAesProvIsHash(hashHandle)) return ExAesProvSetHashParam(hashHandle, parameter, data, flags);
    return NATIVE(CryptSetHashParam(hashHandle, parameter, data, flags));
}

BOOL WINAPI ExAdvapiCryptDuplicateHash(HCRYPTHASH hashHandle, DWORD *reserved, DWORD flags,
                                       HCRYPTHASH *newHashHandle)
{
    if (ExAesProvIsHash(hashHandle)) return ExAesProvDuplicateHash(hashHandle, reserved, flags, newHashHandle);
    return NATIVE(CryptDuplicateHash(hashHandle, reserved, flags, newHashHandle));
}

BOOL WINAPI ExAdvapiCryptDestroyHash(HCRYPTHASH hashHandle)
{
    if (ExAesProvIsHash(hashHandle)) return ExAesProvDestroyHash(hashHandle);
    return NATIVE(CryptDestroyHash(hashHandle));
}

/*===========================================================================
  Keys.
===========================================================================*/
BOOL WINAPI ExAdvapiCryptGenKey(HCRYPTPROV providerHandle, ALG_ID algorithm, DWORD flags, HCRYPTKEY *keyHandle)
{
    if (ExAesProvIsProvider(providerHandle)) return ExAesProvGenKey(providerHandle, algorithm, flags, keyHandle);
    return NATIVE(CryptGenKey(providerHandle, algorithm, flags, keyHandle));
}

BOOL WINAPI ExAdvapiCryptImportKey(HCRYPTPROV providerHandle, const BYTE *blob, DWORD blobLength,
                                   HCRYPTKEY unwrapKeyHandle, DWORD flags, HCRYPTKEY *keyHandle)
{
    if (ExAesProvIsProvider(providerHandle))
        return ExAesProvImportKey(providerHandle, blob, blobLength, unwrapKeyHandle, flags, keyHandle);
    if (ExAesProvIsKey(unwrapKeyHandle)) return FailWith(NTE_BAD_KEY);
    return NATIVE(CryptImportKey(providerHandle, blob, blobLength, unwrapKeyHandle, flags, keyHandle));
}

BOOL WINAPI ExAdvapiCryptExportKey(HCRYPTKEY keyHandle, HCRYPTKEY wrapKeyHandle, DWORD blobType, DWORD flags,
                                   BYTE *blob, DWORD *blobLength)
{
    if (ExAesProvIsKey(keyHandle))
        return ExAesProvExportKey(keyHandle, wrapKeyHandle, blobType, flags, blob, blobLength);
    if (ExAesProvIsKey(wrapKeyHandle)) return FailWith(NTE_BAD_KEY);
    return NATIVE(CryptExportKey(keyHandle, wrapKeyHandle, blobType, flags, blob, blobLength));
}

BOOL WINAPI ExAdvapiCryptDuplicateKey(HCRYPTKEY keyHandle, DWORD *reserved, DWORD flags, HCRYPTKEY *newKeyHandle)
{
    if (ExAesProvIsKey(keyHandle)) return ExAesProvDuplicateKey(keyHandle, reserved, flags, newKeyHandle);
    return NATIVE(CryptDuplicateKey(keyHandle, reserved, flags, newKeyHandle));
}

BOOL WINAPI ExAdvapiCryptGetKeyParam(HCRYPTKEY keyHandle, DWORD parameter, BYTE *data, DWORD *dataLength,
                                     DWORD flags)
{
    if (ExAesProvIsKey(keyHandle)) return ExAesProvGetKeyParam(keyHandle, parameter, data, dataLength, flags);
    return NATIVE(CryptGetKeyParam(keyHandle, parameter, data, dataLength, flags));
}

BOOL WINAPI ExAdvapiCryptSetKeyParam(HCRYPTKEY keyHandle, DWORD parameter, const BYTE *data, DWORD flags)
{
    if (ExAesProvIsKey(keyHandle)) return ExAesProvSetKeyParam(keyHandle, parameter, data, flags);
    return NATIVE(CryptSetKeyParam(keyHandle, parameter, data, flags));
}

BOOL WINAPI ExAdvapiCryptGetUserKey(HCRYPTPROV providerHandle, DWORD keySpec, HCRYPTKEY *keyHandle)
{
    if (ExAesProvIsProvider(providerHandle)) return ExAesProvGetUserKey(providerHandle, keySpec, keyHandle);
    return NATIVE(CryptGetUserKey(providerHandle, keySpec, keyHandle));
}

BOOL WINAPI ExAdvapiCryptDestroyKey(HCRYPTKEY keyHandle)
{
    if (ExAesProvIsKey(keyHandle)) return ExAesProvDestroyKey(keyHandle);
    return NATIVE(CryptDestroyKey(keyHandle));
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
    return NATIVE(CryptEncrypt(keyHandle, hashHandle, final, flags, data, dataLength, bufferLength));
}

BOOL WINAPI ExAdvapiCryptDecrypt(HCRYPTKEY keyHandle, HCRYPTHASH hashHandle, BOOL final, DWORD flags,
                                 BYTE *data, DWORD *dataLength)
{
    if (ExAesProvIsKey(keyHandle))
        return ExAesProvDecrypt(keyHandle, hashHandle, final, flags, data, dataLength);
    if (ExAesProvIsHash(hashHandle)) return FailWith(NTE_BAD_HASH);
    return NATIVE(CryptDecrypt(keyHandle, hashHandle, final, flags, data, dataLength));
}

BOOL WINAPI ExAdvapiCryptSignHashW(HCRYPTHASH hashHandle, DWORD keySpec, LPCWSTR description, DWORD flags,
                                   BYTE *signature, DWORD *signatureLength)
{
    if (ExAesProvIsHash(hashHandle))
        return ExAesProvSignHash(hashHandle, keySpec, description, flags, signature, signatureLength);
    return NATIVE(CryptSignHashW(hashHandle, keySpec, description, flags, signature, signatureLength));
}

BOOL WINAPI ExAdvapiCryptSignHashA(HCRYPTHASH hashHandle, DWORD keySpec, LPCSTR description, DWORD flags,
                                   BYTE *signature, DWORD *signatureLength)
{
    WCHAR descriptionBuffer[EX_ANSI_CONVERSION_CHARACTERS];
    LPCWSTR descriptionWide;
    if (!ExAesProvIsHash(hashHandle))
        return NATIVE(CryptSignHashA(hashHandle, keySpec, description, flags, signature, signatureLength));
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
    return NATIVE(CryptVerifySignatureW(hashHandle, signature, signatureLength, publicKeyHandle, description, flags));
}

BOOL WINAPI ExAdvapiCryptVerifySignatureA(HCRYPTHASH hashHandle, const BYTE *signature, DWORD signatureLength,
                                          HCRYPTKEY publicKeyHandle, LPCSTR description, DWORD flags)
{
    WCHAR descriptionBuffer[EX_ANSI_CONVERSION_CHARACTERS];
    LPCWSTR descriptionWide;
    if (!ExAesProvIsHash(hashHandle)) {
        if (ExAesProvIsKey(publicKeyHandle)) return FailWith(NTE_BAD_KEY);
        return NATIVE(CryptVerifySignatureA(hashHandle, signature, signatureLength, publicKeyHandle, description, flags));
    }
    if (!ConvertOptionalAnsi(description, descriptionBuffer, &descriptionWide))
        return FailWith(ERROR_INVALID_PARAMETER);
    return ExAesProvVerifySignature(hashHandle, signature, signatureLength, publicKeyHandle, descriptionWide, flags);
}

/*===========================================================================
  In-memory import redirection.
===========================================================================*/

/* Every advapi32 CryptoAPI function this file implements, by import name. */
typedef struct _EX_CRYPTOAPI_REDIRECT {
    const char *importName;
    void       *replacement;
} EX_CRYPTOAPI_REDIRECT;

static const EX_CRYPTOAPI_REDIRECT CryptoApiRedirects[] = {
    { "CryptAcquireContextW",  (void *)ExAdvapiCryptAcquireContextW },
    { "CryptAcquireContextA",  (void *)ExAdvapiCryptAcquireContextA },
    { "CryptReleaseContext",   (void *)ExAdvapiCryptReleaseContext },
    { "CryptContextAddRef",    (void *)ExAdvapiCryptContextAddRef },
    { "CryptGenRandom",        (void *)ExAdvapiCryptGenRandom },
    { "CryptGetProvParam",     (void *)ExAdvapiCryptGetProvParam },
    { "CryptCreateHash",       (void *)ExAdvapiCryptCreateHash },
    { "CryptHashData",         (void *)ExAdvapiCryptHashData },
    { "CryptGetHashParam",     (void *)ExAdvapiCryptGetHashParam },
    { "CryptSetHashParam",     (void *)ExAdvapiCryptSetHashParam },
    { "CryptDuplicateHash",    (void *)ExAdvapiCryptDuplicateHash },
    { "CryptDestroyHash",      (void *)ExAdvapiCryptDestroyHash },
    { "CryptGenKey",           (void *)ExAdvapiCryptGenKey },
    { "CryptImportKey",        (void *)ExAdvapiCryptImportKey },
    { "CryptExportKey",        (void *)ExAdvapiCryptExportKey },
    { "CryptDuplicateKey",     (void *)ExAdvapiCryptDuplicateKey },
    { "CryptGetKeyParam",      (void *)ExAdvapiCryptGetKeyParam },
    { "CryptSetKeyParam",      (void *)ExAdvapiCryptSetKeyParam },
    { "CryptGetUserKey",       (void *)ExAdvapiCryptGetUserKey },
    { "CryptDestroyKey",       (void *)ExAdvapiCryptDestroyKey },
    { "CryptEncrypt",          (void *)ExAdvapiCryptEncrypt },
    { "CryptDecrypt",          (void *)ExAdvapiCryptDecrypt },
    { "CryptSignHashA",        (void *)ExAdvapiCryptSignHashA },
    { "CryptSignHashW",        (void *)ExAdvapiCryptSignHashW },
    { "CryptVerifySignatureA", (void *)ExAdvapiCryptVerifySignatureA },
    { "CryptVerifySignatureW", (void *)ExAdvapiCryptVerifySignatureW } };
#define CRYPTOAPI_REDIRECT_COUNT (sizeof(CryptoApiRedirects) / sizeof(CryptoApiRedirects[0]))

/* Programs (main-image file names) that need PROV_RSA_AES; see the header. */
static const char *const ProgramsNeedingAesProvider[] = {
    "osppsvc.exe"            /* Office 2010 Software Protection Platform service */
};
#define PROGRAMS_NEEDING_AES_PROVIDER_COUNT \
    (sizeof(ProgramsNeedingAesProvider) / sizeof(ProgramsNeedingAesProvider[0]))

static char AsciiLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static BOOL AsciiEqualIgnoringCase(const char *first, const char *second)
{
    for (; *first != 0 && *second != 0; first++, second++)
        if (AsciiLower(*first) != AsciiLower(*second)) return FALSE;
    return *first == *second;
}

static BOOL AsciiEqual(const char *first, const char *second)
{
    for (; *first != 0 && *first == *second; first++, second++) ;
    return *first == *second;
}

/* Compare a UTF-16 file name with an ASCII one, ignoring ASCII case. A
   non-ASCII character can never match the ASCII names in our table. */
static BOOL WideNameEqualsAscii(LPCWSTR wide, const char *ascii)
{
    for (; *wide != 0 && *ascii != 0; wide++, ascii++) {
        if (*wide > 0x7f) return FALSE;
        if (AsciiLower((char)*wide) != AsciiLower(*ascii)) return FALSE;
    }
    return *wide == 0 && *ascii == 0;
}

static BOOL MainImageNeedsAesProvider(void)
{
    WCHAR path[EX_ANSI_CONVERSION_CHARACTERS];
    LPCWSTR fileName;
    DWORD length = GetModuleFileNameW(NULL, path, EX_ANSI_CONVERSION_CHARACTERS), i;
    if (length == 0 || length >= EX_ANSI_CONVERSION_CHARACTERS) return FALSE;
    path[length] = 0;
    fileName = path;
    for (i = 0; i < length; i++)
        if (path[i] == '\\' || path[i] == '/' || path[i] == ':') fileName = path + i + 1;
    for (i = 0; i < PROGRAMS_NEEDING_AES_PROVIDER_COUNT; i++)
        if (WideNameEqualsAscii(fileName, ProgramsNeedingAesProvider[i])) return TRUE;
    return FALSE;
}

static void *ReplacementFor(const char *importName)
{
    DWORD i;
    for (i = 0; i < CRYPTOAPI_REDIRECT_COUNT; i++)
        if (AsciiEqual(importName, CryptoApiRedirects[i].importName)) return CryptoApiRedirects[i].replacement;
    return NULL;
}

/* Point every advapi32 CryptoAPI import slot of `image` that we implement at
   our entry point. Reads the loaded image's PE headers in place (the module
   handle is its base address). Returns the number of slots redirected. */
static DWORD RedirectCryptoApiImports(const BYTE *image)
{
    DWORD headerOffset, importDirectory, redirected = 0;
    const BYTE *descriptor;

    if (image == NULL || image[0] != 'M' || image[1] != 'Z') return 0;
    headerOffset = *(const DWORD *)(image + 0x3c);
    if (image[headerOffset] != 'P' || image[headerOffset + 1] != 'E') return 0;
    /* IMAGE_NT_HEADERS: signature(4) + file header(20) + optional header,
       whose data directory 1 (imports) is at offset 96 + 8 of the latter. */
    importDirectory = *(const DWORD *)(image + headerOffset + 24 + 96 + 8);
    if (importDirectory == 0) return 0;

    /* IMAGE_IMPORT_DESCRIPTOR (20 bytes): OriginalFirstThunk, TimeDateStamp,
       ForwarderChain, Name, FirstThunk. The array ends with a zero entry. */
    for (descriptor = image + importDirectory; ; descriptor += 20) {
        DWORD nameTable   = *(const DWORD *)(descriptor + 0);
        DWORD dllName     = *(const DWORD *)(descriptor + 12);
        DWORD importTable = *(const DWORD *)(descriptor + 16);
        const DWORD *names;
        void **slots;
        DWORD i;
        if (nameTable == 0 && dllName == 0 && importTable == 0) break;
        if (dllName == 0 || !AsciiEqualIgnoringCase((const char *)(image + dllName), "advapi32.dll")) continue;

        names = (const DWORD *)(image + (nameTable != 0 ? nameTable : importTable));
        slots = (void **)(image + importTable);
        for (i = 0; names[i] != 0; i++) {
            void *replacement;
            DWORD oldProtect;
            if (names[i] & 0x80000000UL) continue;                     /* by ordinal */
            replacement = ReplacementFor((const char *)(image + names[i] + 2));   /* skip Hint */
            if (replacement == NULL || slots[i] == replacement) continue;
            if (VirtualProtect(&slots[i], sizeof(void *), PAGE_READWRITE_, &oldProtect)) {
                slots[i] = replacement;
                VirtualProtect(&slots[i], sizeof(void *), oldProtect, &oldProtect);
                redirected++;
            }
        }
    }
    return redirected;
}

/* Called from ExAdvapi's DllEntry at DLL_PROCESS_ATTACH. Does nothing in any
   process whose main image is not listed above. Uses no loader-unsafe call:
   only GetModuleFileNameW, GetModuleHandleW(NULL) and VirtualProtect. */
void ExAdvapiInstallCryptoApiRedirects(void)
{
    DWORD redirected;
    if (!MainImageNeedsAesProvider()) return;
    redirected = RedirectCryptoApiImports((const BYTE *)GetModuleHandleW(NULL));
    EXAES_TRACE("cryptoapi-redirects-installed", redirected, 0);
    (void)redirected;
}
