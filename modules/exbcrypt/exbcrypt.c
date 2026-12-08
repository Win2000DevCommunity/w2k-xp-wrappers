/*===========================================================================
  exbcrypt.c -- ExBcrypt, a Windows 2000 implementation of the CNG (Cryptography
                Next Generation) hashing and RSA signature-verification API,
                shipped as Bcrypt.dll.

  Windows 2000 has no CNG at all -- bcrypt.dll first shipped with Windows Vista --
  and its CryptoAPI providers offer no SHA-2 either, so on Windows 2000 there is
  no SHA-256 anywhere. Office 2010's Software Protection Platform needs it: its
  licensing engine (osppcext.dll / osppobjs.dll) resolves a set of BCrypt*
  routines by name out of "Bcrypt.dll" and uses them for the token store's
  SHA-256 integrity hashes and for RSA signature checks. This module supplies a
  real Bcrypt.dll for Windows 2000 with exactly that surface:

    * BCryptOpenAlgorithmProvider / BCryptCloseAlgorithmProvider for the hash
      algorithms MD5, SHA1, SHA256, SHA384 and SHA512;
    * hash objects: BCryptCreateHash (plain or HMAC), BCryptHashData,
      BCryptFinishHash, BCryptDuplicateHash, BCryptDestroyHash, BCryptHash,
      and BCryptGetProperty (ObjectLength, HashDigestLength, BlockLength);
    * RSA public keys and PKCS#1 v1.5 signature verification:
      ExRsaImportPublicKeyInfoEx2 (the crypt32!CryptImportPublicKeyInfoEx2
      equivalent the engine uses to obtain a BCRYPT_KEY_HANDLE),
      BCryptVerifySignature, BCryptDestroyKey;
    * BCryptGenRandom and BCryptFreeBuffer.

  The cryptography itself is NOT implemented here: every digest, the RSA public
  operation, the PKCS#1 encoding and the constant-time comparison come from the
  suite's shared static library core/crypto (include/excrypto.h), the same code
  ExAdvapi's PROV_RSA_AES provider uses, verified against independent reference
  implementations by test/host/excrypto_hosttest.py. This file is the CNG layer:
  handles, argument validation and the CNG status vocabulary. Its behaviour is
  verified by test/host/exbcrypt_hosttest.py (built 32-bit, under
  AddressSanitizer and UndefinedBehaviorSanitizer, against Python's hashlib,
  hmac and "cryptography").

  The engine loads this module by the plain name "Bcrypt.dll"; that is not a
  Windows 2000 KnownDLL, so the copy in system32 is found by the normal search
  order (like the uxtheme.dll drop-in) and no export forwarding is involved.

  Maintainer's note: this module was first written on the theory that its
  absence caused Office install error 25004. The confirmed root cause turned out
  to be a different missing piece -- the CryptoAPI provider type PROV_RSA_AES
  that osppsvc.exe's XML license engine requires (ExAdvapi,
  modules/exadvapi/exadvapi_aesprov.c). These CNG routines are still used on the
  same licensing path.

  History, for anyone comparing traces from older builds: before 2026-12-08 the
  GetProcAddress redirect read the import directory from the wrong data-
  directory entry (the export directory), so it never took effect -- which is
  why earlier traces show no CryptImportPublicKeyInfoEx2 activity at all -- and
  the importer returned an NTSTATUS where crypt32's contract is a BOOL. Both are
  corrected: the redirect now uses ExCore's shared ExCoreRedirectImport, and the
  importer returns TRUE / FALSE + GetLastError exactly as crypt32 does.
===========================================================================*/
#include "excore.h"
#include "excrypto.h"

/*---------------------------------------------------------------------------
  NTSTATUS values of the CNG contract (ntstatus.h).
---------------------------------------------------------------------------*/
#define EXB_STATUS_SUCCESS            ((NTSTATUS)0x00000000)
#define EXB_STATUS_INVALID_PARAMETER  ((NTSTATUS)0xC000000D)
#define EXB_STATUS_NO_MEMORY          ((NTSTATUS)0xC0000017)
#define EXB_STATUS_BUFFER_TOO_SMALL   ((NTSTATUS)0xC0000023)
#define EXB_STATUS_NOT_SUPPORTED      ((NTSTATUS)0xC00000BB)
#define EXB_STATUS_NOT_FOUND          ((NTSTATUS)0xC0000225)
#define EXB_STATUS_INVALID_SIGNATURE  ((NTSTATUS)0xC000A000)

/* BCryptVerifySignature padding selectors (bcrypt.h). */
#define EXB_BCRYPT_PAD_PKCS1          0x00000002u
#define EXB_BCRYPT_PAD_PSS            0x00000008u

/* winerror.h codes the key importer reports through SetLastError, the way
   crypt32!CryptImportPublicKeyInfoEx2 reports its failures. */
#define EXB_E_INVALIDARG              0x80070057u   /* NULL key info or output handle    */
#define EXB_NTE_BAD_ALGID             0x80090008u   /* not an RSA public key             */
#define EXB_NTE_NO_MEMORY             0x8009000Eu
#define EXB_NTE_BAD_PUBLIC_KEY        0x80090015u   /* zero modulus or exponent, etc.    */
#define EXB_NTE_NOT_SUPPORTED         0x80090029u   /* key size / exponent beyond limits */
#define EXB_CRYPT_E_ASN1_EOD          0x80093102u   /* encoding ends early               */
#define EXB_CRYPT_E_ASN1_CORRUPT      0x80093103u   /* invalid length encoding           */
#define EXB_CRYPT_E_ASN1_BADTAG       0x8009310Bu   /* unexpected element                */

__declspec(dllimport) void   WINAPI SetLastError(DWORD errorCode);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) DWORD  WINAPI GetTickCount(void);
__declspec(dllimport) DWORD  WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD  WINAPI GetCurrentThreadId(void);
__declspec(dllimport) BOOL   WINAPI QueryPerformanceCounter(void *performanceCount);
/* For installing the CryptImportPublicKeyInfoEx2 redirect from DllMain into
   whichever process loads us (osppsvc, or the setup custom-action host); the
   slot itself is rewritten by ExCore's ExCoreRedirectImport. */
typedef int (WINAPI *EXB_FARPROC)();
__declspec(dllimport) HANDLE      WINAPI GetModuleHandleW(const WCHAR *moduleName);
__declspec(dllimport) EXB_FARPROC WINAPI GetProcAddress(HANDLE module, const char *procedureName);
/* Windows 2000's own CryptoAPI: the genuine entropy source for BCryptGenRandom
   (its PROV_RSA_FULL provider has CryptGenRandom). */
__declspec(dllimport) BOOL WINAPI CryptAcquireContextW(void **provider, const WCHAR *container,
                                                       const WCHAR *providerName, DWORD providerType,
                                                       DWORD flags);
__declspec(dllimport) BOOL WINAPI CryptGenRandom(void *provider, DWORD length, BYTE *buffer);
__declspec(dllimport) BOOL WINAPI CryptReleaseContext(void *provider, DWORD flags);

#define EXB_PROV_RSA_FULL        1u
#define EXB_CRYPT_VERIFYCONTEXT  0xF0000000u

/*===========================================================================
  Optional diagnostic trace (compile with -DEXB_TRACE; never in a release
  build). Each event is one "EXB[pid] message=0xVALUE" line written to COM1 --
  the host's serial log -- because the RSA verification runs inside osppsvc
  (NetworkService), which cannot write files under the Windows directory but
  can open the serial device; and, best effort, appended to <Windows
  directory>\EXBLOG.TXT for processes that may write there. The path comes
  from GetWindowsDirectoryW, so it is right whatever the Windows folder is
  called and whichever drive it is on. -DEXB_TRACE_HASH additionally traces
  every hash, which floods the port during the store's integrity hashing.
===========================================================================*/
#ifdef EXB_TRACE
__declspec(dllimport) HANDLE WINAPI CreateFileW(const WCHAR *, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) DWORD  WINAPI SetFilePointer(HANDLE, LONG, LONG *, DWORD);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, PVOID);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) DWORD  WINAPI GetWindowsDirectoryW(WCHAR *, DWORD);

static void ExbTraceLine(const char *message, ULONG value)
{
    static const WCHAR logFileName[] = { '\\','E','X','B','L','O','G','.','T','X','T',0 };
    static const WCHAR serialPort[]  = { 'C','O','M','1',0 };
    static const char  hexDigits[]   = "0123456789abcdef";
    WCHAR logPath[300];
    char  line[128];
    int   length = 0, shift, i;
    DWORD written, directoryLength;
    HANDLE file;
    ULONG processId = (ULONG)GetCurrentProcessId();

    line[length++] = 'E'; line[length++] = 'X'; line[length++] = 'B'; line[length++] = '[';
    for (shift = 28; shift >= 0; shift -= 4) line[length++] = hexDigits[(processId >> shift) & 0xF];
    line[length++] = ']'; line[length++] = ' ';
    for (i = 0; message[i] != 0 && i < 80; i++) line[length++] = message[i];
    line[length++] = '='; line[length++] = '0'; line[length++] = 'x';
    for (shift = 28; shift >= 0; shift -= 4) line[length++] = hexDigits[(value >> shift) & 0xF];
    line[length++] = '\r'; line[length++] = '\n';

    /* COM1 is opened per line and never held: a serial port admits one open
       handle, and a held port would silence every other writer. */
    file = CreateFileW(serialPort, 0x40000000 /* GENERIC_WRITE */, 0, NULL, 3 /* OPEN_EXISTING */, 0, NULL);
    if (file != (HANDLE)-1) { WriteFile(file, line, (DWORD)length, &written, NULL); CloseHandle(file); }

    directoryLength = GetWindowsDirectoryW(logPath, 260);
    if (directoryLength != 0 && directoryLength <= 260) {
        for (i = 0; logFileName[i] != 0; i++) logPath[directoryLength + i] = logFileName[i];
        logPath[directoryLength + i] = 0;
        file = CreateFileW(logPath, 0x40000000, 1 /* FILE_SHARE_READ */, NULL, 4 /* OPEN_ALWAYS */,
                           0x80 /* FILE_ATTRIBUTE_NORMAL */, NULL);
        if (file != (HANDLE)-1) {
            SetFilePointer(file, 0, NULL, 2 /* FILE_END */);
            WriteFile(file, line, (DWORD)length, &written, NULL);
            CloseHandle(file);
        }
    }
}
#  define EXB_TRACE_VALUE(message, value) ExbTraceLine((message), (ULONG)(value))
#  ifdef EXB_TRACE_HASH
#    define EXB_TRACE_HASH_VALUE(message, value) ExbTraceLine((message), (ULONG)(value))
#  else
#    define EXB_TRACE_HASH_VALUE(message, value) ((void)0)
#  endif
#else
#  define EXB_TRACE_VALUE(message, value)      ((void)0)
#  define EXB_TRACE_HASH_VALUE(message, value) ((void)0)
#endif

/*---------------------------------------------------------------------------
  Small helpers (the freestanding build has no C runtime).
---------------------------------------------------------------------------*/
static void ExbCopyBytes(void *destination, const void *source, ULONG count)
{
    BYTE *to = (BYTE *)destination;
    const BYTE *from = (const BYTE *)source;
    while (count-- != 0) *to++ = *from++;
}

/* Exact, case-sensitive comparison of two NUL-terminated wide strings (CNG
   algorithm and property identifiers are case-sensitive). */
static BOOL ExbWideEquals(const WCHAR *first, const WCHAR *second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

/* The same for 8-bit strings (OIDs, export names). */
static BOOL ExbAsciiEquals(const char *first, const char *second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

/*===========================================================================
  The hash algorithms, by their CNG algorithm identifiers (bcrypt.h's
  BCRYPT_*_ALGORITHM strings). Written as WCHAR arrays because the
  freestanding build keeps WCHAR as a plain 16-bit integer type.
===========================================================================*/
static const WCHAR kAlgorithmIdMd5[]    = { 'M','D','5',0 };
static const WCHAR kAlgorithmIdSha1[]   = { 'S','H','A','1',0 };
static const WCHAR kAlgorithmIdSha256[] = { 'S','H','A','2','5','6',0 };
static const WCHAR kAlgorithmIdSha384[] = { 'S','H','A','3','8','4',0 };
static const WCHAR kAlgorithmIdSha512[] = { 'S','H','A','5','1','2',0 };

typedef struct _EXB_HASH_ALGORITHM {
    const WCHAR             *cngAlgorithmId;
    EXCRYPTO_HASH_ALGORITHM  cryptoAlgorithm;
} EXB_HASH_ALGORITHM;

static const EXB_HASH_ALGORITHM kHashAlgorithms[] = {
    { kAlgorithmIdSha256, ExCryptoHashSha256 },
    { kAlgorithmIdSha384, ExCryptoHashSha384 },
    { kAlgorithmIdSha512, ExCryptoHashSha512 },
    { kAlgorithmIdSha1,   ExCryptoHashSha1   },
    { kAlgorithmIdMd5,    ExCryptoHashMd5    },
};
#define EXB_HASH_ALGORITHM_COUNT (sizeof(kHashAlgorithms) / sizeof(kHashAlgorithms[0]))

static const EXB_HASH_ALGORITHM *ExbFindHashAlgorithm(const WCHAR *cngAlgorithmId)
{
    ULONG index;
    if (cngAlgorithmId == NULL) return NULL;
    for (index = 0; index < EXB_HASH_ALGORITHM_COUNT; index++)
        if (ExbWideEquals(kHashAlgorithms[index].cngAlgorithmId, cngAlgorithmId))
            return &kHashAlgorithms[index];
    return NULL;
}

/* The hash algorithm whose digest has this length (MD5 16, SHA-1 20, SHA-256
   32, SHA-384 48, SHA-512 64), or ExCryptoHashNone. */
static EXCRYPTO_HASH_ALGORITHM ExbHashAlgorithmForDigestLength(ULONG digestBytes)
{
    ULONG index;
    for (index = 0; index < EXB_HASH_ALGORITHM_COUNT; index++)
        if (ExCryptoHashDigestBytes(kHashAlgorithms[index].cryptoAlgorithm) == digestBytes)
            return kHashAlgorithms[index].cryptoAlgorithm;
    return ExCryptoHashNone;
}

/*===========================================================================
  CNG handle objects. Every object starts with a tag, so a NULL or foreign
  handle is refused with STATUS_INVALID_PARAMETER instead of being used.
    BCRYPT_ALG_HANDLE  -> EXB_ALGORITHM_PROVIDER
    BCRYPT_HASH_HANDLE -> EXB_HASH_OBJECT
    BCRYPT_KEY_HANDLE  -> EXB_RSA_PUBLIC_KEY
===========================================================================*/
#define EXB_TAG_ALGORITHM_PROVIDER 0x42416c67u     /* 'BAlg' */
#define EXB_TAG_HASH_OBJECT        0x42486173u     /* 'BHas' */
#define EXB_TAG_RSA_PUBLIC_KEY     0x42526b79u     /* 'BRky' */

typedef struct _EXB_ALGORITHM_PROVIDER {
    ULONG                     tag;
    const EXB_HASH_ALGORITHM *algorithm;
} EXB_ALGORITHM_PROVIDER;

typedef struct _EXB_HASH_OBJECT {
    ULONG                     tag;
    const EXB_HASH_ALGORITHM *algorithm;
    EXCRYPTO_HASH             digestState;    /* plain digest, or HMAC's inner hash */
    BOOL                      isHmac;
    /* HMAC only: the key XOR opad, one block long (RFC 2104). */
    BYTE                      hmacOuterKeyBlock[EXCRYPTO_MAX_HASH_BLOCK_BYTES];
    /* TRUE when this module allocated the object (freed by BCryptDestroyHash);
       FALSE when it lives in memory the caller passed to BCryptCreateHash. */
    BOOL                      allocatedByModule;
} EXB_HASH_OBJECT;

static BOOL ExbIsAlgorithmProvider(const void *handle)
{
    return handle != NULL && ((const EXB_ALGORITHM_PROVIDER *)handle)->tag == EXB_TAG_ALGORITHM_PROVIDER;
}
static BOOL ExbIsHashObject(const void *handle)
{
    return handle != NULL && ((const EXB_HASH_OBJECT *)handle)->tag == EXB_TAG_HASH_OBJECT;
}

/*===========================================================================
  Algorithm providers.
===========================================================================*/
NTSTATUS WINAPI BCryptOpenAlgorithmProvider(void **algorithmHandle, const WCHAR *algorithmId,
                                            const WCHAR *implementation, ULONG flags)
{
    const EXB_HASH_ALGORITHM *algorithm;
    EXB_ALGORITHM_PROVIDER *provider;
    (void)implementation; (void)flags;          /* one implementation; no provider flags apply */

    if (algorithmHandle == NULL) return EXB_STATUS_INVALID_PARAMETER;
    algorithm = ExbFindHashAlgorithm(algorithmId);
    if (algorithm == NULL) return EXB_STATUS_NOT_FOUND;
    provider = (EXB_ALGORITHM_PROVIDER *)HeapAlloc(GetProcessHeap(), 0, sizeof(*provider));
    if (provider == NULL) return EXB_STATUS_NO_MEMORY;
    provider->tag = EXB_TAG_ALGORITHM_PROVIDER;
    provider->algorithm = algorithm;
    *algorithmHandle = provider;
    EXB_TRACE_HASH_VALUE("open digestBytes", ExCryptoHashDigestBytes(algorithm->cryptoAlgorithm));
    return EXB_STATUS_SUCCESS;
}

NTSTATUS WINAPI BCryptCloseAlgorithmProvider(void *algorithmHandle, ULONG flags)
{
    EXB_ALGORITHM_PROVIDER *provider = (EXB_ALGORITHM_PROVIDER *)algorithmHandle;
    (void)flags;
    if (!ExbIsAlgorithmProvider(provider)) return EXB_STATUS_INVALID_PARAMETER;
    provider->tag = 0;                           /* a stale copy of the handle is refused */
    HeapFree(GetProcessHeap(), 0, provider);
    return EXB_STATUS_SUCCESS;
}

/* BCryptGetProperty on an algorithm provider or a hash object. */
NTSTATUS WINAPI BCryptGetProperty(void *objectHandle, const WCHAR *propertyName, BYTE *output,
                                  ULONG outputBytes, ULONG *resultBytes, ULONG flags)
{
    static const WCHAR kPropertyObjectLength[] =
        { 'O','b','j','e','c','t','L','e','n','g','t','h',0 };
    static const WCHAR kPropertyHashDigestLength[] =
        { 'H','a','s','h','D','i','g','e','s','t','L','e','n','g','t','h',0 };
    static const WCHAR kPropertyBlockLength[] =
        { 'B','l','o','c','k','L','e','n','g','t','h',0 };
    const EXB_HASH_ALGORITHM *algorithm;
    ULONG propertyValue;
    (void)flags;

    if (propertyName == NULL || resultBytes == NULL) return EXB_STATUS_INVALID_PARAMETER;
    if (ExbIsAlgorithmProvider(objectHandle))
        algorithm = ((EXB_ALGORITHM_PROVIDER *)objectHandle)->algorithm;
    else if (ExbIsHashObject(objectHandle))
        algorithm = ((EXB_HASH_OBJECT *)objectHandle)->algorithm;
    else
        return EXB_STATUS_INVALID_PARAMETER;

    if (ExbWideEquals(propertyName, kPropertyObjectLength))
        propertyValue = sizeof(EXB_HASH_OBJECT);         /* what BCryptCreateHash needs */
    else if (ExbWideEquals(propertyName, kPropertyHashDigestLength))
        propertyValue = ExCryptoHashDigestBytes(algorithm->cryptoAlgorithm);
    else if (ExbWideEquals(propertyName, kPropertyBlockLength))
        propertyValue = ExCryptoHashBlockBytes(algorithm->cryptoAlgorithm);
    else
        return EXB_STATUS_NOT_SUPPORTED;

    *resultBytes = sizeof(ULONG);
    if (output == NULL) return EXB_STATUS_SUCCESS;       /* size query */
    if (outputBytes < sizeof(ULONG)) return EXB_STATUS_BUFFER_TOO_SMALL;
    ExbCopyBytes(output, &propertyValue, sizeof(ULONG));
    return EXB_STATUS_SUCCESS;
}

/*===========================================================================
  Hash objects. A hash object lives in the caller's buffer when one at least
  "ObjectLength" bytes long is passed (the usual CNG pattern), otherwise in
  memory this module allocates and frees.
===========================================================================*/
static EXB_HASH_OBJECT *ExbPlaceHashObject(BYTE *callerBuffer, ULONG callerBufferBytes)
{
    EXB_HASH_OBJECT *hash;
    if (callerBuffer != NULL && callerBufferBytes >= sizeof(EXB_HASH_OBJECT)) {
        hash = (EXB_HASH_OBJECT *)callerBuffer;
        hash->allocatedByModule = FALSE;
        return hash;
    }
    hash = (EXB_HASH_OBJECT *)HeapAlloc(GetProcessHeap(), 0, sizeof(EXB_HASH_OBJECT));
    if (hash != NULL) hash->allocatedByModule = TRUE;
    return hash;
}

/* BCryptCreateHash. With a secret it is HMAC (RFC 2104): a key longer than the
   block is first replaced by its digest; the inner hash absorbs key XOR ipad
   now, and key XOR opad is kept for BCryptFinishHash. */
NTSTATUS WINAPI BCryptCreateHash(void *algorithmHandle, void **hashHandle, BYTE *hashObject,
                                 ULONG hashObjectBytes, BYTE *secret, ULONG secretBytes, ULONG flags)
{
    const EXB_ALGORITHM_PROVIDER *provider = (const EXB_ALGORITHM_PROVIDER *)algorithmHandle;
    EXCRYPTO_HASH_ALGORITHM cryptoAlgorithm;
    EXB_HASH_OBJECT *hash;
    (void)flags;

    if (!ExbIsAlgorithmProvider(provider) || hashHandle == NULL) return EXB_STATUS_INVALID_PARAMETER;
    cryptoAlgorithm = provider->algorithm->cryptoAlgorithm;
    hash = ExbPlaceHashObject(hashObject, hashObjectBytes);
    if (hash == NULL) return EXB_STATUS_NO_MEMORY;
    hash->tag = EXB_TAG_HASH_OBJECT;
    hash->algorithm = provider->algorithm;
    hash->isHmac = (secret != NULL && secretBytes != 0);
    ExCryptoHashBegin(&hash->digestState, cryptoAlgorithm);

    if (hash->isHmac) {
        BYTE  hmacKeyBlock[EXCRYPTO_MAX_HASH_BLOCK_BYTES];
        BYTE  innerKeyBlock[EXCRYPTO_MAX_HASH_BLOCK_BYTES];
        ULONG blockBytes = ExCryptoHashBlockBytes(cryptoAlgorithm), index;
        for (index = 0; index < blockBytes; index++) hmacKeyBlock[index] = 0;
        if (secretBytes > blockBytes)
            ExCryptoHashBuffer(cryptoAlgorithm, secret, secretBytes, hmacKeyBlock);
        else
            ExbCopyBytes(hmacKeyBlock, secret, secretBytes);
        for (index = 0; index < blockBytes; index++) {
            innerKeyBlock[index]             = (BYTE)(hmacKeyBlock[index] ^ 0x36);
            hash->hmacOuterKeyBlock[index]   = (BYTE)(hmacKeyBlock[index] ^ 0x5C);
        }
        ExCryptoHashAppend(&hash->digestState, innerKeyBlock, blockBytes);
        ExCryptoSecureZero(hmacKeyBlock, sizeof(hmacKeyBlock));
        ExCryptoSecureZero(innerKeyBlock, sizeof(innerKeyBlock));
    }
    *hashHandle = hash;
    return EXB_STATUS_SUCCESS;
}

NTSTATUS WINAPI BCryptHashData(void *hashHandle, BYTE *input, ULONG inputBytes, ULONG flags)
{
    EXB_HASH_OBJECT *hash = (EXB_HASH_OBJECT *)hashHandle;
    (void)flags;
    if (!ExbIsHashObject(hash)) return EXB_STATUS_INVALID_PARAMETER;
    if (inputBytes != 0) {
        if (input == NULL) return EXB_STATUS_INVALID_PARAMETER;
        ExCryptoHashAppend(&hash->digestState, input, inputBytes);
    }
    return EXB_STATUS_SUCCESS;
}

/* BCryptFinishHash writes the digest (or HMAC) into `output`, which must hold
   at least the algorithm's digest size. The hash object is then spent, as in
   CNG without BCRYPT_HASH_REUSABLE_FLAG. */
NTSTATUS WINAPI BCryptFinishHash(void *hashHandle, BYTE *output, ULONG outputBytes, ULONG flags)
{
    EXB_HASH_OBJECT *hash = (EXB_HASH_OBJECT *)hashHandle;
    EXCRYPTO_HASH_ALGORITHM cryptoAlgorithm;
    ULONG digestBytes;
    (void)flags;

    if (!ExbIsHashObject(hash) || output == NULL) return EXB_STATUS_INVALID_PARAMETER;
    cryptoAlgorithm = hash->algorithm->cryptoAlgorithm;
    digestBytes = ExCryptoHashDigestBytes(cryptoAlgorithm);
    EXB_TRACE_HASH_VALUE("finish digestBytes", digestBytes);
    if (outputBytes < digestBytes) return EXB_STATUS_BUFFER_TOO_SMALL;

    if (hash->isHmac) {
        BYTE innerDigest[EXCRYPTO_MAX_DIGEST_BYTES];
        EXCRYPTO_HASH outerHash;
        ExCryptoHashFinish(&hash->digestState, innerDigest);
        ExCryptoHashBegin(&outerHash, cryptoAlgorithm);
        ExCryptoHashAppend(&outerHash, hash->hmacOuterKeyBlock, ExCryptoHashBlockBytes(cryptoAlgorithm));
        ExCryptoHashAppend(&outerHash, innerDigest, digestBytes);
        ExCryptoHashFinish(&outerHash, output);
        ExCryptoSecureZero(innerDigest, sizeof(innerDigest));
    } else {
        ExCryptoHashFinish(&hash->digestState, output);
    }
    return EXB_STATUS_SUCCESS;
}

NTSTATUS WINAPI BCryptDestroyHash(void *hashHandle)
{
    EXB_HASH_OBJECT *hash = (EXB_HASH_OBJECT *)hashHandle;
    BOOL allocatedByModule;
    if (!ExbIsHashObject(hash)) return EXB_STATUS_INVALID_PARAMETER;
    allocatedByModule = hash->allocatedByModule;
    ExCryptoSecureZero(hash, sizeof(EXB_HASH_OBJECT));   /* also clears the tag */
    if (allocatedByModule) HeapFree(GetProcessHeap(), 0, hash);
    return EXB_STATUS_SUCCESS;
}

/* BCryptDuplicateHash forks a running computation: the digest state is plain
   data (see EXCRYPTO_HASH), so the copy continues independently. */
NTSTATUS WINAPI BCryptDuplicateHash(void *hashHandle, void **newHashHandle, BYTE *hashObject,
                                    ULONG hashObjectBytes, ULONG flags)
{
    const EXB_HASH_OBJECT *source = (const EXB_HASH_OBJECT *)hashHandle;
    EXB_HASH_OBJECT *copy;
    BOOL copyAllocatedByModule;
    (void)flags;

    if (!ExbIsHashObject(source) || newHashHandle == NULL) return EXB_STATUS_INVALID_PARAMETER;
    copy = ExbPlaceHashObject(hashObject, hashObjectBytes);
    if (copy == NULL) return EXB_STATUS_NO_MEMORY;
    copyAllocatedByModule = copy->allocatedByModule;
    ExbCopyBytes(copy, source, sizeof(EXB_HASH_OBJECT));
    copy->allocatedByModule = copyAllocatedByModule;
    *newHashHandle = copy;
    return EXB_STATUS_SUCCESS;
}

/* BCryptHash: create + hash + finish in one call (a Windows 8 addition,
   provided because it costs nothing on top of the above). */
NTSTATUS WINAPI BCryptHash(void *algorithmHandle, BYTE *secret, ULONG secretBytes,
                           BYTE *input, ULONG inputBytes, BYTE *output, ULONG outputBytes)
{
    void *hash = NULL;
    NTSTATUS status = BCryptCreateHash(algorithmHandle, &hash, NULL, 0, secret, secretBytes, 0);
    if (status != EXB_STATUS_SUCCESS) return status;
    status = BCryptHashData(hash, input, inputBytes, 0);
    if (status == EXB_STATUS_SUCCESS) status = BCryptFinishHash(hash, output, outputBytes, 0);
    BCryptDestroyHash(hash);
    return status;
}

/*===========================================================================
  RSA public keys and PKCS#1 v1.5 signature verification.

  On Vista and later the SPP engine verifies an RSA signature entirely through
  CNG: it imports the public key with crypt32!CryptImportPublicKeyInfoEx2
  (yielding a BCRYPT_KEY_HANDLE) and calls bcrypt!BCryptVerifySignature.
  Windows 2000 has neither, so this module supplies both:
    * ExRsaImportPublicKeyInfoEx2 -- the Ex2 equivalent, reached through the
      engine's GetProcAddress lookup (see the redirect at the end of this
      file); it parses the key and returns an EXB_RSA_PUBLIC_KEY handle. The
      engine calls it through a crypt32 function pointer, so it keeps crypt32's
      contract exactly: TRUE on success, FALSE with the reason in GetLastError;
    * BCryptVerifySignature -- RSAVP1 + EMSA-PKCS1-v1_5 on that key.
===========================================================================*/
typedef struct _EXB_RSA_PUBLIC_KEY {
    ULONG            tag;                       /* EXB_TAG_RSA_PUBLIC_KEY */
    EXCRYPTO_RSA_KEY key;                       /* modulus + exponent, Montgomery-ready */
} EXB_RSA_PUBLIC_KEY;

/* wincrypt.h's CERT_PUBLIC_KEY_INFO, mirrored so the field offsets are those of
   the 32-bit target (and of the 32-bit host test build). */
typedef struct { DWORD cbData; BYTE *pbData; }                        EXB_CRYPT_BLOB;
typedef struct { LPSTR pszObjId; EXB_CRYPT_BLOB Parameters; }         EXB_CRYPT_ALGORITHM_IDENTIFIER;
typedef struct { DWORD cbData; BYTE *pbData; DWORD cUnusedBits; }     EXB_CRYPT_BIT_BLOB;
typedef struct { EXB_CRYPT_ALGORITHM_IDENTIFIER Algorithm; EXB_CRYPT_BIT_BLOB PublicKey; }
                                                                      EXB_CERT_PUBLIC_KEY_INFO;

/* bcrypt.h's BCRYPT_PKCS1_PADDING_INFO. */
typedef struct { const WCHAR *pszAlgId; } EXB_PKCS1_PADDING_INFO;

/*---------------------------------------------------------------------------
  A minimal, bounds-checked DER reader: enough for RSAPublicKey,
      RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
  Every length is checked against the end of the buffer before it is used, so
  a malformed or hostile key can never make the parser read past its input.
---------------------------------------------------------------------------*/
typedef struct _EXB_DER_CURSOR {
    const BYTE *position;
    const BYTE *end;
} EXB_DER_CURSOR;

/* Read one element with the expected tag. Returns 0 with its content at
   [*content, *content + *contentBytes) and the cursor past the element, or the
   crypt32 ASN.1 error describing why the encoding is unusable. */
static DWORD ExbDerReadElement(EXB_DER_CURSOR *cursor, BYTE expectedTag,
                               const BYTE **content, ULONG *contentBytes)
{
    const BYTE *position = cursor->position;
    ULONG length;
    if (position >= cursor->end) return EXB_CRYPT_E_ASN1_EOD;
    if (*position++ != expectedTag) return EXB_CRYPT_E_ASN1_BADTAG;
    if (position >= cursor->end) return EXB_CRYPT_E_ASN1_EOD;
    length = *position++;
    if (length & 0x80) {                         /* long form: 1..4 length octets */
        ULONG lengthOctets = length & 0x7F;
        if (lengthOctets == 0 || lengthOctets > 4) return EXB_CRYPT_E_ASN1_CORRUPT;  /* indefinite / huge */
        if ((ULONG)(cursor->end - position) < lengthOctets) return EXB_CRYPT_E_ASN1_EOD;
        length = 0;
        while (lengthOctets-- != 0) length = (length << 8) | *position++;
    }
    if ((ULONG)(cursor->end - position) < length) return EXB_CRYPT_E_ASN1_EOD;
    *content = position;
    *contentBytes = length;
    cursor->position = position + length;
    return 0;
}

/* An INTEGER as an unsigned big-endian magnitude: drop the sign octet(s). */
static void ExbDerStripLeadingZeros(const BYTE **value, ULONG *valueBytes)
{
    while (*valueBytes > 0 && **value == 0) { (*value)++; (*valueBytes)--; }
}

/* Parse the RSA public key in `info` into a new key object. Returns 0 with
   *keyHandle set, or the winerror.h code of the failure. Keys from 384 to 4096
   bits with a public exponent of up to 8 bytes are supported. */
static DWORD ExbImportRsaPublicKey(const EXB_CERT_PUBLIC_KEY_INFO *info, void **keyHandle)
{
    static const char kOidRsaEncryption[] = "1.2.840.113549.1.1.1";      /* szOID_RSA_RSA */
    EXB_DER_CURSOR outerCursor, keyCursor;
    const BYTE *sequenceContent, *modulus, *exponent;
    ULONG sequenceBytes, modulusBytes, exponentBytes;
    EXCRYPTO_RSA_COMPONENTS components;
    EXCRYPTO_STATUS loadStatus;
    EXB_RSA_PUBLIC_KEY *rsaKey;
    DWORD error;

    if (info == NULL || keyHandle == NULL) return EXB_E_INVALIDARG;
    /* The key's algorithm. A key info without an algorithm OID is read as RSA:
       the parse below accepts only a well-formed RSAPublicKey anyway. */
    if (info->Algorithm.pszObjId != NULL && !ExbAsciiEquals(info->Algorithm.pszObjId, kOidRsaEncryption))
        return EXB_NTE_BAD_ALGID;
    if (info->PublicKey.pbData == NULL && info->PublicKey.cbData != 0) return EXB_E_INVALIDARG;

    /* RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER } */
    outerCursor.position = info->PublicKey.pbData;
    outerCursor.end      = info->PublicKey.pbData + info->PublicKey.cbData;
    error = ExbDerReadElement(&outerCursor, 0x30 /* SEQUENCE */, &sequenceContent, &sequenceBytes);
    if (error != 0) return error;
    keyCursor.position = sequenceContent;
    keyCursor.end      = sequenceContent + sequenceBytes;
    error = ExbDerReadElement(&keyCursor, 0x02 /* INTEGER */, &modulus, &modulusBytes);
    if (error == 0) error = ExbDerReadElement(&keyCursor, 0x02 /* INTEGER */, &exponent, &exponentBytes);
    if (error != 0) return error;
    ExbDerStripLeadingZeros(&modulus, &modulusBytes);
    ExbDerStripLeadingZeros(&exponent, &exponentBytes);
    if (modulusBytes == 0 || exponentBytes == 0) return EXB_NTE_BAD_PUBLIC_KEY;
    if (exponentBytes > EXCRYPTO_RSA_MAX_EXPONENT_BYTES) return EXB_NTE_NOT_SUPPORTED;

    rsaKey = (EXB_RSA_PUBLIC_KEY *)HeapAlloc(GetProcessHeap(), 0, sizeof(EXB_RSA_PUBLIC_KEY));
    if (rsaKey == NULL) return EXB_NTE_NO_MEMORY;
    {
        static const EXCRYPTO_BYTES absent = { 0, 0 };
        components.modulus.data          = modulus;
        components.modulus.length        = modulusBytes;
        components.publicExponent.data   = exponent;
        components.publicExponent.length = exponentBytes;
        components.prime1 = components.prime2 = absent;           /* public key only */
        components.exponent1 = components.exponent2 = absent;
        components.coefficient = components.privateExponent = absent;
    }
    loadStatus = ExCryptoRsaLoadKey(&rsaKey->key, &components, ExCryptoBigEndian);
    if (loadStatus != ExCryptoSuccess) {
        HeapFree(GetProcessHeap(), 0, rsaKey);
        EXB_TRACE_VALUE("import refused cryptoStatus", loadStatus);
        return loadStatus == ExCryptoUnsupported ? EXB_NTE_NOT_SUPPORTED : EXB_NTE_BAD_PUBLIC_KEY;
    }
    rsaKey->tag = EXB_TAG_RSA_PUBLIC_KEY;
    *keyHandle = rsaKey;
    EXB_TRACE_VALUE("import ok modulusBytes", rsaKey->key.modulusBytes);
    return 0;
}

/* crypt32!CryptImportPublicKeyInfoEx2 equivalent: return the RSA public key in
   publicKeyInfo->PublicKey as a BCRYPT_KEY_HANDLE (released with
   BCryptDestroyKey). crypt32's contract: TRUE on success; FALSE on failure,
   with the reason in GetLastError. The encoding type, flags and auxiliary
   info select nothing for an RSA key. */
BOOL WINAPI ExRsaImportPublicKeyInfoEx2(DWORD certificateEncodingType, void *publicKeyInfo,
                                        DWORD flags, void *auxiliaryInfo, void **keyHandle)
{
    DWORD error;
    (void)certificateEncodingType; (void)flags; (void)auxiliaryInfo;

    EXB_TRACE_VALUE("import publicKeyInfo", (ULONG)(ULONG_PTR)publicKeyInfo);
    error = ExbImportRsaPublicKey((const EXB_CERT_PUBLIC_KEY_INFO *)publicKeyInfo, keyHandle);
    if (error != 0) {
        EXB_TRACE_VALUE("import failed lastError", error);
        SetLastError(error);
        return FALSE;
    }
    return TRUE;
}

/* Does `recovered` (the RSAVP1 output) equal the EMSA-PKCS1-v1_5 encoding of
   `digest` under `algorithm` (ExCryptoHashNone = no DigestInfo header)? The
   comparison is constant-time. `expected` is scratch of modulusBytes. */
static BOOL ExbPkcs1EncodingMatches(EXCRYPTO_HASH_ALGORITHM algorithm, const BYTE *digest, ULONG digestBytes,
                                    const BYTE *recovered, BYTE *expected, ULONG modulusBytes)
{
    if (ExCryptoPkcs1SignatureEncode(algorithm, digest, digestBytes, expected, modulusBytes) != ExCryptoSuccess)
        return FALSE;                            /* digest does not fit / wrong size for algorithm */
    return ExCryptoConstantTimeCompare(recovered, expected, modulusBytes) == 0;
}

/* BCryptVerifySignature with BCRYPT_PAD_PKCS1 (the padding the SPP engine
   uses). The padding info's pszAlgId names the hash whose DigestInfo the
   signature carries; a NULL pszAlgId means, as in CNG, a signature over the
   bare digest with no DigestInfo. ExBcrypt originally inferred the hash from
   the digest length in that case, and callers written against it may rely on
   that, so the DigestInfo of the length-implied hash is accepted as well.
   Either encoding still needs a genuine signature by the key's owner over
   exactly this digest, so accepting both does not weaken the check.

   Results follow CNG: STATUS_SUCCESS; STATUS_INVALID_SIGNATURE when the
   signature does not verify (including a wrong length, and a signature
   representative not below the modulus, which RSAVP1 rejects);
   STATUS_INVALID_PARAMETER for a bad handle, missing buffers, or PKCS#1
   padding without padding info; STATUS_NOT_SUPPORTED for PSS padding (not
   provided by this module) or a hash algorithm it does not know. */
NTSTATUS WINAPI BCryptVerifySignature(void *keyHandle, void *paddingInfo, BYTE *digest, ULONG digestBytes,
                                      BYTE *signature, ULONG signatureBytes, ULONG flags)
{
    const EXB_RSA_PUBLIC_KEY *rsaKey = (const EXB_RSA_PUBLIC_KEY *)keyHandle;
    const EXB_PKCS1_PADDING_INFO *pkcs1Padding = (const EXB_PKCS1_PADDING_INFO *)paddingInfo;
    EXCRYPTO_RSA_WORKSPACE *workspace;
    BYTE *recoveredEncoding, *expectedEncoding;
    ULONG modulusBytes;
    BOOL verified = FALSE;
    NTSTATUS status = EXB_STATUS_INVALID_SIGNATURE;

    EXB_TRACE_VALUE("verify digestBytes", digestBytes);
    EXB_TRACE_VALUE("verify signatureBytes", signatureBytes);
    EXB_TRACE_VALUE("verify flags", flags);
    if (rsaKey == NULL || rsaKey->tag != EXB_TAG_RSA_PUBLIC_KEY || digest == NULL || signature == NULL)
        return EXB_STATUS_INVALID_PARAMETER;
    if (flags & EXB_BCRYPT_PAD_PSS) return EXB_STATUS_NOT_SUPPORTED;
    if (!(flags & EXB_BCRYPT_PAD_PKCS1) || pkcs1Padding == NULL) return EXB_STATUS_INVALID_PARAMETER;
    if (pkcs1Padding->pszAlgId != NULL && ExbFindHashAlgorithm(pkcs1Padding->pszAlgId) == NULL)
        return EXB_STATUS_NOT_SUPPORTED;

    modulusBytes = rsaKey->key.modulusBytes;
    if (signatureBytes != modulusBytes) {
        EXB_TRACE_VALUE("verify wrong signature length, modulusBytes", modulusBytes);
        return EXB_STATUS_INVALID_SIGNATURE;
    }

    /* The RSA workspace and the two encodings are several KB: heap, not stack
       (the freestanding build has no stack probes). */
    workspace = (EXCRYPTO_RSA_WORKSPACE *)HeapAlloc(GetProcessHeap(), 0,
                                                    sizeof(EXCRYPTO_RSA_WORKSPACE) + 2 * modulusBytes);
    if (workspace == NULL) return EXB_STATUS_NO_MEMORY;
    recoveredEncoding = (BYTE *)(workspace + 1);
    expectedEncoding  = recoveredEncoding + modulusBytes;

    /* RSAVP1: recovered = signature^e mod n; a representative >= n is invalid. */
    if (ExCryptoRsaPublicOperation(&rsaKey->key, signature, recoveredEncoding, workspace) == ExCryptoSuccess) {
        if (pkcs1Padding->pszAlgId != NULL) {
            verified = ExbPkcs1EncodingMatches(ExbFindHashAlgorithm(pkcs1Padding->pszAlgId)->cryptoAlgorithm,
                                               digest, digestBytes, recoveredEncoding, expectedEncoding,
                                               modulusBytes);
        } else {
            EXCRYPTO_HASH_ALGORITHM impliedAlgorithm = ExbHashAlgorithmForDigestLength(digestBytes);
            verified = ExbPkcs1EncodingMatches(ExCryptoHashNone, digest, digestBytes, recoveredEncoding,
                                               expectedEncoding, modulusBytes) ||
                       (impliedAlgorithm != ExCryptoHashNone &&
                        ExbPkcs1EncodingMatches(impliedAlgorithm, digest, digestBytes, recoveredEncoding,
                                                expectedEncoding, modulusBytes));
        }
    } else {
        EXB_TRACE_VALUE("verify signature representative out of range", 0);
    }
    if (verified) status = EXB_STATUS_SUCCESS;
    EXB_TRACE_VALUE(verified ? "verify SUCCESS" : "verify MISMATCH", digestBytes);

    ExCryptoSecureZero(workspace, sizeof(EXCRYPTO_RSA_WORKSPACE) + 2 * modulusBytes);
    HeapFree(GetProcessHeap(), 0, workspace);
    return status;
}

NTSTATUS WINAPI BCryptDestroyKey(void *keyHandle)
{
    EXB_RSA_PUBLIC_KEY *rsaKey = (EXB_RSA_PUBLIC_KEY *)keyHandle;
    if (rsaKey == NULL || rsaKey->tag != EXB_TAG_RSA_PUBLIC_KEY) return EXB_STATUS_INVALID_PARAMETER;
    rsaKey->tag = 0;
    HeapFree(GetProcessHeap(), 0, rsaKey);
    return EXB_STATUS_SUCCESS;
}

/* Frees a buffer this module returned to the caller. */
void WINAPI BCryptFreeBuffer(void *buffer)
{
    if (buffer != NULL) HeapFree(GetProcessHeap(), 0, buffer);
}

/*===========================================================================
  BCryptGenRandom. The entropy comes from Windows 2000's own CryptGenRandom
  (PROV_RSA_FULL, verification context). Only if that provider cannot be
  acquired at all does it fall back to a SHA-256 counter construction over
  volatile system state (tick count, performance counter, process and thread
  ids, a running counter) -- weaker, but never a constant output.
===========================================================================*/
NTSTATUS WINAPI BCryptGenRandom(void *algorithmHandle, BYTE *buffer, ULONG bufferBytes, ULONG flags)
{
    void *provider = NULL;
    (void)algorithmHandle; (void)flags;          /* the system-preferred RNG is the only one */

    if (buffer == NULL) return EXB_STATUS_INVALID_PARAMETER;
    if (CryptAcquireContextW(&provider, NULL, NULL, EXB_PROV_RSA_FULL, EXB_CRYPT_VERIFYCONTEXT)) {
        BOOL generated = CryptGenRandom(provider, bufferBytes, buffer);
        CryptReleaseContext(provider, 0);
        if (generated) return EXB_STATUS_SUCCESS;
    }
    {
        static ULONG fallbackCounter = 0;
        EXCRYPTO_UINT64 performanceCount = 0;
        BYTE  seed[32], block[32];
        ULONG filled = 0, index;
        QueryPerformanceCounter(&performanceCount);
        while (filled < bufferBytes) {
            ULONG take = bufferBytes - filled < sizeof(block) ? bufferBytes - filled : (ULONG)sizeof(block);
            ULONG values[6];
            values[0] = GetTickCount();
            values[1] = GetCurrentProcessId();
            values[2] = GetCurrentThreadId();
            values[3] = (ULONG)performanceCount;
            values[4] = (ULONG)(performanceCount >> 32);
            values[5] = ++fallbackCounter;
            for (index = 0; index < sizeof(seed); index++) seed[index] = 0;
            ExbCopyBytes(seed, values, sizeof(values));
            ExCryptoHashBuffer(ExCryptoHashSha256, seed, sizeof(seed), block);
            ExbCopyBytes(buffer + filled, block, take);
            filled += take;
            performanceCount += 0x9E3779B97F4A7C15ULL;          /* walk the input */
        }
    }
    return EXB_STATUS_SUCCESS;
}

/*===========================================================================
  The CryptImportPublicKeyInfoEx2 redirect, installed in memory at DLL attach.

  The SPP engine (OSPPOBJS in the service, OSPPCEXT in the setup custom-action
  host) resolves the Vista key importer crypt32!CryptImportPublicKeyInfoEx2 with
  GetProcAddress. Windows 2000's crypt32 has no such export, so the lookup would
  return NULL and the engine could not verify any signature. This DLL is loaded
  BY that engine while it sets up its CNG crypto, so our DllMain runs in the very
  process doing the verification, with the engine module already mapped: we
  rewrite that module's own kernel32!GetProcAddress import slot (in memory only;
  nothing on disk changes) so that the lookup of the missing importer is answered
  with ExRsaImportPublicKeyInfoEx2, and every other lookup passes straight through.
===========================================================================*/
typedef EXB_FARPROC (WINAPI *EXB_GET_PROC_ADDRESS)(HANDLE module, const char *procedureName);
static EXB_GET_PROC_ADDRESS g_originalGetProcAddress;  /* what the slot held before us */

/* The engine's GetProcAddress, through our slot: answer only the missing name. */
static EXB_FARPROC WINAPI ExbGetProcAddressRedirect(HANDLE module, const char *procedureName)
{
    if ((SIZE_T)procedureName > 0xFFFF &&                     /* a name, not an ordinal */
        ExbAsciiEquals(procedureName, "CryptImportPublicKeyInfoEx2")) {
        EXB_TRACE_VALUE("GetProcAddress redirect Ex2", 1);
        return (EXB_FARPROC)ExRsaImportPublicKeyInfoEx2;
    }
    if (g_originalGetProcAddress != NULL) return g_originalGetProcAddress(module, procedureName);
    return GetProcAddress(module, procedureName);
}

/* Point one engine module's kernel32!GetProcAddress import slot at the
   redirect, through ExCore's shared in-memory import redirection (idempotent).
   The first slot redirected supplies the genuine GetProcAddress the redirect
   forwards every other lookup to. */
static BOOL ExbRedirectModuleGetProcAddress(const WCHAR *moduleName)
{
    HANDLE module = GetModuleHandleW(moduleName);
    PVOID previous = NULL;
    if (module == NULL) return FALSE;                                  /* not loaded here */
    if (!ExCoreRedirectImport((HMODULE)module, "kernel32.dll", "GetProcAddress",
                              (PVOID)ExbGetProcAddressRedirect, &previous))
        return FALSE;
    if (g_originalGetProcAddress == NULL && previous != NULL)
        g_originalGetProcAddress = (EXB_GET_PROC_ADDRESS)previous;
    return TRUE;
}

static void ExbInstallKeyImportRedirect(void)
{
    static const WCHAR kOsppobjs[] = { 'o','s','p','p','o','b','j','s','.','d','l','l',0 };
    static const WCHAR kOsppcext[] = { 'o','s','p','p','c','e','x','t','.','d','l','l',0 };
    BOOL patchedOsppobjs = ExbRedirectModuleGetProcAddress(kOsppobjs);
    BOOL patchedOsppcext = ExbRedirectModuleGetProcAddress(kOsppcext);
    (void)patchedOsppobjs; (void)patchedOsppcext;
    EXB_TRACE_VALUE("attach pid", GetCurrentProcessId());
    EXB_TRACE_VALUE("  redirected osppobjs", patchedOsppobjs);
    EXB_TRACE_VALUE("  redirected osppcext", patchedOsppcext);
}

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, PVOID reserved)
{
    (void)instance; (void)reserved;
    if (reason == 1 /* DLL_PROCESS_ATTACH */) ExbInstallKeyImportRedirect();
    return TRUE;
}
