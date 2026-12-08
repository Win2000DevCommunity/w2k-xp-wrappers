/*===========================================================================
  exadvapi_aesprov.c -- the "Microsoft Enhanced RSA and AES Cryptographic
                        Provider" (CryptoAPI provider type PROV_RSA_AES, 24)
                        for Windows 2000.

  WHY IT EXISTS
  -------------
  Windows XP SP3 and Server 2003 added a CryptoAPI provider type that Windows
  2000 never received: PROV_RSA_AES, the only CryptoAPI provider that offers
  SHA-256/384/512 hashes, AES-128/192/256 and RSA-OAEP. Software written for
  XP and later asks for it by type:

      CryptAcquireContextW(&provider, NULL, NULL, PROV_RSA_AES,
                           CRYPT_VERIFYCONTEXT);

  and on Windows 2000 that call fails with NTE_PROV_TYPE_NOT_DEF, because no
  provider of type 24 is registered (or exists) on the system.

  Office 2010's Software Protection service (osppsvc.exe) is such software.
  Its XML license engine verifies every signed license (XML-DSIG over RSA with
  SHA-1/256/512), decrypts encrypted licenses (XML-Enc AES-CBC content whose
  key is wrapped with RSA-OAEP), signs its own requests and generates AES
  session keys -- all through a PROV_RSA_AES verification context. On Windows
  2000 the very first acquisition fails, so the product-key configuration
  license is never verified or decoded, the service's product-configuration
  table stays empty, and Office setup stops with error 25004
  (SL_E_... 0xC004F050). That was confirmed live with a debugger: see
  OFFICE_INSTALL.md section 7.

  Every Office 2010 application needs it too. MSO.DLL's licensing client
  acquires a PROV_RSA_AES verification context right after opening its
  session with that service (CryptAcquireContextA(NULL, NULL, PROV_RSA_AES,
  CRYPT_VERIFYCONTEXT)); when that fails it keeps the error (0x80090017) as
  its license-validation result, and the application paints "(Product
  Activation Failed)" in its caption, reports "Microsoft Office ... cannot
  verify the license for this product" and closes -- although the service
  reports the license in its valid grace period. Traced live with gdb on
  Windows 2000 (DEFERRED_LOWLEVEL.md, "Office 2010 applications: the
  license cannot be verified").

  WHAT THIS FILE IS
  -----------------
  A real implementation of that provider's ephemeral (verification-context)
  half, with Windows XP SP3 semantics, built on the ExCrypto primitives
  (include/excrypto.h):

      hashes      MD5, SHA-1, SHA-256, SHA-384, SHA-512 (HP_ALGID, HP_HASHVAL,
                  HP_HASHSIZE; HP_HASHVAL may also be set)
      AES         128/192/256-bit session keys: CryptGenKey, PLAINTEXTKEYBLOB
                  and SIMPLEBLOB import/export, CBC (default) and ECB modes,
                  PKCS#5 padding, settable IV, CryptEncrypt/CryptDecrypt with
                  the CryptoAPI multi-call and size-query conventions
      RSA         PUBLICKEYBLOB and PRIVATEKEYBLOB import/export (a private key
                  imported into a context becomes that context's AT_KEYEXCHANGE
                  or AT_SIGNATURE key, exactly as rsaenh does), PKCS#1 v1.5
                  signatures (CryptSignHash / CryptVerifySignature, with or
                  without the hash OID), RSA encryption and session-key
                  wrapping with PKCS#1 v1.5 or OAEP (CRYPT_OAEP)

  All byte orders, blob layouts, size-query rules and error codes follow the
  Windows XP SP3 rsaenh.dll contract; the CryptoAPI call sequences that
  osppsvc.exe issues were recovered with Ghidra and are exercised one for one
  by the host test harness (test/host/aesprov_hosttest.py).

      HMAC        CALG_HMAC keyed with a session key, over any of the hashes
                  above (HP_HMAC_INFO with the caller's or the RFC 2104
                  default pad strings, as rsaenh computes it)
      derivation  CryptDeriveKey of AES-128/192/256 keys from an MD5, SHA-1 or
                  SHA-2 hash (MSDN's derivation rule, which [MS-OFFCRYPTO]
                  document encryption relies on), CryptHashSessionKey

  Deliberately NOT provided (documented in DEFERRED_LOWLEVEL.md): persistent
  key containers (named containers survive across processes and need the
  DPAPI-protected key-file store), RSA key-pair generation, the block-cipher
  MAC (CALG_MAC), and the legacy RC2/RC4/DES ciphers, which the native
  Windows 2000 providers already offer under PROV_RSA_FULL. A request for any
  of these fails cleanly with the standard error code.

  HOW IT IS REACHED
  -----------------
  exadvapi_cryptoapi.c owns the CryptoAPI entry points, which the augmented
  advapi32 forwards to in every process. It always tries the native Windows
  2000 provider first and only hands a request here when the native answer
  is "no such provider type". From then on every handle this file issues is
  recognised by its registry (below), so calls on native handles continue to
  go to the native providers untouched.

  HANDLES AND THREADS
  -------------------
  A handle is the address of a heap object (provider context, hash or key).
  Every live handle is published in a small hash-bucketed registry guarded by
  one critical section; an operation first looks its handle up there and
  takes a reference, so a handle destroyed concurrently by another thread can
  never be freed underneath it, and a value that is not one of ours is never
  dereferenced. osppsvc is a multi-threaded RPC server, so this matters.

  Locale independence: the provider handles no text except its fixed,
  untranslated provider and algorithm names (CryptoAPI defines them in
  English on every Windows language) and caller-supplied description strings,
  which are hashed as the UTF-16 the caller passed.
===========================================================================*/
#include "exadvapi_crypto.h"

/*---------------------------------------------------------------------------
  kernel32 imports.
---------------------------------------------------------------------------*/
typedef struct _EX_CRITICAL_SECTION {         /* RTL_CRITICAL_SECTION, 24 bytes */
    PVOID     debugInfo;
    LONG      lockCount;
    LONG      recursionCount;
    HANDLE    owningThread;
    HANDLE    lockSemaphore;
    ULONG_PTR spinCount;
} EX_CRITICAL_SECTION;

__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) VOID   WINAPI InitializeCriticalSection(EX_CRITICAL_SECTION *section);
__declspec(dllimport) VOID   WINAPI EnterCriticalSection(EX_CRITICAL_SECTION *section);
__declspec(dllimport) VOID   WINAPI LeaveCriticalSection(EX_CRITICAL_SECTION *section);
__declspec(dllimport) LONG   WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG   WINAPI InterlockedDecrement(LONG volatile *value);
__declspec(dllimport) LONG   WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) LONG   WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand);
__declspec(dllimport) VOID   WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD error);

#define HEAP_ZERO_MEMORY 0x00000008UL

/*===========================================================================
  Provider identity (CryptoAPI-defined names: identical on every language).
===========================================================================*/
static const WCHAR ProviderNameXpSp3[] = {
    'M','i','c','r','o','s','o','f','t',' ','E','n','h','a','n','c','e','d',' ','R','S','A',' ',
    'a','n','d',' ','A','E','S',' ','C','r','y','p','t','o','g','r','a','p','h','i','c',' ',
    'P','r','o','v','i','d','e','r', 0 };
/* The name XP SP2 used for the same provider type ("... (Prototype)"). */
static const WCHAR ProviderNameXpPrototype[] = {
    'M','i','c','r','o','s','o','f','t',' ','E','n','h','a','n','c','e','d',' ','R','S','A',' ',
    'a','n','d',' ','A','E','S',' ','C','r','y','p','t','o','g','r','a','p','h','i','c',' ',
    'P','r','o','v','i','d','e','r',' ','(','P','r','o','t','o','t','y','p','e',')', 0 };
static const char ProviderNameAnsi[] = "Microsoft Enhanced RSA and AES Cryptographic Provider";

#define EXAES_PROVIDER_VERSION        0x00000200UL   /* XP SP3 rsaenh reports 2.0 */

/*===========================================================================
  Small helpers.
===========================================================================*/
/* Report a failure the CryptoAPI way: set the thread's last error, return
   FALSE. In the diagnostic trace build every failure is also logged with the
   name of the provider function that raised it, so a test run shows exactly
   which request a caller made that the provider refused. */
#ifdef EXADVAPI_CRYPTO_TRACE
static BOOL FailFrom(const char *function, DWORD error)
{
    ExAesProvTraceFailure(function, error);
    SetLastError(error);
    return FALSE;
}
#  define Fail(error) FailFrom(__func__, (error))
#else
static BOOL Fail(DWORD error)
{
    SetLastError(error);
    return FALSE;
}
#endif

static void *AllocateZeroed(SIZE_T bytes)
{
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, bytes);
}

static void FreeSecret(void *memory, SIZE_T bytes)
{
    if (memory == NULL) return;
    ExCryptoSecureZero(memory, (EXCRYPTO_UINT32)bytes);
    HeapFree(GetProcessHeap(), 0, memory);
}

static void CopyBytes(void *destination, const void *source, DWORD length)
{
    BYTE *to = (BYTE *)destination;
    const BYTE *from = (const BYTE *)source;
    while (length-- != 0) *to++ = *from++;
}

/* Blob fields are little-endian 32-bit values at fixed offsets. Reading and
   writing them byte by byte keeps the code independent of alignment and of
   the host's integer sizes. */
static EXCRYPTO_UINT32 ReadUint32(const BYTE *bytes)
{
    return (EXCRYPTO_UINT32)bytes[0] | ((EXCRYPTO_UINT32)bytes[1] << 8) |
           ((EXCRYPTO_UINT32)bytes[2] << 16) | ((EXCRYPTO_UINT32)bytes[3] << 24);
}

static void WriteUint32(BYTE *bytes, EXCRYPTO_UINT32 value)
{
    bytes[0] = (BYTE)value;
    bytes[1] = (BYTE)(value >> 8);
    bytes[2] = (BYTE)(value >> 16);
    bytes[3] = (BYTE)(value >> 24);
}

/* The CryptoAPI output convention: a NULL buffer asks for the size; a buffer
   that is too small gets ERROR_MORE_DATA and the size it needs. */
static BOOL ReturnBytes(BYTE *data, DWORD *dataLength, const void *source, DWORD sourceLength)
{
    if (dataLength == NULL) return Fail(ERROR_INVALID_PARAMETER);
    if (data == NULL) { *dataLength = sourceLength; return TRUE; }
    if (*dataLength < sourceLength) { *dataLength = sourceLength; return Fail(ERROR_MORE_DATA_); }
    CopyBytes(data, source, sourceLength);
    *dataLength = sourceLength;
    return TRUE;
}

static BOOL ReturnUint32(BYTE *data, DWORD *dataLength, EXCRYPTO_UINT32 value)
{
    BYTE bytes[4];
    WriteUint32(bytes, value);
    return ReturnBytes(data, dataLength, bytes, 4);
}

/* Random bytes for padding and key generation: Windows 2000's own CSPRNG. */
static int SystemRandom(void *context, EXCRYPTO_BYTE *buffer, EXCRYPTO_UINT32 length)
{
    (void)context;
    return ExAdvapiSystemFunction036(buffer, length) != 0;
}

static EXCRYPTO_HASH_ALGORITHM HashAlgorithmFor(ALG_ID algorithm)
{
    switch (algorithm) {
        case CALG_MD5:     return ExCryptoHashMd5;
        case CALG_SHA1:    return ExCryptoHashSha1;
        case CALG_SHA_256: return ExCryptoHashSha256;
        case CALG_SHA_384: return ExCryptoHashSha384;
        case CALG_SHA_512: return ExCryptoHashSha512;
        default:           return ExCryptoHashNone;
    }
}

static DWORD AesKeyBytesFor(ALG_ID algorithm)
{
    switch (algorithm) {
        case CALG_AES_128: return 16;
        case CALG_AES_192: return 24;
        case CALG_AES_256: return 32;
        default:           return 0;
    }
}

static BOOL IsRsaAlgorithm(ALG_ID algorithm)
{
    return algorithm == CALG_RSA_KEYX || algorithm == CALG_RSA_SIGN;
}

/*===========================================================================
  Objects.
===========================================================================*/
#define EXAES_KIND_PROVIDER  0x76507841UL    /* 'AxPv' */
#define EXAES_KIND_HASH      0x73487841UL    /* 'AxHs' */
#define EXAES_KIND_KEY       0x794b7841UL    /* 'AxKy' */

typedef struct _EXAES_OBJECT EXAES_OBJECT;
struct _EXAES_OBJECT {
    EXAES_OBJECT *nextInBucket;     /* registry chain                          */
    ULONG         kind;             /* EXAES_KIND_*                            */
    LONG volatile references;       /* published handle + operations in flight */
};

/* RSA key material, shared (reference-counted) between key handles and the
   user-key slots of a provider context. Immutable once loaded. */
typedef struct _EXAES_RSA_MATERIAL {
    LONG volatile    references;
    ALG_ID           algorithm;          /* CALG_RSA_KEYX or CALG_RSA_SIGN          */
    EXCRYPTO_UINT32  bitLength;          /* RSAPUBKEY.bitlen                         */
    DWORD            blockBytes;         /* bitLength / 8: signature/ciphertext size */
    EXCRYPTO_UINT32  publicExponent;     /* RSAPUBKEY.pubexp                         */
    BOOL             hasPrivateKey;
    BYTE            *privateComponents;  /* PRIVATEKEYBLOB body after RSAPUBKEY, for export */
    DWORD            privateComponentBytes;
    EXCRYPTO_RSA_KEY key;                /* loaded key, Montgomery contexts ready    */
} EXAES_RSA_MATERIAL;

typedef struct _EXAES_PROVIDER {
    EXAES_OBJECT        header;
    LONG volatile       handleCount;     /* 1 + CryptContextAddRef calls outstanding */
    DWORD               acquireFlags;
    EXAES_RSA_MATERIAL *exchangeKey;     /* AT_KEYEXCHANGE pair (imported private key) */
    EXAES_RSA_MATERIAL *signatureKey;    /* AT_SIGNATURE pair                          */
    DWORD               enumerationIndex;/* PP_ENUMALGS(_EX) cursor                    */
} EXAES_PROVIDER;

typedef struct _EXAES_HASH {
    EXAES_OBJECT            header;
    EXAES_PROVIDER         *provider;    /* counted reference */
    ALG_ID                  algorithm;   /* CALG_* of CryptCreateHash (CALG_HMAC for HMAC) */
    EXCRYPTO_HASH           running;
    BOOL                    finished;    /* HP_HASHVAL read or set: no more data */
    BYTE                    value[EXCRYPTO_MAX_DIGEST_BYTES];
    /* CALG_HMAC only. The key material is copied from the session key at
       CryptCreateHash (the key may be destroyed afterwards). HP_HMAC_INFO
       then names the underlying hash and the pad strings, which are stored
       already XORed with the key: `running` is the inner hash, started with
       the inner string; finishing hashes outer string || inner digest. */
    BYTE                    hmacKey[32];
    DWORD                   hmacKeyBytes;
    ALG_ID                  hmacHashAlgorithm;   /* 0 until HP_HMAC_INFO */
    BYTE                   *hmacInner;           /* heap, hmacInnerBytes */
    DWORD                   hmacInnerBytes;
    BYTE                   *hmacOuter;           /* heap, hmacOuterBytes */
    DWORD                   hmacOuterBytes;
} EXAES_HASH;

typedef struct _EXAES_KEY {
    EXAES_OBJECT        header;
    EXAES_PROVIDER     *provider;        /* counted reference */
    ALG_ID              algorithm;
    DWORD               permissions;     /* KP_PERMISSIONS */
    EXAES_RSA_MATERIAL *rsa;             /* RSA keys: counted reference */
    /* AES session keys: */
    EXCRYPTO_AES_KEY    schedule;
    BYTE                material[32];
    DWORD               materialBytes;
    BYTE                initialVector[EXCRYPTO_AES_BLOCK_BYTES];
    BYTE                feedback[EXCRYPTO_AES_BLOCK_BYTES];   /* CBC chaining register */
    DWORD               mode;            /* CRYPT_MODE_CBC or CRYPT_MODE_ECB */
    DWORD               padding;         /* PKCS5_PADDING                    */
    DWORD               modeBits;        /* KP_MODE_BITS (kept for callers)  */
} EXAES_KEY;

/*===========================================================================
  Handle registry.
===========================================================================*/
#define EXAES_REGISTRY_BUCKETS 61

static EXAES_OBJECT       *g_registryBuckets[EXAES_REGISTRY_BUCKETS];
static EX_CRITICAL_SECTION g_registryLock;
static LONG volatile       g_registryState;      /* 0 none, 1 initializing, 2 ready */

/* Read the registry state with full-barrier (acquire) semantics: a thread
   that sees "ready" is guaranteed to also see the initialized lock. (A
   compare-exchange of 0 with 0 changes nothing and returns the current value.) */
static LONG RegistryState(void)
{
    return InterlockedCompareExchange(&g_registryState, 0, 0);
}

/* Create the registry lock on first use (no DllMain dependency). */
static void RegistryInitialize(void)
{
    if (RegistryState() == 2) return;
    if (InterlockedCompareExchange(&g_registryState, 1, 0) == 0) {
        InitializeCriticalSection(&g_registryLock);
        InterlockedExchange(&g_registryState, 2);        /* publishes the lock */
        return;
    }
    while (RegistryState() != 2) Sleep(0);
}

static DWORD BucketOf(ULONG_PTR handle)
{
    return (DWORD)((handle >> 4) % EXAES_REGISTRY_BUCKETS);
}

/* Make a newly built object reachable through its handle. Every constructor
   below creates its object with one reference, owned by the code building
   it; publishing turns that reference into the handle's own reference (which
   Destroy/Release later drops). An object that fails before it is published
   is simply released, which frees it. */
static ULONG_PTR Publish(EXAES_OBJECT *object)
{
    ULONG_PTR handle = (ULONG_PTR)object;
    DWORD bucket = BucketOf(handle);
    RegistryInitialize();
    EnterCriticalSection(&g_registryLock);
    object->nextInBucket = g_registryBuckets[bucket];
    g_registryBuckets[bucket] = object;
    LeaveCriticalSection(&g_registryLock);
    return handle;
}

/* Find a live handle of the given kind. With `takeReference` the object is
   returned with one more reference, which the caller must Release. */
static EXAES_OBJECT *Find(ULONG_PTR handle, ULONG kind, BOOL takeReference)
{
    EXAES_OBJECT *object;
    if (handle == 0 || RegistryState() != 2) return NULL;     /* nothing published yet */
    EnterCriticalSection(&g_registryLock);
    for (object = g_registryBuckets[BucketOf(handle)]; object != NULL; object = object->nextInBucket)
        if ((ULONG_PTR)object == handle && object->kind == kind) break;
    if (object != NULL && takeReference) InterlockedIncrement(&object->references);
    LeaveCriticalSection(&g_registryLock);
    return object;
}

/* Unpublish a handle; the caller inherits the published reference. */
static EXAES_OBJECT *Withdraw(ULONG_PTR handle, ULONG kind)
{
    EXAES_OBJECT **link, *object = NULL;
    if (handle == 0 || RegistryState() != 2) return NULL;
    EnterCriticalSection(&g_registryLock);
    for (link = &g_registryBuckets[BucketOf(handle)]; *link != NULL; link = &(*link)->nextInBucket) {
        if ((ULONG_PTR)*link == handle && (*link)->kind == kind) {
            object = *link;
            *link = object->nextInBucket;
            object->nextInBucket = NULL;
            break;
        }
    }
    LeaveCriticalSection(&g_registryLock);
    return object;
}

static void ReleaseObject(EXAES_OBJECT *object);

BOOL ExAesProvIsProvider(HCRYPTPROV handle) { return Find(handle, EXAES_KIND_PROVIDER, FALSE) != NULL; }
BOOL ExAesProvIsKey(HCRYPTKEY handle)       { return Find(handle, EXAES_KIND_KEY, FALSE) != NULL; }
BOOL ExAesProvIsHash(HCRYPTHASH handle)     { return Find(handle, EXAES_KIND_HASH, FALSE) != NULL; }

static EXAES_PROVIDER *AcquireProvider(HCRYPTPROV handle)
{ return (EXAES_PROVIDER *)Find(handle, EXAES_KIND_PROVIDER, TRUE); }
static EXAES_HASH *AcquireHash(HCRYPTHASH handle)
{ return (EXAES_HASH *)Find(handle, EXAES_KIND_HASH, TRUE); }
static EXAES_KEY *AcquireKey(HCRYPTKEY handle)
{ return (EXAES_KEY *)Find(handle, EXAES_KIND_KEY, TRUE); }

/*===========================================================================
  Reference counting and destruction.
===========================================================================*/
static void ReleaseRsaMaterial(EXAES_RSA_MATERIAL *material)
{
    if (material == NULL || InterlockedDecrement(&material->references) != 0) return;
    FreeSecret(material->privateComponents, material->privateComponentBytes);
    FreeSecret(material, sizeof(*material));
}

static EXAES_RSA_MATERIAL *ReferenceRsaMaterial(EXAES_RSA_MATERIAL *material)
{
    if (material != NULL) InterlockedIncrement(&material->references);
    return material;
}

static void ReleaseObject(EXAES_OBJECT *object)
{
    if (object == NULL || InterlockedDecrement(&object->references) != 0) return;
    switch (object->kind) {
        case EXAES_KIND_PROVIDER: {
            EXAES_PROVIDER *provider = (EXAES_PROVIDER *)object;
            ReleaseRsaMaterial(provider->exchangeKey);
            ReleaseRsaMaterial(provider->signatureKey);
            FreeSecret(provider, sizeof(*provider));
            break;
        }
        case EXAES_KIND_HASH: {
            EXAES_HASH *hash = (EXAES_HASH *)object;
            EXAES_PROVIDER *provider = hash->provider;
            FreeSecret(hash->hmacInner, hash->hmacInnerBytes);
            FreeSecret(hash->hmacOuter, hash->hmacOuterBytes);
            FreeSecret(hash, sizeof(*hash));
            ReleaseObject(&provider->header);
            break;
        }
        case EXAES_KIND_KEY: {
            EXAES_KEY *key = (EXAES_KEY *)object;
            EXAES_PROVIDER *provider = key->provider;
            ReleaseRsaMaterial(key->rsa);
            FreeSecret(key, sizeof(*key));
            ReleaseObject(&provider->header);
            break;
        }
        default:
            break;
    }
}

/* Read or replace a provider's user-key slot (AT_KEYEXCHANGE/AT_SIGNATURE).
   The registry lock also guards the slots: they change rarely. */
static EXAES_RSA_MATERIAL **UserKeySlot(EXAES_PROVIDER *provider, DWORD keySpec)
{
    if (keySpec == AT_KEYEXCHANGE) return &provider->exchangeKey;
    if (keySpec == AT_SIGNATURE)   return &provider->signatureKey;
    return NULL;
}

static EXAES_RSA_MATERIAL *GetUserKeyMaterial(EXAES_PROVIDER *provider, DWORD keySpec)
{
    EXAES_RSA_MATERIAL **slot = UserKeySlot(provider, keySpec), *material;
    if (slot == NULL) return NULL;
    EnterCriticalSection(&g_registryLock);
    material = ReferenceRsaMaterial(*slot);
    LeaveCriticalSection(&g_registryLock);
    return material;
}

static void SetUserKeyMaterial(EXAES_PROVIDER *provider, DWORD keySpec, EXAES_RSA_MATERIAL *material)
{
    EXAES_RSA_MATERIAL **slot = UserKeySlot(provider, keySpec), *previous;
    if (slot == NULL) return;
    ReferenceRsaMaterial(material);
    EnterCriticalSection(&g_registryLock);
    previous = *slot;
    *slot = material;
    LeaveCriticalSection(&g_registryLock);
    ReleaseRsaMaterial(previous);
}

/* A new key object owned by `provider` (takes its own provider reference). */
static EXAES_KEY *NewKey(EXAES_PROVIDER *provider, ALG_ID algorithm)
{
    EXAES_KEY *key = (EXAES_KEY *)AllocateZeroed(sizeof(EXAES_KEY));
    if (key == NULL) return NULL;
    key->header.kind = EXAES_KIND_KEY;
    key->header.references = 1;
    key->algorithm = algorithm;
    key->provider = provider;
    InterlockedIncrement(&provider->header.references);
    key->mode = CRYPT_MODE_CBC;           /* CryptoAPI default for block ciphers  */
    key->padding = PKCS5_PADDING;
    key->modeBits = 8;
    return key;
}

/* Turn `material` (16/24/32 bytes) into a ready AES session key. */
static BOOL InitializeAesKey(EXAES_KEY *key, const BYTE *material, DWORD materialBytes, BOOL exportable)
{
    if (ExCryptoAesExpandKey(&key->schedule, material, materialBytes) != ExCryptoSuccess) return FALSE;
    CopyBytes(key->material, material, materialBytes);
    key->materialBytes = materialBytes;
    key->permissions = CRYPT_ENCRYPT | CRYPT_DECRYPT | CRYPT_READ | CRYPT_WRITE | CRYPT_MAC |
                       (exportable ? CRYPT_EXPORT : 0);
    /* IV and feedback register start as zeros (the CryptoAPI default IV). */
    return TRUE;
}

/*===========================================================================
  RSA helpers: CryptoAPI blobs carry big numbers little-endian, padded to
  blockBytes; the primitives work on big-endian strings of modulusBytes.
===========================================================================*/

/* LE (blockBytes) -> BE (modulusBytes). FALSE if the value is too large. */
static BOOL LittleEndianToRsaInput(const EXAES_RSA_MATERIAL *material, const BYTE *littleEndian,
                                   BYTE *bigEndian)
{
    DWORD k = material->key.modulusBytes, i;
    for (i = k; i < material->blockBytes; i++)
        if (littleEndian[i] != 0) return FALSE;
    ExCryptoReverseBytes(bigEndian, littleEndian, k);
    return TRUE;
}

/* BE (modulusBytes) -> LE (blockBytes, zero-extended). */
static void RsaOutputToLittleEndian(const EXAES_RSA_MATERIAL *material, const BYTE *bigEndian,
                                    BYTE *littleEndian)
{
    DWORD k = material->key.modulusBytes, i;
    ExCryptoReverseBytes(littleEndian, bigEndian, k);
    for (i = k; i < material->blockBytes; i++) littleEndian[i] = 0;
}

/* Run the public or private RSA primitive on a modulusBytes BE buffer, in
   place, with a heap workspace. Returns an NTE_* code or 0. */
static DWORD RunRsa(const EXAES_RSA_MATERIAL *material, BOOL usePrivateKey, BYTE *buffer)
{
    EXCRYPTO_RSA_WORKSPACE *workspace;
    EXCRYPTO_STATUS status;
    workspace = (EXCRYPTO_RSA_WORKSPACE *)AllocateZeroed(sizeof(EXCRYPTO_RSA_WORKSPACE));
    if (workspace == NULL) return NTE_NO_MEMORY;
    status = usePrivateKey ? ExCryptoRsaPrivateOperation(&material->key, buffer, buffer, workspace)
                           : ExCryptoRsaPublicOperation(&material->key, buffer, buffer, workspace);
    FreeSecret(workspace, sizeof(EXCRYPTO_RSA_WORKSPACE));
    EXAES_TRACE(usePrivateKey ? "rsa-private" : "rsa-public", material->bitLength, status);
    switch (status) {
        case ExCryptoSuccess:         return 0;
        case ExCryptoInputOutOfRange: return NTE_BAD_DATA;
        case ExCryptoInconsistentKey: return NTE_BAD_KEY;
        default:                      return NTE_FAIL;
    }
}

/* Build RSA material from a PUBLICKEYBLOB or PRIVATEKEYBLOB body. */
static DWORD LoadRsaMaterial(const BYTE *blob, DWORD blobLength, BOOL isPrivate, BOOL exportable,
                             EXAES_RSA_MATERIAL **materialOut)
{
    EXAES_RSA_MATERIAL *material;
    EXCRYPTO_RSA_COMPONENTS components;
    EXCRYPTO_UINT32 magic, bitLength;
    DWORD modulusBytes, halfBytes, requiredBytes;
    const BYTE *body;
    BYTE exponentBytes[4];
    EXCRYPTO_STATUS status;

    if (blobLength < 20) return NTE_BAD_DATA;
    magic = ReadUint32(blob + 8);
    bitLength = ReadUint32(blob + 12);
    if (magic != (isPrivate ? RSA2_MAGIC : RSA1_MAGIC)) return NTE_BAD_DATA;
    if (bitLength == 0 || bitLength % 8 != 0 || bitLength > EXCRYPTO_RSA_MAX_MODULUS_BITS + 8)
        return NTE_BAD_DATA;
    /* Field sizes exactly as rsaenh lays them out: the modulus and private
       exponent take bitlen/8 bytes, each CRT half rounds up to (bytes+1)/2. */
    modulusBytes = bitLength / 8;
    halfBytes = (modulusBytes + 1) / 2;
    requiredBytes = 20 + modulusBytes + (isPrivate ? 5 * halfBytes + modulusBytes : 0);
    if (blobLength < requiredBytes) return NTE_BAD_DATA;

    material = (EXAES_RSA_MATERIAL *)AllocateZeroed(sizeof(EXAES_RSA_MATERIAL));
    if (material == NULL) return NTE_NO_MEMORY;
    material->references = 1;
    material->algorithm = ReadUint32(blob + 4);
    material->bitLength = bitLength;
    material->blockBytes = modulusBytes;
    material->publicExponent = ReadUint32(blob + 16);

    /* PRIVATEKEYBLOB body (all little-endian), k = bitlen/8, h = (k+1)/2:
         modulus[k] prime1[h] prime2[h] exponent1[h] exponent2[h]
         coefficient[h] privateExponent[k]                                     */
    body = blob + 20;
    WriteUint32(exponentBytes, material->publicExponent);
    ExCryptoSecureZero(&components, sizeof(components));
    components.modulus.data = body;                   components.modulus.length = modulusBytes;
    components.publicExponent.data = exponentBytes;   components.publicExponent.length = 4;
    if (isPrivate) {
        const BYTE *next = body + modulusBytes;
        components.prime1.data = next;          components.prime1.length = halfBytes;          next += halfBytes;
        components.prime2.data = next;          components.prime2.length = halfBytes;          next += halfBytes;
        components.exponent1.data = next;       components.exponent1.length = halfBytes;       next += halfBytes;
        components.exponent2.data = next;       components.exponent2.length = halfBytes;       next += halfBytes;
        components.coefficient.data = next;     components.coefficient.length = halfBytes;     next += halfBytes;
        components.privateExponent.data = next; components.privateExponent.length = modulusBytes;
    }
    status = ExCryptoRsaLoadKey(&material->key, &components, ExCryptoLittleEndian);
    if (status != ExCryptoSuccess || material->key.modulusBytes > modulusBytes) {
        EXAES_TRACE("rsa-load-failed", bitLength, status);
        FreeSecret(material, sizeof(*material));
        return (status == ExCryptoUnsupported) ? NTE_BAD_LEN : NTE_BAD_DATA;
    }
    material->hasPrivateKey = isPrivate;

    /* Keep the private body for PRIVATEKEYBLOB export, only if exportable. */
    if (isPrivate && exportable) {
        material->privateComponentBytes = requiredBytes - 20;
        material->privateComponents = (BYTE *)AllocateZeroed(material->privateComponentBytes);
        if (material->privateComponents == NULL) {
            FreeSecret(material, sizeof(*material));
            return NTE_NO_MEMORY;
        }
        CopyBytes(material->privateComponents, body, material->privateComponentBytes);
    }
    *materialOut = material;
    return 0;
}

/*===========================================================================
  AES chaining (CBC/ECB) over whole blocks, honoring the key's feedback
  register. CryptoAPI keeps that register across non-final calls and resets
  it to the IV after the final call of a message.
===========================================================================*/
static void AesTransform(EXAES_KEY *key, BYTE *data, DWORD length, BOOL encrypt)
{
    DWORD offset, i;
    for (offset = 0; offset < length; offset += EXCRYPTO_AES_BLOCK_BYTES) {
        BYTE *block = data + offset;
        if (key->mode == CRYPT_MODE_ECB) {
            if (encrypt) ExCryptoAesEncryptBlock(&key->schedule, block, block);
            else         ExCryptoAesDecryptBlock(&key->schedule, block, block);
        } else if (encrypt) {
            for (i = 0; i < EXCRYPTO_AES_BLOCK_BYTES; i++) block[i] ^= key->feedback[i];
            ExCryptoAesEncryptBlock(&key->schedule, block, block);
            CopyBytes(key->feedback, block, EXCRYPTO_AES_BLOCK_BYTES);
        } else {
            BYTE ciphertext[EXCRYPTO_AES_BLOCK_BYTES];
            CopyBytes(ciphertext, block, EXCRYPTO_AES_BLOCK_BYTES);
            ExCryptoAesDecryptBlock(&key->schedule, block, block);
            for (i = 0; i < EXCRYPTO_AES_BLOCK_BYTES; i++) block[i] ^= key->feedback[i];
            CopyBytes(key->feedback, ciphertext, EXCRYPTO_AES_BLOCK_BYTES);
        }
    }
}

static void AesResetFeedback(EXAES_KEY *key)
{
    CopyBytes(key->feedback, key->initialVector, EXCRYPTO_AES_BLOCK_BYTES);
}

/*===========================================================================
  Provider contexts.
===========================================================================*/
static BOOL NamesEqualIgnoringCase(LPCWSTR first, LPCWSTR second)
{
    for (;; first++, second++) {
        WCHAR a = *first, b = *second;
        if (a >= 'a' && a <= 'z') a = (WCHAR)(a - 32);
        if (b >= 'a' && b <= 'z') b = (WCHAR)(b - 32);
        if (a != b) return FALSE;
        if (a == 0) return TRUE;
    }
}

BOOL ExAesProvServesRequest(LPCWSTR container, LPCWSTR provider, DWORD providerType,
                            DWORD flags, DWORD nativeError)
{
    /* Only step in where Windows 2000 has nothing: "type not defined" /
       "provider not registered" -- never instead of a working native one. */
    if (nativeError != NTE_PROV_TYPE_NOT_DEF && nativeError != NTE_KEYSET_NOT_DEF &&
        nativeError != NTE_PROV_DLL_NOT_FOUND && nativeError != NTE_PROV_TYPE_ENTRY_BAD)
        return FALSE;
    if (providerType != PROV_RSA_AES) return FALSE;
    if (provider != NULL && provider[0] != 0 &&
        !NamesEqualIgnoringCase(provider, ProviderNameXpSp3) &&
        !NamesEqualIgnoringCase(provider, ProviderNameXpPrototype))
        return FALSE;
    /* Ephemeral contexts only: persistent key containers are not provided. */
    if ((flags & CRYPT_VERIFYCONTEXT) != CRYPT_VERIFYCONTEXT) return FALSE;
    if (flags & ~(CRYPT_VERIFYCONTEXT | CRYPT_SILENT | CRYPT_MACHINE_KEYSET)) return FALSE;
    if (container != NULL && container[0] != 0) return FALSE;
    return TRUE;
}

BOOL ExAesProvAcquireContext(HCRYPTPROV *providerHandle, DWORD flags)
{
    EXAES_PROVIDER *provider;
    if (providerHandle == NULL) return Fail(ERROR_INVALID_PARAMETER);
    provider = (EXAES_PROVIDER *)AllocateZeroed(sizeof(EXAES_PROVIDER));
    if (provider == NULL) return Fail(NTE_NO_MEMORY);
    provider->header.kind = EXAES_KIND_PROVIDER;
    provider->header.references = 1;
    provider->handleCount = 1;
    provider->acquireFlags = flags;
    *providerHandle = Publish(&provider->header);
    EXAES_TRACE("acquire-context", *providerHandle, flags);
    return TRUE;
}

BOOL ExAesProvReleaseContext(HCRYPTPROV providerHandle, DWORD flags)
{
    EXAES_PROVIDER *provider = AcquireProvider(providerHandle);
    if (provider == NULL) return Fail(ERROR_INVALID_HANDLE);
    if (flags != 0) { ReleaseObject(&provider->header); return Fail(NTE_BAD_FLAGS); }
    /* The handle stays valid until every CryptContextAddRef is balanced. */
    if (InterlockedDecrement(&provider->handleCount) == 0) {
        EXAES_OBJECT *withdrawn = Withdraw(providerHandle, EXAES_KIND_PROVIDER);
        ReleaseObject(withdrawn);          /* the published reference */
    }
    ReleaseObject(&provider->header);      /* this call's reference   */
    EXAES_TRACE("release-context", providerHandle, 0);
    return TRUE;
}

BOOL ExAesProvContextAddRef(HCRYPTPROV providerHandle, DWORD *reserved, DWORD flags)
{
    EXAES_PROVIDER *provider;
    if (reserved != NULL || flags != 0) return Fail(ERROR_INVALID_PARAMETER);
    provider = AcquireProvider(providerHandle);
    if (provider == NULL) return Fail(ERROR_INVALID_HANDLE);
    InterlockedIncrement(&provider->handleCount);
    ReleaseObject(&provider->header);
    return TRUE;
}

BOOL ExAesProvGenRandom(HCRYPTPROV providerHandle, DWORD length, BYTE *buffer)
{
    EXAES_PROVIDER *provider = AcquireProvider(providerHandle);
    BOOL ok;
    if (provider == NULL) return Fail(ERROR_INVALID_HANDLE);
    ok = (length == 0) || (buffer != NULL && SystemRandom(NULL, buffer, length));
    ReleaseObject(&provider->header);
    return ok ? TRUE : Fail(NTE_FAIL);
}

/* The algorithms this provider offers, for PP_ENUMALGS / PP_ENUMALGS_EX. */
typedef struct _EXAES_ALGORITHM_INFO {
    ALG_ID      algorithm;
    DWORD       defaultBits, minimumBits, maximumBits;
    const char *shortName;          /* <= 19 characters */
    const char *longName;           /* <= 39 characters */
} EXAES_ALGORITHM_INFO;

static const EXAES_ALGORITHM_INFO SupportedAlgorithms[] = {
    { CALG_AES_128,  128,  128,  128, "AES 128",  "Advanced Encryption Standard (AES)" },
    { CALG_AES_192,  192,  192,  192, "AES 192",  "Advanced Encryption Standard (AES)" },
    { CALG_AES_256,  256,  256,  256, "AES 256",  "Advanced Encryption Standard (AES)" },
    { CALG_SHA1,     160,  160,  160, "SHA-1",    "Secure Hash Algorithm (SHA-1)" },
    { CALG_SHA_256,  256,  256,  256, "SHA-256",  "Secure Hash Algorithm (SHA-256)" },
    { CALG_SHA_384,  384,  384,  384, "SHA-384",  "Secure Hash Algorithm (SHA-384)" },
    { CALG_SHA_512,  512,  512,  512, "SHA-512",  "Secure Hash Algorithm (SHA-512)" },
    { CALG_MD5,      128,  128,  128, "MD5",      "Message Digest 5 (MD5)" },
    { CALG_HMAC,       0,    0,    0, "HMAC",     "Hugo's MAC (HMAC)" },
    { CALG_RSA_SIGN, 1024, 384, 4096, "RSA_SIGN", "RSA Signature" },
    { CALG_RSA_KEYX, 1024, 384, 4096, "RSA_KEYX", "RSA Key Exchange" } };
#define SUPPORTED_ALGORITHM_COUNT (sizeof(SupportedAlgorithms) / sizeof(SupportedAlgorithms[0]))

static DWORD CopyAnsiName(BYTE *field, DWORD fieldBytes, const char *name)
{
    DWORD length = 0;
    while (name[length] != 0 && length + 1 < fieldBytes) { field[length] = (BYTE)name[length]; length++; }
    field[length] = 0;
    return length + 1;                          /* includes the terminator */
}

BOOL ExAesProvGetProvParam(HCRYPTPROV providerHandle, DWORD parameter, BYTE *data, DWORD *dataLength, DWORD flags)
{
    EXAES_PROVIDER *provider = AcquireProvider(providerHandle);
    BOOL ok;
    if (provider == NULL) return Fail(ERROR_INVALID_HANDLE);

    switch (parameter) {
        case PP_NAME:
            ok = ReturnBytes(data, dataLength, ProviderNameAnsi, sizeof(ProviderNameAnsi));
            break;
        case PP_PROVTYPE:          ok = ReturnUint32(data, dataLength, PROV_RSA_AES); break;
        case PP_VERSION:           ok = ReturnUint32(data, dataLength, EXAES_PROVIDER_VERSION); break;
        case PP_IMPTYPE:           ok = ReturnUint32(data, dataLength, CRYPT_IMPL_SOFTWARE); break;
        case PP_KEYSPEC:           ok = ReturnUint32(data, dataLength, AT_KEYEXCHANGE | AT_SIGNATURE); break;
        case PP_SIG_KEYSIZE_INC:
        case PP_KEYX_KEYSIZE_INC:  ok = ReturnUint32(data, dataLength, 8); break;
        case PP_ENUMALGS:
        case PP_ENUMALGS_EX: {
            /* PROV_ENUMALGS    = { ALG_ID; DWORD bits; DWORD nameLen; CHAR name[20]; }   32 bytes
               PROV_ENUMALGS_EX = { ALG_ID; DWORD default, min, max, protocols, nameLen;
                                    CHAR name[20]; DWORD longNameLen; CHAR longName[40]; } 88 bytes */
            BYTE record[88];
            const EXAES_ALGORITHM_INFO *info;
            DWORD recordBytes;
            if (flags & CRYPT_FIRST) provider->enumerationIndex = 0;
            if (provider->enumerationIndex >= SUPPORTED_ALGORITHM_COUNT) { ok = Fail(ERROR_NO_MORE_ITEMS_); break; }
            info = &SupportedAlgorithms[provider->enumerationIndex];
            ExCryptoSecureZero(record, sizeof(record));
            WriteUint32(record, info->algorithm);
            if (parameter == PP_ENUMALGS) {
                WriteUint32(record + 4, info->defaultBits);
                WriteUint32(record + 8, CopyAnsiName(record + 12, 20, info->shortName));
                recordBytes = 32;
            } else {
                WriteUint32(record + 4, info->defaultBits);
                WriteUint32(record + 8, info->minimumBits);
                WriteUint32(record + 12, info->maximumBits);
                WriteUint32(record + 16, 0);                       /* no SSL/TLS protocols */
                WriteUint32(record + 20, CopyAnsiName(record + 24, 20, info->shortName));
                WriteUint32(record + 44, CopyAnsiName(record + 48, 40, info->longName));
                recordBytes = 88;
            }
            ok = ReturnBytes(data, dataLength, record, recordBytes);
            if (ok && data != NULL) provider->enumerationIndex++;
            break;
        }
        default:
            ok = Fail(NTE_BAD_TYPE);
            break;
    }
    ReleaseObject(&provider->header);
    return ok;
}

/* CryptSetProvParam. The settable provider parameters (PP_KEYSET_SEC_DESCR,
   the smart-card PINs, PP_USE_HARDWARE_RNG, ...) all concern a persistent key
   container or hardware; a verification context -- the only kind this
   provider creates -- has none of them, so every parameter is refused with
   NTE_BAD_TYPE, as rsaenh refuses a parameter its context does not have. */
BOOL ExAesProvSetProvParam(HCRYPTPROV providerHandle, DWORD parameter, const BYTE *data, DWORD flags)
{
    EXAES_PROVIDER *provider = AcquireProvider(providerHandle);
    BOOL ok;
    (void)parameter; (void)data;
    if (provider == NULL) return Fail(ERROR_INVALID_HANDLE);
    ok = (flags & ~(DWORD)CRYPT_MACHINE_KEYSET) != 0 ? Fail(NTE_BAD_FLAGS) : Fail(NTE_BAD_TYPE);
    ReleaseObject(&provider->header);
    return ok;
}

/*===========================================================================
  Hashes.
===========================================================================*/
/* The hash algorithm whose digest a hash object produces: its own, or for
   HMAC the underlying one named by HP_HMAC_INFO (none before that). */
static EXCRYPTO_HASH_ALGORITHM EffectiveHashAlgorithm(const EXAES_HASH *hash)
{
    return HashAlgorithmFor(hash->algorithm == CALG_HMAC ? hash->hmacHashAlgorithm : hash->algorithm);
}

static void FinishHash(EXAES_HASH *hash)
{
    if (hash->finished) return;
    ExCryptoHashFinish(&hash->running, hash->value);
    if (hash->algorithm == CALG_HMAC) {
        /* HMAC = H((key ^ outer) || H((key ^ inner) || data)) */
        EXCRYPTO_HASH outer;
        ExCryptoHashBegin(&outer, EffectiveHashAlgorithm(hash));
        ExCryptoHashAppend(&outer, hash->hmacOuter, hash->hmacOuterBytes);
        ExCryptoHashAppend(&outer, hash->value, outer.digestBytes);
        ExCryptoHashFinish(&outer, hash->value);
    }
    hash->finished = TRUE;
}

/* An HMAC object can take data only once HP_HMAC_INFO has set it up. */
static BOOL HashAcceptsData(const EXAES_HASH *hash)
{
    return !hash->finished && (hash->algorithm != CALG_HMAC || hash->hmacHashAlgorithm != 0);
}

/* A pad string for HP_HMAC_INFO: the caller's, or `defaultByte` x 64 when the
   caller gives none; the key is XORed into its first bytes (rsaenh's rule:
   a key longer than the pad string is cut to it). Returns a heap copy. */
static BYTE *BuildHmacPad(const BYTE *callerString, DWORD callerBytes, BYTE defaultByte,
                          const BYTE *key, DWORD keyBytes, DWORD *padBytes)
{
    DWORD length = (callerBytes != 0 && callerString != NULL) ? callerBytes : 64, i;
    BYTE *pad = (BYTE *)AllocateZeroed(length);
    if (pad == NULL) return NULL;
    for (i = 0; i < length; i++) pad[i] = (callerBytes != 0 && callerString != NULL) ? callerString[i] : defaultByte;
    for (i = 0; i < keyBytes && i < length; i++) pad[i] ^= key[i];
    *padBytes = length;
    return pad;
}

BOOL ExAesProvCreateHash(HCRYPTPROV providerHandle, ALG_ID algorithm, HCRYPTKEY keyHandle, DWORD flags,
                         HCRYPTHASH *hashHandle)
{
    EXAES_PROVIDER *provider;
    EXAES_HASH *hash;
    EXCRYPTO_HASH_ALGORITHM hashAlgorithm = HashAlgorithmFor(algorithm);

    EXAES_KEY *hmacKey = NULL;

    if (hashHandle == NULL) return Fail(ERROR_INVALID_PARAMETER);
    provider = AcquireProvider(providerHandle);
    if (provider == NULL) return Fail(ERROR_INVALID_HANDLE);
    if (algorithm == CALG_HMAC) {
        /* A keyed hash: the key must be one of this provider's session keys. */
        hmacKey = AcquireKey(keyHandle);
        if (hmacKey == NULL || hmacKey->materialBytes == 0 || hmacKey->provider != provider) {
            if (hmacKey != NULL) ReleaseObject(&hmacKey->header);
            ReleaseObject(&provider->header);
            return Fail(NTE_BAD_KEY);
        }
    } else {
        if (hashAlgorithm == ExCryptoHashNone) { ReleaseObject(&provider->header); return Fail(NTE_BAD_ALGID); }
        if (keyHandle != 0)                     { ReleaseObject(&provider->header); return Fail(NTE_BAD_KEY); }
    }
    if (flags != 0) {
        if (hmacKey != NULL) ReleaseObject(&hmacKey->header);
        ReleaseObject(&provider->header);
        return Fail(NTE_BAD_FLAGS);
    }

    hash = (EXAES_HASH *)AllocateZeroed(sizeof(EXAES_HASH));
    if (hash == NULL) {
        if (hmacKey != NULL) ReleaseObject(&hmacKey->header);
        ReleaseObject(&provider->header);
        return Fail(NTE_NO_MEMORY);
    }
    hash->header.kind = EXAES_KIND_HASH;
    hash->header.references = 1;
    hash->provider = provider;                         /* keeps this call's reference */
    hash->algorithm = algorithm;
    if (hmacKey != NULL) {
        /* The running hash starts when HP_HMAC_INFO names the hash to use. */
        CopyBytes(hash->hmacKey, hmacKey->material, hmacKey->materialBytes);
        hash->hmacKeyBytes = hmacKey->materialBytes;
        ReleaseObject(&hmacKey->header);
    } else {
        ExCryptoHashBegin(&hash->running, hashAlgorithm);
    }
    *hashHandle = Publish(&hash->header);
    EXAES_TRACE("create-hash", algorithm, *hashHandle);
    return TRUE;
}

BOOL ExAesProvHashData(HCRYPTHASH hashHandle, const BYTE *data, DWORD length, DWORD flags)
{
    EXAES_HASH *hash = AcquireHash(hashHandle);
    BOOL ok = TRUE;
    if (hash == NULL) return Fail(ERROR_INVALID_HANDLE);
    if (flags & ~(DWORD)CRYPT_USERDATA)      ok = Fail(NTE_BAD_FLAGS);
    else if (!HashAcceptsData(hash))         ok = Fail(NTE_BAD_HASH_STATE);
    else if (length != 0 && data == NULL)    ok = Fail(ERROR_INVALID_PARAMETER);
    else ExCryptoHashAppend(&hash->running, data, length);
    ReleaseObject(&hash->header);
    return ok;
}

/* CryptHashSessionKey: feed a session key's material into a hash. As rsaenh
   does, the key bytes are hashed in big-endian form -- the material reversed
   -- unless the caller passes CRYPT_LITTLE_ENDIAN. Only session (symmetric)
   keys can be hashed; an RSA key is refused with NTE_BAD_KEY. The key must
   come from this provider (the dispatcher refuses a native key). */
BOOL ExAesProvHashSessionKey(HCRYPTHASH hashHandle, HCRYPTKEY keyHandle, DWORD flags)
{
    EXAES_HASH *hash = AcquireHash(hashHandle);
    EXAES_KEY *key;
    BYTE material[32];
    DWORD i, length;
    BOOL ok = TRUE;

    if (hash == NULL) return Fail(ERROR_INVALID_HANDLE);
    key = AcquireKey(keyHandle);
    if (flags & ~(DWORD)CRYPT_LITTLE_ENDIAN)        ok = Fail(NTE_BAD_FLAGS);
    else if (key == NULL || key->materialBytes == 0) ok = Fail(NTE_BAD_KEY);      /* missing, or RSA */
    else if (!HashAcceptsData(hash))                ok = Fail(NTE_BAD_HASH_STATE);
    else {
        length = key->materialBytes;
        for (i = 0; i < length; i++)
            material[i] = (flags & CRYPT_LITTLE_ENDIAN) ? key->material[i] : key->material[length - 1 - i];
        ExCryptoHashAppend(&hash->running, material, length);
        ExCryptoSecureZero(material, sizeof(material));
    }
    if (key != NULL) ReleaseObject(&key->header);
    ReleaseObject(&hash->header);
    return ok;
}

BOOL ExAesProvGetHashParam(HCRYPTHASH hashHandle, DWORD parameter, BYTE *data, DWORD *dataLength, DWORD flags)
{
    EXAES_HASH *hash = AcquireHash(hashHandle);
    BOOL ok;
    if (hash == NULL) return Fail(ERROR_INVALID_HANDLE);
    if (flags != 0) { ReleaseObject(&hash->header); return Fail(NTE_BAD_FLAGS); }
    switch (parameter) {
        case HP_ALGID:    ok = ReturnUint32(data, dataLength, hash->algorithm); break;
        case HP_HASHSIZE: ok = ReturnUint32(data, dataLength, hash->running.digestBytes); break;
        case HP_HASHVAL:
            /* Reading the value finishes the hash: further data is refused. */
            if (hash->algorithm == CALG_HMAC && hash->hmacHashAlgorithm == 0) { ok = Fail(NTE_BAD_HASH_STATE); break; }
            FinishHash(hash);
            ok = ReturnBytes(data, dataLength, hash->value, hash->running.digestBytes);
            break;
        default:          ok = Fail(NTE_BAD_TYPE); break;
    }
    ReleaseObject(&hash->header);
    return ok;
}

BOOL ExAesProvSetHashParam(HCRYPTHASH hashHandle, DWORD parameter, const BYTE *data, DWORD flags)
{
    EXAES_HASH *hash = AcquireHash(hashHandle);
    BOOL ok = TRUE;
    if (hash == NULL) return Fail(ERROR_INVALID_HANDLE);
    if (flags != 0)                ok = Fail(NTE_BAD_FLAGS);
    else if (data == NULL)         ok = Fail(ERROR_INVALID_PARAMETER);
    else if (parameter == HP_HMAC_INFO) {
        /* (Re)start an HMAC: the underlying hash and the two pad strings. */
        const EX_HMAC_INFO *info = (const EX_HMAC_INFO *)data;
        EXCRYPTO_HASH_ALGORITHM underlying = HashAlgorithmFor(info->HashAlgid);
        BYTE *inner = NULL, *outer = NULL;
        DWORD innerBytes = 0, outerBytes = 0;
        if (hash->algorithm != CALG_HMAC)          ok = Fail(NTE_BAD_TYPE);
        else if (underlying == ExCryptoHashNone)   ok = Fail(NTE_BAD_ALGID);
        else if ((inner = BuildHmacPad(info->pbInnerString, info->cbInnerString, 0x36, hash->hmacKey,
                                       hash->hmacKeyBytes, &innerBytes)) == NULL ||
                 (outer = BuildHmacPad(info->pbOuterString, info->cbOuterString, 0x5C, hash->hmacKey,
                                       hash->hmacKeyBytes, &outerBytes)) == NULL) {
            FreeSecret(inner, innerBytes);
            ok = Fail(NTE_NO_MEMORY);
        } else {
            FreeSecret(hash->hmacInner, hash->hmacInnerBytes);
            FreeSecret(hash->hmacOuter, hash->hmacOuterBytes);
            hash->hmacInner = inner;  hash->hmacInnerBytes = innerBytes;
            hash->hmacOuter = outer;  hash->hmacOuterBytes = outerBytes;
            hash->hmacHashAlgorithm = info->HashAlgid;
            hash->finished = FALSE;
            ExCryptoHashBegin(&hash->running, underlying);
            ExCryptoHashAppend(&hash->running, inner, innerBytes);
        }
    }
    else if (parameter != HP_HASHVAL) ok = Fail(NTE_BAD_TYPE);
    else if (hash->running.digestBytes == 0) ok = Fail(NTE_BAD_HASH_STATE);   /* HMAC not set up */
    else {
        /* Sign a value computed elsewhere: it replaces the running digest. */
        CopyBytes(hash->value, data, hash->running.digestBytes);
        hash->finished = TRUE;
    }
    ReleaseObject(&hash->header);
    return ok;
}

BOOL ExAesProvDuplicateHash(HCRYPTHASH hashHandle, DWORD *reserved, DWORD flags, HCRYPTHASH *newHashHandle)
{
    EXAES_HASH *source, *copy;
    if (reserved != NULL || flags != 0 || newHashHandle == NULL) return Fail(ERROR_INVALID_PARAMETER);
    source = AcquireHash(hashHandle);
    if (source == NULL) return Fail(ERROR_INVALID_HANDLE);
    copy = (EXAES_HASH *)AllocateZeroed(sizeof(EXAES_HASH));
    if (copy == NULL) { ReleaseObject(&source->header); return Fail(NTE_NO_MEMORY); }
    CopyBytes(copy, source, sizeof(EXAES_HASH));
    copy->header.nextInBucket = NULL;
    copy->header.references = 1;
    copy->hmacInner = copy->hmacOuter = NULL;          /* the pads are the copy's own */
    if (source->hmacInner != NULL) {
        copy->hmacInner = (BYTE *)AllocateZeroed(source->hmacInnerBytes);
        copy->hmacOuter = (BYTE *)AllocateZeroed(source->hmacOuterBytes);
        if (copy->hmacInner == NULL || copy->hmacOuter == NULL) {
            FreeSecret(copy->hmacInner, source->hmacInnerBytes);
            FreeSecret(copy->hmacOuter, source->hmacOuterBytes);
            FreeSecret(copy, sizeof(EXAES_HASH));
            ReleaseObject(&source->header);
            return Fail(NTE_NO_MEMORY);
        }
        CopyBytes(copy->hmacInner, source->hmacInner, source->hmacInnerBytes);
        CopyBytes(copy->hmacOuter, source->hmacOuter, source->hmacOuterBytes);
    }
    InterlockedIncrement(&copy->provider->header.references);
    *newHashHandle = Publish(&copy->header);
    ReleaseObject(&source->header);
    return TRUE;
}

BOOL ExAesProvDestroyHash(HCRYPTHASH hashHandle)
{
    EXAES_OBJECT *hash = Withdraw(hashHandle, EXAES_KIND_HASH);
    if (hash == NULL) return Fail(ERROR_INVALID_HANDLE);
    ReleaseObject(hash);
    return TRUE;
}

/*===========================================================================
  Keys: generation, import, export, parameters, destruction.
===========================================================================*/
BOOL ExAesProvGenKey(HCRYPTPROV providerHandle, ALG_ID algorithm, DWORD flags, HCRYPTKEY *keyHandle)
{
    EXAES_PROVIDER *provider;
    EXAES_KEY *key;
    BYTE material[32];
    DWORD keyBytes = AesKeyBytesFor(algorithm);
    DWORD requestedBits = flags >> 16;               /* key size in the high word */

    if (keyHandle == NULL) return Fail(ERROR_INVALID_PARAMETER);
    provider = AcquireProvider(providerHandle);
    if (provider == NULL) return Fail(ERROR_INVALID_HANDLE);
    if (keyBytes == 0) {
        /* RSA key-pair generation (AT_KEYEXCHANGE/AT_SIGNATURE) is not
           provided by this implementation; see the file header. */
        ReleaseObject(&provider->header);
        return Fail(NTE_BAD_ALGID);
    }
    if ((requestedBits != 0 && requestedBits != keyBytes * 8) ||
        (flags & 0xFFFF & ~(CRYPT_EXPORTABLE | CRYPT_USER_PROTECTED | CRYPT_CREATE_SALT |
                            CRYPT_NO_SALT | CRYPT_ARCHIVABLE))) {
        ReleaseObject(&provider->header);
        return Fail(NTE_BAD_FLAGS);
    }
    if (!SystemRandom(NULL, material, keyBytes)) { ReleaseObject(&provider->header); return Fail(NTE_FAIL); }

    key = NewKey(provider, algorithm);
    ReleaseObject(&provider->header);
    if (key == NULL) { ExCryptoSecureZero(material, sizeof(material)); return Fail(NTE_NO_MEMORY); }
    InitializeAesKey(key, material, keyBytes, (flags & CRYPT_EXPORTABLE) != 0);
    ExCryptoSecureZero(material, sizeof(material));
    *keyHandle = Publish(&key->header);
    EXAES_TRACE("gen-key", algorithm, *keyHandle);
    return TRUE;
}

/* Key material for CryptDeriveKey from a finished hash value (MSDN,
   "CryptDeriveKey", and [MS-OFFCRYPTO] 2.3.4.7, which relies on it):

     * a SHA-2 hash (SHA-256/384/512) gives the key directly: its first
       keyBytes bytes;
     * otherwise (MD5, SHA-1) -- and for AES that is the case even when the
       digest is longer than the key -- the value is stretched:
         buffer1 = 64 x 0x36, its first k bytes XORed with the k-byte value;
         buffer2 = 64 x 0x5C, likewise;
         material = Hash(buffer1) || Hash(buffer2), with the same algorithm;
       and the key is the first keyBytes bytes of that.

   `output` receives keyBytes bytes (at most 32: AES-256). */
static void DeriveKeyMaterial(const EXAES_HASH *hash, DWORD keyBytes, BYTE *output)
{
    EXCRYPTO_HASH_ALGORITHM algorithm = EffectiveHashAlgorithm(hash);
    DWORD digestBytes = hash->running.digestBytes, i;
    BYTE stretched[2 * EXCRYPTO_MAX_DIGEST_BYTES], buffer[64];
    EXCRYPTO_HASH round;

    if (algorithm == ExCryptoHashSha256 || algorithm == ExCryptoHashSha384 || algorithm == ExCryptoHashSha512) {
        CopyBytes(output, hash->value, keyBytes);           /* digest >= 32 bytes >= keyBytes */
        return;
    }
    for (i = 0; i < 64; i++) buffer[i] = (BYTE)(0x36 ^ (i < digestBytes ? hash->value[i] : 0));
    ExCryptoHashBegin(&round, algorithm);
    ExCryptoHashAppend(&round, buffer, 64);
    ExCryptoHashFinish(&round, stretched);
    for (i = 0; i < 64; i++) buffer[i] = (BYTE)(0x5C ^ (i < digestBytes ? hash->value[i] : 0));
    ExCryptoHashBegin(&round, algorithm);
    ExCryptoHashAppend(&round, buffer, 64);
    ExCryptoHashFinish(&round, stretched + digestBytes);
    CopyBytes(output, stretched, keyBytes);                 /* 2 x 16 (MD5) >= 32 >= keyBytes */
    ExCryptoSecureZero(stretched, sizeof(stretched));
    ExCryptoSecureZero(buffer, sizeof(buffer));
}

/* CryptDeriveKey: an AES session key from a hash of this provider. The
   upper word of `flags` may give the key size in bits, which for AES must be
   the algorithm's own; the lower word takes CRYPT_EXPORTABLE and the salt
   flags (AES keys have no salt, so those change nothing). CRYPT_UPDATE_KEY
   is not supported by the Microsoft software providers and is refused. The
   hash is finished by the derivation: data can no longer be added to it. */
BOOL ExAesProvDeriveKey(HCRYPTPROV providerHandle, ALG_ID algorithm, HCRYPTHASH hashHandle, DWORD flags,
                        HCRYPTKEY *keyHandle)
{
    EXAES_PROVIDER *provider;
    EXAES_HASH *hash;
    EXAES_KEY *key;
    BYTE material[32];
    DWORD keyBytes = AesKeyBytesFor(algorithm);
    DWORD requestedBits = flags >> 16;

    if (keyHandle == NULL) return Fail(ERROR_INVALID_PARAMETER);
    provider = AcquireProvider(providerHandle);
    if (provider == NULL) return Fail(ERROR_INVALID_HANDLE);
    hash = AcquireHash(hashHandle);
    if (hash == NULL || hash->provider != provider || EffectiveHashAlgorithm(hash) == ExCryptoHashNone) {
        if (hash != NULL) ReleaseObject(&hash->header);
        ReleaseObject(&provider->header);
        return Fail(NTE_BAD_HASH);
    }
    if (keyBytes == 0) {
        /* Only AES session keys are derived by this provider (the legacy
           ciphers stay with the native PROV_RSA_FULL providers). */
        ReleaseObject(&hash->header);
        ReleaseObject(&provider->header);
        return Fail(NTE_BAD_ALGID);
    }
    if ((requestedBits != 0 && requestedBits != keyBytes * 8) ||
        (flags & 0xFFFF & ~(CRYPT_EXPORTABLE | CRYPT_CREATE_SALT | CRYPT_NO_SALT | CRYPT_SERVER))) {
        ReleaseObject(&hash->header);
        ReleaseObject(&provider->header);
        return Fail(NTE_BAD_FLAGS);
    }

    FinishHash(hash);
    DeriveKeyMaterial(hash, keyBytes, material);
    ReleaseObject(&hash->header);

    key = NewKey(provider, algorithm);
    ReleaseObject(&provider->header);
    if (key == NULL) { ExCryptoSecureZero(material, sizeof(material)); return Fail(NTE_NO_MEMORY); }
    InitializeAesKey(key, material, keyBytes, (flags & CRYPT_EXPORTABLE) != 0);
    ExCryptoSecureZero(material, sizeof(material));
    *keyHandle = Publish(&key->header);
    EXAES_TRACE("derive-key", algorithm, *keyHandle);
    return TRUE;
}

/* Decrypt everything after the BLOBHEADER with a session key (encrypted
   PRIVATEKEYBLOB import, as rsaenh does it). Returns a heap copy or NULL. */
static BYTE *DecryptBlobBody(EXAES_KEY *wrapKey, const BYTE *blob, DWORD blobLength, DWORD *plainLength)
{
    BYTE *copy;
    DWORD bodyLength = blobLength - 8, pad, i;
    if (blobLength < 8 + EXCRYPTO_AES_BLOCK_BYTES || (bodyLength % EXCRYPTO_AES_BLOCK_BYTES) != 0) return NULL;
    copy = (BYTE *)AllocateZeroed(blobLength);
    if (copy == NULL) return NULL;
    CopyBytes(copy, blob, blobLength);
    AesTransform(wrapKey, copy + 8, bodyLength, FALSE);
    AesResetFeedback(wrapKey);
    pad = copy[blobLength - 1];
    if (pad == 0 || pad > EXCRYPTO_AES_BLOCK_BYTES || pad > bodyLength) { FreeSecret(copy, blobLength); return NULL; }
    for (i = 1; i <= pad; i++)
        if (copy[blobLength - i] != pad) { FreeSecret(copy, blobLength); return NULL; }
    *plainLength = blobLength - pad;
    return copy;
}

BOOL ExAesProvImportKey(HCRYPTPROV providerHandle, const BYTE *blob, DWORD blobLength, HCRYPTKEY unwrapKeyHandle,
                        DWORD flags, HCRYPTKEY *keyHandle)
{
    EXAES_PROVIDER *provider;
    EXAES_KEY *unwrapKey = NULL, *key = NULL;
    BYTE blobType;
    ALG_ID algorithm;
    BOOL exportable = (flags & CRYPT_EXPORTABLE) != 0;
    DWORD error = 0;

    if (blob == NULL || keyHandle == NULL) return Fail(ERROR_INVALID_PARAMETER);
    if (flags & ~(CRYPT_EXPORTABLE | CRYPT_USER_PROTECTED | CRYPT_NO_SALT | CRYPT_OAEP))
        return Fail(NTE_BAD_FLAGS);
    if (blobLength < 8) return Fail(NTE_BAD_DATA);
    provider = AcquireProvider(providerHandle);
    if (provider == NULL) return Fail(ERROR_INVALID_HANDLE);
    if (unwrapKeyHandle != 0) {
        unwrapKey = AcquireKey(unwrapKeyHandle);
        if (unwrapKey == NULL) { ReleaseObject(&provider->header); return Fail(NTE_BAD_KEY); }
    }

    /* BLOBHEADER: bType, bVersion, reserved WORD, aiKeyAlg. */
    blobType = blob[0];
    algorithm = ReadUint32(blob + 4);
    EXAES_TRACE("import-key", blobType | ((ULONG)blob[1] << 8), algorithm);
    if (blob[1] != CUR_BLOB_VERSION) { error = NTE_BAD_VER; goto done; }

    switch (blobType) {
    case PUBLICKEYBLOB:
    case PRIVATEKEYBLOB: {
        EXAES_RSA_MATERIAL *material = NULL;
        const BYTE *body = blob;
        BYTE *decrypted = NULL;
        DWORD bodyLength = blobLength;
        if (!IsRsaAlgorithm(algorithm)) { error = NTE_BAD_ALGID; break; }
        if (unwrapKey != NULL) {
            /* Only a private key may arrive encrypted, and only under an AES key. */
            if (blobType != PRIVATEKEYBLOB || unwrapKey->rsa != NULL) { error = NTE_BAD_KEY; break; }
            decrypted = DecryptBlobBody(unwrapKey, blob, blobLength, &bodyLength);
            if (decrypted == NULL) { error = NTE_BAD_DATA; break; }
            body = decrypted;
        }
        error = LoadRsaMaterial(body, bodyLength, blobType == PRIVATEKEYBLOB, exportable, &material);
        FreeSecret(decrypted, blobLength);
        if (error != 0) break;
        key = NewKey(provider, algorithm);
        if (key == NULL) { ReleaseRsaMaterial(material); error = NTE_NO_MEMORY; break; }
        key->rsa = material;
        key->permissions = CRYPT_ENCRYPT | CRYPT_DECRYPT | CRYPT_READ | CRYPT_WRITE | CRYPT_MAC |
                           ((blobType == PUBLICKEYBLOB || exportable) ? CRYPT_EXPORT : 0);
        /* An imported key pair becomes the context's user key for its spec. */
        if (blobType == PRIVATEKEYBLOB)
            SetUserKeyMaterial(provider, algorithm == CALG_RSA_SIGN ? AT_SIGNATURE : AT_KEYEXCHANGE, material);
        break;
    }

    case SIMPLEBLOB: {
        /* BLOBHEADER | ALG_ID of the wrapping key | session key encrypted with
           that RSA key, little-endian, blockBytes long. */
        DWORD keyBytes = AesKeyBytesFor(algorithm);
        EXCRYPTO_UINT32 messageOffset, messageBytes;
        EXAES_RSA_MATERIAL *rsa;
        BYTE *buffer;
        EXCRYPTO_STATUS status;
        if (keyBytes == 0) { error = NTE_BAD_ALGID; break; }
        if (unwrapKey == NULL || unwrapKey->rsa == NULL || !unwrapKey->rsa->hasPrivateKey) { error = NTE_BAD_KEY; break; }
        rsa = unwrapKey->rsa;
        if (blobLength < 12 || ReadUint32(blob + 8) != rsa->algorithm) { error = NTE_BAD_ALGID; break; }
        if (blobLength - 12 != rsa->blockBytes) { error = NTE_BAD_DATA; break; }
        buffer = (BYTE *)AllocateZeroed(rsa->key.modulusBytes);
        if (buffer == NULL) { error = NTE_NO_MEMORY; break; }
        if (!LittleEndianToRsaInput(rsa, blob + 12, buffer)) { FreeSecret(buffer, rsa->key.modulusBytes); error = NTE_BAD_DATA; break; }
        error = RunRsa(rsa, TRUE, buffer);
        if (error == 0) {
            status = (flags & CRYPT_OAEP)
                ? ExCryptoOaepDecode(ExCryptoHashSha1, NULL, 0, buffer, rsa->key.modulusBytes, &messageOffset, &messageBytes)
                : ExCryptoPkcs1EncryptionDecode(buffer, rsa->key.modulusBytes, &messageOffset, &messageBytes);
            EXAES_TRACE("unwrap-session-key", status, messageBytes);
            if (status != ExCryptoSuccess || messageBytes != keyBytes) error = NTE_BAD_DATA;
        }
        if (error == 0) {
            key = NewKey(provider, algorithm);
            if (key == NULL) error = NTE_NO_MEMORY;
            else InitializeAesKey(key, buffer + messageOffset, keyBytes, exportable);
        }
        FreeSecret(buffer, rsa->key.modulusBytes);
        break;
    }

    case PLAINTEXTKEYBLOB: {
        /* BLOBHEADER | DWORD key size | key bytes. */
        DWORD keyBytes = AesKeyBytesFor(algorithm);
        if (keyBytes == 0) { error = NTE_BAD_ALGID; break; }
        if (unwrapKey != NULL) { error = NTE_BAD_KEY; break; }
        if (blobLength < 12 || ReadUint32(blob + 8) != keyBytes || blobLength < 12 + keyBytes) { error = NTE_BAD_DATA; break; }
        key = NewKey(provider, algorithm);
        if (key == NULL) { error = NTE_NO_MEMORY; break; }
        InitializeAesKey(key, blob + 12, keyBytes, exportable);
        break;
    }

    default:
        error = NTE_BAD_TYPE;
        break;
    }

done:
    if (unwrapKey != NULL) ReleaseObject(&unwrapKey->header);
    ReleaseObject(&provider->header);
    if (error != 0) {
        if (key != NULL) ReleaseObject(&key->header);    /* never published: frees it */
        EXAES_TRACE("import-key-failed", blobType, error);
        return Fail(error);
    }
    *keyHandle = Publish(&key->header);
    EXAES_TRACE("import-key-ok", algorithm, *keyHandle);
    return TRUE;
}

/* Fill in an RSA PUBLICKEYBLOB for `material` (output size 20 + blockBytes). */
static void BuildPublicKeyBlob(const EXAES_RSA_MATERIAL *material, BYTE *blob)
{
    BYTE *modulus = blob + 20;
    blob[0] = PUBLICKEYBLOB; blob[1] = CUR_BLOB_VERSION; blob[2] = 0; blob[3] = 0;
    WriteUint32(blob + 4, material->algorithm);
    WriteUint32(blob + 8, RSA1_MAGIC);
    WriteUint32(blob + 12, material->bitLength);
    WriteUint32(blob + 16, material->publicExponent);
    {
        BYTE bigEndian[EXCRYPTO_RSA_MAX_MODULUS_BITS / 8];
        ExCryptoRsaGetModulus(&material->key, bigEndian);
        RsaOutputToLittleEndian(material, bigEndian, modulus);
    }
}

BOOL ExAesProvExportKey(HCRYPTKEY keyHandle, HCRYPTKEY wrapKeyHandle, DWORD blobType, DWORD flags,
                        BYTE *blob, DWORD *blobLength)
{
    EXAES_KEY *key, *wrapKey = NULL;
    DWORD required = 0, error = 0;

    if (blobLength == NULL) return Fail(ERROR_INVALID_PARAMETER);
    if (flags & ~CRYPT_OAEP) return Fail(NTE_BAD_FLAGS);
    key = AcquireKey(keyHandle);
    if (key == NULL) return Fail(ERROR_INVALID_HANDLE);
    if (wrapKeyHandle != 0) {
        wrapKey = AcquireKey(wrapKeyHandle);
        if (wrapKey == NULL) { ReleaseObject(&key->header); return Fail(NTE_BAD_KEY); }
    }

    switch (blobType) {
    case PUBLICKEYBLOB:
        if (key->rsa == NULL || wrapKey != NULL) { error = NTE_BAD_KEY; break; }
        required = 20 + key->rsa->blockBytes;
        if (blob == NULL) break;
        if (*blobLength < required) { error = ERROR_MORE_DATA_; break; }
        BuildPublicKeyBlob(key->rsa, blob);
        break;

    case PRIVATEKEYBLOB:
        if (key->rsa == NULL || !key->rsa->hasPrivateKey || wrapKey != NULL) { error = NTE_BAD_KEY; break; }
        if (!(key->permissions & CRYPT_EXPORT) || key->rsa->privateComponents == NULL) { error = NTE_BAD_KEY_STATE; break; }
        required = 20 + key->rsa->privateComponentBytes;
        if (blob == NULL) break;
        if (*blobLength < required) { error = ERROR_MORE_DATA_; break; }
        BuildPublicKeyBlob(key->rsa, blob);                 /* header + RSAPUBKEY ... */
        blob[0] = PRIVATEKEYBLOB;
        WriteUint32(blob + 8, RSA2_MAGIC);
        CopyBytes(blob + 20, key->rsa->privateComponents, key->rsa->privateComponentBytes);
        break;

    case PLAINTEXTKEYBLOB:
        if (key->rsa != NULL || wrapKey != NULL) { error = NTE_BAD_KEY; break; }
        if (!(key->permissions & CRYPT_EXPORT)) { error = NTE_BAD_KEY_STATE; break; }
        required = 12 + key->materialBytes;
        if (blob == NULL) break;
        if (*blobLength < required) { error = ERROR_MORE_DATA_; break; }
        blob[0] = PLAINTEXTKEYBLOB; blob[1] = CUR_BLOB_VERSION; blob[2] = 0; blob[3] = 0;
        WriteUint32(blob + 4, key->algorithm);
        WriteUint32(blob + 8, key->materialBytes);
        CopyBytes(blob + 12, key->material, key->materialBytes);
        break;

    case SIMPLEBLOB: {
        /* The session key, RSA-encrypted (PKCS#1 v1.5 or OAEP) with the wrap key. */
        EXAES_RSA_MATERIAL *rsa;
        BYTE *buffer;
        EXCRYPTO_STATUS status;
        if (key->rsa != NULL || wrapKey == NULL || wrapKey->rsa == NULL) { error = NTE_BAD_KEY; break; }
        if (!(key->permissions & CRYPT_EXPORT)) { error = NTE_BAD_KEY_STATE; break; }
        rsa = wrapKey->rsa;
        required = 12 + rsa->blockBytes;
        if (blob == NULL) break;
        if (*blobLength < required) { error = ERROR_MORE_DATA_; break; }
        buffer = (BYTE *)AllocateZeroed(rsa->key.modulusBytes);
        if (buffer == NULL) { error = NTE_NO_MEMORY; break; }
        status = (flags & CRYPT_OAEP)
            ? ExCryptoOaepEncode(ExCryptoHashSha1, NULL, 0, key->material, key->materialBytes,
                                 buffer, rsa->key.modulusBytes, SystemRandom, NULL)
            : ExCryptoPkcs1EncryptionEncode(key->material, key->materialBytes,
                                            buffer, rsa->key.modulusBytes, SystemRandom, NULL);
        if (status == ExCryptoMessageTooLong)      error = NTE_BAD_KEY;
        else if (status != ExCryptoSuccess)        error = NTE_FAIL;
        else                                        error = RunRsa(rsa, FALSE, buffer);
        if (error == 0) {
            blob[0] = SIMPLEBLOB; blob[1] = CUR_BLOB_VERSION; blob[2] = 0; blob[3] = 0;
            WriteUint32(blob + 4, key->algorithm);
            WriteUint32(blob + 8, rsa->algorithm);
            RsaOutputToLittleEndian(rsa, buffer, blob + 12);
        }
        FreeSecret(buffer, rsa->key.modulusBytes);
        break;
    }

    default:
        error = NTE_BAD_TYPE;
        break;
    }

    if (wrapKey != NULL) ReleaseObject(&wrapKey->header);
    ReleaseObject(&key->header);
    EXAES_TRACE("export-key", blobType, error);
    if (error == ERROR_MORE_DATA_) { *blobLength = required; return Fail(ERROR_MORE_DATA_); }
    if (error != 0) return Fail(error);
    *blobLength = required;
    return TRUE;
}

BOOL ExAesProvDuplicateKey(HCRYPTKEY keyHandle, DWORD *reserved, DWORD flags, HCRYPTKEY *newKeyHandle)
{
    EXAES_KEY *source, *copy;
    if (reserved != NULL || flags != 0 || newKeyHandle == NULL) return Fail(ERROR_INVALID_PARAMETER);
    source = AcquireKey(keyHandle);
    if (source == NULL) return Fail(ERROR_INVALID_HANDLE);
    copy = (EXAES_KEY *)AllocateZeroed(sizeof(EXAES_KEY));
    if (copy == NULL) { ReleaseObject(&source->header); return Fail(NTE_NO_MEMORY); }
    CopyBytes(copy, source, sizeof(EXAES_KEY));
    copy->header.nextInBucket = NULL;
    copy->header.references = 1;
    InterlockedIncrement(&copy->provider->header.references);
    ReferenceRsaMaterial(copy->rsa);
    *newKeyHandle = Publish(&copy->header);
    ReleaseObject(&source->header);
    return TRUE;
}

BOOL ExAesProvGetKeyParam(HCRYPTKEY keyHandle, DWORD parameter, BYTE *data, DWORD *dataLength, DWORD flags)
{
    EXAES_KEY *key = AcquireKey(keyHandle);
    BOOL isAes, ok;
    if (key == NULL) return Fail(ERROR_INVALID_HANDLE);
    if (flags != 0) { ReleaseObject(&key->header); return Fail(NTE_BAD_FLAGS); }
    isAes = (key->rsa == NULL);
    switch (parameter) {
        case KP_ALGID:       ok = ReturnUint32(data, dataLength, key->algorithm); break;
        case KP_PERMISSIONS: ok = ReturnUint32(data, dataLength, key->permissions); break;
        case KP_KEYLEN:      ok = ReturnUint32(data, dataLength, isAes ? key->materialBytes * 8 : key->rsa->bitLength); break;
        case KP_BLOCKLEN:    ok = ReturnUint32(data, dataLength, isAes ? EXCRYPTO_AES_BLOCK_BYTES * 8 : key->rsa->bitLength); break;
        case KP_IV:          ok = isAes ? ReturnBytes(data, dataLength, key->initialVector, EXCRYPTO_AES_BLOCK_BYTES) : Fail(NTE_BAD_TYPE); break;
        case KP_MODE:        ok = isAes ? ReturnUint32(data, dataLength, key->mode) : Fail(NTE_BAD_TYPE); break;
        case KP_PADDING:     ok = isAes ? ReturnUint32(data, dataLength, key->padding) : Fail(NTE_BAD_TYPE); break;
        case KP_MODE_BITS:   ok = isAes ? ReturnUint32(data, dataLength, key->modeBits) : Fail(NTE_BAD_TYPE); break;
        default:             ok = Fail(NTE_BAD_TYPE); break;
    }
    ReleaseObject(&key->header);
    return ok;
}

BOOL ExAesProvSetKeyParam(HCRYPTKEY keyHandle, DWORD parameter, const BYTE *data, DWORD flags)
{
    EXAES_KEY *key = AcquireKey(keyHandle);
    BOOL ok = TRUE;
    if (key == NULL) return Fail(ERROR_INVALID_HANDLE);
    if (data == NULL)            { ReleaseObject(&key->header); return Fail(ERROR_INVALID_PARAMETER); }
    if (flags != 0)              { ReleaseObject(&key->header); return Fail(NTE_BAD_FLAGS); }
    if (key->rsa != NULL && parameter != KP_PERMISSIONS) { ReleaseObject(&key->header); return Fail(NTE_BAD_TYPE); }
    switch (parameter) {
        case KP_IV:
            CopyBytes(key->initialVector, data, EXCRYPTO_AES_BLOCK_BYTES);
            AesResetFeedback(key);
            break;
        case KP_MODE: {
            EXCRYPTO_UINT32 mode = ReadUint32(data);
            if (mode == CRYPT_MODE_CBC || mode == CRYPT_MODE_ECB) { key->mode = mode; AesResetFeedback(key); }
            else ok = Fail(NTE_BAD_DATA);
            break;
        }
        case KP_PADDING:
            if (ReadUint32(data) != PKCS5_PADDING) ok = Fail(NTE_BAD_DATA);
            break;
        case KP_MODE_BITS:
            key->modeBits = ReadUint32(data);
            break;
        case KP_PERMISSIONS: {
            /* Permissions can be withdrawn, never added. */
            EXCRYPTO_UINT32 requested = ReadUint32(data);
            if (requested & ~key->permissions) ok = Fail(NTE_BAD_FLAGS);
            else key->permissions = requested;
            break;
        }
        default:
            ok = Fail(NTE_BAD_TYPE);
            break;
    }
    ReleaseObject(&key->header);
    return ok;
}

BOOL ExAesProvGetUserKey(HCRYPTPROV providerHandle, DWORD keySpec, HCRYPTKEY *keyHandle)
{
    EXAES_PROVIDER *provider;
    EXAES_RSA_MATERIAL *material;
    EXAES_KEY *key;
    if (keyHandle == NULL) return Fail(ERROR_INVALID_PARAMETER);
    provider = AcquireProvider(providerHandle);
    if (provider == NULL) return Fail(ERROR_INVALID_HANDLE);
    material = GetUserKeyMaterial(provider, keySpec);
    if (material == NULL) { ReleaseObject(&provider->header); return Fail(NTE_NO_KEY); }
    key = NewKey(provider, material->algorithm);
    ReleaseObject(&provider->header);
    if (key == NULL) { ReleaseRsaMaterial(material); return Fail(NTE_NO_MEMORY); }
    key->rsa = material;
    key->permissions = CRYPT_ENCRYPT | CRYPT_DECRYPT | CRYPT_READ | CRYPT_WRITE | CRYPT_MAC |
                       (material->privateComponents != NULL ? CRYPT_EXPORT : 0);
    *keyHandle = Publish(&key->header);
    return TRUE;
}

BOOL ExAesProvDestroyKey(HCRYPTKEY keyHandle)
{
    EXAES_OBJECT *key = Withdraw(keyHandle, EXAES_KIND_KEY);
    if (key == NULL) return Fail(ERROR_INVALID_HANDLE);
    ReleaseObject(key);
    return TRUE;
}

/*===========================================================================
  Encryption and decryption.
===========================================================================*/
BOOL ExAesProvEncrypt(HCRYPTKEY keyHandle, HCRYPTHASH hashHandle, BOOL final, DWORD flags,
                      BYTE *data, DWORD *dataLength, DWORD bufferLength)
{
    EXAES_KEY *key;
    EXAES_HASH *hash = NULL;
    DWORD error = 0, plainLength, required = 0;

    if (dataLength == NULL) return Fail(ERROR_INVALID_PARAMETER);
    key = AcquireKey(keyHandle);
    if (key == NULL) return Fail(ERROR_INVALID_HANDLE);
    if (hashHandle != 0 && (hash = AcquireHash(hashHandle)) == NULL) { ReleaseObject(&key->header); return Fail(NTE_BAD_HASH); }
    plainLength = *dataLength;

    if (key->rsa == NULL) {
        /* AES. Non-final pieces must be whole blocks; the final piece gets
           PKCS#5 padding (always at least one byte, so a full extra block
           when the data is already block-aligned). */
        if (flags != 0) error = NTE_BAD_FLAGS;
        else if (!(key->permissions & CRYPT_ENCRYPT)) error = NTE_PERM;
        else if (!final && (plainLength % EXCRYPTO_AES_BLOCK_BYTES) != 0) error = NTE_BAD_DATA;
        else {
            required = final ? (plainLength / EXCRYPTO_AES_BLOCK_BYTES + 1) * EXCRYPTO_AES_BLOCK_BYTES : plainLength;
            if (data == NULL) { /* size query */ }
            else if (bufferLength < required) error = ERROR_MORE_DATA_;
            else if (hash != NULL && hash->finished) error = NTE_BAD_HASH_STATE;
            else {
                DWORD i;
                if (hash != NULL) ExCryptoHashAppend(&hash->running, data, plainLength);
                for (i = plainLength; i < required; i++) data[i] = (BYTE)(required - plainLength);
                AesTransform(key, data, required, TRUE);
                if (final) AesResetFeedback(key);
            }
        }
    } else {
        /* RSA encryption with the public key: one block, PKCS#1 v1.5 or OAEP. */
        EXAES_RSA_MATERIAL *rsa = key->rsa;
        DWORD k = rsa->key.modulusBytes;
        DWORD capacity = (flags & CRYPT_OAEP) ? (k >= 42 ? k - 42 : 0) : (k >= 11 ? k - 11 : 0);
        required = rsa->blockBytes;
        if (flags & ~CRYPT_OAEP) error = NTE_BAD_FLAGS;
        else if (!final) error = NTE_BAD_DATA;
        else if (plainLength > capacity) error = NTE_BAD_LEN;
        else if (hash != NULL && hash->finished) error = NTE_BAD_HASH_STATE;
        else if (data == NULL) { /* size query */ }
        else if (bufferLength < required) error = ERROR_MORE_DATA_;
        else {
            BYTE *buffer = (BYTE *)AllocateZeroed(k);
            EXCRYPTO_STATUS status;
            if (buffer == NULL) error = NTE_NO_MEMORY;
            else {
                if (hash != NULL) ExCryptoHashAppend(&hash->running, data, plainLength);
                status = (flags & CRYPT_OAEP)
                    ? ExCryptoOaepEncode(ExCryptoHashSha1, NULL, 0, data, plainLength, buffer, k, SystemRandom, NULL)
                    : ExCryptoPkcs1EncryptionEncode(data, plainLength, buffer, k, SystemRandom, NULL);
                error = (status == ExCryptoSuccess) ? RunRsa(rsa, FALSE, buffer) : NTE_FAIL;
                if (error == 0) RsaOutputToLittleEndian(rsa, buffer, data);
                FreeSecret(buffer, k);
            }
        }
    }

    if (hash != NULL) ReleaseObject(&hash->header);
    ReleaseObject(&key->header);
    EXAES_TRACE("encrypt", plainLength, (data == NULL) ? 0xffffffffUL : error);
    if (error == ERROR_MORE_DATA_) { *dataLength = required; return Fail(ERROR_MORE_DATA_); }
    if (error != 0) return Fail(error);
    *dataLength = required;
    return TRUE;
}

BOOL ExAesProvDecrypt(HCRYPTKEY keyHandle, HCRYPTHASH hashHandle, BOOL final, DWORD flags,
                      BYTE *data, DWORD *dataLength)
{
    EXAES_KEY *key;
    EXAES_HASH *hash = NULL;
    DWORD error = 0, length, resultLength = 0;

    if (dataLength == NULL) return Fail(ERROR_INVALID_PARAMETER);
    key = AcquireKey(keyHandle);
    if (key == NULL) return Fail(ERROR_INVALID_HANDLE);
    if (hashHandle != 0 && (hash = AcquireHash(hashHandle)) == NULL) { ReleaseObject(&key->header); return Fail(NTE_BAD_HASH); }
    length = *dataLength;

    if (key->rsa == NULL) {
        if (flags != 0) error = NTE_BAD_FLAGS;
        else if (!(key->permissions & CRYPT_DECRYPT)) error = NTE_PERM;
        else if ((length % EXCRYPTO_AES_BLOCK_BYTES) != 0 || (final && length == 0) || (length != 0 && data == NULL))
            error = NTE_BAD_DATA;
        else if (hash != NULL && hash->finished) error = NTE_BAD_HASH_STATE;
        else {
            AesTransform(key, data, length, FALSE);
            resultLength = length;
            if (final) {
                /* Strip and verify the PKCS#5 padding. */
                DWORD pad = data[length - 1], i;
                if (pad == 0 || pad > EXCRYPTO_AES_BLOCK_BYTES || pad > length) error = NTE_BAD_DATA;
                for (i = 1; error == 0 && i <= pad; i++)
                    if (data[length - i] != pad) error = NTE_BAD_DATA;
                AesResetFeedback(key);
                if (error == 0) resultLength = length - pad;
            }
            if (error == 0 && hash != NULL) ExCryptoHashAppend(&hash->running, data, resultLength);
        }
    } else {
        /* RSA decryption with the private key. */
        EXAES_RSA_MATERIAL *rsa = key->rsa;
        DWORD k = rsa->key.modulusBytes;
        if (flags & ~CRYPT_OAEP) error = NTE_BAD_FLAGS;
        else if (!rsa->hasPrivateKey) error = NTE_BAD_KEY;
        else if (!final || data == NULL) error = NTE_BAD_DATA;
        else if (length != rsa->blockBytes) error = NTE_BAD_LEN;
        else {
            BYTE *buffer = (BYTE *)AllocateZeroed(k);
            if (buffer == NULL) error = NTE_NO_MEMORY;
            else if (!LittleEndianToRsaInput(rsa, data, buffer)) error = NTE_BAD_DATA;
            else if ((error = RunRsa(rsa, TRUE, buffer)) == 0) {
                EXCRYPTO_UINT32 messageOffset, messageBytes;
                EXCRYPTO_STATUS status = (flags & CRYPT_OAEP)
                    ? ExCryptoOaepDecode(ExCryptoHashSha1, NULL, 0, buffer, k, &messageOffset, &messageBytes)
                    : ExCryptoPkcs1EncryptionDecode(buffer, k, &messageOffset, &messageBytes);
                if (status != ExCryptoSuccess) error = NTE_BAD_DATA;
                else {
                    CopyBytes(data, buffer + messageOffset, messageBytes);
                    resultLength = messageBytes;
                    if (hash != NULL) ExCryptoHashAppend(&hash->running, data, resultLength);
                }
            }
            FreeSecret(buffer, k);
        }
    }

    if (hash != NULL) ReleaseObject(&hash->header);
    ReleaseObject(&key->header);
    EXAES_TRACE("decrypt", length, error);
    if (error != 0) return Fail(error);
    *dataLength = resultLength;
    return TRUE;
}

/*===========================================================================
  Signatures (PKCS#1 v1.5; CryptoAPI signatures are little-endian).
===========================================================================*/

/* Append a description string to the hash, as rsaenh does (UTF-16, no NUL). */
static void HashDescription(EXAES_HASH *hash, LPCWSTR description)
{
    DWORD characters = 0, i;
    if (description == NULL) return;
    while (description[characters] != 0) characters++;
    for (i = 0; i < characters; i++) {
        BYTE pair[2];
        pair[0] = (BYTE)description[i];
        pair[1] = (BYTE)(description[i] >> 8);
        ExCryptoHashAppend(&hash->running, pair, 2);
    }
}

/* Build the expected EMSA-PKCS1-v1_5 block for the hash's (finished) value. */
static DWORD EncodeHashForSignature(EXAES_HASH *hash, DWORD flags, BYTE *encoded, DWORD encodedBytes)
{
    EXCRYPTO_HASH_ALGORITHM algorithm = (flags & CRYPT_NOHASHOID) ? ExCryptoHashNone
                                                                  : HashAlgorithmFor(hash->algorithm);
    EXCRYPTO_STATUS status = ExCryptoPkcs1SignatureEncode(algorithm, hash->value, hash->running.digestBytes,
                                                          encoded, encodedBytes);
    if (status == ExCryptoSuccess) return 0;
    return (status == ExCryptoMessageTooLong) ? NTE_BAD_KEY : NTE_BAD_HASH;
}

BOOL ExAesProvSignHash(HCRYPTHASH hashHandle, DWORD keySpec, LPCWSTR description, DWORD flags,
                       BYTE *signature, DWORD *signatureLength)
{
    EXAES_HASH *hash;
    EXAES_RSA_MATERIAL *material;
    DWORD error = 0, required;

    if (signatureLength == NULL) return Fail(ERROR_INVALID_PARAMETER);
    if (flags & ~CRYPT_NOHASHOID) return Fail(NTE_BAD_FLAGS);
    hash = AcquireHash(hashHandle);
    if (hash == NULL) return Fail(ERROR_INVALID_HANDLE);
    if (hash->algorithm == CALG_HMAC) { ReleaseObject(&hash->header); return Fail(NTE_BAD_ALGID); }  /* no signature OID */
    material = GetUserKeyMaterial(hash->provider, keySpec);
    if (material == NULL || !material->hasPrivateKey) {
        ReleaseRsaMaterial(material);
        ReleaseObject(&hash->header);
        return Fail(NTE_NO_KEY);
    }
    required = material->blockBytes;

    if (signature == NULL) {
        /* size query: the hash is left untouched */
    } else if (*signatureLength < required) {
        error = ERROR_MORE_DATA_;
    } else {
        DWORD k = material->key.modulusBytes;
        BYTE *buffer = (BYTE *)AllocateZeroed(k);
        if (buffer == NULL) error = NTE_NO_MEMORY;
        else {
            if (!hash->finished) HashDescription(hash, description);
            FinishHash(hash);
            error = EncodeHashForSignature(hash, flags, buffer, k);
            if (error == 0) error = RunRsa(material, TRUE, buffer);
            if (error == 0) RsaOutputToLittleEndian(material, buffer, signature);
            FreeSecret(buffer, k);
        }
    }

    EXAES_TRACE("sign-hash", hash->algorithm, error);
    ReleaseRsaMaterial(material);
    ReleaseObject(&hash->header);
    if (error == ERROR_MORE_DATA_) { *signatureLength = required; return Fail(ERROR_MORE_DATA_); }
    if (error != 0) return Fail(error);
    *signatureLength = required;
    return TRUE;
}

BOOL ExAesProvVerifySignature(HCRYPTHASH hashHandle, const BYTE *signature, DWORD signatureLength,
                              HCRYPTKEY publicKeyHandle, LPCWSTR description, DWORD flags)
{
    EXAES_HASH *hash;
    EXAES_KEY *key;
    DWORD error = 0;

    if (signature == NULL) return Fail(ERROR_INVALID_PARAMETER);
    if (flags & ~CRYPT_NOHASHOID) return Fail(NTE_BAD_FLAGS);
    hash = AcquireHash(hashHandle);
    if (hash == NULL) return Fail(ERROR_INVALID_HANDLE);
    if (hash->algorithm == CALG_HMAC) { ReleaseObject(&hash->header); return Fail(NTE_BAD_ALGID); }  /* no signature OID */
    key = AcquireKey(publicKeyHandle);
    if (key == NULL) { ReleaseObject(&hash->header); return Fail(NTE_BAD_KEY); }

    if (key->rsa == NULL) error = NTE_BAD_KEY;
    else if (signatureLength != key->rsa->blockBytes) error = NTE_BAD_SIGNATURE;
    else {
        EXAES_RSA_MATERIAL *rsa = key->rsa;
        DWORD k = rsa->key.modulusBytes;
        BYTE *recovered = (BYTE *)AllocateZeroed(2 * k);
        if (recovered == NULL) error = NTE_NO_MEMORY;
        else {
            BYTE *expected = recovered + k;
            if (!hash->finished) HashDescription(hash, description);
            FinishHash(hash);
            if (!LittleEndianToRsaInput(rsa, signature, recovered)) error = NTE_BAD_SIGNATURE;
            else if (RunRsa(rsa, FALSE, recovered) != 0) error = NTE_BAD_SIGNATURE;
            else if (EncodeHashForSignature(hash, flags, expected, k) != 0) error = NTE_BAD_SIGNATURE;
            else if (ExCryptoConstantTimeCompare(recovered, expected, k) != 0) error = NTE_BAD_SIGNATURE;
            FreeSecret(recovered, 2 * k);
        }
    }

    EXAES_TRACE("verify-signature", hash->algorithm, error);
    ReleaseObject(&key->header);
    ReleaseObject(&hash->header);
    return (error == 0) ? TRUE : Fail(error);
}

/*===========================================================================
  Diagnostic trace (compiled only with -DEXADVAPI_CRYPTO_TRACE): one line per
  provider event on COM1, "EXAES[pid] event a=0x... b=0x...", which the test
  harness's serial log captures even from a service account.
===========================================================================*/
#ifdef EXADVAPI_CRYPTO_TRACE
__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, PVOID);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) DWORD  WINAPI GetCurrentProcessId(void);

static int AppendHex(char *line, int position, ULONG value)
{
    static const char digits[] = "0123456789abcdef";
    int shift;
    line[position++] = '0'; line[position++] = 'x';
    for (shift = 28; shift >= 0; shift -= 4) line[position++] = digits[(value >> shift) & 15];
    return position;
}

/* A serial port admits one open handle at a time; another component (or a
   batch file's "echo ... >COM1") may hold it for a moment, so retry briefly
   instead of losing the line. */
static void WriteTraceLine(const char *line, DWORD length)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < 25; attempt++) {
        HANDLE port = CreateFileW(serialPort, 0x40000000UL /*GENERIC_WRITE*/, 0, NULL, 3 /*OPEN_EXISTING*/, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) {
            WriteFile(port, line, length, &written, NULL);
            CloseHandle(port);
            return;
        }
        Sleep(4);
    }
}

static int AppendText(char *line, int position, const char *text, int limit)
{
    int i;
    for (i = 0; text[i] && position < limit; i++) line[position++] = text[i];
    return position;
}

void ExAesProvTrace(const char *event, ULONG value1, ULONG value2)
{
    char line[160];
    int position = AppendText(line, 0, "EXAES[", 150);
    position = AppendHex(line, position, GetCurrentProcessId());
    line[position++] = ']'; line[position++] = ' ';
    position = AppendText(line, position, event, 100);
    line[position++] = ' ';
    position = AppendHex(line, position, value1);
    line[position++] = ' ';
    position = AppendHex(line, position, value2);
    line[position++] = '\r'; line[position++] = '\n';
    WriteTraceLine(line, (DWORD)position);
}

void ExAesProvTraceFailure(const char *function, ULONG error)
{
    char line[160];
    int position = AppendText(line, 0, "EXAES[", 150);
    position = AppendHex(line, position, GetCurrentProcessId());
    position = AppendText(line, position, "] FAIL ", 150);
    position = AppendText(line, position, function, 110);
    line[position++] = ' ';
    position = AppendHex(line, position, error);
    line[position++] = '\r'; line[position++] = '\n';
    WriteTraceLine(line, (DWORD)position);
}
#endif
