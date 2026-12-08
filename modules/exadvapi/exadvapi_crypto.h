/*===========================================================================
  exadvapi_crypto.h -- private declarations shared by ExAdvapi's CryptoAPI
                       sources:

      exadvapi_aesprov.c    the "Microsoft Enhanced RSA and AES Cryptographic
                            Provider" (PROV_RSA_AES) for Windows 2000
      exadvapi_cryptoapi.c  the CryptoAPI entry points (the targets of the
                            augmented advapi32's CryptoAPI forwarders) that
                            route each call to that provider or to the
                            native Windows 2000 providers

  Not a public header: nothing outside modules/exadvapi includes it.

  The CryptoAPI types and constants below mirror the Windows SDK (wincrypt.h)
  exactly; the build is freestanding, so they are declared here rather than
  taken from the SDK.
===========================================================================*/
#ifndef EXADVAPI_CRYPTO_H
#define EXADVAPI_CRYPTO_H

#include "excore.h"
#include "excrypto.h"

/*---------------------------------------------------------------------------
  CryptoAPI scalar types.
---------------------------------------------------------------------------*/
typedef ULONG_PTR HCRYPTPROV;
typedef ULONG_PTR HCRYPTKEY;
typedef ULONG_PTR HCRYPTHASH;
typedef unsigned int ALG_ID;

/*---------------------------------------------------------------------------
  Provider types, names and acquisition flags.
---------------------------------------------------------------------------*/
#define PROV_RSA_FULL                 1
#define PROV_RSA_AES                  24

#define CRYPT_VERIFYCONTEXT           0xF0000000UL
#define CRYPT_NEWKEYSET               0x00000008UL
#define CRYPT_DELETEKEYSET            0x00000010UL
#define CRYPT_MACHINE_KEYSET          0x00000020UL
#define CRYPT_SILENT                  0x00000040UL

/*---------------------------------------------------------------------------
  Algorithm identifiers (wincrypt.h ALG_ID values).
---------------------------------------------------------------------------*/
#define CALG_MD5                      0x00008003u
#define CALG_SHA1                     0x00008004u
#define CALG_SHA_256                  0x0000800cu
#define CALG_SHA_384                  0x0000800du
#define CALG_SHA_512                  0x0000800eu
#define CALG_HMAC                     0x00008009u    /* keyed hash; see HP_HMAC_INFO */
#define CALG_RSA_SIGN                 0x00002400u
#define CALG_RSA_KEYX                 0x0000a400u
#define CALG_AES_128                  0x0000660eu
#define CALG_AES_192                  0x0000660fu
#define CALG_AES_256                  0x00006610u

/*---------------------------------------------------------------------------
  Key specs, key blobs and key flags.
---------------------------------------------------------------------------*/
#define AT_KEYEXCHANGE                1
#define AT_SIGNATURE                  2

#define SIMPLEBLOB                    0x1
#define PUBLICKEYBLOB                 0x6
#define PRIVATEKEYBLOB                0x7
#define PLAINTEXTKEYBLOB              0x8
#define CUR_BLOB_VERSION              2

#define RSA1_MAGIC                    0x31415352UL   /* "RSA1": public key  */
#define RSA2_MAGIC                    0x32415352UL   /* "RSA2": private key */

#define CRYPT_EXPORTABLE              0x00000001UL
#define CRYPT_USER_PROTECTED          0x00000002UL
#define CRYPT_CREATE_SALT             0x00000004UL
#define CRYPT_NO_SALT                 0x00000010UL
#define CRYPT_OAEP                    0x00000040UL   /* Import/Export/Encrypt/Decrypt */
#define CRYPT_ARCHIVABLE              0x00004000UL

/* Key permissions (KP_PERMISSIONS). */
#define CRYPT_ENCRYPT                 0x0001UL
#define CRYPT_DECRYPT                 0x0002UL
#define CRYPT_EXPORT                  0x0004UL
#define CRYPT_READ                    0x0008UL
#define CRYPT_WRITE                   0x0010UL
#define CRYPT_MAC                     0x0020UL

/*---------------------------------------------------------------------------
  Hash, key and provider parameters.
---------------------------------------------------------------------------*/
#define HP_ALGID                      0x0001
#define HP_HASHVAL                    0x0002
#define HP_HASHSIZE                   0x0004
#define HP_HMAC_INFO                  0x0005

/* HP_HMAC_INFO's structure (wincrypt.h HMAC_INFO). A NULL/zero-length pad
   string means the RFC 2104 default: 64 bytes of 0x36 (inner) / 0x5C (outer). */
typedef struct _EX_HMAC_INFO {
    ALG_ID HashAlgid;
    BYTE  *pbInnerString;
    DWORD  cbInnerString;
    BYTE  *pbOuterString;
    DWORD  cbOuterString;
} EX_HMAC_INFO;

#define KP_IV                         1
#define KP_PADDING                    3
#define KP_MODE                       4
#define KP_MODE_BITS                  5
#define KP_PERMISSIONS                6
#define KP_ALGID                      7
#define KP_BLOCKLEN                   8
#define KP_KEYLEN                     9

#define PKCS5_PADDING                 1
#define CRYPT_MODE_CBC                1
#define CRYPT_MODE_ECB                2

#define PP_ENUMALGS                   1
#define PP_IMPTYPE                    3
#define PP_NAME                       4
#define PP_VERSION                    5
#define PP_PROVTYPE                   16
#define PP_ENUMALGS_EX                22
#define PP_KEYSPEC                    39
#define PP_SIG_KEYSIZE_INC            34
#define PP_KEYX_KEYSIZE_INC           35
#define CRYPT_FIRST                   1
#define CRYPT_IMPL_SOFTWARE           2

/* Signature flags. */
#define CRYPT_NOHASHOID               0x00000001UL

/* CryptHashData flag. */
#define CRYPT_USERDATA                1

/* CryptHashSessionKey flag: hash the key bytes in little-endian order (the
   default is big-endian, i.e. the key material reversed). */
#define CRYPT_LITTLE_ENDIAN           0x00000001UL

/* CryptDeriveKey flags beyond the CryptGenKey ones. */
#define CRYPT_UPDATE_KEY              0x00000008UL
#define CRYPT_SERVER                  0x00000400UL

/*---------------------------------------------------------------------------
  Error codes reported through SetLastError (winerror.h).
---------------------------------------------------------------------------*/
#define NTE_BAD_UID                   0x80090001UL
#define NTE_BAD_HASH                  0x80090002UL
#define NTE_BAD_KEY                   0x80090003UL
#define NTE_BAD_LEN                   0x80090004UL
#define NTE_BAD_DATA                  0x80090005UL
#define NTE_BAD_SIGNATURE             0x80090006UL
#define NTE_BAD_VER                   0x80090007UL
#define NTE_BAD_ALGID                 0x80090008UL
#define NTE_BAD_FLAGS                 0x80090009UL
#define NTE_BAD_TYPE                  0x8009000AUL
#define NTE_BAD_KEY_STATE             0x8009000BUL
#define NTE_BAD_HASH_STATE            0x8009000CUL
#define NTE_NO_KEY                    0x8009000DUL
#define NTE_NO_MEMORY                 0x8009000EUL
#define NTE_PERM                      0x80090010UL
#define NTE_BAD_PROV_TYPE             0x80090014UL
#define NTE_BAD_PUBLIC_KEY            0x80090015UL
#define NTE_PROV_TYPE_NOT_DEF         0x80090017UL
#define NTE_PROV_TYPE_ENTRY_BAD       0x80090018UL
#define NTE_KEYSET_NOT_DEF            0x80090019UL
#define NTE_PROVIDER_DLL_FAIL         0x8009001DUL
#define NTE_PROV_DLL_NOT_FOUND        0x8009001EUL
#define NTE_FAIL                      0x80090020UL
#define ERROR_MORE_DATA_              234UL
#define ERROR_NO_MORE_ITEMS_          259UL

/*---------------------------------------------------------------------------
  The genuine Windows 2000 CryptoAPI.

  The augmented advapi32 forwards every handle-taking CryptoAPI export to
  ExAdvapi (the dispatcher in exadvapi_cryptoapi.c), so that the PROV_RSA_AES
  provider is reachable from every program and every DLL -- crypt32 and
  wintrust included -- exactly as Windows XP SP3's rsaenh.dll is. ExAdvapi
  therefore must NOT import these names from advapi32: the import would
  resolve, through the forwarder, straight back to ExAdvapi itself. The
  augmentation keeps each untouched original routine reachable through an
  ordinal-only alias at a fixed ordinal (the same scheme as LsaLookupNames and
  GetTokenInformation; tools/augment_sysrepl_office.py), and the dispatcher
  reaches the genuine routines through those aliases only.

  EX_NATIVE_CRYPTO_ROUTINE numbers the routines; the alias of routine N is
  advapi32 ordinal EX_NATIVE_CRYPTO_FIRST_ALIAS_ORDINAL + N. The order and the
  first ordinal are a contract with the augmentation tool: never reorder,
  only append (and append in the tool too).
---------------------------------------------------------------------------*/
#define EX_NATIVE_CRYPTO_FIRST_ALIAS_ORDINAL 1100

typedef enum _EX_NATIVE_CRYPTO_ROUTINE {
    ExNativeCryptAcquireContextA = 0,   /* advapi32 ordinal 1100 */
    ExNativeCryptAcquireContextW,       /* 1101 */
    ExNativeCryptReleaseContext,        /* 1102 */
    ExNativeCryptContextAddRef,         /* 1103 */
    ExNativeCryptGenRandom,             /* 1104 */
    ExNativeCryptGetProvParam,          /* 1105 */
    ExNativeCryptSetProvParam,          /* 1106 */
    ExNativeCryptCreateHash,            /* 1107 */
    ExNativeCryptHashData,              /* 1108 */
    ExNativeCryptHashSessionKey,        /* 1109 */
    ExNativeCryptGetHashParam,          /* 1110 */
    ExNativeCryptSetHashParam,          /* 1111 */
    ExNativeCryptDuplicateHash,         /* 1112 */
    ExNativeCryptDestroyHash,           /* 1113 */
    ExNativeCryptGenKey,                /* 1114 */
    ExNativeCryptDeriveKey,             /* 1115 */
    ExNativeCryptImportKey,             /* 1116 */
    ExNativeCryptExportKey,             /* 1117 */
    ExNativeCryptDuplicateKey,          /* 1118 */
    ExNativeCryptGetKeyParam,           /* 1119 */
    ExNativeCryptSetKeyParam,           /* 1120 */
    ExNativeCryptGetUserKey,            /* 1121 */
    ExNativeCryptDestroyKey,            /* 1122 */
    ExNativeCryptEncrypt,               /* 1123 */
    ExNativeCryptDecrypt,               /* 1124 */
    ExNativeCryptSignHashA,             /* 1125 */
    ExNativeCryptSignHashW,             /* 1126 */
    ExNativeCryptVerifySignatureA,      /* 1127 */
    ExNativeCryptVerifySignatureW,      /* 1128 */
    ExNativeCryptoRoutineCount
} EX_NATIVE_CRYPTO_ROUTINE;

/* The address of the genuine Windows 2000 routine, or NULL when it cannot be
   reached safely (advapi32 forwards the name to ExAdvapi but lacks the alias:
   a mismatched installation; calling the name would recurse). Resolved once
   per routine and cached. */
void *ExAdvapiNativeCryptoRoutine(EX_NATIVE_CRYPTO_ROUTINE routine);

/* Signatures of the genuine routines (wincrypt.h). */
typedef BOOL (WINAPI *PFN_CryptAcquireContextA)(HCRYPTPROV *, LPCSTR, LPCSTR, DWORD, DWORD);
typedef BOOL (WINAPI *PFN_CryptAcquireContextW)(HCRYPTPROV *, LPCWSTR, LPCWSTR, DWORD, DWORD);
typedef BOOL (WINAPI *PFN_CryptReleaseContext)(HCRYPTPROV, DWORD);
typedef BOOL (WINAPI *PFN_CryptContextAddRef)(HCRYPTPROV, DWORD *, DWORD);
typedef BOOL (WINAPI *PFN_CryptGenRandom)(HCRYPTPROV, DWORD, BYTE *);
typedef BOOL (WINAPI *PFN_CryptGetProvParam)(HCRYPTPROV, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *PFN_CryptSetProvParam)(HCRYPTPROV, DWORD, const BYTE *, DWORD);
typedef BOOL (WINAPI *PFN_CryptCreateHash)(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *);
typedef BOOL (WINAPI *PFN_CryptHashData)(HCRYPTHASH, const BYTE *, DWORD, DWORD);
typedef BOOL (WINAPI *PFN_CryptHashSessionKey)(HCRYPTHASH, HCRYPTKEY, DWORD);
typedef BOOL (WINAPI *PFN_CryptGetHashParam)(HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *PFN_CryptSetHashParam)(HCRYPTHASH, DWORD, const BYTE *, DWORD);
typedef BOOL (WINAPI *PFN_CryptDuplicateHash)(HCRYPTHASH, DWORD *, DWORD, HCRYPTHASH *);
typedef BOOL (WINAPI *PFN_CryptDestroyHash)(HCRYPTHASH);
typedef BOOL (WINAPI *PFN_CryptGenKey)(HCRYPTPROV, ALG_ID, DWORD, HCRYPTKEY *);
typedef BOOL (WINAPI *PFN_CryptDeriveKey)(HCRYPTPROV, ALG_ID, HCRYPTHASH, DWORD, HCRYPTKEY *);
typedef BOOL (WINAPI *PFN_CryptImportKey)(HCRYPTPROV, const BYTE *, DWORD, HCRYPTKEY, DWORD, HCRYPTKEY *);
typedef BOOL (WINAPI *PFN_CryptExportKey)(HCRYPTKEY, HCRYPTKEY, DWORD, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *PFN_CryptDuplicateKey)(HCRYPTKEY, DWORD *, DWORD, HCRYPTKEY *);
typedef BOOL (WINAPI *PFN_CryptGetKeyParam)(HCRYPTKEY, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *PFN_CryptSetKeyParam)(HCRYPTKEY, DWORD, const BYTE *, DWORD);
typedef BOOL (WINAPI *PFN_CryptGetUserKey)(HCRYPTPROV, DWORD, HCRYPTKEY *);
typedef BOOL (WINAPI *PFN_CryptDestroyKey)(HCRYPTKEY);
typedef BOOL (WINAPI *PFN_CryptEncrypt)(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *PFN_CryptDecrypt)(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *PFN_CryptSignHashA)(HCRYPTHASH, DWORD, LPCSTR, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *PFN_CryptSignHashW)(HCRYPTHASH, DWORD, LPCWSTR, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *PFN_CryptVerifySignatureA)(HCRYPTHASH, const BYTE *, DWORD, HCRYPTKEY, LPCSTR, DWORD);
typedef BOOL (WINAPI *PFN_CryptVerifySignatureW)(HCRYPTHASH, const BYTE *, DWORD, HCRYPTKEY, LPCWSTR, DWORD);

/* The dispatcher's public entry points (exadvapi_cryptoapi.c) that other
   ExAdvapi sources call directly -- never through advapi32. */
BOOL WINAPI ExAdvapiCryptAcquireContextW(HCRYPTPROV *providerHandle, LPCWSTR container, LPCWSTR provider,
                                         DWORD providerType, DWORD flags);
BOOL WINAPI ExAdvapiCryptReleaseContext(HCRYPTPROV providerHandle, DWORD flags);
BOOL WINAPI ExAdvapiCryptGenRandom(HCRYPTPROV providerHandle, DWORD length, BYTE *buffer);

/*---------------------------------------------------------------------------
  The PROV_RSA_AES provider (exadvapi_aesprov.c).

  Handle classification: TRUE when the value is a live handle of the given
  kind created by this provider. Every other value -- in particular every
  handle the native Windows 2000 providers hand out -- answers FALSE.
---------------------------------------------------------------------------*/
BOOL ExAesProvIsProvider(HCRYPTPROV handle);
BOOL ExAesProvIsKey(HCRYPTKEY handle);
BOOL ExAesProvIsHash(HCRYPTHASH handle);

/* TRUE when a CryptAcquireContext request that the native providers refused
   with `nativeError` is one this provider serves (an ephemeral
   CRYPT_VERIFYCONTEXT context of type PROV_RSA_AES, named by default or by
   one of the provider's names). */
BOOL ExAesProvServesRequest(LPCWSTR container, LPCWSTR provider, DWORD providerType,
                            DWORD flags, DWORD nativeError);

/* The provider's operations. Each has the contract of the CryptoAPI function
   of the same name, restricted to handles of this provider: on failure it
   sets the thread's last error and returns FALSE. Description strings arrive
   already converted to Unicode. */
BOOL ExAesProvAcquireContext(HCRYPTPROV *providerHandle, DWORD flags);
BOOL ExAesProvReleaseContext(HCRYPTPROV providerHandle, DWORD flags);
BOOL ExAesProvContextAddRef(HCRYPTPROV providerHandle, DWORD *reserved, DWORD flags);
BOOL ExAesProvGenRandom(HCRYPTPROV providerHandle, DWORD length, BYTE *buffer);
BOOL ExAesProvGetProvParam(HCRYPTPROV providerHandle, DWORD parameter, BYTE *data, DWORD *dataLength, DWORD flags);
BOOL ExAesProvSetProvParam(HCRYPTPROV providerHandle, DWORD parameter, const BYTE *data, DWORD flags);
BOOL ExAesProvCreateHash(HCRYPTPROV providerHandle, ALG_ID algorithm, HCRYPTKEY keyHandle, DWORD flags, HCRYPTHASH *hashHandle);
BOOL ExAesProvHashData(HCRYPTHASH hashHandle, const BYTE *data, DWORD length, DWORD flags);
BOOL ExAesProvHashSessionKey(HCRYPTHASH hashHandle, HCRYPTKEY keyHandle, DWORD flags);
BOOL ExAesProvGetHashParam(HCRYPTHASH hashHandle, DWORD parameter, BYTE *data, DWORD *dataLength, DWORD flags);
BOOL ExAesProvSetHashParam(HCRYPTHASH hashHandle, DWORD parameter, const BYTE *data, DWORD flags);
BOOL ExAesProvDuplicateHash(HCRYPTHASH hashHandle, DWORD *reserved, DWORD flags, HCRYPTHASH *newHashHandle);
BOOL ExAesProvDestroyHash(HCRYPTHASH hashHandle);
BOOL ExAesProvGenKey(HCRYPTPROV providerHandle, ALG_ID algorithm, DWORD flags, HCRYPTKEY *keyHandle);
BOOL ExAesProvDeriveKey(HCRYPTPROV providerHandle, ALG_ID algorithm, HCRYPTHASH hashHandle, DWORD flags,
                        HCRYPTKEY *keyHandle);
BOOL ExAesProvImportKey(HCRYPTPROV providerHandle, const BYTE *blob, DWORD blobLength, HCRYPTKEY unwrapKeyHandle,
                        DWORD flags, HCRYPTKEY *keyHandle);
BOOL ExAesProvExportKey(HCRYPTKEY keyHandle, HCRYPTKEY wrapKeyHandle, DWORD blobType, DWORD flags,
                        BYTE *blob, DWORD *blobLength);
BOOL ExAesProvDuplicateKey(HCRYPTKEY keyHandle, DWORD *reserved, DWORD flags, HCRYPTKEY *newKeyHandle);
BOOL ExAesProvGetKeyParam(HCRYPTKEY keyHandle, DWORD parameter, BYTE *data, DWORD *dataLength, DWORD flags);
BOOL ExAesProvSetKeyParam(HCRYPTKEY keyHandle, DWORD parameter, const BYTE *data, DWORD flags);
BOOL ExAesProvGetUserKey(HCRYPTPROV providerHandle, DWORD keySpec, HCRYPTKEY *keyHandle);
BOOL ExAesProvDestroyKey(HCRYPTKEY keyHandle);
BOOL ExAesProvEncrypt(HCRYPTKEY keyHandle, HCRYPTHASH hashHandle, BOOL final, DWORD flags,
                      BYTE *data, DWORD *dataLength, DWORD bufferLength);
BOOL ExAesProvDecrypt(HCRYPTKEY keyHandle, HCRYPTHASH hashHandle, BOOL final, DWORD flags,
                      BYTE *data, DWORD *dataLength);
BOOL ExAesProvSignHash(HCRYPTHASH hashHandle, DWORD keySpec, LPCWSTR description, DWORD flags,
                       BYTE *signature, DWORD *signatureLength);
BOOL ExAesProvVerifySignature(HCRYPTHASH hashHandle, const BYTE *signature, DWORD signatureLength,
                              HCRYPTKEY publicKeyHandle, LPCWSTR description, DWORD flags);

/*---------------------------------------------------------------------------
  Shared helpers implemented elsewhere in ExAdvapi.
---------------------------------------------------------------------------*/
/* RtlGenRandom (exadvapi.c): Windows 2000's own CSPRNG via a PROV_RSA_FULL
   verification context. Returns non-zero on success. */
BOOLEAN WINAPI ExAdvapiSystemFunction036(PVOID buffer, ULONG length);

/*---------------------------------------------------------------------------
  Optional diagnostic trace of the provider (compile with
  -DEXADVAPI_CRYPTO_TRACE). Inert and absent from the production build.
---------------------------------------------------------------------------*/
#ifdef EXADVAPI_CRYPTO_TRACE
void ExAesProvTrace(const char *event, ULONG value1, ULONG value2);
void ExAesProvTraceFailure(const char *function, ULONG error);
#  define EXAES_TRACE(event, value1, value2) ExAesProvTrace((event), (ULONG)(value1), (ULONG)(value2))
#else
#  define EXAES_TRACE(event, value1, value2) ((void)0)
#endif

#endif /* EXADVAPI_CRYPTO_H */
