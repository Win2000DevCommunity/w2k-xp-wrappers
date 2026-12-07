/*===========================================================================
  exadvapi_crypto.h -- private declarations shared by ExAdvapi's CryptoAPI
                       sources:

      exadvapi_aesprov.c    the "Microsoft Enhanced RSA and AES Cryptographic
                            Provider" (PROV_RSA_AES) for Windows 2000
      exadvapi_cryptoapi.c  the CryptoAPI entry points that route each call to
                            that provider or to the native Windows 2000
                            providers, and the in-memory import redirection
                            that connects them to the programs that need them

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
#define NTE_PROV_DLL_NOT_FOUND        0x8009001EUL
#define NTE_FAIL                      0x80090020UL
#define ERROR_MORE_DATA_              234UL
#define ERROR_NO_MORE_ITEMS_          259UL

/*---------------------------------------------------------------------------
  The genuine Windows 2000 CryptoAPI (advapi32 exports). ExAdvapi imports
  these directly; the system advapi32 is never altered for them, so these
  always reach the native Windows 2000 implementation.
---------------------------------------------------------------------------*/
__declspec(dllimport) BOOL WINAPI CryptAcquireContextW(HCRYPTPROV *, LPCWSTR, LPCWSTR, DWORD, DWORD);
__declspec(dllimport) BOOL WINAPI CryptAcquireContextA(HCRYPTPROV *, LPCSTR, LPCSTR, DWORD, DWORD);
__declspec(dllimport) BOOL WINAPI CryptReleaseContext(HCRYPTPROV, DWORD);
__declspec(dllimport) BOOL WINAPI CryptContextAddRef(HCRYPTPROV, DWORD *, DWORD);
__declspec(dllimport) BOOL WINAPI CryptGenRandom(HCRYPTPROV, DWORD, BYTE *);
__declspec(dllimport) BOOL WINAPI CryptGetProvParam(HCRYPTPROV, DWORD, BYTE *, DWORD *, DWORD);
__declspec(dllimport) BOOL WINAPI CryptCreateHash(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *);
__declspec(dllimport) BOOL WINAPI CryptHashData(HCRYPTHASH, const BYTE *, DWORD, DWORD);
__declspec(dllimport) BOOL WINAPI CryptGetHashParam(HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD);
__declspec(dllimport) BOOL WINAPI CryptSetHashParam(HCRYPTHASH, DWORD, const BYTE *, DWORD);
__declspec(dllimport) BOOL WINAPI CryptDuplicateHash(HCRYPTHASH, DWORD *, DWORD, HCRYPTHASH *);
__declspec(dllimport) BOOL WINAPI CryptDestroyHash(HCRYPTHASH);
__declspec(dllimport) BOOL WINAPI CryptGenKey(HCRYPTPROV, ALG_ID, DWORD, HCRYPTKEY *);
__declspec(dllimport) BOOL WINAPI CryptImportKey(HCRYPTPROV, const BYTE *, DWORD, HCRYPTKEY, DWORD, HCRYPTKEY *);
__declspec(dllimport) BOOL WINAPI CryptExportKey(HCRYPTKEY, HCRYPTKEY, DWORD, DWORD, BYTE *, DWORD *);
__declspec(dllimport) BOOL WINAPI CryptDuplicateKey(HCRYPTKEY, DWORD *, DWORD, HCRYPTKEY *);
__declspec(dllimport) BOOL WINAPI CryptGetKeyParam(HCRYPTKEY, DWORD, BYTE *, DWORD *, DWORD);
__declspec(dllimport) BOOL WINAPI CryptSetKeyParam(HCRYPTKEY, DWORD, const BYTE *, DWORD);
__declspec(dllimport) BOOL WINAPI CryptGetUserKey(HCRYPTPROV, DWORD, HCRYPTKEY *);
__declspec(dllimport) BOOL WINAPI CryptDestroyKey(HCRYPTKEY);
__declspec(dllimport) BOOL WINAPI CryptEncrypt(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *, DWORD);
__declspec(dllimport) BOOL WINAPI CryptDecrypt(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *);
__declspec(dllimport) BOOL WINAPI CryptSignHashA(HCRYPTHASH, DWORD, LPCSTR, DWORD, BYTE *, DWORD *);
__declspec(dllimport) BOOL WINAPI CryptSignHashW(HCRYPTHASH, DWORD, LPCWSTR, DWORD, BYTE *, DWORD *);
__declspec(dllimport) BOOL WINAPI CryptVerifySignatureA(HCRYPTHASH, const BYTE *, DWORD, HCRYPTKEY, LPCSTR, DWORD);
__declspec(dllimport) BOOL WINAPI CryptVerifySignatureW(HCRYPTHASH, const BYTE *, DWORD, HCRYPTKEY, LPCWSTR, DWORD);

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
BOOL ExAesProvCreateHash(HCRYPTPROV providerHandle, ALG_ID algorithm, HCRYPTKEY keyHandle, DWORD flags, HCRYPTHASH *hashHandle);
BOOL ExAesProvHashData(HCRYPTHASH hashHandle, const BYTE *data, DWORD length, DWORD flags);
BOOL ExAesProvGetHashParam(HCRYPTHASH hashHandle, DWORD parameter, BYTE *data, DWORD *dataLength, DWORD flags);
BOOL ExAesProvSetHashParam(HCRYPTHASH hashHandle, DWORD parameter, const BYTE *data, DWORD flags);
BOOL ExAesProvDuplicateHash(HCRYPTHASH hashHandle, DWORD *reserved, DWORD flags, HCRYPTHASH *newHashHandle);
BOOL ExAesProvDestroyHash(HCRYPTHASH hashHandle);
BOOL ExAesProvGenKey(HCRYPTPROV providerHandle, ALG_ID algorithm, DWORD flags, HCRYPTKEY *keyHandle);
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
