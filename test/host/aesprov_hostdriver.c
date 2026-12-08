/*===========================================================================
  aesprov_hostdriver.c -- host-side command driver for ExAdvapi's PROV_RSA_AES
                          CryptoAPI provider (exadvapi_aesprov.c) and its
                          routing entry points (exadvapi_cryptoapi.c).

  Host-test only. Every scenario below replays, call for call, a CryptoAPI
  sequence that Office 2010's osppsvc.exe issues (recovered with Ghidra; the
  function each mirrors is named), so test/host/aesprov_hosttest.py can check
  the results against Python's "cryptography" package.

  Commands (hex arguments, "-" = empty); replies "OK ..." or "ERR <code>":
    HASH       <algid> <data>                        osppsvc 0x12a94a8/0x12a962b/0x12a9681
    VERIFY     <algid> <publickeyblob> <data> <signatureLE>         0x12a7f4c
    SIGN       <algid> <privatekeyblob> <data>                      0x12a7d14
    UNWRAP     <privatekeyblob> <aesalgid> <wrappedkeyLE> <iv+ciphertext>  0x12aaa2e + 0x12a9bb2
    PLAINENC   <aesalgid> <key> <data>                              0x12aafb7 + 0x12a997c
    GENEXPORT  <aesalgid> <publickeyblob> <data>                    0x12ab222 + 0x12aad29
    MULTIDEC   <aesalgid> <key> <ciphertext>       decrypt in two calls (non-final + final)
    SETHASHSIGN <algid> <privatekeyblob> <digest>  sign a value set with HP_HASHVAL
    DUPHASH    <algid> <data1> <data2>             CryptDuplicateHash mid-stream
    PROVPARAM                                      PP_NAME + PP_ENUMALGS(_EX) walk
    ROUTING                                        native/emulated routing checks
    DERIVE     <hashalgid> <aesalgid> <flags> <data> <plaintext>
               CryptDeriveKey from a hash of <data>, then encrypt <plaintext>
               with the derived key (CBC, zero IV, PKCS#5): replies the
               ciphertext and the hash value (finished by the derivation)
    HASHKEY    <hashalgid> <aesalgid> <key> <flags>
               CryptHashSessionKey of an imported AES key: replies the digest
    SETPROVPARAM                                   CryptSetProvParam refusals
    HMAC       <hashalgid> <aeskey> <data> <inner|-> <outer|->
               CALG_HMAC keyed with a PLAINTEXTKEYBLOB-imported AES key, with
               the given pad strings or the defaults ("-"): replies the HMAC,
               HP_HASHSIZE, and the HMAC of a CryptDuplicateHash taken
               mid-stream
    MSOSESSION <publickeyblob> <data>              MSO.DLL 14.0.4760 0x3908856b: the
               licensing client's session key -- AES-256 CryptGenKey, the
               service's RSA PUBLICKEYBLOB imported, SIMPLEBLOB export with
               PKCS#1 v1.5 (size query, then export); replies the blob and
               <data> encrypted under the session key
    NATIVEPATH                                     how the genuine routines
               are reached in the advapi32 configuration the driver runs in
               (environment AESPROV_ADVAPI32 = augmented | plain | broken)
    STRESS     <algid> <publickeyblob> <data> <signatureLE>
               8 threads x 150 rounds of the VERIFY sequence on private
               handles, while 2 more threads hammer the handle registry with
               foreign values and destroy/recreate their own handles
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include "exadvapi_crypto.h"

BOOL WINAPI ExAdvapiCryptAcquireContextW(HCRYPTPROV *, LPCWSTR, LPCWSTR, DWORD, DWORD);
BOOL WINAPI ExAdvapiCryptReleaseContext(HCRYPTPROV, DWORD);
BOOL WINAPI ExAdvapiCryptContextAddRef(HCRYPTPROV, DWORD *, DWORD);
BOOL WINAPI ExAdvapiCryptGenRandom(HCRYPTPROV, DWORD, BYTE *);
BOOL WINAPI ExAdvapiCryptGetProvParam(HCRYPTPROV, DWORD, BYTE *, DWORD *, DWORD);
BOOL WINAPI ExAdvapiCryptCreateHash(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *);
BOOL WINAPI ExAdvapiCryptHashData(HCRYPTHASH, const BYTE *, DWORD, DWORD);
BOOL WINAPI ExAdvapiCryptGetHashParam(HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD);
BOOL WINAPI ExAdvapiCryptSetHashParam(HCRYPTHASH, DWORD, const BYTE *, DWORD);
BOOL WINAPI ExAdvapiCryptDuplicateHash(HCRYPTHASH, DWORD *, DWORD, HCRYPTHASH *);
BOOL WINAPI ExAdvapiCryptDestroyHash(HCRYPTHASH);
BOOL WINAPI ExAdvapiCryptGenKey(HCRYPTPROV, ALG_ID, DWORD, HCRYPTKEY *);
BOOL WINAPI ExAdvapiCryptImportKey(HCRYPTPROV, const BYTE *, DWORD, HCRYPTKEY, DWORD, HCRYPTKEY *);
BOOL WINAPI ExAdvapiCryptExportKey(HCRYPTKEY, HCRYPTKEY, DWORD, DWORD, BYTE *, DWORD *);
BOOL WINAPI ExAdvapiCryptGetKeyParam(HCRYPTKEY, DWORD, BYTE *, DWORD *, DWORD);
BOOL WINAPI ExAdvapiCryptSetKeyParam(HCRYPTKEY, DWORD, const BYTE *, DWORD);
BOOL WINAPI ExAdvapiCryptDestroyKey(HCRYPTKEY);
BOOL WINAPI ExAdvapiCryptEncrypt(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *, DWORD);
BOOL WINAPI ExAdvapiCryptDecrypt(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *);
BOOL WINAPI ExAdvapiCryptSignHashA(HCRYPTHASH, DWORD, LPCSTR, DWORD, BYTE *, DWORD *);
BOOL WINAPI ExAdvapiCryptVerifySignatureA(HCRYPTHASH, const BYTE *, DWORD, HCRYPTKEY, LPCSTR, DWORD);
BOOL WINAPI ExAdvapiCryptAcquireContextA(HCRYPTPROV *, LPCSTR, LPCSTR, DWORD, DWORD);
BOOL WINAPI ExAdvapiCryptSetProvParam(HCRYPTPROV, DWORD, const BYTE *, DWORD);
BOOL WINAPI ExAdvapiCryptHashSessionKey(HCRYPTHASH, HCRYPTKEY, DWORD);
BOOL WINAPI ExAdvapiCryptDeriveKey(HCRYPTPROV, ALG_ID, HCRYPTHASH, DWORD, HCRYPTKEY *);
BOOL WINAPI ExAdvapiCryptDuplicateKey(HCRYPTKEY, DWORD *, DWORD, HCRYPTKEY *);
BOOL WINAPI ExAdvapiCryptGetUserKey(HCRYPTPROV, DWORD, HCRYPTKEY *);
BOOL WINAPI ExAdvapiCryptSignHashW(HCRYPTHASH, DWORD, LPCWSTR, DWORD, BYTE *, DWORD *);
BOOL WINAPI ExAdvapiCryptVerifySignatureW(HCRYPTHASH, const BYTE *, DWORD, HCRYPTKEY, LPCWSTR, DWORD);
DWORD GetLastError(void);
extern int g_nativeCalls;

#define MAX_BYTES 70000
static BYTE g_a[MAX_BYTES], g_b[MAX_BYTES], g_c[MAX_BYTES], g_out[MAX_BYTES], g_out2[MAX_BYTES];

static int HexValue(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int DecodeHex(const char *text, BYTE *out)
{
    int length, i;
    if (strcmp(text, "-") == 0) return 0;
    length = (int)strlen(text);
    if (length % 2 != 0 || length / 2 > MAX_BYTES) return -1;
    for (i = 0; i < length / 2; i++) out[i] = (BYTE)(HexValue(text[2 * i]) * 16 + HexValue(text[2 * i + 1]));
    return length / 2;
}

static void PrintHex(const BYTE *data, DWORD length)
{
    DWORD i;
    if (length == 0) printf("-");
    for (i = 0; i < length; i++) printf("%02x", data[i]);
}

static ALG_ID ParseAlgorithm(const char *text) { return (ALG_ID)strtoul(text, NULL, 0); }

/* Report the failing step and the CryptoAPI error, then abandon the command. */
#define REQUIRE(expression, step) \
    do { if (!(expression)) { printf("ERR %s 0x%08lx\n", step, (unsigned long)GetLastError()); return; } } while (0)

static HCRYPTPROV AcquireAesContext(void)
{
    HCRYPTPROV provider = 0;
    if (!ExAdvapiCryptAcquireContextW(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) return 0;
    return provider;
}

/* osppsvc's hash object: create, hash, HP_HASHSIZE, then HP_HASHVAL. */
static void CommandHash(char **arguments)
{
    HCRYPTPROV provider = AcquireAesContext();
    HCRYPTHASH hash = 0;
    DWORD size = 0, sizeLength = sizeof(size), valueLength;
    BYTE sizeBytes[4];
    int dataLength = DecodeHex(arguments[2], g_a);
    REQUIRE(provider != 0, "acquire");
    REQUIRE(ExAdvapiCryptCreateHash(provider, ParseAlgorithm(arguments[1]), 0, 0, &hash), "create-hash");
    REQUIRE(ExAdvapiCryptHashData(hash, g_a, (DWORD)dataLength, 0), "hash-data");
    sizeLength = 4;
    REQUIRE(ExAdvapiCryptGetHashParam(hash, HP_HASHSIZE, sizeBytes, &sizeLength, 0), "hashsize");
    size = sizeBytes[0] | (sizeBytes[1] << 8);
    valueLength = size;
    REQUIRE(ExAdvapiCryptGetHashParam(hash, HP_HASHVAL, g_out, &valueLength, 0), "hashval");
    /* Further data must be refused once the value has been read. */
    REQUIRE(!ExAdvapiCryptHashData(hash, g_a, 1, 0) && GetLastError() == NTE_BAD_HASH_STATE, "hash-finished-state");
    REQUIRE(ExAdvapiCryptDestroyHash(hash), "destroy-hash");
    REQUIRE(ExAdvapiCryptReleaseContext(provider, 0), "release");
    printf("OK "); PrintHex(g_out, valueLength); printf("\n");
}

/* osppsvc 0x12a7f4c: verify an XML-DSIG signature. */
static void CommandVerify(char **arguments)
{
    HCRYPTPROV provider = AcquireAesContext();
    HCRYPTHASH hash = 0;
    HCRYPTKEY key = 0;
    int blobLength = DecodeHex(arguments[2], g_a), dataLength = DecodeHex(arguments[3], g_b);
    int signatureLength = DecodeHex(arguments[4], g_c);
    BOOL verified;
    REQUIRE(provider != 0, "acquire");
    REQUIRE(ExAdvapiCryptCreateHash(provider, ParseAlgorithm(arguments[1]), 0, 0, &hash), "create-hash");
    REQUIRE(ExAdvapiCryptImportKey(provider, g_a, (DWORD)blobLength, 0, CRYPT_OAEP, &key), "import-public");
    REQUIRE(ExAdvapiCryptHashData(hash, g_b, (DWORD)dataLength, 0), "hash-data");
    verified = ExAdvapiCryptVerifySignatureA(hash, g_c, (DWORD)signatureLength, key, NULL, 0);
    if (!verified) { printf("ERR verify 0x%08lx\n", (unsigned long)GetLastError()); }
    ExAdvapiCryptDestroyKey(key);
    ExAdvapiCryptDestroyHash(hash);
    ExAdvapiCryptReleaseContext(provider, 0);
    if (verified) printf("OK\n");
}

/* osppsvc 0x12a7d14 + 0x12aa056: import a private key, sign with AT_KEYEXCHANGE. */
static void CommandSign(char **arguments)
{
    HCRYPTPROV provider = AcquireAesContext();
    HCRYPTHASH hash = 0;
    HCRYPTKEY key = 0;
    DWORD signatureLength = 0;
    int blobLength = DecodeHex(arguments[2], g_a), dataLength = DecodeHex(arguments[3], g_b);
    REQUIRE(provider != 0, "acquire");
    REQUIRE(ExAdvapiCryptCreateHash(provider, ParseAlgorithm(arguments[1]), 0, 0, &hash), "create-hash");
    REQUIRE(ExAdvapiCryptImportKey(provider, g_a, (DWORD)blobLength, 0, CRYPT_OAEP, &key), "import-private");
    REQUIRE(ExAdvapiCryptHashData(hash, g_b, (DWORD)dataLength, 0), "hash-data");
    REQUIRE(ExAdvapiCryptSignHashA(hash, AT_KEYEXCHANGE, NULL, 0, NULL, &signatureLength), "sign-size");
    REQUIRE(ExAdvapiCryptSignHashA(hash, AT_KEYEXCHANGE, NULL, 0, g_out, &signatureLength), "sign");
    ExAdvapiCryptDestroyKey(key);
    ExAdvapiCryptDestroyHash(hash);
    ExAdvapiCryptReleaseContext(provider, 0);
    printf("OK "); PrintHex(g_out, signatureLength); printf("\n");
}

/* osppsvc 0x12aaa2e (SIMPLEBLOB with CRYPT_OAEP under the private key) and
   0x12a9bb2 (CryptDecrypt of IV||ciphertext, dropping the first block). */
static void CommandUnwrap(char **arguments)
{
    HCRYPTPROV provider = AcquireAesContext();
    HCRYPTKEY privateKey = 0, sessionKey = 0;
    int blobLength = DecodeHex(arguments[1], g_a);
    ALG_ID algorithm = ParseAlgorithm(arguments[2]);
    int wrappedLength = DecodeHex(arguments[3], g_b + 12);
    int cipherLength = DecodeHex(arguments[4], g_c);
    DWORD length = (DWORD)cipherLength;
    REQUIRE(provider != 0, "acquire");
    REQUIRE(ExAdvapiCryptImportKey(provider, g_a, (DWORD)blobLength, 0, CRYPT_OAEP, &privateKey), "import-private");
    /* SIMPLEBLOB exactly as osppsvc assembles it. */
    g_b[0] = SIMPLEBLOB; g_b[1] = 2; g_b[2] = 0; g_b[3] = 0;
    g_b[4] = (BYTE)algorithm; g_b[5] = (BYTE)(algorithm >> 8); g_b[6] = 0; g_b[7] = 0;
    g_b[8] = 0x00; g_b[9] = 0xa4; g_b[10] = 0; g_b[11] = 0;
    REQUIRE(ExAdvapiCryptImportKey(provider, g_b, (DWORD)wrappedLength + 12, privateKey, CRYPT_OAEP, &sessionKey), "import-simpleblob");
    REQUIRE(ExAdvapiCryptDecrypt(sessionKey, 0, TRUE, 0, g_c, &length), "decrypt");
    ExAdvapiCryptDestroyKey(sessionKey);
    ExAdvapiCryptDestroyKey(privateKey);
    ExAdvapiCryptReleaseContext(provider, 0);
    REQUIRE(length >= 16, "short-plaintext");
    printf("OK "); PrintHex(g_c + 16, length - 16); printf("\n");
}

/* osppsvc 0x12aafb7 (PLAINTEXTKEYBLOB) + 0x12a997c (size query, then encrypt). */
static void CommandPlainEncrypt(char **arguments)
{
    HCRYPTPROV provider = AcquireAesContext();
    HCRYPTKEY key = 0;
    ALG_ID algorithm = ParseAlgorithm(arguments[1]);
    int keyLength = DecodeHex(arguments[2], g_a + 12);
    int dataLength = DecodeHex(arguments[3], g_b);
    DWORD length = (DWORD)dataLength, padded;
    REQUIRE(provider != 0, "acquire");
    g_a[0] = PLAINTEXTKEYBLOB; g_a[1] = 2; g_a[2] = 0; g_a[3] = 0;
    g_a[4] = (BYTE)algorithm; g_a[5] = (BYTE)(algorithm >> 8); g_a[6] = 0; g_a[7] = 0;
    g_a[8] = (BYTE)keyLength; g_a[9] = 0; g_a[10] = 0; g_a[11] = 0;
    REQUIRE(ExAdvapiCryptImportKey(provider, g_a, (DWORD)keyLength + 12, 0, 0, &key), "import-plaintext");
    REQUIRE(ExAdvapiCryptEncrypt(key, 0, TRUE, 0, NULL, &length, (DWORD)dataLength), "encrypt-size");
    padded = length;
    length = (DWORD)dataLength;
    REQUIRE(ExAdvapiCryptEncrypt(key, 0, TRUE, 0, g_b, &length, padded), "encrypt");
    /* Too small a buffer must report ERROR_MORE_DATA and the needed size. */
    {
        DWORD again = (DWORD)dataLength;
        REQUIRE(!ExAdvapiCryptEncrypt(key, 0, TRUE, 0, g_c, &again, (DWORD)dataLength) &&
                GetLastError() == ERROR_MORE_DATA_ && again == padded, "more-data");
    }
    ExAdvapiCryptDestroyKey(key);
    ExAdvapiCryptReleaseContext(provider, 0);
    printf("OK "); PrintHex(g_b, length); printf("\n");
}

/* osppsvc 0x12ab222 (CryptGenKey AES, exportable) + 0x12aad29 (export as an
   OAEP SIMPLEBLOB under a public key), then encrypt data with that key. */
static void CommandGenerateExport(char **arguments)
{
    HCRYPTPROV provider = AcquireAesContext();
    HCRYPTKEY sessionKey = 0, publicKey = 0;
    ALG_ID algorithm = ParseAlgorithm(arguments[1]);
    int blobLength = DecodeHex(arguments[2], g_a), dataLength = DecodeHex(arguments[3], g_b);
    DWORD exportLength = 0, length = (DWORD)dataLength;
    REQUIRE(provider != 0, "acquire");
    REQUIRE(ExAdvapiCryptGenKey(provider, algorithm, CRYPT_EXPORTABLE, &sessionKey), "gen-key");
    REQUIRE(ExAdvapiCryptImportKey(provider, g_a, (DWORD)blobLength, 0, CRYPT_OAEP, &publicKey), "import-public");
    REQUIRE(ExAdvapiCryptExportKey(sessionKey, publicKey, SIMPLEBLOB, CRYPT_OAEP, NULL, &exportLength), "export-size");
    REQUIRE(ExAdvapiCryptExportKey(sessionKey, publicKey, SIMPLEBLOB, CRYPT_OAEP, g_out, &exportLength), "export");
    REQUIRE(ExAdvapiCryptEncrypt(sessionKey, 0, TRUE, 0, g_b, &length, MAX_BYTES), "encrypt");
    ExAdvapiCryptDestroyKey(publicKey);
    ExAdvapiCryptDestroyKey(sessionKey);
    ExAdvapiCryptReleaseContext(provider, 0);
    printf("OK "); PrintHex(g_out, exportLength); printf(" "); PrintHex(g_b, length); printf("\n");
}

/* Decrypt in two calls: all but the last block (non-final), then the last
   block (final); the CBC chain must carry across the calls. */
static void CommandMultiDecrypt(char **arguments)
{
    HCRYPTPROV provider = AcquireAesContext();
    HCRYPTKEY key = 0;
    ALG_ID algorithm = ParseAlgorithm(arguments[1]);
    int keyLength = DecodeHex(arguments[2], g_a + 12);
    int cipherLength = DecodeHex(arguments[3], g_b);
    DWORD firstLength = (DWORD)cipherLength - 16, lastLength = 16;
    REQUIRE(provider != 0, "acquire");
    g_a[0] = PLAINTEXTKEYBLOB; g_a[1] = 2; g_a[2] = 0; g_a[3] = 0;
    g_a[4] = (BYTE)algorithm; g_a[5] = (BYTE)(algorithm >> 8); g_a[6] = 0; g_a[7] = 0;
    g_a[8] = (BYTE)keyLength; g_a[9] = 0; g_a[10] = 0; g_a[11] = 0;
    REQUIRE(ExAdvapiCryptImportKey(provider, g_a, (DWORD)keyLength + 12, 0, 0, &key), "import-plaintext");
    REQUIRE(ExAdvapiCryptDecrypt(key, 0, FALSE, 0, g_b, &firstLength), "decrypt-first");
    REQUIRE(ExAdvapiCryptDecrypt(key, 0, TRUE, 0, g_b + firstLength, &lastLength), "decrypt-last");
    ExAdvapiCryptDestroyKey(key);
    ExAdvapiCryptReleaseContext(provider, 0);
    printf("OK "); PrintHex(g_b, firstLength + lastLength); printf("\n");
}

/* Sign a digest supplied with CryptSetHashParam(HP_HASHVAL). */
static void CommandSetHashSign(char **arguments)
{
    HCRYPTPROV provider = AcquireAesContext();
    HCRYPTHASH hash = 0;
    HCRYPTKEY key = 0;
    DWORD signatureLength = MAX_BYTES;
    int blobLength = DecodeHex(arguments[2], g_a);
    DecodeHex(arguments[3], g_b);
    REQUIRE(provider != 0, "acquire");
    REQUIRE(ExAdvapiCryptImportKey(provider, g_a, (DWORD)blobLength, 0, 0, &key), "import-private");
    REQUIRE(ExAdvapiCryptCreateHash(provider, ParseAlgorithm(arguments[1]), 0, 0, &hash), "create-hash");
    REQUIRE(ExAdvapiCryptSetHashParam(hash, HP_HASHVAL, g_b, 0), "set-hashval");
    REQUIRE(ExAdvapiCryptSignHashA(hash, AT_KEYEXCHANGE, NULL, 0, g_out, &signatureLength), "sign");
    ExAdvapiCryptDestroyHash(hash);
    ExAdvapiCryptDestroyKey(key);
    ExAdvapiCryptReleaseContext(provider, 0);
    printf("OK "); PrintHex(g_out, signatureLength); printf("\n");
}

static void CommandDuplicateHash(char **arguments)
{
    HCRYPTPROV provider = AcquireAesContext();
    HCRYPTHASH hash = 0, copy = 0;
    DWORD length1 = 64, length2 = 64;
    int dataLength1 = DecodeHex(arguments[2], g_a), dataLength2 = DecodeHex(arguments[3], g_b);
    REQUIRE(provider != 0, "acquire");
    REQUIRE(ExAdvapiCryptCreateHash(provider, ParseAlgorithm(arguments[1]), 0, 0, &hash), "create-hash");
    REQUIRE(ExAdvapiCryptHashData(hash, g_a, (DWORD)dataLength1, 0), "hash-1");
    REQUIRE(ExAdvapiCryptDuplicateHash(hash, NULL, 0, &copy), "duplicate");
    REQUIRE(ExAdvapiCryptHashData(hash, g_b, (DWORD)dataLength2, 0), "hash-2");
    REQUIRE(ExAdvapiCryptGetHashParam(hash, HP_HASHVAL, g_out, &length1, 0), "value-1");
    REQUIRE(ExAdvapiCryptGetHashParam(copy, HP_HASHVAL, g_out2, &length2, 0), "value-2");
    ExAdvapiCryptDestroyHash(copy);
    ExAdvapiCryptDestroyHash(hash);
    ExAdvapiCryptReleaseContext(provider, 0);
    printf("OK "); PrintHex(g_out, length1); printf(" "); PrintHex(g_out2, length2); printf("\n");
}

static void CommandProviderParameters(void)
{
    HCRYPTPROV provider = AcquireAesContext();
    DWORD length = sizeof(g_out), flags = CRYPT_FIRST;
    REQUIRE(provider != 0, "acquire");
    REQUIRE(ExAdvapiCryptGetProvParam(provider, PP_NAME, g_out, &length, 0), "pp-name");
    printf("OK %s|", (char *)g_out);
    for (;;) {
        length = sizeof(g_out);
        if (!ExAdvapiCryptGetProvParam(provider, PP_ENUMALGS_EX, g_out, &length, flags)) break;
        printf("%s,", (char *)g_out + 24);
        flags = 0;
    }
    printf("|0x%08lx\n", (unsigned long)GetLastError());     /* ERROR_NO_MORE_ITEMS */
    ExAdvapiCryptReleaseContext(provider, 0);
}

/* The routing contract: native handles go to the native providers; requests
   Windows 2000 can serve are never emulated; our handles never reach them. */
static void CommandRouting(void)
{
    static const WCHAR containerName[] = { 'S', 'P', 'P', 0 };
    static const WCHAR otherProvider[] = { 'O', 't', 'h', 'e', 'r', 0 };
    HCRYPTPROV native = 0, ours = 0, refused = 1;
    HCRYPTHASH nativeHash = 0;
    int before;
    BYTE random[16];
    DWORD refCount = 0;

    before = g_nativeCalls;
    REQUIRE(ExAdvapiCryptAcquireContextW(&native, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT), "native-acquire");
    REQUIRE(native == 0x5000 && g_nativeCalls == before + 1, "native-acquire-routed");
    REQUIRE(ExAdvapiCryptGenRandom(native, 16, random) && g_nativeCalls == before + 2, "native-genrandom-routed");
    REQUIRE(ExAdvapiCryptCreateHash(native, CALG_SHA1, 0, 0, &nativeHash) && g_nativeCalls == before + 3, "native-hash-routed");

    /* Persistent containers and foreign provider names are not emulated:
       the native error is returned unchanged. */
    REQUIRE(!ExAdvapiCryptAcquireContextW(&refused, containerName, NULL, PROV_RSA_AES, 0) &&
            GetLastError() == NTE_PROV_TYPE_NOT_DEF, "container-not-emulated");
    REQUIRE(!ExAdvapiCryptAcquireContextW(&refused, NULL, otherProvider, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) &&
            GetLastError() == NTE_PROV_TYPE_NOT_DEF, "foreign-name-not-emulated");

    ours = AcquireAesContext();
    REQUIRE(ours != 0 && ours != 0x5000, "aes-acquire");
    before = g_nativeCalls;
    REQUIRE(ExAdvapiCryptGenRandom(ours, 16, random) && g_nativeCalls == before, "aes-genrandom-not-native");
    /* AddRef: the context survives one release, not two. */
    REQUIRE(ExAdvapiCryptContextAddRef(ours, NULL, 0), "addref");
    REQUIRE(ExAdvapiCryptReleaseContext(ours, 0), "release-1");
    REQUIRE(ExAdvapiCryptGenRandom(ours, 16, random), "alive-after-release-1");
    REQUIRE(ExAdvapiCryptReleaseContext(ours, 0), "release-2");
    before = g_nativeCalls;
    REQUIRE(!ExAdvapiCryptGenRandom(ours, 16, random) && g_nativeCalls == before + 1, "dead-handle-goes-native");
    (void)refCount;
    printf("OK\n");
}

/* DERIVE: CryptDeriveKey (MSDN's rule) checked through the key it yields. */
static void CommandDerive(char **arguments)
{
    HCRYPTPROV provider = AcquireAesContext();
    HCRYPTHASH hash = 0;
    HCRYPTKEY key = 0;
    ALG_ID hashAlgorithm = ParseAlgorithm(arguments[1]), aesAlgorithm = ParseAlgorithm(arguments[2]);
    DWORD flags = (DWORD)strtoul(arguments[3], NULL, 0);
    int dataLength = DecodeHex(arguments[4], g_a), plainLength = DecodeHex(arguments[5], g_out);
    DWORD length = (DWORD)plainLength, valueLength = sizeof(g_out2);
    REQUIRE(provider != 0, "acquire");
    REQUIRE(ExAdvapiCryptCreateHash(provider, hashAlgorithm, 0, 0, &hash), "create-hash");
    REQUIRE(ExAdvapiCryptHashData(hash, g_a, (DWORD)dataLength, 0), "hash-data");
    if (!ExAdvapiCryptDeriveKey(provider, aesAlgorithm, hash, flags, &key)) {
        printf("ERR 0x%08lx\n", (unsigned long)GetLastError());
        ExAdvapiCryptDestroyHash(hash);
        ExAdvapiCryptReleaseContext(provider, 0);
        return;
    }
    /* The derivation finishes the hash: more data is refused. */
    REQUIRE(!ExAdvapiCryptHashData(hash, g_a, 1, 0) && GetLastError() == NTE_BAD_HASH_STATE, "hash-finished");
    REQUIRE(ExAdvapiCryptGetHashParam(hash, HP_HASHVAL, g_out2, &valueLength, 0), "hash-value");
    REQUIRE(ExAdvapiCryptEncrypt(key, 0, TRUE, 0, g_out, &length, sizeof(g_out)), "encrypt");
    printf("OK "); PrintHex(g_out, length); printf(" "); PrintHex(g_out2, valueLength); printf("\n");
    ExAdvapiCryptDestroyKey(key);
    ExAdvapiCryptDestroyHash(hash);
    ExAdvapiCryptReleaseContext(provider, 0);
}

/* HASHKEY: CryptHashSessionKey of a PLAINTEXTKEYBLOB-imported AES key. */
static void CommandHashSessionKey(char **arguments)
{
    HCRYPTPROV provider = AcquireAesContext();
    HCRYPTHASH hash = 0;
    HCRYPTKEY key = 0;
    ALG_ID hashAlgorithm = ParseAlgorithm(arguments[1]), aesAlgorithm = ParseAlgorithm(arguments[2]);
    int keyLength = DecodeHex(arguments[3], g_a);
    DWORD flags = (DWORD)strtoul(arguments[4], NULL, 0), length = sizeof(g_out);
    BYTE blob[12 + 32];
    REQUIRE(provider != 0 && keyLength > 0 && keyLength <= 32, "acquire");
    /* PLAINTEXTKEYBLOB: BLOBHEADER { 8, 2, 0, algid } + DWORD length + key */
    blob[0] = PLAINTEXTKEYBLOB; blob[1] = CUR_BLOB_VERSION; blob[2] = 0; blob[3] = 0;
    memcpy(blob + 4, &aesAlgorithm, 4);
    memcpy(blob + 8, &keyLength, 4);
    memcpy(blob + 12, g_a, (size_t)keyLength);
    REQUIRE(ExAdvapiCryptImportKey(provider, blob, 12 + (DWORD)keyLength, 0, 0, &key), "import");
    REQUIRE(ExAdvapiCryptCreateHash(provider, hashAlgorithm, 0, 0, &hash), "create-hash");
    if (!ExAdvapiCryptHashSessionKey(hash, key, flags)) {
        printf("ERR 0x%08lx\n", (unsigned long)GetLastError());
    } else {
        REQUIRE(ExAdvapiCryptGetHashParam(hash, HP_HASHVAL, g_out, &length, 0), "hash-value");
        printf("OK "); PrintHex(g_out, length); printf("\n");
    }
    ExAdvapiCryptDestroyHash(hash);
    ExAdvapiCryptDestroyKey(key);
    ExAdvapiCryptReleaseContext(provider, 0);
}

static BOOL ImportAesKey(HCRYPTPROV provider, const BYTE *material, int length, HCRYPTKEY *key)
{
    BYTE blob[12 + 32];
    ALG_ID algorithm = length == 16 ? CALG_AES_128 : length == 24 ? CALG_AES_192 : CALG_AES_256;
    if (length != 16 && length != 24 && length != 32) return FALSE;
    blob[0] = PLAINTEXTKEYBLOB; blob[1] = CUR_BLOB_VERSION; blob[2] = 0; blob[3] = 0;
    memcpy(blob + 4, &algorithm, 4);
    memcpy(blob + 8, &length, 4);
    memcpy(blob + 12, material, (size_t)length);
    return ExAdvapiCryptImportKey(provider, blob, 12 + (DWORD)length, 0, 0, key);
}

/* HMAC: Office 2010's licensing client authenticates the service's answers
   with CALG_HMAC keyed by its AES-256 session key (MSO.DLL 0x390895eb). */
static void CommandHmac(char **arguments)
{
    static BYTE inner[256], outer[256];
    HCRYPTPROV provider = AcquireAesContext();
    HCRYPTHASH hash = 0, copy = 0;
    HCRYPTKEY key = 0;
    EX_HMAC_INFO info;
    int keyLength = DecodeHex(arguments[2], g_a), dataLength = DecodeHex(arguments[3], g_b);
    int innerLength = strcmp(arguments[4], "-") ? DecodeHex(arguments[4], inner) : 0;
    int outerLength = strcmp(arguments[5], "-") ? DecodeHex(arguments[5], outer) : 0;
    DWORD length = sizeof(g_out), copyLength = sizeof(g_out2), size = 0, sizeLength = 4;
    REQUIRE(provider != 0, "acquire");
    REQUIRE(ImportAesKey(provider, g_a, keyLength, &key), "import-key");
    REQUIRE(ExAdvapiCryptCreateHash(provider, CALG_HMAC, key, 0, &hash), "create-hmac");
    /* Data before HP_HMAC_INFO is refused: the HMAC is not set up yet. */
    REQUIRE(!ExAdvapiCryptHashData(hash, g_b, 1, 0) && GetLastError() == NTE_BAD_HASH_STATE, "data-before-info");
    info.HashAlgid = ParseAlgorithm(arguments[1]);
    info.pbInnerString = innerLength ? inner : NULL; info.cbInnerString = (DWORD)innerLength;
    info.pbOuterString = outerLength ? outer : NULL; info.cbOuterString = (DWORD)outerLength;
    if (!ExAdvapiCryptSetHashParam(hash, HP_HMAC_INFO, (const BYTE *)&info, 0)) {
        printf("ERR 0x%08lx\n", (unsigned long)GetLastError());
        ExAdvapiCryptDestroyHash(hash); ExAdvapiCryptDestroyKey(key); ExAdvapiCryptReleaseContext(provider, 0);
        return;
    }
    /* The key can go: the HMAC keeps its own copy of the material. */
    REQUIRE(ExAdvapiCryptDestroyKey(key), "destroy-key");
    REQUIRE(ExAdvapiCryptHashData(hash, g_b, (DWORD)(dataLength / 2), 0), "hash-first-half");
    REQUIRE(ExAdvapiCryptDuplicateHash(hash, NULL, 0, &copy), "duplicate");
    REQUIRE(ExAdvapiCryptHashData(hash, g_b + dataLength / 2, (DWORD)(dataLength - dataLength / 2), 0), "hash-rest");
    REQUIRE(ExAdvapiCryptHashData(copy, g_b + dataLength / 2, (DWORD)(dataLength - dataLength / 2), 0), "copy-rest");
    REQUIRE(ExAdvapiCryptGetHashParam(hash, HP_HASHSIZE, (BYTE *)&size, &sizeLength, 0), "hash-size");
    REQUIRE(ExAdvapiCryptGetHashParam(hash, HP_HASHVAL, g_out, &length, 0), "hash-value");
    REQUIRE(ExAdvapiCryptGetHashParam(copy, HP_HASHVAL, g_out2, &copyLength, 0), "copy-value");
    printf("OK "); PrintHex(g_out, length); printf(" %lu ", (unsigned long)size); PrintHex(g_out2, copyLength); printf("\n");
    ExAdvapiCryptDestroyHash(copy);
    ExAdvapiCryptDestroyHash(hash);
    ExAdvapiCryptReleaseContext(provider, 0);
}

/* MSOSESSION: Office 2010's licensing client sets up its encrypted session
   with the Software Protection service exactly like this (MSO.DLL
   0x3908856b, recovered with Ghidra): it keeps the AES-256 key and sends the
   SIMPLEBLOB (behind a 16-byte header) to the service. */
static void CommandMsoSession(char **arguments)
{
    HCRYPTPROV provider = 0;
    HCRYPTKEY sessionKey = 0, serviceKey = 0;
    int blobLength = DecodeHex(arguments[1], g_a), dataLength = DecodeHex(arguments[2], g_out2);
    DWORD exportLength = 0, length = (DWORD)dataLength;
    REQUIRE(ExAdvapiCryptAcquireContextA(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "acquire-ansi");
    REQUIRE(ExAdvapiCryptGenKey(provider, CALG_AES_256, CRYPT_EXPORTABLE, &sessionKey), "genkey-aes256");
    REQUIRE(ExAdvapiCryptImportKey(provider, g_a, (DWORD)blobLength, 0, 0, &serviceKey), "import-publickeyblob");
    REQUIRE(ExAdvapiCryptExportKey(sessionKey, serviceKey, SIMPLEBLOB, 0, NULL, &exportLength), "export-size");
    REQUIRE(exportLength <= sizeof(g_out), "export-size-fits");
    REQUIRE(ExAdvapiCryptExportKey(sessionKey, serviceKey, SIMPLEBLOB, 0, g_out, &exportLength), "export");
    REQUIRE(ExAdvapiCryptEncrypt(sessionKey, 0, TRUE, 0, g_out2, &length, sizeof(g_out2)), "encrypt");
    printf("OK "); PrintHex(g_out, exportLength); printf(" "); PrintHex(g_out2, length); printf("\n");
    ExAdvapiCryptDestroyKey(serviceKey);
    ExAdvapiCryptDestroyKey(sessionKey);
    ExAdvapiCryptReleaseContext(provider, 0);
}

/* SETPROVPARAM: a verification context has no settable parameter; a native
   handle still reaches the native routine; mixing handles is refused. */
static void CommandSetProvParam(void)
{
    HCRYPTPROV provider = AcquireAesContext(), native = 0;
    HCRYPTHASH hash = 0, nativeHash = 0;
    HCRYPTKEY derived = 0;
    BYTE byte = 0;
    int before;
    REQUIRE(provider != 0, "acquire");
    REQUIRE(!ExAdvapiCryptSetProvParam(provider, 8 /* PP_KEYSET_SEC_DESCR */, &byte, 0) &&
            GetLastError() == NTE_BAD_TYPE, "keyset-descriptor-refused");
    REQUIRE(!ExAdvapiCryptSetProvParam(provider, 8, &byte, 0x80000000) && GetLastError() == NTE_BAD_FLAGS,
            "bad-flags");
    REQUIRE(ExAdvapiCryptAcquireContextW(&native, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT), "native");
    before = g_nativeCalls;
    REQUIRE(ExAdvapiCryptSetProvParam(native, 8, &byte, 0) && g_nativeCalls == before + 1, "native-routed");
    /* A native hash cannot feed our provider's derivation, nor ours a native one. */
    REQUIRE(ExAdvapiCryptCreateHash(native, CALG_SHA1, 0, 0, &nativeHash), "native-hash");
    REQUIRE(!ExAdvapiCryptDeriveKey(provider, CALG_AES_128, nativeHash, 0, &derived) &&
            GetLastError() == NTE_BAD_HASH, "native-hash-refused");
    REQUIRE(ExAdvapiCryptCreateHash(provider, CALG_SHA1, 0, 0, &hash), "our-hash");
    before = g_nativeCalls;
    REQUIRE(!ExAdvapiCryptDeriveKey(native, CALG_AES_128, hash, 0, &derived) &&
            GetLastError() == NTE_BAD_HASH && g_nativeCalls == before, "our-hash-never-native");
    REQUIRE(!ExAdvapiCryptDeriveKey(provider, 0x6801 /* CALG_RC4 */, hash, 0, &derived) &&
            GetLastError() == NTE_BAD_ALGID, "legacy-cipher-refused");
    REQUIRE(!ExAdvapiCryptDeriveKey(provider, CALG_AES_128, hash, 192u << 16, &derived) &&
            GetLastError() == NTE_BAD_FLAGS, "wrong-length-refused");
    REQUIRE(!ExAdvapiCryptDeriveKey(provider, CALG_AES_128, hash, CRYPT_UPDATE_KEY, &derived) &&
            GetLastError() == NTE_BAD_FLAGS, "update-key-refused");
    ExAdvapiCryptDestroyHash(hash);
    ExAdvapiCryptReleaseContext(provider, 0);
    printf("OK\n");
}

/*---------------------------------------------------------------------------
  Concurrency stress (osppsvc is a multi-threaded RPC server).
---------------------------------------------------------------------------*/
typedef struct {
    ALG_ID algorithm;
    const BYTE *blob; DWORD blobLength;
    const BYTE *data; DWORD dataLength;
    const BYTE *signature; DWORD signatureLength;
    volatile int failures;
} STRESS_INPUT;

static void *StressVerifier(void *argument)
{
    STRESS_INPUT *input = (STRESS_INPUT *)argument;
    int round;
    for (round = 0; round < 150; round++) {
        HCRYPTPROV provider = 0;
        HCRYPTHASH hash = 0;
        HCRYPTKEY key = 0;
        BOOL ok = ExAdvapiCryptAcquireContextW(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) &&
                  ExAdvapiCryptCreateHash(provider, input->algorithm, 0, 0, &hash) &&
                  ExAdvapiCryptImportKey(provider, input->blob, input->blobLength, 0, CRYPT_OAEP, &key) &&
                  ExAdvapiCryptHashData(hash, input->data, input->dataLength, 0) &&
                  ExAdvapiCryptVerifySignatureA(hash, input->signature, input->signatureLength, key, NULL, 0);
        if (key) ExAdvapiCryptDestroyKey(key);
        if (hash) ExAdvapiCryptDestroyHash(hash);
        if (provider) ExAdvapiCryptReleaseContext(provider, 0);
        if (!ok) __sync_fetch_and_add(&input->failures, 1);
    }
    return NULL;
}

/* Probe the registry with values that are not ours (must all be routed to
   the native stub, never crash) while creating and destroying our own. */
static void *StressChurn(void *argument)
{
    STRESS_INPUT *input = (STRESS_INPUT *)argument;
    int round;
    for (round = 0; round < 3000; round++) {
        HCRYPTPROV provider = 0;
        HCRYPTHASH hash = 0;
        BYTE value[64];
        DWORD length = sizeof(value);
        ExAdvapiCryptDestroyHash((HCRYPTHASH)(0x10000 + round * 8));      /* foreign: goes native */
        if (!ExAdvapiCryptAcquireContextW(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) ||
            !ExAdvapiCryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash) ||
            !ExAdvapiCryptHashData(hash, value, 7, 0) ||
            !ExAdvapiCryptGetHashParam(hash, HP_HASHVAL, value, &length, 0) ||
            !ExAdvapiCryptDestroyHash(hash) ||
            !ExAdvapiCryptReleaseContext(provider, 0))
            __sync_fetch_and_add(&input->failures, 1);
        /* A destroyed handle must now be unknown to the provider. */
        if (ExAdvapiCryptDestroyHash(hash)) __sync_fetch_and_add(&input->failures, 1);
    }
    return NULL;
}

static void CommandStress(char **arguments)
{
    pthread_t threads[10];
    STRESS_INPUT input;
    int i;
    input.algorithm = ParseAlgorithm(arguments[1]);
    input.blobLength = (DWORD)DecodeHex(arguments[2], g_a);      input.blob = g_a;
    input.dataLength = (DWORD)DecodeHex(arguments[3], g_b);      input.data = g_b;
    input.signatureLength = (DWORD)DecodeHex(arguments[4], g_c); input.signature = g_c;
    input.failures = 0;
    for (i = 0; i < 8; i++) pthread_create(&threads[i], NULL, StressVerifier, &input);
    for (i = 8; i < 10; i++) pthread_create(&threads[i], NULL, StressChurn, &input);
    for (i = 0; i < 10; i++) pthread_join(threads[i], NULL);
    if (input.failures != 0) printf("ERR stress %d\n", input.failures);
    else printf("OK\n");
}

/*---------------------------------------------------------------------------
  The advapi32 the provider runs against (exadvapi_cryptoapi.c reaches the
  genuine CryptoAPI through GetModuleHandleW/GetProcAddress):

    augmented (default)  ExWrapper's advapi32: the CryptoAPI names forward to
                         the dispatcher itself, the genuine routines live at
                         the ordinal-only aliases 1100..1128;
    plain                an advapi32 that does not forward CryptoAPI: the
                         names are the genuine routines, there are no aliases;
    broken               a forwarding advapi32 without its aliases -- the
                         names lead back to the dispatcher, which must refuse
                         (NTE_PROVIDER_DLL_FAIL) instead of recursing.

  The "genuine routines" are win32_hostshim.c's stand-ins for the Windows
  2000 CryptoAPI (PROV_RSA_FULL only).
---------------------------------------------------------------------------*/
typedef struct { const char *name; void *address; } HOST_EXPORT;
void HostRegisterModule(const char *baseName, const HOST_EXPORT *exports);

BOOL CryptAcquireContextA(HCRYPTPROV *, LPCSTR, LPCSTR, DWORD, DWORD);
BOOL CryptAcquireContextW(HCRYPTPROV *, LPCWSTR, LPCWSTR, DWORD, DWORD);
BOOL CryptReleaseContext(HCRYPTPROV, DWORD);
BOOL CryptContextAddRef(HCRYPTPROV, DWORD *, DWORD);
BOOL CryptGenRandom(HCRYPTPROV, DWORD, BYTE *);
BOOL CryptGetProvParam(HCRYPTPROV, DWORD, BYTE *, DWORD *, DWORD);
BOOL CryptSetProvParam(HCRYPTPROV, DWORD, const BYTE *, DWORD);
BOOL CryptCreateHash(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *);
BOOL CryptHashData(HCRYPTHASH, const BYTE *, DWORD, DWORD);
BOOL CryptHashSessionKey(HCRYPTHASH, HCRYPTKEY, DWORD);
BOOL CryptGetHashParam(HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD);
BOOL CryptSetHashParam(HCRYPTHASH, DWORD, const BYTE *, DWORD);
BOOL CryptDuplicateHash(HCRYPTHASH, DWORD *, DWORD, HCRYPTHASH *);
BOOL CryptDestroyHash(HCRYPTHASH);
BOOL CryptGenKey(HCRYPTPROV, ALG_ID, DWORD, HCRYPTKEY *);
BOOL CryptDeriveKey(HCRYPTPROV, ALG_ID, HCRYPTHASH, DWORD, HCRYPTKEY *);
BOOL CryptImportKey(HCRYPTPROV, const BYTE *, DWORD, HCRYPTKEY, DWORD, HCRYPTKEY *);
BOOL CryptExportKey(HCRYPTKEY, HCRYPTKEY, DWORD, DWORD, BYTE *, DWORD *);
BOOL CryptDuplicateKey(HCRYPTKEY, DWORD *, DWORD, HCRYPTKEY *);
BOOL CryptGetKeyParam(HCRYPTKEY, DWORD, BYTE *, DWORD *, DWORD);
BOOL CryptSetKeyParam(HCRYPTKEY, DWORD, const BYTE *, DWORD);
BOOL CryptGetUserKey(HCRYPTPROV, DWORD, HCRYPTKEY *);
BOOL CryptDestroyKey(HCRYPTKEY);
BOOL CryptEncrypt(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *, DWORD);
BOOL CryptDecrypt(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *);
BOOL CryptSignHashA(HCRYPTHASH, DWORD, LPCSTR, DWORD, BYTE *, DWORD *);
BOOL CryptSignHashW(HCRYPTHASH, DWORD, LPCWSTR, DWORD, BYTE *, DWORD *);
BOOL CryptVerifySignatureA(HCRYPTHASH, const BYTE *, DWORD, HCRYPTKEY, LPCSTR, DWORD);
BOOL CryptVerifySignatureW(HCRYPTHASH, const BYTE *, DWORD, HCRYPTKEY, LPCWSTR, DWORD);

/* In EX_NATIVE_CRYPTO_ROUTINE order: name, genuine stand-in, dispatcher entry. */
#define ROUTINE(name) { #name, (void *)name, (void *)ExAdvapi##name }
static const struct { const char *name; void *genuine; void *dispatcher; } Routines[ExNativeCryptoRoutineCount] = {
    ROUTINE(CryptAcquireContextA), ROUTINE(CryptAcquireContextW), ROUTINE(CryptReleaseContext),
    ROUTINE(CryptContextAddRef), ROUTINE(CryptGenRandom), ROUTINE(CryptGetProvParam),
    ROUTINE(CryptSetProvParam), ROUTINE(CryptCreateHash), ROUTINE(CryptHashData),
    ROUTINE(CryptHashSessionKey), ROUTINE(CryptGetHashParam), ROUTINE(CryptSetHashParam),
    ROUTINE(CryptDuplicateHash), ROUTINE(CryptDestroyHash), ROUTINE(CryptGenKey), ROUTINE(CryptDeriveKey),
    ROUTINE(CryptImportKey), ROUTINE(CryptExportKey), ROUTINE(CryptDuplicateKey), ROUTINE(CryptGetKeyParam),
    ROUTINE(CryptSetKeyParam), ROUTINE(CryptGetUserKey), ROUTINE(CryptDestroyKey), ROUTINE(CryptEncrypt),
    ROUTINE(CryptDecrypt), ROUTINE(CryptSignHashA), ROUTINE(CryptSignHashW), ROUTINE(CryptVerifySignatureA),
    ROUTINE(CryptVerifySignatureW) };

static HOST_EXPORT g_advapiExports[2 * ExNativeCryptoRoutineCount + 1];
static char        g_aliasNames[ExNativeCryptoRoutineCount][16];
static const char *g_advapiMode = "augmented";

static void RegisterAdvapi32(void)
{
    const char *mode = getenv("AESPROV_ADVAPI32");
    int i, count = 0;
    if (mode != NULL && *mode != 0) g_advapiMode = mode;
    for (i = 0; i < ExNativeCryptoRoutineCount; i++) {
        BOOL forwarding = strcmp(g_advapiMode, "plain") != 0;
        g_advapiExports[count].name = Routines[i].name;
        g_advapiExports[count++].address = forwarding ? Routines[i].dispatcher : Routines[i].genuine;
        if (strcmp(g_advapiMode, "augmented") == 0) {
            snprintf(g_aliasNames[i], sizeof(g_aliasNames[i]), "#%d", EX_NATIVE_CRYPTO_FIRST_ALIAS_ORDINAL + i);
            g_advapiExports[count].name = g_aliasNames[i];
            g_advapiExports[count++].address = Routines[i].genuine;
        }
    }
    g_advapiExports[count].name = NULL;
    HostRegisterModule("advapi32.dll", g_advapiExports);
}

/* NATIVEPATH: which genuine routine each EX_NATIVE_CRYPTO_ROUTINE resolves to
   ("G" genuine stand-in, "-" refused, "?" anything else -- a bug), then the
   outcome of a PROV_RSA_FULL acquisition through the dispatcher. */
static void CommandNativePath(void)
{
    char map[ExNativeCryptoRoutineCount + 1];
    HCRYPTPROV provider = 0;
    BOOL acquired;
    int i;
    for (i = 0; i < ExNativeCryptoRoutineCount; i++) {
        void *address = ExAdvapiNativeCryptoRoutine((EX_NATIVE_CRYPTO_ROUTINE)i);
        map[i] = address == Routines[i].genuine ? 'G' : address == NULL ? '-' : '?';
    }
    map[ExNativeCryptoRoutineCount] = 0;
    acquired = ExAdvapiCryptAcquireContextW(&provider, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
    printf("OK %s %s %d 0x%08lx\n", g_advapiMode, map, acquired ? 1 : 0,
           acquired ? 0UL : (unsigned long)GetLastError());
}

int main(void)
{
    static char line[1 << 20];
    setvbuf(stdout, NULL, _IOLBF, 0);
    RegisterAdvapi32();
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *arguments[16];
        int count = 0;
        char *token = strtok(line, " \r\n");
        while (token != NULL && count < 16) { arguments[count++] = token; token = strtok(NULL, " \r\n"); }
        if (count == 0) { printf("ERR empty\n"); continue; }
        if      (!strcmp(arguments[0], "HASH") && count == 3)        CommandHash(arguments);
        else if (!strcmp(arguments[0], "VERIFY") && count == 5)      CommandVerify(arguments);
        else if (!strcmp(arguments[0], "SIGN") && count == 4)        CommandSign(arguments);
        else if (!strcmp(arguments[0], "UNWRAP") && count == 5)      CommandUnwrap(arguments);
        else if (!strcmp(arguments[0], "PLAINENC") && count == 4)    CommandPlainEncrypt(arguments);
        else if (!strcmp(arguments[0], "GENEXPORT") && count == 4)   CommandGenerateExport(arguments);
        else if (!strcmp(arguments[0], "MULTIDEC") && count == 4)    CommandMultiDecrypt(arguments);
        else if (!strcmp(arguments[0], "SETHASHSIGN") && count == 4) CommandSetHashSign(arguments);
        else if (!strcmp(arguments[0], "DUPHASH") && count == 4)     CommandDuplicateHash(arguments);
        else if (!strcmp(arguments[0], "PROVPARAM"))                 CommandProviderParameters();
        else if (!strcmp(arguments[0], "ROUTING"))                   CommandRouting();
        else if (!strcmp(arguments[0], "STRESS") && count == 5)      CommandStress(arguments);
        else if (!strcmp(arguments[0], "DERIVE") && count == 6)      CommandDerive(arguments);
        else if (!strcmp(arguments[0], "HASHKEY") && count == 5)     CommandHashSessionKey(arguments);
        else if (!strcmp(arguments[0], "SETPROVPARAM"))              CommandSetProvParam();
        else if (!strcmp(arguments[0], "MSOSESSION") && count == 3)  CommandMsoSession(arguments);
        else if (!strcmp(arguments[0], "HMAC") && count == 6)        CommandHmac(arguments);
        else if (!strcmp(arguments[0], "NATIVEPATH"))                CommandNativePath();
        else printf("ERR badcommand\n");
    }
    return 0;
}
