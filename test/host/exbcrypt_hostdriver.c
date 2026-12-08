/*===========================================================================
  exbcrypt_hostdriver.c -- host-side command driver for ExBcrypt (Bcrypt.dll,
                           modules/exbcrypt/exbcrypt.c), the Windows 2000
                           implementation of the CNG hashing/RSA-verify surface
                           Office 2010's Software Protection Platform resolves.

  Host-test only; never part of a Windows build. test/host/exbcrypt_hosttest.py
  runs this program and checks every answer against independent references
  (Python's hashlib / hmac and the "cryptography" package).

  The module is compiled 32-bit (-m32): its data model is then ILP32, exactly
  the i386 Windows 2000 target's, so ULONG/DWORD/pointers have the sizes the
  code is written for. The kernel32/advapi32 services the module calls come
  from the shared host stand-ins in test/host/win32_hostshim.c (the same file
  the PROV_RSA_AES provider suite uses).

  Commands (hex arguments, "-" = empty); replies "OK ...", "STATUS 0x<NTSTATUS>"
  or "ERR 0x<NTSTATUS or GetLastError code>":
    HASH      <alg> <data>                one-shot: open/create/hash/finish
    CHUNKED   <alg> <chunkBytes> <data>   the same data fed in chunks
    CALLEROBJ <alg> <data>                hash object in caller memory, sized by
                                          BCryptGetProperty("ObjectLength") --
                                          the way CNG callers normally use it
    HMAC      <alg> <key> <data>          BCryptCreateHash with a secret
    DUP       <alg> <data1> <data2>       BCryptDuplicateHash after data1; prints
                                          digest(data1) and digest(data1||data2)
    ONESHOT   <alg> <key> <data>          BCryptHash (key "-" = plain digest)
    PROP      <alg> <property>            BCryptGetProperty -> 32-bit value
    PROPSIZE  <alg> <property>            size query (NULL output buffer)
    PROPSMALL <alg> <property>            output buffer of 3 bytes
    SMALLOUT  <alg>                       BCryptFinishHash into digest-1 bytes
    OPEN      <alg>                       status of BCryptOpenAlgorithmProvider
    BADHANDLES                            calls with NULL / foreign handles
    IMPORT    <rsaPublicKeyDer> [oid]     ExRsaImportPublicKeyInfoEx2 (crypt32's
                                          contract): "OK", or "ERR 0x<GetLastError>";
                                          the key info's algorithm OID defaults to
                                          szOID_RSA_RSA, "-" = NULL
    VERIFY    <padAlg> <rsaPublicKeyDer> <digest> <signature> [flags]
              import + BCryptVerifySignature; flags (hex) default to
              BCRYPT_PAD_PKCS1 (2); padAlg "-" = padding info whose pszAlgId
              is NULL, padAlg "NULLINFO" = no padding info at all
    RANDOM    <byteCount>                 BCryptGenRandom
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "excore.h"

/*---------------------------------------------------------------------------
  The ExBcrypt entry points under test (declared here exactly as the module
  defines them; the module itself has no header).
---------------------------------------------------------------------------*/
NTSTATUS WINAPI BCryptOpenAlgorithmProvider(void **algorithmHandle, const WCHAR *algorithmId,
                                            const WCHAR *implementation, ULONG flags);
NTSTATUS WINAPI BCryptCloseAlgorithmProvider(void *algorithmHandle, ULONG flags);
NTSTATUS WINAPI BCryptGetProperty(void *object, const WCHAR *property, BYTE *output,
                                  ULONG outputBytes, ULONG *resultBytes, ULONG flags);
NTSTATUS WINAPI BCryptCreateHash(void *algorithmHandle, void **hashHandle, BYTE *hashObject,
                                 ULONG hashObjectBytes, BYTE *secret, ULONG secretBytes, ULONG flags);
NTSTATUS WINAPI BCryptHashData(void *hashHandle, BYTE *input, ULONG inputBytes, ULONG flags);
NTSTATUS WINAPI BCryptFinishHash(void *hashHandle, BYTE *output, ULONG outputBytes, ULONG flags);
NTSTATUS WINAPI BCryptDestroyHash(void *hashHandle);
NTSTATUS WINAPI BCryptDuplicateHash(void *hashHandle, void **newHashHandle, BYTE *hashObject,
                                    ULONG hashObjectBytes, ULONG flags);
NTSTATUS WINAPI BCryptHash(void *algorithmHandle, BYTE *secret, ULONG secretBytes,
                           BYTE *input, ULONG inputBytes, BYTE *output, ULONG outputBytes);
NTSTATUS WINAPI BCryptGenRandom(void *algorithmHandle, BYTE *buffer, ULONG bufferBytes, ULONG flags);
NTSTATUS WINAPI BCryptVerifySignature(void *keyHandle, void *paddingInfo, BYTE *digest, ULONG digestBytes,
                                      BYTE *signature, ULONG signatureBytes, ULONG flags);
NTSTATUS WINAPI BCryptDestroyKey(void *keyHandle);
BOOL     WINAPI ExRsaImportPublicKeyInfoEx2(DWORD encodingType, void *publicKeyInfo, DWORD flags,
                                            void *auxiliaryInfo, void **keyHandle);
DWORD    WINAPI GetLastError(void);              /* from win32_hostshim.c */

#define BCRYPT_PAD_PKCS1 0x00000002u

/* wincrypt.h CERT_PUBLIC_KEY_INFO and bcrypt.h BCRYPT_PKCS1_PADDING_INFO, laid
   out as on the 32-bit target. */
typedef struct { DWORD cbData; BYTE *pbData; }                          HOST_CRYPT_BLOB;
typedef struct { char *pszObjId; HOST_CRYPT_BLOB Parameters; }          HOST_CRYPT_ALGORITHM_ID;
typedef struct { DWORD cbData; BYTE *pbData; DWORD cUnusedBits; }       HOST_CRYPT_BIT_BLOB;
typedef struct { HOST_CRYPT_ALGORITHM_ID Algorithm; HOST_CRYPT_BIT_BLOB PublicKey; } HOST_PUBLIC_KEY_INFO;
typedef struct { const WCHAR *pszAlgId; }                               HOST_PKCS1_PADDING_INFO;

/*---------------------------------------------------------------------------
  Protocol helpers.
---------------------------------------------------------------------------*/
#define MAX_TOKEN_BYTES 131072                   /* largest hex argument, decoded */

static BYTE g_argument1[MAX_TOKEN_BYTES], g_argument2[MAX_TOKEN_BYTES],
            g_argument3[MAX_TOKEN_BYTES];
static BYTE g_output1[1024], g_output2[1024];

/* Decode a hex token ("-" = empty) into `out`; returns the byte count. */
static ULONG DecodeHex(const char *token, BYTE *out)
{
    ULONG byteCount = 0;
    if (strcmp(token, "-") == 0) return 0;
    while (token[0] != 0 && token[1] != 0 && byteCount < MAX_TOKEN_BYTES) {
        unsigned value;
        sscanf(token, "%2x", &value);
        out[byteCount++] = (BYTE)value;
        token += 2;
    }
    return byteCount;
}

static void PrintHex(const BYTE *data, ULONG length)
{
    ULONG i;
    if (length == 0) printf("-");
    for (i = 0; i < length; i++) printf("%02x", data[i]);
}

/* Widen an ASCII algorithm/property name into a static WCHAR buffer. */
static const WCHAR *Widen(const char *ascii, WCHAR *buffer)
{
    int i;
    for (i = 0; ascii[i] != 0 && i < 63; i++) buffer[i] = (WCHAR)(unsigned char)ascii[i];
    buffer[i] = 0;
    return buffer;
}

#define REPORT_FAILURE(status) \
    do { printf("ERR 0x%08x\n", (unsigned)(status)); return; } while (0)
#define CHECK(call) \
    do { NTSTATUS checkStatus_ = (call); if (checkStatus_ != 0) REPORT_FAILURE(checkStatus_); } while (0)

/* Digest length of an open algorithm, via the API under test. */
static ULONG DigestLength(void *algorithm)
{
    WCHAR name[64]; ULONG value = 0, resultBytes = 0;
    BCryptGetProperty(algorithm, Widen("HashDigestLength", name), (BYTE *)&value,
                      sizeof(value), &resultBytes, 0);
    return value;
}

/*---------------------------------------------------------------------------
  Commands.
---------------------------------------------------------------------------*/
static void CommandHash(const char *algorithmName, const char *dataHex, ULONG chunkBytes,
                        int useCallerObject)
{
    WCHAR name[64]; void *algorithm = NULL, *hash = NULL;
    ULONG dataBytes = DecodeHex(dataHex, g_argument1), digestBytes, offset = 0;
    BYTE *callerObject = NULL; ULONG objectBytes = 0, resultBytes = 0;
    CHECK(BCryptOpenAlgorithmProvider(&algorithm, Widen(algorithmName, name), NULL, 0));
    if (useCallerObject) {
        WCHAR property[64];
        CHECK(BCryptGetProperty(algorithm, Widen("ObjectLength", property), (BYTE *)&objectBytes,
                                sizeof(objectBytes), &resultBytes, 0));
        callerObject = (BYTE *)malloc(objectBytes);
    }
    CHECK(BCryptCreateHash(algorithm, &hash, callerObject, objectBytes, NULL, 0, 0));
    if (chunkBytes == 0) chunkBytes = dataBytes ? dataBytes : 1;
    while (offset < dataBytes) {
        ULONG take = dataBytes - offset < chunkBytes ? dataBytes - offset : chunkBytes;
        CHECK(BCryptHashData(hash, g_argument1 + offset, take, 0));
        offset += take;
    }
    digestBytes = DigestLength(algorithm);
    CHECK(BCryptFinishHash(hash, g_output1, digestBytes, 0));
    CHECK(BCryptDestroyHash(hash));
    CHECK(BCryptCloseAlgorithmProvider(algorithm, 0));
    free(callerObject);
    printf("OK "); PrintHex(g_output1, digestBytes); printf("\n");
}

static void CommandHmac(const char *algorithmName, const char *keyHex, const char *dataHex)
{
    WCHAR name[64]; void *algorithm = NULL, *hash = NULL;
    ULONG keyBytes = DecodeHex(keyHex, g_argument1), dataBytes = DecodeHex(dataHex, g_argument2);
    ULONG digestBytes;
    CHECK(BCryptOpenAlgorithmProvider(&algorithm, Widen(algorithmName, name), NULL, 0));
    CHECK(BCryptCreateHash(algorithm, &hash, NULL, 0, g_argument1, keyBytes, 0));
    if (dataBytes) CHECK(BCryptHashData(hash, g_argument2, dataBytes, 0));
    digestBytes = DigestLength(algorithm);
    CHECK(BCryptFinishHash(hash, g_output1, digestBytes, 0));
    CHECK(BCryptDestroyHash(hash));
    CHECK(BCryptCloseAlgorithmProvider(algorithm, 0));
    printf("OK "); PrintHex(g_output1, digestBytes); printf("\n");
}

static void CommandDuplicate(const char *algorithmName, const char *firstHex, const char *secondHex)
{
    WCHAR name[64]; void *algorithm = NULL, *original = NULL, *copy = NULL;
    ULONG firstBytes = DecodeHex(firstHex, g_argument1), secondBytes = DecodeHex(secondHex, g_argument2);
    ULONG digestBytes;
    CHECK(BCryptOpenAlgorithmProvider(&algorithm, Widen(algorithmName, name), NULL, 0));
    CHECK(BCryptCreateHash(algorithm, &original, NULL, 0, NULL, 0, 0));
    if (firstBytes) CHECK(BCryptHashData(original, g_argument1, firstBytes, 0));
    CHECK(BCryptDuplicateHash(original, &copy, NULL, 0, 0));
    if (secondBytes) CHECK(BCryptHashData(copy, g_argument2, secondBytes, 0));
    digestBytes = DigestLength(algorithm);
    CHECK(BCryptFinishHash(original, g_output1, digestBytes, 0));
    CHECK(BCryptFinishHash(copy, g_output2, digestBytes, 0));
    CHECK(BCryptDestroyHash(original));
    CHECK(BCryptDestroyHash(copy));
    CHECK(BCryptCloseAlgorithmProvider(algorithm, 0));
    printf("OK "); PrintHex(g_output1, digestBytes); printf(" ");
    PrintHex(g_output2, digestBytes); printf("\n");
}

static void CommandOneShot(const char *algorithmName, const char *keyHex, const char *dataHex)
{
    WCHAR name[64]; void *algorithm = NULL;
    ULONG keyBytes = DecodeHex(keyHex, g_argument1), dataBytes = DecodeHex(dataHex, g_argument2);
    ULONG digestBytes;
    CHECK(BCryptOpenAlgorithmProvider(&algorithm, Widen(algorithmName, name), NULL, 0));
    digestBytes = DigestLength(algorithm);
    CHECK(BCryptHash(algorithm, keyBytes ? g_argument1 : NULL, keyBytes, g_argument2, dataBytes,
                     g_output1, digestBytes));
    CHECK(BCryptCloseAlgorithmProvider(algorithm, 0));
    printf("OK "); PrintHex(g_output1, digestBytes); printf("\n");
}

/* mode 0 = normal query, 1 = size query (NULL output), 2 = 3-byte output buffer */
static void CommandProperty(const char *algorithmName, const char *propertyName, int mode)
{
    WCHAR name[64], property[64]; void *algorithm = NULL;
    ULONG value = 0, resultBytes = 0; NTSTATUS status;
    CHECK(BCryptOpenAlgorithmProvider(&algorithm, Widen(algorithmName, name), NULL, 0));
    status = BCryptGetProperty(algorithm, Widen(propertyName, property),
                               mode == 1 ? NULL : (BYTE *)&value,
                               mode == 2 ? 3 : sizeof(value), &resultBytes, 0);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (status != 0) REPORT_FAILURE(status);
    printf("OK %lu %lu\n", (unsigned long)value, (unsigned long)resultBytes);
}

static void CommandSmallOutput(const char *algorithmName)
{
    WCHAR name[64]; void *algorithm = NULL, *hash = NULL; NTSTATUS status;
    CHECK(BCryptOpenAlgorithmProvider(&algorithm, Widen(algorithmName, name), NULL, 0));
    CHECK(BCryptCreateHash(algorithm, &hash, NULL, 0, NULL, 0, 0));
    status = BCryptFinishHash(hash, g_output1, DigestLength(algorithm) - 1, 0);
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    printf("STATUS 0x%08x\n", (unsigned)status);
}

static void CommandOpen(const char *algorithmName)
{
    WCHAR name[64]; void *algorithm = NULL;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&algorithm, Widen(algorithmName, name), NULL, 0);
    if (status == 0) BCryptCloseAlgorithmProvider(algorithm, 0);
    printf("STATUS 0x%08x\n", (unsigned)status);
}

/* NULL and foreign handles must be refused with STATUS_INVALID_PARAMETER and
   must never be dereferenced as if they were ours beyond the tag check. */
static void CommandBadHandles(void)
{
    static ULONG foreignObject[64];                  /* zero-filled, wrong tag */
    WCHAR property[64]; ULONG value, resultBytes; void *hash = NULL;
    printf("STATUS 0x%08x 0x%08x 0x%08x 0x%08x 0x%08x 0x%08x 0x%08x\n",
           (unsigned)BCryptCreateHash(NULL, &hash, NULL, 0, NULL, 0, 0),
           (unsigned)BCryptCreateHash(foreignObject, &hash, NULL, 0, NULL, 0, 0),
           (unsigned)BCryptHashData(foreignObject, g_argument1, 1, 0),
           (unsigned)BCryptFinishHash(foreignObject, g_output1, 64, 0),
           (unsigned)BCryptDestroyHash(NULL),
           (unsigned)BCryptCloseAlgorithmProvider(foreignObject, 0),
           (unsigned)BCryptGetProperty(foreignObject, Widen("HashDigestLength", property),
                                       (BYTE *)&value, sizeof(value), &resultBytes, 0));
}

/* Import a DER RSAPublicKey the way the SPP engine does: a CERT_PUBLIC_KEY_INFO
   naming the RSA algorithm, through the crypt32-shaped entry point. */
static BOOL ImportKey(const char *derHex, BYTE *derBuffer, const char *objectId, void **key)
{
    static char rsaObjectId[] = "1.2.840.113549.1.1.1";            /* szOID_RSA_RSA */
    HOST_PUBLIC_KEY_INFO info;
    memset(&info, 0, sizeof(info));
    info.Algorithm.pszObjId = objectId == NULL ? rsaObjectId
                            : strcmp(objectId, "-") == 0 ? NULL : (char *)objectId;
    info.PublicKey.cbData = DecodeHex(derHex, derBuffer);
    info.PublicKey.pbData = derBuffer;
    return ExRsaImportPublicKeyInfoEx2(0x00010001 /* X509_ASN_ENCODING | PKCS_7_ASN_ENCODING */,
                                       &info, 0, NULL, key);
}

static void CommandImport(const char *derHex, const char *objectId)
{
    void *key = NULL;
    if (!ImportKey(derHex, g_argument1, objectId, &key)) {
        printf("ERR 0x%08x\n", (unsigned)GetLastError());
        return;
    }
    BCryptDestroyKey(key);
    printf("OK\n");
}

static void CommandVerify(const char *paddingAlgorithm, const char *derHex, const char *digestHex,
                          const char *signatureHex, const char *flagsHex)
{
    WCHAR algorithmName[64]; void *key = NULL;
    HOST_PKCS1_PADDING_INFO padding; void *paddingPointer = &padding;
    ULONG digestBytes = DecodeHex(digestHex, g_argument2);
    ULONG signatureBytes = DecodeHex(signatureHex, g_argument3);
    ULONG flags = flagsHex != NULL ? (ULONG)strtoul(flagsHex, NULL, 16) : BCRYPT_PAD_PKCS1;
    NTSTATUS status;
    if (!ImportKey(derHex, g_argument1, NULL, &key)) {
        printf("ERR import 0x%08x\n", (unsigned)GetLastError());
        return;
    }
    if (strcmp(paddingAlgorithm, "NULLINFO") == 0) paddingPointer = NULL;
    else if (strcmp(paddingAlgorithm, "-") == 0) padding.pszAlgId = NULL;
    else padding.pszAlgId = Widen(paddingAlgorithm, algorithmName);
    status = BCryptVerifySignature(key, paddingPointer, g_argument2, digestBytes,
                                   g_argument3, signatureBytes, flags);
    BCryptDestroyKey(key);
    printf("STATUS 0x%08x\n", (unsigned)status);
}

static void CommandRandom(const char *countText)
{
    ULONG count = (ULONG)strtoul(countText, NULL, 10);
    if (count > sizeof(g_output1)) count = sizeof(g_output1);
    CHECK(BCryptGenRandom(NULL, g_output1, count, 0));
    printf("OK "); PrintHex(g_output1, count); printf("\n");
}

int main(void)
{
    static char line[4 * MAX_TOKEN_BYTES];
    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *token[6]; int count = 0;
        char *cursor = strtok(line, " \r\n");
        while (cursor != NULL && count < 6) { token[count++] = cursor; cursor = strtok(NULL, " \r\n"); }
        if (count == 0) { printf("ERR empty\n"); continue; }
        if      (!strcmp(token[0], "HASH")      && count == 3) CommandHash(token[1], token[2], 0, 0);
        else if (!strcmp(token[0], "CHUNKED")   && count == 4) CommandHash(token[1], token[3], (ULONG)atoi(token[2]), 0);
        else if (!strcmp(token[0], "CALLEROBJ") && count == 3) CommandHash(token[1], token[2], 0, 1);
        else if (!strcmp(token[0], "HMAC")      && count == 4) CommandHmac(token[1], token[2], token[3]);
        else if (!strcmp(token[0], "DUP")       && count == 4) CommandDuplicate(token[1], token[2], token[3]);
        else if (!strcmp(token[0], "ONESHOT")   && count == 4) CommandOneShot(token[1], token[2], token[3]);
        else if (!strcmp(token[0], "PROP")      && count == 3) CommandProperty(token[1], token[2], 0);
        else if (!strcmp(token[0], "PROPSIZE")  && count == 3) CommandProperty(token[1], token[2], 1);
        else if (!strcmp(token[0], "PROPSMALL") && count == 3) CommandProperty(token[1], token[2], 2);
        else if (!strcmp(token[0], "SMALLOUT")  && count == 2) CommandSmallOutput(token[1]);
        else if (!strcmp(token[0], "OPEN")      && count == 2) CommandOpen(token[1]);
        else if (!strcmp(token[0], "BADHANDLES"))               CommandBadHandles();
        else if (!strcmp(token[0], "IMPORT")    && (count == 2 || count == 3))
            CommandImport(token[1], count == 3 ? token[2] : NULL);
        else if (!strcmp(token[0], "VERIFY")    && (count == 5 || count == 6))
            CommandVerify(token[1], token[2], token[3], token[4], count == 6 ? token[5] : NULL);
        else if (!strcmp(token[0], "RANDOM")    && count == 2) CommandRandom(token[1]);
        else printf("ERR badcommand\n");
    }
    return 0;
}
