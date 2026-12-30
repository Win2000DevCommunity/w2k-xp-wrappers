/*===========================================================================
  exlocaltrust_hostdriver.c -- run the installer's per-installation trust
  builder (modules/exsetupgui/exlocaltrust.c) on the build host, over a
  stand-in for Windows' CryptoAPI.

    exlocaltrust_hostdriver KEYFILE MODE OUTDIR FILE...
        builds the trust for the Authenticode hashes of FILE..., writes
        OUTDIR/root.der and OUTDIR/catalog.cat on success, and prints one line:
          ok=0|1 thumbprint=<hex> contexts=<acquired>/<released>
          keys=<made>/<destroyed> hashes=<made>/<destroyed>
          signspec=<key spec of the last signature> detail=<... to the end>

  The stand-in behaves as Windows 2000's Microsoft RSA providers do, in the
  formats exlocaltrust.c depends on: CryptExportKey(PUBLICKEYBLOB) writes
  BLOBHEADER + RSAPUBKEY + the modulus little-endian; CryptSignHash signs the
  HP_HASHVAL value with PKCS#1 v1.5 and the SHA-1 DigestInfo and writes the
  signature little-endian; a context signs only with the key spec it made.
  Its "key generation" hands out the test's keys in order (KEYFILE: blocks of
  "n e p q dp dq qinv" hex lines), and its random bytes are a fixed sequence,
  so the output can be reproduced with build/make_catalog.py.

  MODE makes the stand-in fail the way a machine might:
    normal                 everything works
    no-enhanced-signature  the Enhanced provider refuses signature keys
    no-enhanced            the Enhanced provider is not installed
    no-providers           no provider can be acquired
    short-keys             every provider makes 1024-bit keys
    bad-signature          CryptSignHash returns a corrupted signature
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "excore.h"
#include "excrypto.h"
#include "excatalog.h"
#include "exlocaltrust.h"

/*---------------------------------------------------------------------------
  Test keys.
---------------------------------------------------------------------------*/
#define MAX_KEYS 4
typedef struct _TEST_KEY {
    unsigned char part[7][520];
    unsigned int  partBytes[7];             /* n e p q dp dq qinv, big-endian */
    EXCRYPTO_RSA_KEY loaded;
} TEST_KEY;
static TEST_KEY g_keys[MAX_KEYS];
static unsigned int g_keyCount;
static EXCRYPTO_RSA_WORKSPACE g_workspace;

static unsigned int FromHex(const char *text, unsigned char *out, unsigned int capacity)
{
    unsigned int n = 0, value;
    while (text[0] && text[1] && n < capacity && sscanf(text, "%2x", &value) == 1) {
        out[n++] = (unsigned char)value;
        text += 2;
    }
    return n;
}

static int LoadKeys(const char *path)
{
    static char line[4096];
    FILE *file = fopen(path, "r");
    int part;
    if (!file) return 0;
    while (g_keyCount < MAX_KEYS) {
        TEST_KEY *key = &g_keys[g_keyCount];
        EXCRYPTO_RSA_COMPONENTS components;
        for (part = 0; part < 7; part++) {
            if (!fgets(line, sizeof(line), file)) { fclose(file); return g_keyCount > 0; }
            line[strcspn(line, "\r\n")] = 0;
            key->partBytes[part] = FromHex(line, key->part[part], sizeof(key->part[part]));
        }
        memset(&components, 0, sizeof(components));
        components.modulus.data = key->part[0];        components.modulus.length = key->partBytes[0];
        components.publicExponent.data = key->part[1]; components.publicExponent.length = key->partBytes[1];
        components.prime1.data = key->part[2];         components.prime1.length = key->partBytes[2];
        components.prime2.data = key->part[3];         components.prime2.length = key->partBytes[3];
        components.exponent1.data = key->part[4];      components.exponent1.length = key->partBytes[4];
        components.exponent2.data = key->part[5];      components.exponent2.length = key->partBytes[5];
        components.coefficient.data = key->part[6];    components.coefficient.length = key->partBytes[6];
        if (ExCryptoRsaLoadKey(&key->loaded, &components, ExCryptoBigEndian) != ExCryptoSuccess) {
            fclose(file);
            return 0;
        }
        g_keyCount++;
    }
    fclose(file);
    return 1;
}

/*---------------------------------------------------------------------------
  The CryptoAPI stand-in.
---------------------------------------------------------------------------*/
typedef ULONG_PTR HCRYPTPROV;
typedef ULONG_PTR HCRYPTKEY;
typedef ULONG_PTR HCRYPTHASH;

#define PROV_RSA_FULL       1u
#define CRYPT_VERIFYCONTEXT 0xF0000000u
#define AT_KEYEXCHANGE      1u
#define AT_SIGNATURE        2u
#define CALG_SHA1           0x8004u
#define HP_HASHVAL          2u
#define PUBLICKEYBLOB       6u

static const char *g_mode = "normal";
static int g_contextsAcquired, g_contextsReleased, g_keysMade, g_keysDestroyed, g_hashesMade, g_hashesDestroyed;
static unsigned int g_lastSignSpec;
static unsigned char g_randomCounter;

typedef struct _FAKE_CONTEXT {
    int          inUse, enhanced;
    unsigned int keySpec;                   /* 0 until CryptGenKey             */
    TEST_KEY    *key;
} FAKE_CONTEXT;
typedef struct _FAKE_HASH {
    int           inUse, valueSet;
    FAKE_CONTEXT *context;
    unsigned char value[20];
} FAKE_HASH;
static FAKE_CONTEXT g_contexts[16];
static FAKE_HASH    g_hashes[16];

static int WideEquals(const WCHAR *wide, const char *ascii)
{
    while (*ascii && *wide == (WCHAR)(unsigned char)*ascii) { wide++; ascii++; }
    return *ascii == 0 && *wide == 0;
}

BOOL CryptAcquireContextW(HCRYPTPROV *provider, LPCWSTR container, LPCWSTR providerName, DWORD type, DWORD flags)
{
    int enhanced = providerName && WideEquals(providerName, "Microsoft Enhanced Cryptographic Provider v1.0");
    int base = providerName && WideEquals(providerName, "Microsoft Base Cryptographic Provider v1.0");
    unsigned int i;
    if (container != NULL || type != PROV_RSA_FULL || flags != CRYPT_VERIFYCONTEXT) return FALSE;
    if (!enhanced && !base) return FALSE;
    if (!strcmp(g_mode, "no-providers") || (enhanced && !strcmp(g_mode, "no-enhanced"))) return FALSE;
    for (i = 0; i < 16; i++) {
        if (g_contexts[i].inUse) continue;
        memset(&g_contexts[i], 0, sizeof(g_contexts[i]));
        g_contexts[i].inUse = 1;
        g_contexts[i].enhanced = enhanced;
        *provider = (HCRYPTPROV)(i + 1);
        g_contextsAcquired++;
        return TRUE;
    }
    return FALSE;
}

/* What every failure of this stand-in is: the module writes it into its report. */
#define NTE_FAIL            0x80090020u
DWORD GetLastError(void) { return NTE_FAIL; }

static FAKE_CONTEXT *Context(HCRYPTPROV provider)
{
    if (provider < 1 || provider > 16 || !g_contexts[provider - 1].inUse) return NULL;
    return &g_contexts[provider - 1];
}

BOOL CryptReleaseContext(HCRYPTPROV provider, DWORD flags)
{
    FAKE_CONTEXT *context = Context(provider);
    if (!context || flags) return FALSE;
    context->inUse = 0;
    g_contextsReleased++;
    return TRUE;
}

/* The key handle is the context's handle (one key per verify context). */
BOOL CryptGenKey(HCRYPTPROV provider, unsigned int algorithm, DWORD flags, HCRYPTKEY *key)
{
    FAKE_CONTEXT *context = Context(provider);
    if (!context || context->keySpec) return FALSE;
    if (algorithm != AT_SIGNATURE && algorithm != AT_KEYEXCHANGE) return FALSE;
    if ((flags >> 16) != 2048) return FALSE;
    if (context->enhanced && algorithm == AT_SIGNATURE && !strcmp(g_mode, "no-enhanced-signature")) return FALSE;
    if (!context->enhanced && algorithm == AT_KEYEXCHANGE) return FALSE;   /* Base: export-limited */
    if ((unsigned int)g_keysMade >= g_keyCount) return FALSE;
    context->key = &g_keys[g_keysMade++];
    context->keySpec = algorithm;
    *key = provider;
    return TRUE;
}

BOOL CryptDestroyKey(HCRYPTKEY key)
{
    FAKE_CONTEXT *context = Context(key);
    if (!context || !context->keySpec) return FALSE;
    g_keysDestroyed++;
    return TRUE;
}

BOOL CryptExportKey(HCRYPTKEY key, HCRYPTKEY exportKey, DWORD blobType, DWORD flags, BYTE *data, DWORD *length)
{
    FAKE_CONTEXT *context = Context(key);
    unsigned int modulusBytes, bits, exponent = 0, i;
    if (!context || !context->keySpec || exportKey || flags || blobType != PUBLICKEYBLOB) return FALSE;
    modulusBytes = context->key->partBytes[0];
    bits = !strcmp(g_mode, "short-keys") ? 1024 : modulusBytes * 8;
    if (!strcmp(g_mode, "short-keys")) modulusBytes = 128;
    if (data == NULL) { *length = 20 + modulusBytes; return TRUE; }
    if (*length < 20 + modulusBytes) return FALSE;
    data[0] = PUBLICKEYBLOB; data[1] = 2; data[2] = 0; data[3] = 0;
    i = context->keySpec == AT_SIGNATURE ? 0x2400u : 0xA400u;          /* CALG_RSA_SIGN / _KEYX */
    memcpy(data + 4, &i, 4);
    memcpy(data + 8, "RSA1", 4);
    memcpy(data + 12, &bits, 4);
    for (i = 0; i < context->key->partBytes[1]; i++) exponent = (exponent << 8) | context->key->part[1][i];
    memcpy(data + 16, &exponent, 4);
    for (i = 0; i < modulusBytes; i++)                                  /* little-endian */
        data[20 + i] = context->key->part[0][context->key->partBytes[0] - 1 - i];
    *length = 20 + modulusBytes;
    return TRUE;
}

BOOL CryptCreateHash(HCRYPTPROV provider, unsigned int algorithm, HCRYPTKEY key, DWORD flags, HCRYPTHASH *hash)
{
    FAKE_CONTEXT *context = Context(provider);
    unsigned int i;
    if (!context || algorithm != CALG_SHA1 || key || flags) return FALSE;
    for (i = 0; i < 16; i++) {
        if (g_hashes[i].inUse) continue;
        memset(&g_hashes[i], 0, sizeof(g_hashes[i]));
        g_hashes[i].inUse = 1;
        g_hashes[i].context = context;
        *hash = (HCRYPTHASH)(i + 1);
        g_hashesMade++;
        return TRUE;
    }
    return FALSE;
}

static FAKE_HASH *Hash(HCRYPTHASH hash)
{
    if (hash < 1 || hash > 16 || !g_hashes[hash - 1].inUse) return NULL;
    return &g_hashes[hash - 1];
}

BOOL CryptSetHashParam(HCRYPTHASH hash, DWORD parameter, const BYTE *data, DWORD flags)
{
    FAKE_HASH *object = Hash(hash);
    if (!object || parameter != HP_HASHVAL || flags) return FALSE;
    memcpy(object->value, data, 20);
    object->valueSet = 1;
    return TRUE;
}

BOOL CryptSignHashW(HCRYPTHASH hash, DWORD keySpec, LPCWSTR description, DWORD flags, BYTE *signature,
                    DWORD *length)
{
    static unsigned char encoded[512], bigEndian[512];
    FAKE_HASH *object = Hash(hash);
    TEST_KEY *key;
    unsigned int bytes, i;
    if (!object || !object->valueSet || description || flags) return FALSE;
    if (object->context->keySpec != keySpec) return FALSE;              /* NTE_NO_KEY */
    key = object->context->key;
    bytes = key->loaded.modulusBytes;
    if (signature == NULL) { *length = bytes; return TRUE; }
    if (*length < bytes) return FALSE;
    if (ExCryptoPkcs1SignatureEncode(ExCryptoHashSha1, object->value, 20, encoded, bytes) != ExCryptoSuccess ||
        ExCryptoRsaPrivateOperation(&key->loaded, encoded, bigEndian, &g_workspace) != ExCryptoSuccess)
        return FALSE;
    for (i = 0; i < bytes; i++) signature[i] = bigEndian[bytes - 1 - i];     /* little-endian */
    if (!strcmp(g_mode, "bad-signature")) signature[7] ^= 0x40;
    *length = bytes;
    g_lastSignSpec = keySpec;
    return TRUE;
}

BOOL CryptDestroyHash(HCRYPTHASH hash)
{
    FAKE_HASH *object = Hash(hash);
    if (!object) return FALSE;
    object->inUse = 0;
    g_hashesDestroyed++;
    return TRUE;
}

/* A fixed, reproducible byte sequence (the test reads the values it led to
   from this driver's report). */
BOOL CryptGenRandom(HCRYPTPROV provider, DWORD length, BYTE *buffer)
{
    DWORD i;
    if (!Context(provider)) return FALSE;
    for (i = 0; i < length; i++) buffer[i] = (BYTE)(0x5A ^ (g_randomCounter++ * 37));
    return TRUE;
}

VOID GetSystemTime(SYSTEMTIME *now)
{
    memset(now, 0, sizeof(*now));
    now->wYear = 2026; now->wMonth = 12; now->wDay = 8;
    now->wHour = 12; now->wMinute = 34; now->wSecond = 56;
}

/*---------------------------------------------------------------------------
  The driver.
---------------------------------------------------------------------------*/
static unsigned char *ReadWhole(const char *path, unsigned int *size)
{
    FILE *file = fopen(path, "rb");
    unsigned char *data;
    long length;
    if (!file) return NULL;
    fseek(file, 0, SEEK_END); length = ftell(file); fseek(file, 0, SEEK_SET);
    data = malloc((size_t)length + 1);
    if (!data || fread(data, 1, (size_t)length, file) != (size_t)length) { fclose(file); free(data); return NULL; }
    fclose(file);
    *size = (unsigned int)length;
    return data;
}

static int WriteWhole(const char *path, const unsigned char *data, unsigned int size)
{
    FILE *file = fopen(path, "wb");
    if (!file) return 0;
    if (fwrite(data, 1, size, file) != size) { fclose(file); return 0; }
    fclose(file);
    return 1;
}

int main(int argc, char **argv)
{
    static unsigned char hashes[64 * 20], catalog[262144];
    static EXLT_TRUST trust;
    char path[1024];
    unsigned int count, i, size;
    int ok;

    if (argc < 5) {
        fprintf(stderr, "usage: exlocaltrust_hostdriver KEYFILE MODE OUTDIR FILE...\n");
        return 2;
    }
    if (!LoadKeys(argv[1])) { fprintf(stderr, "bad key file\n"); return 2; }
    g_mode = argv[2];
    count = (unsigned int)argc - 4;
    if (count > 64) return 2;
    for (i = 0; i < count; i++) {
        unsigned char *image = ReadWhole(argv[4 + i], &size);
        if (!image || !ExCatAuthenticodeSha1(image, size, hashes + 20 * i)) {
            fprintf(stderr, "cannot hash %s\n", argv[4 + i]);
            return 2;
        }
        free(image);
    }
    ok = ExLocalTrustBuild(hashes, count, catalog, sizeof(catalog), &trust);
    printf("ok=%d thumbprint=", ok);
    for (i = 0; i < 20; i++) printf("%02X", trust.rootThumbprint[i]);
    printf(" contexts=%d/%d keys=%d/%d hashes=%d/%d signspec=%u detail=%s\n",
           g_contextsAcquired, g_contextsReleased, g_keysMade, g_keysDestroyed, g_hashesMade, g_hashesDestroyed,
           g_lastSignSpec, trust.detail);
    if (ok) {
        snprintf(path, sizeof(path), "%s/root.der", argv[3]);
        if (!WriteWhole(path, trust.rootCertificate, trust.rootCertificateBytes)) return 2;
        snprintf(path, sizeof(path), "%s/catalog.cat", argv[3]);
        if (!WriteWhole(path, catalog, trust.catalogBytes)) return 2;
    }
    return 0;
}
