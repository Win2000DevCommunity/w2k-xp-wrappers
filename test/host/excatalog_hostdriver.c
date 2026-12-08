/*===========================================================================
  excatalog_hostdriver.c -- run the installer's catalog builder
  (modules/exsetupgui/excatalog.c) on the build host.

    excatalog_hostdriver hash FILE...
        prints "HEX FILE" -- the Authenticode SHA-1 of each file.
    excatalog_hostdriver build KEYFILE OUTDIR GUID IDENTIFIERHEX TIME FILE...
        makes OUTDIR/root.der, OUTDIR/signer.der and OUTDIR/catalog.cat for the
        files, signing with the two RSA keys in KEYFILE (written by the test:
        two blocks of "n e p q dp dq qinv" hex lines, root first), with the
        names and serial numbers of build/catsign's certificates.
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "excatalog.h"
#include "excrypto.h"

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
static unsigned int FromHex(const char *text, unsigned char *out, unsigned int capacity)
{
    unsigned int n = 0;
    while (text[0] && text[1] && n < capacity) {
        unsigned int value;
        if (sscanf(text, "%2x", &value) != 1) break;
        out[n++] = (unsigned char)value;
        text += 2;
    }
    return n;
}

/* The two test keys: components and loaded forms. */
typedef struct _TEST_KEY {
    unsigned char part[7][520];
    unsigned int  partBytes[7];             /* n e p q dp dq qinv */
    EXCRYPTO_RSA_KEY loaded;
} TEST_KEY;
static TEST_KEY g_keys[2];
static EXCRYPTO_RSA_WORKSPACE g_workspace;

static int LoadKeys(const char *path)
{
    FILE *file = fopen(path, "r");
    static char line[4096];
    int key, part;
    if (!file) return 0;
    for (key = 0; key < 2; key++) {
        EXCRYPTO_RSA_COMPONENTS components;
        for (part = 0; part < 7; part++) {
            if (!fgets(line, sizeof(line), file)) { fclose(file); return 0; }
            line[strcspn(line, "\r\n")] = 0;
            g_keys[key].partBytes[part] = FromHex(line, g_keys[key].part[part], sizeof(g_keys[key].part[part]));
        }
        memset(&components, 0, sizeof(components));
        components.modulus.data = g_keys[key].part[0];        components.modulus.length = g_keys[key].partBytes[0];
        components.publicExponent.data = g_keys[key].part[1]; components.publicExponent.length = g_keys[key].partBytes[1];
        components.prime1.data = g_keys[key].part[2];         components.prime1.length = g_keys[key].partBytes[2];
        components.prime2.data = g_keys[key].part[3];         components.prime2.length = g_keys[key].partBytes[3];
        components.exponent1.data = g_keys[key].part[4];      components.exponent1.length = g_keys[key].partBytes[4];
        components.exponent2.data = g_keys[key].part[5];      components.exponent2.length = g_keys[key].partBytes[5];
        components.coefficient.data = g_keys[key].part[6];    components.coefficient.length = g_keys[key].partBytes[6];
        if (ExCryptoRsaLoadKey(&g_keys[key].loaded, &components, ExCryptoBigEndian) != ExCryptoSuccess) {
            fclose(file); return 0;
        }
    }
    fclose(file);
    return 1;
}

static int SignWithTestKey(void *context, EXCAT_KEY key, const EXCAT_BYTE *sha1Digest, EXCAT_BYTE *signature,
                           EXCAT_UINT32 capacity, EXCAT_UINT32 *signatureBytes)
{
    static unsigned char encoded[512];
    EXCRYPTO_RSA_KEY *rsa = &g_keys[key == ExCatRootKey ? 0 : 1].loaded;
    (void)context;
    if (rsa->modulusBytes > capacity || rsa->modulusBytes > sizeof(encoded)) return 0;
    if (ExCryptoPkcs1SignatureEncode(ExCryptoHashSha1, sha1Digest, EXCAT_SHA1_BYTES, encoded, rsa->modulusBytes) !=
        ExCryptoSuccess)
        return 0;
    if (ExCryptoRsaPrivateOperation(rsa, encoded, signature, &g_workspace) != ExCryptoSuccess) return 0;
    *signatureBytes = rsa->modulusBytes;
    return 1;
}

static EXCAT_RSA_PUBLIC_KEY PublicKey(int key)
{
    EXCAT_RSA_PUBLIC_KEY result;
    unsigned int i, exponent = 0;
    result.modulus = g_keys[key].part[0];
    result.modulusBytes = g_keys[key].partBytes[0];
    for (i = 0; i < g_keys[key].partBytes[1]; i++) exponent = (exponent << 8) | g_keys[key].part[1][i];
    result.publicExponent = exponent;
    return result;
}

int main(int argc, char **argv)
{
    static unsigned char root[4096], signer[4096], catalog[262144], hashes[64 * EXCAT_SHA1_BYTES];
    static const unsigned char rootSerial[] = { 0x1a, 0x2b, 0x3c, 0x01 }, signerSerial[] = { 0x1a, 0x2b, 0x3c, 0x02 };
    unsigned int rootBytes = 0, signerBytes = 0, catalogBytes = 0, size, i;
    char path[1024];

    if (argc >= 3 && strcmp(argv[1], "hash") == 0) {
        for (i = 2; i < (unsigned int)argc; i++) {
            unsigned char *image = ReadWhole(argv[i], &size), digest[EXCAT_SHA1_BYTES];
            unsigned int j;
            if (!image || !ExCatAuthenticodeSha1(image, size, digest)) { printf("ERROR %s\n", argv[i]); free(image); continue; }
            for (j = 0; j < EXCAT_SHA1_BYTES; j++) printf("%02X", digest[j]);
            printf(" %s\n", argv[i]);
            free(image);
        }
        return 0;
    }
    if (argc >= 8 && strcmp(argv[1], "build") == 0) {
        EXCAT_CERTIFICATE_SPEC spec;
        EXCAT_CATALOG_SPEC catalogSpec;
        unsigned int count = (unsigned int)argc - 7;
        if (!LoadKeys(argv[2]) || count > 64) { fprintf(stderr, "bad keys or too many files\n"); return 2; }

        memset(&spec, 0, sizeof(spec));
        spec.isAuthority = 1;
        spec.subjectName = spec.issuerName = "ExWrapper Root CA";
        spec.serial = rootSerial; spec.serialBytes = sizeof(rootSerial);
        spec.subjectKey = spec.issuerKey = PublicKey(0);
        if (!ExCatBuildCertificate(&spec, SignWithTestKey, NULL, ExCatRootKey, root, sizeof(root), &rootBytes)) {
            fprintf(stderr, "root certificate failed\n"); return 1;
        }
        spec.isAuthority = 0;
        spec.subjectName = "ExWrapper W2K Compatibility";
        spec.serial = signerSerial; spec.serialBytes = sizeof(signerSerial);
        spec.subjectKey = PublicKey(1);
        if (!ExCatBuildCertificate(&spec, SignWithTestKey, NULL, ExCatRootKey, signer, sizeof(signer), &signerBytes)) {
            fprintf(stderr, "signer certificate failed\n"); return 1;
        }
        for (i = 0; i < count; i++) {
            unsigned char *image = ReadWhole(argv[7 + i], &size);
            if (!image || !ExCatAuthenticodeSha1(image, size, hashes + EXCAT_SHA1_BYTES * i)) {
                fprintf(stderr, "cannot hash %s\n", argv[7 + i]); return 1;
            }
            free(image);
        }
        memset(&catalogSpec, 0, sizeof(catalogSpec));
        catalogSpec.memberHashes = hashes;
        catalogSpec.memberCount = count;
        FromHex(argv[5], catalogSpec.identifier, sizeof(catalogSpec.identifier));
        strncpy(catalogSpec.catalogGuid, argv[4], sizeof(catalogSpec.catalogGuid) - 1);
        strncpy(catalogSpec.effectiveTime, argv[6], sizeof(catalogSpec.effectiveTime) - 1);
        catalogSpec.signerCertificate = signer; catalogSpec.signerCertificateBytes = signerBytes;
        catalogSpec.rootCertificate = root;     catalogSpec.rootCertificateBytes = rootBytes;
        if (!ExCatBuildCatalog(&catalogSpec, SignWithTestKey, NULL, catalog, sizeof(catalog), &catalogBytes)) {
            fprintf(stderr, "catalog failed\n"); return 1;
        }
        snprintf(path, sizeof(path), "%s/root.der", argv[3]);   if (!WriteWhole(path, root, rootBytes)) return 2;
        snprintf(path, sizeof(path), "%s/signer.der", argv[3]); if (!WriteWhole(path, signer, signerBytes)) return 2;
        snprintf(path, sizeof(path), "%s/catalog.cat", argv[3]); if (!WriteWhole(path, catalog, catalogBytes)) return 2;
        printf("root=%u signer=%u catalog=%u\n", rootBytes, signerBytes, catalogBytes);
        return 0;
    }
    fprintf(stderr, "usage: excatalog_hostdriver hash FILE... | build KEYFILE OUTDIR GUID IDHEX TIME FILE...\n");
    return 2;
}
