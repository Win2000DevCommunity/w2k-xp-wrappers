/*===========================================================================
  exlocaltrust.c -- this installation's own Windows File Protection trust:
                    keys and signatures through Windows' CryptoAPI, the DER
                    through excatalog.c (see exlocaltrust.h for the why).

  CryptoAPI details this file depends on (Windows 2000's Microsoft RSA
  providers, rsaenh.dll / rsabase.dll):
    * CryptAcquireContext with CRYPT_VERIFYCONTEXT opens a context with no
      key container; CryptGenKey there makes an EPHEMERAL key pair, held only
      in that context's memory (Schannel makes its ephemeral RSA keys the same
      way) -- released with the context, never written anywhere;
    * CryptExportKey(PUBLICKEYBLOB) gives BLOBHEADER (8 bytes), RSAPUBKEY
      (magic "RSA1", bit length, public exponent) and the modulus, LITTLE-endian;
    * CryptSignHash signs the hash object's value with PKCS#1 v1.5 and the
      SHA-1 DigestInfo (the value set through HP_HASHVAL), and writes the
      signature LITTLE-endian; X.509 and PKCS#7 carry it big-endian.
  Keys are tried in this order: the Enhanced provider with a signature key,
  the Enhanced provider with an exchange key (both RSA, both sign), the Base
  provider with a signature key (Base allows 2048-bit signature keys; its
  exchange keys are export-limited) -- the first that makes a 2048-bit key
  is used, and the log says which.

  Every signature is verified with the public key (ExWrapper's own RSA,
  core/crypto) before it is used, so a provider that misbehaves can never
  produce a certificate or catalog that would be installed but not trusted.

  Freestanding C (no C runtime), like the rest of the installer.
===========================================================================*/
#include "excore.h"
#include "excrypto.h"
#include "excatalog.h"
#include "exlocaltrust.h"

/*---------------------------------------------------------------------------
  CryptoAPI (advapi32, every Windows 2000) and the system clock.
---------------------------------------------------------------------------*/
typedef ULONG_PTR HCRYPTPROV;
typedef ULONG_PTR HCRYPTKEY;
typedef ULONG_PTR HCRYPTHASH;
typedef unsigned int ALG_ID;

#define EXLT_PROV_RSA_FULL       1u
#define EXLT_CRYPT_VERIFYCONTEXT 0xF0000000u
#define EXLT_AT_KEYEXCHANGE      1u
#define EXLT_AT_SIGNATURE        2u
#define EXLT_CALG_SHA1           0x00008004u
#define EXLT_HP_HASHVAL          0x0002u
#define EXLT_PUBLICKEYBLOB       0x06u
#define EXLT_RSA1_MAGIC          0x31415352u        /* "RSA1": an RSA public key */

__declspec(dllimport) BOOL WINAPI CryptAcquireContextW(HCRYPTPROV *provider, LPCWSTR container,
                                                       LPCWSTR providerName, DWORD providerType, DWORD flags);
__declspec(dllimport) BOOL WINAPI CryptReleaseContext(HCRYPTPROV provider, DWORD flags);
__declspec(dllimport) BOOL WINAPI CryptGenKey(HCRYPTPROV provider, ALG_ID algorithm, DWORD flags, HCRYPTKEY *key);
__declspec(dllimport) BOOL WINAPI CryptDestroyKey(HCRYPTKEY key);
__declspec(dllimport) BOOL WINAPI CryptExportKey(HCRYPTKEY key, HCRYPTKEY exportKey, DWORD blobType, DWORD flags,
                                                 BYTE *data, DWORD *dataLength);
__declspec(dllimport) BOOL WINAPI CryptCreateHash(HCRYPTPROV provider, ALG_ID algorithm, HCRYPTKEY key,
                                                  DWORD flags, HCRYPTHASH *hash);
__declspec(dllimport) BOOL WINAPI CryptSetHashParam(HCRYPTHASH hash, DWORD parameter, const BYTE *data, DWORD flags);
__declspec(dllimport) BOOL WINAPI CryptSignHashW(HCRYPTHASH hash, DWORD keySpec, LPCWSTR description, DWORD flags,
                                                 BYTE *signature, DWORD *signatureLength);
__declspec(dllimport) BOOL WINAPI CryptDestroyHash(HCRYPTHASH hash);
__declspec(dllimport) BOOL WINAPI CryptGenRandom(HCRYPTPROV provider, DWORD length, BYTE *buffer);
__declspec(dllimport) VOID WINAPI GetSystemTime(SYSTEMTIME *systemTime);
__declspec(dllimport) DWORD WINAPI GetLastError(void);

/* The providers every Windows 2000 has (wincrypt.h's MS_ENHANCED_PROV_W and
   MS_DEF_PROV_W; the names are not localized). */
static const WCHAR kEnhancedProvider[] = { 'M','i','c','r','o','s','o','f','t',' ','E','n','h','a','n','c','e','d',' ',
    'C','r','y','p','t','o','g','r','a','p','h','i','c',' ','P','r','o','v','i','d','e','r',' ','v','1','.','0', 0 };
static const WCHAR kBaseProvider[] = { 'M','i','c','r','o','s','o','f','t',' ','B','a','s','e',' ',
    'C','r','y','p','t','o','g','r','a','p','h','i','c',' ','P','r','o','v','i','d','e','r',' ','v','1','.','0', 0 };

typedef struct _EXLT_KEY_SOURCE {
    const WCHAR *provider;
    DWORD        keySpec;
    const char  *description;               /* for the log */
} EXLT_KEY_SOURCE;

static const EXLT_KEY_SOURCE kKeySources[] = {
    { kEnhancedProvider, EXLT_AT_SIGNATURE,   "Enhanced provider, signature key" },
    { kEnhancedProvider, EXLT_AT_KEYEXCHANGE, "Enhanced provider, exchange key"  },
    { kBaseProvider,     EXLT_AT_SIGNATURE,   "Base provider, signature key"     },
};
#define EXLT_KEY_SOURCE_COUNT (sizeof(kKeySources) / sizeof(kKeySources[0]))

#define EXLT_MODULUS_BYTES (EXLT_KEY_BITS / 8u)

/* One of the installation's two key pairs. */
typedef struct _EXLT_KEY_PAIR {
    HCRYPTPROV       provider;              /* verify-only context holding the key */
    HCRYPTKEY        key;
    DWORD            keySpec;
    const char      *source;                /* kKeySources[].description           */
    BYTE             modulus[EXLT_MODULUS_BYTES];   /* big-endian                   */
    DWORD            publicExponent;
    EXCRYPTO_RSA_KEY publicKey;             /* for checking every signature        */
} EXLT_KEY_PAIR;

/* Static: the keys are about 9 KB each, the RSA workspace several KB, and the
   installer builds one trust at a time. */
static EXLT_KEY_PAIR          g_keyPairs[2];          /* [ExCatRootKey], [ExCatSignerKey] */
static EXCRYPTO_RSA_WORKSPACE g_workspace;

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static void ReverseBytes(BYTE *data, DWORD count)
{
    DWORD low = 0, high = count;
    while (high > low + 1) {
        BYTE swap = data[low];
        data[low++] = data[--high];
        data[high] = swap;
    }
}

static DWORD ReadLittle32(const BYTE *p)
{
    return (DWORD)p[0] | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | ((DWORD)p[3] << 24);
}

/* Append text to trust->detail (always NUL-terminated, truncated if long). */
static void AppendDetail(EXLT_TRUST *trust, const char *text)
{
    unsigned int at = 0;
    while (trust->detail[at] && at < sizeof(trust->detail) - 1) at++;
    while (text && *text && at < sizeof(trust->detail) - 1) trust->detail[at++] = *text++;
    trust->detail[at] = 0;
}

static void SetDetail(EXLT_TRUST *trust, const char *first, const char *second)
{
    trust->detail[0] = 0;
    AppendDetail(trust, first);
    AppendDetail(trust, second);
}

static void AppendHex(char *text, unsigned int *at, const BYTE *data, unsigned int count, int upper)
{
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    unsigned int i;
    for (i = 0; i < count; i++) {
        text[(*at)++] = digits[data[i] >> 4];
        text[(*at)++] = digits[data[i] & 15];
    }
}

/*---------------------------------------------------------------------------
  The key pairs.
---------------------------------------------------------------------------*/
static void ReleaseKeyPair(EXLT_KEY_PAIR *pair)
{
    if (pair->key) CryptDestroyKey(pair->key);
    if (pair->provider) CryptReleaseContext(pair->provider, 0);
    pair->key = 0;
    pair->provider = 0;
}

/* Read the public half: PUBLICKEYBLOB = BLOBHEADER (8) + RSAPUBKEY (12) +
   modulus (little-endian). */
static int LoadPublicKey(EXLT_KEY_PAIR *pair)
{
    static BYTE blob[8 + 12 + EXLT_MODULUS_BYTES + 64];
    EXCRYPTO_RSA_COMPONENTS components;
    DWORD blobBytes = sizeof(blob);
    DWORD i;
    BYTE exponent[4];

    if (!CryptExportKey(pair->key, 0, EXLT_PUBLICKEYBLOB, 0, blob, &blobBytes)) return 0;
    if (blobBytes != 8 + 12 + EXLT_MODULUS_BYTES || blob[0] != EXLT_PUBLICKEYBLOB ||
        ReadLittle32(blob + 8) != EXLT_RSA1_MAGIC || ReadLittle32(blob + 12) != EXLT_KEY_BITS)
        return 0;
    pair->publicExponent = ReadLittle32(blob + 16);
    for (i = 0; i < EXLT_MODULUS_BYTES; i++) pair->modulus[i] = blob[20 + EXLT_MODULUS_BYTES - 1 - i];
    if ((pair->modulus[0] & 0x80) == 0 || pair->publicExponent < 3) return 0;   /* full size, sane e */

    exponent[0] = (BYTE)(pair->publicExponent >> 24); exponent[1] = (BYTE)(pair->publicExponent >> 16);
    exponent[2] = (BYTE)(pair->publicExponent >> 8);  exponent[3] = (BYTE)pair->publicExponent;
    for (i = 0; i < sizeof(components); i++) ((BYTE *)&components)[i] = 0;
    components.modulus.data = pair->modulus;
    components.modulus.length = EXLT_MODULUS_BYTES;
    components.publicExponent.data = exponent;
    components.publicExponent.length = sizeof(exponent);
    return ExCryptoRsaLoadKey(&pair->publicKey, &components, ExCryptoBigEndian) == ExCryptoSuccess;
}

/* Why the key sources failed, for the log: "<source> <step> 0x<error>; ..."
   (the step that failed and the last error it left). */
static char g_keyFailures[120];

static void NoteKeyFailure(const char *description, const char *step, DWORD error)
{
    static const char digits[] = "0123456789ABCDEF";
    unsigned int at = 0, shift;
    while (g_keyFailures[at] && at < sizeof(g_keyFailures) - 1) at++;
    if (at > 0 && at < sizeof(g_keyFailures) - 3) { g_keyFailures[at++] = ';'; g_keyFailures[at++] = ' '; }
    while (*description && *description != ',' && at < sizeof(g_keyFailures) - 1)
        g_keyFailures[at++] = *description++;              /* "Enhanced provider" */
    if (at < sizeof(g_keyFailures) - 1) g_keyFailures[at++] = ' ';
    while (*step && at < sizeof(g_keyFailures) - 1) g_keyFailures[at++] = *step++;
    if (at < sizeof(g_keyFailures) - 12) {
        g_keyFailures[at++] = ' '; g_keyFailures[at++] = '0'; g_keyFailures[at++] = 'x';
        for (shift = 28; ; shift -= 4) {
            g_keyFailures[at++] = digits[(error >> shift) & 15];
            if (shift == 0) break;
        }
    }
    g_keyFailures[at] = 0;
}

/* A fresh 2048-bit key pair from the first source that can make one. */
static int MakeKeyPair(EXLT_KEY_PAIR *pair)
{
    unsigned int index;
    for (index = 0; index < EXLT_KEY_SOURCE_COUNT; index++) {
        const EXLT_KEY_SOURCE *source = &kKeySources[index];
        pair->provider = 0;
        pair->key = 0;
        if (!CryptAcquireContextW(&pair->provider, 0, source->provider, EXLT_PROV_RSA_FULL,
                                  EXLT_CRYPT_VERIFYCONTEXT)) {
            NoteKeyFailure(source->description, "acquire", GetLastError());
            pair->provider = 0;
            continue;
        }
        /* The key size goes in the upper 16 bits of the flags. */
        if (!CryptGenKey(pair->provider, source->keySpec, EXLT_KEY_BITS << 16, &pair->key)) {
            NoteKeyFailure(source->description, "genkey", GetLastError());
        } else if (!LoadPublicKey(pair)) {
            NoteKeyFailure(source->description, "export", GetLastError());
        } else {
            pair->keySpec = source->keySpec;
            pair->source = source->description;
            return 1;
        }
        ReleaseKeyPair(pair);
    }
    return 0;
}

/* PKCS#1 v1.5 check of a big-endian signature over a SHA-1 digest. */
static int SignatureVerifies(EXLT_KEY_PAIR *pair, const BYTE *sha1Digest, const BYTE *signature)
{
    static BYTE recovered[EXLT_MODULUS_BYTES], expected[EXLT_MODULUS_BYTES];
    DWORD i;
    if (ExCryptoRsaPublicOperation(&pair->publicKey, signature, recovered, &g_workspace) != ExCryptoSuccess)
        return 0;
    if (ExCryptoPkcs1SignatureEncode(ExCryptoHashSha1, sha1Digest, EXCAT_SHA1_BYTES, expected,
                                     EXLT_MODULUS_BYTES) != ExCryptoSuccess)
        return 0;
    for (i = 0; i < EXLT_MODULUS_BYTES; i++)
        if (recovered[i] != expected[i]) return 0;
    return 1;
}

/* excatalog.c's signing callback: CryptSignHash over the given digest. */
static int SignDigest(void *context, EXCAT_KEY which, const EXCAT_BYTE *sha1Digest, EXCAT_BYTE *signature,
                      EXCAT_UINT32 capacity, EXCAT_UINT32 *signatureBytes)
{
    EXLT_KEY_PAIR *pair = &((EXLT_KEY_PAIR *)context)[which == ExCatRootKey ? 0 : 1];
    HCRYPTHASH hash = 0;
    DWORD length = capacity;
    BOOL signedIt;

    if (capacity < EXLT_MODULUS_BYTES) return 0;
    if (!CryptCreateHash(pair->provider, EXLT_CALG_SHA1, 0, 0, &hash)) return 0;
    signedIt = CryptSetHashParam(hash, EXLT_HP_HASHVAL, sha1Digest, 0) &&
               CryptSignHashW(hash, pair->keySpec, 0, 0, signature, &length);
    CryptDestroyHash(hash);
    if (!signedIt || length != EXLT_MODULUS_BYTES) return 0;
    ReverseBytes(signature, length);                    /* CryptoAPI writes it little-endian */
    if (!SignatureVerifies(pair, sha1Digest, signature)) return 0;
    *signatureBytes = length;
    return 1;
}

/*---------------------------------------------------------------------------
  The catalog's identity: random GUID and list identifier, and the time.
---------------------------------------------------------------------------*/
/* "{xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx}" from 16 random bytes (RFC 4122
   version 4: random, with the version and variant bits set). */
static void FormatRandomGuid(BYTE *random16, char *guid)
{
    static const unsigned int kGroupBytes[] = { 4, 2, 2, 2, 6 };
    unsigned int group, at = 0, used = 0;
    random16[6] = (BYTE)((random16[6] & 0x0F) | 0x40);
    random16[8] = (BYTE)((random16[8] & 0x3F) | 0x80);
    guid[at++] = '{';
    for (group = 0; group < 5; group++) {
        if (group) guid[at++] = '-';
        AppendHex(guid, &at, random16 + used, kGroupBytes[group], 0);
        used += kGroupBytes[group];
    }
    guid[at++] = '}';
    guid[at] = 0;
}

/* UTCTime "YYMMDDHHMMSSZ" of the current UTC time (UTCTime covers 1950-2049;
   a clock outside that range is held to its nearest end). */
static void FormatUtcTime(char *text)
{
    SYSTEMTIME now;
    unsigned int fields[6], i, at = 0;
    GetSystemTime(&now);
    if (now.wYear < 1950) { now.wYear = 1950; now.wMonth = 1; now.wDay = 1; now.wHour = 0; now.wMinute = 0; now.wSecond = 0; }
    if (now.wYear > 2049) { now.wYear = 2049; now.wMonth = 12; now.wDay = 31; now.wHour = 23; now.wMinute = 59; now.wSecond = 59; }
    fields[0] = now.wYear % 100; fields[1] = now.wMonth; fields[2] = now.wDay;
    fields[3] = now.wHour;       fields[4] = now.wMinute; fields[5] = now.wSecond;
    for (i = 0; i < 6; i++) {
        text[at++] = (char)('0' + fields[i] / 10 % 10);
        text[at++] = (char)('0' + fields[i] % 10);
    }
    text[at++] = 'Z';
    text[at] = 0;
}

/*---------------------------------------------------------------------------
  The trust.
---------------------------------------------------------------------------*/
static EXCAT_RSA_PUBLIC_KEY PublicKeyOf(const EXLT_KEY_PAIR *pair)
{
    EXCAT_RSA_PUBLIC_KEY key;
    key.modulus = pair->modulus;
    key.modulusBytes = EXLT_MODULUS_BYTES;
    key.publicExponent = pair->publicExponent;
    return key;
}

static int BuildWithKeys(const unsigned char *memberHashes, unsigned int memberCount,
                         unsigned char *catalog, unsigned int catalogCapacity, EXLT_TRUST *trust)
{
    static BYTE signerCertificate[EXLT_MAX_CERTIFICATE_BYTES];
    static EXCAT_CERTIFICATE_SPEC certificate;
    static EXCAT_CATALOG_SPEC catalogSpec;
    BYTE rootSerial[8], signerSerial[8], guidBytes[16];
    EXCAT_UINT32 signerBytes = 0, rootBytes = 0, catalogBytes = 0;
    HCRYPTPROV random = g_keyPairs[ExCatRootKey].provider;
    unsigned int i;

    /* Serial numbers: 64 random bits each, kept positive. */
    if (!CryptGenRandom(random, sizeof(rootSerial), rootSerial) ||
        !CryptGenRandom(random, sizeof(signerSerial), signerSerial) ||
        !CryptGenRandom(random, sizeof(guidBytes), guidBytes)) {
        SetDetail(trust, "CryptGenRandom failed", 0);
        return 0;
    }
    rootSerial[0] &= 0x7F;
    signerSerial[0] &= 0x7F;

    for (i = 0; i < sizeof(certificate); i++) ((BYTE *)&certificate)[i] = 0;
    certificate.isAuthority = 1;
    certificate.subjectName = certificate.issuerName = "ExWrapper Root CA (this computer)";
    certificate.serial = rootSerial;
    certificate.serialBytes = sizeof(rootSerial);
    certificate.subjectKey = certificate.issuerKey = PublicKeyOf(&g_keyPairs[ExCatRootKey]);
    if (!ExCatBuildCertificate(&certificate, SignDigest, g_keyPairs, ExCatRootKey,
                               trust->rootCertificate, sizeof(trust->rootCertificate), &rootBytes)) {
        SetDetail(trust, "the root certificate could not be made or did not verify", 0);
        return 0;
    }
    certificate.isAuthority = 0;
    certificate.subjectName = "ExWrapper W2K Compatibility (this computer)";
    certificate.serial = signerSerial;
    certificate.serialBytes = sizeof(signerSerial);
    certificate.subjectKey = PublicKeyOf(&g_keyPairs[ExCatSignerKey]);
    if (!ExCatBuildCertificate(&certificate, SignDigest, g_keyPairs, ExCatRootKey,
                               signerCertificate, sizeof(signerCertificate), &signerBytes)) {
        SetDetail(trust, "the signer certificate could not be made or did not verify", 0);
        return 0;
    }

    for (i = 0; i < sizeof(catalogSpec); i++) ((BYTE *)&catalogSpec)[i] = 0;
    catalogSpec.memberHashes = memberHashes;
    catalogSpec.memberCount = memberCount;
    if (!CryptGenRandom(random, sizeof(catalogSpec.identifier), catalogSpec.identifier)) {
        SetDetail(trust, "CryptGenRandom failed", 0);
        return 0;
    }
    FormatRandomGuid(guidBytes, catalogSpec.catalogGuid);
    FormatUtcTime(catalogSpec.effectiveTime);
    catalogSpec.signerCertificate = signerCertificate;
    catalogSpec.signerCertificateBytes = signerBytes;
    catalogSpec.rootCertificate = trust->rootCertificate;
    catalogSpec.rootCertificateBytes = rootBytes;
    if (!ExCatBuildCatalog(&catalogSpec, SignDigest, g_keyPairs, catalog, catalogCapacity, &catalogBytes)) {
        SetDetail(trust, "the catalog could not be made or its signature did not verify", 0);
        return 0;
    }

    trust->rootCertificateBytes = rootBytes;
    trust->catalogBytes = catalogBytes;
    if (ExCryptoHashBuffer(ExCryptoHashSha1, trust->rootCertificate, rootBytes, trust->rootThumbprint) !=
        ExCryptoSuccess) {
        SetDetail(trust, "SHA-1 unavailable", 0);
        return 0;
    }
    return 1;
}

int ExLocalTrustBuild(const unsigned char *memberHashes, unsigned int memberCount,
                      unsigned char *catalog, unsigned int catalogCapacity, EXLT_TRUST *trust)
{
    int built = 0;
    unsigned int i;

    for (i = 0; i < sizeof(*trust); i++) ((BYTE *)trust)[i] = 0;
    for (i = 0; i < sizeof(g_keyPairs); i++) ((BYTE *)g_keyPairs)[i] = 0;
    g_keyFailures[0] = 0;
    if (memberHashes == 0 || memberCount == 0 || catalog == 0) {
        SetDetail(trust, "nothing to list", 0);
        return 0;
    }
    if (!MakeKeyPair(&g_keyPairs[ExCatRootKey]) || !MakeKeyPair(&g_keyPairs[ExCatSignerKey])) {
        SetDetail(trust, "no CryptoAPI provider could make a 2048-bit RSA key pair: ", g_keyFailures);
    } else {
        built = BuildWithKeys(memberHashes, memberCount, catalog, catalogCapacity, trust);
        if (built) {
            SetDetail(trust, "keys: ", g_keyPairs[ExCatRootKey].source);
            if (g_keyPairs[ExCatSignerKey].source != g_keyPairs[ExCatRootKey].source) {
                AppendDetail(trust, " (signer: ");
                AppendDetail(trust, g_keyPairs[ExCatSignerKey].source);
                AppendDetail(trust, ")");
            }
        }
    }
    /* The private keys go now: nothing can sign with this root again. */
    ReleaseKeyPair(&g_keyPairs[ExCatRootKey]);
    ReleaseKeyPair(&g_keyPairs[ExCatSignerKey]);
    for (i = 0; i < sizeof(g_keyPairs); i++) ((BYTE *)g_keyPairs)[i] = 0;
    return built;
}
