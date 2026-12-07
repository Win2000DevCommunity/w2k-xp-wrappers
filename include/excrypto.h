/*===========================================================================
  excrypto.h -- ExCrypto, the shared cryptographic primitive library of the
                ExWrapper suite.

  WHAT THIS IS
  ------------
  Windows 2000 predates every cryptographic algorithm that Windows XP SP3 /
  Server 2003 / Vista software takes for granted: it has no SHA-256/384/512,
  no AES, and no RSA-OAEP anywhere in the system (its CryptoAPI providers stop
  at SHA-1, RC2/RC4/DES/3DES and PKCS#1 v1.5). Several ExWrapper modules have
  to supply those algorithms -- ExBcrypt (the CNG surface, Bcrypt.dll) and
  ExAdvapi (the "Microsoft Enhanced RSA and AES Cryptographic Provider" that
  Windows XP SP3 added to CryptoAPI) -- so the primitives live here, once.

  ExCrypto is a STATIC library (excrypto.lib). Each module that needs a
  primitive links the objects it uses into its own DLL, exactly as Microsoft
  links its private "rsa32" library into both rsaenh.dll and bcrypt.dll. There
  is no run-time dependency between modules and no extra DLL to deploy.

  WHAT IT PROVIDES
  ----------------
    * Message digests     MD5, SHA-1, SHA-256, SHA-384, SHA-512 (incremental),
                          plus the PKCS#1 DigestInfo prefix of each.
    * Block cipher        AES-128 / AES-192 / AES-256 (FIPS-197), one block at
                          a time; the chaining modes belong to the callers,
                          because CryptoAPI and CNG define their own state rules.
    * Big integers        fixed-capacity multi-precision arithmetic with
                          Montgomery multiplication (up to 4096-bit moduli).
    * RSA                 the raw public operation, the private operation using
                          the Chinese Remainder Theorem (verified against the
                          public key before any result is released), and the
                          PKCS#1 encodings: EMSA-PKCS1-v1_5 (signatures),
                          RSAES-PKCS1-v1_5 and RSAES-OAEP (encryption).

  Every algorithm is a complete implementation of its published standard and is
  verified against independent reference implementations by the host test
  harness (test/excrypto_hosttest.c). Nothing is stubbed.

  DESIGN RULES (read before changing anything here)
  ------------------------------------------------
    1. Portable fixed-width types. The library is compiled for the i386
       Windows 2000 target AND for the x86-64 host test harness, where "long"
       is 64 bits. It therefore never uses the Win32 ULONG/DWORD types; every
       integer has an explicit width (EXCRYPTO_UINT32 / EXCRYPTO_UINT64).
    2. No operating-system calls and no global state. The library never
       allocates, never reads a clock, never asks for randomness on its own.
       Callers pass in any memory larger than a page (see the RSA workspace)
       and any random bytes (see EXCRYPTO_RANDOM_SOURCE). That keeps it
       thread-safe by construction and trivially testable.
    3. Every stack frame stays well under 4 KB. The freestanding build has no C
       runtime, hence no __chkstk stack-probe helper, so a function with more
       than a page of locals could jump over the stack guard page.
    4. Byte strings are big-endian unless a function says otherwise. That is
       the byte order of every standard (PKCS#1, FIPS-180); CryptoAPI's
       little-endian blobs are converted by the caller, which knows its format.
    5. Locale independence is automatic: nothing here touches text.
===========================================================================*/
#ifndef EXWRAPPER_EXCRYPTO_H
#define EXWRAPPER_EXCRYPTO_H

/*---------------------------------------------------------------------------
  Fixed-width integer types (see design rule 1).
---------------------------------------------------------------------------*/
typedef unsigned char      EXCRYPTO_BYTE;
typedef unsigned int       EXCRYPTO_UINT32;
typedef unsigned long long EXCRYPTO_UINT64;

/*---------------------------------------------------------------------------
  Status codes. Zero is success; every failure has its own reason so callers
  can map it onto the error vocabulary of their API (NTE_* for CryptoAPI,
  STATUS_* for CNG).
---------------------------------------------------------------------------*/
typedef enum _EXCRYPTO_STATUS {
    ExCryptoSuccess = 0,
    ExCryptoInvalidParameter,      /* NULL pointer, wrong length, ...           */
    ExCryptoUnsupported,           /* algorithm/size this library does not do   */
    ExCryptoInputOutOfRange,       /* RSA input not smaller than the modulus    */
    ExCryptoMessageTooLong,        /* does not fit the padding scheme           */
    ExCryptoDecodingError,         /* padding/encoding check failed             */
    ExCryptoInconsistentKey,       /* RSA private key failed its self-check     */
    ExCryptoRandomFailure          /* the caller's random source failed         */
} EXCRYPTO_STATUS;

/*---------------------------------------------------------------------------
  Caller-supplied randomness (design rule 2). Fill `buffer` with `length`
  cryptographically strong random bytes and return non-zero, or return zero
  if no randomness is available. `context` is passed through untouched.
---------------------------------------------------------------------------*/
typedef int (*EXCRYPTO_RANDOM_SOURCE)(void *context, EXCRYPTO_BYTE *buffer,
                                      EXCRYPTO_UINT32 length);

/*===========================================================================
  Message digests
===========================================================================*/
typedef enum _EXCRYPTO_HASH_ALGORITHM {
    ExCryptoHashNone   = 0,        /* "no algorithm" (raw data, e.g. NOHASHOID) */
    ExCryptoHashMd5    = 1,        /* RFC 1321                                  */
    ExCryptoHashSha1   = 2,        /* FIPS 180-4                                */
    ExCryptoHashSha256 = 3,        /* FIPS 180-4                                */
    ExCryptoHashSha384 = 4,        /* FIPS 180-4                                */
    ExCryptoHashSha512 = 5         /* FIPS 180-4                                */
} EXCRYPTO_HASH_ALGORITHM;

#define EXCRYPTO_MAX_DIGEST_BYTES       64    /* SHA-512                        */
#define EXCRYPTO_MAX_HASH_BLOCK_BYTES  128    /* SHA-384 / SHA-512 block        */

/* One running digest computation. Plain data: it may be copied with a simple
   memory copy to fork a computation (CryptDuplicateHash / BCryptDuplicateHash). */
typedef struct _EXCRYPTO_HASH {
    EXCRYPTO_HASH_ALGORITHM algorithm;
    EXCRYPTO_UINT32 digestBytes;              /* output size of the algorithm   */
    EXCRYPTO_UINT32 blockBytes;               /* compression-function block     */
    EXCRYPTO_UINT32 pendingBytes;             /* bytes waiting in pendingBlock  */
    EXCRYPTO_UINT64 messageBytes;             /* total bytes absorbed so far    */
    union {
        EXCRYPTO_UINT32 words32[8];           /* MD5 / SHA-1 / SHA-256 state    */
        EXCRYPTO_UINT64 words64[8];           /* SHA-384 / SHA-512 state        */
    } state;
    EXCRYPTO_BYTE pendingBlock[EXCRYPTO_MAX_HASH_BLOCK_BYTES];
} EXCRYPTO_HASH;

/* Start a digest. Returns ExCryptoUnsupported for an unknown algorithm. */
EXCRYPTO_STATUS ExCryptoHashBegin(EXCRYPTO_HASH *hash, EXCRYPTO_HASH_ALGORITHM algorithm);
/* Absorb `length` bytes. Any length, any number of calls. */
void ExCryptoHashAppend(EXCRYPTO_HASH *hash, const void *data, EXCRYPTO_UINT32 length);
/* Finish and write hash->digestBytes bytes to `digest`. The context is then
   spent; call ExCryptoHashBegin again to reuse it. */
void ExCryptoHashFinish(EXCRYPTO_HASH *hash, EXCRYPTO_BYTE *digest);

/* Sizes of an algorithm (0 if the algorithm is unknown). */
EXCRYPTO_UINT32 ExCryptoHashDigestBytes(EXCRYPTO_HASH_ALGORITHM algorithm);
EXCRYPTO_UINT32 ExCryptoHashBlockBytes(EXCRYPTO_HASH_ALGORITHM algorithm);

/* The DER-encoded DigestInfo header (RFC 8017 section 9.2, note 1) that
   precedes the raw digest inside a PKCS#1 v1.5 signature. Returns NULL and a
   zero length for ExCryptoHashNone or an unknown algorithm. */
const EXCRYPTO_BYTE *ExCryptoHashDigestInfoPrefix(EXCRYPTO_HASH_ALGORITHM algorithm,
                                                  EXCRYPTO_UINT32 *prefixBytes);

/* One-shot convenience: digest of a single buffer. */
EXCRYPTO_STATUS ExCryptoHashBuffer(EXCRYPTO_HASH_ALGORITHM algorithm, const void *data,
                                   EXCRYPTO_UINT32 length, EXCRYPTO_BYTE *digest);

/*===========================================================================
  AES block cipher (FIPS-197)
===========================================================================*/
#define EXCRYPTO_AES_BLOCK_BYTES     16
#define EXCRYPTO_AES_MAX_ROUNDS      14       /* AES-256                        */

/* An expanded AES key. The same schedule serves encryption and decryption
   (the inverse cipher walks the round keys backwards). */
typedef struct _EXCRYPTO_AES_KEY {
    EXCRYPTO_UINT32 keyBytes;                 /* 16, 24 or 32                   */
    EXCRYPTO_UINT32 roundCount;               /* 10, 12 or 14                   */
    EXCRYPTO_BYTE   roundKeys[(EXCRYPTO_AES_MAX_ROUNDS + 1) * EXCRYPTO_AES_BLOCK_BYTES];
} EXCRYPTO_AES_KEY;

/* Expand a 16/24/32-byte key. Anything else returns ExCryptoInvalidParameter. */
EXCRYPTO_STATUS ExCryptoAesExpandKey(EXCRYPTO_AES_KEY *key, const EXCRYPTO_BYTE *keyMaterial,
                                     EXCRYPTO_UINT32 keyMaterialBytes);
/* Transform exactly one 16-byte block. `input` and `output` may be the same buffer. */
void ExCryptoAesEncryptBlock(const EXCRYPTO_AES_KEY *key, const EXCRYPTO_BYTE *input,
                             EXCRYPTO_BYTE *output);
void ExCryptoAesDecryptBlock(const EXCRYPTO_AES_KEY *key, const EXCRYPTO_BYTE *input,
                             EXCRYPTO_BYTE *output);

/*===========================================================================
  Big integers and Montgomery arithmetic
===========================================================================*/
#define EXCRYPTO_RSA_MAX_MODULUS_BITS 4096
#define EXCRYPTO_BIGNUM_MAX_LIMBS     (EXCRYPTO_RSA_MAX_MODULUS_BITS / 32)   /* 128 */

/* Precomputed state for arithmetic modulo one ODD number (an RSA modulus or
   one of its primes). Numbers are arrays of 32-bit limbs, least significant
   limb first. */
typedef struct _EXCRYPTO_MONTGOMERY {
    EXCRYPTO_UINT32 limbCount;                              /* size of the modulus */
    EXCRYPTO_UINT32 modulus[EXCRYPTO_BIGNUM_MAX_LIMBS];
    EXCRYPTO_UINT32 rSquared[EXCRYPTO_BIGNUM_MAX_LIMBS];    /* R^2 mod modulus,
                                                               R = 2^(32*limbCount) */
    EXCRYPTO_UINT32 negativeInverse;                        /* -modulus^-1 mod 2^32 */
} EXCRYPTO_MONTGOMERY;

/*===========================================================================
  RSA
===========================================================================*/
#define EXCRYPTO_RSA_MIN_MODULUS_BITS 384     /* below this, refuse (CryptoAPI's
                                                 own floor for RSA keys)       */
#define EXCRYPTO_RSA_MAX_EXPONENT_BYTES 8

/* One component of an RSA key as a byte string in a stated byte order. */
typedef struct _EXCRYPTO_BYTES {
    const EXCRYPTO_BYTE *data;                /* NULL = component absent        */
    EXCRYPTO_UINT32      length;
} EXCRYPTO_BYTES;

typedef enum _EXCRYPTO_BYTE_ORDER {
    ExCryptoBigEndian    = 0,                 /* PKCS#1, CNG, X.509             */
    ExCryptoLittleEndian = 1                  /* CryptoAPI key blobs            */
} EXCRYPTO_BYTE_ORDER;

/* The components of an RSA key, as found in a PKCS#1 RSAPrivateKey, a CNG
   BCRYPT_RSAFULLPRIVATE_BLOB or a CryptoAPI PRIVATEKEYBLOB. For a public key
   only `modulus` and `publicExponent` are given (the others have data NULL). */
typedef struct _EXCRYPTO_RSA_COMPONENTS {
    EXCRYPTO_BYTES modulus;                   /* n                              */
    EXCRYPTO_BYTES publicExponent;            /* e                              */
    EXCRYPTO_BYTES prime1;                    /* p                              */
    EXCRYPTO_BYTES prime2;                    /* q                              */
    EXCRYPTO_BYTES exponent1;                 /* d mod (p-1)                    */
    EXCRYPTO_BYTES exponent2;                 /* d mod (q-1)                    */
    EXCRYPTO_BYTES coefficient;               /* q^-1 mod p                     */
    EXCRYPTO_BYTES privateExponent;           /* d                              */
} EXCRYPTO_RSA_COMPONENTS;

/* A loaded RSA key with its Montgomery contexts precomputed. About 4 KB, so
   callers allocate it on the heap. Read-only after ExCryptoRsaLoadKey, hence
   safe to use from several threads at once. */
typedef struct _EXCRYPTO_RSA_KEY {
    EXCRYPTO_UINT32     modulusBits;          /* exact bit length of n          */
    EXCRYPTO_UINT32     modulusBytes;         /* ceil(bits/8): size of EM / sig */
    EXCRYPTO_BYTE       publicExponent[EXCRYPTO_RSA_MAX_EXPONENT_BYTES];  /* big-endian */
    EXCRYPTO_UINT32     publicExponentBytes;
    EXCRYPTO_MONTGOMERY modulusContext;       /* arithmetic mod n               */
    int                 hasPrivateKey;        /* the fields below are valid     */
    EXCRYPTO_UINT32     primeLimbs;           /* limbs of p and of q            */
    EXCRYPTO_MONTGOMERY prime1Context;        /* arithmetic mod p               */
    EXCRYPTO_MONTGOMERY prime2Context;        /* arithmetic mod q               */
    EXCRYPTO_UINT32     exponent1[EXCRYPTO_BIGNUM_MAX_LIMBS / 2];
    EXCRYPTO_UINT32     exponent2[EXCRYPTO_BIGNUM_MAX_LIMBS / 2];
    EXCRYPTO_UINT32     coefficient[EXCRYPTO_BIGNUM_MAX_LIMBS / 2];
    EXCRYPTO_UINT32     privateExponent[EXCRYPTO_BIGNUM_MAX_LIMBS];
} EXCRYPTO_RSA_KEY;

/* Scratch memory for one RSA operation (several KB, so it is heap memory the
   caller provides -- design rules 2 and 3). One workspace per concurrent
   operation; it holds no state between calls. */
typedef struct _EXCRYPTO_RSA_WORKSPACE {
    EXCRYPTO_UINT32 value[2 * EXCRYPTO_BIGNUM_MAX_LIMBS + 2];
    EXCRYPTO_UINT32 result[2 * EXCRYPTO_BIGNUM_MAX_LIMBS + 2];
    EXCRYPTO_UINT32 check[2 * EXCRYPTO_BIGNUM_MAX_LIMBS + 2];
    EXCRYPTO_UINT32 part1[2 * EXCRYPTO_BIGNUM_MAX_LIMBS + 2];
    EXCRYPTO_UINT32 part2[2 * EXCRYPTO_BIGNUM_MAX_LIMBS + 2];
    EXCRYPTO_UINT32 montgomeryBase[EXCRYPTO_BIGNUM_MAX_LIMBS];
    EXCRYPTO_UINT32 montgomeryAccumulator[EXCRYPTO_BIGNUM_MAX_LIMBS];
} EXCRYPTO_RSA_WORKSPACE;

/* Load an RSA key from its components. A public key needs modulus and
   publicExponent; a private key additionally needs prime1, prime2, exponent1,
   exponent2 and coefficient (privateExponent is optional and is used only as a
   fallback if the CRT computation ever fails its self-check). Private
   components are validated for consistency (p*q == n, both odd). */
EXCRYPTO_STATUS ExCryptoRsaLoadKey(EXCRYPTO_RSA_KEY *key, const EXCRYPTO_RSA_COMPONENTS *components,
                                   EXCRYPTO_BYTE_ORDER byteOrder);

/* Write the modulus (modulusBytes) / public exponent as big-endian bytes. */
void ExCryptoRsaGetModulus(const EXCRYPTO_RSA_KEY *key, EXCRYPTO_BYTE *modulusBigEndian);

/* RSA primitives on key->modulusBytes-long big-endian strings.
   Public : output = input^e mod n          (RSAVP1 / RSAEP)
   Private: output = input^d mod n via CRT  (RSASP1 / RSADP), re-checked with e
   Both return ExCryptoInputOutOfRange when input >= n. */
EXCRYPTO_STATUS ExCryptoRsaPublicOperation(const EXCRYPTO_RSA_KEY *key, const EXCRYPTO_BYTE *input,
                                           EXCRYPTO_BYTE *output, EXCRYPTO_RSA_WORKSPACE *workspace);
EXCRYPTO_STATUS ExCryptoRsaPrivateOperation(const EXCRYPTO_RSA_KEY *key, const EXCRYPTO_BYTE *input,
                                            EXCRYPTO_BYTE *output, EXCRYPTO_RSA_WORKSPACE *workspace);

/*---------------------------------------------------------------------------
  PKCS#1 encodings (RFC 8017). `encoded` is always encodedBytes long, normally
  key->modulusBytes, and big-endian like the RSA input it becomes.
---------------------------------------------------------------------------*/
/* EMSA-PKCS1-v1_5: 00 01 FF..FF 00 || DigestInfo(algorithm) || digest.
   With ExCryptoHashNone the DigestInfo is omitted (CRYPT_NOHASHOID / a CNG
   padding info without an algorithm id). */
EXCRYPTO_STATUS ExCryptoPkcs1SignatureEncode(EXCRYPTO_HASH_ALGORITHM algorithm,
                                             const EXCRYPTO_BYTE *digest, EXCRYPTO_UINT32 digestBytes,
                                             EXCRYPTO_BYTE *encoded, EXCRYPTO_UINT32 encodedBytes);

/* RSAES-PKCS1-v1_5: 00 02 PS(non-zero random, >= 8 bytes) 00 || message. */
EXCRYPTO_STATUS ExCryptoPkcs1EncryptionEncode(const EXCRYPTO_BYTE *message, EXCRYPTO_UINT32 messageBytes,
                                              EXCRYPTO_BYTE *encoded, EXCRYPTO_UINT32 encodedBytes,
                                              EXCRYPTO_RANDOM_SOURCE random, void *randomContext);
/* Decode; on success *messageOffset / *messageBytes locate the message inside
   `encoded` (no copy is made). */
EXCRYPTO_STATUS ExCryptoPkcs1EncryptionDecode(const EXCRYPTO_BYTE *encoded, EXCRYPTO_UINT32 encodedBytes,
                                              EXCRYPTO_UINT32 *messageOffset, EXCRYPTO_UINT32 *messageBytes);

/* RSAES-OAEP with MGF1 over the same hash. CryptoAPI's CRYPT_OAEP and the XML
   Encryption "rsa-oaep-mgf1p" algorithm both use SHA-1 and an empty label. */
EXCRYPTO_STATUS ExCryptoOaepEncode(EXCRYPTO_HASH_ALGORITHM algorithm,
                                   const EXCRYPTO_BYTE *label, EXCRYPTO_UINT32 labelBytes,
                                   const EXCRYPTO_BYTE *message, EXCRYPTO_UINT32 messageBytes,
                                   EXCRYPTO_BYTE *encoded, EXCRYPTO_UINT32 encodedBytes,
                                   EXCRYPTO_RANDOM_SOURCE random, void *randomContext);
/* Decode in place: `encoded` is used as scratch (it is unmasked), and on
   success the message is located by *messageOffset / *messageBytes. */
EXCRYPTO_STATUS ExCryptoOaepDecode(EXCRYPTO_HASH_ALGORITHM algorithm,
                                   const EXCRYPTO_BYTE *label, EXCRYPTO_UINT32 labelBytes,
                                   EXCRYPTO_BYTE *encoded, EXCRYPTO_UINT32 encodedBytes,
                                   EXCRYPTO_UINT32 *messageOffset, EXCRYPTO_UINT32 *messageBytes);

/*---------------------------------------------------------------------------
  Small helpers shared by the callers.
---------------------------------------------------------------------------*/
/* Copy `length` bytes in reverse order (CryptoAPI little-endian <-> standard
   big-endian). `source` and `destination` may be the same buffer. */
void ExCryptoReverseBytes(EXCRYPTO_BYTE *destination, const EXCRYPTO_BYTE *source,
                          EXCRYPTO_UINT32 length);
/* Overwrite secret material so it does not linger in freed memory. Written so
   the compiler cannot discard it as a dead store. */
void ExCryptoSecureZero(void *memory, EXCRYPTO_UINT32 length);
/* Constant-time comparison: returns 0 when equal (no early exit, so the time
   taken does not reveal where two buffers first differ). */
int ExCryptoConstantTimeCompare(const void *first, const void *second, EXCRYPTO_UINT32 length);

#endif /* EXWRAPPER_EXCRYPTO_H */
