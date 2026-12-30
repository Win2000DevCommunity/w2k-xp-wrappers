/*===========================================================================
  excatalog.h -- build, on the user's machine, the signed security catalog
                 that makes Windows File Protection accept the protected
                 system files ExWrapper replaces (ExWrapperSetup, install
                 time).

  Windows File Protection knows a protected system file by its Authenticode
  hash: it must be listed in an installed catalog whose signature chains to a
  root the machine trusts. Service packs bring such a catalog. ExWrapper's
  installer augments the machine's OWN system DLLs (exaugment.h), so their
  hashes exist only on that machine, and the catalog is made there:

    * two RSA key pairs made for this one installation -- a root authority and
      the catalog signer it certifies (the policy wants a real chain, not a
      lone self-signed certificate); the installer generates and uses them
      through Windows' own CryptoAPI and never stores the private keys;
    * the two certificates: the root with CA:TRUE, keyCertSign and cRLSign;
      the signer with CA:FALSE, digitalSignature and the two purposes of
      Microsoft's own signer of Windows 2000's catalogs; key identifiers;
    * the catalog: a certificate trust list (CTL) of the files' Authenticode
      SHA-1 hashes inside a PKCS#7 SignedData with the Authenticode signed
      attributes, as Windows 2000 reads it (what it asks for that nobody
      documents: Section 5 of excatalog.c).

  This module only lays out the DER and computes digests; signing goes
  through the caller's callback (CryptoAPI in the installer, a test key in the
  host test). Portable C without a C runtime or allocations; SHA-1 comes from
  ExWrapper's crypto library (core/crypto, include/excrypto.h).
===========================================================================*/
#ifndef EXCATALOG_H
#define EXCATALOG_H

typedef unsigned char EXCAT_BYTE;
typedef unsigned int  EXCAT_UINT32;

#define EXCAT_SHA1_BYTES 20

/* An RSA public key: the modulus big-endian (no leading zero needed). */
typedef struct _EXCAT_RSA_PUBLIC_KEY {
    const EXCAT_BYTE *modulus;
    EXCAT_UINT32      modulusBytes;
    EXCAT_UINT32      publicExponent;       /* 65537 */
} EXCAT_RSA_PUBLIC_KEY;

/* Which of the two keys signs. */
typedef enum _EXCAT_KEY {
    ExCatRootKey = 0,                        /* the root authority's key      */
    ExCatSignerKey = 1                       /* the catalog signer's key      */
} EXCAT_KEY;

/* Sign a SHA-1 digest with `key` (RSA PKCS#1 v1.5, DigestInfo for SHA-1):
   write the signature big-endian, exactly the key's modulus length, set
   *signatureBytes and return non-zero; zero on failure. */
typedef int (*EXCAT_SIGN_DIGEST)(void *context, EXCAT_KEY key, const EXCAT_BYTE *sha1Digest,
                                 EXCAT_BYTE *signature, EXCAT_UINT32 capacity,
                                 EXCAT_UINT32 *signatureBytes);

/* The Authenticode SHA-1 of a PE image: the file without its CheckSum field,
   its Certificate Table directory entry and any attribute certificates --
   what WFP looks up in the catalogs. 0 when the image is not a PE. */
int ExCatAuthenticodeSha1(const EXCAT_BYTE *image, EXCAT_UINT32 size, EXCAT_BYTE *digest);

/* One certificate. */
typedef struct _EXCAT_CERTIFICATE_SPEC {
    int                  isAuthority;       /* 1: the root (self-signed)     */
    const char          *subjectName;       /* common name, printable ASCII  */
    const char          *issuerName;        /* the root's common name        */
    const EXCAT_BYTE    *serial;            /* positive, big-endian          */
    EXCAT_UINT32         serialBytes;       /* 1..20                         */
    EXCAT_RSA_PUBLIC_KEY subjectKey;
    EXCAT_RSA_PUBLIC_KEY issuerKey;         /* for the authority key id      */
} EXCAT_CERTIFICATE_SPEC;

/* The DER certificate, signed with `signingKey` through `sign`. Returns
   non-zero on success (*outputBytes set). Organization "ExWrapper"; valid
   from 1 January 2000 to 31 December 2049 (a wrong clock never makes it
   invalid). */
int ExCatBuildCertificate(const EXCAT_CERTIFICATE_SPEC *spec, EXCAT_SIGN_DIGEST sign, void *context,
                          EXCAT_KEY signingKey, EXCAT_BYTE *output, EXCAT_UINT32 capacity,
                          EXCAT_UINT32 *outputBytes);

/* The catalog. The hashes may come in any order, and more than once. */
typedef struct _EXCAT_CATALOG_SPEC {
    const EXCAT_BYTE *memberHashes;         /* memberCount x 20 bytes        */
    EXCAT_UINT32      memberCount;
    EXCAT_BYTE        identifier[16];       /* random                        */
    char              effectiveTime[14];    /* UTCTime "YYMMDDHHMMSSZ" + NUL  */
    const EXCAT_BYTE *signerCertificate;    /* DER                           */
    EXCAT_UINT32      signerCertificateBytes;
    const EXCAT_BYTE *rootCertificate;      /* DER                           */
    EXCAT_UINT32      rootCertificateBytes;
} EXCAT_CATALOG_SPEC;

/* The signed catalog (DER PKCS#7), signed with ExCatSignerKey. Returns
   non-zero on success (*outputBytes set). */
int ExCatBuildCatalog(const EXCAT_CATALOG_SPEC *spec, EXCAT_SIGN_DIGEST sign, void *context,
                      EXCAT_BYTE *output, EXCAT_UINT32 capacity, EXCAT_UINT32 *outputBytes);

#endif /* EXCATALOG_H */
