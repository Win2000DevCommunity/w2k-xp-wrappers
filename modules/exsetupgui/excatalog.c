/*===========================================================================
  excatalog.c -- the per-installation WFP catalog and its certificates
                 (see excatalog.h for the why and the contract).

    Section 1 -- the DER writer (nested elements, minimal lengths);
    Section 2 -- the object identifiers and fixed fragments;
    Section 3 -- the Authenticode PE hash;
    Section 4 -- certificates;
    Section 5 -- the catalog (CTL + PKCS#7 SignedData).
  test/host/reference_catalog.py lays out the same structures independently;
  the host tests hold this file to it byte for byte, and test/filetrusttest.c
  asks Windows 2000 itself about every file.
===========================================================================*/
#include "excatalog.h"
#include "excrypto.h"

/*===========================================================================
  Section 1 -- the DER writer.

  Elements are written front to back into one buffer. A constructed element
  reserves room for the longest length form (0x83 + three bytes) when it
  begins; when it ends, its content length is known and the content is moved
  down to the minimal length form DER requires.
===========================================================================*/
#define DER_MAX_DEPTH 24

typedef struct _DER_WRITER {
    EXCAT_BYTE  *buffer;
    EXCAT_UINT32 capacity;
    EXCAT_UINT32 length;
    int          failed;                     /* overflow or nesting error   */
    EXCAT_UINT32 open[DER_MAX_DEPTH];        /* offset of each element's tag */
    int          depth;
} DER_WRITER;

static void DerInit(DER_WRITER *der, EXCAT_BYTE *buffer, EXCAT_UINT32 capacity)
{
    der->buffer = buffer; der->capacity = capacity; der->length = 0; der->failed = 0; der->depth = 0;
}
static void DerBytes(DER_WRITER *der, const void *bytes, EXCAT_UINT32 count)
{
    const EXCAT_BYTE *source = (const EXCAT_BYTE *)bytes;
    EXCAT_UINT32 i;
    if (der->failed || count > der->capacity - der->length) { der->failed = 1; return; }
    for (i = 0; i < count; i++) der->buffer[der->length + i] = source[i];
    der->length += count;
}
static void DerByte(DER_WRITER *der, EXCAT_BYTE value) { DerBytes(der, &value, 1); }

/* Length octets for a content length (minimal form). */
static EXCAT_UINT32 DerLengthOctets(EXCAT_UINT32 length, EXCAT_BYTE *octets)
{
    if (length < 0x80) { octets[0] = (EXCAT_BYTE)length; return 1; }
    if (length < 0x100) { octets[0] = 0x81; octets[1] = (EXCAT_BYTE)length; return 2; }
    if (length < 0x10000) { octets[0] = 0x82; octets[1] = (EXCAT_BYTE)(length >> 8); octets[2] = (EXCAT_BYTE)length; return 3; }
    octets[0] = 0x83; octets[1] = (EXCAT_BYTE)(length >> 16); octets[2] = (EXCAT_BYTE)(length >> 8);
    octets[3] = (EXCAT_BYTE)length;
    return 4;
}

static void DerBegin(DER_WRITER *der, EXCAT_BYTE tag)
{
    static const EXCAT_BYTE reserved[4] = { 0, 0, 0, 0 };
    if (der->depth >= DER_MAX_DEPTH) { der->failed = 1; return; }
    der->open[der->depth++] = der->length;
    DerByte(der, tag);
    DerBytes(der, reserved, 4);
}
static void DerEnd(DER_WRITER *der)
{
    EXCAT_UINT32 start, content, contentLength, used, i;
    EXCAT_BYTE octets[4];
    if (der->failed) return;
    if (der->depth == 0) { der->failed = 1; return; }
    start = der->open[--der->depth];
    content = start + 5;
    contentLength = der->length - content;
    used = DerLengthOctets(contentLength, octets);
    for (i = 0; i < used; i++) der->buffer[start + 1 + i] = octets[i];
    if (used < 4) {                                        /* close the gap */
        for (i = 0; i < contentLength; i++) der->buffer[start + 1 + used + i] = der->buffer[content + i];
        der->length -= 4 - used;
    }
}
/* A primitive element with its content. */
static void DerPrimitive(DER_WRITER *der, EXCAT_BYTE tag, const void *content, EXCAT_UINT32 count)
{
    EXCAT_BYTE octets[4];
    DerByte(der, tag);
    DerBytes(der, octets, DerLengthOctets(count, octets));
    DerBytes(der, content, count);
}
/* INTEGER from a big-endian magnitude (leading zeros dropped, one added when
   the top bit is set, so the value stays positive). */
static void DerUnsigned(DER_WRITER *der, const EXCAT_BYTE *magnitude, EXCAT_UINT32 count)
{
    EXCAT_BYTE octets[4], zero = 0;
    while (count > 1 && magnitude[0] == 0) { magnitude++; count--; }
    DerByte(der, 0x02);
    if (count && (magnitude[0] & 0x80)) {
        DerBytes(der, octets, DerLengthOctets(count + 1, octets));
        DerByte(der, zero);
    } else {
        DerBytes(der, octets, DerLengthOctets(count ? count : 1, octets));
        if (!count) DerByte(der, zero);
    }
    DerBytes(der, magnitude, count);
}
static void DerSmallUnsigned(DER_WRITER *der, EXCAT_UINT32 value)
{
    EXCAT_BYTE big[4];
    big[0] = (EXCAT_BYTE)(value >> 24); big[1] = (EXCAT_BYTE)(value >> 16);
    big[2] = (EXCAT_BYTE)(value >> 8); big[3] = (EXCAT_BYTE)value;
    DerUnsigned(der, big, 4);
}
/* BMPString (UTF-16 big-endian) of an ASCII text. */
static void DerBmpString(DER_WRITER *der, EXCAT_BYTE tag, const char *text)
{
    EXCAT_UINT32 i;
    DerBegin(der, tag);
    for (i = 0; text[i]; i++) { DerByte(der, 0); DerByte(der, (EXCAT_BYTE)text[i]); }
    DerEnd(der);
}
static EXCAT_UINT32 TextLength(const char *text)
{
    EXCAT_UINT32 n = 0;
    while (text[n]) n++;
    return n;
}

/*===========================================================================
  Section 2 -- object identifiers (complete DER elements) and fixed pieces.
===========================================================================*/
static const EXCAT_BYTE kOidSha1[] = { 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a };                            /* 1.3.14.3.2.26 */
static const EXCAT_BYTE kOidRsaEncryption[] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };    /* 1.2.840.113549.1.1.1 */
static const EXCAT_BYTE kOidSha1WithRsa[] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05 };      /* 1.2.840.113549.1.1.5 */
static const EXCAT_BYTE kOidPkcs7SignedData[] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02 };  /* 1.2.840.113549.1.7.2 */
static const EXCAT_BYTE kOidContentType[] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03 };      /* 1.2.840.113549.1.9.3 */
static const EXCAT_BYTE kOidMessageDigest[] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04 };    /* 1.2.840.113549.1.9.4 */
static const EXCAT_BYTE kOidSpcIndirectData[] = { 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04 };  /* 1.3.6.1.4.1.311.2.1.4 */
static const EXCAT_BYTE kOidSpcPeImageData[] = { 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0f };   /* 1.3.6.1.4.1.311.2.1.15 */
static const EXCAT_BYTE kOidSpcStatementType[] = { 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0b }; /* 1.3.6.1.4.1.311.2.1.11 */
static const EXCAT_BYTE kOidSpcSpOpusInfo[] = { 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0c };    /* 1.3.6.1.4.1.311.2.1.12 */
static const EXCAT_BYTE kOidSpcIndividual[] = { 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x15 };    /* 1.3.6.1.4.1.311.2.1.21 */
static const EXCAT_BYTE kOidCtl[] = { 0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x01 };                     /* 1.3.6.1.4.1.311.10.1 */
static const EXCAT_BYTE kOidCatalogList[] = { 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x01, 0x01 };      /* 1.3.6.1.4.1.311.12.1.1 */
static const EXCAT_BYTE kOidCatalogListMember[] = { 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x01, 0x02 }; /* 1.3.6.1.4.1.311.12.1.2 */
static const EXCAT_BYTE kOidCatMemberInfo[] = { 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x02, 0x02 };    /* 1.3.6.1.4.1.311.12.2.2 */
static const EXCAT_BYTE kOidCatNameValue[] = { 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x02, 0x01 };     /* 1.3.6.1.4.1.311.12.2.1 */
static const EXCAT_BYTE kOidCommonName[] = { 0x06, 0x03, 0x55, 0x04, 0x03 };              /* 2.5.4.3 */
static const EXCAT_BYTE kOidOrganization[] = { 0x06, 0x03, 0x55, 0x04, 0x0a };            /* 2.5.4.10 */
static const EXCAT_BYTE kOidBasicConstraints[] = { 0x06, 0x03, 0x55, 0x1d, 0x13 };        /* 2.5.29.19 */
static const EXCAT_BYTE kOidKeyUsage[] = { 0x06, 0x03, 0x55, 0x1d, 0x0f };                /* 2.5.29.15 */
static const EXCAT_BYTE kOidExtendedKeyUsage[] = { 0x06, 0x03, 0x55, 0x1d, 0x25 };        /* 2.5.29.37 */
static const EXCAT_BYTE kOidSubjectKeyIdentifier[] = { 0x06, 0x03, 0x55, 0x1d, 0x0e };    /* 2.5.29.14 */
static const EXCAT_BYTE kOidAuthorityKeyIdentifier[] = { 0x06, 0x03, 0x55, 0x1d, 0x23 };  /* 2.5.29.35 */
static const EXCAT_BYTE kNull[] = { 0x05, 0x00 };

/* Fixed extension values (the OCTET STRING contents). */
static const EXCAT_BYTE kBasicConstraintsAuthority[] = { 0x30, 0x03, 0x01, 0x01, 0xff };  /* CA:TRUE  */
static const EXCAT_BYTE kBasicConstraintsEndEntity[] = { 0x30, 0x00 };                    /* CA:FALSE */
static const EXCAT_BYTE kKeyUsageAuthority[] = { 0x03, 0x02, 0x01, 0x06 };   /* keyCertSign, cRLSign */
static const EXCAT_BYTE kKeyUsageSigner[] = { 0x03, 0x02, 0x07, 0x80 };      /* digitalSignature     */
/* What the signer may sign, the two purposes of Microsoft's own "Microsoft
   Windows 2000 Publisher": code (1.3.6.1.5.5.7.3.3) and the components of
   Windows (1.3.6.1.4.1.311.10.3.6, "Windows System Component Verification").
   Windows File Protection asks for the second: the driver policy refuses a
   signer without it (CERT_E_WRONG_USAGE, 0x800B0110). */
static const EXCAT_BYTE kExtendedKeyUsageSigner[] = {
    0x30, 0x16,
    0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03,
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x03, 0x06
};
static const char kOrganization[] = "ExWrapper";
static const char kNotBefore[] = "000101000000Z";                 /* 1 January 2000   */
static const char kNotAfter[] = "491231235959Z";                  /* 31 December 2049 */
/* Catalog attribute: Windows 2000 ("2:5.0"), authenticated ASCII name and
   data (0x10010001), as in Microsoft's own catalogs of the era. (A test makes
   a catalog for another Windows: test/driverpolicytest.c.) */
#ifndef EXCAT_WINDOWS_VERSION
#define EXCAT_WINDOWS_VERSION "2:5.0"
#endif
static const char kOsAttrName[] = "OSAttr";
static const char kOsAttrValue[] = EXCAT_WINDOWS_VERSION;
#define CRYPTCAT_ATTR_AUTHENTICATED_ASCII 0x10010001u
/* What kind of file a catalog's member is: the GUID of the subject interface
   package that reads it (below HKLM\SOFTWARE\Microsoft\Cryptography\OID\
   EncodingType 0, CryptSIPDll...) -- here Windows' own for program images. */
static const char kProgramImageSubject[] = "{C689AAB8-8E78-11D0-8C47-00C04FC295EE}";
/* SpcLink file string of a catalog member: "<<<Obsolete>>>". */
static const char kObsoleteMoniker[] = "<<<Obsolete>>>";
/* The program name in the signer's SpcSpOpusInfo attribute. */
static const char kProgramName[] = "ExWrapper for Windows 2000";

static void DerAlgorithm(DER_WRITER *der, const EXCAT_BYTE *oid, EXCAT_UINT32 oidBytes)
{
    DerBegin(der, 0x30); DerBytes(der, oid, oidBytes); DerBytes(der, kNull, sizeof(kNull)); DerEnd(der);
}

/*===========================================================================
  Section 3 -- the Authenticode PE hash (validated against the hashes in
  Microsoft's own sp5.cat).
===========================================================================*/
static EXCAT_UINT32 Read16(const EXCAT_BYTE *p) { return (EXCAT_UINT32)p[0] | ((EXCAT_UINT32)p[1] << 8); }
static EXCAT_UINT32 Read32(const EXCAT_BYTE *p)
{
    return (EXCAT_UINT32)p[0] | ((EXCAT_UINT32)p[1] << 8) | ((EXCAT_UINT32)p[2] << 16) | ((EXCAT_UINT32)p[3] << 24);
}

int ExCatAuthenticodeSha1(const EXCAT_BYTE *image, EXCAT_UINT32 size, EXCAT_BYTE *digest)
{
    EXCAT_UINT32 peOffset, optionalHeader, checksumOffset, certificateEntry, certificateRva, certificateSize, end;
    EXCRYPTO_HASH hash;
    if (size < 0x40 || image[0] != 'M' || image[1] != 'Z') return 0;
    peOffset = Read32(image + 0x3C);
    if (peOffset > size - 0x100) return 0;
    optionalHeader = peOffset + 24;
    checksumOffset = optionalHeader + 64;
    certificateEntry = optionalHeader + (Read16(image + optionalHeader) == 0x20B ? 112 : 96) + 4 * 8;
    if (certificateEntry + 8 > size) return 0;
    certificateRva = Read32(image + certificateEntry);
    certificateSize = Read32(image + certificateEntry + 4);
    end = (certificateRva && certificateSize && certificateRva <= size) ? certificateRva : size;
    if (end < certificateEntry + 8) return 0;
    ExCryptoHashBegin(&hash, ExCryptoHashSha1);
    ExCryptoHashAppend(&hash, image, checksumOffset);
    ExCryptoHashAppend(&hash, image + checksumOffset + 4, certificateEntry - (checksumOffset + 4));
    ExCryptoHashAppend(&hash, image + certificateEntry + 8, end - (certificateEntry + 8));
    ExCryptoHashFinish(&hash, digest);
    return 1;
}

/*===========================================================================
  Section 4 -- certificates.
===========================================================================*/
/* Name ::= { O = "ExWrapper", CN = commonName } (PrintableString). */
static void DerName(DER_WRITER *der, const char *commonName)
{
    DerBegin(der, 0x30);
      DerBegin(der, 0x31); DerBegin(der, 0x30);
        DerBytes(der, kOidOrganization, sizeof(kOidOrganization));
        DerPrimitive(der, 0x13, kOrganization, TextLength(kOrganization));
      DerEnd(der); DerEnd(der);
      DerBegin(der, 0x31); DerBegin(der, 0x30);
        DerBytes(der, kOidCommonName, sizeof(kOidCommonName));
        DerPrimitive(der, 0x13, commonName, TextLength(commonName));
      DerEnd(der); DerEnd(der);
    DerEnd(der);
}

/* RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER } */
static void DerRsaPublicKey(DER_WRITER *der, const EXCAT_RSA_PUBLIC_KEY *key)
{
    DerBegin(der, 0x30);
    DerUnsigned(der, key->modulus, key->modulusBytes);
    DerSmallUnsigned(der, key->publicExponent);
    DerEnd(der);
}

/* The key identifier: SHA-1 of the subjectPublicKey BIT STRING's value (the
   RSAPublicKey DER) -- RFC 5280 method 1, OpenSSL's "hash". */
static int KeyIdentifier(const EXCAT_RSA_PUBLIC_KEY *key, EXCAT_BYTE *identifier)
{
    static EXCAT_BYTE scratch[1100];
    DER_WRITER der;
    EXCRYPTO_HASH hash;
    DerInit(&der, scratch, sizeof(scratch));
    DerRsaPublicKey(&der, key);
    if (der.failed) return 0;
    ExCryptoHashBegin(&hash, ExCryptoHashSha1);
    ExCryptoHashAppend(&hash, scratch, der.length);
    ExCryptoHashFinish(&hash, identifier);
    return 1;
}

/* Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING } */
static void DerExtension(DER_WRITER *der, const EXCAT_BYTE *oid, EXCAT_UINT32 oidBytes, int critical,
                         const EXCAT_BYTE *value, EXCAT_UINT32 valueBytes)
{
    static const EXCAT_BYTE criticalTrue[] = { 0x01, 0x01, 0xff };
    DerBegin(der, 0x30);
    DerBytes(der, oid, oidBytes);
    if (critical) DerBytes(der, criticalTrue, sizeof(criticalTrue));
    DerPrimitive(der, 0x04, value, valueBytes);
    DerEnd(der);
}

int ExCatBuildCertificate(const EXCAT_CERTIFICATE_SPEC *spec, EXCAT_SIGN_DIGEST sign, void *context,
                          EXCAT_KEY signingKey, EXCAT_BYTE *output, EXCAT_UINT32 capacity,
                          EXCAT_UINT32 *outputBytes)
{
    static EXCAT_BYTE tbs[3072], signature[1024];
    static const EXCAT_BYTE version3[] = { 0xa0, 0x03, 0x02, 0x01, 0x02 };
    EXCAT_BYTE subjectId[EXCAT_SHA1_BYTES], issuerId[EXCAT_SHA1_BYTES], digest[EXCAT_SHA1_BYTES];
    EXCAT_BYTE identifierValue[2 + EXCAT_SHA1_BYTES], authorityValue[4 + EXCAT_SHA1_BYTES];
    EXCAT_UINT32 signatureBytes = 0, tbsBytes, i;
    DER_WRITER der;
    EXCRYPTO_HASH hash;

    *outputBytes = 0;
    if (!spec->serialBytes || spec->serialBytes > 20 || !KeyIdentifier(&spec->subjectKey, subjectId) ||
        !KeyIdentifier(&spec->issuerKey, issuerId))
        return 0;
    /* SubjectKeyIdentifier value: OCTET STRING keyid; AuthorityKeyIdentifier
       value: SEQUENCE { [0] keyid }. */
    identifierValue[0] = 0x04; identifierValue[1] = EXCAT_SHA1_BYTES;
    authorityValue[0] = 0x30; authorityValue[1] = EXCAT_SHA1_BYTES + 2;
    authorityValue[2] = 0x80; authorityValue[3] = EXCAT_SHA1_BYTES;
    for (i = 0; i < EXCAT_SHA1_BYTES; i++) {
        identifierValue[2 + i] = subjectId[i];
        authorityValue[4 + i] = issuerId[i];
    }

    /* TBSCertificate */
    DerInit(&der, tbs, sizeof(tbs));
    DerBegin(&der, 0x30);
      DerBytes(&der, version3, sizeof(version3));
      DerUnsigned(&der, spec->serial, spec->serialBytes);
      DerAlgorithm(&der, kOidSha1WithRsa, sizeof(kOidSha1WithRsa));
      DerName(&der, spec->isAuthority ? spec->subjectName : spec->issuerName);
      DerBegin(&der, 0x30);
        DerPrimitive(&der, 0x17, kNotBefore, TextLength(kNotBefore));
        DerPrimitive(&der, 0x17, kNotAfter, TextLength(kNotAfter));
      DerEnd(&der);
      DerName(&der, spec->subjectName);
      DerBegin(&der, 0x30);                                   /* SubjectPublicKeyInfo */
        DerAlgorithm(&der, kOidRsaEncryption, sizeof(kOidRsaEncryption));
        DerBegin(&der, 0x03); DerByte(&der, 0); DerRsaPublicKey(&der, &spec->subjectKey); DerEnd(&der);
      DerEnd(&der);
      DerBegin(&der, 0xa3); DerBegin(&der, 0x30);              /* extensions [3] */
      if (spec->isAuthority) {
        DerExtension(&der, kOidBasicConstraints, sizeof(kOidBasicConstraints), 1,
                     kBasicConstraintsAuthority, sizeof(kBasicConstraintsAuthority));
        DerExtension(&der, kOidKeyUsage, sizeof(kOidKeyUsage), 1, kKeyUsageAuthority, sizeof(kKeyUsageAuthority));
        DerExtension(&der, kOidSubjectKeyIdentifier, sizeof(kOidSubjectKeyIdentifier), 0,
                     identifierValue, sizeof(identifierValue));
      } else {
        DerExtension(&der, kOidBasicConstraints, sizeof(kOidBasicConstraints), 1,
                     kBasicConstraintsEndEntity, sizeof(kBasicConstraintsEndEntity));
        DerExtension(&der, kOidKeyUsage, sizeof(kOidKeyUsage), 1, kKeyUsageSigner, sizeof(kKeyUsageSigner));
        DerExtension(&der, kOidExtendedKeyUsage, sizeof(kOidExtendedKeyUsage), 0,
                     kExtendedKeyUsageSigner, sizeof(kExtendedKeyUsageSigner));
        DerExtension(&der, kOidSubjectKeyIdentifier, sizeof(kOidSubjectKeyIdentifier), 0,
                     identifierValue, sizeof(identifierValue));
        DerExtension(&der, kOidAuthorityKeyIdentifier, sizeof(kOidAuthorityKeyIdentifier), 0,
                     authorityValue, sizeof(authorityValue));
      }
      DerEnd(&der); DerEnd(&der);
    DerEnd(&der);
    if (der.failed) return 0;
    tbsBytes = der.length;

    ExCryptoHashBegin(&hash, ExCryptoHashSha1);
    ExCryptoHashAppend(&hash, tbs, tbsBytes);
    ExCryptoHashFinish(&hash, digest);
    if (!sign(context, signingKey, digest, signature, sizeof(signature), &signatureBytes) || !signatureBytes)
        return 0;

    /* Certificate ::= SEQUENCE { tbs, signatureAlgorithm, BIT STRING signature } */
    DerInit(&der, output, capacity);
    DerBegin(&der, 0x30);
      DerBytes(&der, tbs, tbsBytes);
      DerAlgorithm(&der, kOidSha1WithRsa, sizeof(kOidSha1WithRsa));
      DerBegin(&der, 0x03); DerByte(&der, 0); DerBytes(&der, signature, signatureBytes); DerEnd(&der);
    DerEnd(&der);
    if (der.failed) return 0;
    *outputBytes = der.length;
    return 1;
}

/*===========================================================================
  Section 5 -- the catalog.

  Beyond a right signature, Windows 2000 has demands of a catalog that no
  documentation names. Windows File Protection (sfc.dll) computes a protected
  file's hash, finds the catalogs that list it and asks WinVerifyTrust about
  each, with the policy for drivers (DRIVER_ACTION_VERIFY). wintrust.dll then
    * looks the member up by its tag, the hash in hexadecimal digits, with a
      BINARY SEARCH through the members as they stand in the file: they have
      to be in ascending order of their tags. In any other order it misses
      most of them (TRUST_E_NOSIGNATURE, 0x800B0100) although each is there;
    * loads the subject interface package the member's information names: it
      has to be the one for program images (TRUST_E_PROVIDER_UNKNOWN,
      0x800B0001, otherwise);
    * wants a signer for the components of Windows (kExtendedKeyUsageSigner);
    * and the version of Windows in the attribute OSAttr (kOsAttrValue;
      ERROR_APP_WRONG_OS, 0x47F, otherwise).
  A file whose catalog fails in one of them is an unknown one to Windows File
  Protection: it is not put right again when something damages it, and when
  something replaces it, Windows asks for its CD.
===========================================================================*/
/* Read the tag/length header of the element at data[offset]: returns the
   offset of its content and sets *contentLength; 0 when malformed. */
static EXCAT_UINT32 DerContent(const EXCAT_BYTE *data, EXCAT_UINT32 size, EXCAT_UINT32 offset,
                               EXCAT_UINT32 *contentLength)
{
    EXCAT_UINT32 length, count, i;
    if (offset + 2 > size) return 0;
    length = data[offset + 1];
    offset += 2;
    if (length & 0x80) {
        count = length & 0x7f;
        if (count == 0 || count > 3 || offset + count > size) return 0;
        for (length = 0, i = 0; i < count; i++) length = (length << 8) | data[offset + i];
        offset += count;
    }
    if (length > size - offset) return 0;
    *contentLength = length;
    return offset;
}
static EXCAT_UINT32 DerSkip(const EXCAT_BYTE *data, EXCAT_UINT32 size, EXCAT_UINT32 offset)
{
    EXCAT_UINT32 length, content = DerContent(data, size, offset, &length);
    return content ? content + length : 0;
}

/* The signer certificate's issuer Name and serialNumber (whole DER elements),
   for the SignerInfo's issuerAndSerialNumber. */
static int IssuerAndSerial(const EXCAT_BYTE *certificate, EXCAT_UINT32 size,
                           EXCAT_UINT32 *serialOffset, EXCAT_UINT32 *serialBytes,
                           EXCAT_UINT32 *issuerOffset, EXCAT_UINT32 *issuerBytes)
{
    EXCAT_UINT32 length, offset, tbs, next;
    offset = DerContent(certificate, size, 0, &length);              /* Certificate */
    if (!offset) return 0;
    tbs = DerContent(certificate, size, offset, &length);            /* TBSCertificate */
    if (!tbs) return 0;
    offset = tbs;
    if (certificate[offset] == 0xa0) offset = DerSkip(certificate, size, offset);   /* version */
    if (!offset || certificate[offset] != 0x02) return 0;
    *serialOffset = offset;
    next = DerSkip(certificate, size, offset);
    if (!next) return 0;
    *serialBytes = next - offset;
    offset = DerSkip(certificate, size, next);                       /* signature AlgorithmIdentifier */
    if (!offset || certificate[offset] != 0x30) return 0;
    *issuerOffset = offset;
    next = DerSkip(certificate, size, offset);
    if (!next) return 0;
    *issuerBytes = next - offset;
    return 1;
}

static void HexUpper(EXCAT_BYTE value, char *two)
{
    static const char digits[] = "0123456789ABCDEF";
    two[0] = digits[value >> 4]; two[1] = digits[value & 15];
}

/* One catalog member. */
static void DerCatalogMember(DER_WRITER *der, const EXCAT_BYTE *fileHash)
{
    static const EXCAT_BYTE peImageFlags[] = { 0x03, 0x02, 0x05, 0x80 };   /* BIT STRING, 5 unused: 0x80 */
    char hex[2 * EXCAT_SHA1_BYTES];
    EXCAT_UINT32 i;
    for (i = 0; i < EXCAT_SHA1_BYTES; i++) HexUpper(fileHash[i], hex + 2 * i);
    DerBegin(der, 0x30);
      /* subjectIdentifier: the hash in hex, UTF-16LE, NUL-terminated. */
      DerBegin(der, 0x04);
      for (i = 0; i < 2 * EXCAT_SHA1_BYTES; i++) { DerByte(der, (EXCAT_BYTE)hex[i]); DerByte(der, 0); }
      DerByte(der, 0); DerByte(der, 0);
      DerEnd(der);
      DerBegin(der, 0x31);
        /* CAT_MEMBERINFO { BMPString subject GUID, INTEGER 0x200 (the certificate version) } */
        DerBegin(der, 0x30);
          DerBytes(der, kOidCatMemberInfo, sizeof(kOidCatMemberInfo));
          DerBegin(der, 0x31); DerBegin(der, 0x30);
            DerBmpString(der, 0x1e, kProgramImageSubject);
            DerSmallUnsigned(der, 0x200);
          DerEnd(der); DerEnd(der);
        DerEnd(der);
        /* SPC_INDIRECT_DATA { SPC_PE_IMAGE_DATA { flags, SpcLink file }, DigestInfo(SHA-1) } */
        DerBegin(der, 0x30);
          DerBytes(der, kOidSpcIndirectData, sizeof(kOidSpcIndirectData));
          DerBegin(der, 0x31); DerBegin(der, 0x30);
            DerBegin(der, 0x30);
              DerBytes(der, kOidSpcPeImageData, sizeof(kOidSpcPeImageData));
              DerBegin(der, 0x30);
                DerBytes(der, peImageFlags, sizeof(peImageFlags));
                DerBegin(der, 0xa0); DerBegin(der, 0xa2);
                  DerBmpString(der, 0x80, kObsoleteMoniker);
                DerEnd(der); DerEnd(der);
              DerEnd(der);
            DerEnd(der);
            DerBegin(der, 0x30);
              DerAlgorithm(der, kOidSha1, sizeof(kOidSha1));
              DerPrimitive(der, 0x04, fileHash, EXCAT_SHA1_BYTES);
            DerEnd(der);
          DerEnd(der); DerEnd(der);
        DerEnd(der);
      DerEnd(der);
    DerEnd(der);
}

/* Compare two byte strings (byte order, the shorter first when one is a prefix
   of the other): the order of a DER SET OF's encodings, and of hashes. */
static int CompareBytes(const EXCAT_BYTE *a, EXCAT_UINT32 aBytes, const EXCAT_BYTE *b, EXCAT_UINT32 bBytes)
{
    EXCAT_UINT32 i;
    for (i = 0; i < aBytes && i < bBytes; i++)
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return aBytes == bBytes ? 0 : (aBytes < bBytes ? -1 : 1);
}

/* The hash that follows `previous` in ascending order (0: the first one), 0
   after the last. Two files with the same hash are one member. */
static const EXCAT_BYTE *NextMemberHash(const EXCAT_CATALOG_SPEC *spec, const EXCAT_BYTE *previous)
{
    const EXCAT_BYTE *next = 0;
    EXCAT_UINT32 i;
    for (i = 0; i < spec->memberCount; i++) {
        const EXCAT_BYTE *hash = spec->memberHashes + EXCAT_SHA1_BYTES * i;
        if (previous && CompareBytes(hash, EXCAT_SHA1_BYTES, previous, EXCAT_SHA1_BYTES) <= 0) continue;
        if (next == 0 || CompareBytes(hash, EXCAT_SHA1_BYTES, next, EXCAT_SHA1_BYTES) < 0) next = hash;
    }
    return next;
}

/* The CTL. */
static void DerCatalogTrustList(DER_WRITER *der, const EXCAT_CATALOG_SPEC *spec)
{
    const EXCAT_BYTE *hash;
    EXCAT_UINT32 i;
    DerBegin(der, 0x30);
      DerBegin(der, 0x30); DerBytes(der, kOidCatalogList, sizeof(kOidCatalogList)); DerEnd(der);
      DerPrimitive(der, 0x04, spec->identifier, sizeof(spec->identifier));
      DerPrimitive(der, 0x17, spec->effectiveTime, TextLength(spec->effectiveTime));
      DerBegin(der, 0x30);
        DerBytes(der, kOidCatalogListMember, sizeof(kOidCatalogListMember));
        DerBytes(der, kNull, sizeof(kNull));
      DerEnd(der);
      DerBegin(der, 0x30);
      for (hash = NextMemberHash(spec, 0); hash; hash = NextMemberHash(spec, hash)) DerCatalogMember(der, hash);
      DerEnd(der);
      DerBegin(der, 0xa0); DerBegin(der, 0x30);               /* catalog attributes */
        DerBegin(der, 0x30);
          DerBytes(der, kOidCatNameValue, sizeof(kOidCatNameValue));
          DerBegin(der, 0x04); DerBegin(der, 0x30);
            DerBmpString(der, 0x1e, kOsAttrName);
            DerSmallUnsigned(der, CRYPTCAT_ATTR_AUTHENTICATED_ASCII);
            DerBegin(der, 0x04);
            for (i = 0; kOsAttrValue[i]; i++) { DerByte(der, (EXCAT_BYTE)kOsAttrValue[i]); DerByte(der, 0); }
            DerByte(der, 0); DerByte(der, 0);
            DerEnd(der);
          DerEnd(der); DerEnd(der);
        DerEnd(der);
      DerEnd(der); DerEnd(der);
    DerEnd(der);
}

int ExCatBuildCatalog(const EXCAT_CATALOG_SPEC *spec, EXCAT_SIGN_DIGEST sign, void *context,
                      EXCAT_BYTE *output, EXCAT_UINT32 capacity, EXCAT_UINT32 *outputBytes)
{
    static EXCAT_BYTE trustList[65536], attributes[1024], toSign[1100], signature[1024];
    EXCAT_UINT32 attributeStart[4], attributeBytes[4], order[4];
    EXCAT_UINT32 trustListBytes, contentLength, contentOffset, signatureBytes = 0, i, j;
    EXCAT_UINT32 serialOffset, serialBytes, issuerOffset, issuerBytes, attributesBytes;
    EXCAT_BYTE contentDigest[EXCAT_SHA1_BYTES], attributesDigest[EXCAT_SHA1_BYTES];
    DER_WRITER der;
    EXCRYPTO_HASH hash;

    *outputBytes = 0;
    if (!IssuerAndSerial(spec->signerCertificate, spec->signerCertificateBytes,
                         &serialOffset, &serialBytes, &issuerOffset, &issuerBytes))
        return 0;

    /* The CTL, and the digest the signature covers: SHA-1 of its content
       octets (inside its SEQUENCE header), as in Microsoft's catalogs. */
    DerInit(&der, trustList, sizeof(trustList));
    DerCatalogTrustList(&der, spec);
    if (der.failed) return 0;
    trustListBytes = der.length;
    contentOffset = DerContent(trustList, trustListBytes, 0, &contentLength);
    if (!contentOffset) return 0;
    ExCryptoHashBegin(&hash, ExCryptoHashSha1);
    ExCryptoHashAppend(&hash, trustList + contentOffset, contentLength);
    ExCryptoHashFinish(&hash, contentDigest);

    /* The four signed attributes, each encoded on its own, then sorted (DER
       SET OF): contentType, messageDigest, SpcStatementType, SpcSpOpusInfo. */
    DerInit(&der, attributes, sizeof(attributes));
    attributeStart[0] = der.length;
    DerBegin(&der, 0x30); DerBytes(&der, kOidContentType, sizeof(kOidContentType));
      DerBegin(&der, 0x31); DerBytes(&der, kOidCtl, sizeof(kOidCtl)); DerEnd(&der);
    DerEnd(&der);
    attributeStart[1] = der.length;
    DerBegin(&der, 0x30); DerBytes(&der, kOidMessageDigest, sizeof(kOidMessageDigest));
      DerBegin(&der, 0x31); DerPrimitive(&der, 0x04, contentDigest, EXCAT_SHA1_BYTES); DerEnd(&der);
    DerEnd(&der);
    attributeStart[2] = der.length;
    DerBegin(&der, 0x30); DerBytes(&der, kOidSpcStatementType, sizeof(kOidSpcStatementType));
      DerBegin(&der, 0x31); DerBegin(&der, 0x30); DerBytes(&der, kOidSpcIndividual, sizeof(kOidSpcIndividual));
      DerEnd(&der); DerEnd(&der);
    DerEnd(&der);
    attributeStart[3] = der.length;
    DerBegin(&der, 0x30); DerBytes(&der, kOidSpcSpOpusInfo, sizeof(kOidSpcSpOpusInfo));
      DerBegin(&der, 0x31); DerBegin(&der, 0x30);
        DerBegin(&der, 0xa0); DerBmpString(&der, 0x80, kProgramName); DerEnd(&der);
      DerEnd(&der); DerEnd(&der);
    DerEnd(&der);
    if (der.failed) return 0;
    for (i = 0; i < 4; i++) {
        attributeBytes[i] = (i < 3 ? attributeStart[i + 1] : der.length) - attributeStart[i];
        order[i] = i;
    }
    for (i = 1; i < 4; i++)                                 /* insertion sort of four */
        for (j = i; j > 0 && CompareBytes(attributes + attributeStart[order[j]], attributeBytes[order[j]],
                                          attributes + attributeStart[order[j - 1]],
                                          attributeBytes[order[j - 1]]) < 0; j--) {
            EXCAT_UINT32 swap = order[j]; order[j] = order[j - 1]; order[j - 1] = swap;
        }

    /* The signature covers the attributes as an explicit SET (DER), though
       the SignerInfo carries them [0] IMPLICIT. */
    DerInit(&der, toSign, sizeof(toSign));
    DerBegin(&der, 0x31);
    for (i = 0; i < 4; i++) DerBytes(&der, attributes + attributeStart[order[i]], attributeBytes[order[i]]);
    DerEnd(&der);
    if (der.failed) return 0;
    attributesBytes = der.length;
    ExCryptoHashBegin(&hash, ExCryptoHashSha1);
    ExCryptoHashAppend(&hash, toSign, attributesBytes);
    ExCryptoHashFinish(&hash, attributesDigest);
    if (!sign(context, ExCatSignerKey, attributesDigest, signature, sizeof(signature), &signatureBytes) ||
        !signatureBytes)
        return 0;

    /* ContentInfo { signedData, [0] SignedData { version 1, digestAlgorithms,
       encapContentInfo { CTL OID, [0] CTL }, [0] certificates, signerInfos } } */
    DerInit(&der, output, capacity);
    DerBegin(&der, 0x30);
      DerBytes(&der, kOidPkcs7SignedData, sizeof(kOidPkcs7SignedData));
      DerBegin(&der, 0xa0); DerBegin(&der, 0x30);
        DerSmallUnsigned(&der, 1);
        DerBegin(&der, 0x31); DerAlgorithm(&der, kOidSha1, sizeof(kOidSha1)); DerEnd(&der);
        DerBegin(&der, 0x30);
          DerBytes(&der, kOidCtl, sizeof(kOidCtl));
          DerBegin(&der, 0xa0); DerBytes(&der, trustList, trustListBytes); DerEnd(&der);
        DerEnd(&der);
        DerBegin(&der, 0xa0);
          DerBytes(&der, spec->signerCertificate, spec->signerCertificateBytes);
          DerBytes(&der, spec->rootCertificate, spec->rootCertificateBytes);
        DerEnd(&der);
        DerBegin(&der, 0x31); DerBegin(&der, 0x30);              /* SignerInfo */
          DerSmallUnsigned(&der, 1);
          DerBegin(&der, 0x30);
            DerBytes(&der, spec->signerCertificate + issuerOffset, issuerBytes);
            DerBytes(&der, spec->signerCertificate + serialOffset, serialBytes);
          DerEnd(&der);
          DerAlgorithm(&der, kOidSha1, sizeof(kOidSha1));
          DerBegin(&der, 0xa0);
          for (i = 0; i < 4; i++) DerBytes(&der, attributes + attributeStart[order[i]], attributeBytes[order[i]]);
          DerEnd(&der);
          DerAlgorithm(&der, kOidRsaEncryption, sizeof(kOidRsaEncryption));
          DerPrimitive(&der, 0x04, signature, signatureBytes);
        DerEnd(&der); DerEnd(&der);
      DerEnd(&der); DerEnd(&der);
    DerEnd(&der);
    if (der.failed) return 0;
    *outputBytes = der.length;
    return 1;
}
