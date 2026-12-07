/*===========================================================================
  excrypto_pkcs1.c -- ExCrypto PKCS#1 encodings (RFC 8017, "PKCS #1: RSA
                      Cryptography Specifications Version 2.2").

    EMSA-PKCS1-v1_5   signature encoding                       section 9.2
    RSAES-PKCS1-v1_5  encryption padding (block type 2)        section 7.2
    RSAES-OAEP        encryption padding with MGF1             section 7.1

  These functions only build and check the "encoded message" (EM), the
  big-endian string that is fed to (or comes out of) the raw RSA operation in
  excrypto_rsa.c. They never touch key material.
===========================================================================*/
#include "excrypto.h"

/*===========================================================================
  EMSA-PKCS1-v1_5:  EM = 00 01 FF..FF 00 || T,  T = DigestInfo || digest.
===========================================================================*/
EXCRYPTO_STATUS ExCryptoPkcs1SignatureEncode(EXCRYPTO_HASH_ALGORITHM algorithm,
                                             const EXCRYPTO_BYTE *digest, EXCRYPTO_UINT32 digestBytes,
                                             EXCRYPTO_BYTE *encoded, EXCRYPTO_UINT32 encodedBytes)
{
    const EXCRYPTO_BYTE *prefix = 0;
    EXCRYPTO_UINT32 prefixBytes = 0, payloadBytes, paddingBytes, i;

    if (digest == 0 || encoded == 0) return ExCryptoInvalidParameter;
    if (algorithm != ExCryptoHashNone) {
        prefix = ExCryptoHashDigestInfoPrefix(algorithm, &prefixBytes);
        if (prefix == 0) return ExCryptoUnsupported;
        if (digestBytes != ExCryptoHashDigestBytes(algorithm)) return ExCryptoInvalidParameter;
    }
    payloadBytes = prefixBytes + digestBytes;
    if (encodedBytes < payloadBytes + 11) return ExCryptoMessageTooLong;   /* >= 8 bytes of FF */

    paddingBytes = encodedBytes - payloadBytes - 3;
    encoded[0] = 0x00;
    encoded[1] = 0x01;
    for (i = 0; i < paddingBytes; i++) encoded[2 + i] = 0xff;
    encoded[2 + paddingBytes] = 0x00;
    for (i = 0; i < prefixBytes; i++) encoded[3 + paddingBytes + i] = prefix[i];
    for (i = 0; i < digestBytes; i++) encoded[3 + paddingBytes + prefixBytes + i] = digest[i];
    return ExCryptoSuccess;
}

/*===========================================================================
  RSAES-PKCS1-v1_5:  EM = 00 02 PS 00 || M,  PS = non-zero random bytes.
===========================================================================*/
EXCRYPTO_STATUS ExCryptoPkcs1EncryptionEncode(const EXCRYPTO_BYTE *message, EXCRYPTO_UINT32 messageBytes,
                                              EXCRYPTO_BYTE *encoded, EXCRYPTO_UINT32 encodedBytes,
                                              EXCRYPTO_RANDOM_SOURCE random, void *randomContext)
{
    EXCRYPTO_UINT32 paddingBytes, i;

    if ((message == 0 && messageBytes != 0) || encoded == 0 || random == 0)
        return ExCryptoInvalidParameter;
    if (encodedBytes < messageBytes + 11) return ExCryptoMessageTooLong;

    paddingBytes = encodedBytes - messageBytes - 3;
    encoded[0] = 0x00;
    encoded[1] = 0x02;
    if (!random(randomContext, encoded + 2, paddingBytes)) return ExCryptoRandomFailure;
    /* PS must contain no zero byte (a zero marks the end of the padding):
       redraw each zero byte individually. A source that keeps producing zeros
       is broken; give up rather than loop forever. */
    for (i = 0; i < paddingBytes; i++) {
        unsigned int attempts = 0;
        while (encoded[2 + i] == 0) {
            if (++attempts > 64 || !random(randomContext, encoded + 2 + i, 1))
                return ExCryptoRandomFailure;
        }
    }
    encoded[2 + paddingBytes] = 0x00;
    for (i = 0; i < messageBytes; i++) encoded[3 + paddingBytes + i] = message[i];
    return ExCryptoSuccess;
}

EXCRYPTO_STATUS ExCryptoPkcs1EncryptionDecode(const EXCRYPTO_BYTE *encoded, EXCRYPTO_UINT32 encodedBytes,
                                              EXCRYPTO_UINT32 *messageOffset, EXCRYPTO_UINT32 *messageBytes)
{
    EXCRYPTO_UINT32 separator;

    if (encoded == 0 || messageOffset == 0 || messageBytes == 0) return ExCryptoInvalidParameter;
    if (encodedBytes < 11 || encoded[0] != 0x00 || encoded[1] != 0x02) return ExCryptoDecodingError;

    /* Find the 00 separator after at least eight non-zero padding bytes. */
    for (separator = 2; separator < encodedBytes; separator++)
        if (encoded[separator] == 0x00) break;
    if (separator == encodedBytes || separator < 10) return ExCryptoDecodingError;

    *messageOffset = separator + 1;
    *messageBytes  = encodedBytes - separator - 1;
    return ExCryptoSuccess;
}

/*===========================================================================
  RSAES-OAEP.

      DB = lHash || PS(zeros) || 01 || M                       (k - hLen - 1)
      maskedDB   = DB   XOR MGF1(seed,     k - hLen - 1)
      maskedSeed = seed XOR MGF1(maskedDB, hLen)
      EM = 00 || maskedSeed || maskedDB                         (k bytes)
===========================================================================*/

/* target ^= MGF1(seed, targetBytes) with the given hash (RFC 8017 B.2.1):
   the concatenation of Hash(seed || C) for the 4-byte big-endian counters
   C = 0, 1, 2, ... truncated to targetBytes. */
static void XorMaskGeneration(EXCRYPTO_HASH_ALGORITHM algorithm,
                              const EXCRYPTO_BYTE *seed, EXCRYPTO_UINT32 seedBytes,
                              EXCRYPTO_BYTE *target, EXCRYPTO_UINT32 targetBytes)
{
    EXCRYPTO_BYTE block[EXCRYPTO_MAX_DIGEST_BYTES];
    EXCRYPTO_UINT32 digestBytes = ExCryptoHashDigestBytes(algorithm);
    EXCRYPTO_UINT32 counter = 0, produced = 0, i;

    while (produced < targetBytes) {
        EXCRYPTO_HASH hash;
        EXCRYPTO_BYTE counterBytes[4];
        counterBytes[0] = (EXCRYPTO_BYTE)(counter >> 24);
        counterBytes[1] = (EXCRYPTO_BYTE)(counter >> 16);
        counterBytes[2] = (EXCRYPTO_BYTE)(counter >> 8);
        counterBytes[3] = (EXCRYPTO_BYTE)counter;
        ExCryptoHashBegin(&hash, algorithm);
        ExCryptoHashAppend(&hash, seed, seedBytes);
        ExCryptoHashAppend(&hash, counterBytes, 4);
        ExCryptoHashFinish(&hash, block);
        for (i = 0; i < digestBytes && produced < targetBytes; i++, produced++)
            target[produced] ^= block[i];
        counter++;
    }
    ExCryptoSecureZero(block, sizeof(block));
}

EXCRYPTO_STATUS ExCryptoOaepEncode(EXCRYPTO_HASH_ALGORITHM algorithm,
                                   const EXCRYPTO_BYTE *label, EXCRYPTO_UINT32 labelBytes,
                                   const EXCRYPTO_BYTE *message, EXCRYPTO_UINT32 messageBytes,
                                   EXCRYPTO_BYTE *encoded, EXCRYPTO_UINT32 encodedBytes,
                                   EXCRYPTO_RANDOM_SOURCE random, void *randomContext)
{
    EXCRYPTO_UINT32 digestBytes = ExCryptoHashDigestBytes(algorithm);
    EXCRYPTO_BYTE *seed, *dataBlock;
    EXCRYPTO_UINT32 dataBlockBytes, i;

    if (digestBytes == 0) return ExCryptoUnsupported;
    if ((message == 0 && messageBytes != 0) || (label == 0 && labelBytes != 0) ||
        encoded == 0 || random == 0)
        return ExCryptoInvalidParameter;
    if (encodedBytes < 2 * digestBytes + 2 || messageBytes > encodedBytes - 2 * digestBytes - 2)
        return ExCryptoMessageTooLong;

    seed = encoded + 1;
    dataBlock = encoded + 1 + digestBytes;
    dataBlockBytes = encodedBytes - digestBytes - 1;

    /* DB = lHash || 00..00 || 01 || M */
    ExCryptoHashBuffer(algorithm, label, labelBytes, dataBlock);
    for (i = digestBytes; i < dataBlockBytes - messageBytes - 1; i++) dataBlock[i] = 0x00;
    dataBlock[dataBlockBytes - messageBytes - 1] = 0x01;
    for (i = 0; i < messageBytes; i++) dataBlock[dataBlockBytes - messageBytes + i] = message[i];

    /* Random seed, then the two masking passes. */
    if (!random(randomContext, seed, digestBytes)) return ExCryptoRandomFailure;
    XorMaskGeneration(algorithm, seed, digestBytes, dataBlock, dataBlockBytes);
    XorMaskGeneration(algorithm, dataBlock, dataBlockBytes, seed, digestBytes);
    encoded[0] = 0x00;
    return ExCryptoSuccess;
}

EXCRYPTO_STATUS ExCryptoOaepDecode(EXCRYPTO_HASH_ALGORITHM algorithm,
                                   const EXCRYPTO_BYTE *label, EXCRYPTO_UINT32 labelBytes,
                                   EXCRYPTO_BYTE *encoded, EXCRYPTO_UINT32 encodedBytes,
                                   EXCRYPTO_UINT32 *messageOffset, EXCRYPTO_UINT32 *messageBytes)
{
    EXCRYPTO_UINT32 digestBytes = ExCryptoHashDigestBytes(algorithm);
    EXCRYPTO_BYTE expectedLabelHash[EXCRYPTO_MAX_DIGEST_BYTES];
    EXCRYPTO_BYTE *seed, *dataBlock;
    EXCRYPTO_UINT32 dataBlockBytes, index;
    int malformed;

    if (digestBytes == 0) return ExCryptoUnsupported;
    if (encoded == 0 || messageOffset == 0 || messageBytes == 0 || (label == 0 && labelBytes != 0))
        return ExCryptoInvalidParameter;
    if (encodedBytes < 2 * digestBytes + 2) return ExCryptoDecodingError;

    seed = encoded + 1;
    dataBlock = encoded + 1 + digestBytes;
    dataBlockBytes = encodedBytes - digestBytes - 1;

    /* Undo the masks in the reverse order they were applied. */
    XorMaskGeneration(algorithm, dataBlock, dataBlockBytes, seed, digestBytes);
    XorMaskGeneration(algorithm, seed, digestBytes, dataBlock, dataBlockBytes);

    /* Every check is evaluated before deciding, so the outcome does not
       depend on which check failed first (RFC 8017 7.1.2 note). */
    ExCryptoHashBuffer(algorithm, label, labelBytes, expectedLabelHash);
    malformed = (encoded[0] != 0x00);
    malformed |= ExCryptoConstantTimeCompare(dataBlock, expectedLabelHash, digestBytes);
    for (index = digestBytes; index < dataBlockBytes && dataBlock[index] == 0x00; index++)
        ;
    malformed |= (index == dataBlockBytes || dataBlock[index] != 0x01);
    if (malformed) return ExCryptoDecodingError;

    *messageOffset = 1 + digestBytes + index + 1;
    *messageBytes  = dataBlockBytes - index - 1;
    return ExCryptoSuccess;
}
