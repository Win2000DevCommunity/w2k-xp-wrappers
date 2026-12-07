/*===========================================================================
  excrypto_aes.c -- ExCrypto AES block cipher (FIPS PUB 197, "Advanced
                    Encryption Standard"), for 128-, 192- and 256-bit keys.

  A direct, byte-oriented rendering of the specification: the cipher works on
  a 16-byte state laid out exactly as FIPS-197 section 3.4 describes (byte n
  of the input is state row n%4, column n/4), the round transformations are
  the four named in the standard, and the key schedule is section 5.2's
  KeyExpansion. Nothing is table-driven beyond the S-box itself, so every step
  can be checked against the standard by eye; the data volumes this library
  sees (license blobs and session keys) make the byte-oriented form more than
  fast enough.

  The S-box and its inverse below were generated from their mathematical
  definition (multiplicative inverse in GF(2^8) followed by the affine
  transformation of section 5.1.1) and are verified, with the whole cipher,
  against the FIPS-197 Appendix C known-answer vectors and NIST SP 800-38A by
  the host test harness.

  Chaining modes (CBC, ECB, ...) and padding are deliberately NOT here: each
  API family defines its own feedback-register and padding rules, so the
  CryptoAPI provider and the CNG layer implement them on top of these block
  functions.
===========================================================================*/
#include "excrypto.h"

/* SubBytes substitution table (FIPS-197 figure 7). */
static const EXCRYPTO_BYTE AesSubstitutionBox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16 };

/* InvSubBytes table (FIPS-197 figure 14). */
static const EXCRYPTO_BYTE AesInverseSubstitutionBox[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d };

/* Multiply by x (i.e. by 2) in GF(2^8) modulo x^8+x^4+x^3+x+1 (section 4.2.1). */
static EXCRYPTO_BYTE MultiplyByTwo(EXCRYPTO_BYTE value)
{
    return (EXCRYPTO_BYTE)((value << 1) ^ ((value & 0x80) ? 0x1b : 0x00));
}

/* General GF(2^8) product by repeated doubling (used by InvMixColumns). */
static EXCRYPTO_BYTE GaloisMultiply(EXCRYPTO_BYTE value, EXCRYPTO_BYTE factor)
{
    EXCRYPTO_BYTE product = 0;
    while (factor != 0) {
        if (factor & 1) product ^= value;
        value = MultiplyByTwo(value);
        factor >>= 1;
    }
    return product;
}

/*===========================================================================
  Key expansion (FIPS-197 section 5.2). Round key r occupies bytes
  16*r .. 16*r+15 of roundKeys, in the same byte order as the state, so
  AddRoundKey is a plain 16-byte XOR.
===========================================================================*/
EXCRYPTO_STATUS ExCryptoAesExpandKey(EXCRYPTO_AES_KEY *key, const EXCRYPTO_BYTE *keyMaterial,
                                     EXCRYPTO_UINT32 keyMaterialBytes)
{
    EXCRYPTO_UINT32 keyWords, totalWords, wordIndex;
    EXCRYPTO_BYTE roundConstant = 0x01;

    if (key == 0 || keyMaterial == 0) return ExCryptoInvalidParameter;
    if (keyMaterialBytes != 16 && keyMaterialBytes != 24 && keyMaterialBytes != 32)
        return ExCryptoInvalidParameter;

    keyWords        = keyMaterialBytes / 4;                 /* Nk: 4, 6 or 8   */
    key->keyBytes   = keyMaterialBytes;
    key->roundCount = keyWords + 6;                         /* Nr: 10, 12, 14  */
    totalWords      = 4 * (key->roundCount + 1);

    for (wordIndex = 0; wordIndex < keyMaterialBytes; wordIndex++)
        key->roundKeys[wordIndex] = keyMaterial[wordIndex];

    for (wordIndex = keyWords; wordIndex < totalWords; wordIndex++) {
        EXCRYPTO_BYTE word[4];
        const EXCRYPTO_BYTE *previous = &key->roundKeys[(wordIndex - 1) * 4];
        const EXCRYPTO_BYTE *keyWordsBack = &key->roundKeys[(wordIndex - keyWords) * 4];
        word[0] = previous[0]; word[1] = previous[1]; word[2] = previous[2]; word[3] = previous[3];

        if (wordIndex % keyWords == 0) {
            /* RotWord, SubWord, then XOR the round constant into the first byte. */
            EXCRYPTO_BYTE first = word[0];
            word[0] = (EXCRYPTO_BYTE)(AesSubstitutionBox[word[1]] ^ roundConstant);
            word[1] = AesSubstitutionBox[word[2]];
            word[2] = AesSubstitutionBox[word[3]];
            word[3] = AesSubstitutionBox[first];
            roundConstant = MultiplyByTwo(roundConstant);
        } else if (keyWords > 6 && wordIndex % keyWords == 4) {
            /* AES-256 only: an extra SubWord half-way through each key period. */
            word[0] = AesSubstitutionBox[word[0]];
            word[1] = AesSubstitutionBox[word[1]];
            word[2] = AesSubstitutionBox[word[2]];
            word[3] = AesSubstitutionBox[word[3]];
        }
        key->roundKeys[wordIndex * 4 + 0] = (EXCRYPTO_BYTE)(keyWordsBack[0] ^ word[0]);
        key->roundKeys[wordIndex * 4 + 1] = (EXCRYPTO_BYTE)(keyWordsBack[1] ^ word[1]);
        key->roundKeys[wordIndex * 4 + 2] = (EXCRYPTO_BYTE)(keyWordsBack[2] ^ word[2]);
        key->roundKeys[wordIndex * 4 + 3] = (EXCRYPTO_BYTE)(keyWordsBack[3] ^ word[3]);
    }
    return ExCryptoSuccess;
}

/*===========================================================================
  The round transformations. `state` is 16 bytes: index = row + 4 * column.
===========================================================================*/
static void AddRoundKey(EXCRYPTO_BYTE *state, const EXCRYPTO_BYTE *roundKey)
{
    unsigned int i;
    for (i = 0; i < 16; i++) state[i] ^= roundKey[i];
}

static void SubBytes(EXCRYPTO_BYTE *state)
{
    unsigned int i;
    for (i = 0; i < 16; i++) state[i] = AesSubstitutionBox[state[i]];
}

static void InverseSubBytes(EXCRYPTO_BYTE *state)
{
    unsigned int i;
    for (i = 0; i < 16; i++) state[i] = AesInverseSubstitutionBox[state[i]];
}

/* Row r is rotated left by r positions: s'[r][c] = s[r][(c + r) mod 4]. */
static void ShiftRows(EXCRYPTO_BYTE *state)
{
    EXCRYPTO_BYTE copy[16];
    unsigned int row, column;
    for (row = 0; row < 16; row++) copy[row] = state[row];
    for (row = 1; row < 4; row++)
        for (column = 0; column < 4; column++)
            state[row + 4 * column] = copy[row + 4 * ((column + row) & 3)];
}

/* Row r is rotated right by r positions: s'[r][(c + r) mod 4] = s[r][c]. */
static void InverseShiftRows(EXCRYPTO_BYTE *state)
{
    EXCRYPTO_BYTE copy[16];
    unsigned int row, column;
    for (row = 0; row < 16; row++) copy[row] = state[row];
    for (row = 1; row < 4; row++)
        for (column = 0; column < 4; column++)
            state[row + 4 * ((column + row) & 3)] = copy[row + 4 * column];
}

/* Each column is multiplied by the fixed polynomial {03}x^3+{01}x^2+{01}x+{02}. */
static void MixColumns(EXCRYPTO_BYTE *state)
{
    unsigned int column;
    for (column = 0; column < 4; column++) {
        EXCRYPTO_BYTE *c = state + 4 * column;
        EXCRYPTO_BYTE a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
        c[0] = (EXCRYPTO_BYTE)(MultiplyByTwo(a0) ^ (MultiplyByTwo(a1) ^ a1) ^ a2 ^ a3);
        c[1] = (EXCRYPTO_BYTE)(a0 ^ MultiplyByTwo(a1) ^ (MultiplyByTwo(a2) ^ a2) ^ a3);
        c[2] = (EXCRYPTO_BYTE)(a0 ^ a1 ^ MultiplyByTwo(a2) ^ (MultiplyByTwo(a3) ^ a3));
        c[3] = (EXCRYPTO_BYTE)((MultiplyByTwo(a0) ^ a0) ^ a1 ^ a2 ^ MultiplyByTwo(a3));
    }
}

/* Inverse: multiply by {0b}x^3+{0d}x^2+{09}x+{0e}. */
static void InverseMixColumns(EXCRYPTO_BYTE *state)
{
    unsigned int column;
    for (column = 0; column < 4; column++) {
        EXCRYPTO_BYTE *c = state + 4 * column;
        EXCRYPTO_BYTE a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
        c[0] = (EXCRYPTO_BYTE)(GaloisMultiply(a0, 0x0e) ^ GaloisMultiply(a1, 0x0b) ^
                               GaloisMultiply(a2, 0x0d) ^ GaloisMultiply(a3, 0x09));
        c[1] = (EXCRYPTO_BYTE)(GaloisMultiply(a0, 0x09) ^ GaloisMultiply(a1, 0x0e) ^
                               GaloisMultiply(a2, 0x0b) ^ GaloisMultiply(a3, 0x0d));
        c[2] = (EXCRYPTO_BYTE)(GaloisMultiply(a0, 0x0d) ^ GaloisMultiply(a1, 0x09) ^
                               GaloisMultiply(a2, 0x0e) ^ GaloisMultiply(a3, 0x0b));
        c[3] = (EXCRYPTO_BYTE)(GaloisMultiply(a0, 0x0b) ^ GaloisMultiply(a1, 0x0d) ^
                               GaloisMultiply(a2, 0x09) ^ GaloisMultiply(a3, 0x0e));
    }
}

/*===========================================================================
  Cipher (section 5.1) and inverse cipher (section 5.3).
===========================================================================*/
void ExCryptoAesEncryptBlock(const EXCRYPTO_AES_KEY *key, const EXCRYPTO_BYTE *input,
                             EXCRYPTO_BYTE *output)
{
    EXCRYPTO_BYTE state[16];
    unsigned int i, round;

    for (i = 0; i < 16; i++) state[i] = input[i];
    AddRoundKey(state, key->roundKeys);
    for (round = 1; round < key->roundCount; round++) {
        SubBytes(state);
        ShiftRows(state);
        MixColumns(state);
        AddRoundKey(state, key->roundKeys + 16 * round);
    }
    SubBytes(state);
    ShiftRows(state);
    AddRoundKey(state, key->roundKeys + 16 * key->roundCount);
    for (i = 0; i < 16; i++) output[i] = state[i];
    ExCryptoSecureZero(state, sizeof(state));
}

void ExCryptoAesDecryptBlock(const EXCRYPTO_AES_KEY *key, const EXCRYPTO_BYTE *input,
                             EXCRYPTO_BYTE *output)
{
    EXCRYPTO_BYTE state[16];
    unsigned int i, round;

    for (i = 0; i < 16; i++) state[i] = input[i];
    AddRoundKey(state, key->roundKeys + 16 * key->roundCount);
    for (round = key->roundCount - 1; round >= 1; round--) {
        InverseShiftRows(state);
        InverseSubBytes(state);
        AddRoundKey(state, key->roundKeys + 16 * round);
        InverseMixColumns(state);
    }
    InverseShiftRows(state);
    InverseSubBytes(state);
    AddRoundKey(state, key->roundKeys);
    for (i = 0; i < 16; i++) output[i] = state[i];
    ExCryptoSecureZero(state, sizeof(state));
}
