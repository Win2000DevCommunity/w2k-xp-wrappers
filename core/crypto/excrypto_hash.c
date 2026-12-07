/*===========================================================================
  excrypto_hash.c -- ExCrypto message digests: MD5, SHA-1, SHA-256, SHA-384
                     and SHA-512, plus the PKCS#1 DigestInfo prefixes.

  Standards implemented:
    MD5                     RFC 1321
    SHA-1, SHA-256,
    SHA-384, SHA-512        FIPS PUB 180-4, "Secure Hash Standard"
    DigestInfo encodings    RFC 8017 (PKCS #1 v2.2), section 9.2, note 1

  All five share one streaming engine: bytes are collected into a block-sized
  buffer and each full block is handed to the algorithm's compression
  function. Only the compression functions and the final length encoding
  differ (MD5 is little-endian throughout; the SHA family is big-endian, and
  SHA-384/512 use a 128-bit length field and 64-bit words).

  See include/excrypto.h for the library's design rules.
===========================================================================*/
#include "excrypto.h"

/*---------------------------------------------------------------------------
  Local helpers.
---------------------------------------------------------------------------*/
static EXCRYPTO_UINT32 RotateLeft32(EXCRYPTO_UINT32 value, unsigned int count)
{
    return (value << count) | (value >> (32 - count));
}

static EXCRYPTO_UINT32 RotateRight32(EXCRYPTO_UINT32 value, unsigned int count)
{
    return (value >> count) | (value << (32 - count));
}

static EXCRYPTO_UINT64 RotateRight64(EXCRYPTO_UINT64 value, unsigned int count)
{
    return (value >> count) | (value << (64 - count));
}

static EXCRYPTO_UINT32 LoadBigEndian32(const EXCRYPTO_BYTE *bytes)
{
    return ((EXCRYPTO_UINT32)bytes[0] << 24) | ((EXCRYPTO_UINT32)bytes[1] << 16) |
           ((EXCRYPTO_UINT32)bytes[2] << 8)  |  (EXCRYPTO_UINT32)bytes[3];
}

static EXCRYPTO_UINT32 LoadLittleEndian32(const EXCRYPTO_BYTE *bytes)
{
    return  (EXCRYPTO_UINT32)bytes[0]        | ((EXCRYPTO_UINT32)bytes[1] << 8) |
           ((EXCRYPTO_UINT32)bytes[2] << 16) | ((EXCRYPTO_UINT32)bytes[3] << 24);
}

static EXCRYPTO_UINT64 LoadBigEndian64(const EXCRYPTO_BYTE *bytes)
{
    return ((EXCRYPTO_UINT64)LoadBigEndian32(bytes) << 32) | LoadBigEndian32(bytes + 4);
}

static void StoreBigEndian32(EXCRYPTO_BYTE *bytes, EXCRYPTO_UINT32 value)
{
    bytes[0] = (EXCRYPTO_BYTE)(value >> 24);
    bytes[1] = (EXCRYPTO_BYTE)(value >> 16);
    bytes[2] = (EXCRYPTO_BYTE)(value >> 8);
    bytes[3] = (EXCRYPTO_BYTE)value;
}

static void StoreLittleEndian32(EXCRYPTO_BYTE *bytes, EXCRYPTO_UINT32 value)
{
    bytes[0] = (EXCRYPTO_BYTE)value;
    bytes[1] = (EXCRYPTO_BYTE)(value >> 8);
    bytes[2] = (EXCRYPTO_BYTE)(value >> 16);
    bytes[3] = (EXCRYPTO_BYTE)(value >> 24);
}

static void StoreBigEndian64(EXCRYPTO_BYTE *bytes, EXCRYPTO_UINT64 value)
{
    StoreBigEndian32(bytes, (EXCRYPTO_UINT32)(value >> 32));
    StoreBigEndian32(bytes + 4, (EXCRYPTO_UINT32)value);
}

/*===========================================================================
  MD5 compression function (RFC 1321, section 3.4).
===========================================================================*/
static const EXCRYPTO_UINT32 Md5SineConstants[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391 };

static const unsigned char Md5RotationCounts[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21 };

static void Md5CompressBlock(EXCRYPTO_UINT32 *state, const EXCRYPTO_BYTE *block)
{
    EXCRYPTO_UINT32 message[16];
    EXCRYPTO_UINT32 a = state[0], b = state[1], c = state[2], d = state[3];
    unsigned int round;

    for (round = 0; round < 16; round++)
        message[round] = LoadLittleEndian32(block + round * 4);

    for (round = 0; round < 64; round++) {
        EXCRYPTO_UINT32 mixed, rotated;
        unsigned int wordIndex;
        if (round < 16)      { mixed = (b & c) | (~b & d); wordIndex = round; }
        else if (round < 32) { mixed = (d & b) | (~d & c); wordIndex = (5 * round + 1) & 15; }
        else if (round < 48) { mixed = b ^ c ^ d;          wordIndex = (3 * round + 5) & 15; }
        else                 { mixed = c ^ (b | ~d);       wordIndex = (7 * round) & 15; }
        rotated = RotateLeft32(a + mixed + Md5SineConstants[round] + message[wordIndex],
                               Md5RotationCounts[round]);
        a = d; d = c; c = b; b = b + rotated;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
}

/*===========================================================================
  SHA-1 compression function (FIPS 180-4, section 6.1.2).
===========================================================================*/
static void Sha1CompressBlock(EXCRYPTO_UINT32 *state, const EXCRYPTO_BYTE *block)
{
    EXCRYPTO_UINT32 schedule[80];
    EXCRYPTO_UINT32 a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    unsigned int t;

    for (t = 0; t < 16; t++)
        schedule[t] = LoadBigEndian32(block + t * 4);
    for (t = 16; t < 80; t++)
        schedule[t] = RotateLeft32(schedule[t - 3] ^ schedule[t - 8] ^ schedule[t - 14] ^ schedule[t - 16], 1);

    for (t = 0; t < 80; t++) {
        EXCRYPTO_UINT32 function, constant, temporary;
        if (t < 20)      { function = (b & c) | (~b & d);          constant = 0x5a827999; }
        else if (t < 40) { function = b ^ c ^ d;                   constant = 0x6ed9eba1; }
        else if (t < 60) { function = (b & c) | (b & d) | (c & d); constant = 0x8f1bbcdc; }
        else             { function = b ^ c ^ d;                   constant = 0xca62c1d6; }
        temporary = RotateLeft32(a, 5) + function + e + constant + schedule[t];
        e = d; d = c; c = RotateLeft32(b, 30); b = a; a = temporary;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e;
}

/*===========================================================================
  SHA-256 compression function (FIPS 180-4, section 6.2.2).
===========================================================================*/
static const EXCRYPTO_UINT32 Sha256RoundConstants[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };

static void Sha256CompressBlock(EXCRYPTO_UINT32 *state, const EXCRYPTO_BYTE *block)
{
    EXCRYPTO_UINT32 schedule[64];
    EXCRYPTO_UINT32 a = state[0], b = state[1], c = state[2], d = state[3];
    EXCRYPTO_UINT32 e = state[4], f = state[5], g = state[6], h = state[7];
    unsigned int t;

    for (t = 0; t < 16; t++)
        schedule[t] = LoadBigEndian32(block + t * 4);
    for (t = 16; t < 64; t++) {
        EXCRYPTO_UINT32 sigma0 = RotateRight32(schedule[t - 15], 7) ^ RotateRight32(schedule[t - 15], 18) ^ (schedule[t - 15] >> 3);
        EXCRYPTO_UINT32 sigma1 = RotateRight32(schedule[t - 2], 17) ^ RotateRight32(schedule[t - 2], 19) ^ (schedule[t - 2] >> 10);
        schedule[t] = schedule[t - 16] + sigma0 + schedule[t - 7] + sigma1;
    }

    for (t = 0; t < 64; t++) {
        EXCRYPTO_UINT32 bigSigma1 = RotateRight32(e, 6) ^ RotateRight32(e, 11) ^ RotateRight32(e, 25);
        EXCRYPTO_UINT32 choose    = (e & f) ^ (~e & g);
        EXCRYPTO_UINT32 bigSigma0 = RotateRight32(a, 2) ^ RotateRight32(a, 13) ^ RotateRight32(a, 22);
        EXCRYPTO_UINT32 majority  = (a & b) ^ (a & c) ^ (b & c);
        EXCRYPTO_UINT32 temporary1 = h + bigSigma1 + choose + Sha256RoundConstants[t] + schedule[t];
        EXCRYPTO_UINT32 temporary2 = bigSigma0 + majority;
        h = g; g = f; f = e; e = d + temporary1;
        d = c; c = b; b = a; a = temporary1 + temporary2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

/*===========================================================================
  SHA-512 compression function, shared by SHA-384 (FIPS 180-4, 6.4.2).
===========================================================================*/
static const EXCRYPTO_UINT64 Sha512RoundConstants[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL };

static void Sha512CompressBlock(EXCRYPTO_UINT64 *state, const EXCRYPTO_BYTE *block)
{
    EXCRYPTO_UINT64 schedule[80];
    EXCRYPTO_UINT64 a = state[0], b = state[1], c = state[2], d = state[3];
    EXCRYPTO_UINT64 e = state[4], f = state[5], g = state[6], h = state[7];
    unsigned int t;

    for (t = 0; t < 16; t++)
        schedule[t] = LoadBigEndian64(block + t * 8);
    for (t = 16; t < 80; t++) {
        EXCRYPTO_UINT64 sigma0 = RotateRight64(schedule[t - 15], 1) ^ RotateRight64(schedule[t - 15], 8) ^ (schedule[t - 15] >> 7);
        EXCRYPTO_UINT64 sigma1 = RotateRight64(schedule[t - 2], 19) ^ RotateRight64(schedule[t - 2], 61) ^ (schedule[t - 2] >> 6);
        schedule[t] = schedule[t - 16] + sigma0 + schedule[t - 7] + sigma1;
    }

    for (t = 0; t < 80; t++) {
        EXCRYPTO_UINT64 bigSigma1 = RotateRight64(e, 14) ^ RotateRight64(e, 18) ^ RotateRight64(e, 41);
        EXCRYPTO_UINT64 choose    = (e & f) ^ (~e & g);
        EXCRYPTO_UINT64 bigSigma0 = RotateRight64(a, 28) ^ RotateRight64(a, 34) ^ RotateRight64(a, 39);
        EXCRYPTO_UINT64 majority  = (a & b) ^ (a & c) ^ (b & c);
        EXCRYPTO_UINT64 temporary1 = h + bigSigma1 + choose + Sha512RoundConstants[t] + schedule[t];
        EXCRYPTO_UINT64 temporary2 = bigSigma0 + majority;
        h = g; g = f; f = e; e = d + temporary1;
        d = c; c = b; b = a; a = temporary1 + temporary2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

/*===========================================================================
  Algorithm table: sizes and initial hash values.
===========================================================================*/
static const EXCRYPTO_UINT32 Md5InitialState[4]    = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };
static const EXCRYPTO_UINT32 Sha1InitialState[5]   = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
static const EXCRYPTO_UINT32 Sha256InitialState[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                                       0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
static const EXCRYPTO_UINT64 Sha384InitialState[8] = {
    0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
    0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL, 0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL };
static const EXCRYPTO_UINT64 Sha512InitialState[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL };

EXCRYPTO_UINT32 ExCryptoHashDigestBytes(EXCRYPTO_HASH_ALGORITHM algorithm)
{
    switch (algorithm) {
        case ExCryptoHashMd5:    return 16;
        case ExCryptoHashSha1:   return 20;
        case ExCryptoHashSha256: return 32;
        case ExCryptoHashSha384: return 48;
        case ExCryptoHashSha512: return 64;
        default:                 return 0;
    }
}

EXCRYPTO_UINT32 ExCryptoHashBlockBytes(EXCRYPTO_HASH_ALGORITHM algorithm)
{
    switch (algorithm) {
        case ExCryptoHashMd5:
        case ExCryptoHashSha1:
        case ExCryptoHashSha256: return 64;
        case ExCryptoHashSha384:
        case ExCryptoHashSha512: return 128;
        default:                 return 0;
    }
}

EXCRYPTO_STATUS ExCryptoHashBegin(EXCRYPTO_HASH *hash, EXCRYPTO_HASH_ALGORITHM algorithm)
{
    unsigned int i;
    if (hash == 0) return ExCryptoInvalidParameter;
    hash->digestBytes = ExCryptoHashDigestBytes(algorithm);
    if (hash->digestBytes == 0) return ExCryptoUnsupported;
    hash->algorithm    = algorithm;
    hash->blockBytes   = ExCryptoHashBlockBytes(algorithm);
    hash->pendingBytes = 0;
    hash->messageBytes = 0;
    for (i = 0; i < 8; i++) hash->state.words64[i] = 0;
    switch (algorithm) {
        case ExCryptoHashMd5:    for (i = 0; i < 4; i++) hash->state.words32[i] = Md5InitialState[i];    break;
        case ExCryptoHashSha1:   for (i = 0; i < 5; i++) hash->state.words32[i] = Sha1InitialState[i];   break;
        case ExCryptoHashSha256: for (i = 0; i < 8; i++) hash->state.words32[i] = Sha256InitialState[i]; break;
        case ExCryptoHashSha384: for (i = 0; i < 8; i++) hash->state.words64[i] = Sha384InitialState[i]; break;
        case ExCryptoHashSha512: for (i = 0; i < 8; i++) hash->state.words64[i] = Sha512InitialState[i]; break;
        default:                 return ExCryptoUnsupported;
    }
    return ExCryptoSuccess;
}

/* Run the algorithm's compression function over one full block. */
static void CompressBlock(EXCRYPTO_HASH *hash, const EXCRYPTO_BYTE *block)
{
    switch (hash->algorithm) {
        case ExCryptoHashMd5:    Md5CompressBlock(hash->state.words32, block);    break;
        case ExCryptoHashSha1:   Sha1CompressBlock(hash->state.words32, block);   break;
        case ExCryptoHashSha256: Sha256CompressBlock(hash->state.words32, block); break;
        case ExCryptoHashSha384:
        case ExCryptoHashSha512: Sha512CompressBlock(hash->state.words64, block); break;
        default:                 break;
    }
}

void ExCryptoHashAppend(EXCRYPTO_HASH *hash, const void *data, EXCRYPTO_UINT32 length)
{
    const EXCRYPTO_BYTE *input = (const EXCRYPTO_BYTE *)data;
    if (hash == 0 || length == 0) return;
    hash->messageBytes += length;

    /* Top up a partially filled block first. */
    if (hash->pendingBytes != 0) {
        EXCRYPTO_UINT32 room = hash->blockBytes - hash->pendingBytes;
        EXCRYPTO_UINT32 take = (length < room) ? length : room;
        EXCRYPTO_UINT32 i;
        for (i = 0; i < take; i++) hash->pendingBlock[hash->pendingBytes + i] = input[i];
        hash->pendingBytes += take;
        input += take;
        length -= take;
        if (hash->pendingBytes < hash->blockBytes) return;
        CompressBlock(hash, hash->pendingBlock);
        hash->pendingBytes = 0;
    }
    /* Whole blocks straight from the caller's buffer. */
    while (length >= hash->blockBytes) {
        CompressBlock(hash, input);
        input += hash->blockBytes;
        length -= hash->blockBytes;
    }
    /* Keep the tail for later. */
    {
        EXCRYPTO_UINT32 i;
        for (i = 0; i < length; i++) hash->pendingBlock[i] = input[i];
        hash->pendingBytes = length;
    }
}

void ExCryptoHashFinish(EXCRYPTO_HASH *hash, EXCRYPTO_BYTE *digest)
{
    /* The padding is a single 0x80 byte, zeros up to the length field, and the
       message length in bits: 8 bytes (little-endian for MD5, big-endian for
       SHA-1/256) or 16 bytes big-endian for SHA-384/512. */
    EXCRYPTO_UINT32 lengthFieldBytes = (hash->blockBytes == 128) ? 16 : 8;
    EXCRYPTO_UINT64 bitCountLow  = hash->messageBytes << 3;
    EXCRYPTO_UINT64 bitCountHigh = hash->messageBytes >> 61;    /* only for 128-bit fields */
    EXCRYPTO_UINT32 i;

    hash->pendingBlock[hash->pendingBytes++] = 0x80;
    if (hash->pendingBytes > hash->blockBytes - lengthFieldBytes) {
        /* No room left for the length: pad this block out and start another. */
        while (hash->pendingBytes < hash->blockBytes) hash->pendingBlock[hash->pendingBytes++] = 0;
        CompressBlock(hash, hash->pendingBlock);
        hash->pendingBytes = 0;
    }
    while (hash->pendingBytes < hash->blockBytes - lengthFieldBytes)
        hash->pendingBlock[hash->pendingBytes++] = 0;

    if (hash->algorithm == ExCryptoHashMd5) {
        StoreLittleEndian32(hash->pendingBlock + hash->blockBytes - 8, (EXCRYPTO_UINT32)bitCountLow);
        StoreLittleEndian32(hash->pendingBlock + hash->blockBytes - 4, (EXCRYPTO_UINT32)(bitCountLow >> 32));
    } else if (lengthFieldBytes == 16) {
        StoreBigEndian64(hash->pendingBlock + hash->blockBytes - 16, bitCountHigh);
        StoreBigEndian64(hash->pendingBlock + hash->blockBytes - 8, bitCountLow);
    } else {
        StoreBigEndian64(hash->pendingBlock + hash->blockBytes - 8, bitCountLow);
    }
    CompressBlock(hash, hash->pendingBlock);
    hash->pendingBytes = 0;

    /* Serialize the state words; SHA-384 simply truncates the SHA-512 output. */
    switch (hash->algorithm) {
        case ExCryptoHashMd5:
            for (i = 0; i < 4; i++) StoreLittleEndian32(digest + i * 4, hash->state.words32[i]);
            break;
        case ExCryptoHashSha1:
        case ExCryptoHashSha256:
            for (i = 0; i < hash->digestBytes / 4; i++) StoreBigEndian32(digest + i * 4, hash->state.words32[i]);
            break;
        case ExCryptoHashSha384:
        case ExCryptoHashSha512:
            for (i = 0; i < hash->digestBytes / 8; i++) StoreBigEndian64(digest + i * 8, hash->state.words64[i]);
            break;
        default:
            break;
    }
}

EXCRYPTO_STATUS ExCryptoHashBuffer(EXCRYPTO_HASH_ALGORITHM algorithm, const void *data,
                                   EXCRYPTO_UINT32 length, EXCRYPTO_BYTE *digest)
{
    EXCRYPTO_HASH hash;
    EXCRYPTO_STATUS status = ExCryptoHashBegin(&hash, algorithm);
    if (status != ExCryptoSuccess) return status;
    ExCryptoHashAppend(&hash, data, length);
    ExCryptoHashFinish(&hash, digest);
    return ExCryptoSuccess;
}

/*===========================================================================
  PKCS#1 v1.5 DigestInfo prefixes: DER of
      DigestInfo ::= SEQUENCE { digestAlgorithm AlgorithmIdentifier,
                                digest OCTET STRING }
  up to (and including) the OCTET STRING header; the digest itself follows.
  Values from RFC 8017, section 9.2, note 1.
===========================================================================*/
static const EXCRYPTO_BYTE DigestInfoMd5[]    = { 0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86,
                                                  0xf7, 0x0d, 0x02, 0x05, 0x05, 0x00, 0x04, 0x10 };
static const EXCRYPTO_BYTE DigestInfoSha1[]   = { 0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02,
                                                  0x1a, 0x05, 0x00, 0x04, 0x14 };
static const EXCRYPTO_BYTE DigestInfoSha256[] = { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                                  0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 };
static const EXCRYPTO_BYTE DigestInfoSha384[] = { 0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                                  0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30 };
static const EXCRYPTO_BYTE DigestInfoSha512[] = { 0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                                  0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40 };

const EXCRYPTO_BYTE *ExCryptoHashDigestInfoPrefix(EXCRYPTO_HASH_ALGORITHM algorithm,
                                                  EXCRYPTO_UINT32 *prefixBytes)
{
    const EXCRYPTO_BYTE *prefix = 0;
    EXCRYPTO_UINT32 length = 0;
    switch (algorithm) {
        case ExCryptoHashMd5:    prefix = DigestInfoMd5;    length = sizeof(DigestInfoMd5);    break;
        case ExCryptoHashSha1:   prefix = DigestInfoSha1;   length = sizeof(DigestInfoSha1);   break;
        case ExCryptoHashSha256: prefix = DigestInfoSha256; length = sizeof(DigestInfoSha256); break;
        case ExCryptoHashSha384: prefix = DigestInfoSha384; length = sizeof(DigestInfoSha384); break;
        case ExCryptoHashSha512: prefix = DigestInfoSha512; length = sizeof(DigestInfoSha512); break;
        default:                 break;
    }
    if (prefixBytes != 0) *prefixBytes = length;
    return prefix;
}
