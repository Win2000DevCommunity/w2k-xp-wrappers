/*===========================================================================
  exadvapi.c -- ExAdvapi.dll, the advapi32.dll extension module of ExWrapper.

  First batch: the MD4, MD5 and SHA-1 hash primitives that advapi32 exported
  (undocumented but widely used by authentication and integrity code) after
  Windows 2000. Each is a complete, standard implementation of the published
  algorithm -- no delegation, no stubs. The algorithms are pure computation,
  so they are identical on every CPU and every language of Windows.

  The context structures and what each function leaves in them are Windows XP
  SP3's (advapi32 5.1.2600.5512, read with its symbols): a caller that looks
  into a context, reuses one after the Final call or copies one in the middle
  of a hash finds what it finds on XP. MD5_CTX keeps the bit count first,
  MD4_CTX the state first; MD5Final and MD4Final clear the input block;
  A_SHAUpdate counts bytes and A_SHAFinal starts the context again.
===========================================================================*/
#include "excore.h"

/*===========================================================================
  Freestanding memory helpers (block copy/clear used by the hash cores).
===========================================================================*/
void *memcpy(void *dst, const void *src, unsigned int n)
{ BYTE *d=(BYTE*)dst; const BYTE *s=(const BYTE*)src; while(n--)*d++=*s++; return dst; }
void *memset(void *dst, int v, unsigned int n)
{ BYTE *d=(BYTE*)dst; while(n--)*d++=(BYTE)v; return dst; }

/* 32-bit left rotate, shared by all three algorithms. */
static ULONG Rotl32(ULONG value, int count)
{
    return (value << count) | (value >> (32 - count));
}

/* One algorithm's compression of a 64-byte block into its running state. */
typedef void (*EXA_BLOCK_TRANSFORM)(ULONG *state, const BYTE block[64]);

/*
 * Windows XP's update loop -- its MD4Update, MD5Update and A_SHAUpdate
 * (77DD8CF4, 77DE7132, 77DFB1A1) share it -- with the same effect on the
 * context: a partly filled block is completed from the input and hashed;
 * then the whole blocks are hashed straight from the caller's buffer when it
 * is DWORD-aligned, or each copied into the context's block and hashed there
 * when it is not; the rest is copied into the block after the bytes already
 * in it. (What the block holds beyond its fill therefore depends on the
 * caller's buffer, as on XP; the hash does not.) `index` is the number of
 * bytes already in the block; the count was advanced by the caller.
 */
static void ExaUpdateBlocks(ULONG *state, BYTE block[64], unsigned int index, const BYTE *data,
                            unsigned int length, EXA_BLOCK_TRANSFORM transform)
{
    if (index > 0 && index + length >= 64) {
        memcpy(&block[index], data, 64 - index);
        transform(state, block);
        data += 64 - index;
        length -= 64 - index;
        index = 0;
    }
    if (((ULONG_PTR)data & 3) == 0) {
        for (; length >= 64; data += 64, length -= 64)
            transform(state, data);
    } else {
        for (; length >= 64; data += 64, length -= 64) {
            memcpy(block, data, 64);
            transform(state, block);
        }
    }
    memcpy(&block[index], data, length);
}

/*===========================================================================
  MD5 (RFC 1321). Little-endian message schedule.
===========================================================================*/
typedef struct {
    ULONG i[2];          /* 64-bit message length in bits */
    ULONG buf[4];        /* running state A,B,C,D          */
    BYTE  in[64];        /* current 64-byte block          */
    BYTE  digest[16];    /* final digest                   */
} MD5_CTX;

#define MD5_F(x,y,z) (((x)&(y)) | (~(x)&(z)))
#define MD5_G(x,y,z) (((x)&(z)) | ((y)&~(z)))
#define MD5_H(x,y,z) ((x)^(y)^(z))
#define MD5_I(x,y,z) ((y) ^ ((x) | ~(z)))
#define MD5_STEP(f,a,b,c,d,x,s,ac) \
    (a) += f((b),(c),(d)) + (x) + (ULONG)(ac); \
    (a) = Rotl32((a),(s)); (a) += (b);

static void Md5Transform(ULONG state[4], const BYTE block[64])
{
    ULONG a=state[0], b=state[1], c=state[2], d=state[3];
    ULONG x[16];
    int j;
    for (j = 0; j < 16; j++)
        x[j] = (ULONG)block[j*4] | ((ULONG)block[j*4+1]<<8) |
               ((ULONG)block[j*4+2]<<16) | ((ULONG)block[j*4+3]<<24);

    MD5_STEP(MD5_F,a,b,c,d,x[ 0], 7,0xd76aa478) MD5_STEP(MD5_F,d,a,b,c,x[ 1],12,0xe8c7b756)
    MD5_STEP(MD5_F,c,d,a,b,x[ 2],17,0x242070db) MD5_STEP(MD5_F,b,c,d,a,x[ 3],22,0xc1bdceee)
    MD5_STEP(MD5_F,a,b,c,d,x[ 4], 7,0xf57c0faf) MD5_STEP(MD5_F,d,a,b,c,x[ 5],12,0x4787c62a)
    MD5_STEP(MD5_F,c,d,a,b,x[ 6],17,0xa8304613) MD5_STEP(MD5_F,b,c,d,a,x[ 7],22,0xfd469501)
    MD5_STEP(MD5_F,a,b,c,d,x[ 8], 7,0x698098d8) MD5_STEP(MD5_F,d,a,b,c,x[ 9],12,0x8b44f7af)
    MD5_STEP(MD5_F,c,d,a,b,x[10],17,0xffff5bb1) MD5_STEP(MD5_F,b,c,d,a,x[11],22,0x895cd7be)
    MD5_STEP(MD5_F,a,b,c,d,x[12], 7,0x6b901122) MD5_STEP(MD5_F,d,a,b,c,x[13],12,0xfd987193)
    MD5_STEP(MD5_F,c,d,a,b,x[14],17,0xa679438e) MD5_STEP(MD5_F,b,c,d,a,x[15],22,0x49b40821)

    MD5_STEP(MD5_G,a,b,c,d,x[ 1], 5,0xf61e2562) MD5_STEP(MD5_G,d,a,b,c,x[ 6], 9,0xc040b340)
    MD5_STEP(MD5_G,c,d,a,b,x[11],14,0x265e5a51) MD5_STEP(MD5_G,b,c,d,a,x[ 0],20,0xe9b6c7aa)
    MD5_STEP(MD5_G,a,b,c,d,x[ 5], 5,0xd62f105d) MD5_STEP(MD5_G,d,a,b,c,x[10], 9,0x02441453)
    MD5_STEP(MD5_G,c,d,a,b,x[15],14,0xd8a1e681) MD5_STEP(MD5_G,b,c,d,a,x[ 4],20,0xe7d3fbc8)
    MD5_STEP(MD5_G,a,b,c,d,x[ 9], 5,0x21e1cde6) MD5_STEP(MD5_G,d,a,b,c,x[14], 9,0xc33707d6)
    MD5_STEP(MD5_G,c,d,a,b,x[ 3],14,0xf4d50d87) MD5_STEP(MD5_G,b,c,d,a,x[ 8],20,0x455a14ed)
    MD5_STEP(MD5_G,a,b,c,d,x[13], 5,0xa9e3e905) MD5_STEP(MD5_G,d,a,b,c,x[ 2], 9,0xfcefa3f8)
    MD5_STEP(MD5_G,c,d,a,b,x[ 7],14,0x676f02d9) MD5_STEP(MD5_G,b,c,d,a,x[12],20,0x8d2a4c8a)

    MD5_STEP(MD5_H,a,b,c,d,x[ 5], 4,0xfffa3942) MD5_STEP(MD5_H,d,a,b,c,x[ 8],11,0x8771f681)
    MD5_STEP(MD5_H,c,d,a,b,x[11],16,0x6d9d6122) MD5_STEP(MD5_H,b,c,d,a,x[14],23,0xfde5380c)
    MD5_STEP(MD5_H,a,b,c,d,x[ 1], 4,0xa4beea44) MD5_STEP(MD5_H,d,a,b,c,x[ 4],11,0x4bdecfa9)
    MD5_STEP(MD5_H,c,d,a,b,x[ 7],16,0xf6bb4b60) MD5_STEP(MD5_H,b,c,d,a,x[10],23,0xbebfbc70)
    MD5_STEP(MD5_H,a,b,c,d,x[13], 4,0x289b7ec6) MD5_STEP(MD5_H,d,a,b,c,x[ 0],11,0xeaa127fa)
    MD5_STEP(MD5_H,c,d,a,b,x[ 3],16,0xd4ef3085) MD5_STEP(MD5_H,b,c,d,a,x[ 6],23,0x04881d05)
    MD5_STEP(MD5_H,a,b,c,d,x[ 9], 4,0xd9d4d039) MD5_STEP(MD5_H,d,a,b,c,x[12],11,0xe6db99e5)
    MD5_STEP(MD5_H,c,d,a,b,x[15],16,0x1fa27cf8) MD5_STEP(MD5_H,b,c,d,a,x[ 2],23,0xc4ac5665)

    MD5_STEP(MD5_I,a,b,c,d,x[ 0], 6,0xf4292244) MD5_STEP(MD5_I,d,a,b,c,x[ 7],10,0x432aff97)
    MD5_STEP(MD5_I,c,d,a,b,x[14],15,0xab9423a7) MD5_STEP(MD5_I,b,c,d,a,x[ 5],21,0xfc93a039)
    MD5_STEP(MD5_I,a,b,c,d,x[12], 6,0x655b59c3) MD5_STEP(MD5_I,d,a,b,c,x[ 3],10,0x8f0ccc92)
    MD5_STEP(MD5_I,c,d,a,b,x[10],15,0xffeff47d) MD5_STEP(MD5_I,b,c,d,a,x[ 1],21,0x85845dd1)
    MD5_STEP(MD5_I,a,b,c,d,x[ 8], 6,0x6fa87e4f) MD5_STEP(MD5_I,d,a,b,c,x[15],10,0xfe2ce6e0)
    MD5_STEP(MD5_I,c,d,a,b,x[ 6],15,0xa3014314) MD5_STEP(MD5_I,b,c,d,a,x[13],21,0x4e0811a1)
    MD5_STEP(MD5_I,a,b,c,d,x[ 4], 6,0xf7537e82) MD5_STEP(MD5_I,d,a,b,c,x[11],10,0xbd3af235)
    MD5_STEP(MD5_I,c,d,a,b,x[ 2],15,0x2ad7d2bb) MD5_STEP(MD5_I,b,c,d,a,x[ 9],21,0xeb86d391)

    state[0]+=a; state[1]+=b; state[2]+=c; state[3]+=d;
}

VOID WINAPI ExAdvapiMD5Init(MD5_CTX *ctx)
{
    ctx->i[0] = ctx->i[1] = 0;
    ctx->buf[0]=0x67452301; ctx->buf[1]=0xefcdab89;
    ctx->buf[2]=0x98badcfe; ctx->buf[3]=0x10325476;
}
/* Windows XP's MD5Update (77DE7132): the bit count advanced (a carry out of
   the low word into the high word, plus the bits of len above 2^29), then
   XP's update loop. */
VOID WINAPI ExAdvapiMD5Update(MD5_CTX *ctx, const BYTE *data, unsigned int len)
{
    unsigned int index = (ctx->i[0] >> 3) & 0x3F;
    ctx->i[0] += (ULONG)(len << 3);
    if (ctx->i[0] < (len << 3)) ctx->i[1]++;
    ctx->i[1] += (ULONG)(len >> 29);
    ExaUpdateBlocks(ctx->buf, ctx->in, index, data, len, Md5Transform);
}
VOID WINAPI ExAdvapiMD5Final(MD5_CTX *ctx)
{
    BYTE bits[8];
    unsigned int index, padLen, j;
    static const BYTE PADDING[64] = { 0x80 };
    for (j = 0; j < 8; j++)
        bits[j] = (BYTE)(ctx->i[j < 4 ? 0 : 1] >> ((j & 3) * 8));
    index = (ctx->i[0] >> 3) & 0x3F;
    padLen = (index < 56) ? (56 - index) : (120 - index);
    ExAdvapiMD5Update(ctx, PADDING, padLen);
    ExAdvapiMD5Update(ctx, bits, 8);
    for (j = 0; j < 16; j++)
        ctx->digest[j] = (BYTE)(ctx->buf[j >> 2] >> ((j & 3) * 8));
    /* Windows XP's MD5Final (77DE7092) clears the input block last; the bit
       count and the state stay as the hash left them */
    for (j = 0; j < sizeof(ctx->in); j++)
        ctx->in[j] = 0;
}

/*===========================================================================
  MD4 (RFC 1320). Little-endian, three rounds.

  Windows XP's MD4_CTX puts the state FIRST and the bit count after it (MD4Init,
  77DD875B, writes the four constants at offsets 0-0Ch and clears 10h-14h) --
  the opposite order to MD5_CTX's; the input block and the digest are at the
  same offsets as in MD5_CTX (18h and 58h).
===========================================================================*/
typedef struct {
    ULONG buf[4];        /* running state A,B,C,D          */
    ULONG i[2];          /* 64-bit message length in bits  */
    BYTE  in[64];        /* current 64-byte block          */
    BYTE  digest[16];    /* final digest                   */
} MD4_CTX;

#define MD4_F(x,y,z) (((x)&(y)) | (~(x)&(z)))
#define MD4_G(x,y,z) (((x)&(y)) | ((x)&(z)) | ((y)&(z)))
#define MD4_H(x,y,z) ((x)^(y)^(z))

static void Md4Transform(ULONG state[4], const BYTE block[64])
{
    ULONG a=state[0], b=state[1], c=state[2], d=state[3];
    ULONG x[16];
    int j;
    for (j = 0; j < 16; j++)
        x[j] = (ULONG)block[j*4] | ((ULONG)block[j*4+1]<<8) |
               ((ULONG)block[j*4+2]<<16) | ((ULONG)block[j*4+3]<<24);

#define MD4_FF(a,b,c,d,k,s) a=Rotl32(a+MD4_F(b,c,d)+x[k], s);
#define MD4_GG(a,b,c,d,k,s) a=Rotl32(a+MD4_G(b,c,d)+x[k]+0x5a827999u, s);
#define MD4_HH(a,b,c,d,k,s) a=Rotl32(a+MD4_H(b,c,d)+x[k]+0x6ed9eba1u, s);
    MD4_FF(a,b,c,d,0,3)  MD4_FF(d,a,b,c,1,7)  MD4_FF(c,d,a,b,2,11)  MD4_FF(b,c,d,a,3,19)
    MD4_FF(a,b,c,d,4,3)  MD4_FF(d,a,b,c,5,7)  MD4_FF(c,d,a,b,6,11)  MD4_FF(b,c,d,a,7,19)
    MD4_FF(a,b,c,d,8,3)  MD4_FF(d,a,b,c,9,7)  MD4_FF(c,d,a,b,10,11) MD4_FF(b,c,d,a,11,19)
    MD4_FF(a,b,c,d,12,3) MD4_FF(d,a,b,c,13,7) MD4_FF(c,d,a,b,14,11) MD4_FF(b,c,d,a,15,19)

    MD4_GG(a,b,c,d,0,3)  MD4_GG(d,a,b,c,4,5)  MD4_GG(c,d,a,b,8,9)   MD4_GG(b,c,d,a,12,13)
    MD4_GG(a,b,c,d,1,3)  MD4_GG(d,a,b,c,5,5)  MD4_GG(c,d,a,b,9,9)   MD4_GG(b,c,d,a,13,13)
    MD4_GG(a,b,c,d,2,3)  MD4_GG(d,a,b,c,6,5)  MD4_GG(c,d,a,b,10,9)  MD4_GG(b,c,d,a,14,13)
    MD4_GG(a,b,c,d,3,3)  MD4_GG(d,a,b,c,7,5)  MD4_GG(c,d,a,b,11,9)  MD4_GG(b,c,d,a,15,13)

    MD4_HH(a,b,c,d,0,3)  MD4_HH(d,a,b,c,8,9)  MD4_HH(c,d,a,b,4,11)  MD4_HH(b,c,d,a,12,15)
    MD4_HH(a,b,c,d,2,3)  MD4_HH(d,a,b,c,10,9) MD4_HH(c,d,a,b,6,11)  MD4_HH(b,c,d,a,14,15)
    MD4_HH(a,b,c,d,1,3)  MD4_HH(d,a,b,c,9,9)  MD4_HH(c,d,a,b,5,11)  MD4_HH(b,c,d,a,13,15)
    MD4_HH(a,b,c,d,3,3)  MD4_HH(d,a,b,c,11,9) MD4_HH(c,d,a,b,7,11)  MD4_HH(b,c,d,a,15,15)
#undef MD4_FF
#undef MD4_GG
#undef MD4_HH
    state[0]+=a; state[1]+=b; state[2]+=c; state[3]+=d;
}

VOID WINAPI ExAdvapiMD4Init(MD4_CTX *ctx)
{
    ctx->i[0]=ctx->i[1]=0;
    ctx->buf[0]=0x67452301; ctx->buf[1]=0xefcdab89;
    ctx->buf[2]=0x98badcfe; ctx->buf[3]=0x10325476;
}
/* Windows XP's MD4Update (77DD8CF4): as MD5Update. */
VOID WINAPI ExAdvapiMD4Update(MD4_CTX *ctx, const BYTE *data, unsigned int len)
{
    unsigned int index = (ctx->i[0] >> 3) & 0x3F;
    ctx->i[0] += (ULONG)(len << 3);
    if (ctx->i[0] < (len << 3)) ctx->i[1]++;
    ctx->i[1] += (ULONG)(len >> 29);
    ExaUpdateBlocks(ctx->buf, ctx->in, index, data, len, Md4Transform);
}
VOID WINAPI ExAdvapiMD4Final(MD4_CTX *ctx)
{
    BYTE bits[8];
    unsigned int index, padLen, j;
    static const BYTE PADDING[64] = { 0x80 };
    for (j = 0; j < 8; j++)
        bits[j] = (BYTE)(ctx->i[j < 4 ? 0 : 1] >> ((j & 3) * 8));
    index = (ctx->i[0] >> 3) & 0x3F;
    padLen = (index < 56) ? (56 - index) : (120 - index);
    ExAdvapiMD4Update(ctx, PADDING, padLen);
    ExAdvapiMD4Update(ctx, bits, 8);
    for (j = 0; j < 16; j++)
        ctx->digest[j] = (BYTE)(ctx->buf[j >> 2] >> ((j & 3) * 8));
    /* Windows XP's MD4Final (77DD878F) clears the input block last */
    for (j = 0; j < sizeof(ctx->in); j++)
        ctx->in[j] = 0;
}

/*===========================================================================
  SHA-1 (FIPS 180-1). Big-endian message schedule. advapi32 exposes it as
  A_SHAInit / A_SHAUpdate / A_SHAFinal.
===========================================================================*/
typedef struct {
    ULONG Reserved[6];   /* offsets 0-17h: never read or written by the
                            three functions (Windows XP's A_SHAInit,
                            A_SHAUpdate and A_SHAFinal leave them alone)     */
    ULONG State[5];      /* 18h: H0..H4                                       */
    ULONG Count[2];      /* 2Ch: the message length in BYTES, high word first:
                            Count[0] = high 32 bits, Count[1] = low 32 bits   */
    BYTE  Buffer[64];    /* 34h: the current block                            */
} A_SHA_CTX;

static void ShaTransform(ULONG state[5], const BYTE block[64])
{
    ULONG w[80];
    ULONG a,b,c,d,e,temp;
    int t;
    for (t = 0; t < 16; t++)
        w[t] = ((ULONG)block[t*4]<<24) | ((ULONG)block[t*4+1]<<16) |
               ((ULONG)block[t*4+2]<<8) | (ULONG)block[t*4+3];
    for (t = 16; t < 80; t++)
        w[t] = Rotl32(w[t-3] ^ w[t-8] ^ w[t-14] ^ w[t-16], 1);
    a=state[0]; b=state[1]; c=state[2]; d=state[3]; e=state[4];
    for (t = 0; t < 80; t++) {
        ULONG f, k;
        if (t < 20)      { f = (b & c) | (~b & d);            k = 0x5a827999; }
        else if (t < 40) { f = b ^ c ^ d;                     k = 0x6ed9eba1; }
        else if (t < 60) { f = (b & c) | (b & d) | (c & d);   k = 0x8f1bbcdc; }
        else             { f = b ^ c ^ d;                     k = 0xca62c1d6; }
        temp = Rotl32(a,5) + f + e + k + w[t];
        e = d; d = c; c = Rotl32(b,30); b = a; a = temp;
    }
    state[0]+=a; state[1]+=b; state[2]+=c; state[3]+=d; state[4]+=e;
}

/*
 * Windows XP's A_SHAInit (77DFB14D): the five initial words and a zero byte
 * count. (XP also picks its SHA-1 block routine here, once per process, from
 * CPUID -- a Pentium III / 4 form or the generic one; both compute the same
 * words, as ShaTransform does.)
 */
VOID WINAPI ExAdvapiA_SHAInit(A_SHA_CTX *ctx)
{
    ctx->State[0]=0x67452301; ctx->State[1]=0xefcdab89; ctx->State[2]=0x98badcfe;
    ctx->State[3]=0x10325476; ctx->State[4]=0xc3d2e1f0;
    ctx->Count[0]=ctx->Count[1]=0;
}
/*
 * Windows XP's A_SHAUpdate (77DFB1A1): the byte count grows by len (a carry
 * out of the low word goes to the high word), the block is filled and every
 * whole block hashed.
 */
VOID WINAPI ExAdvapiA_SHAUpdate(A_SHA_CTX *ctx, const BYTE *data, unsigned int len)
{
    unsigned int index = ctx->Count[1] & 0x3F;          /* bytes already in the block */
    ctx->Count[1] += (ULONG)len;
    if (ctx->Count[1] < (ULONG)len) ctx->Count[0]++;
    ExaUpdateBlocks(ctx->State, ctx->Buffer, index, data, len, ShaTransform);
}
/*
 * Windows XP's A_SHAFinal (77DFB1FD): one update with the padding -- 80h,
 * zeros, and the length in BITS as a big-endian 64-bit number, so that the
 * message ends on a block boundary (64 - index bytes, 64 more when that
 * leaves no room for the length) --, the five words big-endian into the
 * caller's 20 bytes, the block cleared, and the context started again
 * (A_SHAInit), so it can hash the next message at once.
 */
VOID WINAPI ExAdvapiA_SHAFinal(A_SHA_CTX *ctx, BYTE *digest)
{
    BYTE padding[64 + 8];
    unsigned int index = ctx->Count[1] & 0x3F;
    unsigned int padLength = 64 - index;                /* padding + the 8 length bytes */
    ULONG bitsHigh = (ctx->Count[0] << 3) | (ctx->Count[1] >> 29);
    ULONG bitsLow  = ctx->Count[1] << 3;
    unsigned int j;

    if (padLength <= 8) padLength += 64;
    for (j = 0; j < padLength - 8; j++) padding[j] = 0;
    padding[0] = 0x80;
    for (j = 0; j < 4; j++) {
        padding[padLength - 8 + j] = (BYTE)(bitsHigh >> ((3 - j) * 8));
        padding[padLength - 4 + j] = (BYTE)(bitsLow  >> ((3 - j) * 8));
    }
    ExAdvapiA_SHAUpdate(ctx, padding, padLength);
    for (j = 0; j < 20; j++)
        digest[j] = (BYTE)(ctx->State[j >> 2] >> ((3 - (j & 3)) * 8));
    for (j = 0; j < sizeof(ctx->Buffer); j++)
        ctx->Buffer[j] = 0;
    ExAdvapiA_SHAInit(ctx);
}

/*===========================================================================
  SystemFunction036 -- the routine exported under the alias RtlGenRandom,
  used throughout Windows (and by much third-party code) as the system CSPRNG.

  Windows 2000 lacks the export but has the CryptoAPI underneath it, so this
  fills the buffer from a PROV_RSA_FULL verify-context provider via
  CryptGenRandom. The provider is acquired once and kept for the life of the
  process. This is a genuine cryptographic random source, not a stub.
===========================================================================*/
typedef unsigned char BOOLEAN;
typedef ULONG_PTR     HCRYPTPROV;
typedef HANDLE        HKEY;

#define PROV_RSA_FULL       1
#define CRYPT_VERIFYCONTEXT 0xF0000000
#define CRYPT_SILENT        0x00000040

/* The CryptoAPI entry points of exadvapi_cryptoapi.c, called directly: the
   augmented advapi32 forwards its CryptoAPI names to them, so importing those
   names from advapi32 would only add a detour through the forwarder. For a
   PROV_RSA_FULL context they hand every call to the genuine Windows 2000
   routines. */
BOOL WINAPI ExAdvapiCryptAcquireContextW(HCRYPTPROV *providerHandle, LPCWSTR container, LPCWSTR provider,
                                         DWORD providerType, DWORD flags);
BOOL WINAPI ExAdvapiCryptGenRandom(HCRYPTPROV providerHandle, DWORD length, BYTE *buffer);
BOOL WINAPI ExAdvapiCryptReleaseContext(HCRYPTPROV providerHandle, DWORD flags);

__declspec(dllimport) LONG WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                            LONG comparand);

static HCRYPTPROV volatile g_randomProvider = 0;

/* Acquire the shared provider once. Several threads may race here (the
   PROV_RSA_AES provider draws its padding and session keys from this source
   inside the multi-threaded osppsvc service): each acquires a context, one
   publishes it atomically, and the losers release theirs, so exactly one
   context is kept and none leaks. */
static BOOL EnsureRandomProvider(void)
{
    HCRYPTPROV candidate = 0;
    if (g_randomProvider != 0)
        return TRUE;
    if (!ExAdvapiCryptAcquireContextW(&candidate, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
        return FALSE;
    if (InterlockedCompareExchange((LONG volatile *)&g_randomProvider, (LONG)candidate, 0) != 0)
        ExAdvapiCryptReleaseContext(candidate, 0);      /* another thread won the race */
    return TRUE;
}

BOOLEAN WINAPI ExAdvapiSystemFunction036(PVOID buffer, ULONG length)
{
    if (length == 0)       return 1;      /* nothing requested -> success */
    if (buffer == NULL)    return 0;
    if (!EnsureRandomProvider())
        return 0;
    return ExAdvapiCryptGenRandom(g_randomProvider, length, (BYTE *)buffer) ? 1 : 0;
}

/*===========================================================================
  DllEntry.

  Nothing to do at attach or detach. The PROV_RSA_AES CryptoAPI provider
  (exadvapi_cryptoapi.c / exadvapi_aesprov.c) is reached through the
  augmented advapi32's forwarders in every process and creates its state on
  first use; that state is deliberately never torn down at process detach,
  because other DLLs may still release CryptoAPI handles from their own
  DLL_PROCESS_DETACH after ours has run.
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reason; (void)reserved;
    return TRUE;
}
