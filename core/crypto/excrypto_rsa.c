/*===========================================================================
  excrypto_rsa.c -- ExCrypto multi-precision arithmetic and the RSA
                    primitives (RFC 8017 sections 5.1 and 5.2).

  NUMBER REPRESENTATION
  ---------------------
  A big integer is an array of 32-bit "limbs", least significant limb first,
  with its length passed alongside. Capacity is fixed at compile time
  (EXCRYPTO_BIGNUM_MAX_LIMBS, i.e. 4096-bit moduli), so nothing allocates.

  MONTGOMERY ARITHMETIC
  ---------------------
  Modular exponentiation is the whole cost of RSA. Instead of dividing after
  every multiplication we use Montgomery's method (Montgomery 1985, "Modular
  multiplication without trial division"), in the CIOS form described by Koc,
  Acar and Kaliski ("Analyzing and comparing Montgomery multiplication
  algorithms", IEEE Micro 1996). For an odd modulus m of n limbs and
  R = 2^(32n), MontgomeryMultiply(a, b) returns a*b*R^-1 mod m using only
  multiplications, additions and word shifts. Numbers are moved into the
  "Montgomery domain" (x -> x*R mod m) by multiplying with R^2 mod m, which is
  precomputed once per key.

  PRIVATE-KEY OPERATIONS USE THE CRT, AND ARE CHECKED
  ---------------------------------------------------
  With the primes p and q, c^d mod n is computed as two half-size
  exponentiations recombined by Garner's formula (RFC 8017 5.1.2 step 2.b),
  about four times faster than one full-size exponentiation -- which matters
  under emulation, where a 2048-bit private operation is the slowest thing
  the licensing service does. A wrong CRT result can leak the factorization of
  n (the "Bellcore" fault attack) and would in any case be garbage, so every
  result is re-encrypted with the public exponent and compared with the input
  before it is released; on a mismatch the plain d-exponentiation is used and
  checked the same way, and if that also fails the key is reported as
  inconsistent. A caller therefore never receives a wrong signature or a wrong
  decryption.
===========================================================================*/
#include "excrypto.h"

typedef EXCRYPTO_UINT32 LIMB;
typedef EXCRYPTO_UINT64 DOUBLE_LIMB;

/*===========================================================================
  Basic limb-array arithmetic.
===========================================================================*/
static void BignumZero(LIMB *value, EXCRYPTO_UINT32 limbCount)
{
    EXCRYPTO_UINT32 i;
    for (i = 0; i < limbCount; i++) value[i] = 0;
}

static void BignumCopy(LIMB *destination, const LIMB *source, EXCRYPTO_UINT32 limbCount)
{
    EXCRYPTO_UINT32 i;
    for (i = 0; i < limbCount; i++) destination[i] = source[i];
}

/* Number of limbs once leading (most significant) zero limbs are dropped. */
static EXCRYPTO_UINT32 BignumSignificantLimbs(const LIMB *value, EXCRYPTO_UINT32 limbCount)
{
    while (limbCount > 0 && value[limbCount - 1] == 0) limbCount--;
    return limbCount;
}

/* Exact bit length (0 for the value zero). */
static EXCRYPTO_UINT32 BignumBitLength(const LIMB *value, EXCRYPTO_UINT32 limbCount)
{
    EXCRYPTO_UINT32 limbs = BignumSignificantLimbs(value, limbCount);
    EXCRYPTO_UINT32 bits;
    LIMB top;
    if (limbs == 0) return 0;
    top = value[limbs - 1];
    bits = (limbs - 1) * 32;
    while (top != 0) { bits++; top >>= 1; }
    return bits;
}

/* -1, 0, +1 as a is less than, equal to or greater than b (same length). */
static int BignumCompare(const LIMB *a, const LIMB *b, EXCRYPTO_UINT32 limbCount)
{
    while (limbCount-- > 0) {
        if (a[limbCount] < b[limbCount]) return -1;
        if (a[limbCount] > b[limbCount]) return 1;
    }
    return 0;
}

/* a -= b (same length); returns the final borrow (1 if b > a). */
static LIMB BignumSubtractInPlace(LIMB *a, const LIMB *b, EXCRYPTO_UINT32 limbCount)
{
    LIMB borrow = 0;
    EXCRYPTO_UINT32 i;
    for (i = 0; i < limbCount; i++) {
        DOUBLE_LIMB difference = (DOUBLE_LIMB)a[i] - b[i] - borrow;
        a[i] = (LIMB)difference;
        borrow = (LIMB)((difference >> 32) & 1);
    }
    return borrow;
}

/* a += b (same length); returns the final carry. */
static LIMB BignumAddInPlace(LIMB *a, const LIMB *b, EXCRYPTO_UINT32 limbCount)
{
    LIMB carry = 0;
    EXCRYPTO_UINT32 i;
    for (i = 0; i < limbCount; i++) {
        DOUBLE_LIMB sum = (DOUBLE_LIMB)a[i] + b[i] + carry;
        a[i] = (LIMB)sum;
        carry = (LIMB)(sum >> 32);
    }
    return carry;
}

/* product[aCount + bCount] = a[aCount] * b[bCount] (schoolbook). */
static void BignumMultiply(LIMB *product, const LIMB *a, EXCRYPTO_UINT32 aCount,
                           const LIMB *b, EXCRYPTO_UINT32 bCount)
{
    EXCRYPTO_UINT32 i, j;
    BignumZero(product, aCount + bCount);
    for (i = 0; i < aCount; i++) {
        LIMB carry = 0;
        for (j = 0; j < bCount; j++) {
            DOUBLE_LIMB partial = (DOUBLE_LIMB)a[i] * b[j] + product[i + j] + carry;
            product[i + j] = (LIMB)partial;
            carry = (LIMB)(partial >> 32);
        }
        product[i + bCount] = carry;
    }
}

/* remainder[modulusLimbs] = value[valueLimbs] mod modulus[modulusLimbs].
   Binary long division, one bit of the dividend per step: slow but plainly
   correct, and only ever used outside the exponentiation loops (reducing an
   RSA input modulo a prime, checking key consistency). The modulus must be
   non-zero with its top limb non-zero. */
static void BignumReduce(LIMB *remainder, const LIMB *value, EXCRYPTO_UINT32 valueLimbs,
                         const LIMB *modulus, EXCRYPTO_UINT32 modulusLimbs)
{
    LIMB running[EXCRYPTO_BIGNUM_MAX_LIMBS + 1];
    EXCRYPTO_UINT32 bit = valueLimbs * 32;
    BignumZero(running, modulusLimbs + 1);
    while (bit-- > 0) {
        /* running = 2 * running + (next bit of value) */
        LIMB carry = (value[bit / 32] >> (bit % 32)) & 1;
        EXCRYPTO_UINT32 i;
        for (i = 0; i <= modulusLimbs; i++) {
            LIMB next = running[i] >> 31;
            running[i] = (running[i] << 1) | carry;
            carry = next;
        }
        /* running < 2 * modulus here, so one conditional subtraction keeps
           it below the modulus. */
        if (running[modulusLimbs] != 0 || BignumCompare(running, modulus, modulusLimbs) >= 0) {
            LIMB borrow = BignumSubtractInPlace(running, modulus, modulusLimbs);
            running[modulusLimbs] -= borrow;
        }
    }
    BignumCopy(remainder, running, modulusLimbs);
    ExCryptoSecureZero(running, sizeof(running));
}

/* Load a byte string into limbs. Returns 0 (failure) if the value needs more
   than `limbCount` limbs; otherwise clears the unused high limbs. */
static int BignumLoadBytes(LIMB *value, EXCRYPTO_UINT32 limbCount, const EXCRYPTO_BYTE *bytes,
                           EXCRYPTO_UINT32 length, EXCRYPTO_BYTE_ORDER order)
{
    EXCRYPTO_UINT32 i;
    BignumZero(value, limbCount);
    for (i = 0; i < length; i++) {
        /* i counts from the least significant byte. */
        EXCRYPTO_BYTE byte = (order == ExCryptoLittleEndian) ? bytes[i] : bytes[length - 1 - i];
        if (byte == 0) continue;
        if (i / 4 >= limbCount) return 0;
        value[i / 4] |= (LIMB)byte << (8 * (i % 4));
    }
    return 1;
}

/* Write the low `length` bytes of a number as a big-endian string. */
static void BignumStoreBigEndian(EXCRYPTO_BYTE *bytes, EXCRYPTO_UINT32 length,
                                 const LIMB *value, EXCRYPTO_UINT32 limbCount)
{
    EXCRYPTO_UINT32 i;
    for (i = 0; i < length; i++) {
        EXCRYPTO_UINT32 limb = i / 4;
        bytes[length - 1 - i] = (limb < limbCount) ? (EXCRYPTO_BYTE)(value[limb] >> (8 * (i % 4))) : 0;
    }
}

/*===========================================================================
  Montgomery arithmetic.
===========================================================================*/

/* result = a * b * R^-1 mod m, for a, b < m (CIOS). `result` may alias a or b. */
static void MontgomeryMultiply(LIMB *result, const LIMB *a, const LIMB *b,
                               const EXCRYPTO_MONTGOMERY *context)
{
    LIMB accumulator[EXCRYPTO_BIGNUM_MAX_LIMBS + 2];
    const LIMB *modulus = context->modulus;
    EXCRYPTO_UINT32 n = context->limbCount;
    EXCRYPTO_UINT32 i, j;

    BignumZero(accumulator, n + 2);
    for (i = 0; i < n; i++) {
        DOUBLE_LIMB partial;
        LIMB carry = 0, quotientDigit;

        /* accumulator += a * b[i] */
        for (j = 0; j < n; j++) {
            partial = (DOUBLE_LIMB)a[j] * b[i] + accumulator[j] + carry;
            accumulator[j] = (LIMB)partial;
            carry = (LIMB)(partial >> 32);
        }
        partial = (DOUBLE_LIMB)accumulator[n] + carry;
        accumulator[n] = (LIMB)partial;
        accumulator[n + 1] = (LIMB)(partial >> 32);

        /* Add the multiple of m that clears the lowest limb, then shift the
           accumulator down one limb (the division by 2^32). */
        quotientDigit = accumulator[0] * context->negativeInverse;
        partial = (DOUBLE_LIMB)quotientDigit * modulus[0] + accumulator[0];
        carry = (LIMB)(partial >> 32);
        for (j = 1; j < n; j++) {
            partial = (DOUBLE_LIMB)quotientDigit * modulus[j] + accumulator[j] + carry;
            accumulator[j - 1] = (LIMB)partial;
            carry = (LIMB)(partial >> 32);
        }
        partial = (DOUBLE_LIMB)accumulator[n] + carry;
        accumulator[n - 1] = (LIMB)partial;
        accumulator[n] = accumulator[n + 1] + (LIMB)(partial >> 32);
    }

    /* The accumulator is now below 2m; one conditional subtraction finishes. */
    if (accumulator[n] != 0 || BignumCompare(accumulator, modulus, n) >= 0)
        BignumSubtractInPlace(accumulator, modulus, n);
    BignumCopy(result, accumulator, n);
    ExCryptoSecureZero(accumulator, sizeof(accumulator));
}

/* Prepare the Montgomery context for an odd modulus of `limbCount` limbs. */
static EXCRYPTO_STATUS MontgomerySetup(EXCRYPTO_MONTGOMERY *context, const LIMB *modulus,
                                       EXCRYPTO_UINT32 limbCount)
{
    LIMB inverse, modulusLow;
    EXCRYPTO_UINT32 doubling, i;

    limbCount = BignumSignificantLimbs(modulus, limbCount);
    if (limbCount == 0 || limbCount > EXCRYPTO_BIGNUM_MAX_LIMBS) return ExCryptoInvalidParameter;
    if ((modulus[0] & 1) == 0) return ExCryptoInvalidParameter;      /* must be odd */

    context->limbCount = limbCount;
    BignumZero(context->modulus, EXCRYPTO_BIGNUM_MAX_LIMBS);
    BignumCopy(context->modulus, modulus, limbCount);

    /* -m^-1 mod 2^32 by Newton's iteration: for odd m, x = m is already an
       inverse modulo 2^3, and each step doubles the number of correct bits
       (3 -> 6 -> 12 -> 24 -> 48). */
    modulusLow = modulus[0];
    inverse = modulusLow;
    for (i = 0; i < 4; i++) inverse *= 2 - modulusLow * inverse;
    context->negativeInverse = (LIMB)(0 - inverse);

    /* R^2 mod m by doubling 1 a total of 2 * 32 * limbCount times, reducing
       after each doubling (the value stays below m, so 2x < 2m needs at most
       one subtraction; a carry out of the top limb is absorbed by it). */
    BignumZero(context->rSquared, EXCRYPTO_BIGNUM_MAX_LIMBS);
    context->rSquared[0] = 1;
    if (limbCount == 1 && modulus[0] == 1) { context->rSquared[0] = 0; return ExCryptoSuccess; }
    for (doubling = 0; doubling < 2 * 32 * limbCount; doubling++) {
        LIMB carry = 0;
        for (i = 0; i < limbCount; i++) {
            LIMB next = context->rSquared[i] >> 31;
            context->rSquared[i] = (context->rSquared[i] << 1) | carry;
            carry = next;
        }
        if (carry != 0 || BignumCompare(context->rSquared, modulus, limbCount) >= 0)
            BignumSubtractInPlace(context->rSquared, modulus, limbCount);
    }
    return ExCryptoSuccess;
}

/* result = base^exponent mod m (base < m). Left-to-right binary
   exponentiation in the Montgomery domain. `scratchBase` and
   `scratchAccumulator` hold limbCount limbs each; `result` may alias base. */
static void MontgomeryExponentiate(LIMB *result, const LIMB *base,
                                   const LIMB *exponent, EXCRYPTO_UINT32 exponentLimbs,
                                   const EXCRYPTO_MONTGOMERY *context,
                                   LIMB *scratchBase, LIMB *scratchAccumulator)
{
    EXCRYPTO_UINT32 n = context->limbCount;
    EXCRYPTO_UINT32 bit = BignumBitLength(exponent, exponentLimbs);

    /* base * R mod m */
    MontgomeryMultiply(scratchBase, base, context->rSquared, context);
    /* 1 * R mod m (the Montgomery form of one) */
    BignumZero(scratchAccumulator, n);
    scratchAccumulator[0] = 1;
    MontgomeryMultiply(scratchAccumulator, scratchAccumulator, context->rSquared, context);

    while (bit-- > 0) {
        MontgomeryMultiply(scratchAccumulator, scratchAccumulator, scratchAccumulator, context);
        if ((exponent[bit / 32] >> (bit % 32)) & 1)
            MontgomeryMultiply(scratchAccumulator, scratchAccumulator, scratchBase, context);
    }

    /* Leave the Montgomery domain: multiply by plain 1. */
    BignumZero(result, n);
    result[0] = 1;
    MontgomeryMultiply(result, scratchAccumulator, result, context);
}

/*===========================================================================
  RSA key loading.
===========================================================================*/

/* Trim leading zero bytes (at the most significant end) of a component. */
static void TrimComponent(const EXCRYPTO_BYTES *component, EXCRYPTO_BYTE_ORDER order,
                          const EXCRYPTO_BYTE **data, EXCRYPTO_UINT32 *length)
{
    const EXCRYPTO_BYTE *bytes = component->data;
    EXCRYPTO_UINT32 count = component->length;
    if (order == ExCryptoBigEndian) {
        while (count > 0 && bytes[0] == 0) { bytes++; count--; }
    } else {
        while (count > 0 && bytes[count - 1] == 0) count--;
    }
    *data = bytes;
    *length = count;
}

/* Load a component that must be smaller than `bound` (bound has boundLimbs). */
static int LoadBoundedComponent(LIMB *value, const EXCRYPTO_BYTES *component, EXCRYPTO_BYTE_ORDER order,
                                const LIMB *bound, EXCRYPTO_UINT32 boundLimbs)
{
    if (component->data == 0) return 0;
    if (!BignumLoadBytes(value, boundLimbs, component->data, component->length, order)) return 0;
    return BignumCompare(value, bound, boundLimbs) < 0;
}

EXCRYPTO_STATUS ExCryptoRsaLoadKey(EXCRYPTO_RSA_KEY *key, const EXCRYPTO_RSA_COMPONENTS *components,
                                   EXCRYPTO_BYTE_ORDER byteOrder)
{
    LIMB modulus[EXCRYPTO_BIGNUM_MAX_LIMBS];
    const EXCRYPTO_BYTE *data;
    EXCRYPTO_UINT32 length, modulusLimbs, i;
    EXCRYPTO_STATUS status;

    if (key == 0 || components == 0 || components->modulus.data == 0 ||
        components->publicExponent.data == 0)
        return ExCryptoInvalidParameter;
    ExCryptoSecureZero(key, sizeof(*key));

    /* Modulus: within the supported size range, and odd. */
    TrimComponent(&components->modulus, byteOrder, &data, &length);
    if (length == 0 || length > EXCRYPTO_RSA_MAX_MODULUS_BITS / 8) return ExCryptoUnsupported;
    if (!BignumLoadBytes(modulus, EXCRYPTO_BIGNUM_MAX_LIMBS, data, length, byteOrder))
        return ExCryptoUnsupported;
    key->modulusBits  = BignumBitLength(modulus, EXCRYPTO_BIGNUM_MAX_LIMBS);
    key->modulusBytes = (key->modulusBits + 7) / 8;
    if (key->modulusBits < EXCRYPTO_RSA_MIN_MODULUS_BITS) return ExCryptoUnsupported;
    modulusLimbs = (key->modulusBits + 31) / 32;
    status = MontgomerySetup(&key->modulusContext, modulus, modulusLimbs);
    if (status != ExCryptoSuccess) return status;

    /* Public exponent: 1..8 significant bytes, stored big-endian. */
    TrimComponent(&components->publicExponent, byteOrder, &data, &length);
    if (length == 0 || length > EXCRYPTO_RSA_MAX_EXPONENT_BYTES) return ExCryptoUnsupported;
    key->publicExponentBytes = length;
    for (i = 0; i < length; i++)
        key->publicExponent[i] = (byteOrder == ExCryptoBigEndian) ? data[i] : data[length - 1 - i];

    if (components->prime1.data == 0) return ExCryptoSuccess;      /* public key only */

    /* Private key: p and q (odd, with p*q == n), then dP < p, dQ < q, qInv < p. */
    {
        LIMB prime[EXCRYPTO_BIGNUM_MAX_LIMBS / 2];
        LIMB product[EXCRYPTO_BIGNUM_MAX_LIMBS + 2];
        EXCRYPTO_UINT32 primeLimbs = (modulusLimbs + 1) / 2;

        if (!BignumLoadBytes(prime, primeLimbs, components->prime1.data, components->prime1.length, byteOrder))
            return ExCryptoInconsistentKey;
        if (MontgomerySetup(&key->prime1Context, prime, primeLimbs) != ExCryptoSuccess)
            return ExCryptoInconsistentKey;
        if (!BignumLoadBytes(prime, primeLimbs, components->prime2.data, components->prime2.length, byteOrder))
            return ExCryptoInconsistentKey;
        if (MontgomerySetup(&key->prime2Context, prime, primeLimbs) != ExCryptoSuccess)
            return ExCryptoInconsistentKey;

        /* p * q must reproduce n exactly. */
        BignumMultiply(product, key->prime1Context.modulus, primeLimbs,
                       key->prime2Context.modulus, primeLimbs);
        if (BignumSignificantLimbs(product, 2 * primeLimbs) != modulusLimbs ||
            BignumCompare(product, key->modulusContext.modulus, modulusLimbs) != 0)
            return ExCryptoInconsistentKey;

        if (!LoadBoundedComponent(key->exponent1, &components->exponent1, byteOrder,
                                  key->prime1Context.modulus, key->prime1Context.limbCount) ||
            !LoadBoundedComponent(key->exponent2, &components->exponent2, byteOrder,
                                  key->prime2Context.modulus, key->prime2Context.limbCount) ||
            !LoadBoundedComponent(key->coefficient, &components->coefficient, byteOrder,
                                  key->prime1Context.modulus, key->prime1Context.limbCount))
            return ExCryptoInconsistentKey;

        /* d is optional (only the fault-recovery path uses it). */
        if (components->privateExponent.data != 0 &&
            !LoadBoundedComponent(key->privateExponent, &components->privateExponent, byteOrder,
                                  key->modulusContext.modulus, modulusLimbs))
            return ExCryptoInconsistentKey;

        key->primeLimbs = primeLimbs;
        key->hasPrivateKey = 1;
        ExCryptoSecureZero(prime, sizeof(prime));
        ExCryptoSecureZero(product, sizeof(product));
    }
    return ExCryptoSuccess;
}

void ExCryptoRsaGetModulus(const EXCRYPTO_RSA_KEY *key, EXCRYPTO_BYTE *modulusBigEndian)
{
    BignumStoreBigEndian(modulusBigEndian, key->modulusBytes, key->modulusContext.modulus,
                         key->modulusContext.limbCount);
}

/*===========================================================================
  RSA primitives.
===========================================================================*/

/* Public exponent as limbs (at most 64 bits, so two limbs). */
static void PublicExponentLimbs(const EXCRYPTO_RSA_KEY *key, LIMB exponent[2])
{
    BignumLoadBytes(exponent, 2, key->publicExponent, key->publicExponentBytes, ExCryptoBigEndian);
}

/* Load the input string and check it is below the modulus. */
static int LoadRsaInput(const EXCRYPTO_RSA_KEY *key, const EXCRYPTO_BYTE *input, LIMB *value)
{
    EXCRYPTO_UINT32 n = key->modulusContext.limbCount;
    if (!BignumLoadBytes(value, n, input, key->modulusBytes, ExCryptoBigEndian)) return 0;
    return BignumCompare(value, key->modulusContext.modulus, n) < 0;
}

EXCRYPTO_STATUS ExCryptoRsaPublicOperation(const EXCRYPTO_RSA_KEY *key, const EXCRYPTO_BYTE *input,
                                           EXCRYPTO_BYTE *output, EXCRYPTO_RSA_WORKSPACE *workspace)
{
    LIMB exponent[2];
    if (key == 0 || input == 0 || output == 0 || workspace == 0) return ExCryptoInvalidParameter;
    if (!LoadRsaInput(key, input, workspace->value)) return ExCryptoInputOutOfRange;
    PublicExponentLimbs(key, exponent);
    MontgomeryExponentiate(workspace->result, workspace->value, exponent, 2, &key->modulusContext,
                           workspace->montgomeryBase, workspace->montgomeryAccumulator);
    BignumStoreBigEndian(output, key->modulusBytes, workspace->result, key->modulusContext.limbCount);
    return ExCryptoSuccess;
}

/* True when candidate^e mod n equals the original input (workspace->value). */
static int ResultMatchesInput(const EXCRYPTO_RSA_KEY *key, const LIMB *candidate,
                              EXCRYPTO_RSA_WORKSPACE *workspace)
{
    LIMB exponent[2];
    PublicExponentLimbs(key, exponent);
    MontgomeryExponentiate(workspace->check, candidate, exponent, 2, &key->modulusContext,
                           workspace->montgomeryBase, workspace->montgomeryAccumulator);
    return BignumCompare(workspace->check, workspace->value, key->modulusContext.limbCount) == 0;
}

EXCRYPTO_STATUS ExCryptoRsaPrivateOperation(const EXCRYPTO_RSA_KEY *key, const EXCRYPTO_BYTE *input,
                                            EXCRYPTO_BYTE *output, EXCRYPTO_RSA_WORKSPACE *workspace)
{
    const EXCRYPTO_MONTGOMERY *primeP, *primeQ;
    EXCRYPTO_UINT32 n, pLimbs, qLimbs, i;
    EXCRYPTO_STATUS status = ExCryptoSuccess;

    if (key == 0 || input == 0 || output == 0 || workspace == 0) return ExCryptoInvalidParameter;
    if (!key->hasPrivateKey) return ExCryptoInvalidParameter;
    if (!LoadRsaInput(key, input, workspace->value)) return ExCryptoInputOutOfRange;

    n = key->modulusContext.limbCount;
    primeP = &key->prime1Context;
    primeQ = &key->prime2Context;
    pLimbs = primeP->limbCount;
    qLimbs = primeQ->limbCount;

    /* m1 = (c mod p)^dP mod p        (part1, pLimbs) */
    BignumReduce(workspace->part1, workspace->value, n, primeP->modulus, pLimbs);
    MontgomeryExponentiate(workspace->part1, workspace->part1, key->exponent1, pLimbs, primeP,
                           workspace->montgomeryBase, workspace->montgomeryAccumulator);
    /* m2 = (c mod q)^dQ mod q        (part2, qLimbs) */
    BignumReduce(workspace->part2, workspace->value, n, primeQ->modulus, qLimbs);
    MontgomeryExponentiate(workspace->part2, workspace->part2, key->exponent2, qLimbs, primeQ,
                           workspace->montgomeryBase, workspace->montgomeryAccumulator);

    /* h = qInv * (m1 - m2) mod p     (check, pLimbs). m2 may exceed p when
       q > p, so reduce it first; then subtract, wrapping by adding p. */
    BignumZero(workspace->check, n + 2);
    BignumReduce(workspace->check, workspace->part2, qLimbs, primeP->modulus, pLimbs);
    if (BignumSubtractInPlace(workspace->part1, workspace->check, pLimbs) != 0)
        BignumAddInPlace(workspace->part1, primeP->modulus, pLimbs);
    /* Two Montgomery products: (qInv * diff * R^-1) * R^2 * R^-1 = qInv * diff. */
    MontgomeryMultiply(workspace->check, key->coefficient, workspace->part1, primeP);
    MontgomeryMultiply(workspace->check, workspace->check, primeP->rSquared, primeP);

    /* m = m2 + h * q                 (result, n limbs; h*q < p*q = n) */
    BignumMultiply(workspace->result, workspace->check, pLimbs, primeQ->modulus, qLimbs);
    for (i = pLimbs + qLimbs; i < 2 * EXCRYPTO_BIGNUM_MAX_LIMBS + 2; i++) workspace->result[i] = 0;
    {
        LIMB carry = BignumAddInPlace(workspace->result, workspace->part2, qLimbs);
        for (i = qLimbs; carry != 0 && i < n + 1; i++) {
            DOUBLE_LIMB sum = (DOUBLE_LIMB)workspace->result[i] + carry;
            workspace->result[i] = (LIMB)sum;
            carry = (LIMB)(sum >> 32);
        }
    }

    /* Check the CRT result against the public key before releasing it. The
       product h*q has at most pLimbs+qLimbs <= n+1 limbs and the carry from
       adding m2 reaches at most limb n, so limbs n and n+1 must both be zero
       for the result to be a value below the modulus. */
    if (workspace->result[n] != 0 || workspace->result[n + 1] != 0 ||
        BignumCompare(workspace->result, key->modulusContext.modulus, n) >= 0 ||
        !ResultMatchesInput(key, workspace->result, workspace)) {
        /* Recover with the plain private exponent, if we have it. */
        if (BignumBitLength(key->privateExponent, n) == 0) {
            status = ExCryptoInconsistentKey;
        } else {
            MontgomeryExponentiate(workspace->result, workspace->value, key->privateExponent, n,
                                   &key->modulusContext, workspace->montgomeryBase,
                                   workspace->montgomeryAccumulator);
            if (!ResultMatchesInput(key, workspace->result, workspace)) status = ExCryptoInconsistentKey;
        }
    }

    if (status == ExCryptoSuccess)
        BignumStoreBigEndian(output, key->modulusBytes, workspace->result, n);
    ExCryptoSecureZero(workspace, sizeof(*workspace));
    return status;
}
