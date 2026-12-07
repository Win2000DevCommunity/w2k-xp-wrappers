/*===========================================================================
  excrypto_util.c -- small helpers shared by every part of ExCrypto and by
                     its callers: byte-order reversal, secure wiping and
                     constant-time comparison.
===========================================================================*/
#include "excrypto.h"

void ExCryptoReverseBytes(EXCRYPTO_BYTE *destination, const EXCRYPTO_BYTE *source,
                          EXCRYPTO_UINT32 length)
{
    EXCRYPTO_UINT32 low, high;
    if (length == 0) return;
    if (destination == source) {
        /* In place: swap pairs from both ends towards the middle. */
        for (low = 0, high = length - 1; low < high; low++, high--) {
            EXCRYPTO_BYTE swap = destination[low];
            destination[low] = destination[high];
            destination[high] = swap;
        }
        return;
    }
    for (low = 0; low < length; low++)
        destination[low] = source[length - 1 - low];
}

void ExCryptoSecureZero(void *memory, EXCRYPTO_UINT32 length)
{
    /* Writing through a volatile pointer is an observable side effect, so the
       optimizer may not remove these stores even when the memory is about to
       be freed or go out of scope. */
    volatile EXCRYPTO_BYTE *bytes = (volatile EXCRYPTO_BYTE *)memory;
    while (length-- != 0) *bytes++ = 0;
}

int ExCryptoConstantTimeCompare(const void *first, const void *second, EXCRYPTO_UINT32 length)
{
    const EXCRYPTO_BYTE *a = (const EXCRYPTO_BYTE *)first;
    const EXCRYPTO_BYTE *b = (const EXCRYPTO_BYTE *)second;
    EXCRYPTO_BYTE difference = 0;
    EXCRYPTO_UINT32 i;
    for (i = 0; i < length; i++) difference |= (EXCRYPTO_BYTE)(a[i] ^ b[i]);
    return difference != 0;
}
