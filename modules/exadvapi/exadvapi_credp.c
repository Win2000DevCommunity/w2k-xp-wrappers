/*============================================================================
 * exadvapi_credp.c -- CredpEncodeCredential / CredpDecodeCredential for W2K
 *
 * Windows XP's advapi32 exposes two internal Credential Manager helpers that
 * encrypt and decrypt a credential's secret blob in place before it is handed
 * across the RPC boundary to the LSA. Windows 2000's advapi32 keeps the
 * encryption primitives these rely on (SystemFunction040 / SystemFunction041,
 * i.e. RtlEncryptMemory / RtlDecryptMemory, both present since Windows 2000) but
 * does not export the two Credp* wrappers.
 *
 * The encoded-credential record these operate on carries, at the offsets the
 * native code uses: the blob pointer (0x1C), the current encoded size (0x18),
 * and the cleartext size (0x34). Behaviour recovered by RE:
 *
 *   CredpEncodeCredential: with a blob present, round the cleartext size up to
 *     the 8-byte granularity RtlEncryptMemory requires, zero-fill the padding,
 *     record that rounded size as the encoded size, and encrypt that many bytes
 *     with the same-logon option. An absent blob clears the sizes and succeeds.
 *   CredpDecodeCredential: decrypt the encoded number of bytes (when the
 *     cleartext size fits within it), then restore the encoded-size field to the
 *     cleartext size. A zero encoded size is a no-op success.
 *
 * Encryption is keyed to the caller's logon session, so an encode/decode pair in
 * one process round-trips exactly; the logic is locale-independent.
 *============================================================================*/
#include "excore.h"

/*
 * The subset of the encoded-credential record these two routines touch, laid out
 * at the exact byte offsets the native implementation uses. Only three fields
 * are referenced; the surrounding bytes are reserved padding so the offsets line
 * up with what a native caller passes.
 */
typedef struct _EX_ENCODED_CRED {
    unsigned char reserved_00[0x18];
    ULONG         EncodedSize;        /* 0x18: encrypted (padded) byte count     */
    PVOID         CredentialBlob;     /* 0x1C: the secret blob to encrypt/decrypt */
    unsigned char reserved_20[0x14];
    ULONG         ClearSize;          /* 0x34: cleartext byte count               */
} EX_ENCODED_CRED;

/* RtlEncryptMemory / RtlDecryptMemory, present in Windows 2000 advapi32. */
__declspec(dllimport) NTSTATUS WINAPI SystemFunction040(PVOID Memory, ULONG MemoryLength, ULONG OptionFlags);
__declspec(dllimport) NTSTATUS WINAPI SystemFunction041(PVOID Memory, ULONG MemoryLength, ULONG OptionFlags);

/* RTL_ENCRYPT_OPTION_SAME_LOGON: key the protection to this logon session. */
#define EX_ENCRYPT_SAME_LOGON   1u

/*--------------------------------------------------------------------------
 * CredpEncodeCredential -- encrypt the record's blob in place.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiCredpEncodeCredential(EX_ENCODED_CRED *Credential)
{
    ULONG clearSize, encodedSize, i;
    unsigned char *blob;

    /* No blob (or no size) to protect: normalize the fields and succeed. */
    if (Credential->CredentialBlob == NULL || Credential->EncodedSize == 0) {
        Credential->CredentialBlob = NULL;
        Credential->EncodedSize = 0;
        Credential->ClearSize = 0;
        return TRUE;
    }

    clearSize   = Credential->ClearSize;
    encodedSize = (clearSize + 7u) & ~7u;          /* round up to 8 bytes */
    Credential->EncodedSize = encodedSize;

    /* Zero the padding introduced by the rounding. */
    blob = (unsigned char *)Credential->CredentialBlob;
    for (i = clearSize; i < encodedSize; i++)
        blob[i] = 0;

    if (SystemFunction040(Credential->CredentialBlob, Credential->EncodedSize,
                          EX_ENCRYPT_SAME_LOGON) < 0)
        return FALSE;

    return TRUE;
}

/*--------------------------------------------------------------------------
 * CredpDecodeCredential -- decrypt the record's blob in place.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiCredpDecodeCredential(EX_ENCODED_CRED *Credential)
{
    ULONG encodedSize = Credential->EncodedSize;

    if (encodedSize == 0)
        return TRUE;                                /* nothing encrypted */

    if (Credential->ClearSize <= encodedSize) {
        if (SystemFunction041(Credential->CredentialBlob, encodedSize,
                              EX_ENCRYPT_SAME_LOGON) >= 0) {
            Credential->EncodedSize = Credential->ClearSize;   /* restore clear size */
            return TRUE;
        }
    }

    return FALSE;
}
