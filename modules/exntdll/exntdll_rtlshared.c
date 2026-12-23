/*============================================================================
 * exntdll_rtlshared.c -- the Windows XP run-time library routines that both
 *                        ntdll and the kernel export: RtlRandomEx and
 *                        RtlHashUnicodeString. One code for both, as on
 *                        Windows XP, whose rtl library is compiled into ntdll
 *                        and ntoskrnl alike.
 *
 * ExNtdll builds this file for the augmented ntdll; ExNtos.sys builds it too
 * (EXNTOS_KERNEL_BUILD) and publishes both names in the kernel's export
 * table (modules/exntos/exntos_exports.c) -- Kaspersky Anti-Virus's file
 * system filter imports both from the kernel.
 *============================================================================*/
#ifdef EXNTOS_KERNEL_BUILD
#include "exntos.h"
#define WINAPI        __stdcall
typedef ULONG        *PULONG;
typedef const UNICODE_STRING *PCUNICODE_STRING;
/* The kernel's own case mapping (ntoskrnl exports it on Windows 2000). */
__declspec(dllimport) WCHAR __stdcall RtlUpcaseUnicodeChar(WCHAR sourceCharacter);
#else
#include "excore.h"
typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING;
typedef const UNICODE_STRING *PCUNICODE_STRING;
typedef WCHAR (WINAPI *PFN_RtlUpcaseUnicodeChar)(WCHAR sourceCharacter);
#endif

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS            ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER  ((NTSTATUS)0xC000000DL)
#endif

/*===========================================================================
  RtlRandomEx -- the pseudo-random number generator ntdll gained in Windows XP.

  The algorithm is a Bays-Durham shuffle over a 128-entry table. Each call:
    * selects a slot using the auxiliary selector from the PREVIOUS call,
    * returns that slot's CURRENT contents (not the raw arithmetic output),
    * refills the slot with a fresh linear-congruential value from the seed,
    * and carries the slot's old value forward as the next selector.
  Because the returned value is the table's existing contents, faithful output
  requires the table's exact initial state, reproduced here verbatim from the
  native ntdll (RtlpRandomExConstantVector) together with the selector's initial
  value (RtlpRandomExAuxVarY) -- a pure-arithmetic emulation diverges from the
  very first call. The congruential step is Windows XP's instruction for
  instruction (ntdll and ntoskrnl 5.1.2600.5512 alike: imul, add, div): the
  seed times 0x7FFFFFED plus 0x7FFFFFC3, both in 32-bit arithmetic that wraps,
  then the remainder of that 32-bit value divided by 0x7FFFFFFF -- not the
  true product modulo 2^31-1, from which it differs whenever the product does
  not fit in 32 bits (checked against Windows XP's kernel by XPKTEST).

  The table and selector are process-global mutable state, exactly as in ntdll,
  and like the native routine this is not internally synchronised.
===========================================================================*/
#define RNDX_A 0x7fffffedUL
#define RNDX_C 0x7fffffc3UL
#define RNDX_M 0x7fffffffUL             /* the divisor, 2^31 - 1 */

static ULONG g_rndxAuxVarY = 0x7775fb16UL;   /* RtlpRandomExAuxVarY, initial */
static ULONG g_rndxTable[128] = {            /* RtlpRandomExConstantVector    */
    0x4c8bc0aaUL, 0x51a0b326UL, 0x7112b3f1UL, 0x1b9ca4e1UL, 0x735fc311UL, 0x6fe48580UL, 0x320a1743UL, 0x494045caUL,
    0x103ad1c5UL, 0x4ba26e25UL, 0x62f1d304UL, 0x280d5677UL, 0x070294eeUL, 0x7acef21aUL, 0x62a407d5UL, 0x2dd36af5UL,
    0x194f0f95UL, 0x1f21d7b4UL, 0x307cfd67UL, 0x66b9311eUL, 0x60415a8aUL, 0x5b264785UL, 0x3c28b0e4UL, 0x08faded7UL,
    0x556175ceUL, 0x29c44179UL, 0x666f23c9UL, 0x65c057d8UL, 0x72b97abcUL, 0x7c3be3d0UL, 0x478e1753UL, 0x3074449bUL,
    0x675ee842UL, 0x53f4c2deUL, 0x44d58949UL, 0x6426cf59UL, 0x111e9c29UL, 0x3aba68b9UL, 0x242a3a09UL, 0x50ddb118UL,
    0x7f8bdafbUL, 0x089ebf23UL, 0x5c37d02aUL, 0x27db8ca6UL, 0x0ab48f72UL, 0x34995a4eUL, 0x189e4bfaUL, 0x2c405c36UL,
    0x373927c1UL, 0x66c20c71UL, 0x5f991360UL, 0x67a38fa3UL, 0x4edc56aaUL, 0x25a59126UL, 0x34b639f2UL, 0x1679b2ceUL,
    0x54f7ba7aUL, 0x319d28b5UL, 0x5155fa54UL, 0x769e6b87UL, 0x323e04beUL, 0x4565a5aaUL, 0x5974b425UL, 0x5c56a104UL,
    0x25920c78UL, 0x362912dcUL, 0x7af3996fUL, 0x5feb9c87UL, 0x618361bfUL, 0x433fbe97UL, 0x0244da8eUL, 0x54e3c739UL,
    0x33183689UL, 0x3533f398UL, 0x0d24eb7cUL, 0x06428590UL, 0x09101613UL, 0x53ce5c5aUL, 0x47af2515UL, 0x2e003f35UL,
    0x15fb4ed5UL, 0x5e5925f4UL, 0x7f622ea7UL, 0x0bb6895fUL, 0x2173cdb6UL, 0x0467bb41UL, 0x2c4d19f1UL, 0x364712e1UL,
    0x78b99911UL, 0x0a39a380UL, 0x3db8dd44UL, 0x6b4793b8UL, 0x09b0091cUL, 0x47ef52b0UL, 0x293cdcb3UL, 0x707b9e7bUL,
    0x26d33ca3UL, 0x1e527faaUL, 0x3fe08625UL, 0x42560b04UL, 0x139d2e78UL, 0x0b558cdbUL, 0x28a68b82UL, 0x7ba3a51dUL,
    0x52dabe9dUL, 0x59c3da1dUL, 0x5676cf9cUL, 0x152e972fUL, 0x6d8ac746UL, 0x5eb33591UL, 0x78b30601UL, 0x0ab68db0UL,
    0x34737bb4UL, 0x1b6dd168UL, 0x76d9750bUL, 0x2ddc4ff2UL, 0x18a610cdUL, 0x2bacc08cUL, 0x422db55fUL, 0x169b89b6UL,
    0x5274c742UL, 0x615535ddUL, 0x46ad005dUL, 0x4128f8ddUL, 0x29f5875cUL, 0x62c6f3efUL, 0x2b3be507UL, 0x4a8e003fUL,
};

ULONG WINAPI ExNtdllRtlRandomEx(PULONG Seed)
{
    ULONG pos      = g_rndxAuxVarY & 0x7f;      /* slot chosen by the last call */
    ULONG oldSlot  = g_rndxTable[pos];          /* its current contents = output */
    ULONG wrapped = *Seed * RNDX_A + RNDX_C;    /* 32-bit, wrapping, as XP's imul / add */
    ULONG rand = wrapped % RNDX_M;              /* XP's div by 0x7FFFFFFF */

    g_rndxAuxVarY    = oldSlot;    /* the slot's old value becomes the next selector */
    *Seed            = rand;       /* the seed advances to the congruential output   */
    g_rndxTable[pos] = rand;       /* the slot is refilled with it                   */
    return oldSlot;               /* ...and the slot's OLD value is what callers get */
}


/*===========================================================================
  RtlHashUnicodeString -- the X65599 string hash Windows uses throughout the
  loader, the activation contexts and the object manager.

  Windows XP (ntoskrnl 5.1.2600.5512, RtlHashUnicodeString; ntdll the same):
    * STATUS_INVALID_PARAMETER for a NULL string or result, and for an
      algorithm other than HASH_STRING_ALGORITHM_DEFAULT (0) or
      HASH_STRING_ALGORITHM_X65599 (1) -- the default is X65599;
    * the result is set to 0 before anything else is checked of the string;
    * hash = hash * 65599 + character, over Length / 2 characters, each
      upcased first when CaseInSensitive is set (a-z directly, every other
      character through the system's upcase table -- what
      RtlUpcaseUnicodeChar does).
===========================================================================*/
#define HASH_STRING_ALGORITHM_DEFAULT  0x00000000
#define HASH_STRING_ALGORITHM_X65599   0x00000001
#define X65599_MULTIPLIER              65599u

/* One character in upper case, as the system's upcase table gives it. */
static WCHAR HashUpcase(WCHAR character)
{
    if (character < 'a') return character;
    if (character <= 'z') return (WCHAR)(character - ('a' - 'A'));
#ifdef EXNTOS_KERNEL_BUILD
    return RtlUpcaseUnicodeChar(character);
#else
    {
        static PFN_RtlUpcaseUnicodeChar upcase;
        if (upcase == NULL) upcase = (PFN_RtlUpcaseUnicodeChar)ExCoreGetNtRoutine("RtlUpcaseUnicodeChar");
        return upcase != NULL ? upcase(character) : character;
    }
#endif
}

NTSTATUS WINAPI ExNtdllRtlHashUnicodeString(PCUNICODE_STRING string, BOOLEAN caseInSensitive,
                                            ULONG hashAlgorithm, PULONG hashValue)
{
    ULONG hash = 0, index, count;

    if (string == NULL || hashValue == NULL) return STATUS_INVALID_PARAMETER;
    *hashValue = 0;
    if (hashAlgorithm != HASH_STRING_ALGORITHM_DEFAULT && hashAlgorithm != HASH_STRING_ALGORITHM_X65599)
        return STATUS_INVALID_PARAMETER;

    count = string->Length / sizeof(WCHAR);
    for (index = 0; index < count; index++) {
        WCHAR character = string->Buffer[index];
        if (caseInSensitive) character = HashUpcase(character);
        hash = hash * X65599_MULTIPLIER + character;
    }
    *hashValue = hash;
    return STATUS_SUCCESS;
}
