/*============================================================================
 * exadvapi_credp.c -- the Credential Manager's "Credp" helpers for Windows 2000
 *
 * WHAT THESE ARE AND WHO NEEDS THEM
 * ---------------------------------
 * Windows XP's advapi32.dll exports four undocumented helpers that its own
 * Credential Manager code shares with credui.dll, the credential-prompt
 * library behind every "Connect to <server>" user-name / password dialog:
 *
 *   CredpConvertCredential   copy a CREDENTIAL, with everything it points at,
 *                            into one LocalAlloc'd block -- converting its
 *                            strings between Unicode and ANSI on the way and
 *                            encrypting, decrypting or keeping its secret
 *   CredpConvertTargetInfo   the same for a CREDENTIAL_TARGET_INFORMATION
 *   CredpEncodeCredential    encrypt a converted credential's secret in place
 *   CredpDecodeCredential    decrypt it again
 *
 * credui.dll imports the first three by name. When an application asks it to
 * hold a credential until the application has tried it
 * (CREDUI_FLAGS_EXPECT_CONFIRMATION -- Outlook's password prompt does), credui
 * keeps a private copy made by CredpConvertCredential(Unicode->Unicode,
 * encrypt) and CredpConvertTargetInfo(Unicode->Unicode), and decrypts it with
 * CredpDecodeCredential when CredUIConfirmCredentials says "it worked, save
 * it". Windows 2000's advapi32 has none of the four, so Windows XP's
 * credui.dll could not even be loaded there; the augmented advapi32.dll
 * ExWrapper installs forwards all four here (tools/augment_sysrepl_office.py).
 *
 * BEHAVIOUR (reverse-engineered with Ghidra from Windows XP SP3 advapi32.dll
 * 5.1.2600.5512; the addresses are XP's)
 * -------------------------------------------------------------------------
 * The string conversion is XP's first argument: 1 Unicode->ANSI,
 * 2 ANSI->Unicode, 3 Unicode->Unicode. Each string is measured (0x77e17376)
 * and copied (0x77e173f9) with ntdll's own counted-string routines, so the
 * system's ANSI code page decides the bytes, and on a double-byte system
 * (ntdll!NlsMbCodePageTag set: Japanese, Chinese, Korean Windows) the exact
 * multi-byte sizes come from RtlxUnicodeStringToAnsiSize /
 * RtlxAnsiStringToUnicodeSize. Calling the same routines makes the result
 * byte-for-byte what XP produces, on every language edition of Windows 2000.
 *
 * CredpConvertCredential(conversion, secretHandling, credential, &result)
 * (0x77e17808, sizing 0x77e174c9, copying 0x77e1756e):
 *   * NULL credential: ERROR_INVALID_PARAMETER.
 *   * One LocalAlloc(LMEM_ZEROINIT) block of
 *       0x38 (the "encrypted credential": a CREDENTIAL followed by the
 *             secret's plaintext size)
 *       + 16 per attribute + the secret and each attribute value rounded up
 *       to 8 bytes + every string as converted, the total rounded up to 8;
 *     ERROR_NOT_ENOUGH_MEMORY when it cannot be had.
 *   * Laid out: header | secret | attribute array | attribute values |
 *     TargetName, Comment, TargetAlias, UserName, the keywords | padding,
 *     every gap zero-filled. Scalar fields are copied as they are.
 *   * The secret handling applies only when there is a secret:
 *       0 encrypt   plaintext size = the secret's size, then
 *                   CredpEncodeCredential; its failure is
 *                   ERROR_INVALID_PARAMETER
 *       1 decrypt   plaintext size taken from the source (which is then an
 *                   encrypted credential), then CredpDecodeCredential, whose
 *                   result is ignored
 *       2 as is     plaintext size = the secret's size
 *       other       ERROR_INVALID_PARAMETER
 *   * Any error frees the block and stores NULL -- except a fault on the
 *     caller's memory, see below.
 *
 * CredpConvertTargetInfo(conversion, targetInfo, &result, &resultSize)
 * (0x77e178a9):
 *   * Stores NULL in *result first; NULL targetInfo: ERROR_INVALID_PARAMETER.
 *   * One LocalAlloc(LMEM_ZEROINIT) block of 0x28 + the seven names as
 *     converted + 4 per credential type (no rounding); its size goes to
 *     *resultSize when that pointer is not NULL.
 *   * Laid out: header | CredTypes array (NULL when there are none) |
 *     TargetName, NetbiosServerName, DnsServerName, NetbiosDomainName,
 *     DnsDomainName, DnsTreeName, PackageName.
 *   * Any error, a fault included, frees the block and stores NULL.
 *
 * CredpEncodeCredential (0x77e172d3) / CredpDecodeCredential (0x77e1733b):
 *   * Encode, with a secret present: round the plaintext size up to the
 *     8-byte block RtlEncryptMemory works in, zero the padding, record the
 *     rounded size as the secret's size and encrypt that many bytes. No
 *     secret (no pointer or no size): clear the pointer and both sizes,
 *     succeed.
 *   * Decode: a zero secret size succeeds at once; otherwise decrypt the
 *     secret's size in bytes -- only when the plaintext size fits within
 *     it -- and restore the secret's size to the plaintext size.
 *   * Both use advapi32's SystemFunction040 / SystemFunction041
 *     (RtlEncryptMemory / RtlDecryptMemory, present in Windows 2000) with
 *     option 1, RTL_ENCRYPT_OPTION_CROSS_PROCESS.
 *
 * CALLER MEMORY THAT CANNOT BE READ
 * ---------------------------------
 * XP reads the caller's structures inside __try blocks whose handlers return
 * ERROR_INVALID_PARAMETER, so a bad pointer inside a credential fails the
 * call instead of crashing the process. CredpConvertTargetInfo's handler
 * then frees the block; CredpConvertCredential's does not, so after a fault
 * in its copying pass the half-built block stays in *result for the caller
 * to free (credui.dll frees it, scrubbing the secret first). ExWrapper is
 * built without a C runtime, which rules out compiler-generated __try (on
 * Windows 2000 only msvcrt exports the 32-bit handler it references), so
 * the same outcomes are reached by asking kernel32's IsBadReadPtr /
 * IsBadStringPtr -- which contain exactly such a handler -- before each read
 * XP makes, in the pass where XP makes it.
 *
 * One deliberate difference: XP adds the sizes in 32 bits, so absurd sizes
 * (a sum past 4 GB) wrap around and XP allocates a small block, then
 * overruns it. The sum is kept in 64 bits here, and a block that cannot
 * exist is reported as the allocation failure it is.
 *============================================================================*/
#include "excore.h"

/* Block copy/clear are defined once in exadvapi.c (same DLL). */
void *memcpy(void *destination, const void *source, unsigned int byteCount);
void *memset(void *destination, int value, unsigned int byteCount);

/*----------------------------------------------------------------------------
 * Constants
 *--------------------------------------------------------------------------*/
/* Win32 error codes returned here (ERROR_INVALID_PARAMETER is in excore.h). */
#define NO_ERROR_                   0UL
#define ERROR_NOT_ENOUGH_MEMORY_    8UL
#define ERROR_PROC_NOT_FOUND_       127UL

/* XP allocates its blocks with LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT). */
#define LMEM_ZEROINIT_              0x0040u

/* The largest block size a 32-bit allocation can describe. */
#define EX_LARGEST_BLOCK            0xFFFFFFFFull

/* XP's first argument: how the strings are converted. */
#define EX_CREDP_WIDE_TO_ANSI       1u      /* Unicode in, ANSI (system code page) out */
#define EX_CREDP_ANSI_TO_WIDE       2u      /* ANSI in, Unicode out                     */
#define EX_CREDP_WIDE_TO_WIDE       3u      /* Unicode in, Unicode out (a plain copy)   */

/* CredpConvertCredential's second argument: what is done with the secret. */
#define EX_CREDP_SECRET_ENCRYPT     0u      /* encrypt the copy (CredpEncodeCredential) */
#define EX_CREDP_SECRET_DECRYPT     1u      /* decrypt the copy (CredpDecodeCredential) */
#define EX_CREDP_SECRET_AS_IS       2u      /* copy it unchanged                         */

/* Copied data is laid out on 8-byte boundaries (RtlEncryptMemory works in
   8-byte blocks, and 8 is the heap's own alignment). */
#define EX_CREDP_ALIGNMENT          8u

/* XP lets ntdll write a converted string of any length a counted string can
   describe: MaximumLength 0xFFFF. */
#define EX_CREDP_UNLIMITED_COUNTED_STRING  0xFFFFu

/* RtlEncryptMemory / RtlDecryptMemory option XP passes: the ciphertext can be
   decrypted by another process, not only by the one that encrypted it. */
#define RTL_ENCRYPT_OPTION_CROSS_PROCESS_  0x01u

/* Byte offset of a structure field (the freestanding headers have no
   offsetof). */
#define EX_FIELD_OFFSET(type, field)  ((ULONG)__builtin_offsetof(type, field))

/*----------------------------------------------------------------------------
 * The structures, at the exact offsets of the 32-bit Windows ABI. The string
 * fields hold Unicode or ANSI strings depending on the conversion, so they are
 * typed PVOID.
 *--------------------------------------------------------------------------*/

/* CREDENTIAL_ATTRIBUTEW / CREDENTIAL_ATTRIBUTEA. */
typedef struct _EX_CREDENTIAL_ATTRIBUTE {
    PVOID  Keyword;                    /* 0x00  string                       */
    DWORD  Flags;                      /* 0x04                               */
    DWORD  ValueSize;                  /* 0x08  bytes at Value               */
    BYTE  *Value;                      /* 0x0C                               */
} EX_CREDENTIAL_ATTRIBUTE;             /* 0x10                               */

/* XP's "encrypted credential": a CREDENTIALW / CREDENTIALA followed by the
   secret's plaintext size. On an encrypted credential CredentialBlobSize is
   the size of the ciphertext (the plaintext size rounded up to 8). */
typedef struct _EX_ENCRYPTED_CREDENTIAL {
    DWORD                    Flags;                    /* 0x00 */
    DWORD                    Type;                     /* 0x04 */
    PVOID                    TargetName;               /* 0x08 string */
    PVOID                    Comment;                  /* 0x0C string */
    FILETIME                 LastWritten;              /* 0x10 */
    DWORD                    CredentialBlobSize;       /* 0x18 */
    BYTE                    *CredentialBlob;           /* 0x1C */
    DWORD                    Persist;                  /* 0x20 */
    DWORD                    AttributeCount;           /* 0x24 */
    EX_CREDENTIAL_ATTRIBUTE *Attributes;               /* 0x28 */
    PVOID                    TargetAlias;              /* 0x2C string */
    PVOID                    UserName;                 /* 0x30 string */
    DWORD                    ClearCredentialBlobSize;  /* 0x34 plaintext size */
} EX_ENCRYPTED_CREDENTIAL;                             /* 0x38 */

/* CREDENTIAL_TARGET_INFORMATIONW / CREDENTIAL_TARGET_INFORMATIONA. The seven
   names come first, in the order XP converts them. */
typedef struct _EX_TARGET_INFORMATION {
    PVOID  TargetName;                 /* 0x00 string */
    PVOID  NetbiosServerName;          /* 0x04 string */
    PVOID  DnsServerName;              /* 0x08 string */
    PVOID  NetbiosDomainName;          /* 0x0C string */
    PVOID  DnsDomainName;              /* 0x10 string */
    PVOID  DnsTreeName;                /* 0x14 string */
    PVOID  PackageName;                /* 0x18 string */
    DWORD  Flags;                      /* 0x1C */
    DWORD  CredTypeCount;              /* 0x20 */
    DWORD *CredTypes;                  /* 0x24 */
} EX_TARGET_INFORMATION;               /* 0x28 */

#define EX_TARGET_INFORMATION_NAME_COUNT  7u

_Static_assert(sizeof(EX_CREDENTIAL_ATTRIBUTE) == 0x10, "CREDENTIAL_ATTRIBUTE layout");
_Static_assert(EX_FIELD_OFFSET(EX_ENCRYPTED_CREDENTIAL, CredentialBlobSize) == 0x18, "CREDENTIAL layout");
_Static_assert(EX_FIELD_OFFSET(EX_ENCRYPTED_CREDENTIAL, UserName) == 0x30, "CREDENTIAL layout");
_Static_assert(sizeof(EX_ENCRYPTED_CREDENTIAL) == 0x38, "encrypted credential layout");
_Static_assert(EX_FIELD_OFFSET(EX_TARGET_INFORMATION, Flags) == 0x1C, "target information layout");
_Static_assert(sizeof(EX_TARGET_INFORMATION) == 0x28, "target information layout");

/*----------------------------------------------------------------------------
 * ntdll's counted strings and the routines that convert them, resolved at
 * run time (ExCoreGetNtRoutine) when a conversion needs them.
 *--------------------------------------------------------------------------*/
typedef struct _EX_UNICODE_STRING {
    USHORT Length;                     /* bytes, without the terminator      */
    USHORT MaximumLength;              /* bytes the buffer can take          */
    PWSTR  Buffer;
} EX_UNICODE_STRING;

typedef struct _EX_ANSI_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PSTR   Buffer;
} EX_ANSI_STRING;

typedef VOID     (WINAPI *PFN_RtlInitUnicodeString)(EX_UNICODE_STRING *, PCWSTR);
typedef VOID     (WINAPI *PFN_RtlInitAnsiString)(EX_ANSI_STRING *, LPCSTR);
typedef NTSTATUS (WINAPI *PFN_RtlUnicodeStringToAnsiString)(EX_ANSI_STRING *, const EX_UNICODE_STRING *, BOOLEAN);
typedef NTSTATUS (WINAPI *PFN_RtlAnsiStringToUnicodeString)(EX_UNICODE_STRING *, const EX_ANSI_STRING *, BOOLEAN);
typedef ULONG    (WINAPI *PFN_RtlxUnicodeStringToAnsiSize)(const EX_UNICODE_STRING *);
typedef ULONG    (WINAPI *PFN_RtlxAnsiStringToUnicodeSize)(const EX_ANSI_STRING *);
typedef ULONG    (WINAPI *PFN_RtlNtStatusToDosError)(NTSTATUS);

typedef struct _EX_NT_STRING_ROUTINES {
    PFN_RtlInitUnicodeString          InitUnicodeString;
    PFN_RtlInitAnsiString             InitAnsiString;
    PFN_RtlUnicodeStringToAnsiString  UnicodeStringToAnsiString;
    PFN_RtlAnsiStringToUnicodeString  AnsiStringToUnicodeString;
    PFN_RtlxUnicodeStringToAnsiSize   UnicodeStringToAnsiSize;
    PFN_RtlxAnsiStringToUnicodeSize   AnsiStringToUnicodeSize;
    PFN_RtlNtStatusToDosError         NtStatusToDosError;
    const BOOLEAN                    *MultiByteCodePage;   /* ntdll!NlsMbCodePageTag */
} EX_NT_STRING_ROUTINES;

/*----------------------------------------------------------------------------
 * Imports (all present in Windows 2000).
 *--------------------------------------------------------------------------*/
__declspec(dllimport) PVOID WINAPI LocalAlloc(UINT, SIZE_T);
__declspec(dllimport) PVOID WINAPI LocalFree(PVOID);
__declspec(dllimport) BOOL  WINAPI IsBadReadPtr(const void *, ULONG_PTR);
__declspec(dllimport) BOOL  WINAPI IsBadWritePtr(PVOID, ULONG_PTR);
__declspec(dllimport) BOOL  WINAPI IsBadStringPtrW(LPCWSTR, ULONG_PTR);
__declspec(dllimport) BOOL  WINAPI IsBadStringPtrA(LPCSTR, ULONG_PTR);

/* RtlEncryptMemory / RtlDecryptMemory, exported by Windows 2000's advapi32. */
__declspec(dllimport) NTSTATUS WINAPI SystemFunction040(PVOID Memory, ULONG MemoryLength, ULONG OptionFlags);
__declspec(dllimport) NTSTATUS WINAPI SystemFunction041(PVOID Memory, ULONG MemoryLength, ULONG OptionFlags);

/*============================================================================
 * SECTION 1 -- CredpEncodeCredential / CredpDecodeCredential
 *==========================================================================*/

/*--------------------------------------------------------------------------
 * CredpEncodeCredential -- encrypt the credential's secret in place.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiCredpEncodeCredential(EX_ENCRYPTED_CREDENTIAL *Credential)
{
    ULONG clearSize, encryptedSize, padding;

    /* No secret to protect: normalize the fields and succeed. */
    if (Credential->CredentialBlob == NULL || Credential->CredentialBlobSize == 0) {
        Credential->CredentialBlob = NULL;
        Credential->CredentialBlobSize = 0;
        Credential->ClearCredentialBlobSize = 0;
        return TRUE;
    }

    /* RtlEncryptMemory works in 8-byte blocks: round up and zero the padding. */
    clearSize = Credential->ClearCredentialBlobSize;
    encryptedSize = (clearSize + (EX_CREDP_ALIGNMENT - 1)) & ~(EX_CREDP_ALIGNMENT - 1);
    Credential->CredentialBlobSize = encryptedSize;
    for (padding = clearSize; padding < encryptedSize; padding++)
        Credential->CredentialBlob[padding] = 0;

    return SystemFunction040(Credential->CredentialBlob, Credential->CredentialBlobSize,
                             RTL_ENCRYPT_OPTION_CROSS_PROCESS_) >= 0;
}

/*--------------------------------------------------------------------------
 * CredpDecodeCredential -- decrypt the credential's secret in place.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiCredpDecodeCredential(EX_ENCRYPTED_CREDENTIAL *Credential)
{
    ULONG encryptedSize = Credential->CredentialBlobSize;

    if (encryptedSize == 0)
        return TRUE;                            /* nothing encrypted */

    if (Credential->ClearCredentialBlobSize <= encryptedSize &&
        SystemFunction041(Credential->CredentialBlob, encryptedSize,
                          RTL_ENCRYPT_OPTION_CROSS_PROCESS_) >= 0) {
        Credential->CredentialBlobSize = Credential->ClearCredentialBlobSize;
        return TRUE;
    }
    return FALSE;
}

/*============================================================================
 * SECTION 2 -- helpers shared by the two converters
 *==========================================================================*/

/* Resolve the ntdll routines the conversion needs into *routines. Only the
   conversions to or from ANSI use ntdll; FALSE when one of their routines is
   missing (never on Windows 2000, which exports all of them). */
static BOOL ResolveNtStringRoutines(ULONG conversion, EX_NT_STRING_ROUTINES *routines)
{
    memset(routines, 0, sizeof(*routines));
    if (conversion != EX_CREDP_WIDE_TO_ANSI && conversion != EX_CREDP_ANSI_TO_WIDE)
        return TRUE;

    routines->InitUnicodeString =
        (PFN_RtlInitUnicodeString)ExCoreGetNtRoutine("RtlInitUnicodeString");
    routines->InitAnsiString =
        (PFN_RtlInitAnsiString)ExCoreGetNtRoutine("RtlInitAnsiString");
    routines->UnicodeStringToAnsiString =
        (PFN_RtlUnicodeStringToAnsiString)ExCoreGetNtRoutine("RtlUnicodeStringToAnsiString");
    routines->AnsiStringToUnicodeString =
        (PFN_RtlAnsiStringToUnicodeString)ExCoreGetNtRoutine("RtlAnsiStringToUnicodeString");
    routines->UnicodeStringToAnsiSize =
        (PFN_RtlxUnicodeStringToAnsiSize)ExCoreGetNtRoutine("RtlxUnicodeStringToAnsiSize");
    routines->AnsiStringToUnicodeSize =
        (PFN_RtlxAnsiStringToUnicodeSize)ExCoreGetNtRoutine("RtlxAnsiStringToUnicodeSize");
    routines->NtStatusToDosError =
        (PFN_RtlNtStatusToDosError)ExCoreGetNtRoutine("RtlNtStatusToDosError");
    routines->MultiByteCodePage = (const BOOLEAN *)ExCoreGetNtRoutine("NlsMbCodePageTag");

    return routines->InitUnicodeString != NULL && routines->InitAnsiString != NULL &&
           routines->UnicodeStringToAnsiString != NULL &&
           routines->AnsiStringToUnicodeString != NULL &&
           routines->UnicodeStringToAnsiSize != NULL &&
           routines->AnsiStringToUnicodeSize != NULL &&
           routines->NtStatusToDosError != NULL && routines->MultiByteCodePage != NULL;
}

/* TRUE when byteCount bytes of the caller's memory at address can be read
   (see "Caller memory that cannot be read" above). */
static BOOL CanRead(const void *address, ULONG byteCount)
{
    return !IsBadReadPtr(address, byteCount);
}

/* TRUE when the caller's string, of the kind the conversion reads, can be
   read up to and including its terminator. */
static BOOL CanReadString(ULONG conversion, const void *string)
{
    if (conversion == EX_CREDP_ANSI_TO_WIDE)
        return !IsBadStringPtrA((LPCSTR)string, (ULONG_PTR)-1);
    return !IsBadStringPtrW((LPCWSTR)string, (ULONG_PTR)-1);
}

/* Characters before the terminator of a Unicode string. */
static ULONG WideLength(const WCHAR *string)
{
    ULONG length = 0;
    while (string[length] != 0)
        length++;
    return length;
}

/* byteCount rounded up to the 8-byte layout granularity, without wrapping. */
static ULONGLONG RoundUpSize(ULONGLONG byteCount)
{
    return (byteCount + (EX_CREDP_ALIGNMENT - 1)) & ~(ULONGLONG)(EX_CREDP_ALIGNMENT - 1);
}

/* The first 8-byte boundary at or after pointer. */
static BYTE *AlignUp(BYTE *pointer)
{
    return (BYTE *)(((ULONG_PTR)pointer + (EX_CREDP_ALIGNMENT - 1)) &
                    ~(ULONG_PTR)(EX_CREDP_ALIGNMENT - 1));
}

/* Zero-fill the padding between the end of copied data and the next boundary. */
static void ZeroPadding(BYTE *dataEnd, BYTE *nextBoundary)
{
    if (nextBoundary > dataEnd)
        memset(dataEnd, 0, (unsigned int)(nextBoundary - dataEnd));
}

/*----------------------------------------------------------------------------
 * MeasureConvertedString -- the bytes one string takes in a converted block,
 * terminator included (XP 0x77e17376). A NULL string takes none, and so does
 * any string under a conversion code XP does not know (XP reserves nothing for
 * it). ERROR_INVALID_PARAMETER when the string cannot be read.
 *--------------------------------------------------------------------------*/
static DWORD MeasureConvertedString(const EX_NT_STRING_ROUTINES *nt, ULONG conversion,
                                    const void *string, ULONG *byteCount)
{
    *byteCount = 0;
    if (string == NULL)
        return NO_ERROR_;

    switch (conversion) {
    case EX_CREDP_WIDE_TO_ANSI: {
        EX_UNICODE_STRING unicode;
        if (!CanReadString(conversion, string))
            return ERROR_INVALID_PARAMETER;
        nt->InitUnicodeString(&unicode, (PCWSTR)string);
        /* A single-byte code page takes one byte per character plus the
           terminator; on a double-byte one ntdll gives the exact size. */
        if (*nt->MultiByteCodePage)
            *byteCount = nt->UnicodeStringToAnsiSize(&unicode);
        else
            *byteCount = ((ULONG)unicode.Length + sizeof(WCHAR)) / sizeof(WCHAR);
        break;
    }
    case EX_CREDP_ANSI_TO_WIDE: {
        EX_ANSI_STRING ansi;
        if (!CanReadString(conversion, string))
            return ERROR_INVALID_PARAMETER;
        nt->InitAnsiString(&ansi, (LPCSTR)string);
        if (*nt->MultiByteCodePage)
            *byteCount = nt->AnsiStringToUnicodeSize(&ansi);
        else
            *byteCount = (ULONG)ansi.Length * sizeof(WCHAR) + sizeof(WCHAR);
        break;
    }
    case EX_CREDP_WIDE_TO_WIDE:
        if (!CanReadString(conversion, string))
            return ERROR_INVALID_PARAMETER;
        *byteCount = (WideLength((const WCHAR *)string) + 1) * sizeof(WCHAR);
        break;
    default:
        break;
    }
    return NO_ERROR_;
}

/*----------------------------------------------------------------------------
 * CopyConvertedString -- write one string into the block at *cursor, record
 * where it went in *field and move *cursor past it and its terminator (XP
 * 0x77e173f9). A NULL string leaves *field NULL. Under a conversion code XP
 * does not know, *field is pointed at the cursor and nothing is written -- XP's
 * own behaviour, kept so the block is laid out as XP lays it out. Returns
 * ntdll's conversion failure as a Win32 error. The measuring pass has already
 * established that the string can be read.
 *--------------------------------------------------------------------------*/
static DWORD CopyConvertedString(const EX_NT_STRING_ROUTINES *nt, ULONG conversion,
                                 const void *string, PVOID *field, BYTE **cursor)
{
    if (string == NULL) {
        *field = NULL;
        return NO_ERROR_;
    }
    *field = *cursor;

    switch (conversion) {
    case EX_CREDP_WIDE_TO_ANSI: {
        EX_UNICODE_STRING source;
        EX_ANSI_STRING converted;
        NTSTATUS status;
        nt->InitUnicodeString(&source, (PCWSTR)string);
        converted.Length = 0;
        converted.MaximumLength = EX_CREDP_UNLIMITED_COUNTED_STRING;
        converted.Buffer = (PSTR)*cursor;
        status = nt->UnicodeStringToAnsiString(&converted, &source, FALSE);
        if (status < 0)
            return nt->NtStatusToDosError(status);
        *cursor += converted.Length + 1;                    /* the text and its NUL */
        break;
    }
    case EX_CREDP_ANSI_TO_WIDE: {
        EX_ANSI_STRING source;
        EX_UNICODE_STRING converted;
        NTSTATUS status;
        nt->InitAnsiString(&source, (LPCSTR)string);
        converted.Length = 0;
        converted.MaximumLength = EX_CREDP_UNLIMITED_COUNTED_STRING;
        converted.Buffer = (PWSTR)*cursor;
        status = nt->AnsiStringToUnicodeString(&converted, &source, FALSE);
        if (status < 0)
            return nt->NtStatusToDosError(status);
        *cursor += converted.Length + sizeof(WCHAR);        /* the text and its NUL */
        break;
    }
    case EX_CREDP_WIDE_TO_WIDE: {
        ULONG byteCount = (WideLength((const WCHAR *)string) + 1) * sizeof(WCHAR);
        memcpy(*cursor, string, byteCount);
        *cursor += byteCount;
        break;
    }
    default:
        break;
    }
    return NO_ERROR_;
}

/*============================================================================
 * SECTION 3 -- CredpConvertCredential
 *==========================================================================*/

/*----------------------------------------------------------------------------
 * MeasureCredential -- the size of the block CredpConvertCredential builds for
 * source (XP 0x77e174c9). Fails with ERROR_INVALID_PARAMETER when a part of
 * the credential this pass reads cannot be read. The size is a 64-bit sum; one
 * past 0xFFFFFFFF describes a block that cannot exist.
 *--------------------------------------------------------------------------*/
static DWORD MeasureCredential(const EX_NT_STRING_ROUTINES *nt, ULONG conversion,
                               const EX_ENCRYPTED_CREDENTIAL *source, ULONGLONG *requiredSize)
{
    ULONGLONG total;
    ULONG stringBytes, index;
    DWORD status;

    /* This pass reads the fields from TargetName to UserName (0x08..0x33):
       the string pointers, the secret's size and the attribute array. */
    if (!CanRead(&source->TargetName,
                 EX_FIELD_OFFSET(EX_ENCRYPTED_CREDENTIAL, ClearCredentialBlobSize) -
                 EX_FIELD_OFFSET(EX_ENCRYPTED_CREDENTIAL, TargetName)))
        return ERROR_INVALID_PARAMETER;

    total = sizeof(EX_ENCRYPTED_CREDENTIAL) +
            (ULONGLONG)source->AttributeCount * sizeof(EX_CREDENTIAL_ATTRIBUTE);
    if (source->CredentialBlobSize != 0)
        total += RoundUpSize(source->CredentialBlobSize);

    status = MeasureConvertedString(nt, conversion, source->TargetName, &stringBytes);
    if (status != NO_ERROR_) return status;
    total += stringBytes;
    status = MeasureConvertedString(nt, conversion, source->Comment, &stringBytes);
    if (status != NO_ERROR_) return status;
    total += stringBytes;
    status = MeasureConvertedString(nt, conversion, source->TargetAlias, &stringBytes);
    if (status != NO_ERROR_) return status;
    total += stringBytes;
    status = MeasureConvertedString(nt, conversion, source->UserName, &stringBytes);
    if (status != NO_ERROR_) return status;
    total += stringBytes;

    for (index = 0; index < source->AttributeCount; index++) {
        const EX_CREDENTIAL_ATTRIBUTE *attribute = &source->Attributes[index];

        /* Each attribute's Keyword and ValueSize are read here. */
        if (!CanRead(attribute, EX_FIELD_OFFSET(EX_CREDENTIAL_ATTRIBUTE, Value)))
            return ERROR_INVALID_PARAMETER;
        status = MeasureConvertedString(nt, conversion, attribute->Keyword, &stringBytes);
        if (status != NO_ERROR_) return status;
        total += stringBytes + RoundUpSize(attribute->ValueSize);
    }

    *requiredSize = RoundUpSize(total);
    return NO_ERROR_;
}

/*----------------------------------------------------------------------------
 * CopyCredentialIntoBlock -- build the converted credential in block, which
 * MeasureCredential sized and LocalAlloc zeroed (XP 0x77e1756e).
 *
 * Returns NO_ERROR, or the error that makes the caller free the block (an
 * unknown secret handling, a failed encryption, a failed string conversion).
 * *callerMemoryFault is set, with ERROR_INVALID_PARAMETER, when a part of the
 * credential only this pass reads cannot be read: XP's exception handler,
 * which leaves the block to the caller.
 *--------------------------------------------------------------------------*/
static DWORD CopyCredentialIntoBlock(const EX_NT_STRING_ROUTINES *nt, ULONG conversion,
                                     ULONG secretHandling, const EX_ENCRYPTED_CREDENTIAL *source,
                                     EX_ENCRYPTED_CREDENTIAL *block, BOOL *callerMemoryFault)
{
    BYTE *cursor, *dataEnd;
    ULONG index;
    DWORD status;

    *callerMemoryFault = FALSE;

    /* The fixed part: cleared, then its scalar fields copied as they are.
       Every pointer field is set below, to the copy it points at. */
    memset(block, 0, sizeof(*block));
    dataEnd = (BYTE *)(block + 1);
    cursor = AlignUp(dataEnd);
    ZeroPadding(dataEnd, cursor);

    /* Flags and Type are the only fields the measuring pass did not read. */
    if (!CanRead(source, EX_FIELD_OFFSET(EX_ENCRYPTED_CREDENTIAL, TargetName))) {
        *callerMemoryFault = TRUE;
        return ERROR_INVALID_PARAMETER;
    }
    block->Flags = source->Flags;
    block->Type = source->Type;
    block->LastWritten = source->LastWritten;
    block->CredentialBlobSize = source->CredentialBlobSize;
    block->Persist = source->Persist;
    block->AttributeCount = source->AttributeCount;

    /* The secret, zero-padded to 8 bytes, then encrypted, decrypted or kept. */
    if (source->CredentialBlobSize != 0) {
        ULONG secretSize = source->CredentialBlobSize;

        block->CredentialBlob = cursor;
        if (!CanRead(source->CredentialBlob, secretSize)) {
            *callerMemoryFault = TRUE;
            return ERROR_INVALID_PARAMETER;
        }
        memcpy(cursor, source->CredentialBlob, secretSize);
        dataEnd = cursor + secretSize;
        cursor = AlignUp(cursor + (ULONG)RoundUpSize(secretSize));
        ZeroPadding(dataEnd, cursor);

        switch (secretHandling) {
        case EX_CREDP_SECRET_ENCRYPT:
            block->ClearCredentialBlobSize = source->CredentialBlobSize;
            if (!ExAdvapiCredpEncodeCredential(block))
                return ERROR_INVALID_PARAMETER;
            break;
        case EX_CREDP_SECRET_DECRYPT:
            /* The source is then an encrypted credential, whose plaintext
               size follows the CREDENTIAL itself. */
            if (!CanRead(&source->ClearCredentialBlobSize, sizeof(source->ClearCredentialBlobSize))) {
                *callerMemoryFault = TRUE;
                return ERROR_INVALID_PARAMETER;
            }
            block->ClearCredentialBlobSize = source->ClearCredentialBlobSize;
            /* XP ignores the result: a secret that does not decrypt stays
               as it was copied. */
            (void)ExAdvapiCredpDecodeCredential(block);
            break;
        case EX_CREDP_SECRET_AS_IS:
            block->ClearCredentialBlobSize = source->CredentialBlobSize;
            break;
        default:
            return ERROR_INVALID_PARAMETER;
        }
    }

    /* The attribute array, then each attribute's value (8-byte aligned). Their
       keywords are written with the other strings below. */
    if (source->AttributeCount != 0) {
        EX_CREDENTIAL_ATTRIBUTE *copies = (EX_CREDENTIAL_ATTRIBUTE *)cursor;

        block->Attributes = copies;
        dataEnd = cursor + (SIZE_T)source->AttributeCount * sizeof(EX_CREDENTIAL_ATTRIBUTE);
        cursor = AlignUp(dataEnd);
        ZeroPadding(dataEnd, cursor);

        for (index = 0; index < source->AttributeCount; index++) {
            const EX_CREDENTIAL_ATTRIBUTE *original = &source->Attributes[index];
            EX_CREDENTIAL_ATTRIBUTE *copy = &copies[index];

            /* Flags, ValueSize and Value are read here. */
            if (!CanRead(&original->Flags,
                         sizeof(*original) - EX_FIELD_OFFSET(EX_CREDENTIAL_ATTRIBUTE, Flags))) {
                *callerMemoryFault = TRUE;
                return ERROR_INVALID_PARAMETER;
            }
            copy->Flags = original->Flags;
            copy->ValueSize = original->ValueSize;
            if (original->ValueSize == 0) {
                copy->Value = NULL;
                continue;
            }
            copy->Value = cursor;
            if (!CanRead(original->Value, original->ValueSize)) {
                *callerMemoryFault = TRUE;
                return ERROR_INVALID_PARAMETER;
            }
            memcpy(cursor, original->Value, original->ValueSize);
            dataEnd = cursor + original->ValueSize;
            cursor = AlignUp(dataEnd);
            ZeroPadding(dataEnd, cursor);
        }
    }

    /* The strings, back to back, in XP's order. */
    status = CopyConvertedString(nt, conversion, source->TargetName, &block->TargetName, &cursor);
    if (status != NO_ERROR_) return status;
    status = CopyConvertedString(nt, conversion, source->Comment, &block->Comment, &cursor);
    if (status != NO_ERROR_) return status;
    status = CopyConvertedString(nt, conversion, source->TargetAlias, &block->TargetAlias, &cursor);
    if (status != NO_ERROR_) return status;
    status = CopyConvertedString(nt, conversion, source->UserName, &block->UserName, &cursor);
    if (status != NO_ERROR_) return status;
    for (index = 0; index < source->AttributeCount; index++) {
        status = CopyConvertedString(nt, conversion, source->Attributes[index].Keyword,
                                     &block->Attributes[index].Keyword, &cursor);
        if (status != NO_ERROR_) return status;
    }

    /* The block ends on an 8-byte boundary. */
    dataEnd = cursor;
    ZeroPadding(dataEnd, AlignUp(dataEnd));
    return NO_ERROR_;
}

/*----------------------------------------------------------------------------
 * CredpConvertCredential
 *
 *   StringConversion  EX_CREDP_WIDE_TO_ANSI / ANSI_TO_WIDE / WIDE_TO_WIDE
 *   SecretHandling    EX_CREDP_SECRET_ENCRYPT / DECRYPT / AS_IS
 *   Source            the CREDENTIAL to copy (an encrypted credential when
 *                     the secret is to be decrypted)
 *   Converted         receives the LocalAlloc'd copy; free with LocalFree
 *
 * Returns a Win32 error code (NO_ERROR on success).
 *--------------------------------------------------------------------------*/
DWORD WINAPI ExAdvapiCredpConvertCredential(ULONG StringConversion, ULONG SecretHandling,
                                            const EX_ENCRYPTED_CREDENTIAL *Source,
                                            EX_ENCRYPTED_CREDENTIAL **Converted)
{
    EX_NT_STRING_ROUTINES nt;
    EX_ENCRYPTED_CREDENTIAL *block;
    ULONGLONG requiredSize;
    BOOL callerMemoryFault;
    DWORD status;

    if (Source == NULL)
        return ERROR_INVALID_PARAMETER;
    if (!ResolveNtStringRoutines(StringConversion, &nt))
        return ERROR_PROC_NOT_FOUND_;

    /* *Converted is left untouched when the credential cannot be measured. */
    status = MeasureCredential(&nt, StringConversion, Source, &requiredSize);
    if (status != NO_ERROR_)
        return status;

    block = NULL;
    if (requiredSize <= EX_LARGEST_BLOCK)
        block = (EX_ENCRYPTED_CREDENTIAL *)LocalAlloc(LMEM_ZEROINIT_, (SIZE_T)requiredSize);

    /* XP stores the block -- or NULL -- through Converted inside its __try,
       so a pointer that cannot be written fails the call. */
    if (IsBadWritePtr(Converted, sizeof(*Converted))) {
        if (block != NULL)
            LocalFree(block);
        return ERROR_INVALID_PARAMETER;
    }
    *Converted = block;
    if (block == NULL)
        return ERROR_NOT_ENOUGH_MEMORY_;

    status = CopyCredentialIntoBlock(&nt, StringConversion, SecretHandling, Source, block,
                                     &callerMemoryFault);
    if (status != NO_ERROR_ && !callerMemoryFault) {
        LocalFree(block);
        *Converted = NULL;
    }
    return status;
}

/*============================================================================
 * SECTION 4 -- CredpConvertTargetInfo
 *==========================================================================*/

/*----------------------------------------------------------------------------
 * MeasureTargetInformation -- the size of the block CredpConvertTargetInfo
 * builds for source: the header, the seven names as converted and the
 * credential-type array. ERROR_INVALID_PARAMETER when a part of the target
 * information this pass reads cannot be read.
 *--------------------------------------------------------------------------*/
static DWORD MeasureTargetInformation(const EX_NT_STRING_ROUTINES *nt, ULONG conversion,
                                      const EX_TARGET_INFORMATION *source,
                                      ULONGLONG *requiredSize)
{
    ULONGLONG total = sizeof(EX_TARGET_INFORMATION);
    ULONG stringBytes, index;
    DWORD status;
    const void *names[EX_TARGET_INFORMATION_NAME_COUNT];

    /* This pass reads the seven name pointers and CredTypeCount (0x00..0x23). */
    if (!CanRead(source, EX_FIELD_OFFSET(EX_TARGET_INFORMATION, CredTypes)))
        return ERROR_INVALID_PARAMETER;

    names[0] = source->TargetName;
    names[1] = source->NetbiosServerName;
    names[2] = source->DnsServerName;
    names[3] = source->NetbiosDomainName;
    names[4] = source->DnsDomainName;
    names[5] = source->DnsTreeName;
    names[6] = source->PackageName;
    for (index = 0; index < EX_TARGET_INFORMATION_NAME_COUNT; index++) {
        status = MeasureConvertedString(nt, conversion, names[index], &stringBytes);
        if (status != NO_ERROR_)
            return status;
        total += stringBytes;
    }

    total += (ULONGLONG)source->CredTypeCount * sizeof(DWORD);
    *requiredSize = total;
    return NO_ERROR_;
}

/*----------------------------------------------------------------------------
 * CopyTargetInformationIntoBlock -- build the converted target information in
 * block, which MeasureTargetInformation sized and LocalAlloc zeroed. Any error
 * (ERROR_INVALID_PARAMETER for memory that cannot be read, as XP's handler
 * returns) makes the caller free the block.
 *--------------------------------------------------------------------------*/
static DWORD CopyTargetInformationIntoBlock(const EX_NT_STRING_ROUTINES *nt, ULONG conversion,
                                            const EX_TARGET_INFORMATION *source,
                                            EX_TARGET_INFORMATION *block)
{
    BYTE *cursor = (BYTE *)(block + 1);
    const void *names[EX_TARGET_INFORMATION_NAME_COUNT];
    PVOID *fields[EX_TARGET_INFORMATION_NAME_COUNT];
    ULONG index;
    DWORD status;

    block->Flags = source->Flags;
    block->CredTypeCount = source->CredTypeCount;
    if (source->CredTypeCount == 0) {
        block->CredTypes = NULL;
    } else {
        /* The measured size fit in 32 bits, so this product does too. */
        ULONG typeBytes = source->CredTypeCount * (ULONG)sizeof(DWORD);

        block->CredTypes = (DWORD *)cursor;
        if (!CanRead(&source->CredTypes, sizeof(source->CredTypes)) ||
            !CanRead(source->CredTypes, typeBytes))
            return ERROR_INVALID_PARAMETER;
        memcpy(cursor, source->CredTypes, typeBytes);
        cursor += typeBytes;
    }

    names[0] = source->TargetName;          fields[0] = &block->TargetName;
    names[1] = source->NetbiosServerName;   fields[1] = &block->NetbiosServerName;
    names[2] = source->DnsServerName;       fields[2] = &block->DnsServerName;
    names[3] = source->NetbiosDomainName;   fields[3] = &block->NetbiosDomainName;
    names[4] = source->DnsDomainName;       fields[4] = &block->DnsDomainName;
    names[5] = source->DnsTreeName;         fields[5] = &block->DnsTreeName;
    names[6] = source->PackageName;         fields[6] = &block->PackageName;
    for (index = 0; index < EX_TARGET_INFORMATION_NAME_COUNT; index++) {
        status = CopyConvertedString(nt, conversion, names[index], fields[index], &cursor);
        if (status != NO_ERROR_)
            return status;
    }
    return NO_ERROR_;
}

/*----------------------------------------------------------------------------
 * CredpConvertTargetInfo
 *
 *   StringConversion  EX_CREDP_WIDE_TO_ANSI / ANSI_TO_WIDE / WIDE_TO_WIDE
 *   Source            the CREDENTIAL_TARGET_INFORMATION to copy
 *   Converted         receives the LocalAlloc'd copy (NULL on failure); free
 *                     with LocalFree
 *   ConvertedSize     optional: receives the copy's size in bytes
 *
 * Returns a Win32 error code (NO_ERROR on success).
 *--------------------------------------------------------------------------*/
DWORD WINAPI ExAdvapiCredpConvertTargetInfo(ULONG StringConversion,
                                            const EX_TARGET_INFORMATION *Source,
                                            EX_TARGET_INFORMATION **Converted,
                                            ULONG *ConvertedSize)
{
    EX_NT_STRING_ROUTINES nt;
    ULONGLONG requiredSize;
    DWORD status;

    /* XP clears the result before anything else, outside its __try: a
       pointer that cannot be written faults in the caller, as it does here. */
    *Converted = NULL;
    if (Source == NULL)
        return ERROR_INVALID_PARAMETER;
    if (!ResolveNtStringRoutines(StringConversion, &nt))
        return ERROR_PROC_NOT_FOUND_;

    status = MeasureTargetInformation(&nt, StringConversion, Source, &requiredSize);
    if (status != NO_ERROR_)
        return status;

    if (requiredSize <= EX_LARGEST_BLOCK)
        *Converted = (EX_TARGET_INFORMATION *)LocalAlloc(LMEM_ZEROINIT_, (SIZE_T)requiredSize);
    if (*Converted == NULL)
        return ERROR_NOT_ENOUGH_MEMORY_;

    if (ConvertedSize != NULL) {
        if (IsBadWritePtr(ConvertedSize, sizeof(*ConvertedSize)))
            status = ERROR_INVALID_PARAMETER;
        else
            *ConvertedSize = (ULONG)requiredSize;
    }
    if (status == NO_ERROR_)
        status = CopyTargetInformationIntoBlock(&nt, StringConversion, Source, *Converted);

    /* Every failure here -- XP's exception handler included -- frees the copy. */
    if (status != NO_ERROR_) {
        LocalFree(*Converted);
        *Converted = NULL;
    }
    return status;
}
