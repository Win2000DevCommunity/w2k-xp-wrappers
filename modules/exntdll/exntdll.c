/*===========================================================================
  exntdll.c -- ExNtdll.dll, the ntdll.dll extension module of ExWrapper.

  First batch: the ntdll additions that can be realised entirely in user mode
  on Windows 2000 (no new kernel service required):

    * RtlComputeCrc32        -- the standard reflected CRC-32 checksum.

  Windows XP's NtSuspendProcess / NtResumeProcess are in
  exntdll_suspendprocess.c. The ntdll functions that truly need a new kernel
  service are tracked separately in DEFERRED_LOWLEVEL.md.
===========================================================================*/
#include "excore.h"

#define STATUS_SUCCESS            ((NTSTATUS)0x00000000)
#define STATUS_INVALID_HANDLE     ((NTSTATUS)0xC0000008)
#define STATUS_UNSUCCESSFUL       ((NTSTATUS)0xC0000001)
#define STATUS_INVALID_PARAMETER  ((NTSTATUS)0xC000000D)
#define STATUS_NO_MEMORY          ((NTSTATUS)0xC0000017)
#define STATUS_BUFFER_TOO_SMALL   ((NTSTATUS)0xC0000023)
#define STATUS_NAME_TOO_LONG      ((NTSTATUS)0xC0000106)
#define STATUS_NOT_FOUND          ((NTSTATUS)0xC0000225)

/*---------------------------------------------------------------------------
  Additional primitives used by the batch below (all present on Windows 2000).
---------------------------------------------------------------------------*/
__declspec(dllimport) DWORD WINAPI GetLastError(void);
__declspec(dllimport) VOID  WINAPI SetLastError(DWORD dwErrCode);
__declspec(dllimport) DWORD WINAPI GetTickCount(void);
__declspec(dllimport) DWORD WINAPI GetCurrentProcessId(void);
__declspec(dllimport) PVOID WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID hHeap, DWORD dwFlags, SIZE_T dwBytes);
__declspec(dllimport) BOOL  WINAPI HeapFree(PVOID hHeap, DWORD dwFlags, PVOID lpMem);
__declspec(dllimport) LONG  WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE mod, LPCSTR name);
__declspec(dllimport) BOOL  WINAPI VirtualProtect(PVOID addr, SIZE_T size, DWORD newProtect, PDWORD oldProtect);
__declspec(dllimport) BOOL  WINAPI FlushInstructionCache(HANDLE proc, PVOID base, SIZE_T size);
__declspec(dllimport) INT   WINAPI LCMapStringW(DWORD locale, DWORD mapFlags, LPCWSTR src,
                               INT srcLen, LPWSTR dest, INT destLen);

/*---------------------------------------------------------------------------
  Native string/types shared by several routines below.

  BOOLEAN is the single-byte native boolean (distinct from the 4-byte BOOL).
  UNICODE_STRING is the counted wide string the Rtl string API operates on:
  Length and MaximumLength are byte counts, and Buffer need not be
  NUL-terminated.
---------------------------------------------------------------------------*/
typedef unsigned char BOOLEAN;

typedef struct _UNICODE_STRING {
    USHORT Length;          /* current length, in bytes, excluding any NUL */
    USHORT MaximumLength;   /* capacity of Buffer, in bytes                */
    PWSTR  Buffer;
} UNICODE_STRING, *PUNICODE_STRING;
typedef const UNICODE_STRING *PCUNICODE_STRING;

typedef USHORT *PUSHORT;

/* ntdll routines resolved on demand through ExCore (they ARE present on
   Windows 2000; only the newer wrappers around them are missing). */
typedef WCHAR (WINAPI *PFN_RtlUpcaseUnicodeChar)(WCHAR SourceCharacter);

/* Flags for RtlFindCharInUnicodeString. */
#define RTL_FIND_CHAR_COMPLEMENT_SET   0x00000001
#define RTL_FIND_CHAR_CASE_INSENSITIVE 0x00000002
#define RTL_FIND_CHAR_START_AT_END     0x00000004

/* Flags for RtlDuplicateUnicodeString. */
/* Flag bit values confirmed from the XP ntdll decompile and the W2K==XP
   comparative test: bit0 null-terminates the duplicate, bit1 allocates even for
   an empty source (and requires bit0). (An earlier copy had these two swapped.) */
#define RTL_DUPLICATE_NULL_TERMINATE   0x00000001
#define RTL_DUPLICATE_ALLOCATE_NULL    0x00000002

/* The longest counted string: its length is an even USHORT. */
#define LONGEST_STRING_BYTES           0xFFFE


/*===========================================================================
  RtlComputeCrc32 -- IEEE 802.3 (reflected, polynomial 0xEDB88320) CRC-32.

  The table is built once on first use. 'initialCrc' lets callers chain the
  checksum across several buffers (pass 0 to start).
===========================================================================*/
static ULONG g_crcTable[256];
static BOOL  g_crcTableReady = FALSE;

static void BuildCrcTable(void)
{
    ULONG n, c;
    int k;
    for (n = 0; n < 256; n++) {
        c = n;
        for (k = 0; k < 8; k++)
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        g_crcTable[n] = c;
    }
    g_crcTableReady = TRUE;
}

ULONG WINAPI ExNtdllRtlComputeCrc32(ULONG initialCrc, const void *buffer, INT length)
{
    const BYTE *data = (const BYTE *)buffer;
    ULONG crc;
    INT i;

    if (!g_crcTableReady)
        BuildCrcTable();
    if (buffer == NULL || length <= 0)
        return initialCrc;

    crc = initialCrc ^ 0xFFFFFFFFu;
    for (i = 0; i < length; i++)
        crc = g_crcTable[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}


/* The IPv4 / IPv6 text routines (RtlIpv4StringToAddress & co.) are Windows
   XP's own, in exntdll_iptext.c. */

/*===========================================================================
  UNICODE_STRING helpers.
===========================================================================*/

/* RtlInitUnicodeStringEx -- Windows XP's (ntdll 5.1.2600.5512, 0x7C90FE75),
   exported by the augmented ntdll: RtlInitUnicodeString's counted string over
   the caller's characters, but a string too long for a UNICODE_STRING is
   refused instead of cut short.
     source NULL      -> Length 0, MaximumLength 0, Buffer NULL; success;
     over 0x7FFE characters (the string and its NUL past 0xFFFE bytes)
                      -> STATUS_NAME_TOO_LONG, the target untouched;
     otherwise        -> Length = 2 * characters, MaximumLength = Length + 2,
                         Buffer = source; success.
   XP checks no target: a NULL one faults in the caller's thread, here as
   there. Windows XP's httpapi.dll (the HTTP Server API) imports it. */
NTSTATUS WINAPI ExNtdllRtlInitUnicodeStringEx(PUNICODE_STRING target, PCWSTR source)
{
    SIZE_T characters = 0;

    if (source == NULL) {
        target->Length = 0;
        target->MaximumLength = 0;
        target->Buffer = NULL;
        return STATUS_SUCCESS;
    }
    while (source[characters] != 0) characters++;
    if (characters > 0x7FFE) return STATUS_NAME_TOO_LONG;
    target->Length        = (USHORT)(characters * sizeof(WCHAR));
    target->MaximumLength = (USHORT)(characters * sizeof(WCHAR) + sizeof(WCHAR));
    target->Buffer        = (PWSTR)source;
    return STATUS_SUCCESS;
}

/* RtlValidateUnicodeString: confirm a UNICODE_STRING is self-consistent. */
NTSTATUS WINAPI ExNtdllRtlValidateUnicodeString(ULONG Flags, PCUNICODE_STRING String)
{
    if (Flags != 0) return STATUS_INVALID_PARAMETER;
    if (String == NULL) return STATUS_SUCCESS;          /* NULL is valid */
    if ((String->Length % sizeof(WCHAR)) != 0 ||
        (String->MaximumLength % sizeof(WCHAR)) != 0 ||
        String->Length > String->MaximumLength ||
        ((String->Length != 0 || String->MaximumLength != 0) && String->Buffer == NULL))
        return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

/* RtlFindCharInUnicodeString: locate, in Source, the first (or last) character
   that is in -- or, with the complement flag, not in -- the Match set.
   *Position receives the byte offset of the match, or 0 with STATUS_NOT_FOUND. */
NTSTATUS WINAPI ExNtdllRtlFindCharInUnicodeString(ULONG Flags, PCUNICODE_STRING Source,
                                                  PCUNICODE_STRING Match, PUSHORT Position)
{
    PFN_RtlUpcaseUnicodeChar upcase = NULL;
    BOOLEAN complement      = (Flags & RTL_FIND_CHAR_COMPLEMENT_SET)   ? 1 : 0;
    BOOLEAN caseInsensitive = (Flags & RTL_FIND_CHAR_CASE_INSENSITIVE) ? 1 : 0;
    BOOLEAN fromEnd         = (Flags & RTL_FIND_CHAR_START_AT_END)     ? 1 : 0;
    INT sourceCount, matchCount, i, j, start, step;

    if (Position == NULL) return STATUS_INVALID_PARAMETER;
    *Position = 0;
    if ((Flags & ~(RTL_FIND_CHAR_COMPLEMENT_SET | RTL_FIND_CHAR_CASE_INSENSITIVE |
                   RTL_FIND_CHAR_START_AT_END)) != 0)
        return STATUS_INVALID_PARAMETER;
    if (Source == NULL || Match == NULL) return STATUS_INVALID_PARAMETER;

    if (caseInsensitive)
        upcase = (PFN_RtlUpcaseUnicodeChar)ExCoreGetNtRoutine("RtlUpcaseUnicodeChar");

    sourceCount = Source->Length / sizeof(WCHAR);
    matchCount  = Match->Length  / sizeof(WCHAR);

    if (fromEnd) { start = sourceCount - 1; step = -1; }
    else         { start = 0;               step = +1; }

    for (i = start; i >= 0 && i < sourceCount; i += step) {
        WCHAR c = Source->Buffer[i];
        BOOLEAN inSet = 0;
        if (caseInsensitive && upcase) c = upcase(c);
        for (j = 0; j < matchCount; j++) {
            WCHAR m = Match->Buffer[j];
            if (caseInsensitive && upcase) m = upcase(m);
            if (c == m) { inSet = 1; break; }
        }
        if (inSet != complement) {
            /* The native contract reports the offset of the character that
               FOLLOWS the match when scanning forward, and the offset of the
               match itself when scanning from the end. */
            if (fromEnd) *Position = (USHORT)(i * sizeof(WCHAR));
            else         *Position = (USHORT)((i + 1) * sizeof(WCHAR));
            return STATUS_SUCCESS;
        }
    }
    return STATUS_NOT_FOUND;
}

/* RtlDuplicateUnicodeString: a copy of a string in the process heap (freed
   later by RtlFreeUnicodeString, which uses the same heap). As Windows XP's:
   no source is an empty one; an empty copy has no buffer, unless
   ALLOCATE_NULL asks for the NUL alone, which needs NULL_TERMINATE, too; a
   string that leaves no room for its NUL is STATUS_NAME_TOO_LONG. */
NTSTATUS WINAPI ExNtdllRtlDuplicateUnicodeString(ULONG Flags, PCUNICODE_STRING Source,
                                                 PUNICODE_STRING Dest)
{
    BOOLEAN nullTerminate = (Flags & RTL_DUPLICATE_NULL_TERMINATE) ? 1 : 0;
    BOOLEAN allocateNull = (Flags & RTL_DUPLICATE_ALLOCATE_NULL) ? 1 : 0;
    USHORT  bytes, capacity;
    PWSTR   copy = NULL;
    NTSTATUS status;

    if ((Flags & ~(RTL_DUPLICATE_ALLOCATE_NULL | RTL_DUPLICATE_NULL_TERMINATE)) != 0 || Dest == NULL ||
        (allocateNull && !nullTerminate))
        return STATUS_INVALID_PARAMETER;
    status = ExNtdllRtlValidateUnicodeString(0, Source);
    if (status < 0) return status;

    bytes = Source != NULL ? Source->Length : 0;
    if (nullTerminate && bytes == LONGEST_STRING_BYTES) return STATUS_NAME_TOO_LONG;
    capacity = (USHORT)(bytes + (nullTerminate ? sizeof(WCHAR) : 0));
    if (bytes == 0 && !allocateNull) capacity = 0;
    if (capacity != 0) {
        USHORT index;
        copy = (PWSTR)HeapAlloc(GetProcessHeap(), 0, capacity);
        if (copy == NULL) return STATUS_NO_MEMORY;
        for (index = 0; index < bytes; index++) ((BYTE *)copy)[index] = ((const BYTE *)Source->Buffer)[index];
        if (nullTerminate) copy[bytes / sizeof(WCHAR)] = 0;
    }
    Dest->Buffer        = copy;
    Dest->Length        = bytes;
    Dest->MaximumLength = capacity;
    return STATUS_SUCCESS;
}

/* RtlHashUnicodeString is Windows XP's, in exntdll_rtlshared.c -- one code
   for ntdll and the kernel (ExNtos.sys). */

/* RtlGetLengthWithoutTrailingPathSeperators: character length of Path with any
   trailing backslashes removed. */
NTSTATUS WINAPI ExNtdllRtlGetLengthWithoutTrailingPathSeperators(ULONG Flags,
                                                                 PCUNICODE_STRING Path,
                                                                 PULONG Length)
{
    INT count;
    if (Length == NULL) return STATUS_INVALID_PARAMETER;
    *Length = 0;
    if (Flags != 0 || Path == NULL) return STATUS_INVALID_PARAMETER;
    count = Path->Length / sizeof(WCHAR);
    while (count > 0 && Path->Buffer[count - 1] == L'\\')
        count--;
    *Length = (ULONG)count;
    return STATUS_SUCCESS;
}

/*===========================================================================
  Status / error / environment helpers.
===========================================================================*/

/* The counted-string Rtl last-error accessors are thin, documented aliases of
   the Win32 GetLastError/SetLastError (which read and write the same TEB
   field), so they delegate directly. */
ULONG WINAPI ExNtdllRtlGetLastWin32Error(void)            { return GetLastError(); }
VOID  WINAPI ExNtdllRtlSetLastWin32Error(ULONG e)         { SetLastError(e); }
VOID  WINAPI ExNtdllRtlRestoreLastWin32Error(ULONG e)     { SetLastError(e); }

/* RtlSetLastWin32ErrorAndNtStatusFromNtStatus: set the Win32 last-error to the
   translation of 'Status'. (ExCore performs the mapping and the SetLastError.)
   Returns the Win32 error, matching the native return. */
ULONG WINAPI ExNtdllRtlSetLastWin32ErrorAndNtStatusFromNtStatus(NTSTATUS Status)
{
    return ExCoreSetLastErrorFromNtStatus(Status);
}

/* RtlGetCurrentPeb: the Process Environment Block is reachable at fs:[0x30] on
   32-bit Windows; this returns it without any system call. */
PVOID WINAPI ExNtdllRtlGetCurrentPeb(void)
{
    PVOID peb;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    return peb;
}

/*===========================================================================
  RtlGetNtVersionNumbers -- the version of the running system itself.

  WINDOWS XP (ntdll 5.1.2600.5512, 0x7C92130F): three stores of constants
  that ntdll was built with -- NtMajorVersion (5) and NtMinorVersion (1) in
  its data section, and the build 0xF0000A28 (2600, with 0xF in the top
  nibble for a free build; a checked build has 0xC). Each output is written
  only when its pointer is not NULL. Nothing a program or a compatibility
  setting changes reaches these numbers: that is what callers use the
  function for (Cygwin and MSYS2 -- Git for Windows' msys-2.0.dll -- read the
  real version with it, whatever GetVersionEx says).

  ON WINDOWS 2000 the same numbers come from the running system:
    * major and minor from KUSER_SHARED_DATA, which the kernel fills for every
      process (NtMajorVersion at 0x7FFE026C, NtMinorVersion at 0x7FFE0270) --
      unlike the PEB, where ExCompat and ExSpoof write the version a program
      was GIVEN (see modules/exversion/exversion_answer.c);
    * the build from the version resource of the ntdll.dll this process runs
      (its file version's third part, 2195 on every Windows 2000), and the
      free/checked nibble from that resource's VS_FF_DEBUG flag -- the very
      build constants XP's ntdll returns of itself.
  Read once and kept (the values cannot change while the system runs).
===========================================================================*/
__declspec(dllimport) HANDLE WINAPI FindResourceW(HMODULE module, LPCWSTR name, LPCWSTR type);
__declspec(dllimport) HANDLE WINAPI LoadResource(HMODULE module, HANDLE resourceInfo);
__declspec(dllimport) PVOID  WINAPI LockResource(HANDLE resourceData);
__declspec(dllimport) DWORD  WINAPI SizeofResource(HMODULE module, HANDLE resourceInfo);

#define EXN_SHARED_NT_MAJOR_VERSION  ((const volatile ULONG *)0x7FFE026Cu)
#define EXN_SHARED_NT_MINOR_VERSION  ((const volatile ULONG *)0x7FFE0270u)
#define EXN_PEB_OS_BUILD_NUMBER      0x0ACu            /* USHORT, Windows 2000 and XP */
#define EXN_RT_VERSION               16u
#define EXN_VS_VERSION_INFO          1u
#define EXN_VS_FIXEDFILEINFO_SIGNATURE 0xFEEF04BDu
#define EXN_VS_FF_DEBUG              0x00000001u
#define EXN_BUILD_FREE               0xF0000000u       /* top nibble of a free build   */
#define EXN_BUILD_CHECKED            0xC0000000u       /* top nibble of a checked build */

typedef struct {
    DWORD Signature, StructureVersion;
    DWORD FileVersionMS, FileVersionLS, ProductVersionMS, ProductVersionLS;
    DWORD FileFlagsMask, FileFlags, FileOS, FileType, FileSubtype, FileDateMS, FileDateLS;
} EXN_VS_FIXEDFILEINFO;

static volatile ULONG g_systemBuildNumber;        /* 0 until first read */

/* The build of the ntdll.dll mapped in this process, with the free/checked
   nibble, from its VS_VERSIONINFO: WORD length, WORD value length, WORD type,
   L"VS_VERSION_INFO" with its terminator (32 bytes), padding to a 4-byte
   boundary (offset 40), then the VS_FIXEDFILEINFO. 0 when unreadable. */
static ULONG ReadNtdllBuildNumber(void)
{
    static const WCHAR kKey[] = L"VS_VERSION_INFO";
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    HANDLE  info, data;
    const BYTE *block;
    const EXN_VS_FIXEDFILEINFO *fixed;
    DWORD   size;
    ULONG   i;

    if (ntdll == NULL) return 0;
    info = FindResourceW(ntdll, (LPCWSTR)(ULONG_PTR)EXN_VS_VERSION_INFO, (LPCWSTR)(ULONG_PTR)EXN_RT_VERSION);
    if (info == NULL) return 0;
    size = SizeofResource(ntdll, info);
    data = LoadResource(ntdll, info);
    block = data != NULL ? (const BYTE *)LockResource(data) : NULL;
    if (block == NULL || size < 40 + sizeof(EXN_VS_FIXEDFILEINFO)) return 0;
    if (*(const USHORT *)(block + 2) < sizeof(EXN_VS_FIXEDFILEINFO)) return 0;
    for (i = 0; i < sizeof(kKey) / sizeof(kKey[0]); i++)
        if (((const WCHAR *)(block + 6))[i] != kKey[i]) return 0;
    fixed = (const EXN_VS_FIXEDFILEINFO *)(block + 40);
    if (fixed->Signature != EXN_VS_FIXEDFILEINFO_SIGNATURE) return 0;
    return (fixed->FileVersionLS >> 16) |
           ((fixed->FileFlags & fixed->FileFlagsMask & EXN_VS_FF_DEBUG) ? EXN_BUILD_CHECKED : EXN_BUILD_FREE);
}

VOID WINAPI ExNtdllRtlGetNtVersionNumbers(PULONG Major, PULONG Minor, PULONG Build)
{
    if (Major) *Major = *EXN_SHARED_NT_MAJOR_VERSION;
    if (Minor) *Minor = *EXN_SHARED_NT_MINOR_VERSION;
    if (Build) {
        ULONG build = g_systemBuildNumber;
        if (build == 0) {
            build = ReadNtdllBuildNumber();
            /* Last resort, never seen: the kernel's build as it filled the
               PEB (right unless this program was given another version). */
            if (build == 0)
                build = (ULONG)*(const USHORT *)((const BYTE *)ExNtdllRtlGetCurrentPeb() + EXN_PEB_OS_BUILD_NUMBER) |
                        EXN_BUILD_FREE;
            else
                g_systemBuildNumber = build;
        }
        *Build = build;
    }
}

/*===========================================================================
  Pointer obfuscation (RtlEncodePointer / RtlDecodePointer and the System
  variants).

  A pointer is XORed with a cookie and rotated right by the cookie's low five
  bits; decoding is the exact inverse -- Windows Vista SP2's ntdll
  (RtlEncodeSystemPointer 77EF8B18, RtlDecodeSystemPointer 77F09BA6).

  The plain forms use a cookie of this process, generated once: a value they
  encode is only ever decoded in the same process. kernel32's EncodePointer /
  DecodePointer are these very functions, as on Windows XP (whose kernel32
  forwards them to ntdll): ExKernel's exports forward to ntdll's names, which
  the augmented ntdll forwards here -- one cookie whichever name a program
  calls.

  The cookies are made the first time either is needed -- at the latest when
  ExNtdll loads into the process (DllEntry), earlier when some module's
  initialisation encodes a pointer before ExNtdll's own has run -- and never
  change afterwards (ExNtdllEnsurePointerCookies, a compare-and-swap from 0:
  the first value made is the one every thread keeps).

  The System forms use the machine's cookie, KUSER_SHARED_DATA.Cookie
  (0x7FFE0330): the same in every process, so a value encoded in one process
  decodes in another -- what Windows Vista's GetApplicationRecoveryCallback
  does with another process's recovery callback. Windows 2000's kernel has no
  such word; ExNtos.sys sets it at system start as Windows XP SP2's and Vista's
  kernels do (modules/exntos/exntos_cookie.c), and it never changes before the
  next restart. ExNtdll takes it once, when it loads into the process, so that
  every value the process encodes and decodes uses one cookie for its whole
  life. Where the word is still zero -- ExNtos.sys not running, or a process
  started before the driver was first started without a restart -- the System
  forms fall back to a second cookie of this process (values then round-trip
  within the process only).
===========================================================================*/
#define EXN_SHARED_DATA_COOKIE  ((const volatile ULONG *)0x7FFE0330)   /* KUSER_SHARED_DATA.Cookie */

static ULONG volatile g_pointerCookie;   /* 0 until made; never 0 afterwards */
static ULONG volatile g_systemCookie;

__declspec(dllimport) LONG WINAPI InterlockedCompareExchange(LONG volatile *destination, LONG exchange,
                                                             LONG comparand);

/* Make the two cookies once (see above): the process's own from values that
   differ between processes, the machine's from SharedUserData->Cookie when
   ExNtos.sys has set it, else a second one of this process. */
static void ExNtdllEnsurePointerCookies(void)
{
    if (g_pointerCookie == 0) {
        ULONG seed = GetTickCount();
        seed ^= GetCurrentProcessId() * 0x9E3779B1u;          /* golden-ratio mix */
        seed ^= (ULONG)(ULONG_PTR)&g_pointerCookie;
        if (seed == 0) seed = 0xA5A5A5A5u;
        InterlockedCompareExchange((LONG volatile *)&g_pointerCookie, (LONG)seed, 0);
    }
    if (g_systemCookie == 0) {
        ULONG machine = *EXN_SHARED_DATA_COOKIE;
        if (machine == 0)
            machine = g_pointerCookie * 0x85EBCA6Bu + 0xC2B2AE35u;
        if (machine == 0) machine = 0x5A5A5A5Au;
        InterlockedCompareExchange((LONG volatile *)&g_systemCookie, (LONG)machine, 0);
    }
}

static PVOID EncodeWithCookie(PVOID p, ULONG cookie)
{
    ULONG v = (ULONG)(ULONG_PTR)p ^ cookie;
    unsigned r = cookie & 0x1F;
    if (r) v = (v >> r) | (v << (32 - r));
    return (PVOID)(ULONG_PTR)v;
}
static PVOID DecodeWithCookie(PVOID p, ULONG cookie)
{
    ULONG v = (ULONG)(ULONG_PTR)p;
    unsigned r = cookie & 0x1F;
    if (r) v = (v << r) | (v >> (32 - r));
    return (PVOID)(ULONG_PTR)(v ^ cookie);
}

PVOID WINAPI ExNtdllRtlEncodePointer(PVOID Ptr)
{
    ExNtdllEnsurePointerCookies();
    return EncodeWithCookie(Ptr, g_pointerCookie);
}
PVOID WINAPI ExNtdllRtlDecodePointer(PVOID Ptr)
{
    ExNtdllEnsurePointerCookies();
    return DecodeWithCookie(Ptr, g_pointerCookie);
}
PVOID WINAPI ExNtdllRtlEncodeSystemPointer(PVOID Ptr)
{
    ExNtdllEnsurePointerCookies();
    return EncodeWithCookie(Ptr, g_systemCookie);
}
PVOID WINAPI ExNtdllRtlDecodeSystemPointer(PVOID Ptr)
{
    ExNtdllEnsurePointerCookies();
    return DecodeWithCookie(Ptr, g_systemCookie);
}

/*===========================================================================
  C runtime helpers that ntdll also exports (__cdecl, matching the CRT).
===========================================================================*/

/*
 * One base-'radix' extraction step from a 64-bit value held as (hi:lo) 32-bit
 * halves. The quotient is written back to *hi and *lo and the remainder digit
 * (0..radix-1) is returned. Everything is done in 32-bit arithmetic so the
 * compiler never emits a 64-bit long-division support routine (__aulldiv et
 * al.), which this freestanding build does not link.
 *
 * Correctness: for value = hi*2^32 + lo and hi = qhi*radix + remHi,
 *   value/radix = qhi*2^32 + (remHi*2^32 + lo)/radix,
 * and the 48-bit term is divided in two 16-bit pieces that each stay well
 * within 32 bits because remHi and the running remainder are always < radix
 * (<= 36).
 */
static unsigned DivStepU64(unsigned long *hi, unsigned long *lo, unsigned radix)
{
    unsigned long h = *hi, l = *lo;
    unsigned long qhi  = h / radix;
    unsigned long remHi = h % radix;
    unsigned long t1 = (remHi << 16) | (l >> 16);
    unsigned long q1 = t1 / radix, r1 = t1 % radix;
    unsigned long t2 = (r1 << 16) | (l & 0xFFFFu);
    unsigned long q2 = t2 / radix, r2 = t2 % radix;
    *hi = qhi;
    *lo = (q1 << 16) | q2;
    return (unsigned)r2;
}

/* _ui64tow: convert an unsigned 64-bit value to a wide string in 'radix'
   (2..36). The caller supplies the buffer; the value is returned. */
PWSTR __cdecl ExNtdll_ui64tow(ULONGLONG value, PWSTR str, int radix)
{
    /* Split into 32-bit halves through a union to avoid any 64-bit shift. */
    union { ULONGLONG q; struct { unsigned long lo, hi; } d; } split;
    unsigned long hi, lo;
    WCHAR temp[65];
    INT pos = 0;
    PWSTR out = str;

    if (str == NULL || radix < 2 || radix > 36) return str;
    split.q = value;
    hi = split.d.hi;
    lo = split.d.lo;

    do {
        unsigned digit = DivStepU64(&hi, &lo, (unsigned)radix);
        temp[pos++] = (WCHAR)(digit < 10 ? (L'0' + digit) : (L'a' + digit - 10));
    } while (hi != 0 || lo != 0);

    while (pos > 0) *out++ = temp[--pos];
    *out = 0;
    return str;
}

/* _lfind: linear search of an unsorted array. Returns a pointer to the first
   element that compares equal to 'key', or NULL. The element count is not
   modified (that is _lsearch's behaviour). */
void * __cdecl ExNtdll_lfind(const void *key, const void *base, unsigned int *num,
                             unsigned int width, int (__cdecl *compare)(const void *, const void *))
{
    unsigned int i;
    const BYTE *p = (const BYTE *)base;
    if (key == NULL || base == NULL || num == NULL || width == 0 || compare == NULL)
        return NULL;
    for (i = 0; i < *num; i++, p += width)
        if (compare(key, p) == 0)
            return (void *)p;
    return NULL;
}

/*===========================================================================
  bsearch -- Windows XP's ntdll bsearch (0x7C9151D3), the Microsoft C
  runtime's algorithm, which programs linked against ntdll import by name
  (the MinGW-w64 programs of Git for Windows 2.10, the last release for XP:
  git.exe, git-daemon.exe, git-credential-store.exe, ...).

  It is not a textbook binary search, and the difference shows: the element
  probed first is the middle one for an odd count but the one BEFORE the
  middle for an even count, and the count of the half kept follows the same
  rule -- so with equal keys in the array, XP returns a particular one of
  them, and a comparison function is called with a particular sequence of
  elements. Both are kept here, step for step:

      lo = base, hi = base + (num - 1) * width
      while lo <= hi:
          half = num / 2
          if half != 0:
              mid = lo + (num odd ? half : half - 1) * width
              r = compare(key, mid)
              r == 0: return mid
              r <  0: hi = mid - width;  num = (num odd ? half : half - 1)
              r >  0: lo = mid + width;  num = half
          else if num != 0: return compare(key, lo) == 0 ? lo : NULL
          else: stop
      return NULL

  No argument is checked (XP checks none): a NULL key reaches the comparison
  function, which may well accept it. With num == 0, hi lies below lo and
  nothing is compared. The pointers are handled as unsigned addresses, as
  XP's code compares them (unsigned), so that the wrap-around of (num - 1)
  for num == 0 behaves the same and no compiler assumption about pointer
  overflow can change it.
===========================================================================*/
void * __cdecl ExNtdllbsearch(const void *key, const void *base, SIZE_T num,
                              SIZE_T width, int (__cdecl *compare)(const void *, const void *))
{
    ULONG_PTR low  = (ULONG_PTR)base;
    ULONG_PTR high = (ULONG_PTR)base + (num - 1) * width;

    while (low <= high) {
        SIZE_T half = num / 2;
        if (half != 0) {
            BOOL      odd   = (num & 1) != 0;
            ULONG_PTR probe = low + (odd ? half : half - 1) * width;
            int       order = compare(key, (const void *)probe);
            if (order == 0)
                return (void *)probe;
            if (order < 0) {
                high = probe - width;
                num  = odd ? half : half - 1;
            } else {
                low = probe + width;
                num = half;
            }
        } else if (num != 0) {
            return compare(key, (const void *)low) == 0 ? (void *)low : NULL;
        } else {
            break;
        }
    }
    return NULL;
}

/*===========================================================================
  Interlocked SList -- Windows XP's lock-free LIFO stack (ntdll 7C902A6C..
  7C902AFE and its Rtl* wrappers, 7C933C41 on), the routines kernel32's
  Interlocked*SList names forward to on Windows XP (ExKernel's call these).

  SLIST_HEADER is eight bytes: the first entry (Next, at 0), the depth (a
  WORD at 4) and a sequence number (a WORD at 6). Every change replaces all
  eight bytes at once with `lock cmpxchg8b`, so no lock is ever held and two
  threads that touch a list -- through ntdll's names or kernel32's, from any
  module -- see one consistent list, as on XP:

    push       entry->Next = Next; Next = entry, depth + 1, sequence + 1
               (the sequence makes a pop that read a stale Next fail its
               exchange: no ABA);
    push list  last->Next = Next; Next = first, depth + count, sequence + 1;
    pop        Next = Next->Next, depth - 1 (the sequence is kept);
    flush      Next = NULL, depth 0 (the sequence is kept).

  The one read a lock-free pop makes outside the exchange -- the first
  entry's own Next -- can fault when another thread popped that entry and
  freed its memory in between. Windows XP's kernel recognises the faulting
  instruction (ExpInterlockedPopEntrySListFault) and restarts the pop at its
  resume point. Windows 2000's kernel knows nothing of it, so the pop runs
  under an exception registration whose handler does exactly that: an access
  violation at the read sends the thread back to reload the header and try
  again; every other exception passes on.

  As on XP nothing is checked: a NULL header faults in the caller's thread.
===========================================================================*/

/* The pop's two addresses the fault handler knows (inside the routine below). */
extern char ExNtdllpPopEntrySListResume[];
extern char ExNtdllpPopEntrySListFault[];

/* RtlpInterlockedPopEntrySList (7C902A8C), fastcall: ECX = the header. */
__attribute__((naked)) static PSLIST_ENTRY __fastcall ExNtdllpInterlockedPopEntrySList(PSLIST_HEADER listHead)
{
    __asm__ volatile (
        "pushl %ebx\n\t"
        "pushl %ebp\n\t"
        "movl %ecx, %ebp\n"
        ".globl _ExNtdllpPopEntrySListResume\n"
        "_ExNtdllpPopEntrySListResume:\n\t"
        "movl 4(%ebp), %edx\n\t"            /* depth and sequence            */
        "movl (%ebp), %eax\n"               /* the first entry               */
        "1:\n\t"
        "orl %eax, %eax\n\t"
        "je 2f\n\t"                         /* empty: NULL                   */
        "leal -1(%edx), %ecx\n"             /* depth - 1, sequence kept      */
        ".globl _ExNtdllpPopEntrySListFault\n"
        "_ExNtdllpPopEntrySListFault:\n\t"
        "movl (%eax), %ebx\n\t"             /* its Next: may fault           */
        "lock cmpxchg8b (%ebp)\n\t"
        "jne 1b\n"                          /* changed meanwhile: again      */
        "2:\n\t"
        "popl %ebp\n\t"
        "popl %ebx\n\t"
        "ret\n");
}

/* RtlpInterlockedPushEntrySList (7C902AB0), fastcall: ECX = the header,
   EDX = the entry; returns the previous first entry. */
__attribute__((naked)) static PSLIST_ENTRY __fastcall ExNtdllpInterlockedPushEntrySList(PSLIST_HEADER listHead,
                                                                                         PSLIST_ENTRY listEntry)
{
    __asm__ volatile (
        "pushl %ebx\n\t"
        "pushl %ebp\n\t"
        "movl %ecx, %ebp\n\t"
        "movl %edx, %ebx\n\t"
        "movl 4(%ebp), %edx\n\t"
        "movl (%ebp), %eax\n"
        "1:\n\t"
        "movl %eax, (%ebx)\n\t"             /* entry->Next = the first entry */
        "leal 0x10001(%edx), %ecx\n\t"      /* depth + 1, sequence + 1       */
        "lock cmpxchg8b (%ebp)\n\t"
        "jne 1b\n\t"
        "popl %ebp\n\t"
        "popl %ebx\n\t"
        "ret\n");
}

/* RtlInterlockedPushListSList (7C902AD0, InterlockedPushListSList): Windows XP
   exports this fastcall routine itself under the Rtl name -- ECX = the header,
   EDX = the chain's first entry, then on the stack its last entry and their
   count; it returns the previous first entry and pops its two stack
   arguments. */
__attribute__((naked)) void ExNtdllRtlInterlockedPushListSList(void)
{
    __asm__ volatile (
        "pushl %ebx\n\t"
        "pushl %ebp\n\t"
        "movl %ecx, %ebp\n\t"
        "movl %edx, %ebx\n\t"
        "movl 4(%ebp), %edx\n\t"
        "movl (%ebp), %eax\n"
        "1:\n\t"
        "movl 0xc(%esp), %ecx\n\t"          /* the last entry                */
        "movl %eax, (%ecx)\n\t"             /* last->Next = the first entry  */
        "leal 0x10000(%edx), %ecx\n\t"      /* sequence + 1 ...              */
        "addl 0x10(%esp), %ecx\n\t"         /* ... depth + count             */
        "lock cmpxchg8b (%ebp)\n\t"
        "jne 1b\n\t"
        "popl %ebp\n\t"
        "popl %ebx\n\t"
        "ret $8\n");
}

/* RtlpInterlockedFlushSList (7C902A6C), fastcall: ECX = the header. */
__attribute__((naked)) static PSLIST_ENTRY __fastcall ExNtdllpInterlockedFlushSList(PSLIST_HEADER listHead)
{
    __asm__ volatile (
        "pushl %ebx\n\t"
        "pushl %ebp\n\t"
        "xorl %ebx, %ebx\n\t"               /* new first entry: NULL         */
        "movl %ecx, %ebp\n\t"
        "movl 4(%ebp), %edx\n\t"
        "movl (%ebp), %eax\n"
        "1:\n\t"
        "orl %eax, %eax\n\t"
        "je 2f\n\t"                         /* already empty                 */
        "movl %edx, %ecx\n\t"
        "movw %bx, %cx\n\t"                 /* depth 0, sequence kept        */
        "lock cmpxchg8b (%ebp)\n\t"
        "jne 1b\n"
        "2:\n\t"
        "popl %ebp\n\t"
        "popl %ebx\n\t"
        "ret\n");
}

/* The exception registration the pop runs under (an x86 SEH record on the
   stack, linked at fs:[0]) and its handler: an access violation at the pop's
   read of the first entry's Next restarts the pop (what XP's kernel does for
   ExpInterlockedPopEntrySListFault); everything else is passed on. */
typedef struct EXNTDLL_SLIST_REGISTRATION {
    struct EXNTDLL_SLIST_REGISTRATION *next;
    PVOID handler;
} EXNTDLL_SLIST_REGISTRATION;

#define SLIST_EXCEPTION_UNWINDING     0x6          /* EXCEPTION_UNWINDING | EXIT_UNWIND */
#define SLIST_STATUS_ACCESS_VIOLATION 0xC0000005UL
#define SLIST_CONTEXT_EIP_OFFSET      0xB8         /* CONTEXT.Eip, x86 */
#define SLIST_CONTINUE_EXECUTION      0
#define SLIST_CONTINUE_SEARCH         1

static int __cdecl ExNtdllSListPopFaultHandler(const DWORD *exceptionRecord, PVOID establisherFrame,
                                              BYTE *context, PVOID dispatcherContext)
{
    DWORD *instructionPointer = (DWORD *)(context + SLIST_CONTEXT_EIP_OFFSET);
    (void)establisherFrame; (void)dispatcherContext;
    if ((exceptionRecord[1] & SLIST_EXCEPTION_UNWINDING) != 0) return SLIST_CONTINUE_SEARCH;
    if (exceptionRecord[0] == SLIST_STATUS_ACCESS_VIOLATION &&
        *instructionPointer == (DWORD)(ULONG_PTR)ExNtdllpPopEntrySListFault) {
        *instructionPointer = (DWORD)(ULONG_PTR)ExNtdllpPopEntrySListResume;
        return SLIST_CONTINUE_EXECUTION;
    }
    return SLIST_CONTINUE_SEARCH;
}

/* RtlInitializeSListHead: an empty list, sequence 0. */
VOID WINAPI ExNtdllRtlInitializeSListHead(PSLIST_HEADER ListHead)
{
    ListHead->Alignment = 0;
}

/* RtlInterlockedPushEntrySList (7C933C41): the previous first entry. */
PSLIST_ENTRY WINAPI ExNtdllRtlInterlockedPushEntrySList(PSLIST_HEADER ListHead, PSLIST_ENTRY ListEntry)
{
    return ExNtdllpInterlockedPushEntrySList(ListHead, ListEntry);
}

/* RtlInterlockedPopEntrySList (7C933C83): the first entry, or NULL. */
PSLIST_ENTRY WINAPI ExNtdllRtlInterlockedPopEntrySList(PSLIST_HEADER ListHead)
{
    EXNTDLL_SLIST_REGISTRATION registration;
    PSLIST_ENTRY first;
    registration.handler = (PVOID)ExNtdllSListPopFaultHandler;
    __asm__ volatile ("movl %%fs:0, %0" : "=r"(registration.next));
    __asm__ volatile ("movl %0, %%fs:0" : : "r"(&registration) : "memory");
    first = ExNtdllpInterlockedPopEntrySList(ListHead);
    __asm__ volatile ("movl %0, %%fs:0" : : "r"(registration.next) : "memory");
    return first;
}

/* RtlInterlockedFlushSList: the former first entry; the list is empty. */
PSLIST_ENTRY WINAPI ExNtdllRtlInterlockedFlushSList(PSLIST_HEADER ListHead)
{
    return ExNtdllpInterlockedFlushSList(ListHead);
}

/* RtlFirstEntrySList (7C902AF8): the first entry, not removed. */
PSLIST_ENTRY WINAPI ExNtdllRtlFirstEntrySList(const SLIST_HEADER *ListHead)
{
    return ListHead->s.Next;
}

/* RtlQueryDepthSList (7C933CF0): the depth word. */
WORD WINAPI ExNtdllRtlQueryDepthSList(PSLIST_HEADER ListHead)
{
    return ListHead->s.Depth;
}

/*===========================================================================
  RtlDowncaseUnicodeChar -- lower-case a single wide character.

  The ASCII letters A-Z are folded directly, which is both exact and completely
  locale-independent (matching the native routine's invariant behaviour for the
  range that dominates real use). Characters outside ASCII are folded through
  the OS case table with LCMapStringW. (LOCALE_INVARIANT is deliberately NOT
  used: it was introduced in Windows XP and is absent on Windows 2000, where it
  makes LCMapStringW fail; LOCALE_SYSTEM_DEFAULT is present on every edition.)
===========================================================================*/
#define LOCALE_SYSTEM_DEFAULT_ID 0x0800
#define LCMAP_LOWERCASE_FLAG     0x00000100

WCHAR WINAPI ExNtdllRtlDowncaseUnicodeChar(WCHAR source)
{
    WCHAR result;
    if (source >= L'A' && source <= L'Z')
        return (WCHAR)(source + 32);          /* exact, locale-independent */
    if (source < 128)
        return source;                        /* other ASCII: unchanged */
    result = source;
    LCMapStringW(LOCALE_SYSTEM_DEFAULT_ID, LCMAP_LOWERCASE_FLAG, &source, 1, &result, 1);
    return result;
}

/*===========================================================================
  x87 math intrinsics (_CIcos / _CIsin / _CIsqrt / _CIlog).

  These use the compiler's internal calling convention: the single argument
  arrives on the x87 register stack in st(0) and the result is returned in
  st(0); there are no stack parameters. Each is therefore a tiny naked routine
  that issues the matching FPU instruction and returns. _CIlog computes the
  natural logarithm as ln(2) * log2(x) via fyl2x.
===========================================================================*/
__attribute__((naked)) void ExNtdll_CIcos(void)  { __asm__("fcos\n\tret"); }
__attribute__((naked)) void ExNtdll_CIsin(void)  { __asm__("fsin\n\tret"); }
__attribute__((naked)) void ExNtdll_CIsqrt(void) { __asm__("fsqrt\n\tret"); }
__attribute__((naked)) void ExNtdll_CIlog(void)  { __asm__("fldln2\n\tfxch %st(1)\n\tfyl2x\n\tret"); }

/*===========================================================================
  RtlCaptureContext -- snapshot the caller's CPU register state into a CONTEXT.

  This is a naked routine that writes the integer, segment and control
  registers at their fixed offsets in the x86 CONTEXT structure. Eip is set to
  the return address and Esp to the caller's stack pointer as it will be once
  this stdcall routine returns (its one argument popped), so the captured
  context describes the instruction right after the call. ContextFlags is set
  to CONTEXT_FULL (0x10007 = i386 | CONTROL | INTEGER | SEGMENTS).
===========================================================================*/
__attribute__((naked)) void WINAPI ExNtdllRtlCaptureContext(PVOID ContextRecord)
{
    __asm__ __volatile__(
        "pushl %eax\n\t"                 /* temp-save eax; [esp]=eax [esp+4]=ret [esp+8]=ctx */
        "movl 8(%esp), %eax\n\t"         /* eax = ContextRecord */
        "movl $0x10007, (%eax)\n\t"      /* ContextFlags = CONTEXT_FULL */
        "movl %edi, 0x9c(%eax)\n\t"
        "movl %esi, 0xa0(%eax)\n\t"
        "movl %ebx, 0xa4(%eax)\n\t"
        "movl %edx, 0xa8(%eax)\n\t"
        "movl %ecx, 0xac(%eax)\n\t"
        "movl %ebp, 0xb4(%eax)\n\t"
        "movw %cs, 0xbc(%eax)\n\t"
        "movw %ds, 0x98(%eax)\n\t"
        "movw %es, 0x94(%eax)\n\t"
        "movw %fs, 0x90(%eax)\n\t"
        "movw %gs, 0x8c(%eax)\n\t"
        "movw %ss, 0xc8(%eax)\n\t"
        "pushfl\n\t"
        "popl 0xc0(%eax)\n\t"            /* EFlags */
        "movl (%esp), %ecx\n\t"          /* original eax (saved above) */
        "movl %ecx, 0xb0(%eax)\n\t"      /* Eax */
        "movl 4(%esp), %ecx\n\t"         /* return address */
        "movl %ecx, 0xb8(%eax)\n\t"      /* Eip */
        "leal 12(%esp), %ecx\n\t"        /* caller Esp after ret $4 */
        "movl %ecx, 0xc4(%eax)\n\t"      /* Esp */
        "popl %eax\n\t"
        "ret $4\n\t"
    );
}

/*===========================================================================
  RtlCaptureStackBackTrace and RtlWalkFrameChain are Windows XP's, in
  exntdll_stacktrace.c.
===========================================================================*/

/*===========================================================================
  _vsnwprintf (the CRT's bounded wide formatted output) is in
  exntdll_crtprint.c -- one code for ntdll and the kernel (ExNtos.sys).
===========================================================================*/

/*===========================================================================
  RTL AVL generic tables (RtlInitializeGenericTableAvl and its family, and
  RtlEnumerateGenericTableLikeADirectory) are Windows XP's, in
  exntdll_avltable.c -- one code for ntdll and the kernel (ExNtos.sys).
===========================================================================*/

/*===========================================================================
  Vectored Exception Handling (VEH) -- RtlAddVectoredExceptionHandler and
  RtlRemoveVectoredExceptionHandler, new in Windows XP, plus the dispatch
  machinery that makes them actually fire on Windows 2000.

  How VEH works on XP: when a user-mode exception is raised the kernel hands
  control to ntdll!KiUserExceptionDispatcher, whose first act (on XP) is to run
  every registered vectored handler, in order, BEFORE the structured (SEH) frame
  chain is walked. A handler returning EXCEPTION_CONTINUE_EXECUTION resumes the
  faulting thread immediately; EXCEPTION_CONTINUE_SEARCH passes the exception on.

  Windows 2000's KiUserExceptionDispatcher has no such step -- it goes straight
  to RtlDispatchException (the SEH walk). To provide genuine VEH semantics
  (handlers running before SEH, process-wide), ExWrapper installs its own
  dispatcher in front of the Windows 2000 one:

    * The replacement reads the EXCEPTION_RECORD and CONTEXT the kernel placed on
      the stack (exactly where the real dispatcher expects them), runs the
      vectored-handler list, and then -- if no handler claimed the exception --
      reproduces the stock dispatcher's behaviour by calling Windows 2000's own
      RtlDispatchException and then NtContinue or NtRaiseException.
    * Windows 2000's RtlDispatchException is not exported, so its address is
      recovered at hook time by reading the first CALL instruction inside the
      (exported) KiUserExceptionDispatcher -- the stock dispatcher's one and only
      job is to call it, so the first E8 is always that call.
    * The hook is installed lazily, the first time a handler is registered, so a
      process that never uses VEH is never patched. Patching is a single 5-byte
      JMP over the dispatcher's entry, written after making the page writable.

  The handler list is an ordinary doubly-linked list guarded by a lightweight
  spin lock; First!=0 inserts at the head (runs earliest), First==0 at the tail.
===========================================================================*/

#define PAGE_EXECUTE_READWRITE_FLAG 0x40
#define EXCEPTION_CONTINUE_SEARCH_V     0
#define EXCEPTION_CONTINUE_EXECUTION_V (-1)

/* The two pointers a vectored handler receives (an EXCEPTION_POINTERS). */
typedef struct _VEH_EXCEPTION_POINTERS {
    PVOID ExceptionRecord;
    PVOID ContextRecord;
} VEH_EXCEPTION_POINTERS;

typedef LONG (WINAPI *PVECTORED_EXCEPTION_HANDLER)(VEH_EXCEPTION_POINTERS *ExceptionInfo);

/* One registered handler. The list head is a static sentinel node whose Flink
   and Blink point to itself when the list is empty. */
typedef struct _VEH_NODE {
    struct _VEH_NODE          *Flink;
    struct _VEH_NODE          *Blink;
    PVECTORED_EXCEPTION_HANDLER Handler;
} VEH_NODE;

static VEH_NODE g_vehHead = { &g_vehHead, &g_vehHead, NULL };
static LONG volatile g_vehLock = 0;
static int  g_vehHookInstalled = 0;

/* Recovered from the live Windows 2000 ntdll at hook time. */
typedef UCHAR    (WINAPI *PFN_RtlDispatchException)(PVOID ExceptionRecord, PVOID ContextRecord);
typedef NTSTATUS (WINAPI *PFN_NtContinue)(PVOID ContextRecord, int TestAlert);
typedef NTSTATUS (WINAPI *PFN_NtRaiseException)(PVOID ExceptionRecord, PVOID ContextRecord, int FirstChance);

static PFN_RtlDispatchException g_pRtlDispatchException = NULL;
static PFN_NtContinue           g_pNtContinue           = NULL;
static PFN_NtRaiseException     g_pNtRaiseException      = NULL;

/* Brief spin lock protecting the handler list and the one-time hook install. */
static void VehLock(void)   { ExSpinLockAcquire(&g_vehLock); }   /* excore.h: never starves the holder */
static void VehUnlock(void) { ExSpinLockRelease(&g_vehLock); }

/* Forward declaration: the naked dispatcher the hook jumps to. */
void ExNtdllVehDispatcherStub(void);

/*
 * VehDispatchC -- the C body of the replacement exception dispatcher. It is
 * entered (from the naked stub) with the two pointers the kernel supplied. It
 * never returns normally: either a vectored handler resumes the thread, or the
 * original dispatch path (RtlDispatchException + NtContinue/NtRaiseException)
 * transfers control elsewhere.
 */
void __cdecl VehDispatchC(PVOID exceptionRecord, PVOID contextRecord)
{
    VEH_EXCEPTION_POINTERS pointers;
    VEH_NODE *node;

    pointers.ExceptionRecord = exceptionRecord;
    pointers.ContextRecord   = contextRecord;

    /* Run the vectored handlers in registration order. The list is read without
       the lock: handlers may run for a long time and must not block registration
       from other threads, and the common case has a stable list. */
    for (node = g_vehHead.Flink; node != &g_vehHead; node = node->Flink) {
        if (node->Handler != NULL &&
            node->Handler(&pointers) == EXCEPTION_CONTINUE_EXECUTION_V) {
            g_pNtContinue(contextRecord, 0);      /* resume the thread; no return */
        }
    }

    /* No vectored handler claimed it: fall back to the stock Windows 2000 path,
       which walks the SEH frame chain and then continues or re-raises. */
    if (g_pRtlDispatchException(exceptionRecord, contextRecord))
        g_pNtContinue(contextRecord, 0);
    else
        g_pNtRaiseException(exceptionRecord, contextRecord, 0);

    /* Control only reaches here if the kernel transfer unexpectedly returned;
       spin rather than run off into undefined code. */
    for (;;) { }
}

/*
 * ExNtdllVehDispatcherStub -- the naked entry the patched KiUserExceptionDispatcher
 * jumps to. The kernel enters the dispatcher with ESP pointing at the
 * EXCEPTION_RECORD pointer and ESP+4 at the CONTEXT pointer (there is no return
 * address). It forwards both to VehDispatchC, which does not return.
 */
__attribute__((naked)) void ExNtdllVehDispatcherStub(void)
{
    __asm__ __volatile__(
        "movl (%esp), %eax\n\t"      /* eax = ExceptionRecord */
        "movl 4(%esp), %ecx\n\t"     /* ecx = ContextRecord    */
        "pushl %ecx\n\t"             /* arg2 = ContextRecord    */
        "pushl %eax\n\t"             /* arg1 = ExceptionRecord  */
        "call _VehDispatchC\n\t"     /* __cdecl; never returns  */
        "int3\n\t"
    );
}

/*
 * VehInstallHook -- recover the native dispatch routines and redirect
 * KiUserExceptionDispatcher to our stub. Idempotent; called under the lock the
 * first time a handler is registered. On any failure the hook is simply not
 * installed and VEH registration still succeeds (handlers just will not fire),
 * matching a best-effort, never-destabilise policy.
 */
static void VehInstallHook(void)
{
    HMODULE ntdll;
    BYTE *dispatcher;
    DWORD oldProtect;
    LONG relative;
    int i;

    if (g_vehHookInstalled)
        return;

    ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == NULL)
        return;
    dispatcher = (BYTE *)GetProcAddress(ntdll, "KiUserExceptionDispatcher");
    if (dispatcher == NULL)
        return;

    /* The stock dispatcher's first CALL is to RtlDispatchException; find that
       E8 opcode within the entry and decode its relative target. */
    for (i = 0; i < 16; i++) {
        if (dispatcher[i] == 0xE8) {
            LONG rel = *(LONG *)(dispatcher + i + 1);
            g_pRtlDispatchException =
                (PFN_RtlDispatchException)(dispatcher + i + 5 + rel);
            break;
        }
    }
    if (g_pRtlDispatchException == NULL)
        return;

    g_pNtContinue      = (PFN_NtContinue)     GetProcAddress(ntdll, "NtContinue");
    g_pNtRaiseException = (PFN_NtRaiseException)GetProcAddress(ntdll, "NtRaiseException");
    if (g_pNtContinue == NULL || g_pNtRaiseException == NULL) {
        g_pRtlDispatchException = NULL;
        return;
    }

    /* Overwrite the dispatcher's entry with "JMP ExNtdllVehDispatcherStub". The
       five bytes clobbered are only the operand-setup the stub re-derives from
       the stack itself, so nothing is lost. */
    if (!VirtualProtect(dispatcher, 5, PAGE_EXECUTE_READWRITE_FLAG, &oldProtect)) {
        g_pRtlDispatchException = NULL;
        return;
    }
    relative = (LONG)((BYTE *)ExNtdllVehDispatcherStub - (dispatcher + 5));
    dispatcher[0] = 0xE9;                      /* JMP rel32 */
    *(LONG *)(dispatcher + 1) = relative;
    VirtualProtect(dispatcher, 5, oldProtect, &oldProtect);
    FlushInstructionCache((HANDLE)(ULONG_PTR)-1, dispatcher, 5);

    g_vehHookInstalled = 1;
}

PVOID WINAPI ExNtdllRtlAddVectoredExceptionHandler(ULONG First,
                                                   PVECTORED_EXCEPTION_HANDLER Handler)
{
    VEH_NODE *node;

    if (Handler == NULL)
        return NULL;
    node = (VEH_NODE *)HeapAlloc(GetProcessHeap(), 0, sizeof(VEH_NODE));
    if (node == NULL)
        return NULL;
    node->Handler = Handler;

    VehLock();
    VehInstallHook();                          /* lazy, once per process */
    if (First != 0) {                          /* insert at the head */
        node->Flink = g_vehHead.Flink;
        node->Blink = &g_vehHead;
        g_vehHead.Flink->Blink = node;
        g_vehHead.Flink = node;
    } else {                                   /* insert at the tail */
        node->Blink = g_vehHead.Blink;
        node->Flink = &g_vehHead;
        g_vehHead.Blink->Flink = node;
        g_vehHead.Blink = node;
    }
    VehUnlock();
    return node;                               /* the registration handle */
}

ULONG WINAPI ExNtdllRtlRemoveVectoredExceptionHandler(PVOID Handle)
{
    VEH_NODE *target = (VEH_NODE *)Handle;
    VEH_NODE *node;
    ULONG found = 0;

    if (Handle == NULL)
        return 0;

    VehLock();
    for (node = g_vehHead.Flink; node != &g_vehHead; node = node->Flink) {
        if (node == target) {                  /* only unlink a handle we issued */
            node->Blink->Flink = node->Flink;
            node->Flink->Blink = node->Blink;
            found = 1;
            break;
        }
    }
    VehUnlock();

    if (found)
        HeapFree(GetProcessHeap(), 0, target);
    return found;
}

/*===========================================================================
  RtlRandomEx is Windows XP's, in exntdll_rtlshared.c -- one code for ntdll
  and the kernel (ExNtos.sys).
===========================================================================*/

/*===========================================================================
  DllEntry -- seed the pointer-encoding cookies once per process, and release
  the keyed-event subsystem's per-thread park event when a thread exits.
===========================================================================*/
#define DLL_PROCESS_DETACH 0
#define DLL_PROCESS_ATTACH 1
#define DLL_THREAD_DETACH  3

/* Implemented in exntdll_keyedevent.c (same module, linked together). */
extern void ExNtdllKeyedEventThreadDetach(void);

/* Implemented in exntdll_loadercallout.c: what the loader's own frame looks
 * like while it calls this entry point. */
extern void ExNtdllLearnLoaderRegistration(void);

/* Implemented in exntdll_rtlmisc.c: the process-shutdown flag that backs
 * RtlDllShutdownInProgress. ExKernel's loader layer sets it first, when
 * kernel32 calls LdrShutdownProcess (ExNtdllNoteLoaderShutdown); our own
 * process-teardown detach below is the fallback for a process the layer does
 * not run in. */
extern volatile LONG g_exNtdllShutdownInProgress;

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    if (reason == DLL_PROCESS_ATTACH) {
        /* For RtlIsThreadWithinLoaderCallout. */
        ExNtdllLearnLoaderRegistration();
        /* Process-wide state lives here (vectored exception handlers,
           activation contexts, keyed events): mapped until the process ends
           (core/excore.c, ExCorePinModuleForProcessLifetime). */
        ExCorePinModuleForProcessLifetime((HMODULE)instance);
        /* The pointer cookies, unless a module encoded a pointer before this
           ran (see "Pointer obfuscation" above). */
        ExNtdllEnsurePointerCookies();
    } else if (reason == DLL_THREAD_DETACH) {
        ExNtdllKeyedEventThreadDetach();           /* close this thread's park event */
    } else if (reason == DLL_PROCESS_DETACH) {
        /* A non-NULL "reserved" means the detach is part of process teardown
         * (not a FreeLibrary unload): loader shutdown is in progress, which is
         * what RtlDllShutdownInProgress reports (normally already recorded at
         * LdrShutdownProcess; see exntdll_rtlmisc.c). */
        if (reserved != NULL)
            g_exNtdllShutdownInProgress = 1;
    }
    return TRUE;
}
