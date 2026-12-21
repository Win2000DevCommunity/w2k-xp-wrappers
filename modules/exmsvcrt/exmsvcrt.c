/*===========================================================================
  exmsvcrt.c -- ExMsvcrt.dll, the msvcrt.dll extension module of ExWrapper.

  Functions Windows XP's msvcrt.dll (7.0.2600) has and Windows 2000's (6.1)
  lacks. Those the augmented msvcrt.dll forwards here are Windows XP's own
  code, ported from XP SP3's msvcrt.dll and run on the Windows 2000 C
  runtime's own state, so a program sees one C runtime:

    _strtoi64 / _strtoui64      XP's _strtoxq (0x77C1C610): the locale's
                                isspace/isdigit/isalpha/toupper, ERANGE and
                                the clamped value on overflow
    _aligned_malloc / _free / _realloc / _offset_malloc / _offset_realloc
                                XP's block layout on the C runtime's heap
                                (malloc, _expand, _msize, free), EINVAL for a
                                bad alignment or offset
    _vscprintf / _scprintf / _vscwprintf / _scwprintf
                                the length the C runtime's own printf engine
                                produces (XP counts with its engine into an
                                unbounded string; here the Windows 2000
                                engine formats into a growing buffer), so a
                                buffer sized by them always fits vsprintf

    _wcstoi64 / _wcstoui64      XP's _wcstoxq (0x77C1CB03): the locale's
                                iswspace, the digits of every script XP's
                                _wchartodigit knows (Arabic-Indic, Devanagari,
                                Thai, fullwidth, ...), ERANGE on overflow

  _set_SSE2_enable and the length-limited scanf forms are ExWrapper's own and
  are not forwarded by msvcrt.dll.
===========================================================================*/
#include "excore.h"

/* The MSVC floating-point marker. The scanf engine's %e/%f/%g conversions use
   double arithmetic, which makes the compiler reference _fltused; in a
   freestanding build with no CRT we must define it ourselves. */
int _fltused = 0x9875;

/*---------------------------------------------------------------------------
  Process-heap primitives (present on every Windows 2000).
---------------------------------------------------------------------------*/
#define HEAP_ZERO_MEMORY 0x00000008
__declspec(dllimport) PVOID WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID hHeap, DWORD dwFlags, SIZE_T dwBytes);
__declspec(dllimport) PVOID WINAPI HeapReAlloc(PVOID hHeap, DWORD dwFlags, PVOID lpMem, SIZE_T dwBytes);
__declspec(dllimport) BOOL  WINAPI HeapFree(PVOID hHeap, DWORD dwFlags, PVOID lpMem);

/*---------------------------------------------------------------------------
  The Windows 2000 C runtime itself (msvcrt.dll, already loaded: ExMsvcrt is
  reached through its forwarders). Its heap, errno and ctype tables are the
  program's, so the XP functions below use them, as XP's do inside msvcrt.
---------------------------------------------------------------------------*/
__declspec(dllimport) void * __cdecl malloc(SIZE_T size);
__declspec(dllimport) void   __cdecl free(void *memory);
__declspec(dllimport) void * __cdecl _expand(void *memory, SIZE_T size);
__declspec(dllimport) SIZE_T __cdecl _msize(void *memory);
__declspec(dllimport) void * __cdecl memmove(void *destination, const void *source, SIZE_T size);
__declspec(dllimport) int *  __cdecl _errno(void);
__declspec(dllimport) int    __cdecl isspace(int c);
__declspec(dllimport) int    __cdecl isdigit(int c);
__declspec(dllimport) int    __cdecl isalpha(int c);
__declspec(dllimport) int    __cdecl toupper(int c);
__declspec(dllimport) int    __cdecl iswctype(unsigned short c, unsigned short type);
__declspec(dllimport) int    __cdecl _vsnprintf(char *buffer, SIZE_T count, const char *format, char *arguments);
__declspec(dllimport) int    __cdecl _vsnwprintf(WCHAR *buffer, SIZE_T count, const WCHAR *format, char *arguments);

typedef struct _EX_MEMORY_BASIC_INFORMATION {
    PVOID  BaseAddress;
    PVOID  AllocationBase;
    DWORD  AllocationProtect;
    SIZE_T RegionSize;
    DWORD  State;
    DWORD  Protect;
    DWORD  Type;
} EX_MEMORY_BASIC_INFORMATION;
__declspec(dllimport) SIZE_T WINAPI VirtualQuery(const void *address, EX_MEMORY_BASIC_INFORMATION *information, SIZE_T size);
__declspec(dllimport) BOOL   WINAPI VirtualProtect(void *address, SIZE_T size, DWORD protection, DWORD *oldProtection);
__declspec(dllimport) VOID   WINAPI GetSystemInfo(SYSTEM_INFO *information);

#define EX_CRT_SPACE  0x8                /* ctype.h: _SPACE */
#define EX_CRT_EINVAL 22                 /* errno.h */
#define EX_CRT_ERANGE 34

/*===========================================================================
  Signed/unsigned 64-bit string parsers: _strtoi64 / _strtoui64 and the wide
  _wcstoi64 / _wcstoui64, each Windows XP's own algorithm (below).
===========================================================================*/

/*---------------------------------------------------------------------------
  _strtoi64 / _strtoui64: Windows XP's _strtoxq (msvcrt 0x77C1C610).

    * white space by the C runtime's locale (isspace), then one sign;
    * a base below 0, 1 or above 36: 0, *endPointer = the string, errno kept;
    * base 0: "0x"/"0X" -> 16, another leading 0 -> 8, else 10; base 16 skips
      a "0x" prefix;
    * digits are isdigit's ('0'..'9') and isalpha's (toupper(c) - 'A' + 10,
      XP passes the byte as a signed char there), up to the base;
    * no digit: 0 and *endPointer = the string;
    * overflow -- of the 64 bits, or of the signed range for _strtoi64 --
      errno ERANGE and _UI64_MAX, _I64_MIN or _I64_MAX;
    * a minus sign negates the result (for _strtoui64 too, modulo 2^64).
---------------------------------------------------------------------------*/
#define STRTOXQ_UNSIGNED   0x1
#define STRTOXQ_NEGATIVE   0x2
#define STRTOXQ_OVERFLOW   0x4
#define STRTOXQ_READ_DIGIT 0x8

/* 64-bit value / a base of 2..36, in 16-bit steps of 32-bit arithmetic: the
   freestanding build links no C runtime, hence no __aulldiv. Each step
   divides (remainder << 16 | next 16 bits), which stays below 36 << 16. */
static ULONGLONG DivideByBase(ULONGLONG dividend, unsigned base, unsigned *remainder)
{
    ULONGLONG quotient = 0;
    unsigned rest = 0;
    int shift;
    for (shift = 48; shift >= 0; shift -= 16) {
        unsigned chunk = (rest << 16) | (unsigned)((dividend >> shift) & 0xFFFFu);
        quotient = (quotient << 16) | (chunk / base);
        rest = chunk % base;
    }
    *remainder = rest;
    return quotient;
}

static ULONGLONG StrToXq(const char *string, char **endPointer, int base, unsigned flags)
{
    const unsigned char *cursor = (const unsigned char *)string;
    unsigned char c;
    ULONGLONG number = 0, maximumBeforeMultiply;
    unsigned maximumLastDigit, digit;

    c = *cursor++;
    while (isspace(c))
        c = *cursor++;
    if (c == '-') {
        flags |= STRTOXQ_NEGATIVE;
        c = *cursor++;
    } else if (c == '+') {
        c = *cursor++;
    }
    if (base < 0 || base == 1 || base > 36) {
        if (endPointer != NULL)
            *endPointer = (char *)string;
        return 0;
    }
    if (base == 0) {
        if (c != '0')
            base = 10;
        else if (*cursor == 'x' || *cursor == 'X')
            base = 16;
        else
            base = 8;
    }
    if (base == 16 && c == '0' && (*cursor == 'x' || *cursor == 'X')) {
        c = cursor[1];
        cursor += 2;
    }
    maximumBeforeMultiply = DivideByBase(0xFFFFFFFFFFFFFFFFULL, (unsigned)base, &maximumLastDigit);
    for (;;) {
        if (isdigit(c))
            digit = (unsigned)(c - '0');
        else if (isalpha(c))
            digit = (unsigned)(toupper((int)(signed char)c) - 'A' + 10);
        else
            break;
        if (digit >= (unsigned)base)
            break;
        if (number < maximumBeforeMultiply ||
            (number == maximumBeforeMultiply && digit <= maximumLastDigit)) {
            number = number * (unsigned)base + digit;
            flags |= STRTOXQ_READ_DIGIT;
        } else {
            flags |= STRTOXQ_READ_DIGIT | STRTOXQ_OVERFLOW;
        }
        c = *cursor++;
    }
    --cursor;                               /* back onto the first non-digit */
    if (!(flags & STRTOXQ_READ_DIGIT)) {
        if (endPointer != NULL)
            cursor = (const unsigned char *)string;
        number = 0;
    } else if ((flags & STRTOXQ_OVERFLOW) ||
               (!(flags & STRTOXQ_UNSIGNED) &&
                (((flags & STRTOXQ_NEGATIVE) && number > 0x8000000000000000ULL) ||
                 (!(flags & STRTOXQ_NEGATIVE) && number > 0x7FFFFFFFFFFFFFFFULL)))) {
        *_errno() = EX_CRT_ERANGE;
        if (flags & STRTOXQ_UNSIGNED)
            number = 0xFFFFFFFFFFFFFFFFULL;
        else if (flags & STRTOXQ_NEGATIVE)
            number = 0x8000000000000000ULL;
        else
            number = 0x7FFFFFFFFFFFFFFFULL;
    }
    if (endPointer != NULL)
        *endPointer = (char *)cursor;
    if (flags & STRTOXQ_NEGATIVE)
        number = (ULONGLONG)(-(LONGLONG)number);
    return number;
}

/*---------------------------------------------------------------------------
  _wcstoi64 / _wcstoui64: Windows XP's _wcstoxq (msvcrt 0x77C1CB03) -- the
  narrow algorithm above with wide characters:
    * white space by the C runtime's locale (iswctype(c, _SPACE));
    * digits by _wchartodigit (XP 0x77C1DF66, below): '0'..'9' and the
      decimal digits of the scripts Windows XP knows, so "\x0661\x0662"
      (Arabic-Indic one, two) is 12 -- base 0 takes any script's zero as
      the leading 0 of an octal or "0x" number;
    * letters only 'A'..'Z' / 'a'..'z' (toupper(c) - 'A' + 10).
---------------------------------------------------------------------------*/
static int WideCharToDigit(unsigned short c)
{
    /* The first code point of each run of ten decimal digits, ascending, as
       Windows XP's _wchartodigit tests them (fullwidth digits last). */
    static const unsigned short kDigitZeros[] = {
        0x0660, 0x06F0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0C66,
        0x0CE6, 0x0D66, 0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x17E0, 0x1810 };
    unsigned i;
    if (c < 0x30)
        return -1;
    if (c < 0x3A)
        return c - 0x30;
    if (c >= 0xFF10)
        return c < 0xFF1A ? c - 0xFF10 : -1;
    for (i = 0; i < sizeof(kDigitZeros) / sizeof(kDigitZeros[0]); i++) {
        if (c < kDigitZeros[i])
            return -1;
        if (c < kDigitZeros[i] + 10)
            return c - kDigitZeros[i];
    }
    return -1;
}

static ULONGLONG WcsToXq(const WCHAR *string, WCHAR **endPointer, int base, unsigned flags)
{
    const WCHAR *cursor = string;
    unsigned short c;
    ULONGLONG number = 0, maximumBeforeMultiply;
    unsigned maximumLastDigit;
    int digit;

    c = *cursor++;
    while (iswctype(c, EX_CRT_SPACE))
        c = *cursor++;
    if (c == '-') {
        flags |= STRTOXQ_NEGATIVE;
        c = *cursor++;
    } else if (c == '+') {
        c = *cursor++;
    }
    if (base < 0 || base == 1 || base > 36) {
        if (endPointer != NULL)
            *endPointer = (WCHAR *)string;
        return 0;
    }
    if (base == 0) {
        if (WideCharToDigit(c) != 0)
            base = 10;
        else if (*cursor == 'x' || *cursor == 'X')
            base = 16;
        else
            base = 8;
    }
    if (base == 16 && WideCharToDigit(c) == 0 && (*cursor == 'x' || *cursor == 'X')) {
        c = cursor[1];
        cursor += 2;
    }
    maximumBeforeMultiply = DivideByBase(0xFFFFFFFFFFFFFFFFULL, (unsigned)base, &maximumLastDigit);
    for (;;) {
        digit = WideCharToDigit(c);
        if (digit == -1) {
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')))
                break;
            digit = toupper(c) - 'A' + 10;
        }
        if ((unsigned)digit >= (unsigned)base)
            break;
        if (number < maximumBeforeMultiply ||
            (number == maximumBeforeMultiply && (unsigned)digit <= maximumLastDigit)) {
            number = number * (unsigned)base + (unsigned)digit;
            flags |= STRTOXQ_READ_DIGIT;
        } else {
            flags |= STRTOXQ_READ_DIGIT | STRTOXQ_OVERFLOW;
        }
        c = *cursor++;
    }
    --cursor;
    if (!(flags & STRTOXQ_READ_DIGIT)) {
        if (endPointer != NULL)
            cursor = string;
        number = 0;
    } else if ((flags & STRTOXQ_OVERFLOW) ||
               (!(flags & STRTOXQ_UNSIGNED) &&
                (((flags & STRTOXQ_NEGATIVE) && number > 0x8000000000000000ULL) ||
                 (!(flags & STRTOXQ_NEGATIVE) && number > 0x7FFFFFFFFFFFFFFFULL)))) {
        *_errno() = EX_CRT_ERANGE;
        if (flags & STRTOXQ_UNSIGNED)
            number = 0xFFFFFFFFFFFFFFFFULL;
        else if (flags & STRTOXQ_NEGATIVE)
            number = 0x8000000000000000ULL;
        else
            number = 0x7FFFFFFFFFFFFFFFULL;
    }
    if (endPointer != NULL)
        *endPointer = (WCHAR *)cursor;
    if (flags & STRTOXQ_NEGATIVE)
        number = (ULONGLONG)(-(LONGLONG)number);
    return number;
}

LONGLONG __cdecl ExMsvcrt_strtoi64(const char *str, char **end, int base)
{
    return (LONGLONG)StrToXq(str, end, base, 0);
}
ULONGLONG __cdecl ExMsvcrt_strtoui64(const char *str, char **end, int base)
{
    return StrToXq(str, end, base, STRTOXQ_UNSIGNED);
}
LONGLONG __cdecl ExMsvcrt_wcstoi64(const WCHAR *str, WCHAR **end, int base)
{
    return (LONGLONG)WcsToXq(str, end, base, 0);
}
ULONGLONG __cdecl ExMsvcrt_wcstoui64(const WCHAR *str, WCHAR **end, int base)
{
    return WcsToXq(str, end, base, STRTOXQ_UNSIGNED);
}

/*===========================================================================
  Aligned allocation: _aligned_malloc / _aligned_free / _aligned_realloc and
  the "offset" variants -- Windows XP's msvcrt (0x77C29DAF.. 0x77C29FC6).

  The block comes from the C runtime's heap (malloc). Its layout is XP's: the
  data starts where (data + offset) is a multiple of the alignment (at least
  4); the pointer malloc returned is kept in the DWORD just below the data,
  rounded down to a multiple of 4 (offsetPad = -offset & 3 bytes of padding
  keep that DWORD aligned). An alignment that is not a power of two (0 is
  taken as one, then raised to 4) or an offset not below a non-zero size is
  errno EINVAL and NULL.
===========================================================================*/
#define ALIGNED_POINTER_SIZE 4u

/* The pointer malloc returned for an aligned block. */
static void *AlignedBlockStart(void *memblock)
{
    return *(void **)(((ULONG_PTR)memblock & ~(ULONG_PTR)(ALIGNED_POINTER_SIZE - 1)) - ALIGNED_POINTER_SIZE);
}

PVOID __cdecl ExMsvcrt_aligned_offset_malloc(SIZE_T size, SIZE_T alignment, SIZE_T offset)
{
    SIZE_T alignmentMask, offsetPad;
    ULONG_PTR block, data;

    if ((alignment & (alignment - 1)) != 0 || (offset >= size && offset != 0)) {
        *_errno() = EX_CRT_EINVAL;
        return NULL;
    }
    if (alignment < ALIGNED_POINTER_SIZE + 1)
        alignment = ALIGNED_POINTER_SIZE;
    alignmentMask = alignment - 1;
    offsetPad = (0 - offset) & (ALIGNED_POINTER_SIZE - 1);
    block = (ULONG_PTR)malloc(offsetPad + size + ALIGNED_POINTER_SIZE + alignmentMask);
    if (block == 0)
        return NULL;
    data = ((block + offset + alignmentMask + offsetPad + ALIGNED_POINTER_SIZE) & ~(ULONG_PTR)alignmentMask) - offset;
    *(ULONG_PTR *)(data - ALIGNED_POINTER_SIZE - offsetPad) = block;
    return (PVOID)data;
}

PVOID __cdecl ExMsvcrt_aligned_malloc(SIZE_T size, SIZE_T alignment)
{
    return ExMsvcrt_aligned_offset_malloc(size, alignment, 0);
}

VOID __cdecl ExMsvcrt_aligned_free(PVOID memblock)
{
    if (memblock != NULL)
        free(AlignedBlockStart(memblock));
}

/* XP's order: no block -> allocate; size 0 -> free; an offset not below the
   new size -> EINVAL (before the alignment is looked at); then the block is
   grown or shrunk in place with _expand when the data cannot move down out
   of it, else a new block; the data moves only if its place changes. */
PVOID __cdecl ExMsvcrt_aligned_offset_realloc(PVOID memblock, SIZE_T size,
                                             SIZE_T alignment, SIZE_T offset)
{
    ULONG_PTR oldBlock, newBlock, dataOffsetInBlock, alignmentMask, offsetPad, requestSize;
    ULONG_PTR sourceBlock, newData;
    SIZE_T bytesToKeep;
    BOOL freeOldBlock = FALSE;

    if (memblock == NULL)
        return ExMsvcrt_aligned_offset_malloc(size, alignment, offset);
    if (size == 0) {
        ExMsvcrt_aligned_free(memblock);
        return NULL;
    }
    if (size <= offset && offset != 0) {
        *_errno() = EX_CRT_EINVAL;
        return NULL;
    }
    oldBlock = (ULONG_PTR)AlignedBlockStart(memblock);
    if ((alignment & (alignment - 1)) != 0) {
        *_errno() = EX_CRT_EINVAL;
        return NULL;
    }
    if (alignment < ALIGNED_POINTER_SIZE + 1)
        alignment = ALIGNED_POINTER_SIZE;
    dataOffsetInBlock = (ULONG_PTR)memblock - oldBlock;
    alignmentMask = alignment - 1;
    offsetPad = (0 - offset) & (ALIGNED_POINTER_SIZE - 1);
    bytesToKeep = oldBlock + _msize((void *)oldBlock) - (ULONG_PTR)memblock;
    if (size < bytesToKeep)
        bytesToKeep = size;
    requestSize = offsetPad + size + ALIGNED_POINTER_SIZE + alignmentMask;

    sourceBlock = oldBlock;
    newBlock = 0;
    if (oldBlock + alignmentMask + offsetPad + ALIGNED_POINTER_SIZE >= (ULONG_PTR)memblock)
        newBlock = (ULONG_PTR)_expand((void *)oldBlock, requestSize);
    if (newBlock == 0) {
        newBlock = (ULONG_PTR)malloc(requestSize);
        if (newBlock == 0)
            return NULL;
        freeOldBlock = TRUE;
    } else {
        sourceBlock = newBlock;
    }
    if (newBlock == (ULONG_PTR)memblock - dataOffsetInBlock &&
        (((ULONG_PTR)memblock + offset + offsetPad) & ~alignmentMask) == 0)
        return memblock;                    /* XP's test: the data stays put */
    newData = ((newBlock + offset + alignmentMask + offsetPad + ALIGNED_POINTER_SIZE) & ~alignmentMask) - offset;
    memmove((void *)newData, (void *)(sourceBlock + dataOffsetInBlock), bytesToKeep);
    if (freeOldBlock)
        free((void *)sourceBlock);
    *(ULONG_PTR *)(newData - ALIGNED_POINTER_SIZE - offsetPad) = newBlock;
    return (PVOID)newData;
}

PVOID __cdecl ExMsvcrt_aligned_realloc(PVOID memblock, SIZE_T size, SIZE_T alignment)
{
    return ExMsvcrt_aligned_offset_realloc(memblock, size, alignment, 0);
}

/*===========================================================================
  _set_SSE2_enable: toggle the C runtime's use of SSE2 in its math routines.

  NOT Windows XP's, and so not exported by the augmented msvcrt
  (DEFERRED_LOWLEVEL.md E2, OPEN). Windows XP's (msvcrt 77C50285) sets
  __use_sse2_mathfcns to `flag ? __sse2_available : 0` and returns that new
  setting, and eight of XP's math routines (ceil, floor, modf, atan, exp, log,
  log10, pow and their _CI forms) then take SSE2 paths. Windows 2000's msvcrt
  has no such routines, so this function can only answer as XP does once they
  are ported; until then it remembers the flag and returns the previous one.
===========================================================================*/
static int g_sse2Enabled = 0;

int __cdecl ExMsvcrt_set_SSE2_enable(int flag)
{
    int previous = g_sse2Enabled;
    g_sse2Enabled = flag ? 1 : 0;
    return previous;
}

/*===========================================================================
  Formatted-length queries: _vscprintf / _vscwprintf / _scprintf / _scwprintf.

  Windows XP's (msvcrt 0x77C3FEA7, 0x77C3F990, 0x77C3FF53, 0x77C3FA3E) run the
  C runtime's printf engine into a string stream with no buffer and a limit of
  0x7FFFFFFF characters, so nothing is written and the engine's own count --
  or its -1 -- is the answer. The Windows 2000 engine has no such counting
  stream, but its _vsnprintf / _vsnwprintf return the same count whenever the
  output fits and -1 when it does not (they never fail for another reason on
  a string): the text is formatted into a buffer that doubles until it fits.
  The count therefore is exactly what this machine's vsprintf will write -- a
  buffer sized by it always holds the result. Only memory running out ends
  the attempt early, with -1.
===========================================================================*/
#define LENGTH_QUERY_FIRST_CAPACITY 512u         /* characters, on the stack */
#define LENGTH_QUERY_LIMIT          0x7FFFFFFFu  /* XP's limit, characters   */

static int MeasureNarrow(const char *format, char *arguments)
{
    char firstBuffer[LENGTH_QUERY_FIRST_CAPACITY];
    char *buffer = firstBuffer;
    SIZE_T capacity = LENGTH_QUERY_FIRST_CAPACITY;
    int length;

    for (;;) {
        length = _vsnprintf(buffer, capacity, format, arguments);
        if (length >= 0 || capacity > LENGTH_QUERY_LIMIT / 2)
            break;
        if (buffer != firstBuffer)
            free(buffer);
        capacity *= 2;
        buffer = (char *)malloc(capacity);
        if (buffer == NULL)
            return -1;
    }
    if (buffer != firstBuffer)
        free(buffer);
    return length;
}

static int MeasureWide(const WCHAR *format, char *arguments)
{
    WCHAR firstBuffer[LENGTH_QUERY_FIRST_CAPACITY];
    WCHAR *buffer = firstBuffer;
    SIZE_T capacity = LENGTH_QUERY_FIRST_CAPACITY;
    int length;

    for (;;) {
        length = _vsnwprintf(buffer, capacity, format, arguments);
        if (length >= 0 || capacity > LENGTH_QUERY_LIMIT / 4)
            break;
        if (buffer != firstBuffer)
            free(buffer);
        capacity *= 2;
        buffer = (WCHAR *)malloc(capacity * sizeof(WCHAR));
        if (buffer == NULL)
            return -1;
    }
    if (buffer != firstBuffer)
        free(buffer);
    return length;
}

int __cdecl ExMsvcrt_vscprintf(const char *format, char *argptr)
{
    return MeasureNarrow(format, argptr);
}

int __cdecl ExMsvcrt_vscwprintf(const WCHAR *format, char *argptr)
{
    return MeasureWide(format, argptr);
}

int __cdecl ExMsvcrt_scprintf(const char *format, ...)
{
    __builtin_va_list arguments;
    int length;
    __builtin_va_start(arguments, format);
    length = MeasureNarrow(format, (char *)arguments);
    __builtin_va_end(arguments);
    return length;
}

int __cdecl ExMsvcrt_scwprintf(const WCHAR *format, ...)
{
    __builtin_va_list arguments;
    int length;
    __builtin_va_start(arguments, format);
    length = MeasureWide(format, (char *)arguments);
    __builtin_va_end(arguments);
    return length;
}

/*===========================================================================
  _resetstkoflw -- put the stack's guard page back after a stack overflow
  was handled, so the next overflow raises EXCEPTION_STACK_OVERFLOW again
  instead of ending the process. Windows XP's (msvcrt 0x77C2C03F), Windows
  NT path: the page just below the one the stack pointer is in becomes the
  guard page (PAGE_READWRITE | PAGE_GUARD) unless it lies less than two pages
  above the stack's allocation base; the answer is VirtualProtect's, and 0
  when the stack cannot be queried or is too short.
===========================================================================*/
#define RESETSTKOFLW_MINIMUM_PAGES  2u           /* XP on Windows NT */
#define RESETSTKOFLW_GUARD_PROTECT  0x104u       /* PAGE_READWRITE | PAGE_GUARD */

int __cdecl ExMsvcrt_resetstkoflw(void)
{
    volatile BYTE stackMarker = 0;               /* an address on this stack */
    EX_MEMORY_BASIC_INFORMATION region;
    SYSTEM_INFO systemInfo;
    ULONG_PTR guardPage;
    DWORD previousProtection;

    if (VirtualQuery((const void *)&stackMarker, &region, sizeof(region)) == 0)
        return 0;
    GetSystemInfo(&systemInfo);
    guardPage = ((ULONG_PTR)&stackMarker & ~(ULONG_PTR)(systemInfo.dwPageSize - 1)) - systemInfo.dwPageSize;
    if (guardPage < (ULONG_PTR)region.AllocationBase + RESETSTKOFLW_MINIMUM_PAGES * systemInfo.dwPageSize)
        return 0;
    return VirtualProtect((void *)guardPage, systemInfo.dwPageSize, RESETSTKOFLW_GUARD_PROTECT,
                          &previousProtection);
}

/*===========================================================================
  Formatted-input engine -- the scanf counterpart of ExWrapper's printf engine,
  backing _snscanf / _snwscanf (the length-limited sscanf variants Windows XP
  added; Windows 2000's msvcrt has sscanf/swscanf but not these).

  One engine serves both the narrow and wide forms, parameterised by 'wide':
  input, format and %c/%s/%[ stores are all that width. It implements the
  conversions real parsers rely on -- d i u o x X (integer), c (characters),
  s (whitespace-delimited string), [...] (scanset, with ^negation and a-z
  ranges), e f g E G (floating point), p (pointer), n (chars-consumed), and %%
  -- with the * (assignment-suppression) flag, a field width, and the h / l /
  ll / L / I64 length modifiers. It returns the number of fields assigned, or
  EOF (-1) when the input ends before the first conversion, matching the CRT.

  The engine is locale-independent: digits, signs and whitespace are classified
  over the invariant C locale, so it behaves identically on every localized
  Windows 2000.
===========================================================================*/

/* A length-limited reader over either a char or WCHAR input buffer. */
typedef struct {
    const void *buf;
    int         wide;
    SIZE_T      len;        /* max code units readable */
    SIZE_T      pos;        /* next code unit index */
} EXSCAN_IN;

static int ExScanGet(EXSCAN_IN *in)
{
    if (in->pos >= in->len) return -1;
    return in->wide ? (int)((const WCHAR *)in->buf)[in->pos++]
                    : (int)(unsigned char)((const char *)in->buf)[in->pos++];
}
static void ExScanUnget(EXSCAN_IN *in) { if (in->pos > 0) in->pos--; }

/* Read format code unit at index i (format is NUL-terminated). */
static int ExScanFmt(const void *fmt, int wide, SIZE_T i)
{
    return wide ? (int)((const WCHAR *)fmt)[i]
                : (int)(unsigned char)((const char *)fmt)[i];
}

static int ExScanIsSpace(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}
static int ExScanDigit(int c, int base)
{
    int v;
    if (c >= '0' && c <= '9') v = c - '0';
    else if (c >= 'a' && c <= 'z') v = c - 'a' + 10;
    else if (c >= 'A' && c <= 'Z') v = c - 'A' + 10;
    else return -1;
    return (v < base) ? v : -1;
}

/* Store one code unit (char or WCHAR) to a destination advanced by the caller. */
static void ExScanPut(void *dst, int wide, SIZE_T index, int ch)
{
    if (wide) ((WCHAR *)dst)[index] = (WCHAR)ch;
    else      ((char  *)dst)[index] = (char)ch;
}

/* The engine. Returns fields assigned, or -1 (EOF) before the first field. */
/* Not static: the wide-conio _cwscanf (exmsvcrt_conio.c, same module) reuses
   this one scan engine on a line read from the console. */
int ExMsvcrtScanCore(const void *input, int wide, SIZE_T inputLen,
                     const void *format, __builtin_va_list va)
{
    EXSCAN_IN in;
    SIZE_T    fi = 0;
    int       assigned = 0;
    int       sawEofBeforeField = 0;
    in.buf = input; in.wide = wide; in.len = inputLen; in.pos = 0;

    for (;;) {
        int fmtc = ExScanFmt(format, wide, fi);
        if (fmtc == 0) break;
        fi++;

        /* Whitespace in the format matches any run of input whitespace. */
        if (ExScanIsSpace(fmtc)) {
            int c;
            while (ExScanIsSpace(ExScanFmt(format, wide, fi))) fi++;
            while ((c = ExScanGet(&in)) != -1 && ExScanIsSpace(c)) { }
            if (c != -1) ExScanUnget(&in);
            continue;
        }

        /* An ordinary character must match the next input character. */
        if (fmtc != '%') {
            int c = ExScanGet(&in);
            if (c == -1) { sawEofBeforeField = (assigned == 0); break; }
            if (c != fmtc) { ExScanUnget(&in); break; }
            continue;
        }

        /* A conversion directive. */
        {
            int suppress = 0, width = -1, lengthMod = 0;   /* 0=int,1=h,2=l,3=ll/L/I64 */
            int spec, c, matched = 0;
            fmtc = ExScanFmt(format, wide, fi);

            if (fmtc == '%') {                     /* %% -- literal percent */
                fi++;
                c = ExScanGet(&in);
                if (c == -1) { sawEofBeforeField = (assigned == 0); break; }
                if (c != '%') { ExScanUnget(&in); break; }
                continue;
            }
            if (fmtc == '*') { suppress = 1; fi++; fmtc = ExScanFmt(format, wide, fi); }
            if (fmtc >= '0' && fmtc <= '9') {
                width = 0;
                while (fmtc >= '0' && fmtc <= '9') {
                    width = width * 10 + (fmtc - '0');
                    fi++; fmtc = ExScanFmt(format, wide, fi);
                }
            }
            /* length modifiers */
            if (fmtc == 'h') { lengthMod = 1; fi++; fmtc = ExScanFmt(format, wide, fi);
                               if (fmtc == 'h') { fi++; fmtc = ExScanFmt(format, wide, fi); } }
            else if (fmtc == 'l') { lengthMod = 2; fi++; fmtc = ExScanFmt(format, wide, fi);
                               if (fmtc == 'l') { lengthMod = 3; fi++; fmtc = ExScanFmt(format, wide, fi); } }
            else if (fmtc == 'L') { lengthMod = 3; fi++; fmtc = ExScanFmt(format, wide, fi); }
            else if (fmtc == 'I') {                /* Microsoft I64 */
                if (ExScanFmt(format, wide, fi + 1) == '6' &&
                    ExScanFmt(format, wide, fi + 2) == '4') {
                    lengthMod = 3; fi += 3; fmtc = ExScanFmt(format, wide, fi);
                }
            }
            spec = fmtc;
            if (spec != 0) fi++;

            /* ---- integer conversions: d i u o x X p -------------------- */
            if (spec=='d'||spec=='i'||spec=='u'||spec=='o'||spec=='x'||spec=='X'||spec=='p') {
                int base = (spec=='o') ? 8 : (spec=='x'||spec=='X'||spec=='p') ? 16 : 10;
                int neg = 0, digits = 0, w = width;
                unsigned long long val = 0;
                while ((c = ExScanGet(&in)) != -1 && ExScanIsSpace(c)) { }  /* skip ws */
                if (c == -1) { sawEofBeforeField = (assigned == 0); break; }
                if (c == '+' || c == '-') { neg = (c=='-'); if (w>0) w--; c = ExScanGet(&in); }
                /* optional 0x for i/x/p; i auto-detects base */
                if ((spec=='i' || spec=='x' || spec=='X' || spec=='p') && c=='0') {
                    int c2 = ExScanGet(&in);
                    if (c2=='x' || c2=='X') { base=16; if (spec=='i') base=16; c = ExScanGet(&in); digits=0; }
                    else { if (spec=='i') base=8; digits=1; val=0; if (c2!=-1) ExScanUnget(&in); }
                }
                while (c != -1 && w != 0) {
                    int d = ExScanDigit(c, base);
                    if (d < 0) break;
                    val = val * (unsigned)base + (unsigned)d;
                    digits++; if (w>0) w--;
                    c = ExScanGet(&in);
                }
                if (c != -1) ExScanUnget(&in);
                if (digits == 0) break;            /* matching failure */
                if (!suppress) {
                    unsigned long long out = neg ? (unsigned long long)(-(long long)val) : val;
                    if (lengthMod == 1)      *__builtin_va_arg(va, short *) = (short)out;
                    else if (lengthMod == 3) *__builtin_va_arg(va, long long *) = (long long)out;
                    else                     *__builtin_va_arg(va, int *) = (int)out;
                    assigned++;
                }
                matched = 1;
            }
            /* ---- character conversion: c ------------------------------- */
            else if (spec == 'c') {
                int n = (width > 0) ? width : 1, k;
                void *dst = suppress ? NULL : __builtin_va_arg(va, void *);
                for (k = 0; k < n; k++) {
                    c = ExScanGet(&in);
                    if (c == -1) break;
                    if (dst) ExScanPut(dst, wide, (SIZE_T)k, c);
                }
                if (k == 0) { sawEofBeforeField = (assigned == 0); break; }
                if (dst) assigned++;
                matched = 1;
            }
            /* ---- string conversion: s ---------------------------------- */
            else if (spec == 's') {
                int k = 0, w = width;
                void *dst = suppress ? NULL : __builtin_va_arg(va, void *);
                while ((c = ExScanGet(&in)) != -1 && ExScanIsSpace(c)) { }
                if (c == -1) { sawEofBeforeField = (assigned == 0); break; }
                while (c != -1 && !ExScanIsSpace(c) && w != 0) {
                    if (dst) ExScanPut(dst, wide, (SIZE_T)k, c);
                    k++; if (w>0) w--;
                    c = ExScanGet(&in);
                }
                if (c != -1) ExScanUnget(&in);
                if (dst) { ExScanPut(dst, wide, (SIZE_T)k, 0); assigned++; }
                matched = 1;
            }
            /* ---- scanset: [...] ---------------------------------------- */
            else if (spec == '[') {
                /* The scanset runs from here in the format to the matching ']'. */
                SIZE_T setStart, setEnd;
                int negate = 0, k = 0, w = width;
                void *dst = suppress ? NULL : __builtin_va_arg(va, void *);
                if (ExScanFmt(format, wide, fi) == '^') { negate = 1; fi++; }
                setStart = fi;
                if (ExScanFmt(format, wide, fi) == ']') fi++;   /* leading ] is literal */
                while (ExScanFmt(format, wide, fi) != ']' && ExScanFmt(format, wide, fi) != 0) fi++;
                setEnd = fi;
                if (ExScanFmt(format, wide, fi) == ']') fi++;
                while ((c = ExScanGet(&in)) != -1 && w != 0) {
                    int inSet = 0; SIZE_T si;
                    for (si = setStart; si < setEnd; si++) {
                        int lo = ExScanFmt(format, wide, si);
                        if (si + 2 < setEnd && ExScanFmt(format, wide, si+1) == '-' &&
                            ExScanFmt(format, wide, si+2) != ']') {
                            int hi = ExScanFmt(format, wide, si+2);
                            if (c >= lo && c <= hi) { inSet = 1; break; }
                            si += 2;
                        } else if (c == lo) { inSet = 1; break; }
                    }
                    if (inSet == negate) break;     /* stop on first non-member */
                    if (dst) ExScanPut(dst, wide, (SIZE_T)k, c);
                    k++; if (w>0) w--;
                }
                if (c != -1 && w != 0) ExScanUnget(&in);
                else if (c != -1) ExScanUnget(&in);
                if (k == 0) break;                  /* matching failure */
                if (dst) { ExScanPut(dst, wide, (SIZE_T)k, 0); assigned++; }
                matched = 1;
            }
            /* ---- floating point: e f g E G ----------------------------- */
            else if (spec=='e'||spec=='f'||spec=='g'||spec=='E'||spec=='G') {
                int neg = 0, digits = 0, w = width;
                double val = 0.0, scale = 1.0;
                while ((c = ExScanGet(&in)) != -1 && ExScanIsSpace(c)) { }
                if (c == -1) { sawEofBeforeField = (assigned == 0); break; }
                if (c=='+'||c=='-') { neg=(c=='-'); if(w>0)w--; c=ExScanGet(&in); }
                while (c>='0'&&c<='9'&&w!=0) { val=val*10.0+(c-'0'); digits++; if(w>0)w--; c=ExScanGet(&in); }
                if (c=='.'&&w!=0) {
                    if(w>0)w--; c=ExScanGet(&in);
                    while (c>='0'&&c<='9'&&w!=0) { scale*=0.1; val+=(c-'0')*scale; digits++; if(w>0)w--; c=ExScanGet(&in); }
                }
                if ((c=='e'||c=='E')&&w!=0) {
                    int eneg=0, edig=0, exp=0;
                    if(w>0)w--; c=ExScanGet(&in);
                    if (c=='+'||c=='-'){ eneg=(c=='-'); if(w>0)w--; c=ExScanGet(&in); }
                    while (c>='0'&&c<='9'&&w!=0){ exp=exp*10+(c-'0'); edig++; if(w>0)w--; c=ExScanGet(&in); }
                    if (edig) { int e2=exp; double m=1.0; while(e2--) m*=10.0;
                                if (eneg) val/=m; else val*=m; }
                }
                if (c != -1) ExScanUnget(&in);
                if (digits == 0) break;
                if (neg) val = -val;
                if (!suppress) {
                    if (lengthMod >= 2) *__builtin_va_arg(va, double *) = val;
                    else                *__builtin_va_arg(va, float  *) = (float)val;
                    assigned++;
                }
                matched = 1;
            }
            /* ---- chars consumed so far: n (assigns, consumes nothing) --- */
            else if (spec == 'n') {
                if (!suppress) { *__builtin_va_arg(va, int *) = (int)in.pos; }
                matched = 1;                        /* n does not count as a field */
            }
            else {
                break;                              /* unknown specifier */
            }

            (void)matched;
        }
    }

    if (assigned == 0 && sawEofBeforeField) return -1;   /* EOF */
    return assigned;
}

int __cdecl ExMsvcrt_snscanf(const char *input, SIZE_T length, const char *format, ...)
{
    int r;
    __builtin_va_list va;
    __builtin_va_start(va, format);
    r = ExMsvcrtScanCore(input, 0, length, format, va);
    __builtin_va_end(va);
    return r;
}

int __cdecl ExMsvcrt_snwscanf(const WCHAR *input, SIZE_T length, const WCHAR *format, ...)
{
    int r;
    __builtin_va_list va;
    __builtin_va_start(va, format);
    r = ExMsvcrtScanCore(input, 1, length, format, va);
    __builtin_va_end(va);
    return r;
}

/*===========================================================================
  DllEntry.

  The locale/state cluster (exmsvcrt_locale.c) keeps a per-thread buffer for the
  wide strerror family, so DllEntry drives its TLS lifecycle: allocate the slot
  on process attach, free each thread's buffer on thread detach, and release
  everything on process detach.
===========================================================================*/
#define EX_DLL_PROCESS_DETACH 0
#define EX_DLL_PROCESS_ATTACH 1
#define EX_DLL_THREAD_DETACH  3

void ExMsvcrtLocaleProcessAttach(void);
void ExMsvcrtLocaleThreadDetach(void);
void ExMsvcrtLocaleProcessDetach(void);

/* Wide-conio lock lifecycle (exmsvcrt_conio.c, same module). The conio lock is
   a CRITICAL_SECTION rather than a spinlock because conio calls block on
   console I/O, so it is created once at load and destroyed at unload. */
void ExMsvcrtConioProcessAttach(void);
void ExMsvcrtConioProcessDetach(void);

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reserved;
    switch (reason) {
        case EX_DLL_PROCESS_ATTACH: ExMsvcrtLocaleProcessAttach(); ExMsvcrtConioProcessAttach(); break;
        case EX_DLL_THREAD_DETACH:  ExMsvcrtLocaleThreadDetach();  break;
        case EX_DLL_PROCESS_DETACH: ExMsvcrtConioProcessDetach();  ExMsvcrtLocaleProcessDetach(); break;
        default: break;
    }
    return TRUE;
}
