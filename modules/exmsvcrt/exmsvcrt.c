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

    _snscanf / _snwscanf / _cwscanf, the console functions and the
    __crt* NLS wrappers: in exmsvcrt_input.c, exmsvcrt_conio.c and
    exmsvcrt_locale.c.

    _set_SSE2_enable and Windows XP's SSE2 math routines -- ceil, floor,
    modf, atan, exp, log, log10, pow and the _CI forms, each choosing
    between Windows 2000's own x87 code and XP's SSE2 code as XP's
    msvcrt does -- in exmsvcrt_sse2math.c and exmsvcrt_sse2math.S.
===========================================================================*/
#include "excore.h"
#include "exmsvcrt_internal.h"

/* The MSVC floating-point marker: code that handles a float or double makes
   the compiler reference _fltused; a freestanding build with no CRT defines
   it itself. */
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
   divides (remainder << 16 | next 16 bits), which stays below 36 << 16.
   Shared with the printf engine of exmsvcrt_secureprintf.c (declared in
   exmsvcrt_internal.h). */
ULONGLONG ExMsvcrtDivideByBase(ULONGLONG dividend, unsigned base, unsigned *remainder)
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
    maximumBeforeMultiply = ExMsvcrtDivideByBase(0xFFFFFFFFFFFFFFFFULL, (unsigned)base, &maximumLastDigit);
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
    maximumBeforeMultiply = ExMsvcrtDivideByBase(0xFFFFFFFFFFFFFFFFULL, (unsigned)base, &maximumLastDigit);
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
  DllEntry.

  The locale/state cluster (exmsvcrt_locale.c) keeps a per-thread buffer for the
  wide strerror family, so DllEntry drives its TLS lifecycle: allocate the slot
  on process attach, free each thread's buffer on thread detach, and release
  everything on process detach. On process attach the SSE2 math routines
  (exmsvcrt_sse2math.c) also detect SSE2 and find Windows 2000's own math
  routines behind the redirected exports, and the exception handlers
  (exmsvcrt_ehstate.c) make their guard cookie; their per-thread blocks are
  freed on thread detach and process detach.
===========================================================================*/
#define EX_DLL_PROCESS_DETACH 0
#define EX_DLL_PROCESS_ATTACH 1
#define EX_DLL_THREAD_DETACH  3

void ExMsvcrtLocaleProcessAttach(void);
void ExMsvcrtLocaleThreadDetach(void);
void ExMsvcrtLocaleProcessDetach(void);

/* Windows XP's SSE2 math routines (exmsvcrt_sse2math.c): the SSE2 detection
   and Windows 2000's own routines behind the redirected math exports, found
   on process attach. */
void ExMsvcrtSse2MathProcessAttach(void);

/* The wide console functions (exmsvcrt_conio.c) close the console handles
   they opened when the module is unloaded. */
void ExMsvcrtConioProcessDetach(void);

/* The exception handlers (exmsvcrt_ehstate.c): the guard cookie is made on
   process attach; each thread's exception-handling block is freed as the
   thread ends, the TLS slot when the module is unloaded. */
void ExMsvcrtEhProcessAttach(void);
void ExMsvcrtEhThreadDetach(void);
void ExMsvcrtEhProcessDetach(void);

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reserved;
    switch (reason) {
        case EX_DLL_PROCESS_ATTACH:
            ExMsvcrtLocaleProcessAttach();
            ExMsvcrtSse2MathProcessAttach();
            ExMsvcrtEhProcessAttach();
            break;
        case EX_DLL_THREAD_DETACH:
            ExMsvcrtLocaleThreadDetach();
            ExMsvcrtEhThreadDetach();
            break;
        case EX_DLL_PROCESS_DETACH:
            ExMsvcrtConioProcessDetach();
            ExMsvcrtLocaleProcessDetach();
            ExMsvcrtEhProcessDetach();
            break;
        default: break;
    }
    return TRUE;
}
