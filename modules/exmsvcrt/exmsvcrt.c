/*===========================================================================
  exmsvcrt.c -- ExMsvcrt.dll, the msvcrt.dll extension module of ExWrapper.

  First batch: the 64-bit integer parsers and the aligned-allocation family
  that the C runtime gained after Windows 2000. All are self-contained and
  fully implemented. Memory comes from the Win32 process heap (always present),
  so the module does not depend on the C runtime's own allocator.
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

/*===========================================================================
  Signed/unsigned 64-bit string parsers: _strtoi64, _strtoui64 and their wide
  forms. Semantics follow the C runtime:
    * leading whitespace is skipped;
    * an optional +/- sign is honoured (unsigned applies it modulo 2^64);
    * base 0 auto-detects ("0x" -> 16, leading "0" -> 8, else 10);
    * parsing stops at the first character not valid for the base;
    * if 'end' is non-NULL it receives the stop position.
  One generic core serves all four exports.
===========================================================================*/
static int DigitValue(unsigned int c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A' + 10);
    return -1;
}

/*
 * Parse from a "next character" callback so the same logic drives both the
 * narrow and wide entry points. getChar returns the code value at *pos and the
 * caller advances pos; it returns 0 at end of string.
 */
static ULONGLONG ParseInteger64(const void *str, void **end, int base,
                                int wide, int *outNegative)
{
    const char  *narrow = (const char *)str;
    const WCHAR *widep  = (const WCHAR *)str;
    SIZE_T i = 0;
    ULONGLONG value = 0;
    int negative = 0;

    #define CUR() (wide ? (unsigned int)widep[i] : (unsigned char)narrow[i])

    while (CUR() == ' ' || CUR() == '\t' || CUR() == '\n' || CUR() == '\r')
        i++;
    if (CUR() == '+') { i++; }
    else if (CUR() == '-') { negative = 1; i++; }

    if (base == 0) {
        if (CUR() == '0' && (((wide?widep[i+1]:narrow[i+1]) | 0x20) == 'x')) {
            base = 16; i += 2;
        } else if (CUR() == '0') {
            base = 8; i++;
        } else {
            base = 10;
        }
    } else if (base == 16) {
        if (CUR() == '0' && (((wide?widep[i+1]:narrow[i+1]) | 0x20) == 'x'))
            i += 2;
    }

    for (;;) {
        int d = DigitValue(CUR());
        if (d < 0 || d >= base)
            break;
        value = value * (ULONGLONG)base + (ULONGLONG)d;
        i++;
    }

    #undef CUR
    if (end != NULL)
        *end = wide ? (void *)(widep + i) : (void *)(narrow + i);
    if (outNegative != NULL)
        *outNegative = negative;
    return value;
}

LONGLONG __cdecl ExMsvcrt_strtoi64(const char *str, char **end, int base)
{
    int neg; ULONGLONG v = ParseInteger64(str, (void **)end, base, 0, &neg);
    return neg ? -(LONGLONG)v : (LONGLONG)v;
}
ULONGLONG __cdecl ExMsvcrt_strtoui64(const char *str, char **end, int base)
{
    int neg; ULONGLONG v = ParseInteger64(str, (void **)end, base, 0, &neg);
    return neg ? (ULONGLONG)(-(LONGLONG)v) : v;
}
LONGLONG __cdecl ExMsvcrt_wcstoi64(const WCHAR *str, WCHAR **end, int base)
{
    int neg; ULONGLONG v = ParseInteger64(str, (void **)end, base, 1, &neg);
    return neg ? -(LONGLONG)v : (LONGLONG)v;
}
ULONGLONG __cdecl ExMsvcrt_wcstoui64(const WCHAR *str, WCHAR **end, int base)
{
    int neg; ULONGLONG v = ParseInteger64(str, (void **)end, base, 1, &neg);
    return neg ? (ULONGLONG)(-(LONGLONG)v) : v;
}

/*===========================================================================
  Aligned allocation: _aligned_malloc / _aligned_free / _aligned_realloc and
  the "offset" variants.

  Strategy: over-allocate enough for the requested size, the chosen alignment,
  and a small bookkeeping header. The aligned (plus offset) user address is
  placed inside the block and the header is written in the bytes immediately
  before it. The header keeps both the original heap pointer (so _aligned_free
  can release the real allocation) and the usable payload size (so
  _aligned_realloc knows exactly how many bytes to preserve -- never reading
  past the old block, even when the block grows).
===========================================================================*/

/* Bookkeeping stored just before every aligned user pointer. */
typedef struct _ALIGNED_HEADER {
    PVOID  raw;     /* the original HeapAlloc pointer                 */
    SIZE_T size;    /* usable payload size the caller asked for       */
} ALIGNED_HEADER;

/* Round 'value' up to the next multiple of 'alignment' (a power of two). */
static ULONG_PTR AlignUp(ULONG_PTR value, SIZE_T alignment)
{
    return (value + (alignment - 1)) & ~(ULONG_PTR)(alignment - 1);
}

/* Is 'alignment' a non-zero power of two? */
static BOOL IsPowerOfTwo(SIZE_T alignment)
{
    return alignment != 0 && (alignment & (alignment - 1)) == 0;
}

/* Recover the header that sits immediately before a user pointer. */
static ALIGNED_HEADER *AlignedHeaderOf(PVOID userPtr)
{
    return (ALIGNED_HEADER *)((ULONG_PTR)userPtr - sizeof(ALIGNED_HEADER));
}

PVOID __cdecl ExMsvcrt_aligned_offset_malloc(SIZE_T size, SIZE_T alignment, SIZE_T offset)
{
    SIZE_T headroom;
    PVOID raw;
    ULONG_PTR userAddr;
    ALIGNED_HEADER *header;

    if (!IsPowerOfTwo(alignment))
        return NULL;

    /* Worst case: alignment-1 bytes of slack plus space for the header. */
    headroom = alignment - 1 + sizeof(ALIGNED_HEADER);
    raw = HeapAlloc(GetProcessHeap(), 0, size + headroom);
    if (raw == NULL)
        return NULL;

    /* Choose the user address so that (userAddr + offset) is aligned, leaving
       room before it for the header. */
    userAddr = AlignUp((ULONG_PTR)raw + sizeof(ALIGNED_HEADER) + offset, alignment) - offset;
    header = AlignedHeaderOf((PVOID)userAddr);
    header->raw  = raw;
    header->size = size;
    return (PVOID)userAddr;
}

PVOID __cdecl ExMsvcrt_aligned_malloc(SIZE_T size, SIZE_T alignment)
{
    return ExMsvcrt_aligned_offset_malloc(size, alignment, 0);
}

VOID __cdecl ExMsvcrt_aligned_free(PVOID memblock)
{
    if (memblock != NULL)
        HeapFree(GetProcessHeap(), 0, AlignedHeaderOf(memblock)->raw);
}

PVOID __cdecl ExMsvcrt_aligned_offset_realloc(PVOID memblock, SIZE_T size,
                                             SIZE_T alignment, SIZE_T offset)
{
    PVOID fresh;
    SIZE_T oldSize, copy;

    if (memblock == NULL)
        return ExMsvcrt_aligned_offset_malloc(size, alignment, offset);
    if (size == 0) { ExMsvcrt_aligned_free(memblock); return NULL; }

    /* The recorded payload size lets us copy exactly the bytes that are known
       to belong to the old block -- the smaller of the old and new sizes. */
    oldSize = AlignedHeaderOf(memblock)->size;
    fresh = ExMsvcrt_aligned_offset_malloc(size, alignment, offset);
    if (fresh != NULL) {
        BYTE *d = (BYTE *)fresh;
        const BYTE *s = (const BYTE *)memblock;
        SIZE_T i;
        copy = (oldSize < size) ? oldSize : size;
        for (i = 0; i < copy; i++) d[i] = s[i];
        ExMsvcrt_aligned_free(memblock);
    }
    return fresh;
}

PVOID __cdecl ExMsvcrt_aligned_realloc(PVOID memblock, SIZE_T size, SIZE_T alignment)
{
    return ExMsvcrt_aligned_offset_realloc(memblock, size, alignment, 0);
}

/*===========================================================================
  _set_SSE2_enable: toggle the C runtime's use of SSE2 in its math routines
  and return the previous setting.

  Windows 2000's msvcrt predates SSE2 math, so there is no alternate code path
  to switch; the honest behaviour on this platform is to remember the requested
  flag and report the prior value, which is exactly what callers observe. The
  flag is stored per process.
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

  Each returns the number of characters a corresponding printf would produce,
  which callers use to size a buffer before formatting. They run the shared
  engine with no output buffer, so only the length is computed. The "v" forms
  take an existing argument list; the others start one from their varargs.
===========================================================================*/
int __cdecl ExMsvcrt_vscprintf(const char *format, char *argptr)
{
    return ExCoreFormatA(NULL, 0, format, argptr);
}

int __cdecl ExMsvcrt_vscwprintf(const WCHAR *format, char *argptr)
{
    return ExCoreFormatW(NULL, 0, format, argptr);
}

int __cdecl ExMsvcrt_scprintf(const char *format, ...)
{
    __builtin_va_list va;
    int result;
    __builtin_va_start(va, format);
    result = ExCoreFormatA(NULL, 0, format, (char *)va);
    __builtin_va_end(va);
    return result;
}

int __cdecl ExMsvcrt_scwprintf(const WCHAR *format, ...)
{
    __builtin_va_list va;
    int result;
    __builtin_va_start(va, format);
    result = ExCoreFormatW(NULL, 0, format, (char *)va);
    __builtin_va_end(va);
    return result;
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
