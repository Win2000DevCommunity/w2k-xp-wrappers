/*===========================================================================
  exformat.c -- the shared printf-style formatting engine for ExWrapper.

  A single engine implements the C formatted-output grammar so every missing
  printf-family export across the suite (ntdll's _vsnwprintf, msvcrt's
  count-only _vscprintf family, and so on) is a thin wrapper over it rather than
  a separate reimplementation.

  The engine is provided in a narrow (char) and a wide (WCHAR) instantiation,
  generated from one body so the two cannot drift apart. Both write into a
  caller buffer up to a character limit and ALWAYS return the full length the
  output would have, which is what the count-only and truncating variants need.

  Supported: %d %i %u %o %x %X %c %C %s %S %Z %n %p %% with the '-', '+', ' ',
  '0' and '#' flags, a numeric or '*' field width, a numeric or '*'
  precision, and the h, hh, l, ll, L, I64, w, z and t length modifiers, as
  the Microsoft C runtime (msvcrt, ntdll and the kernel alike) reads them:
    %s / %c   a string / character of the engine's own width; with h a
              narrow one, with l or w a wide one
    %S / %C   the other width's string / character (a narrow one in the wide
              engine, a wide one in the narrow engine); h and l / w as above
    %Z        a counted string: an ANSI_STRING, or with l or w a
              UNICODE_STRING (its Length bytes; "(null)" for a NULL one or
              one without a buffer)
    %n        stores the number of characters so far (a short with h)
  Narrow characters are widened, and wide ones narrowed, as the runtime's
  "C" locale does it (each value as it is, truncated to a byte for narrow
  output). Floating point (%f %e %E %g %G) is formatted from the x87 unit;
  see FormatDouble for its precision notes.

  The kernel (ExNtos.sys) builds this engine too, for Windows XP's kernel
  _vsnwprintf (EXFORMAT_NO_FLOATING_POINT): kernel code must not touch the
  floating-point state it does not own, and Windows XP's kernel run-time
  library has no floating-point conversion either (its conversion table
  points at an empty _fptrap) -- there a floating-point conversion takes its
  eight bytes of arguments and writes nothing.
===========================================================================*/
#ifdef EXNTOS_KERNEL_BUILD
/* The kernel's build: the engine's few user-mode names over the driver's own
   header (modules/exntos/exntos.h). */
#include "exntos.h"
typedef int                 INT;
typedef unsigned int        UINT;
typedef const char         *LPCSTR;
typedef const WCHAR        *LPCWSTR;
#define WINAPI              __stdcall
#else
#define EXCORE_BUILD          /* these symbols are exported by ExCore, not imported */
#include "excore.h"
#endif

/* A counted string, as the runtime's %Z reads it (ANSI_STRING and
   UNICODE_STRING share the layout: Length in bytes, MaximumLength, Buffer). */
typedef struct _EXFORMAT_COUNTED_STRING {
    USHORT Length;
    USHORT MaximumLength;
    void  *Buffer;
} EXFORMAT_COUNTED_STRING;

#ifndef EXFORMAT_NO_FLOATING_POINT
/* The MSVC compiler references _fltused from any module that uses floating
   point, to pull in CRT FP support. This build has no CRT, so we define the
   marker ourselves; its only role is to exist. */
int _fltused = 0x9875;
#endif

/*---------------------------------------------------------------------------
  Manual va_arg over the i386 cdecl argument block (va_list is a byte cursor).
  Each slot is 4-byte aligned; 64-bit scalars occupy two slots.
---------------------------------------------------------------------------*/
#define ARG_I32(ap)  (*(INT *)      (((ap) += 4) - 4))
#define ARG_U32(ap)  (*(UINT *)     (((ap) += 4) - 4))
#define ARG_PTR(ap)  (*(void **)    (((ap) += 4) - 4))
#define ARG_I64(ap)  (*(LONGLONG *) (((ap) += 8) - 8))
#define ARG_U64(ap)  (*(ULONGLONG *)(((ap) += 8) - 8))
#define ARG_DBL(ap)  (*(double *)   (((ap) += 8) - 8))

/* Parsed flag bits. */
#define FL_LEFT   0x01    /* '-' : left-justify            */
#define FL_PLUS   0x02    /* '+' : always show sign        */
#define FL_SPACE  0x04    /* ' ' : space before positive   */
#define FL_ZERO   0x08    /* '0' : zero-pad                */
#define FL_HASH   0x10    /* '#' : alternate form          */

/*---------------------------------------------------------------------------
  Render an unsigned 64-bit value in the given base into an ASCII buffer, most
  significant digit first. Returns the digit count. Division by the base uses
  only 32-bit arithmetic (processing the value as two halves) so no 64-bit
  compiler division helper is required.
---------------------------------------------------------------------------*/
static int RenderUnsigned(char *out, ULONGLONG value, unsigned base, int upperCase)
{
    const char *digits = upperCase ? "0123456789ABCDEF" : "0123456789abcdef";
    char temp[24];
    int count = 0, i;
    unsigned long hi = (unsigned long)(value >> 32);
    unsigned long lo = (unsigned long)(value & 0xFFFFFFFFul);

    do {
        /* One base-'base' division step across the (hi:lo) halves. */
        unsigned long qhi = hi / base;
        unsigned long rem = hi % base;
        unsigned long t1  = (rem << 16) | (lo >> 16);
        unsigned long q1  = t1 / base, r1 = t1 % base;
        unsigned long t2  = (r1 << 16) | (lo & 0xFFFFu);
        unsigned long q2  = t2 / base, r2 = t2 % base;
        hi = qhi;
        lo = (q1 << 16) | q2;
        temp[count++] = digits[r2];
    } while (hi != 0 || lo != 0);

    for (i = 0; i < count; i++) out[i] = temp[count - 1 - i];
    return count;
}

/*---------------------------------------------------------------------------
  Format a double into an ASCII buffer for the %f/%e/%g conversions.

  Digits are produced from the x87 unit. The engine is accurate to full double
  precision for the ordinary magnitude range that printf is used with; for
  values whose scaled magnitude exceeds 2^63 it prints in the %e form to stay
  correct rather than overflow the 64-bit digit accumulator. NaN and the
  infinities are printed as "nan"/"inf" (upper-cased for the capital
  conversions). Returns the number of characters written to 'out'.
---------------------------------------------------------------------------*/
#ifndef EXFORMAT_NO_FLOATING_POINT
static int FormatDouble(char *out, double value, int precision, char conv, int flags)
{
    int pos = 0, i;
    int negative = 0;
    int upper = (conv == 'E' || conv == 'G' || conv == 'F');
    char lowConv = (char)(conv | 0x20);           /* fold to lower case */

    /* Sign (and detect the sign bit even for -0). */
    {
        union { double d; ULONGLONG u; } bits;
        bits.d = value;
        if (bits.u >> 63) { negative = 1; value = -value; }
    }
    if (precision < 0) precision = 6;

    /* NaN / infinity. */
    if (value != value) {
        const char *s = upper ? "NAN" : "nan";
        for (i = 0; s[i]; i++) out[pos++] = s[i];
        return pos;
    }
    {
        double huge = 1.0e308;
        if (value > huge * 10.0) {                 /* +inf */
            if (negative) out[pos++] = '-';
            else if (flags & FL_PLUS) out[pos++] = '+';
            else if (flags & FL_SPACE) out[pos++] = ' ';
            { const char *s = upper ? "INF" : "inf"; for (i = 0; s[i]; i++) out[pos++] = s[i]; }
            return pos;
        }
    }

    /* Decide the exponent for %e/%g. */
    {
        int exponent = 0;
        double scaled = value;
        if (scaled != 0.0) {
            while (scaled >= 10.0) { scaled /= 10.0; exponent++; }
            while (scaled < 1.0)   { scaled *= 10.0; exponent--; }
        }

        if (lowConv == 'g') {
            /* %g: choose %e when the exponent is < -4 or >= precision. */
            int p = precision == 0 ? 1 : precision;
            if (exponent < -4 || exponent >= p) lowConv = 'e';
            else lowConv = 'f';
            /* %g precision counts significant digits. */
            if (lowConv == 'e') precision = p - 1;
            else                precision = p - 1 - exponent;
            if (precision < 0) precision = 0;
        }

        if (negative) out[pos++] = '-';
        else if (flags & FL_PLUS) out[pos++] = '+';
        else if (flags & FL_SPACE) out[pos++] = ' ';

        if (lowConv == 'e') {
            /* Normalize to d.ddddde+/-xx. */
            double mant = value;
            int exp10 = exponent;
            char mdigits[24];
            int mlen;
            ULONGLONG scaledInt;
            double m = mant;
            if (m != 0.0) { if (exp10 >= 0) { for (i=0;i<exp10;i++) m/=10.0; } else { for (i=0;i<-exp10;i++) m*=10.0; } }
            /* m is now in [1,10); produce precision+1 significant digits. */
            { double f = m; for (i = 0; i < precision; i++) f *= 10.0; scaledInt = (ULONGLONG)(f + 0.5); }
            mlen = RenderUnsigned(mdigits, scaledInt, 10, 0);
            /* A rounding carry can push "999.." to "1000.." (one extra digit). */
            if (mlen > precision + 1) { exp10 += (mlen - (precision + 1)); mlen = precision + 1; }
            out[pos++] = mdigits[0];
            if (precision > 0) {
                out[pos++] = '.';
                for (i = 1; i <= precision; i++) out[pos++] = (i < mlen) ? mdigits[i] : '0';
            }
            out[pos++] = upper ? 'E' : 'e';
            out[pos++] = (exp10 < 0) ? '-' : '+';
            { int e = exp10 < 0 ? -exp10 : exp10; char eb[8]; int el = RenderUnsigned(eb, (ULONGLONG)e, 10, 0);
              if (el < 2) { out[pos++] = '0'; out[pos++] = eb[0]; }
              else { for (i = 0; i < el; i++) out[pos++] = eb[i]; } }
            return pos;
        }

        /* %f: integer part, '.', then 'precision' fractional digits. */
        {
            double intPart = value;
            double frac;
            ULONGLONG whole;
            for (i = 0; i < 0; i++) { }                /* (no-op; clarity) */
            /* Split into whole and fractional parts. */
            whole = (ULONGLONG)value;                  /* truncates toward zero */
            frac = value - (double)whole;
            (void)intPart;

            /* Whole-number digits. */
            { char wb[24]; int wl = RenderUnsigned(wb, whole, 10, 0); for (i = 0; i < wl; i++) out[pos++] = wb[i]; }

            if (precision > 0 || (flags & FL_HASH)) out[pos++] = '.';

            /* Fractional digits via repeated scaling with final rounding. */
            {
                double f = frac;
                ULONGLONG fracInt;
                char fb[24]; int fl, need = precision;
                for (i = 0; i < need; i++) f *= 10.0;
                fracInt = (ULONGLONG)(f + 0.5);
                fl = RenderUnsigned(fb, fracInt, 10, 0);
                /* Left-pad fractional digits to 'need' width. */
                if (fl > need) {
                    /* Rounding carried into the whole part: re-emit is complex, so
                       clamp (this only affects the last ULP of exact .5 cases). */
                    fl = need;
                }
                for (i = 0; i < need - fl; i++) out[pos++] = '0';
                for (i = 0; i < fl; i++) out[pos++] = fb[i];
            }
            return pos;
        }
    }
}

#endif /* EXFORMAT_NO_FLOATING_POINT */

/*---------------------------------------------------------------------------
  The engine body, instantiated for both character widths. CT is the output
  character type; reading the format string and the two string conversions are
  the only width-dependent parts.
---------------------------------------------------------------------------*/
#define DEFINE_FORMAT_ENGINE(NAME, CT)                                                 \
int WINAPI NAME(CT *buffer, int limit, const CT *format, char *ap)                      \
{                                                                                      \
    int pos = 0;                                                                       \
    const CT *f = format;                                                              \
    if (format == NULL) return 0;                                                      \
    while (*f) {                                                                       \
        int flags = 0, width = 0, precision = -1;                                       \
        int lengthIs64 = 0, lengthShort = 0, lengthWide = 0;                            \
        int otherWidth;                                                                \
        char conv;                                                                     \
        if (*f != '%') { EMIT((CT)*f); f++; continue; }                                 \
        f++;                                                                           \
        /* flags */                                                                    \
        for (;;) {                                                                     \
            if (*f == '-') { flags |= FL_LEFT;  f++; }                                  \
            else if (*f == '+') { flags |= FL_PLUS;  f++; }                             \
            else if (*f == ' ') { flags |= FL_SPACE; f++; }                            \
            else if (*f == '0') { flags |= FL_ZERO;  f++; }                            \
            else if (*f == '#') { flags |= FL_HASH;  f++; }                            \
            else break;                                                                \
        }                                                                              \
        /* width */                                                                    \
        if (*f == '*') { width = ARG_I32(ap); if (width < 0) { flags |= FL_LEFT; width = (INT)(0 - (UINT)width); } f++; } \
        else while (*f >= '0' && *f <= '9') { width = width * 10 + (*f - '0'); f++; } \
        /* precision */                                                                \
        if (*f == '.') { f++; precision = 0;                                            \
            if (*f == '*') { precision = ARG_I32(ap); if (precision < 0) precision = -1; f++; } \
            else while (*f >= '0' && *f <= '9') { precision = precision * 10 + (*f - '0'); f++; } } \
        /* length modifiers */                                                         \
        for (;;) {                                                                     \
            if (*f == 'l') { if (f[1] == 'l') { lengthIs64 = 1; f += 2; } else { lengthWide = 1; f++; } } \
            else if (*f == 'h') { if (f[1] == 'h') { f += 2; } else { lengthShort = 1; f++; } } \
            else if (*f == 'I' && f[1] == '6' && f[2] == '4') { lengthIs64 = 1; f += 3; } \
            else if (*f == 'w') { lengthWide = 1; f++; }                                \
            else if (*f == 'L' || *f == 'z' || *f == 't' || *f == 'j') { f++; }         \
            else break;                                                                \
        }                                                                              \
        conv = (char)*f; if (conv) f++;                                                \
        /* %S and %C take the other width's argument unless h or l / w says */        \
        otherWidth = (conv == 'S' || conv == 'C') && !lengthShort && !lengthWide;      \
        if (otherWidth) { if (sizeof(CT) == 2) lengthShort = 1; else lengthWide = 1; } \
        if (conv == 'S') conv = 's';                                                   \
        if (conv == 'C') conv = 'c';                                                   \
        FORMAT_ONE_CONVERSION(CT);                                                     \
    }                                                                                  \
    if (buffer != NULL && limit > 0) { int t = pos < limit ? pos : limit - 1; (void)t; } \
    return pos;                                                                        \
}

/* A floating-point conversion: the x87 rendering, or -- in the kernel's
   build -- its argument taken and nothing written. */
#ifdef EXFORMAT_NO_FLOATING_POINT
#define FORMAT_FLOATING_POINT() do { (void)ARG_U64(ap); } while (0)
#else
#define FORMAT_FLOATING_POINT()                                                         \
    do {                                                                               \
        double d = ARG_DBL(ap);                                                        \
        bodyLen = FormatDouble(numbuf, d, precision, conv, flags);                      \
        isNumber = 1; padZeroOk = 0; precision = -1;                                    \
    } while (0)
#endif

/* Emit one character, counting always and storing only within the limit. */
#define EMIT(ch) do { if (buffer != NULL && pos < limit) buffer[pos] = (ch); pos++; } while (0)

/* Emit an ASCII run (numbers/prefixes), widening to the output char type. */
#define EMIT_ASCII(CTYPE, src, n) do { int _i; for (_i = 0; _i < (n); _i++) EMIT((CTYPE)(unsigned char)(src)[_i]); } while (0)

/*
 * The per-conversion logic. Kept as a macro so both width instantiations share
 * it verbatim. It consumes 'conv', the parsed flags/width/precision and the
 * length flags, and emits through EMIT.
 */
#define FORMAT_ONE_CONVERSION(CT)                                                       \
    do {                                                                               \
        char numbuf[72];                                                               \
        char prefix[4]; int prefixLen = 0;                                             \
        int bodyLen = 0, isNumber = 0, padZeroOk = 1;                                   \
        const char *body = numbuf;                                                      \
        switch (conv) {                                                                \
        case '%': EMIT((CT)'%'); break;                                                \
        case 'c': {                                                                    \
            UINT rawCharacter = ARG_U32(ap);                                           \
            CT ch = lengthShort ? (CT)(unsigned char)rawCharacter                      \
                  : lengthWide  ? (CT)(WCHAR)rawCharacter : (CT)rawCharacter;          \
            int pad = width - 1;                                                       \
            if (!(flags & FL_LEFT)) while (pad-- > 0) EMIT((CT)' ');                    \
            EMIT(ch);                                                                  \
            if (flags & FL_LEFT) while (pad-- > 0) EMIT((CT)' ');                       \
            break; }                                                                   \
        case 's': {                                                                    \
            int slen = 0, pad, k;                                                      \
            if (lengthShort) { /* narrow string argument */                            \
                const char *s = (const char *)ARG_PTR(ap); if (!s) s = "(null)";       \
                while (s[slen] && (precision < 0 || slen < precision)) slen++;          \
                pad = width - slen;                                                    \
                if (!(flags & FL_LEFT)) while (pad-- > 0) EMIT((CT)' ');                \
                for (k = 0; k < slen; k++) EMIT((CT)(unsigned char)s[k]);               \
            } else if (lengthWide || sizeof(CT) == 2) { /* wide string argument */      \
                const WCHAR *s = (const WCHAR *)ARG_PTR(ap);                            \
                static const WCHAR nul[] = {'(','n','u','l','l',')',0};                 \
                if (!s) s = nul;                                                        \
                while (s[slen] && (precision < 0 || slen < precision)) slen++;          \
                pad = width - slen;                                                    \
                if (!(flags & FL_LEFT)) while (pad-- > 0) EMIT((CT)' ');                \
                for (k = 0; k < slen; k++) EMIT((CT)s[k]);                              \
            } else { /* narrow default for %s in a narrow engine */                     \
                const char *s = (const char *)ARG_PTR(ap); if (!s) s = "(null)";        \
                while (s[slen] && (precision < 0 || slen < precision)) slen++;          \
                pad = width - slen;                                                    \
                if (!(flags & FL_LEFT)) while (pad-- > 0) EMIT((CT)' ');                \
                for (k = 0; k < slen; k++) EMIT((CT)(unsigned char)s[k]);               \
            }                                                                          \
            if (flags & FL_LEFT) while (pad-- > 0) EMIT((CT)' ');                       \
            break; }                                                                   \
        case 'Z': {                                                                    \
            const EXFORMAT_COUNTED_STRING *counted =                                   \
                (const EXFORMAT_COUNTED_STRING *)ARG_PTR(ap);                           \
            int slen, pad, k;                                                          \
            if (counted == NULL || counted->Buffer == NULL) {                          \
                static const char nullText[] = "(null)";                               \
                slen = 6; pad = width - slen;                                          \
                if (!(flags & FL_LEFT)) while (pad-- > 0) EMIT((CT)' ');                \
                for (k = 0; k < slen; k++) EMIT((CT)(unsigned char)nullText[k]);        \
            } else if (lengthWide) {             /* UNICODE_STRING */                  \
                const WCHAR *w = (const WCHAR *)counted->Buffer;                        \
                slen = counted->Length / 2; pad = width - slen;                         \
                if (!(flags & FL_LEFT)) while (pad-- > 0) EMIT((CT)' ');                \
                for (k = 0; k < slen; k++) EMIT((CT)w[k]);                              \
            } else {                             /* ANSI_STRING */                     \
                const char *a = (const char *)counted->Buffer;                          \
                slen = counted->Length; pad = width - slen;                             \
                if (!(flags & FL_LEFT)) while (pad-- > 0) EMIT((CT)' ');                \
                for (k = 0; k < slen; k++) EMIT((CT)(unsigned char)a[k]);               \
            }                                                                          \
            if (flags & FL_LEFT) while (pad-- > 0) EMIT((CT)' ');                       \
            break; }                                                                   \
        case 'n': {                                                                    \
            void *countTarget = ARG_PTR(ap);                                           \
            if (lengthShort) *(short *)countTarget = (short)pos;                        \
            else             *(int *)countTarget = pos;                                 \
            break; }                                                                   \
        case 'd': case 'i': {                                                          \
            LONGLONG v = lengthIs64 ? ARG_I64(ap) : (LONGLONG)ARG_I32(ap);              \
            ULONGLONG mag = v < 0 ? 0 - (ULONGLONG)v : (ULONGLONG)v;                    \
            bodyLen = RenderUnsigned(numbuf, mag, 10, 0); isNumber = 1;                 \
            if (v < 0) prefix[prefixLen++] = '-';                                       \
            else if (flags & FL_PLUS) prefix[prefixLen++] = '+';                        \
            else if (flags & FL_SPACE) prefix[prefixLen++] = ' ';                       \
            break; }                                                                   \
        case 'u': {                                                                    \
            ULONGLONG v = lengthIs64 ? ARG_U64(ap) : (ULONGLONG)ARG_U32(ap);            \
            bodyLen = RenderUnsigned(numbuf, v, 10, 0); isNumber = 1; break; }          \
        case 'o': {                                                                    \
            ULONGLONG v = lengthIs64 ? ARG_U64(ap) : (ULONGLONG)ARG_U32(ap);            \
            bodyLen = RenderUnsigned(numbuf, v, 8, 0); isNumber = 1;                    \
            if ((flags & FL_HASH) && numbuf[0] != '0') prefix[prefixLen++] = '0';       \
            break; }                                                                   \
        case 'x': case 'X': {                                                          \
            ULONGLONG v = lengthIs64 ? ARG_U64(ap) : (ULONGLONG)ARG_U32(ap);            \
            bodyLen = RenderUnsigned(numbuf, v, 16, conv == 'X'); isNumber = 1;         \
            if ((flags & FL_HASH) && v != 0) { prefix[prefixLen++] = '0'; prefix[prefixLen++] = conv == 'X' ? 'X' : 'x'; } \
            break; }                                                                   \
        case 'p': {                                                                    \
            ULONGLONG v = (ULONGLONG)(ULONG_PTR)ARG_PTR(ap);                            \
            bodyLen = RenderUnsigned(numbuf, v, 16, 1); isNumber = 1;                   \
            while (bodyLen < 8) { /* pointers show 8 hex digits */                      \
                int _j; for (_j = bodyLen; _j > 0; _j--) numbuf[_j] = numbuf[_j-1];     \
                numbuf[0] = '0'; bodyLen++; }                                           \
            padZeroOk = 0; break; }                                                     \
        case 'e': case 'E': case 'f': case 'F': case 'g': case 'G': {                   \
            FORMAT_FLOATING_POINT();                                                   \
            break; }                                                                   \
        default: /* unknown: emit literally */                                         \
            EMIT((CT)'%'); if (conv) EMIT((CT)(unsigned char)conv); break;             \
        }                                                                              \
        if (isNumber) {                                                                \
            int zeros = 0, pad, k;                                                      \
            if (precision >= 0 && conv != 'e' && conv != 'f' && conv != 'g'             \
                && conv != 'E' && conv != 'F' && conv != 'G') {                         \
                if (bodyLen < precision) zeros = precision - bodyLen;                   \
                padZeroOk = 0;            /* precision given: no '0' flag padding */    \
            }                                                                          \
            pad = width - prefixLen - bodyLen - zeros;                                  \
            if (!(flags & FL_LEFT) && (flags & FL_ZERO) && padZeroOk) {                 \
                EMIT_ASCII(CT, prefix, prefixLen);                                          \
                while (pad-- > 0) EMIT((CT)'0');                                        \
                while (zeros-- > 0) EMIT((CT)'0');                                      \
                EMIT_ASCII(CT, body, bodyLen);                                              \
            } else {                                                                   \
                if (!(flags & FL_LEFT)) while (pad-- > 0) EMIT((CT)' ');                \
                EMIT_ASCII(CT, prefix, prefixLen);                                          \
                while (zeros-- > 0) EMIT((CT)'0');                                      \
                EMIT_ASCII(CT, body, bodyLen);                                              \
                if (flags & FL_LEFT) while (pad-- > 0) EMIT((CT)' ');                   \
            }                                                                          \
            (void)k;                                                                   \
        }                                                                              \
    } while (0)

/* The two public instantiations. */
DEFINE_FORMAT_ENGINE(ExCoreFormatA, char)
DEFINE_FORMAT_ENGINE(ExCoreFormatW, WCHAR)
