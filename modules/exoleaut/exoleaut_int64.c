/*===========================================================================
  exoleaut_int64.c -- Windows XP's 64-bit integer conversion functions for
                      OLE Automation (VT_I8 / VT_UI8) on Windows 2000.

  Windows XP's oleaut32 5.1 added 56 exports that convert between the 64-bit
  integer types and every other Automation type; Windows 2000's oleaut32
  2.40 has none of them. The augmented oleaut32 forwards each one here by
  name AND at XP's own ordinal (329, 333-349, 360-379, 425-441: all free in
  the Windows 2000 export table), since programs import oleaut32 by ordinal
  as often as by name.

  Every function below is transcribed from Windows XP SP3 oleaut32.dll
  5.1.2600.5512 (Ghidra, the instruction listing where the decompiler loses
  detail), including its range limits, its rounding (round half to even,
  through the x87 unit as XP does it) and its quirks:

    * VarI8FromR8 / R4 / Date accept only -2^62 <= x < 2^62; anything else,
      NaN included, is DISP_E_OVERFLOW.
    * VarUI8FromR8 accepts -0.5 <= x < 2^64.
    * VarCyFromI8 accepts |x| < 922 337 203 685 477 (strict on both sides).
    * VarUI8FromCy and VarCyFromUI8 go through a double (VarR8FromCy /
      VarCyFromR8), and VarI8FromDec / VarUI8FromDec with a non-zero scale
      go through XP's own DECIMAL-to-double arithmetic (VarR8FromDec).
    * VarUI8FromBool sign-extends (VARIANT_TRUE -> 0xFFFFFFFFFFFFFFFF): XP
      exports VarI8FromI2 under that name too.
    * VarI8FromStr parses through VarParseNumFromStr and does its own digit
      arithmetic (at most 19 integer digits; hexadecimal/octal up to 65
      bits, wrapping); VarUI8FromStr follows XP's VarNumFromParseNum for a
      VT_UI8 request (up to 20 digits, the 20-digit form only from
      10 000 000 000 000 000 000 upward, no rounding of a 20-digit value, no
      rounding of a 10-digit value that starts with 4).

  Where this implementation deliberately differs from XP SP3 -- five XP
  defects that produce wrong numbers, not errors:
    1. VarBstrFromI8 (without LOCALE_USE_NLS) formats a negative number
       from its low 32 bits only: XP turns -4294967297 into "-1" and
       -4294967296 into "-0". Here every value is formatted in full.
    2. VarUI8FromR8 converts the integer part with a SIGNED truncation, so
       every value from 2^63 to 2^64 comes out as 9223372036854775808. Here
       those values convert exactly.
    3. VarUI8FromDec (scale 0) returns the magnitude of a negative DECIMAL
       whose upper or lower 32 bits are zero (-5 -> 5). Here a negative
       non-zero DECIMAL is DISP_E_OVERFLOW, as for every other negative
       value.
    4. VarI8FromCy (0x7716e1a6) decides its rounding from a remainder whose
       upper half it computes from zero instead of from the amount's upper
       32 bits (XOR ECX,ECX / SUB / SBB ECX), so the remainder is right only
       for amounts from 0 to 429 496.7295. Every negative amount and every
       larger one comes out one step further from zero than its truncation:
       -1 -> -2, -0.4 -> -1, -2.5 -> -3, 500 000 -> 500 001. Here the
       remainder is exact and XP's own rule (round half to even) is
       applied, so VarI8FromCy agrees with VarI4FromCy -- Windows 2000's and
       XP's -- wherever both are defined.
    5. LOCALE_USE_NLS for en-US (0x0409) with LOCALE_NOUSEROVERRIDE: XP's
       oleaut32 does not read that one locale record from the locale but
       copies a built-in one (0x7713ce08). The built-in copy is Windows
       2000's, byte for byte (Windows 2000 0x779bc638), laid out for
       Windows 2000's record, which has no negative-number-order field;
       XP's record gained one at +0x44, in front of the digit count, so XP
       takes en-US's digit count (2) as the order and writes negative
       numbers as "- 1,234" instead of en-US's "-1,234". Here the record is
       read from the locale, as XP reads it for every other locale and
       flag combination (en-US with user overrides gives "-1,234" on XP).
  test/oleauti8test.c keeps these inputs out of the XP comparison and checks
  the correct values instead.

  Floating-point conversions run the same x87 instruction sequences as XP
  (FILD/FISTP under the thread's own precision control, and the truncating
  rounding mode for _ftol), so a result is bit-for-bit XP's.

  The freestanding build links no C runtime, hence no 64-bit division
  routine (__aulldiv & co.): the two places that divide a 64-bit value do it
  in 32-bit pieces (DivideUnsigned64).
===========================================================================*/
#include "exoleaut_private.h"

__declspec(dllimport) int     WINAPI GetLocaleInfoW(LCID lcid, ULONG type, WCHAR *buffer, int length);
__declspec(dllimport) int     WINAPI GetLocaleInfoA(LCID lcid, ULONG type, CHAR *buffer, int length);
__declspec(dllimport) LCID    WINAPI GetUserDefaultLCID(void);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName);

typedef struct _NUMBERFMTW {
    UINT   NumDigits;
    UINT   LeadingZero;
    UINT   Grouping;
    WCHAR *lpDecimalSep;
    WCHAR *lpThousandSep;
    UINT   NegativeOrder;
} NUMBERFMTW;
__declspec(dllimport) int WINAPI GetNumberFormatW(LCID lcid, DWORD flags, LPCWSTR value, const NUMBERFMTW *format,
                                                  WCHAR *buffer, int length);

/* GetLocaleInfo types the LOCALE_USE_NLS formatting reads. */
#define LOCALE_SDECIMAL      0x0000000E
#define LOCALE_STHOUSAND     0x0000000F
#define LOCALE_SGROUPING     0x00000010
#define LOCALE_ILZERO        0x00000012
#define LOCALE_INEGNUMBER    0x00001010

/* SetVarConversionLocaleSetting(2): the conversions ignore user overrides. */
#define VAR_CONVERSION_SETTING_NO_USER_OVERRIDE 2

#define INT64_LOWEST          ((LONGLONG)0x8000000000000000ULL)
#define TWO_TO_THE_62         4611686018427387904.0
#define TWO_TO_THE_63         9223372036854775808.0
#define TWO_TO_THE_64         18446744073709551616.0
#define DATE_UPPER_LIMIT      2958466     /* VarDateFromI8: value <  2958466 */
#define DATE_LOWER_LIMIT      (-657435)   /* VarDateFromI8: value > -657435  */
#define CY_INTEGER_LIMIT      922337203685477LL   /* |value| < this -> CY */
#define DECIMAL_MAXIMUM_SCALE 28

/*===========================================================================
  x87 primitives: the instruction sequences XP's code runs. They are kept
  out of line, so no floating-point value of a caller is ever on the x87
  stack while they run.
===========================================================================*/

/* oleaut32's _ftol: truncate toward zero with FISTP under a temporarily
   truncating control word; NaN and out-of-range give 0x8000000000000000
   (the x87 "integer indefinite"), as on XP. */
static __attribute__((noinline)) LONGLONG X87TruncateToInt64(double value)
{
    unsigned short savedControlWord, truncatingControlWord;
    LONGLONG result;
    __asm__ __volatile__("fnstcw %0" : "=m"(savedControlWord));
    truncatingControlWord = (unsigned short)(savedControlWord | 0x0C00);
    __asm__ __volatile__("fldcw %1\n\t"
                         "fldl %2\n\t"
                         "fistpll %0\n\t"
                         "fldcw %3"
                         : "=m"(result)
                         : "m"(truncatingControlWord), "m"(value), "m"(savedControlWord));
    return result;
}

/* FILD + FSTP: a signed 64-bit integer to double / float, rounded by the
   x87 unit exactly as XP's VarR8FromI8 / VarR4FromI8 do. */
static __attribute__((noinline)) double X87Int64ToDouble(LONGLONG value)
{
    double result;
    __asm__ __volatile__("fildll %1\n\tfstpl %0" : "=m"(result) : "m"(value));
    return result;
}

static __attribute__((noinline)) float X87Int64ToFloat(LONGLONG value)
{
    float result;
    __asm__ __volatile__("fildll %1\n\tfstps %0" : "=m"(result) : "m"(value));
    return result;
}

/* XP's unsigned 64-bit -> double / float: the low 63 bits and the top bit
   loaded as two signed integers, the top one negated and added (FILD, FILD,
   FCHS, FADDP), then stored -- the sum rounded under the thread's precision
   control, then by the store, as on XP. */
static __attribute__((noinline)) double X87UnsignedInt64ToDouble(ULONGLONG value)
{
    LONGLONG lowBits = (LONGLONG)(value & 0x7FFFFFFFFFFFFFFFULL);
    LONGLONG topBit = (LONGLONG)(value & 0x8000000000000000ULL);
    double result;
    __asm__ __volatile__("fildll %1\n\t"
                         "fildll %2\n\t"
                         "fchs\n\t"
                         "faddp %%st, %%st(1)\n\t"
                         "fstpl %0"
                         : "=m"(result) : "m"(lowBits), "m"(topBit));
    return result;
}

static __attribute__((noinline)) float X87UnsignedInt64ToFloat(ULONGLONG value)
{
    LONGLONG lowBits = (LONGLONG)(value & 0x7FFFFFFFFFFFFFFFULL);
    LONGLONG topBit = (LONGLONG)(value & 0x8000000000000000ULL);
    float result;
    __asm__ __volatile__("fildll %1\n\t"
                         "fildll %2\n\t"
                         "fchs\n\t"
                         "faddp %%st, %%st(1)\n\t"
                         "fstps %0"
                         : "=m"(result) : "m"(lowBits), "m"(topBit));
    return result;
}

/* x87 FRNDINT toward zero: the integer part of a double (what modf
   returns), exact for every double. */
static __attribute__((noinline)) double X87IntegerPart(double value)
{
    unsigned short savedControlWord, truncatingControlWord;
    double result;
    __asm__ __volatile__("fnstcw %0" : "=m"(savedControlWord));
    truncatingControlWord = (unsigned short)(savedControlWord | 0x0C00);
    __asm__ __volatile__("fldcw %1\n\t"
                         "fldl %2\n\t"
                         "frndint\n\t"
                         "fstpl %0\n\t"
                         "fldcw %3"
                         : "=m"(result)
                         : "m"(truncatingControlWord), "m"(value), "m"(savedControlWord));
    return result;
}

/* XP's VarR8FromDec (oleaut32 0x7716a8d5), instruction for instruction: the
   96-bit magnitude as (low 64 bits [+ 2^64 when FILD read them as negative])
   + high 32 bits * 2^64, stored as a double, divided by the double 10^scale,
   then negated for a negative DECIMAL. Windows 2000's VarR8FromDec adds the
   terms in another order and divides without the intermediate store, which
   can differ in the last bit; the 64-bit conversions round on that bit. The
   caller has checked the scale (1 to 28) and the sign byte. */
static __attribute__((noinline)) double XpDecimalToDouble(const DECIMAL *value)
{
    static const double PowersOfTen[DECIMAL_MAXIMUM_SCALE + 1] = {
        1e0,  1e1,  1e2,  1e3,  1e4,  1e5,  1e6,  1e7,  1e8,  1e9,
        1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16, 1e17, 1e18, 1e19,
        1e20, 1e21, 1e22, 1e23, 1e24, 1e25, 1e26, 1e27, 1e28 };
    static const double TwoToThe64 = TWO_TO_THE_64;
    LONGLONG lowBits = (LONGLONG)(((ULONGLONG)value->Mid32 << 32) | value->Lo32);   /* FILD: signed */
    LONGLONG highBits = (LONGLONG)value->Hi32;                                        /* zero-extended */
    double magnitude, quotient;

    if ((LONG)value->Mid32 < 0) {
        __asm__ __volatile__("fildll %1\n\t"
                             "faddl %2\n\t"
                             "fildll %3\n\t"
                             "fmull %2\n\t"
                             "faddp %%st, %%st(1)\n\t"
                             "fstpl %0"
                             : "=m"(magnitude) : "m"(lowBits), "m"(TwoToThe64), "m"(highBits));
    } else {
        __asm__ __volatile__("fildll %1\n\t"
                             "fildll %2\n\t"
                             "fmull %3\n\t"
                             "faddp %%st, %%st(1)\n\t"
                             "fstpl %0"
                             : "=m"(magnitude) : "m"(lowBits), "m"(highBits), "m"(TwoToThe64));
    }
    __asm__ __volatile__("fldl %1\n\t"
                         "fdivrl %2\n\t"
                         "fstpl %0"
                         : "=m"(quotient) : "m"(PowersOfTen[value->scale]), "m"(magnitude));
    return value->sign ? -quotient : quotient;
}

/*---------------------------------------------------------------------------
  XP's two rounding routines (oleaut32 0x7716212e / 0x7716220a). Every
  difference they compute (x minus its integer part, and its double) is
  exact in binary floating point, so plain arithmetic reproduces them.
---------------------------------------------------------------------------*/

/* Signed: t = trunc(x); d = x - t; |d| == 0.5 with t even keeps t,
   otherwise t + trunc(2d) -- round half to even. (x is within +-2^62.) */
static LONGLONG RoundHalfEvenToInt64(double value)
{
    LONGLONG truncated = X87TruncateToInt64(value);
    double fraction = value - X87Int64ToDouble(truncated);
    double magnitude = fraction < 0 ? -fraction : fraction;
    if (magnitude == 0.5 && (truncated & 1) == 0) return truncated;
    return truncated + X87TruncateToInt64(fraction + fraction);
}

/* Unsigned: the integer part (modf) and the fraction; > 0.5 rounds up,
   < -0.5 down, +-0.5 toward the even neighbour. (x is -0.5 .. 2^64.)
   XP converts the integer part with the SIGNED _ftol, which turns every
   value from 2^63 up into 2^63; here those convert exactly (defect 2 in
   the file header). They have no fraction, so the rounding is unaffected. */
static ULONGLONG RoundHalfEvenToUInt64(double value)
{
    double integerPart = X87IntegerPart(value);
    double fraction = value - integerPart;
    ULONGLONG result;

    if (integerPart >= TWO_TO_THE_63)
        result = (ULONGLONG)X87TruncateToInt64(integerPart - TWO_TO_THE_63) + 0x8000000000000000ULL;
    else
        result = (ULONGLONG)X87TruncateToInt64(integerPart);

    if (fraction > 0.5) return result + 1;
    if (fraction == 0.5) return (result & 1) ? result + 1 : result;
    if (fraction < -0.5) return result - 1;
    if (fraction == -0.5) return (result & 1) ? result - 1 : result;
    return result;
}

/* *value / divisor, returning *value % divisor, for a divisor below 65536,
   in 32-bit arithmetic: the high word first, then the low word in two
   16-bit pieces (each partial dividend stays below divisor * 65536). */
static ULONG DivideUnsigned64(ULONGLONG *value, ULONG divisor)
{
    ULONG high = (ULONG)(*value >> 32), low = (ULONG)*value;
    ULONG quotientHigh = high / divisor;
    ULONG upperPiece = ((high % divisor) << 16) | (low >> 16);
    ULONG quotientUpper = upperPiece / divisor;
    ULONG lowerPiece = ((upperPiece % divisor) << 16) | (low & 0xFFFF);
    ULONG quotientLower = lowerPiece / divisor;
    *value = ((ULONGLONG)quotientHigh << 32) | ((quotientUpper << 16) | quotientLower);
    return lowerPiece % divisor;
}

/*===========================================================================
  To LONG64 (VarI8From...)
===========================================================================*/
HRESULT WINAPI ExOleautVarI8FromUI1(BYTE value, LONGLONG *result)          { *result = value; return S_OK; }
HRESULT WINAPI ExOleautVarI8FromI2(SHORT value, LONGLONG *result)          { *result = value; return S_OK; }
HRESULT WINAPI ExOleautVarI8FromI1(CHAR value, LONGLONG *result)           { *result = value; return S_OK; }
HRESULT WINAPI ExOleautVarI8FromUI2(USHORT value, LONGLONG *result)        { *result = value; return S_OK; }
HRESULT WINAPI ExOleautVarI8FromUI4(ULONG value, LONGLONG *result)         { *result = value; return S_OK; }
HRESULT WINAPI ExOleautVarI8FromBool(VARIANT_BOOL value, LONGLONG *result) { *result = value; return S_OK; }

HRESULT WINAPI ExOleautVarI8FromR8(double value, LONGLONG *result)
{
    /* NaN fails the first comparison (unordered), as XP's FCOMP / C0 test. */
    if (!(value >= -TWO_TO_THE_62) || !(value < TWO_TO_THE_62)) return DISP_E_OVERFLOW;
    *result = RoundHalfEvenToInt64(value);
    return S_OK;
}

HRESULT WINAPI ExOleautVarI8FromR4(float value, LONGLONG *result)   { return ExOleautVarI8FromR8(value, result); }
HRESULT WINAPI ExOleautVarI8FromDate(DATE value, LONGLONG *result)  { return ExOleautVarI8FromR8(value, result); }

/* CY -> LONG64: divide by 10 000 toward zero, then round half to even on
   the remainder -- XP's rule: (quotient & 1) + |remainder| > 5000 moves the
   quotient one step away from zero. XP computes that remainder wrongly for
   negative amounts and amounts of 429 496.7296 or more (defect 4 in the
   file header); here it is exact. Never overflows. */
HRESULT WINAPI ExOleautVarI8FromCy(CY value, LONGLONG *result)
{
    BOOL negative = value.int64 < 0;
    ULONGLONG quotient = negative ? (ULONGLONG)0 - (ULONGLONG)value.int64 : (ULONGLONG)value.int64;
    ULONG remainder = DivideUnsigned64(&quotient, 10000);
    if ((quotient & 1) + remainder > 5000) quotient++;
    *result = negative ? (LONGLONG)((ULONGLONG)0 - quotient) : (LONGLONG)quotient;
    return S_OK;
}

HRESULT WINAPI ExOleautVarI8FromUI8(ULONGLONG value, LONGLONG *result)
{
    if (value >= 0x8000000000000000ULL) return DISP_E_OVERFLOW;
    *result = (LONGLONG)value;
    return S_OK;
}

HRESULT WINAPI ExOleautVarI8FromDec(const DECIMAL *value, LONGLONG *result)
{
    ULONGLONG magnitude;

    if (value->scale > DECIMAL_MAXIMUM_SCALE || (value->sign & 0x7F) != 0) return E_INVALIDARG;
    if (value->scale != 0) return ExOleautVarI8FromR8(XpDecimalToDouble(value), result);
    if (value->Hi32 != 0) return DISP_E_OVERFLOW;
    magnitude = ((ULONGLONG)value->Mid32 << 32) | value->Lo32;
    if (magnitude < 0x8000000000000000ULL) {
        *result = value->sign ? -(LONGLONG)magnitude : (LONGLONG)magnitude;
        return S_OK;
    }
    if (magnitude == 0x8000000000000000ULL && value->sign) {
        *result = INT64_LOWEST;
        return S_OK;
    }
    return DISP_E_OVERFLOW;
}

/* String -> LONG64: XP's own digit arithmetic (oleaut32 0x77161f0b) over
   VarParseNumFromStr, which does the locale-aware parsing. */
HRESULT WINAPI ExOleautVarI8FromStr(LPCOLESTR text, LCID lcid, ULONG flags, LONGLONG *result)
{
    NUMPARSE numbers;
    BYTE digits[24];
    const BYTE *next = digits;
    ULONGLONG value = 0;
    HRESULT hr;

    numbers.cDig = 21;
    numbers.dwInFlags = NUMPRS_STD;
    hr = EX_CALL_NATIVE(VarParseNumFromStr, (text, lcid, flags, &numbers, digits), E_UNEXPECTED);
    if (EX_FAILED(hr)) return hr;

    if (numbers.nBaseShift == 0) {
        INT integerDigits = numbers.cDig + numbers.nPwr10;
        INT digitsLeft = numbers.cDig;
        if (integerDigits > 19) return DISP_E_OVERFLOW;
        if (integerDigits > 0) {
            while (integerDigits > 0 && digitsLeft > 0) {
                value = value * 10 + *next++;
                integerDigits--;
                digitsLeft--;
            }
            /* Digits used up before the integer part: the rest are trailing
               zeros (every digit is consumed, so nothing is rounded). */
            for (; integerDigits > 0; integerDigits--) value *= 10;
        }
        /* Round on the first dropped digit -- only when the integer part
           ended exactly at the digits: a value below 0.1 (integerDigits
           still negative) is 0 without rounding, as on XP. */
        if (digitsLeft > 0 && integerDigits == 0) {
            BYTE first = *next++;
            if (first > 5) {
                value++;
            } else if (first == 5) {
                if (numbers.dwOutFlags & NUMPRS_INEXACT) {
                    value++;
                } else {
                    BOOL anyNonZero = FALSE;
                    for (; digitsLeft > 1; digitsLeft--) {
                        if (*next++ != 0) { anyNonZero = TRUE; break; }
                    }
                    if (anyNonZero || (value & 1)) value++;
                }
            }
        }
        if (numbers.dwOutFlags & NUMPRS_NEG) {
            LONGLONG negated = (LONGLONG)((ULONGLONG)0 - value);
            if (negated > 0) return DISP_E_OVERFLOW;        /* magnitude above 2^63 */
            *result = negated;
            return S_OK;
        }
        if (value >= 0x8000000000000000ULL) return DISP_E_OVERFLOW;
        *result = (LONGLONG)value;
        return S_OK;
    }

    /* Hexadecimal (&H) / octal (&O): at most 65 bits of digits, shifted in
       and kept modulo 2^64 (XP's arithmetic), no sign. */
    if (numbers.nBaseShift * numbers.cDig > 65) return DISP_E_OVERFLOW;
    {
        INT count;
        for (count = numbers.cDig; count > 0; count--)
            value = (value << numbers.nBaseShift) + *next++;
    }
    *result = (LONGLONG)value;
    return S_OK;
}

/*===========================================================================
  To ULONG64 (VarUI8From...)
===========================================================================*/
HRESULT WINAPI ExOleautVarUI8FromUI1(BYTE value, ULONGLONG *result)    { *result = value; return S_OK; }
HRESULT WINAPI ExOleautVarUI8FromUI2(USHORT value, ULONGLONG *result)  { *result = value; return S_OK; }
HRESULT WINAPI ExOleautVarUI8FromUI4(ULONG value, ULONGLONG *result)   { *result = value; return S_OK; }

/* XP exports VarI8FromI2 under this name as well: VARIANT_TRUE becomes
   0xFFFFFFFFFFFFFFFF. */
HRESULT WINAPI ExOleautVarUI8FromBool(VARIANT_BOOL value, ULONGLONG *result)
{
    *result = (ULONGLONG)(LONGLONG)value;
    return S_OK;
}

HRESULT WINAPI ExOleautVarUI8FromI1(CHAR value, ULONGLONG *result)
{
    if (value < 0) return DISP_E_OVERFLOW;
    *result = (ULONGLONG)(BYTE)value;
    return S_OK;
}

HRESULT WINAPI ExOleautVarUI8FromI2(SHORT value, ULONGLONG *result)
{
    if (value < 0) return DISP_E_OVERFLOW;
    *result = (ULONGLONG)(USHORT)value;
    return S_OK;
}

HRESULT WINAPI ExOleautVarUI8FromI8(LONGLONG value, ULONGLONG *result)
{
    if (value < 0) return DISP_E_OVERFLOW;
    *result = (ULONGLONG)value;
    return S_OK;
}

HRESULT WINAPI ExOleautVarUI8FromR8(double value, ULONGLONG *result)
{
    if (!(value >= -0.5) || !(value < TWO_TO_THE_64)) return DISP_E_OVERFLOW;
    *result = RoundHalfEvenToUInt64(value);
    return S_OK;
}

HRESULT WINAPI ExOleautVarUI8FromR4(float value, ULONGLONG *result)   { return ExOleautVarUI8FromR8(value, result); }
HRESULT WINAPI ExOleautVarUI8FromDate(DATE value, ULONGLONG *result)  { return ExOleautVarUI8FromR8(value, result); }

/* CY -> ULONG64 through a double, as XP does (VarR8FromCy, VarUI8FromR8;
   Windows 2000's VarR8FromCy is the same instruction sequence as XP's). */
HRESULT WINAPI ExOleautVarUI8FromCy(CY value, ULONGLONG *result)
{
    double approximation;
    HRESULT hr = EX_CALL_NATIVE(VarR8FromCy, (value, &approximation), E_UNEXPECTED);
    if (EX_FAILED(hr)) return hr;
    return ExOleautVarUI8FromR8(approximation, result);
}

HRESULT WINAPI ExOleautVarUI8FromDec(const DECIMAL *value, ULONGLONG *result)
{
    if (value->scale > DECIMAL_MAXIMUM_SCALE || (value->sign & 0x7F) != 0) return E_INVALIDARG;
    if (value->scale != 0) return ExOleautVarUI8FromR8(XpDecimalToDouble(value), result);
    if (value->Hi32 != 0) return DISP_E_OVERFLOW;
    /* A negative non-zero value cannot be unsigned (defect 3 in the header:
       XP lets one through when its upper or lower half is zero). */
    if (value->sign && (value->Lo32 != 0 || value->Mid32 != 0)) return DISP_E_OVERFLOW;
    *result = ((ULONGLONG)value->Mid32 << 32) | value->Lo32;
    return S_OK;
}

/* String -> ULONG64: XP's VarNumFromParseNum(VTBIT_UI8) (oleaut32
   0x7713c36d, the decimal and the hexadecimal/octal integer paths) over
   VarParseNumFromStr. */
HRESULT WINAPI ExOleautVarUI8FromStr(LPCOLESTR text, LCID lcid, ULONG flags, ULONGLONG *result)
{
    const ULONGLONG TenToThe19 = 10000000000000000000ULL;
    NUMPARSE numbers;
    BYTE digits[24];
    const BYTE *next = digits;
    ULONGLONG value = 0;
    HRESULT hr;

    numbers.cDig = 21;
    numbers.dwInFlags = NUMPRS_STD;
    hr = EX_CALL_NATIVE(VarParseNumFromStr, (text, lcid, flags, &numbers, digits), E_UNEXPECTED);
    if (EX_FAILED(hr)) return hr;

    if (numbers.nBaseShift != 0) {
        INT bits = numbers.cDig * numbers.nBaseShift;
        INT count;
        if (bits > 66 || (bits == 66 && digits[0] > 1)) return DISP_E_OVERFLOW;
        for (count = numbers.cDig; count > 0; count--)
            value = (value << numbers.nBaseShift) + *next++;
        *result = value;
        return S_OK;
    }

    {
        INT fractionDigits = numbers.nPwr10 < 0 ? -numbers.nPwr10 : 0;
        INT integerDigits = numbers.cDig - fractionDigits;          /* may be <= 0 */
        INT trailingZeros = numbers.nPwr10 + fractionDigits;        /* >= 0        */
        INT totalIntegerDigits = numbers.cDig + numbers.nPwr10;
        INT digitsLeft;
        BOOL roundingAllowed = TRUE;

        if (integerDigits < 20) {
            if (integerDigits == 10 && digits[0] == 4) roundingAllowed = FALSE;   /* XP quirk */
            digitsLeft = numbers.cDig - (integerDigits > 0 ? integerDigits : 0);
            if (integerDigits > 0) {
                INT count;
                for (count = integerDigits; count > 0; count--) value = value * 10 + *next++;
                integerDigits = 0;
            }
            if (digitsLeft > 0 && integerDigits == 0 && roundingAllowed) {
                BYTE first = *next;
                if (first > 5) {
                    value++;
                } else {
                    next++;
                    if (first == 5) {
                        if (numbers.dwOutFlags & NUMPRS_INEXACT) {
                            value++;
                        } else {
                            BOOL anyNonZero = FALSE;
                            for (; digitsLeft > 1; digitsLeft--) {
                                if (*next++ != 0) { anyNonZero = TRUE; break; }
                            }
                            if (anyNonZero || (value & 1)) value++;
                        }
                    }
                }
            }
        } else if (integerDigits == 20 && digits[0] == 1) {
            /* Twenty digits: kept only when they did not wrap (>= 10^19);
               any fraction is dropped without rounding. */
            INT count;
            for (count = 20; count > 0; count--) value = value * 10 + *next++;
            if (value < TenToThe19) return DISP_E_OVERFLOW;
        } else {
            return DISP_E_OVERFLOW;
        }

        if (totalIntegerDigits > 20) return DISP_E_OVERFLOW;
        if (trailingZeros > 0) {
            INT count;
            for (count = trailingZeros; count > 0; count--) value *= 10;   /* modulo 2^64, as XP's multiply */
            if (totalIntegerDigits == 20 && digits[0] != 0 && (digits[0] > 1 || value < TenToThe19))
                return DISP_E_OVERFLOW;
        }
        if ((numbers.dwOutFlags & NUMPRS_NEG) && value != 0) return DISP_E_OVERFLOW;
        *result = value;
        return S_OK;
    }
}

/*===========================================================================
  From LONG64 / ULONG64
===========================================================================*/
HRESULT WINAPI ExOleautVarI2FromI8(LONGLONG value, SHORT *result)
{
    if (value < -32768 || value > 32767) return DISP_E_OVERFLOW;
    *result = (SHORT)value;
    return S_OK;
}

HRESULT WINAPI ExOleautVarI2FromUI8(ULONGLONG value, SHORT *result)
{
    if (value >= 0x8000ULL) return DISP_E_OVERFLOW;
    *result = (SHORT)value;
    return S_OK;
}

HRESULT WINAPI ExOleautVarI4FromI8(LONGLONG value, LONG *result)
{
    if (value < -2147483647LL - 1 || value > 2147483647LL) return DISP_E_OVERFLOW;
    *result = (LONG)value;
    return S_OK;
}

HRESULT WINAPI ExOleautVarI4FromUI8(ULONGLONG value, LONG *result)
{
    if (value >= 0x80000000ULL) return DISP_E_OVERFLOW;
    *result = (LONG)value;
    return S_OK;
}

HRESULT WINAPI ExOleautVarI1FromI8(LONGLONG value, CHAR *result)
{
    if (value < -128 || value > 127) return DISP_E_OVERFLOW;
    *result = (CHAR)value;
    return S_OK;
}

HRESULT WINAPI ExOleautVarI1FromUI8(ULONGLONG value, CHAR *result)
{
    if (value >= 0x80ULL) return DISP_E_OVERFLOW;
    *result = (CHAR)value;
    return S_OK;
}

/* XP exports one routine as VarUI1FromI8 and VarUI1FromUI8 (and one as
   VarUI2FromI8 / VarUI2FromUI8): the same bit pattern, "below 2^8". */
HRESULT WINAPI ExOleautVarUI1FromI8(LONGLONG value, BYTE *result)
{
    if ((ULONGLONG)value >= 0x100ULL) return DISP_E_OVERFLOW;
    *result = (BYTE)value;
    return S_OK;
}

HRESULT WINAPI ExOleautVarUI2FromI8(LONGLONG value, USHORT *result)
{
    if ((ULONGLONG)value >= 0x10000ULL) return DISP_E_OVERFLOW;
    *result = (USHORT)value;
    return S_OK;
}

HRESULT WINAPI ExOleautVarUI4FromI8(LONGLONG value, ULONG *result)
{
    if (value < 0 || value >= 0x100000000LL) return DISP_E_OVERFLOW;
    *result = (ULONG)value;
    return S_OK;
}

HRESULT WINAPI ExOleautVarUI4FromUI8(ULONGLONG value, ULONG *result)
{
    if (value >= 0x100000000ULL) return DISP_E_OVERFLOW;
    *result = (ULONG)value;
    return S_OK;
}

HRESULT WINAPI ExOleautVarR4FromI8(LONGLONG value, float *result)    { *result = X87Int64ToFloat(value); return S_OK; }
HRESULT WINAPI ExOleautVarR8FromI8(LONGLONG value, double *result)   { *result = X87Int64ToDouble(value); return S_OK; }
HRESULT WINAPI ExOleautVarR4FromUI8(ULONGLONG value, float *result)  { *result = X87UnsignedInt64ToFloat(value); return S_OK; }
HRESULT WINAPI ExOleautVarR8FromUI8(ULONGLONG value, double *result) { *result = X87UnsignedInt64ToDouble(value); return S_OK; }

HRESULT WINAPI ExOleautVarDateFromI8(LONGLONG value, DATE *result)
{
    if (value >= DATE_UPPER_LIMIT || value <= DATE_LOWER_LIMIT) return DISP_E_OVERFLOW;
    *result = X87Int64ToDouble(value);
    return S_OK;
}

HRESULT WINAPI ExOleautVarDateFromUI8(ULONGLONG value, DATE *result)
{
    if (value >= (ULONGLONG)DATE_UPPER_LIMIT) return DISP_E_OVERFLOW;
    *result = X87Int64ToDouble((LONGLONG)value);
    return S_OK;
}

HRESULT WINAPI ExOleautVarCyFromI8(LONGLONG value, CY *result)
{
    if (value >= CY_INTEGER_LIMIT || value <= -CY_INTEGER_LIMIT) return DISP_E_OVERFLOW;
    result->int64 = value * 10000;
    return S_OK;
}

/* ULONG64 -> CY through a double, as XP does (VarCyFromR8; Windows 2000's
   is the same instruction sequence). */
HRESULT WINAPI ExOleautVarCyFromUI8(ULONGLONG value, CY *result)
{
    return EX_CALL_NATIVE(VarCyFromR8, (X87UnsignedInt64ToDouble(value), result), E_UNEXPECTED);
}

/* XP exports one routine as VarBoolFromI8 and VarBoolFromUI8. */
HRESULT WINAPI ExOleautVarBoolFromI8(LONGLONG value, VARIANT_BOOL *result)
{
    *result = value != 0 ? VARIANT_TRUE : VARIANT_FALSE;
    return S_OK;
}

HRESULT WINAPI ExOleautVarDecFromI8(LONGLONG value, DECIMAL *result)
{
    /* wReserved (the vt of a VARIANT holding the DECIMAL) is left alone. */
    ULONGLONG magnitude = value < 0 ? (ULONGLONG)0 - (ULONGLONG)value : (ULONGLONG)value;  /* INT64_MIN -> 2^63 */
    result->sign = value < 0 ? DECIMAL_NEG : 0;
    result->Lo32 = (ULONG)magnitude;
    result->Mid32 = (ULONG)(magnitude >> 32);
    result->Hi32 = 0;
    result->scale = 0;
    return S_OK;
}

HRESULT WINAPI ExOleautVarDecFromUI8(ULONGLONG value, DECIMAL *result)
{
    result->Lo32 = (ULONG)value;
    result->Mid32 = (ULONG)(value >> 32);
    result->Hi32 = 0;
    result->scale = 0;
    result->sign = 0;
    return S_OK;
}

/*---------------------------------------------------------------------------
  Text.
---------------------------------------------------------------------------*/

/* Decimal digits of a magnitude, '-' first when negative (the full 64 bits:
   defect 1 in the file header). Returns the length. */
static UINT FormatDecimal(ULONGLONG magnitude, BOOL negative, WCHAR *text)
{
    WCHAR reversed[24];
    UINT count = 0, length = 0;
    do {
        reversed[count++] = (WCHAR)('0' + DivideUnsigned64(&magnitude, 10));
    } while (magnitude != 0);
    if (negative) text[length++] = '-';
    while (count != 0) text[length++] = reversed[--count];
    text[length] = 0;
    return length;
}

static HRESULT AllocateBstr(const WCHAR *text, BSTR *result)
{
    BSTR copy = EX_CALL_NATIVE(SysAllocString, (text), NULL);
    *result = copy;
    return copy != NULL ? S_OK : E_OUTOFMEMORY;
}

/* GetLocaleInfoW into a 4-character buffer, as XP's locale record does
   (oleaut32 0x7713ca38): the length including the terminating NUL, 0 on
   failure (a value longer than three characters fails and so takes the
   default, as on XP). */
static int LocaleText(LCID lcid, ULONG flags, ULONG type, WCHAR text[4])
{
    text[0] = 0;
    return GetLocaleInfoW(lcid, flags | type, text, 4);
}

static int ParseLeadingInteger(const WCHAR *text)     /* _wtoi */
{
    int value = 0, sign = 1;
    while (*text == ' ' || *text == '\t') text++;
    if (*text == '-') { sign = -1; text++; } else if (*text == '+') text++;
    while (*text >= '0' && *text <= '9') value = value * 10 + (*text++ - '0');
    return sign * value;
}

typedef HRESULT (WINAPI *PFN_GetVarConversionLocaleSetting)(ULONG *setting);

/* LOCALE_USE_NLS: format the digits with GetNumberFormatW and the locale's
   number conventions, as XP's VarBstrFromI8/UI8 do (oleaut32 0x77163695
   with its locale record 0x7713ca38): ONE character of decimal and of
   thousands separator (the thousands one dropped when it equals the decimal
   one), LOCALE_ILZERO, the first group size of LOCALE_SGROUPING (default 3),
   LOCALE_INEGNUMBER, no fraction digits. The process-wide
   SetVarConversionLocaleSetting(2) adds LOCALE_NOUSEROVERRIDE, as on XP.
   Every value comes from the locale itself -- for en-US without user
   overrides too, where XP copies a built-in record it misreads (defect 5
   in the file header) -- so the result is right for every language
   edition of Windows 2000. */
static HRESULT FormatWithNumberConventions(const WCHAR *digits, LCID lcid, ULONG flags, BSTR *result)
{
    static const WCHAR oleautName[] = { 'o','l','e','a','u','t','3','2','.','d','l','l', 0 };
    PFN_GetVarConversionLocaleSetting getSetting;
    HMODULE oleaut;
    LCID infoLcid = lcid;
    ULONG infoFlags = flags;
    ULONG conversionSetting = 0;
    WCHAR text[4], decimalSeparator[2], thousandSeparator[2];
    CHAR leadingZero[2];
    NUMBERFMTW format;
    int length;
    WCHAR *formatted;
    HRESULT hr;

    oleaut = GetModuleHandleW(oleautName);
    getSetting = oleaut ? (PFN_GetVarConversionLocaleSetting)GetProcAddress(oleaut,
                                                                             "GetVarConversionLocaleSetting") : NULL;
    if (getSetting != NULL && EX_SUCCEEDED(getSetting(&conversionSetting)) &&
        conversionSetting == VAR_CONVERSION_SETTING_NO_USER_OVERRIDE)
        infoFlags |= LOCALE_NOUSEROVERRIDE;
    if (infoLcid == LOCALE_USER_DEFAULT) infoLcid = GetUserDefaultLCID();

    decimalSeparator[0] = LocaleText(infoLcid, infoFlags, LOCALE_SDECIMAL, text) >= 2 ? text[0] : '.';
    decimalSeparator[1] = 0;
    thousandSeparator[0] = LocaleText(infoLcid, infoFlags, LOCALE_STHOUSAND, text) >= 2 ? text[0] : 0;
    if (thousandSeparator[0] == decimalSeparator[0]) thousandSeparator[0] = 0;
    thousandSeparator[1] = 0;
    leadingZero[0] = '1';
    GetLocaleInfoA(infoLcid, infoFlags | LOCALE_ILZERO, leadingZero, 2);

    format.NumDigits = 0;
    format.LeadingZero = leadingZero[0] != '0';
    format.Grouping = LocaleText(infoLcid, infoFlags, LOCALE_SGROUPING, text) >= 2 ? (UINT)ParseLeadingInteger(text) : 3;
    format.lpDecimalSep = decimalSeparator;
    format.lpThousandSep = thousandSeparator;
    format.NegativeOrder = LocaleText(infoLcid, infoFlags, LOCALE_INEGNUMBER, text) >= 2 ?
                           (UINT)ParseLeadingInteger(text) : 0;

    length = GetNumberFormatW(lcid, 0, digits, &format, NULL, 0);
    if (length == 0) return E_INVALIDARG;
    formatted = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)length * sizeof(WCHAR));
    if (formatted == NULL) return E_OUTOFMEMORY;
    GetNumberFormatW(lcid, 0, digits, &format, formatted, length);
    hr = AllocateBstr(formatted, result);
    HeapFree(GetProcessHeap(), 0, formatted);
    return hr;
}

HRESULT WINAPI ExOleautVarBstrFromI8(LONGLONG value, LCID lcid, ULONG flags, BSTR *result)
{
    WCHAR digits[24];
    BOOL negative = value < 0;
    FormatDecimal(negative ? (ULONGLONG)0 - (ULONGLONG)value : (ULONGLONG)value, negative, digits);
    if (flags & LOCALE_USE_NLS) return FormatWithNumberConventions(digits, lcid, flags & ~LOCALE_USE_NLS, result);
    return AllocateBstr(digits, result);
}

HRESULT WINAPI ExOleautVarBstrFromUI8(ULONGLONG value, LCID lcid, ULONG flags, BSTR *result)
{
    WCHAR digits[24];
    FormatDecimal(value, FALSE, digits);
    if (flags & LOCALE_USE_NLS) return FormatWithNumberConventions(digits, lcid, flags & ~LOCALE_USE_NLS, result);
    return AllocateBstr(digits, result);
}

/*---------------------------------------------------------------------------
  IDispatch: the object's value property, converted by VariantChangeTypeEx
  (XP's VarI8FromDisp / VarUI8FromDisp are exactly that call).
---------------------------------------------------------------------------*/
static HRESULT ValueOfDispatch(EX_DISPATCH *object, LCID lcid, VARTYPE type, VARIANT *value)
{
    VARIANT dispatch;
    ExZeroBytes(&dispatch, sizeof(dispatch));
    dispatch.vt = VT_DISPATCH;
    dispatch.u.pdispVal = object;
    ExZeroBytes(value, sizeof(*value));
    return ExOleautVariantChangeTypeEx(value, &dispatch, lcid, 0, type);
}

HRESULT WINAPI ExOleautVarI8FromDisp(EX_DISPATCH *object, LCID lcid, LONGLONG *result)
{
    VARIANT value;
    HRESULT hr = ValueOfDispatch(object, lcid, VT_I8, &value);
    if (hr == S_OK) *result = value.u.llVal;
    return hr;
}

HRESULT WINAPI ExOleautVarUI8FromDisp(EX_DISPATCH *object, LCID lcid, ULONGLONG *result)
{
    VARIANT value;
    HRESULT hr = ValueOfDispatch(object, lcid, VT_UI8, &value);
    if (hr == S_OK) *result = value.u.ullVal;
    return hr;
}

/*---------------------------------------------------------------------------
  VarCyMulI8: currency times a 64-bit integer. XP multiplies the magnitudes
  as unsigned 64 x 64 -> 128 bits and accepts the product only when the high
  half is zero and the low half is below 2^63 (so -2^63 itself overflows),
  then applies the sign.
---------------------------------------------------------------------------*/
HRESULT WINAPI ExOleautVarCyMulI8(CY left, LONGLONG right, CY *result)
{
    ULONGLONG leftMagnitude = (ULONGLONG)left.int64, rightMagnitude = (ULONGLONG)right;
    ULONGLONG productLow, productHigh, crossLow, crossHigh, middle;
    ULONG leftLow, leftHigh, rightLow, rightHigh;
    int negatives = 0;

    if (left.int64 < 0)  { leftMagnitude = (ULONGLONG)0 - leftMagnitude;  negatives++; }
    if (right < 0)       { rightMagnitude = (ULONGLONG)0 - rightMagnitude; negatives++; }

    leftLow = (ULONG)leftMagnitude;   leftHigh = (ULONG)(leftMagnitude >> 32);
    rightLow = (ULONG)rightMagnitude; rightHigh = (ULONG)(rightMagnitude >> 32);
    productLow = (ULONGLONG)leftLow * rightLow;
    crossLow = (ULONGLONG)leftLow * rightHigh;
    crossHigh = (ULONGLONG)leftHigh * rightLow;
    middle = (productLow >> 32) + (ULONG)crossLow + (ULONG)crossHigh;
    productHigh = (ULONGLONG)leftHigh * rightHigh + (crossLow >> 32) + (crossHigh >> 32) + (middle >> 32);
    productLow = (productLow & 0xFFFFFFFFULL) | (middle << 32);

    result->int64 = (LONGLONG)productLow;     /* written before the check, as XP does */
    if (productHigh != 0 || productLow >= 0x8000000000000000ULL) return DISP_E_OVERFLOW;
    if (negatives == 1) result->int64 = -(LONGLONG)productLow;
    return S_OK;
}
