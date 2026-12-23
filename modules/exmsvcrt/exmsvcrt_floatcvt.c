/*===========================================================================
  exmsvcrt_floatcvt.c -- the floating-point text of Windows Vista's
  sprintf_s family (exmsvcrt_secureprintf.c).

  Windows Vista's msvcrt.dll formats every %e %f %g %a of its bounds-checked
  printf engine through __safecrt_cfltcvt (0x7088A05D): it builds the format
  "%[#].<precision><type>" and calls its own _snprintf with the double into a
  buffer of the size the engine chose (the last byte set to 0 first; a result
  that does not end inside the buffer, or none at all, leaves the buffer
  empty). Vista's _snprintf is the Visual C++ 2005 printf engine
  (_output_l), whose floating-point conversion is reproduced here as it runs
  for such a format -- precision given, no width, '#' or not:

    * the conversion buffer: 512 bytes, or 349 + precision from malloc for a
      precision above 163 (precision cut to 163 when malloc fails);
    * _cfltcvt_l (0x70882A53): 'e' -> _cftoe_l (0x708E1326), 'f' ->
      _cftof_l (0x70884A74), 'g' -> _cftog_l (0x708830AD) -- the engine asks
      for nothing else: its format table refuses %a -- each through
      _fltout2 (0x70882AA9: the value
      widened to 80 bits by __dtold, 0x708829AC, and turned into 17 decimal
      digits by $I10_OUTPUT), _fptostr (0x708828FE: rounding to the digits
      asked for) and _cftoe2_l / _cftof2_l (0x70885F30 / 0x70882F8D: the
      decimal point, the exponent "e+ddd", the sign);
    * '#' with precision 0 forces a decimal point (_forcdecpt_l, 0x708E12AE);
      'g' without '#' crops trailing zeros (_cropzeros_l, 0x7088317D);
    * a leading '-' is taken off and put back as the sign.

  $I10_OUTPUT -- the C runtime's 80-bit to decimal conversion, the
  foundation of every msvcrt's floating-point output since the first -- is
  Windows 2000's own msvcrt export, and the locale's decimal point is the
  Windows 2000 C runtime's current one (localeconv), so the text is the one
  the program's C runtime gives. The exponent always has three digits: the
  two-digit form of _set_output_format is Vista's alone and not published.
===========================================================================*/
#include "excore.h"
#include "exmsvcrt_secure.h"
#include "exmsvcrt_floatcvt.h"

/* The Windows 2000 C runtime (msvcrt.dll). */
__declspec(dllimport) void * __cdecl malloc(SIZE_T size);
__declspec(dllimport) void   __cdecl free(void *memory);
__declspec(dllimport) void * __cdecl memmove(void *destination, const void *source, SIZE_T size);
__declspec(dllimport) void * __cdecl memset(void *destination, int value, SIZE_T size);
__declspec(dllimport) SIZE_T __cdecl strlen(const char *text);
__declspec(dllimport) int    __cdecl tolower(int character);
__declspec(dllimport) int    __cdecl isdigit(int character);
__declspec(dllimport) int *  __cdecl _errno(void);

/* struct lconv (locale.h): only the decimal point is read. */
typedef struct _EX_LCONV {
    char *decimal_point;
    char *thousands_sep;
    char *grouping;
} EX_LCONV;
__declspec(dllimport) EX_LCONV * __cdecl localeconv(void);

/* $I10_OUTPUT's result (fltintrn.h, FOS): the decimal exponent, the sign
   ('-' or ' '), the digit count and up to MAX_MAN_DIGITS (21) digits. */
#define EX_MAX_MAN_DIGITS 21
typedef struct _EX_FLOAT_OUTPUT {
    short exponent;
    char  sign;
    char  digitCount;
    char  digits[EX_MAX_MAN_DIGITS + 1];
} EX_FLOAT_OUTPUT;

/* msvcrt's $I10_OUTPUT(_LDOUBLE value, int digits, unsigned flags, FOS *):
   the 10-byte value by value -- three stack words: the low and high halves
   of the mantissa and the sign-and-exponent word. A C name cannot hold the
   '$', so the declaration names the import's symbol itself (the C runtime's
   decorated "_$I10_OUTPUT", from the "$I10_OUTPUT" line of msvcrt.def). */
__declspec(dllimport) int __cdecl ExMsvcrtI10Output(DWORD mantissaLow, DWORD mantissaHigh, DWORD signAndExponent,
                                                    int digits, unsigned int flags, EX_FLOAT_OUTPUT *result)
    __asm__("_$I10_OUTPUT");

/* STRFLT (fltintrn.h): what _fltout2 gives the conversions. */
typedef struct _EX_STRFLT {
    int   sign;                 /* '-' or ' ' */
    int   decimalPoint;         /* the decimal exponent: digits before the point */
    int   flag;                 /* $I10_OUTPUT's answer: 0 for INF / NaN text */
    char *mantissa;
} EX_STRFLT;

/* The digits _fltout2 asks for, and the room for them (resstr). */
#define FLTOUT_DIGITS          17
#define FLTOUT_RESULT_CHARS    22

/* The Visual C++ 2005 printf engine's buffers (output.c). */
#define FLOAT_BUFFER_SIZE      512      /* BUFFERSIZE */
#define FLOAT_MAX_PRECISION    512      /* MAXPRECISION */
#define FLOAT_CVT_BUFFER_SIZE  349      /* _CVTBUFSIZE: 309 digits + 40 */

static char DecimalPointCharacter(void)
{
    EX_LCONV *conventions = localeconv();
    return (conventions != NULL && conventions->decimal_point != NULL) ? conventions->decimal_point[0] : '.';
}

static int ReportFloatError(int error)
{
    *_errno() = error;
    ExMsvcrt_invalid_parameter(NULL, NULL, NULL, 0, 0);
    return error;
}

/*---------------------------------------------------------------------------
  __dtold: a double widened to the 80-bit format (64-bit mantissa with its
  integer bit, 15-bit exponent): zero stays zero, a denormal is normalized,
  INF / NaN get the all-ones exponent.
---------------------------------------------------------------------------*/
static void DoubleToLongDouble(const DWORD *doubleWords, DWORD *mantissaLow, DWORD *mantissaHigh,
                               WORD *signAndExponent)
{
    WORD  topWord   = (WORD)(doubleWords[1] >> 16);
    WORD  sign      = (WORD)(topWord & 0x8000);
    WORD  exponent  = (WORD)((topWord >> 4) & 0x7FF);
    DWORD integerBit = 0x80000000UL;

    if (exponent == 0) {
        if ((doubleWords[1] & 0xFFFFF) == 0 && doubleWords[0] == 0) {
            *mantissaLow = *mantissaHigh = 0;
            *signAndExponent = sign;
            return;
        }
        exponent = (WORD)(exponent + 0x3C01);  /* denormal: normalized below */
        integerBit = 0;
    } else if (exponent == 0x7FF) {
        exponent = 0x7FFF;
    } else {
        exponent = (WORD)(exponent + 0x3C00);
    }
    *mantissaHigh = (doubleWords[0] >> 21) | ((doubleWords[1] & 0xFFFFF) << 11) | integerBit;
    *mantissaLow = doubleWords[0] << 11;
    while (integerBit == 0) {
        DWORD high = *mantissaHigh;
        exponent--;
        *mantissaHigh = (high << 1) | (*mantissaLow >> 31);
        *mantissaLow <<= 1;
        integerBit = (high << 1) & 0x80000000UL;
    }
    *signAndExponent = (WORD)(sign | exponent);
}

/*---------------------------------------------------------------------------
  _fltout2: the value's 17 significant digits, its decimal exponent and sign.
---------------------------------------------------------------------------*/
static void FloatToDigits(double value, EX_STRFLT *result, char *digitsBuffer)
{
    EX_FLOAT_OUTPUT output;
    DWORD mantissaLow, mantissaHigh;
    WORD signAndExponent;
    int index;

    DoubleToLongDouble((const DWORD *)&value, &mantissaLow, &mantissaHigh, &signAndExponent);
    if ((signAndExponent & 0x7FFF) == 0 && mantissaHigh == 0 && mantissaLow == 0) {
        /* A zero. Windows Vista's $I10_OUTPUT keeps its sign ("-0.000000"
           for -0.0, 0x70883052: '-' when the sign bit is set); Windows
           2000's, which this module calls for every other value, always
           answers ' ' for a zero. Vista's zero answer, given here: one
           digit "0", decimal exponent 0, the sign from the sign bit. */
        result->flag = 1;
        result->sign = (signAndExponent & 0x8000) ? '-' : ' ';
        result->decimalPoint = 0;
        digitsBuffer[0] = '0';
        digitsBuffer[1] = 0;
        result->mantissa = digitsBuffer;
        return;
    }
    result->flag = ExMsvcrtI10Output(mantissaLow, mantissaHigh, signAndExponent, FLTOUT_DIGITS, 0, &output);
    result->sign = output.sign;
    result->decimalPoint = output.exponent;
    for (index = 0; index < FLTOUT_RESULT_CHARS - 1 && output.digits[index] != 0; index++)
        digitsBuffer[index] = output.digits[index];
    digitsBuffer[index] = 0;
    result->mantissa = digitsBuffer;
}

/*---------------------------------------------------------------------------
  _fptostr: digits of the mantissa rounded to `digits` digits (zeros past its
  end), into buffer with room for a carry ("0" in front, dropped unless the
  rounding carried into it, which moves the decimal point).
---------------------------------------------------------------------------*/
static int RoundDigits(char *buffer, SIZE_T bufferSize, int digits, EX_STRFLT *value)
{
    const char *mantissa = value->mantissa;
    char *write;

    if (buffer == NULL || bufferSize == 0)
        return ReportFloatError(EX_EINVAL);
    buffer[0] = 0;
    if (bufferSize <= (SIZE_T)((digits > 0 ? digits : 0) + 1))
        return ReportFloatError(EX_ERANGE);

    write = buffer;
    *write++ = '0';                               /* room for a carry */
    while (digits > 0) {
        *write++ = (*mantissa != 0) ? *mantissa++ : '0';
        digits--;
    }
    *write = 0;
    if (digits >= 0 && *mantissa >= '5') {
        write--;
        while (*write == '9')
            *write-- = '0';
        *write += 1;
    }
    if (buffer[0] == '1')
        value->decimalPoint++;
    else
        memmove(buffer, buffer + 1, strlen(buffer + 1) + 1);
    return 0;
}

/* _shift: the string moved `distance` characters to the right. */
static void ShiftRight(char *text, SIZE_T distance)
{
    if (distance != 0)
        memmove(text + distance, text, strlen(text) + 1);
}

/*---------------------------------------------------------------------------
  _cftoe2_l: the digits in buffer made "d.ddde+xxx" (sign first). For 'e'
  the digits leave a hole for the point and `decimals` counts the digits
  after it; for 'g' (gFormat) the hole is made here and `decimals` counts the
  significant digits.
---------------------------------------------------------------------------*/
static int FinishExponentForm(char *buffer, SIZE_T bufferSize, int decimals, int capitals, const EX_STRFLT *value,
                              BOOL gFormat)
{
    static const char kExponentTemplate[] = "e+000";
    char *write, *exponentText;
    int exponent, index;

    if (buffer == NULL || bufferSize == 0)
        return ReportFloatError(EX_EINVAL);
    if (bufferSize <= (SIZE_T)((decimals > 0 ? decimals : 0) + 9))
        return ReportFloatError(EX_ERANGE);

    if (gFormat)
        ShiftRight(buffer + (value->sign == '-'), decimals > 0);
    write = buffer;
    if (value->sign == '-')
        *write++ = '-';
    if (decimals > 0) {
        write[0] = write[1];
        *++write = DecimalPointCharacter();
    }
    exponentText = write + (gFormat ? 0 : 1) + decimals;
    for (index = 0; index < (int)sizeof(kExponentTemplate); index++)
        exponentText[index] = kExponentTemplate[index];
    if (capitals)
        exponentText[0] = 'E';
    if (*value->mantissa != '0') {
        exponent = value->decimalPoint - 1;
        if (exponent < 0) {
            exponent = -exponent;
            exponentText[1] = '-';
        }
        if (exponent >= 100) {
            exponentText[2] = (char)(exponentText[2] + exponent / 100);
            exponent %= 100;
        }
        if (exponent >= 10) {
            exponentText[3] = (char)(exponentText[3] + exponent / 10);
            exponent %= 10;
        }
        exponentText[4] = (char)(exponentText[4] + exponent);
    }
    return 0;
}

/*---------------------------------------------------------------------------
  _cftof2_l: the digits in buffer made "ddd.ddd" (sign first): the point after
  the integer digits ("0" for none), and for a value below 1 its leading
  zeros after the point -- for 'f' at most `decimals` of them.
---------------------------------------------------------------------------*/
static int FinishFixedForm(char *buffer, SIZE_T bufferSize, int decimals, const EX_STRFLT *value, BOOL gFormat)
{
    int decimalPoint = value->decimalPoint;
    char *write;

    if (buffer == NULL || bufferSize == 0)
        return ReportFloatError(EX_EINVAL);
    if (gFormat && decimalPoint - 1 == decimals) {
        char *place = buffer + (value->sign == '-') + decimalPoint - 1;
        place[0] = '0';
        place[1] = 0;
    }
    write = buffer;
    if (value->sign == '-')
        *write++ = '-';
    if (value->decimalPoint <= 0) {
        ShiftRight(write, 1);
        *write++ = '0';
    } else {
        write += value->decimalPoint;
    }
    if (decimals > 0) {
        ShiftRight(write, 1);
        *write++ = DecimalPointCharacter();
        if (value->decimalPoint < 0) {
            int zeros = -value->decimalPoint;
            if (!gFormat && decimals < zeros)
                zeros = decimals;
            ShiftRight(write, (SIZE_T)zeros);
            memset(write, '0', (SIZE_T)zeros);
        }
    }
    return 0;
}

/* _cftoe_l: %e. */
static int ConvertExponent(double value, char *buffer, SIZE_T bufferSize, int decimals, int capitals)
{
    char digits[FLTOUT_RESULT_CHARS];
    EX_STRFLT parts;
    SIZE_T roomForDigits;
    int error;

    FloatToDigits(value, &parts, digits);
    if (buffer == NULL || bufferSize == 0)
        return ReportFloatError(EX_EINVAL);
    roomForDigits = bufferSize == (SIZE_T)-1 ? (SIZE_T)-1
                    : bufferSize - (parts.sign == '-') - (decimals > 0);
    error = RoundDigits(buffer + (decimals > 0) + (parts.sign == '-'), roomForDigits, decimals + 1, &parts);
    if (error != 0) {
        buffer[0] = 0;
        return error;
    }
    return FinishExponentForm(buffer, bufferSize, decimals, capitals, &parts, FALSE);
}

/* _cftof_l: %f. */
static int ConvertFixed(double value, char *buffer, SIZE_T bufferSize, int decimals)
{
    char digits[FLTOUT_RESULT_CHARS];
    EX_STRFLT parts;
    SIZE_T roomForDigits;
    int error;

    FloatToDigits(value, &parts, digits);
    if (buffer == NULL || bufferSize == 0)
        return ReportFloatError(EX_EINVAL);
    roomForDigits = bufferSize == (SIZE_T)-1 ? (SIZE_T)-1 : bufferSize - (parts.sign == '-');
    error = RoundDigits(buffer + (parts.sign == '-'), roomForDigits, parts.decimalPoint + decimals, &parts);
    if (error != 0) {
        buffer[0] = 0;
        return error;
    }
    return FinishFixedForm(buffer, bufferSize, decimals, &parts, FALSE);
}

/* _cftog_l: %g -- the exponent form for a magnitude below -4 or at least the
   precision, after rounding; otherwise the fixed form, without the extra
   digit a rounding that carried into a new place produced. */
static int ConvertGeneral(double value, char *buffer, SIZE_T bufferSize, int significantDigits, int capitals)
{
    char digits[FLTOUT_RESULT_CHARS];
    EX_STRFLT parts;
    SIZE_T roomForDigits;
    char *digitText;
    int magnitudeBefore, magnitude, error;

    FloatToDigits(value, &parts, digits);
    if (buffer == NULL || bufferSize == 0)
        return ReportFloatError(EX_EINVAL);
    magnitudeBefore = parts.decimalPoint - 1;
    digitText = buffer + (parts.sign == '-');
    roomForDigits = bufferSize == (SIZE_T)-1 ? (SIZE_T)-1 : bufferSize - (parts.sign == '-');
    error = RoundDigits(digitText, roomForDigits, significantDigits, &parts);
    if (error != 0) {
        buffer[0] = 0;
        return error;
    }
    magnitude = parts.decimalPoint - 1;
    if (magnitude < -4 || magnitude >= significantDigits)
        return FinishExponentForm(buffer, bufferSize, significantDigits, capitals, &parts, TRUE);
    if (magnitudeBefore < magnitude) {
        while (*digitText++ != 0) {}
        digitText[-2] = 0;                        /* the carry's extra digit */
    }
    return FinishFixedForm(buffer, bufferSize, significantDigits, &parts, TRUE);
}

/* _cfltcvt_l: the conversion the type names. (Its 'a' -- _cftoa_l -- is
   never asked for here: Vista's bounds-checked engine refuses %a, whose
   letter its format table does not class as a type.) */
static void ConvertFloat(double value, char *buffer, SIZE_T bufferSize, char type, int precision, int capitals)
{
    if (type == 'e')
        ConvertExponent(value, buffer, bufferSize, precision, capitals);
    else if (type == 'f')
        ConvertFixed(value, buffer, bufferSize, precision);
    else
        ConvertGeneral(value, buffer, bufferSize, precision, capitals);
}

/* _forcdecpt_l: a decimal point after the leading digits, the rest moved
   right. (Its step over the "0x" of %a text is kept as Vista has it.) */
static void ForceDecimalPoint(char *buffer)
{
    char held, next;

    if (tolower((unsigned char)*buffer) != 'e') {
        do {
            buffer++;
        } while (isdigit((unsigned char)*buffer));
    }
    if (tolower((unsigned char)*buffer) == 'x')
        buffer += 2;
    held = *buffer;
    *buffer = DecimalPointCharacter();
    do {
        buffer++;
        next = *buffer;
        *buffer = held;
        held = next;
    } while (*buffer != 0);
}

/* _cropzeros_l: trailing zeros of the fraction removed, and the point when
   nothing is left after it. */
static void CropZeros(char *buffer)
{
    char decimalPoint = DecimalPointCharacter();
    char *stop, *keep;

    while (*buffer != 0 && *buffer != decimalPoint)
        buffer++;
    if (*buffer == 0)
        return;
    do {
        buffer++;
    } while (*buffer != 0 && *buffer != 'e' && *buffer != 'E');
    stop = buffer;
    keep = buffer - 1;
    while (*keep == '0')
        keep--;
    if (*keep == decimalPoint)
        keep--;
    while ((*++keep = *stop++) != 0) {}
}

/*===========================================================================
  What Vista's __safecrt_cfltcvt leaves in buffer (see the top).
===========================================================================*/
void ExMsvcrtFloatText(double value, char *buffer, SIZE_T bufferSize, char type, int precision, int flags)
{
    char localConversion[FLOAT_BUFFER_SIZE];
    char *conversion = localConversion, *heapConversion = NULL;
    SIZE_T conversionSize = FLOAT_BUFFER_SIZE, outputLength, index;
    BOOL alternate = (flags & EX_FLOAT_ALTERNATE) != 0;
    BOOL capitals = (flags & EX_FLOAT_CAPITALS) != 0;
    char conversionType = (char)type;         /* 'e' 'f' 'g', lower case */

    buffer[bufferSize - 1] = 0;

    /* The format's precision, as _output_l takes it. */
    if (precision > FLOAT_MAX_PRECISION)
        precision = FLOAT_MAX_PRECISION;
    if (precision > FLOAT_BUFFER_SIZE - FLOAT_CVT_BUFFER_SIZE) {
        heapConversion = (char *)malloc(FLOAT_CVT_BUFFER_SIZE + (SIZE_T)precision);
        if (heapConversion != NULL) {
            conversion = heapConversion;
            conversionSize = FLOAT_CVT_BUFFER_SIZE + (SIZE_T)precision;
        } else {
            precision = FLOAT_BUFFER_SIZE - FLOAT_CVT_BUFFER_SIZE;
        }
    }
    ConvertFloat(value, conversion, conversionSize, conversionType, precision, capitals);
    if (alternate && precision == 0)
        ForceDecimalPoint(conversion);
    if (conversionType == 'g' && !alternate)
        CropZeros(conversion);

    /* _snprintf's output -- the sign and the text, as the conversion holds
       them -- at most bufferSize characters, terminated only when there is
       room; it answers the length, or -1 when the text passed the buffer. */
    outputLength = strlen(conversion);
    for (index = 0; index < outputLength && index < bufferSize; index++)
        buffer[index] = conversion[index];
    if (outputLength < bufferSize)
        buffer[outputLength] = 0;
    if (heapConversion != NULL)
        free(heapConversion);

    if (buffer[bufferSize - 1] != 0 || outputLength < 1)
        buffer[0] = 0;
}
