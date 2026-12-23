/*===========================================================================
  exmsvcrt_secureoutput.inl -- Windows Vista's bounds-checked printf engine,
  written once for both character types and included twice by
  exmsvcrt_secureprintf.c: narrow (Vista's __output_s, 0x70880854) and wide
  (Vista's _woutput_s, 0x7086C8CE), as Vista builds both from one source.

  Before inclusion:
    OUTPUT_WIDE            0 (char) or 1 (WCHAR)
    OUTPUT_CHAR            the character type
    OUTPUT_ENGINE          the engine's name
    WRITE_CHARACTER        the stream's character writer
    WRITE_STRING / WRITE_REPEATED

  The engine reads the format with the state machine of Vista's
  __lookuptable_s (kFormatTable, exmsvcrt_secureprintf.c) and refuses -- the
  invalid parameter reported, EINVAL, -1 -- what the bounds-checked runtime
  does not accept: a character that is not a conversion where one must come
  (%n, %a, %y, ...), a '*' after a width, a format that ends inside a
  conversion, a lead byte with no trailing byte, a counted string (%Z) whose
  length passes its maximum or, wide, is odd or misaligned.
===========================================================================*/

static int OUTPUT_ENGINE(EX_OUTPUT_STREAM *stream, const OUTPUT_CHAR *format, char *arguments)
{
    int charactersWritten = 0;          /* charsout: -1 once the stream is full    */
    int state = FORMAT_STATE_NORMAL;
    int flags = 0;
    int fieldWidth = 0;
    int precision = 0;
    int prefixLength = 0;
    int textLength = 0;
    int noOutput = 0;
    int capitalExponent = 0;            /* capexp: EX_FLOAT_CAPITALS | EX_FLOAT_ALTERNATE */
    int bufferIsWide = 0;               /* the text is wide (WCHAR) */
    int radix, hexAdd = 0;
    OUTPUT_CHAR prefix[2];
    OUTPUT_CHAR character;
    char *heapBuffer = NULL;
    union {
        const char  *narrow;
        const WCHAR *wide;
    } text;
    union {
        char  narrow[OUTPUT_BUFFER_SIZE + 1];   /* +1: room for a forced octal '0' */
        WCHAR wide[OUTPUT_BUFFER_SIZE + 1];
    } buffer;

    text.narrow = NULL;
    if (stream == NULL || format == NULL)
        return ReportOutputError();

    while ((character = *format++) != 0 && charactersWritten >= 0) {
        unsigned int characterClass = 0;
        if ((unsigned int)(character - ' ') < FORMAT_TABLE_CHARACTERS)
            characterClass = kFormatTable[character - ' '] & 0x0F;
        state = kFormatTable[characterClass * FORMAT_STATE_COUNT + state] >> 4;
        if (state == FORMAT_STATE_INVALID)
            return ReportOutputError();

        switch (state) {
        case FORMAT_STATE_NORMAL:
        normal_state:
            /* A character to copy -- narrow, a lead byte with its trail byte. */
#if !OUTPUT_WIDE
            bufferIsWide = 0;
            if (isleadbyte((unsigned char)character)) {
                WRITE_CHARACTER(character, stream, &charactersWritten);
                character = *format++;
                if (character == 0)
                    return ReportOutputError();
            }
#else
            bufferIsWide = 1;
#endif
            WRITE_CHARACTER(character, stream, &charactersWritten);
            break;

        case FORMAT_STATE_PERCENT:
            prefixLength = fieldWidth = noOutput = capitalExponent = 0;
            flags = 0;
            precision = -1;
            bufferIsWide = 0;
            break;

        case FORMAT_STATE_FLAG:
            switch (character) {
            case '-': flags |= FL_LEFT;      break;
            case '+': flags |= FL_SIGN;      break;
            case ' ': flags |= FL_SIGNSP;    break;
            case '#': flags |= FL_ALTERNATE; break;
            case '0': flags |= FL_LEADZERO;  break;
            }
            break;

        case FORMAT_STATE_WIDTH:
            if (character == '*') {
                fieldWidth = *(int *)arguments;
                arguments += sizeof(int);
                if (fieldWidth < 0) {           /* a negative width: '-' and its size */
                    flags |= FL_LEFT;
                    fieldWidth = -fieldWidth;
                }
            } else {
                fieldWidth = fieldWidth * 10 + (character - '0');
            }
            break;

        case FORMAT_STATE_DOT:
            precision = 0;                      /* a '.' alone means 0 */
            break;

        case FORMAT_STATE_PRECISION:
            if (character == '*') {
                precision = *(int *)arguments;
                arguments += sizeof(int);
                if (precision < 0)
                    precision = -1;             /* negative: the default */
            } else {
                precision = precision * 10 + (character - '0');
            }
            break;

        case FORMAT_STATE_SIZE:
            switch (character) {
            case 'l':
                if (*format == 'l') {
                    format++;
                    flags |= FL_LONGLONG;
                } else {
                    flags |= FL_LONG;
                }
                break;
            case 'I':
                if (format[0] == '6' && format[1] == '4') {
                    format += 2;
                    flags |= FL_I64;
                } else if (format[0] == '3' && format[1] == '2') {
                    format += 2;
                    flags &= ~FL_I64;
                } else if (format[0] == 'd' || format[0] == 'i' || format[0] == 'o' ||
                           format[0] == 'u' || format[0] == 'x' || format[0] == 'X') {
                    /* %Id and the others: the size of a pointer, 32 bits */
                } else {
                    state = FORMAT_STATE_NORMAL;    /* "I" not a size: copied */
                    goto normal_state;
                }
                break;
            case 'h': flags |= FL_SHORT;    break;
            case 'w': flags |= FL_WIDECHAR; break;
            }                                       /* 'F', 'N', 'L': no effect */
            break;

        case FORMAT_STATE_TYPE:
            switch (character) {
            case 'C':
                if ((flags & (FL_SHORT | FL_LONG | FL_WIDECHAR)) == 0)
#if !OUTPUT_WIDE
                    flags |= FL_WIDECHAR;           /* %C is the other width's character */
#else
                    flags |= FL_SHORT;
#endif
                /* fall through */
            case 'c': {
#if !OUTPUT_WIDE
                if ((flags & (FL_LONG | FL_WIDECHAR)) != 0) {
                    WCHAR wideCharacter = *(WCHAR *)arguments;
                    arguments += sizeof(int);
                    if (SafecrtWideToMultibyte(&textLength, buffer.narrow, OUTPUT_BUFFER_SIZE, wideCharacter) != 0)
                        noOutput = 1;
                } else {
                    buffer.narrow[0] = (char)*(int *)arguments;
                    arguments += sizeof(int);
                    textLength = 1;
                }
                text.narrow = buffer.narrow;
#else
                WCHAR wideCharacter = (WCHAR)*(int *)arguments;
                arguments += sizeof(int);
                bufferIsWide = 1;
                if ((flags & FL_SHORT) != 0) {
                    char narrowCharacter[2];
                    narrowCharacter[0] = (char)(wideCharacter & 0xFF);
                    narrowCharacter[1] = 0;
                    if (mbtowc(&buffer.wide[0], narrowCharacter, __mb_cur_max) < 0)
                        noOutput = 1;
                } else {
                    buffer.wide[0] = wideCharacter;
                }
                text.wide = buffer.wide;
                textLength = 1;
#endif
                break;
            }

            case 'Z': {
                /* A counted string (ANSI_STRING / UNICODE_STRING). */
                const EX_COUNTED_STRING *counted = *(const EX_COUNTED_STRING **)arguments;
                arguments += sizeof(void *);
                if (counted == NULL || counted->Buffer == NULL) {
                    text.narrow = kNullString;
                    textLength = (int)strlen(kNullString);
                } else {
                    if (counted->MaximumLength < counted->Length)
                        return ReportOutputError();
                    if ((flags & FL_WIDECHAR) != 0) {
                        if ((counted->Length & 1) != 0 || ((ULONG_PTR)counted->Buffer & 1) != 0)
                            return ReportOutputError();
                        text.wide = (const WCHAR *)counted->Buffer;
                        textLength = counted->Length / (int)sizeof(WCHAR);
                        bufferIsWide = 1;
                    } else {
                        bufferIsWide = 0;
                        text.narrow = counted->Buffer;
                        textLength = counted->Length;
                    }
                }
                break;
            }

            case 'S':
                if ((flags & (FL_SHORT | FL_LONG | FL_WIDECHAR)) == 0)
#if !OUTPUT_WIDE
                    flags |= FL_WIDECHAR;           /* %S is the other width's string */
#else
                    flags |= FL_SHORT;
#endif
                /* fall through */
            case 's': {
                /* All of the string, or at most the precision's count. */
                int limit = precision == -1 ? 0x7FFFFFFF : precision;
                text.narrow = *(const char **)arguments;
                arguments += sizeof(void *);
#if !OUTPUT_WIDE
                if ((flags & (FL_LONG | FL_WIDECHAR)) != 0) {
                    const WCHAR *scan;
                    if (text.wide == NULL)
                        text.wide = kWideNullString;
                    bufferIsWide = 1;
                    for (scan = text.wide; limit-- != 0 && *scan != 0; scan++) {}
                    textLength = (int)(scan - text.wide);
                } else {
                    const char *scan;
                    if (text.narrow == NULL)
                        text.narrow = kNullString;
                    for (scan = text.narrow; limit-- != 0 && *scan != 0; scan++) {}
                    textLength = (int)(scan - text.narrow);
                }
#else
                if ((flags & FL_SHORT) != 0) {
                    const char *scan;
                    if (text.narrow == NULL)
                        text.narrow = kNullString;
                    scan = text.narrow;
                    for (textLength = 0; textLength < limit && *scan != 0; textLength++) {
                        if (isleadbyte((unsigned char)*scan))
                            scan++;
                        scan++;
                    }
                } else {
                    const WCHAR *scan;
                    if (text.wide == NULL)
                        text.wide = kWideNullString;
                    bufferIsWide = 1;
                    for (scan = text.wide; limit-- != 0 && *scan != 0; scan++) {}
                    textLength = (int)(scan - text.wide);
                }
#endif
                break;
            }

            case 'E':
            case 'G':
                capitalExponent = EX_FLOAT_CAPITALS;
                character = (OUTPUT_CHAR)(character + ('a' - 'A'));
                /* fall through */
            case 'e':
            case 'f':
            case 'g': {
                /* The C runtime's text of the double (exmsvcrt_floatcvt.c). */
                char *floatText = buffer.narrow;
                SIZE_T floatBufferSize = OUTPUT_BUFFER_SIZE;
                double value;
                flags |= FL_SIGNED;
                if (precision < 0) {
                    precision = 6;
                } else if (precision == 0) {
                    if (character == 'g')
                        precision = 1;              /* ANSI: %.0g is %.1g */
                } else {
                    if (precision > OUTPUT_MAX_PRECISION)
                        precision = OUTPUT_MAX_PRECISION;
                    if (precision > OUTPUT_BUFFER_SIZE - FLOAT_CONVERSION_RESERVE) {
                        heapBuffer = (char *)malloc(FLOAT_CONVERSION_RESERVE + (SIZE_T)precision);
                        if (heapBuffer != NULL) {
                            floatText = heapBuffer;
                            floatBufferSize = FLOAT_CONVERSION_RESERVE + (SIZE_T)precision;
                        } else {
                            precision = OUTPUT_BUFFER_SIZE - FLOAT_CONVERSION_RESERVE;
                        }
                    }
                }
                if ((flags & FL_ALTERNATE) != 0)
                    capitalExponent |= EX_FLOAT_ALTERNATE;
                value = *(double *)arguments;
                arguments += sizeof(double);
                ExMsvcrtFloatText(value, floatText, floatBufferSize, (char)character, precision, capitalExponent);
                if (*floatText == '-') {
                    flags |= FL_NEGATIVE;
                    floatText++;
                }
                text.narrow = floatText;
                textLength = (int)strlen(floatText);
                break;
            }

            case 'd':
            case 'i':
                flags |= FL_SIGNED;
                radix = 10;
                goto integer_conversion;

            case 'u':
                radix = 10;
                goto integer_conversion;

            case 'p':
                precision = 2 * (int)sizeof(void *);    /* every hex digit of a pointer */
                /* fall through */
            case 'X':
                hexAdd = 'A' - '9' - 1;
                goto hexadecimal_conversion;

            case 'x':
                hexAdd = 'a' - '9' - 1;
            hexadecimal_conversion:
                radix = 16;
                if ((flags & FL_ALTERNATE) != 0) {
                    prefix[0] = '0';
                    prefix[1] = (OUTPUT_CHAR)('x' - 'a' + '9' + 1 + hexAdd);   /* 'x' or 'X' */
                    prefixLength = 2;
                }
                goto integer_conversion;

            case 'o':
                radix = 8;
                if ((flags & FL_ALTERNATE) != 0)
                    flags |= FL_FORCEOCTAL;
            integer_conversion: {
                unsigned __int64 number;
                __int64 value;
                char *digitWrite;
                char *digitsEnd = buffer.narrow + OUTPUT_BUFFER_SIZE;

                /* The argument, sign- or zero-extended as its size says. */
                if ((flags & (FL_I64 | FL_LONGLONG)) != 0) {
                    value = *(__int64 *)arguments;
                    arguments += sizeof(__int64);
                } else {
                    int argument = *(int *)arguments;
                    arguments += sizeof(int);
                    if ((flags & FL_SHORT) != 0)
                        value = (flags & FL_SIGNED) ? (__int64)(short)argument : (__int64)(unsigned short)argument;
                    else
                        value = (flags & FL_SIGNED) ? (__int64)argument : (__int64)(unsigned int)argument;
                }
                if ((flags & FL_SIGNED) != 0 && value < 0) {
                    number = 0 - (unsigned __int64)value;   /* two's complement, as Vista negates */
                    flags |= FL_NEGATIVE;
                } else {
                    number = (unsigned __int64)value;
                }
                if ((flags & (FL_I64 | FL_LONGLONG)) == 0)
                    number &= 0xFFFFFFFFULL;            /* a 32-bit value: no sign in the high half */

                if (precision < 0) {
                    precision = 1;
                } else {
                    flags &= ~FL_LEADZERO;              /* a precision turns '0' off (ANSI) */
                    if (precision > OUTPUT_MAX_PRECISION)
                        precision = OUTPUT_MAX_PRECISION;
                }
                if (number == 0)
                    prefixLength = 0;                   /* no "0x" before a zero */

                /* The digits, last first, from the end of the buffer; precision 0
                   with the value 0 gives none. Narrow in both engines, as Vista
                   writes them: the wide one converts them on output. */
                digitWrite = digitsEnd;
                while (precision-- > 0 || number != 0) {
                    unsigned int remainder;
                    int digit;
                    number = ExMsvcrtDivideByBase(number, (unsigned int)radix, &remainder);
                    digit = (int)remainder + '0';
                    if (digit > '9')
                        digit += hexAdd;
                    *digitWrite-- = (char)digit;
                }
                textLength = (int)(digitsEnd - digitWrite);
                digitWrite++;
                if ((flags & FL_FORCEOCTAL) != 0 && (textLength == 0 || digitWrite[0] != '0')) {
                    *--digitWrite = '0';                /* '#' with %o: a leading 0 */
                    textLength++;
                }
                text.narrow = digitWrite;
                break;
            }
            }

            /* The conversion's text with its sign or prefix, its padding and
               justification. */
            if (!noOutput) {
                int padding;
                if ((flags & FL_SIGNED) != 0) {
                    if ((flags & FL_NEGATIVE) != 0) {
                        prefix[0] = '-';
                        prefixLength = 1;
                    } else if ((flags & FL_SIGN) != 0) {
                        prefix[0] = '+';
                        prefixLength = 1;
                    } else if ((flags & FL_SIGNSP) != 0) {
                        prefix[0] = ' ';
                        prefixLength = 1;
                    }
                }
                padding = fieldWidth - textLength - prefixLength;
                if ((flags & (FL_LEFT | FL_LEADZERO)) == 0)
                    WRITE_REPEATED(' ', padding, stream, &charactersWritten);
                WRITE_STRING(prefix, prefixLength, stream, &charactersWritten);
                if ((flags & FL_LEADZERO) != 0 && (flags & FL_LEFT) == 0)
                    WRITE_REPEATED('0', padding, stream, &charactersWritten);
#if !OUTPUT_WIDE
                if (bufferIsWide && textLength > 0) {
                    /* A wide text: each character in the locale's code page. */
                    const WCHAR *scan = text.wide;
                    int count = textLength;
                    while (count-- != 0) {
                        char multibyte[EX_MB_LEN_MAX + 1];
                        int length;
                        if (SafecrtWideToMultibyte(&length, multibyte, sizeof(multibyte), *scan++) != 0 ||
                            length == 0) {
                            charactersWritten = -1;
                            break;
                        }
                        WRITE_STRING(multibyte, length, stream, &charactersWritten);
                    }
                } else {
                    WRITE_STRING(text.narrow, textLength, stream, &charactersWritten);
                }
#else
                if (!bufferIsWide && textLength > 0) {
                    /* A narrow text: each character from the locale's code page. */
                    const char *scan = text.narrow;
                    int count = textLength;
                    while (count-- > 0) {
                        WCHAR wideCharacter;
                        int length = mbtowc(&wideCharacter, scan, __mb_cur_max);
                        if (length <= 0) {
                            charactersWritten = -1;
                            break;
                        }
                        WRITE_CHARACTER(wideCharacter, stream, &charactersWritten);
                        scan += length;
                    }
                } else {
                    WRITE_STRING(text.wide, textLength, stream, &charactersWritten);
                }
#endif
                if (charactersWritten >= 0 && (flags & FL_LEFT) != 0)
                    WRITE_REPEATED(' ', padding, stream, &charactersWritten);
            }
            if (heapBuffer != NULL) {
                free(heapBuffer);
                heapBuffer = NULL;
            }
            break;
        }
    }

    /* A format must end on ordinary text or a finished conversion. */
    if (state != FORMAT_STATE_NORMAL && state != FORMAT_STATE_TYPE)
        return ReportOutputError();
    return charactersWritten;
}
