/*===========================================================================
  exmsvcrt_input.c -- ExMsvcrt.dll: Windows XP's formatted-input engine and
                      the three functions Windows XP builds on it that
                      Windows 2000's msvcrt.dll lacks:

      _snscanf   (char)    scan at most N characters of a string
      _snwscanf  (wchar_t) scan at most N characters of a wide string
      _cwscanf   (wchar_t) scan wide characters typed at the console

  WHAT WINDOWS XP DOES
  --------------------
  Windows XP's msvcrt.dll (7.0.2600.5512, read with its symbols) compiles one
  C-runtime source, input.c, three times:

    _input   (77C43C8F)  narrow, reading a FILE stream      -> _snscanf
    _winput  (77C44ACD)  wide,   reading a FILE stream      -> _snwscanf
    the console build (77C3DBC3, wide, CPRFLAG)             -> _cwscanf

  _snscanf (77C3FAD4) and _snwscanf (77C3FB0C) give the engine a string
  stream: a FILE on the stack whose buffer is the caller's string, whose
  count (_cnt) is the length the caller allows -- in bytes, so twice the
  character count for the wide one -- and whose flags are _IOREAD | _IOSTRG |
  _IOMYBUF (0x49). The engine then reads characters until the count runs out,
  exactly as sscanf reads until the terminating NUL; a NUL inside the allowed
  length is an ordinary character. _cwscanf (77C3E94F) hands the console
  build the format and the arguments; that build reads each character with
  _getwche_lk -- typed and echoed -- and puts one back with _ungetwch_lk, and
  never sees an end of file. None of the three takes a lock around the scan.

  THIS FILE
  ---------
  ExmsvcrtXpInput below is that engine, ported statement by statement, with
  the three builds' compile-time differences turned into the source kind:

    * narrow: characters are bytes; white space is isspace(), digits
      isdigit() of the character as an int; a format's double-byte character
      is matched in both bytes (isleadbyte); %lc / %ls / %l[ convert one
      multibyte character with mbtowc; the decimal point is the locale's
      first decimal-point byte;
    * wide: characters are wchar_t; white space is iswspace(), a digit is a
      character below 256 that isdigit() accepts; %hc / %hs / %h[ convert
      with wctomb; the decimal point is mbtowc() of the locale's; a scanset
      has a bit for each of the 65,536 characters (8 KB);
    * console: as wide, reading from the console (exmsvcrt_conio.c); there is
      no end of input, so the end-of-input tests of the stream builds are
      absent, as they are in Windows XP's console build.

  Everything locale-dependent -- isspace, isdigit, isxdigit, iswctype,
  isleadbyte, mbtowc, wctomb, wcstombs, MB_CUR_MAX, the decimal point -- is
  Windows 2000's own msvcrt.dll (but for white space among the first 256
  wide characters, where Windows 2000's table is older than XP's: see
  XpInputIsWideSpace), the C runtime the program itself
  runs on, so a program that called setlocale sees its locale honoured here
  exactly as Windows XP's engine honours it in Windows XP's msvcrt. Floating
  point fields are converted by Windows 2000's C runtime as well: _fassign
  (77C4C171) gives a double to _atodbl and a float to _atoflt; Windows 2000's
  msvcrt exports _atodbl, and its _atoflt is reached through its own sscanf
  "%f" on the very text the engine collected (the same conversion routine
  Windows 2000's _fassign calls).

  Windows XP's quirks are kept, since a program can observe them: "%I64n"
  stores the (zero) 64-bit accumulator rather than the character count; any
  length modifier but none -- h, l, L, ll -- makes a floating-point field a
  double; and the wide build never answers EOF (an empty string scans to 0)
  and does not stop at the end of the input between fields, because its
  end-of-input tests there compare a zero-extended 16-bit character with -1.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Windows 2000's own C runtime (msvcrt.dll): the locale-dependent character
  classification and conversion the engine uses, and its heap.
---------------------------------------------------------------------------*/
__declspec(dllimport) int    __cdecl isspace(int c);
__declspec(dllimport) int    __cdecl isdigit(int c);
__declspec(dllimport) int    __cdecl isxdigit(int c);
__declspec(dllimport) int    __cdecl isleadbyte(int c);
__declspec(dllimport) int    __cdecl iswctype(unsigned short c, unsigned short type);
__declspec(dllimport) int    __cdecl mbtowc(WCHAR *wideCharacter, const char *multibyte, SIZE_T count);
__declspec(dllimport) int    __cdecl wctomb(char *multibyte, WCHAR wideCharacter);
__declspec(dllimport) SIZE_T __cdecl wcstombs(char *destination, const WCHAR *source, SIZE_T count);
__declspec(dllimport) int    __cdecl _atodbl(void *value, char *text);
__declspec(dllimport) int    __cdecl sscanf(const char *input, const char *format, ...);
__declspec(dllimport) void * __cdecl localeconv(void);
__declspec(dllimport) void * __cdecl malloc(SIZE_T size);
__declspec(dllimport) void   __cdecl free(void *memory);
__declspec(dllimport) extern int __mb_cur_max;            /* MB_CUR_MAX */

/* The console's character source (exmsvcrt_conio.c): Windows XP's
   _getwche_lk and _ungetwch_lk. */
unsigned short ExMsvcrtGetwcheUnlocked(void);
unsigned short ExMsvcrtUngetwchUnlocked(unsigned short character);

/*---------------------------------------------------------------------------
  Constants of Windows XP's input.c.
---------------------------------------------------------------------------*/
#define XP_INPUT_EOF              (-1)        /* EOF                              */
#define XP_INPUT_WEOF             0xFFFF      /* WEOF                             */
#define XP_INPUT_CVTBUFSIZE       349         /* (309 + 40): longest float field  */
#define XP_INPUT_NARROW_SET_BYTES 32          /* a bit per char value: 256 / 8    */
#define XP_INPUT_WIDE_SET_BYTES   0x2000      /* a bit per wchar_t value: 65,536 / 8 */
#define XP_INPUT_CTYPE_SPACE      0x0008      /* ctype.h _SPACE (iswctype mask)  */
#define XP_INPUT_LEFT_BRACKET     ('[' | ('a' - 'A'))   /* '[' in the lowered switch */

/* The three builds of the engine (see the file header). */
typedef enum XP_INPUT_KIND {
    XpInputNarrowString,                      /* _input on a string stream        */
    XpInputWideString,                        /* _winput on a string stream       */
    XpInputWideConsole                        /* the console build (CPRFLAG)      */
} XP_INPUT_KIND;

/* The fields of the FILE a string stream is (stdio.h): the position in the
   caller's string, the string itself, and the bytes still allowed. */
typedef struct XP_INPUT_SOURCE {
    XP_INPUT_KIND        kind;
    const unsigned char *position;            /* FILE._ptr  */
    const unsigned char *bufferStart;         /* FILE._base */
    LONG                 bytesLeft;           /* FILE._cnt  */
} XP_INPUT_SOURCE;

/*===========================================================================
  The character source: Windows XP's _inc and _un_inc for each build.
===========================================================================*/

/* _inc: the next character, or EOF / WEOF.
     narrow string (77C43C35, _getc_lk): --_cnt, then the byte at _ptr; below
       zero _filbuf, which answers EOF for a string stream at once;
     wide string (_getwc_lk on a string stream): _cnt -= 2, then the wchar_t
       at _ptr; below zero _filwbuf, WEOF for a string stream;
     console: _getwche_lk. */
static int XpInputReadCharacter(XP_INPUT_SOURCE *source)
{
    switch (source->kind) {
    case XpInputNarrowString:
        if (--source->bytesLeft < 0) return XP_INPUT_EOF;
        return *source->position++;
    case XpInputWideString: {
        unsigned short character;
        if ((source->bytesLeft -= (LONG)sizeof(WCHAR)) < 0) return XP_INPUT_WEOF;
        character = (unsigned short)(source->position[0] | (source->position[1] << 8));
        source->position += sizeof(WCHAR);
        return character;
    }
    default:
        return ExMsvcrtGetwcheUnlocked();
    }
}

/* _un_inc: give a character back (nothing for EOF / WEOF).
     narrow string (77C43C50 -> _ungetc_lk 77C41EAE) and wide string
     (_ungetwc_lk): a string stream's buffer is never written -- the
       character goes back only when it is the one the buffer holds there;
       at the very start of the buffer nothing goes back unless the count
       is spent (then the position first steps forward one character);
     console: _ungetwch_lk. */
static void XpInputUnreadCharacter(XP_INPUT_SOURCE *source, int character)
{
    if (source->kind == XpInputNarrowString) {
        if (character == XP_INPUT_EOF) return;
        if (source->position == source->bufferStart) {
            if (source->bytesLeft != 0) return;
            source->position++;
        }
        source->position--;
        if (*source->position != (unsigned char)character) { source->position++; return; }
        source->bytesLeft++;
        return;
    }
    if (character == XP_INPUT_WEOF) return;
    if (source->kind == XpInputWideString) {
        unsigned short held;
        if (source->position == source->bufferStart) {
            if (source->bytesLeft != 0) return;
            source->position += sizeof(WCHAR);
        }
        source->position -= sizeof(WCHAR);
        held = (unsigned short)(source->position[0] | (source->position[1] << 8));
        if (held != (unsigned short)character) { source->position += sizeof(WCHAR); return; }
        source->bytesLeft += (LONG)sizeof(WCHAR);
        return;
    }
    ExMsvcrtUngetwchUnlocked((unsigned short)character);
}

/* iswspace as Windows XP's msvcrt answers it. For a character below 256 XP
   reads its own wide character-type table (_pwctype, 77C12AAA), which is the
   whole of Latin-1: its white space is TAB, LF, VT, FF, CR, SPACE and the
   NO-BREAK SPACE (A0h). Windows 2000's msvcrt has an older table there
   (7803DC82) that classifies only ASCII, so A0h is not white space to its
   iswspace; the engine therefore applies XP's table for these 256
   characters. Above 255 both ask Windows (GetStringTypeW, CT_CTYPE1). */
static int XpInputIsWideSpace(unsigned int character)
{
    if (character < 0x100)
        return (character >= 0x09 && character <= 0x0D) || character == 0x20 || character == 0xA0;
    return iswctype((unsigned short)character, XP_INPUT_CTYPE_SPACE);
}

/* Is this character white space, by the build's classification? */
static int XpInputIsSpace(const XP_INPUT_SOURCE *source, int character)
{
    if (source->kind == XpInputNarrowString) return isspace(character);
    return XpInputIsWideSpace((unsigned int)character & 0xFFFF);
}

/* _whiteout (77C43C68, and its wide and console twins): read characters,
   counting each, until one is not white space; return that one. */
static int XpInputSkipWhiteSpace(XP_INPUT_SOURCE *source, int *charactersRead)
{
    int character;
    do {
        ++*charactersRead;
        character = XpInputReadCharacter(source);
    } while (XpInputIsSpace(source, character));
    return character;
}

/* The end-of-input value of the build (only the stream builds have one). */
static int XpInputEndValue(const XP_INPUT_SOURCE *source)
{
    return source->kind == XpInputNarrowString ? XP_INPUT_EOF : XP_INPUT_WEOF;
}

/* _ISDIGIT / _ISXDIGIT: the narrow build classifies the character as an int
   (EOF included); the wide builds only characters below 256, by their low
   byte. */
static int XpInputIsDigit(const XP_INPUT_SOURCE *source, int character)
{
    if (source->kind == XpInputNarrowString) return isdigit(character);
    return (character & 0xFF00) == 0 && isdigit(character & 0xFF);
}

static int XpInputIsHexDigit(const XP_INPUT_SOURCE *source, int character)
{
    if (source->kind == XpInputNarrowString) return isxdigit(character);
    return (character & 0xFF00) == 0 && isxdigit(character & 0xFF);
}

/* _hextodec: a hexadecimal digit as the character code of its value counted
   from '0' (so "number += ch - '0'" adds the value). The narrow build
   (77C43C16) folds the letter to upper case; the wide builds (77C3DB51) ask
   iswctype(_LOWER). */
static int XpInputHexDigitToDecimal(const XP_INPUT_SOURCE *source, int character)
{
    if (XpInputIsDigit(source, character)) return character;
    if (source->kind == XpInputNarrowString) return (character & ~('a' - 'A')) - 7;
    return iswctype((unsigned short)character, 0x0002 /* _LOWER */) ? character - 0x27 : character - 7;
}

/* A format character, as the build reads it. */
static int XpInputFormatCharacter(const XP_INPUT_SOURCE *source, const void *format, SIZE_T index)
{
    if (source->kind == XpInputNarrowString) return ((const unsigned char *)format)[index];
    return ((const unsigned short *)format)[index];
}

/* _fassign (77C4C171): a non-zero flag stores a double (_atodbl), zero a
   float (_atoflt). Windows 2000's msvcrt exports _atodbl; its _atoflt is the
   routine its own sscanf "%f" assigns with, given the same field text. */
static void XpInputAssignFloatingPoint(int flag, void *argument, char *number)
{
    if (flag != 0) {
        BYTE doubleValue[8];
        _atodbl(doubleValue, number);
        __builtin_memcpy(argument, doubleValue, sizeof(doubleValue));
    } else {
        static const char kFloatFormat[] = { '%', 'f', 0 };
        BYTE floatValue[4] = { 0, 0, 0, 0 };
        sscanf(number, kFloatFormat, (void *)floatValue);
        __builtin_memcpy(argument, floatValue, sizeof(floatValue));
    }
}

/* The locale's decimal point: the first character of localeconv()->
   decimal_point, Windows XP's ___decimal_point. */
static const char *XpInputDecimalPoint(void)
{
    const char *const *localeConventions = (const char *const *)localeconv();
    return localeConventions != NULL && localeConventions[0] != NULL ? localeConventions[0] : ".";
}

/*===========================================================================
  The engine: Windows XP's input.c.

  'format' is a char or wchar_t string by the build; 'arguments' walks the
  caller's variable argument list (every argument is a pointer). Returns the
  number of fields assigned -- or, for the stream builds, EOF when the input
  ended before any field was matched or assigned.
===========================================================================*/
static int ExmsvcrtXpInput(XP_INPUT_SOURCE *source, const void *format, char *arguments)
{
    const int wideBuild   = source->kind != XpInputNarrowString;
    const int streamBuild = source->kind != XpInputWideConsole;
    const int endOfInput  = XpInputEndValue(source);
    /* Only the narrow build ever sees the end of the input after a field or
       at the end: Windows XP's wide build compares its 16-bit character,
       zero-extended, with EOF (-1) there (77C450EB, 77C45123), so it never
       stops early and never answers EOF -- an empty string gives 0. Inside a
       %c / %s / %[ field it compares with WEOF and stops as the narrow does. */
    const int endChecks   = source->kind == XpInputNarrowString;
    char  floatText[XP_INPUT_CVTBUFSIZE + 1];          /* narrow float field      */
    WCHAR wideFloatText[XP_INPUT_CVTBUFSIZE + 1];      /* wide float field        */
    unsigned char narrowSet[XP_INPUT_NARROW_SET_BYTES];/* %[ ] of the narrow build */
    unsigned char *scanSet = NULL;                     /* the current %[ ] table  */
    int   scanSetAllocated = 0;                        /* the wide table is heap  */
    SIZE_T formatIndex = 0;                            /* the format position     */
    int   character = 0;                               /* the current input char  */
    int   charactersRead = 0;                          /* charcount               */
    int   fieldsAssigned = 0;                          /* count                   */
    char  fieldsMatched = 0;                           /* match                   */
    char *savedArguments = arguments;                  /* arglistsave             */
    void *pointer = NULL;                              /* the receiving argument  */

    while (XpInputFormatCharacter(source, format, formatIndex) != 0) {
        int formatCharacter = XpInputFormatCharacter(source, format, formatIndex);

        /* White space in the format: skip white space in the input. */
        if (wideBuild ? XpInputIsWideSpace((unsigned int)formatCharacter) : isspace(formatCharacter)) {
            --charactersRead;
            XpInputUnreadCharacter(source, XpInputSkipWhiteSpace(source, &charactersRead));
            do {
                formatCharacter = XpInputFormatCharacter(source, format, ++formatIndex);
            } while (wideBuild ? XpInputIsWideSpace((unsigned int)formatCharacter) : isspace(formatCharacter));
        }

        if (XpInputFormatCharacter(source, format, formatIndex) == '%') {
            unsigned long number = 0;                  /* the 32-bit accumulator  */
            unsigned long long number64 = 0;           /* the 64-bit accumulator  */
            int   width = 0, widthSet = 0, started = 0;
            int   conversion;                          /* comchr                  */
            int   previousSetCharacter = 0;            /* prevchar                */
            char  doneFlag = 0, longOne = 1, suppress = 0, negative = 0;
            char  reject = 0, wideTarget = 0, wideArgument = 0;   /* widechar, fl_wchar_arg */
            int   integer64 = 0;
            void *fieldStart;

            /* The flags, the width and the length modifiers. */
            while (!doneFlag) {
                conversion = XpInputFormatCharacter(source, format, ++formatIndex);
                if ((wideBuild ? ((conversion & 0xFF00) == 0 && isdigit(conversion & 0xFF))
                               : isdigit(conversion))) {
                    ++widthSet;
                    width = width * 10 + (conversion - '0');
                    continue;
                }
                switch (conversion) {
                case 'F':
                case 'N':
                    break;                             /* far / near: nothing     */
                case 'h':
                    --longOne;
                    --wideTarget;
                    break;
                case 'I': {
                    int next = XpInputFormatCharacter(source, format, formatIndex + 1);
                    int afterNext = next != 0 ? XpInputFormatCharacter(source, format, formatIndex + 2) : 0;
                    if (next == '6' && afterNext == '4') {
                        formatIndex += 2;
                        ++integer64;
                        number64 = 0;
                    } else if (next == '3' && afterNext == '2') {
                        formatIndex += 2;
                    } else if (next != 'd' && next != 'i' && next != 'o' && next != 'x' && next != 'X') {
                        ++doneFlag;                    /* 'I' itself is the conversion */
                    }
                    break;
                }
                case 'L':
                    ++longOne;
                    break;
                case 'l':
                    ++longOne;
                    ++wideTarget;
                    break;
                case 'w':
                    ++wideTarget;
                    break;
                case '*':
                    ++suppress;
                    break;
                default:
                    ++doneFlag;
                    break;
                }
            }

            /* The receiving argument (given back below for a literal '%'). */
            if (!suppress) {
                savedArguments = arguments;
                pointer = *(void **)arguments;
                arguments += sizeof(void *);
            } else {
                pointer = NULL;
            }
            doneFlag = 0;

            /* No explicit size: 'S' and 'C' are the other width's string and
               character. */
            if (wideTarget == 0) {
                int upper = XpInputFormatCharacter(source, format, formatIndex);
                if (upper == 'S' || upper == 'C') wideTarget = wideBuild ? -1 : 1;
                else                              wideTarget = wideBuild ? 1 : -1;
            }

            /* The conversion, lowered (%E and %G as %e and %g). */
            conversion = XpInputFormatCharacter(source, format, formatIndex) | ('a' - 'A');

            if (conversion != 'n') {
                if (conversion != 'c' && conversion != XP_INPUT_LEFT_BRACKET) {
                    character = XpInputSkipWhiteSpace(source, &charactersRead);
                } else {
                    ++charactersRead;
                    character = XpInputReadCharacter(source);
                }
            }

            if (widthSet && width == 0) {              /* a zero-width field      */
                XpInputUnreadCharacter(source, character);
                goto error_return;
            }

            switch (conversion) {
            case 'c':
            case 's':
            case XP_INPUT_LEFT_BRACKET:
                if (conversion == 'c' && !widthSet) { ++widthSet; ++width; }
                if (wideTarget > 0) wideArgument = 1;

                if (conversion == XP_INPUT_LEFT_BRACKET) {
                    SIZE_T setIndex = ++formatIndex;
                    int setByteCount = wideBuild ? XP_INPUT_WIDE_SET_BYTES : XP_INPUT_NARROW_SET_BYTES;
                    if (XpInputFormatCharacter(source, format, setIndex) == '^') {
                        ++setIndex;
                        --reject;                      /* reject = 0xFF           */
                    }
                    /* The table, made on the first %[ of the call: on the stack
                       for the narrow build, from the C runtime's heap for the
                       8 KB wide one (Windows XP takes it from the stack and
                       falls back to the heap). */
                    if (scanSet == NULL) {
                        if (wideBuild) {
                            scanSet = (unsigned char *)malloc(XP_INPUT_WIDE_SET_BYTES);
                            if (scanSet == NULL) goto error_return;
                            scanSetAllocated = 1;
                        } else {
                            scanSet = narrowSet;
                        }
                    }
                    {
                        int clearIndex;
                        for (clearIndex = 0; clearIndex < setByteCount; clearIndex++) scanSet[clearIndex] = 0;
                    }

                    if (XpInputFormatCharacter(source, format, setIndex) == ']') {
                        previousSetCharacter = ']';
                        ++setIndex;
                        scanSet[']' >> 3] = (unsigned char)(1u << (']' & 7));
                    }
                    /* The members, up to the closing ']'. A format that ends
                       before it is refused here; Windows XP's loop has no such
                       test and reads on past the format's terminator (its
                       "truncated format" check after the loop can never
                       fire) -- the one place this port does not follow it. */
                    while (XpInputFormatCharacter(source, format, setIndex) != ']') {
                        unsigned int rangeCharacter = (unsigned int)XpInputFormatCharacter(source, format, setIndex++);
                        if (rangeCharacter == 0) goto error_return;
                        if (rangeCharacter != '-' || previousSetCharacter == 0 ||
                            XpInputFormatCharacter(source, format, setIndex) == ']') {
                            previousSetCharacter = (int)rangeCharacter;
                            scanSet[rangeCharacter >> 3] |= (unsigned char)(1u << (rangeCharacter & 7));
                        } else {                       /* a-z: a range            */
                            unsigned int first, last;
                            rangeCharacter = (unsigned int)XpInputFormatCharacter(source, format, setIndex++);
                            if (rangeCharacter == 0) goto error_return;
                            if ((unsigned int)previousSetCharacter < rangeCharacter) {
                                first = (unsigned int)previousSetCharacter; last = rangeCharacter;
                            } else {
                                first = rangeCharacter; last = (unsigned int)previousSetCharacter;
                            }
                            for (; first <= last; ++first)
                                scanSet[first >> 3] |= (unsigned char)(1u << (first & 7));
                            previousSetCharacter = 0;
                        }
                    }
                    formatIndex = setIndex;            /* at the ']'              */
                }

                /* Read the field (start != pointer tells a match). */
                fieldStart = pointer;
                --charactersRead;
                XpInputUnreadCharacter(source, character);
                while (!widthSet || width-- != 0) {
                    int accepted;
                    ++charactersRead;
                    character = XpInputReadCharacter(source);
                    if (streamBuild && character == endOfInput) {
                        accepted = 0;
                    } else if (conversion == 'c') {
                        accepted = 1;
                    } else if (conversion == 's') {
                        accepted = !((unsigned int)character >= '\t' && (unsigned int)character <= '\r') &&
                                   character != ' ';
                    } else {
                        unsigned int setCharacter = wideBuild ? ((unsigned int)character & 0xFFFF)
                                                              : (unsigned int)character;
                        accepted = ((scanSet[setCharacter >> 3] ^ (unsigned char)reject) &
                                    (1u << (setCharacter & 7))) != 0;
                    }
                    if (!accepted) {
                        --charactersRead;
                        XpInputUnreadCharacter(source, character);
                        break;
                    }
                    if (suppress) {
                        fieldStart = (char *)fieldStart + (wideBuild ? sizeof(WCHAR) : 1);
                        continue;
                    }
                    if (!wideBuild && wideArgument) {
                        /* a multibyte character into a wchar_t */
                        char multibyte[2];
                        WCHAR converted = 0;
                        multibyte[0] = (char)character;
                        if (isleadbyte((unsigned char)character)) {
                            ++charactersRead;
                            multibyte[1] = (char)XpInputReadCharacter(source);
                        }
                        mbtowc(&converted, multibyte, (SIZE_T)__mb_cur_max);
                        __builtin_memcpy(pointer, &converted, sizeof(WCHAR));
                        pointer = (char *)pointer + sizeof(WCHAR);
                    } else if (wideBuild && wideArgument) {
                        WCHAR stored = (WCHAR)character;
                        __builtin_memcpy(pointer, &stored, sizeof(WCHAR));
                        pointer = (char *)pointer + sizeof(WCHAR);
                    } else if (wideBuild) {
                        /* a wide character into multibyte; a failed conversion
                           (-1) moves the pointer back one byte, as XP's does */
                        pointer = (char *)pointer + wctomb((char *)pointer, (WCHAR)character);
                    } else {
                        *(char *)pointer = (char)character;
                        pointer = (char *)pointer + 1;
                    }
                }
                if (fieldStart == pointer) goto error_return;
                if (!suppress) {
                    ++fieldsAssigned;
                    if (conversion != 'c') {
                        if (wideArgument) { WCHAR terminator = 0; __builtin_memcpy(pointer, &terminator, sizeof(WCHAR)); }
                        else              *(char *)pointer = 0;
                    }
                }
                break;

            case 'i':                                  /* d, o or x by the input  */
            case 'x':
                if (conversion == 'i') conversion = 'd';
                if (character == '-' || character == '+') {
                    if (character == '-') ++negative;
                    if (--width == 0 && widthSet) {
                        ++doneFlag;
                    } else {
                        ++charactersRead;
                        character = XpInputReadCharacter(source);
                    }
                }
                if (character == '0') {
                    ++charactersRead;
                    character = XpInputReadCharacter(source);
                    if (character == 'x' || character == 'X') {
                        ++charactersRead;
                        character = XpInputReadCharacter(source);
                        if (widthSet) {
                            width -= 2;
                            if (width < 1) ++doneFlag;
                        }
                        conversion = 'x';
                    } else {
                        ++started;
                        if (conversion != 'x') {
                            if (widthSet && --width == 0) ++doneFlag;
                            conversion = 'o';
                        } else {
                            /* a hex number with a leading 0: keep the 0 */
                            --charactersRead;
                            XpInputUnreadCharacter(source, character);
                            character = '0';
                        }
                    }
                }
                goto get_number;

            case 'p':
                longOne = 1;                           /* %hp is %p               */
                /* fall through: read as %x's digits with %d's sign */
            case 'o':
            case 'u':
            case 'd':
                if (character == '-' || character == '+') {
                    if (character == '-') ++negative;
                    if (--width == 0 && widthSet) {
                        ++doneFlag;
                    } else {
                        ++charactersRead;
                        character = XpInputReadCharacter(source);
                    }
                }
            get_number:
                while (!doneFlag) {
                    if (conversion == 'x' || conversion == 'p') {
                        if (XpInputIsHexDigit(source, character)) {
                            if (integer64) number64 <<= 4; else number <<= 4;
                            character = XpInputHexDigitToDecimal(source, character);
                        } else {
                            ++doneFlag;
                        }
                    } else if (XpInputIsDigit(source, character)) {
                        if (conversion == 'o') {
                            if (character < '8') { if (integer64) number64 <<= 3; else number <<= 3; }
                            else ++doneFlag;
                        } else {
                            if (integer64) number64 *= 10; else number = number * 10;
                        }
                    } else {
                        ++doneFlag;
                    }
                    if (!doneFlag) {
                        ++started;
                        if (integer64) number64 += (unsigned long long)(long long)(character - '0');
                        else           number += (unsigned long)(character - '0');
                        if (widthSet && --width == 0) {
                            ++doneFlag;
                        } else {
                            ++charactersRead;
                            character = XpInputReadCharacter(source);
                        }
                    } else {
                        --charactersRead;
                        XpInputUnreadCharacter(source, character);
                    }
                }
                if (negative) {
                    if (integer64) number64 = (unsigned long long)(-(long long)number64);
                    else           number = (unsigned long)(-(long)number);
                }
                if (!started) goto error_return;
                if (suppress) break;
                ++fieldsAssigned;
            assign_number:
                if (integer64) {
                    __builtin_memcpy(pointer, &number64, sizeof(number64));
                } else if (longOne) {
                    __builtin_memcpy(pointer, &number, sizeof(number));
                } else {
                    unsigned short shortNumber = (unsigned short)number;
                    __builtin_memcpy(pointer, &shortNumber, sizeof(shortNumber));
                }
                break;

            case 'n':                                  /* the count so far        */
                number = (unsigned long)charactersRead;
                if (!suppress) goto assign_number;
                break;

            case 'e':
            case 'f':
            case 'g': {                                /* a floating-point field  */
                SIZE_T length = 0;
                const char *decimalPoint = XpInputDecimalPoint();
                if (character == '-' || character == '+') {
                    if (character == '-') {
                        if (wideBuild) wideFloatText[length++] = '-'; else floatText[length++] = '-';
                    }
                    --width;
                    ++charactersRead;
                    character = XpInputReadCharacter(source);
                }
                if (!widthSet || width > XP_INPUT_CVTBUFSIZE) width = XP_INPUT_CVTBUFSIZE;

                while (XpInputIsDigit(source, character) && width-- != 0) {
                    ++started;
                    if (wideBuild) wideFloatText[length++] = (WCHAR)character; else floatText[length++] = (char)character;
                    ++charactersRead;
                    character = XpInputReadCharacter(source);
                }
                /* the decimal point */
                {
                    int pointMatches;
                    WCHAR wideDecimalPoint = 0;
                    if (wideBuild) {
                        mbtowc(&wideDecimalPoint, decimalPoint, (SIZE_T)__mb_cur_max);
                        pointMatches = wideDecimalPoint == (WCHAR)character;
                    } else {
                        pointMatches = decimalPoint[0] == (char)character;
                    }
                    if (pointMatches && width-- != 0) {
                        ++charactersRead;
                        character = XpInputReadCharacter(source);
                        if (wideBuild) wideFloatText[length++] = wideDecimalPoint; else floatText[length++] = decimalPoint[0];
                        while (XpInputIsDigit(source, character) && width-- != 0) {
                            ++started;
                            if (wideBuild) wideFloatText[length++] = (WCHAR)character; else floatText[length++] = (char)character;
                            ++charactersRead;
                            character = XpInputReadCharacter(source);
                        }
                    }
                }
                /* the exponent */
                if (started && (character == 'e' || character == 'E') && width-- != 0) {
                    if (wideBuild) wideFloatText[length++] = 'e'; else floatText[length++] = 'e';
                    ++charactersRead;
                    character = XpInputReadCharacter(source);
                    if (character == '-' || character == '+') {
                        if (character == '-') {
                            if (wideBuild) wideFloatText[length++] = '-'; else floatText[length++] = '-';
                        }
                        if (width-- == 0) {
                            ++width;
                        } else {
                            ++charactersRead;
                            character = XpInputReadCharacter(source);
                        }
                    }
                    while (XpInputIsDigit(source, character) && width-- != 0) {
                        ++started;
                        if (wideBuild) wideFloatText[length++] = (WCHAR)character; else floatText[length++] = (char)character;
                        ++charactersRead;
                        character = XpInputReadCharacter(source);
                    }
                }
                --charactersRead;
                XpInputUnreadCharacter(source, character);

                if (!started) goto error_return;
                if (suppress) break;
                ++fieldsAssigned;
                if (!wideBuild) {
                    floatText[length] = 0;
                    XpInputAssignFloatingPoint((int)longOne - 1, pointer, floatText);
                } else {
                    /* the wide field in multibyte form, in a block of
                       (length + 1) * sizeof(wchar_t) bytes, as Windows XP's */
                    SIZE_T bytes = (length + 1) * sizeof(WCHAR);
                    char *multibyteText;
                    wideFloatText[length] = 0;
                    multibyteText = (char *)malloc(bytes);
                    if (multibyteText == NULL) goto error_return;
                    wcstombs(multibyteText, wideFloatText, bytes);
                    XpInputAssignFloatingPoint((int)longOne - 1, pointer, multibyteText);
                    free(multibyteText);
                }
                break;
            }

            default:                                   /* '%%' or an unknown one  */
                if (XpInputFormatCharacter(source, format, formatIndex) != character) {
                    --charactersRead;
                    XpInputUnreadCharacter(source, character);
                    goto error_return;
                }
                fieldsMatched--;                       /* undone by the ++ below  */
                if (!suppress) arguments = savedArguments;
                break;
            }

            fieldsMatched++;                           /* a field matched         */
            ++formatIndex;
        } else {
            /* An ordinary character: it must be the next input. */
            ++charactersRead;
            character = XpInputReadCharacter(source);
            if (XpInputFormatCharacter(source, format, formatIndex++) != character) {
                --charactersRead;
                XpInputUnreadCharacter(source, character);
                goto error_return;
            }
            if (!wideBuild && isleadbyte((unsigned char)character)) {
                int secondByte;
                ++charactersRead;
                secondByte = XpInputReadCharacter(source);
                if (XpInputFormatCharacter(source, format, formatIndex++) != secondByte) {
                    --charactersRead;
                    XpInputUnreadCharacter(source, secondByte);
                    --charactersRead;
                    XpInputUnreadCharacter(source, character);
                    goto error_return;
                }
                --charactersRead;                      /* one character, two bytes */
            }
        }

        /* The narrow build stops at the end of the input, unless "%n" is next. */
        if (endChecks && character == endOfInput &&
            (XpInputFormatCharacter(source, format, formatIndex) != '%' ||
             XpInputFormatCharacter(source, format, formatIndex + 1) != 'n'))
            break;
    }

error_return:
    if (scanSetAllocated) free(scanSet);
    if (endChecks && character == endOfInput)
        return (fieldsAssigned != 0 || fieldsMatched != 0) ? fieldsAssigned : XP_INPUT_EOF;
    return fieldsAssigned;
}

/*===========================================================================
  The three exported functions.
===========================================================================*/

/* _snscanf (77C3FAD4): a string stream of 'length' bytes. */
int __cdecl ExMsvcrt_snscanf(const char *input, SIZE_T length, const char *format, ...)
{
    XP_INPUT_SOURCE source;
    char *arguments = (char *)&format + sizeof(format);   /* x86 va_start */
    source.kind = XpInputNarrowString;
    source.position = source.bufferStart = (const unsigned char *)input;
    source.bytesLeft = (LONG)length;
    return ExmsvcrtXpInput(&source, format, arguments);
}

/* _snwscanf (77C3FB0C): a string stream of 'length' wide characters, which
   is length * 2 bytes (the product wraps as Windows XP's 32-bit one does). */
int __cdecl ExMsvcrt_snwscanf(const WCHAR *input, SIZE_T length, const WCHAR *format, ...)
{
    XP_INPUT_SOURCE source;
    char *arguments = (char *)&format + sizeof(format);
    source.kind = XpInputWideString;
    source.position = source.bufferStart = (const unsigned char *)input;
    source.bytesLeft = (LONG)(length + length);
    return ExmsvcrtXpInput(&source, format, arguments);
}

/* _cwscanf (77C3E94F): the console build, no lock taken. */
int __cdecl ExMsvcrt_cwscanf(const WCHAR *format, ...)
{
    XP_INPUT_SOURCE source;
    char *arguments = (char *)&format + sizeof(format);
    source.kind = XpInputWideConsole;
    source.position = source.bufferStart = NULL;
    source.bytesLeft = 0;
    return ExmsvcrtXpInput(&source, format, arguments);
}
