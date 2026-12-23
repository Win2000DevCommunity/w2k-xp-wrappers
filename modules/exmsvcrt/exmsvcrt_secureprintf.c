/*===========================================================================
  exmsvcrt_secureprintf.c -- Windows Vista's bounds-checked formatted output
  of msvcrt.dll: sprintf_s, vsprintf_s, swprintf_s, vswprintf_s,
  _snwprintf_s and _vsnwprintf_s.

  Windows Vista's msvcrt.dll (7.0.6002, SP2) has these from the Visual C++
  2005 runtime's "safecrt" sources, and programs built for Vista import them
  -- the Direct3D shader compiler d3dcompiler_47.dll among them. Windows 2000's
  msvcrt (6.1) and Windows XP's (7.0) have none. This is Vista SP2's code,
  ported from its msvcrt.dll (reverse engineered with its symbols) and run on
  the Windows 2000 C runtime's own state -- errno, the locale's multibyte
  tables (isleadbyte, mbtowc, wctomb, __mb_cur_max), its heap -- so a
  program sees one C runtime:

    the engines         __output_s (0x70880854, narrow) and _woutput_s
                        (0x7086C8CE, wide): exmsvcrt_secureoutput.inl,
                        included twice below, with Vista's format state
                        table __lookuptable_s (0x7086B230) as kFormatTable;
    the string streams  __soutput_s (0x70880BDD) and __swoutput_s
                        (0x7086C7D0): the destination as a FILE with
                        _IOWRT | _IOSTRG; a character that does not fit sets
                        the stream's error (the narrow writer, through
                        __flsbuf_s, also errno = ERANGE); the result's
                        terminator, and the destination's LAST element zeroed
                        whatever the length -- Vista writes it in every call;
                        -2 for "did not fit";
    the functions       vsprintf_s (0x70880B96) / vswprintf_s (0x7086FB04):
                        a NULL destination or format or a zero size is EINVAL;
                        a result that does not fit empties the destination,
                        ERANGE with the invalid parameter reported, -1;
                        _vsnwprintf_s (0x7086D567): at most count characters
                        -- a count below the size truncates to it and answers
                        -1 quietly; _TRUNCATE fills the destination and does
                        the same; any other overflow is ERANGE; sprintf_s,
                        swprintf_s and _snwprintf_s pass their arguments on.

  The floating-point text comes from exmsvcrt_floatcvt.c (Vista formats each
  float through its own _snprintf). Vista's _invalid_parameter reports to
  the debugger and returns (exmsvcrt_secure.c).
===========================================================================*/
#include "excore.h"
#include "exmsvcrt_secure.h"
#include "exmsvcrt_floatcvt.h"
#include "exmsvcrt_internal.h"

/* The Windows 2000 C runtime (msvcrt.dll). */
__declspec(dllimport) int *  __cdecl _errno(void);
__declspec(dllimport) void * __cdecl malloc(SIZE_T size);
__declspec(dllimport) void   __cdecl free(void *memory);
__declspec(dllimport) void * __cdecl memcpy(void *destination, const void *source, SIZE_T size);
__declspec(dllimport) void * __cdecl memset(void *destination, int value, SIZE_T size);
__declspec(dllimport) SIZE_T __cdecl strlen(const char *text);
__declspec(dllimport) int    __cdecl isleadbyte(int character);
__declspec(dllimport) int    __cdecl mbtowc(WCHAR *wideCharacter, const char *multibyte, SIZE_T count);
__declspec(dllimport) int    __cdecl wctomb(char *multibyte, WCHAR wideCharacter);
__declspec(dllimport) extern int __mb_cur_max;

/* MB_LEN_MAX (limits.h). */
#define EX_MB_LEN_MAX  5

/*---------------------------------------------------------------------------
  The format reader: Vista's __lookuptable_s. Indexed by a character from ' '
  to 'x' (minus ' '), the low four bits give its class; indexed by class * 9
  + state, the high four bits give the next state.
---------------------------------------------------------------------------*/
enum {
    FORMAT_STATE_NORMAL,        /* ordinary text */
    FORMAT_STATE_PERCENT,       /* just read '%' */
    FORMAT_STATE_FLAG,          /* - + space # 0 */
    FORMAT_STATE_WIDTH,
    FORMAT_STATE_DOT,
    FORMAT_STATE_PRECISION,
    FORMAT_STATE_SIZE,          /* h l ll w I I32 I64 (F N L read, no effect) */
    FORMAT_STATE_TYPE,          /* C E G S X Z c d e f g i o p s u x */
    FORMAT_STATE_INVALID,
    FORMAT_STATE_COUNT
};
#define FORMAT_TABLE_CHARACTERS 0x59    /* ' ' .. 'x' */

static const unsigned char kFormatTable[FORMAT_TABLE_CHARACTERS] = {
    0x06, 0x80, 0x80, 0x86, 0x80, 0x81, 0x80, 0x00, 0x00,
    0x10, 0x03, 0x86, 0x80, 0x86, 0x82, 0x80, 0x14, 0x05,
    0x05, 0x45, 0x45, 0x45, 0x85, 0x85, 0x85, 0x05, 0x00,
    0x00, 0x30, 0x30, 0x80, 0x50, 0x80, 0x80, 0x00, 0x08,
    0x00, 0x28, 0x27, 0x38, 0x50, 0x57, 0x80, 0x00, 0x07,
    0x00, 0x37, 0x30, 0x30, 0x50, 0x50, 0x88, 0x00, 0x00,
    0x00, 0x20, 0x28, 0x80, 0x88, 0x80, 0x80, 0x00, 0x00,
    0x00, 0x60, 0x60, 0x60, 0x68, 0x68, 0x68, 0x08, 0x08,
    0x07, 0x78, 0x70, 0x70, 0x77, 0x70, 0x70, 0x08, 0x08,
    0x00, 0x00, 0x08, 0x00, 0x08, 0x00, 0x07, 0x08
};

/* The conversion flags (output.c's FL_*). */
#define FL_SIGN        0x0001       /* '+' */
#define FL_SIGNSP      0x0002       /* ' ' */
#define FL_LEFT        0x0004       /* '-' */
#define FL_LEADZERO    0x0008       /* '0' */
#define FL_LONG        0x0010       /* 'l' */
#define FL_SHORT       0x0020       /* 'h' */
#define FL_SIGNED      0x0040
#define FL_ALTERNATE   0x0080       /* '#' */
#define FL_NEGATIVE    0x0100
#define FL_FORCEOCTAL  0x0200
#define FL_WIDECHAR    0x0800       /* 'w' */
#define FL_LONGLONG    0x1000       /* 'll' */
#define FL_I64         0x8000       /* 'I64' */

/* The engine's buffers (output.c): 512 characters for a conversion's text;
   a float's text needs 349 more than its precision (_CVTBUFSIZE), so a
   precision above 163 gets a buffer from the heap. */
#define OUTPUT_BUFFER_SIZE        512
#define OUTPUT_MAX_PRECISION      512
#define FLOAT_CONVERSION_RESERVE  349

static const char  kNullString[]     = "(null)";
static const WCHAR kWideNullString[] = { '(', 'n', 'u', 'l', 'l', ')', 0 };

/* %Z's argument: ANSI_STRING / UNICODE_STRING. */
typedef struct _EX_COUNTED_STRING {
    unsigned short Length;          /* bytes */
    unsigned short MaximumLength;
    char          *Buffer;
} EX_COUNTED_STRING;

/*---------------------------------------------------------------------------
  The string stream: the fields of Vista's FILE the engines use.
---------------------------------------------------------------------------*/
#define STREAM_WRITE   0x0002       /* _IOWRT */
#define STREAM_ERROR   0x0020       /* _IOERR */
#define STREAM_STRING  0x0040       /* _IOSTRG */

typedef struct _EX_OUTPUT_STREAM {
    char *pointer;                  /* _ptr: where the next byte goes */
    int   count;                    /* _cnt: bytes left */
    char *base;                     /* _base */
    int   flags;                    /* _flag */
} EX_OUTPUT_STREAM;

/* The invalid parameter: errno EINVAL, reported, -1 -- the engines' refusal. */
static int ReportOutputError(void)
{
    *_errno() = EX_EINVAL;
    ExMsvcrt_invalid_parameter(NULL, NULL, NULL, 0, 0);
    return -1;
}

/* __flsbuf_s on a string stream: it cannot grow -- errno ERANGE, the
   stream in error, EOF. */
static int FlushFullStringStream(EX_OUTPUT_STREAM *stream)
{
    *_errno() = EX_ERANGE;
    stream->flags |= STREAM_ERROR;
    return -1;
}

/*---------------------------------------------------------------------------
  __safecrt_wctomb_s (0x708C8F59): a wide character in the locale's code
  page. 0 on success (length = its bytes); EILSEQ when the code page has no
  such character (the buffer cleared, errno set, nothing reported); ERANGE
  or EINVAL, reported, for a buffer too small or too large.
---------------------------------------------------------------------------*/
static int SafecrtWideToMultibyte(int *length, char *multibyte, SIZE_T size, WCHAR wideCharacter)
{
    char converted[EX_MB_LEN_MAX];
    int convertedLength;

    if (multibyte == NULL && size > 0) {
        if (length != NULL)
            *length = 0;
        return 0;
    }
    if (length != NULL)
        *length = -1;
    if (size > 0x7FFFFFFF) {
        *_errno() = EX_EINVAL;
        ExMsvcrt_invalid_parameter(NULL, NULL, NULL, 0, 0);
        return EX_EINVAL;
    }
    convertedLength = wctomb(converted, wideCharacter);
    if (convertedLength < 0) {
        if (multibyte != NULL && size != 0)
            memset(multibyte, 0, size);
        *_errno() = EX_EILSEQ;
        return EX_EILSEQ;
    }
    if (length != NULL)
        *length = convertedLength;
    if (convertedLength <= (int)size) {
        if (multibyte != NULL)
            memcpy(multibyte, converted, (SIZE_T)convertedLength);
        return 0;
    }
    if (multibyte != NULL && size != 0)
        memset(multibyte, 0, size);
    *_errno() = EX_ERANGE;
    ExMsvcrt_invalid_parameter(NULL, NULL, NULL, 0, 0);
    return EX_ERANGE;
}

/*---------------------------------------------------------------------------
  The narrow engine's writers (0x70880186 / 0x70880145 / 0x70880101). A
  stream with no buffer only counts. After a failed write the count is -1 --
  and a later write that succeeds counts on from there, as in Vista. A string
  whose character failed with errno EILSEQ goes on with '?'.
---------------------------------------------------------------------------*/
static void WriteNarrowCharacter(char character, EX_OUTPUT_STREAM *stream, int *charactersWritten)
{
    if ((stream->flags & STREAM_STRING) == 0 || stream->base != NULL) {
        int result;
        if (--stream->count < 0) {
            result = FlushFullStringStream(stream);
        } else {
            *stream->pointer++ = character;
            result = (unsigned char)character;
        }
        if (result == -1) {
            *charactersWritten = -1;
            return;
        }
    }
    ++*charactersWritten;
}

static void WriteNarrowString(const char *string, int length, EX_OUTPUT_STREAM *stream, int *charactersWritten)
{
    if ((stream->flags & STREAM_STRING) != 0 && stream->base == NULL) {
        *charactersWritten += length;
        return;
    }
    while (length > 0) {
        length--;
        WriteNarrowCharacter(*string++, stream, charactersWritten);
        if (*charactersWritten == -1) {
            if (*_errno() == EX_EILSEQ)
                WriteNarrowCharacter('?', stream, charactersWritten);
            else
                break;
        }
    }
}

static void WriteNarrowRepeated(char character, int count, EX_OUTPUT_STREAM *stream, int *charactersWritten)
{
    while (count > 0) {
        count--;
        WriteNarrowCharacter(character, stream, charactersWritten);
        if (*charactersWritten == -1)
            break;
    }
}

/*---------------------------------------------------------------------------
  The wide engine's writers (0x7086C781 / 0x7086C859 / 0x7086C7B6): two bytes
  a character. A character that does not fit sets the stream's error (and,
  unlike the narrow writer, leaves errno alone); writing U+FFFF counts as a
  failure only when the stream is in error.
---------------------------------------------------------------------------*/
static void WriteWideCharacter(WCHAR character, EX_OUTPUT_STREAM *stream, int *charactersWritten)
{
    if ((stream->flags & STREAM_STRING) == 0 || stream->base != NULL) {
        stream->count -= 2;
        if (stream->count < 0) {
            stream->flags |= STREAM_ERROR;
            character = 0xFFFF;
        } else {
            *(WCHAR *)stream->pointer = character;
            stream->pointer += 2;
        }
        if (character == 0xFFFF && (stream->flags & STREAM_ERROR) != 0) {
            *charactersWritten = -1;
            return;
        }
    }
    ++*charactersWritten;
}

static void WriteWideString(const WCHAR *string, int length, EX_OUTPUT_STREAM *stream, int *charactersWritten)
{
    if ((stream->flags & STREAM_STRING) != 0 && stream->base == NULL) {
        *charactersWritten += length;
        return;
    }
    while (length > 0) {
        length--;
        WriteWideCharacter(*string++, stream, charactersWritten);
        if (*charactersWritten == -1) {
            if (*_errno() == EX_EILSEQ)
                WriteWideCharacter('?', stream, charactersWritten);
            else
                break;
        }
    }
}

static void WriteWideRepeated(WCHAR character, int count, EX_OUTPUT_STREAM *stream, int *charactersWritten)
{
    while (count > 0) {
        count--;
        WriteWideCharacter(character, stream, charactersWritten);
        if (*charactersWritten == -1)
            break;
    }
}

/*---------------------------------------------------------------------------
  The two engines.
---------------------------------------------------------------------------*/
#define OUTPUT_WIDE      0
#define OUTPUT_CHAR      char
#define OUTPUT_ENGINE    FormatNarrow
#define WRITE_CHARACTER  WriteNarrowCharacter
#define WRITE_STRING     WriteNarrowString
#define WRITE_REPEATED   WriteNarrowRepeated
#include "exmsvcrt_secureoutput.inl"
#undef OUTPUT_WIDE
#undef OUTPUT_CHAR
#undef OUTPUT_ENGINE
#undef WRITE_CHARACTER
#undef WRITE_STRING
#undef WRITE_REPEATED

#define OUTPUT_WIDE      1
#define OUTPUT_CHAR      WCHAR
#define OUTPUT_ENGINE    FormatWide
#define WRITE_CHARACTER  WriteWideCharacter
#define WRITE_STRING     WriteWideString
#define WRITE_REPEATED   WriteWideRepeated
#include "exmsvcrt_secureoutput.inl"

/*---------------------------------------------------------------------------
  __soutput_s / __swoutput_s: format into a destination of `count` elements.
  The result is terminated; the destination's last element is zeroed in any
  case (Vista does it before looking at the result). Answers the length, -1
  for a refused format (destination emptied), -2 for a result that did not
  fit. A count of (SIZE_T)-1 means as much as an int holds.
---------------------------------------------------------------------------*/
static int FormatToNarrowString(char *destination, SIZE_T count, const char *format, char *arguments)
{
    EX_OUTPUT_STREAM stream;
    int result;

    if (count == (SIZE_T)-1) {
        stream.count = 0x7FFFFFFF;
    } else if (count > 0x7FFFFFFF) {
        return ReportOutputError();
    } else {
        stream.count = (int)count;
    }
    stream.base = stream.pointer = destination;
    stream.flags = STREAM_WRITE | STREAM_STRING;
    result = FormatNarrow(&stream, format, arguments);
    destination[count - 1] = 0;
    if (result < 0) {
        if (stream.count >= 0) {
            if (destination != NULL && count != 0)
                destination[0] = 0;
            return result;
        }
        return -2;
    }
    if (--stream.count >= 0) {
        *stream.pointer = 0;
        return result;
    }
    if (FlushFullStringStream(&stream) != -1)
        return result;
    return -2;
}

static int FormatToWideString(WCHAR *destination, SIZE_T count, const WCHAR *format, char *arguments)
{
    EX_OUTPUT_STREAM stream;
    int result;

    if (count == (SIZE_T)-1) {
        stream.count = 0x7FFFFFFF;
    } else if (count > 0x3FFFFFFF) {
        return ReportOutputError();
    } else {
        stream.count = (int)(count * sizeof(WCHAR));
    }
    stream.base = stream.pointer = (char *)destination;
    stream.flags = STREAM_WRITE | STREAM_STRING;
    result = FormatWide(&stream, format, arguments);
    destination[count - 1] = 0;
    if (result < 0) {
        if (stream.count >= 0) {
            if (destination != NULL && count != 0)
                destination[0] = 0;
            return result;
        }
        return -2;
    }
    /* The wide terminator, byte by byte through the narrow writer. */
    if (--stream.count < 0) {
        if (FlushFullStringStream(&stream) == -1)
            return -2;
    } else {
        *stream.pointer++ = 0;
    }
    if (--stream.count >= 0) {
        *stream.pointer = 0;
        return result;
    }
    if (FlushFullStringStream(&stream) != -1)
        return result;
    return -2;
}

/*===========================================================================
  The exported functions.
===========================================================================*/
int __cdecl ExMsvcrt_vsprintf_s(char *destination, SIZE_T size, const char *format, char *arguments)
{
    int result;

    if (destination == NULL || size == 0 || format == NULL)
        return ReportOutputError();
    result = FormatToNarrowString(destination, size, format, arguments);
    if (result < 0) {
        destination[0] = 0;
        if (result == -2) {
            *_errno() = EX_ERANGE;
            ExMsvcrt_invalid_parameter(NULL, NULL, NULL, 0, 0);
        }
        return -1;
    }
    return result;
}

int __cdecl ExMsvcrt_sprintf_s(char *destination, SIZE_T size, const char *format, ...)
{
    return ExMsvcrt_vsprintf_s(destination, size, format, (char *)(&format + 1));
}

int __cdecl ExMsvcrt_vswprintf_s(WCHAR *destination, SIZE_T size, const WCHAR *format, char *arguments)
{
    int result;

    if (destination == NULL || size == 0 || format == NULL)
        return ReportOutputError();
    result = FormatToWideString(destination, size, format, arguments);
    if (result < 0) {
        destination[0] = 0;
        if (result == -2) {
            *_errno() = EX_ERANGE;
            ExMsvcrt_invalid_parameter(NULL, NULL, NULL, 0, 0);
        }
        return -1;
    }
    return result;
}

int __cdecl ExMsvcrt_swprintf_s(WCHAR *destination, SIZE_T size, const WCHAR *format, ...)
{
    return ExMsvcrt_vswprintf_s(destination, size, format, (char *)(&format + 1));
}

int __cdecl ExMsvcrt_vsnwprintf_s(WCHAR *destination, SIZE_T size, SIZE_T count, const WCHAR *format,
                                  char *arguments)
{
    int result;

    if (format == NULL)
        return ReportOutputError();
    if (count == 0 && destination == NULL && size == 0)
        return 0;                                   /* nothing into nothing */
    if (destination == NULL || size == 0)
        return ReportOutputError();

    if (size > count) {
        /* Room for count characters and the terminator: a longer result is
           cut there, quietly. */
        result = FormatToWideString(destination, count + 1, format, arguments);
        if (result == -2)
            return -1;
    } else {
        result = FormatToWideString(destination, size, format, arguments);
        if (result == -2 && count == EX_TRUNCATE)
            return -1;                              /* _TRUNCATE: cut, quietly */
    }
    if (result >= 0)
        return result;
    destination[0] = 0;
    if (result != -2)
        return -1;
    *_errno() = EX_ERANGE;
    ExMsvcrt_invalid_parameter(NULL, NULL, NULL, 0, 0);
    return -1;
}

int __cdecl ExMsvcrt_snwprintf_s(WCHAR *destination, SIZE_T size, SIZE_T count, const WCHAR *format, ...)
{
    return ExMsvcrt_vsnwprintf_s(destination, size, count, format, (char *)(&format + 1));
}
