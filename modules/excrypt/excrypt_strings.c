/*===========================================================================
  excrypt_strings.c -- CryptBinaryToStringA/W and CryptStringToBinaryA/W:
                       Windows XP's conversions between binary data and
                       text (Base64, with or without PEM headers, and hex
                       dumps), which Windows 2000's crypt32 does not have.

  Windows XP added these four entry points to crypt32. Office 2010's MSO.DLL
  -- loaded by every Office application -- imports CryptBinaryToStringW and
  CryptStringToBinaryW through its delay-load table; on Windows 2000 the
  first call fails inside the delay-load helper, because crypt32 has no such
  export. The augmented crypt32 that ExWrapper installs forwards the four
  names here (tools/augment_sysrepl_office.py, FORWARDERS).

  Everything below is reverse-engineered from Windows XP SP3's crypt32
  (5.131.2600.5512; the XP addresses are given with each piece) and gives
  the same results, the same output lengths and the same error codes --
  including XP's quirks, which programs written for XP have met and coped
  with (a format number this code does not know produces plain Base64; an
  empty input is refused; the Unicode forms convert through the ANSI code
  page). test/host/excrypt_strings_hosttest.py runs every case through XP's
  own crypt32 and this module, both emulated, and compares them byte for
  byte. Two XP defects are corrected (and the test knows them):

    1. CryptBinaryToStringA/W, when the caller's buffer holds the text but
       not its terminating NUL, return success, as XP does -- and XP then
       writes the NUL one character PAST the end of the caller's buffer
       (crypt32 0x77ab41f2 / 0x77ab43d5). Here the NUL is written only when
       there is room for it; the result is otherwise XP's.
    2. CryptStringToBinaryA/W with CRYPT_STRING_BINARY (and CRYPT_STRING_ANY
       when it falls back to it) given an output buffer copy as many bytes
       as the BUFFER holds -- reading past the end of a shorter input -- and
       report that many (crypt32 0x77ab44c5: the length compared and copied
       is *pcbBinary, not cchString). Here as many bytes of the input as the
       buffer holds are copied and reported: the same result as XP's
       whenever the input is at least as long as the buffer, and the input's
       true length (no bytes from beyond it) when it is shorter.

  Formats (wincrypt.h): CRYPT_STRING_BASE64HEADER 0, BASE64 1, BINARY 2,
  BASE64REQUESTHEADER 3, HEX 4, HEXASCII 5, BASE64_ANY 6, ANY 7, HEX_ANY 8,
  BASE64X509CRLHEADER 9, HEXADDR 10, HEXASCIIADDR 11; flag
  CRYPT_STRING_NOCR (0x80000000) ends output lines with LF instead of CRLF.

  The text is ASCII throughout; the Unicode forms convert it with the ANSI
  code page (CP_ACP), as XP's do, so they behave alike on every language
  edition of Windows. No C runtime is used (XP's code called msvcrt for
  strlen / strncmp / sprintf / isxdigit; their effect is reproduced here).
===========================================================================*/
#include "excrypt_private.h"

#define ERROR_INVALID_DATA      13UL
#define ERROR_OUTOFMEMORY       14UL
#define ERROR_MORE_DATA         234UL

__declspec(dllimport) VOID  WINAPI SetLastError(DWORD error);
__declspec(dllimport) PVOID WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID WINAPI LocalFree(PVOID memory);
__declspec(dllimport) UINT  WINAPI GetACP(void);
__declspec(dllimport) INT   WINAPI MultiByteToWideChar(UINT codePage, DWORD flags, LPCSTR multiByte,
                                                       INT multiByteCount, LPWSTR wide, INT wideCount);
__declspec(dllimport) INT   WINAPI WideCharToMultiByte(UINT codePage, DWORD flags, LPCWSTR wide,
                                                       INT wideCount, LPSTR multiByte, INT multiByteCount,
                                                       LPCSTR defaultCharacter, BOOL *usedDefault);

/*---------------------------------------------------------------------------
  Formats and flags.
---------------------------------------------------------------------------*/
#define CRYPT_STRING_BASE64HEADER         0x00000000UL
#define CRYPT_STRING_BASE64               0x00000001UL
#define CRYPT_STRING_BINARY               0x00000002UL
#define CRYPT_STRING_BASE64REQUESTHEADER  0x00000003UL
#define CRYPT_STRING_HEX                  0x00000004UL
#define CRYPT_STRING_HEXASCII             0x00000005UL
#define CRYPT_STRING_BASE64_ANY           0x00000006UL
#define CRYPT_STRING_ANY                  0x00000007UL
#define CRYPT_STRING_HEX_ANY              0x00000008UL
#define CRYPT_STRING_BASE64X509CRLHEADER  0x00000009UL
#define CRYPT_STRING_HEXADDR              0x0000000AUL
#define CRYPT_STRING_HEXASCIIADDR         0x0000000BUL
#define CRYPT_STRING_NOCR                 0x80000000UL

/* Characters per output line of Base64 (16 groups of 4) and bytes per line
   of a hex dump. */
#define BASE64_GROUPS_PER_LINE  16
#define HEX_BYTES_PER_LINE      16

/*---------------------------------------------------------------------------
  Small helpers (the msvcrt routines XP's code used, for the "C" locale).
---------------------------------------------------------------------------*/
static void CopyBytes(void *target, const void *source, DWORD count)
{
    BYTE *to = (BYTE *)target;
    const BYTE *from = (const BYTE *)source;
    while (count-- != 0) *to++ = *from++;
}

static BOOL SameBytes(const char *first, const char *second, DWORD count)
{
    while (count-- != 0) if (*first++ != *second++) return FALSE;
    return TRUE;
}

static DWORD TextLength(const char *text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}

static DWORD WideTextLength(const WCHAR *text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}

/* The line break XP writes: CRLF, or LF alone with CRYPT_STRING_NOCR. */
static DWORD LineBreakLength(DWORD flags)
{
    return (flags & CRYPT_STRING_NOCR) ? 1 : 2;
}

static char *PutLineBreak(char *cursor, DWORD flags)
{
    if (!(flags & CRYPT_STRING_NOCR)) *cursor++ = '\r';
    *cursor++ = '\n';
    return cursor;
}

/*===========================================================================
  PEM headers of the three header formats (XP's table at 0x77ab421c).
===========================================================================*/
typedef struct _PEM_HEADER {
    const char *beginLine;
    DWORD       beginLength;
    const char *endLine;
    DWORD       endLength;
} PEM_HEADER;

static const char CertificateBegin[] = "-----BEGIN CERTIFICATE-----";
static const char CertificateEnd[]   = "-----END CERTIFICATE-----";
static const char RequestBegin[]     = "-----BEGIN NEW CERTIFICATE REQUEST-----";
static const char RequestEnd[]       = "-----END NEW CERTIFICATE REQUEST-----";
static const char CrlBegin[]         = "-----BEGIN X509 CRL-----";
static const char CrlEnd[]           = "-----END X509 CRL-----";

static const PEM_HEADER CertificateHeader = { CertificateBegin, sizeof(CertificateBegin) - 1,
                                              CertificateEnd,   sizeof(CertificateEnd) - 1 };
static const PEM_HEADER RequestHeader     = { RequestBegin, sizeof(RequestBegin) - 1,
                                              RequestEnd,   sizeof(RequestEnd) - 1 };
static const PEM_HEADER CrlHeader         = { CrlBegin, sizeof(CrlBegin) - 1, CrlEnd, sizeof(CrlEnd) - 1 };

/*===========================================================================
  Binary -> text
===========================================================================*/

static const char Base64Alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* CRYPT_STRING_BINARY "encoding": the bytes themselves (XP 0x77ab3fcf).
   *length: on input the room at `output` (when there is an output), on
   return the byte count. */
static DWORD CopyBinary(const BYTE *binary, DWORD binarySize, char *output, DWORD *length)
{
    DWORD error = 0;
    if (output != NULL) {
        if (*length < binarySize) {
            SetLastError(ERROR_MORE_DATA);
            *length = binarySize;
            return ERROR_MORE_DATA;
        }
        CopyBytes(output, binary, binarySize);
    }
    *length = binarySize;
    return error;
}

/* Base64, 64 characters per line, every line (the last one too) ended by a
   line break (XP 0x77ab4995). Used for the Base64 formats -- and, as on XP,
   for every format number that is not BINARY or one of the hex dumps.
   *length: on input the room at `output` (when there is an output), on
   return the characters written (or needed), terminating NUL not counted. */
static DWORD EncodeBase64(const BYTE *binary, DWORD binarySize, DWORD flags, char *output, DWORD *length)
{
    DWORD encodedSize = ((binarySize + 2) / 3) * 4;
    DWORD needed = encodedSize + ((encodedSize + 63) >> 6) * LineBreakLength(flags);
    char *cursor = output;
    DWORD remaining = binarySize, groupsOnLine = 0;

    if (output == NULL) {
        *length = needed;
        return 0;
    }
    if (*length < needed) {
        *length = needed;
        SetLastError(ERROR_MORE_DATA);
        return ERROR_MORE_DATA;
    }
    if ((LONG)remaining > 0) {                 /* XP compares the count as signed */
        do {
            BYTE first, second = 0, third = 0;
            if (groupsOnLine == BASE64_GROUPS_PER_LINE) {
                groupsOnLine = 0;
                cursor = PutLineBreak(cursor, flags);
            }
            groupsOnLine++;
            first = binary[0];
            if (remaining > 1) {
                second = binary[1];
                if (remaining > 2) third = binary[2];
            }
            binary += remaining > 2 ? 3 : remaining;
            cursor[0] = Base64Alphabet[first >> 2];
            cursor[1] = Base64Alphabet[((first & 3) << 4) | (second >> 4)];
            cursor[2] = remaining < 2 ? '=' : Base64Alphabet[((second & 0x0F) << 2) | (third >> 6)];
            cursor[3] = remaining < 3 ? '=' : Base64Alphabet[third & 0x3F];
            cursor += 4;
            remaining -= 3;
        } while ((LONG)remaining > 0);
        if (cursor != output) cursor = PutLineBreak(cursor, flags);
    }
    *length = (DWORD)(cursor - output);
    return 0;
}

/* Lower-case hex of `value` into `text`, at least `minimumDigits` digits
   (sprintf's "%0*x"). Returns the digit count. */
static DWORD FormatHexNumber(char *text, DWORD value, DWORD minimumDigits)
{
    static const char digits[] = "0123456789abcdef";
    char reversed[8];
    DWORD count = 0, i;
    do { reversed[count++] = digits[value & 0x0F]; value >>= 4; } while (value != 0);
    while (count < minimumDigits) reversed[count++] = '0';
    for (i = 0; i < count; i++) text[i] = reversed[count - 1 - i];
    return count;
}

/* A hex dump (XP 0x77ab4f98): 16 bytes per line; each byte as two
   lower-case digits after a separator -- a TAB before the first byte of a
   line, two spaces before the ninth, one space before the others; with an
   address (HEXADDR, HEXASCIIADDR) each line starts with its offset ("%04x");
   with ASCII (HEXASCII, HEXASCIIADDR) each line ends with the printable
   form of its bytes after padding spaces; lines are separated, and the dump
   ended, by a line break. Room for a terminating NUL is required after every
   byte written (XP formatted each piece with sprintf) but not after the last
   line break. *length: on input the room at `output`, on return the
   characters written (or needed), terminating NUL not counted. */
static DWORD FormatHexDump(const BYTE *binary, DWORD binarySize, DWORD flags, char *output, DWORD *length)
{
    DWORD format = flags & ~CRYPT_STRING_NOCR;
    BOOL withAscii, withAddress;
    DWORD total = 0, lineOffset, lineCount, index, pieceLength, padding;
    char *cursor = output;

    switch (format) {
    case CRYPT_STRING_HEX:          withAscii = FALSE; withAddress = FALSE; break;
    case CRYPT_STRING_HEXASCII:     withAscii = TRUE;  withAddress = FALSE; break;
    case CRYPT_STRING_HEXADDR:      withAscii = FALSE; withAddress = TRUE;  break;
    case CRYPT_STRING_HEXASCIIADDR: withAscii = TRUE;  withAddress = TRUE;  break;
    default:
        SetLastError(ERROR_INVALID_DATA);
        return ERROR_INVALID_DATA;
    }

    for (lineOffset = 0; lineOffset < binarySize; lineOffset += HEX_BYTES_PER_LINE) {
        lineCount = binarySize - lineOffset;
        if (lineCount > HEX_BYTES_PER_LINE) lineCount = HEX_BYTES_PER_LINE;
        for (index = 0; index < lineCount; index++) {
            char piece[24];
            DWORD position = 0;
            if (index == 0) {
                if (lineOffset != 0) {                  /* the previous line's break */
                    if (!(flags & CRYPT_STRING_NOCR)) piece[position++] = '\r';
                    piece[position++] = '\n';
                }
                if (withAddress) position += FormatHexNumber(piece + position, lineOffset, 4);
                piece[position++] = '\t';
            } else if ((index & 7) == 0) {
                piece[position++] = ' ';
                piece[position++] = ' ';
            } else {
                piece[position++] = ' ';
            }
            position += FormatHexNumber(piece + position, binary[lineOffset + index], 2);
            pieceLength = position;
            if (output != NULL) {
                if (*length < total + pieceLength + 1) goto moreData;
                CopyBytes(cursor, piece, pieceLength);
                cursor += pieceLength;
                *cursor = 0;                            /* as sprintf left it */
            }
            total += pieceLength;
        }
        if (withAscii && index != 0) {
            padding = (HEX_BYTES_PER_LINE + 1 - index) * 3 + (index < 9 ? 1 : 0);
            if (output != NULL) {
                if (*length < total + lineCount + padding + 1) goto moreData;
                for (index = 0; index < padding; index++) *cursor++ = ' ';
                for (index = 0; index < lineCount; index++) {
                    BYTE character = binary[lineOffset + index];
                    *cursor++ = (character < ' ' || character > '~') ? '.' : (char)character;
                }
            }
            total += padding + lineCount;
        }
    }
    if (lineOffset != 0) {                              /* the last line's break */
        if (output != NULL) {
            if (*length < total + LineBreakLength(flags)) goto moreData;
            PutLineBreak(cursor, flags);
        }
        total += LineBreakLength(flags);
    }
    *length = total;
    return 0;

moreData:
    SetLastError(ERROR_MORE_DATA);
    return ERROR_MORE_DATA;
}

/*===========================================================================
  CryptBinaryToStringA (XP 0x77ab4020)
===========================================================================*/
BOOL WINAPI ExCryptBinaryToStringA(const BYTE *binary, DWORD binarySize, DWORD flags, LPSTR string,
                                   DWORD *stringLength)
{
    const PEM_HEADER *header = NULL;
    DWORD format, capacity, length, total, error;
    char *body;
    BOOL bytesOnly = FALSE;

    if (binary == NULL || binarySize == 0 || stringLength == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (string == NULL) *stringLength = 0;

    format = flags & ~CRYPT_STRING_NOCR;
    if (format == CRYPT_STRING_BASE64HEADER)             header = &CertificateHeader;
    else if (format == CRYPT_STRING_BASE64REQUESTHEADER) header = &RequestHeader;
    else if (format == CRYPT_STRING_BASE64X509CRLHEADER) header = &CrlHeader;

    capacity = *stringLength;
    length = capacity;
    body = string;
    if (string != NULL && header != NULL) {
        /* The BEGIN line first; the body gets the room after it. */
        if (capacity < header->beginLength + LineBreakLength(flags)) {
            SetLastError(ERROR_MORE_DATA);
            return FALSE;
        }
        length = capacity - LineBreakLength(flags) - header->beginLength;
        CopyBytes(string, header->beginLine, header->beginLength);
        body = PutLineBreak(string + header->beginLength, flags);
    }

    if (format == CRYPT_STRING_BINARY) {
        error = CopyBinary(binary, binarySize, body, &length);
        if (error != 0) return FALSE;
        bytesOnly = TRUE;
        total = length;
    } else {
        if (format == CRYPT_STRING_HEX || format == CRYPT_STRING_HEXASCII ||
            format == CRYPT_STRING_HEXADDR || format == CRYPT_STRING_HEXASCIIADDR)
            error = FormatHexDump(binary, binarySize, flags, body, &length);
        else
            error = EncodeBase64(binary, binarySize, flags, body, &length);
        if (error != 0) return FALSE;
        total = length + 1;                                 /* and its NUL */
    }

    if (header != NULL) total += header->beginLength + header->endLength + LineBreakLength(flags) * 2;
    *stringLength = total;
    if (string == NULL) return TRUE;

    if (header != NULL) {
        /* The END line, its line break and the NUL must fit. */
        length += header->beginLength + LineBreakLength(flags);
        if (capacity < length + header->endLength + LineBreakLength(flags) + 1) {
            SetLastError(ERROR_MORE_DATA);
            return FALSE;
        }
        CopyBytes(string + length, header->endLine, header->endLength);
        length += header->endLength;
        length = (DWORD)(PutLineBreak(string + length, flags) - string);
    }
    if (!bytesOnly) {
        /* XP writes the NUL even when it falls just past the buffer
           (corrected defect 1, see the top of the file). */
        if (length < capacity) string[length] = 0;
        *stringLength = length;
    }
    return TRUE;
}

/*===========================================================================
  CryptBinaryToStringW (XP 0x77ab433f): the ANSI form into a temporary
  buffer, then converted with the ANSI code page. CRYPT_STRING_BINARY copies
  the bytes themselves into the caller's buffer, as XP does.
===========================================================================*/
BOOL WINAPI ExCryptBinaryToStringW(const BYTE *binary, DWORD binarySize, DWORD flags, LPWSTR string,
                                   DWORD *stringLength)
{
    DWORD capacity;
    char *ansi;
    BOOL converted, temporary = FALSE;

    if (string == NULL)
        return ExCryptBinaryToStringA(binary, binarySize, flags, NULL, stringLength);

    capacity = *stringLength;
    if (capacity == 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((flags & ~CRYPT_STRING_NOCR) == CRYPT_STRING_BINARY) {
        ansi = (char *)string;
    } else {
        ansi = (char *)LocalAlloc(0, capacity);
        if (ansi == NULL) return FALSE;
        temporary = TRUE;
    }

    converted = ExCryptBinaryToStringA(binary, binarySize, flags, ansi, stringLength);
    if (converted && temporary) {
        /* The text and its NUL -- the NUL only when the buffer has room for
           it (corrected defect 1). */
        INT count = (INT)*stringLength + (*stringLength < capacity ? 1 : 0);
        if (MultiByteToWideChar(GetACP(), 0, ansi, count, string, count) == 0) converted = FALSE;
    }
    if (temporary) LocalFree(ansi);
    return converted;
}

/*===========================================================================
  Text -> binary
===========================================================================*/

/* Base64 digit values; 0x40 marks a character that is not a digit (XP's
   table at 0x77ab4890, for the characters 0..0x7F). */
static const BYTE Base64Values[128] = {
    0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,
    0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,
    0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x3E,0x40,0x40,0x40,0x3F,
    0x34,0x35,0x36,0x37,0x38,0x39,0x3A,0x3B,0x3C,0x3D,0x40,0x40,0x40,0x40,0x40,0x40,
    0x40,0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,
    0x0F,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x40,0x40,0x40,0x40,0x40,
    0x40,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F,0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,
    0x29,0x2A,0x2B,0x2C,0x2D,0x2E,0x2F,0x30,0x31,0x32,0x33,0x40,0x40,0x40,0x40,0x40,
};

/* The value of a character as XP looks it up: characters 0x80..0xFF (which
   XP's signed-char comparison sends past the table) are never digits. */
static BYTE Base64Value(char character)
{
    BYTE unit = (BYTE)character;
    return unit < 0x80 ? Base64Values[unit] : 0x40;
}

static BOOL IsBase64Digit(char character) { return Base64Value(character) <= 0x3F; }

/* XP 0x77ab46e5: what may stand between Base64 digits. */
static BOOL IsBase64WhiteSpace(char character)
{
    return character == ' ' || character == '\t' || character == '\r' || character == '\n';
}

/* XP 0x77ab4b26: what may stand between the columns of a hex dump line. */
static BOOL IsHexDumpBlank(char character)
{
    return character == ' ' || character == '\t' || character == '\r';
}

/* XP 0x77ab4baa: what may stand between the bytes of a hex dump. */
static BOOL IsHexSeparator(char character)
{
    return character == ' ' || character == '\t' || character == '\r' || character == '\n' ||
           character == ',' || character == '-';
}

/* Base64 text -> bytes (XP 0x77ab470d). The digits are counted up to the
   first character that is neither a digit nor white space; there the group
   must be completed with '=' (a text that simply ends needs no padding).
   *size: on input the room at `output` (when there is an output), on return
   the bytes decoded (or needed). */
static DWORD DecodeBase64(const char *text, DWORD textLength, BYTE *output, DWORD *size)
{
    const char *end = text + textLength, *cursor;
    DWORD digits = 0, decodedSize, remainder;
    BYTE *target;

    for (cursor = text; cursor < end; cursor++) {
        DWORD padding;
        if (IsBase64Digit(*cursor)) { digits++; continue; }
        if (IsBase64WhiteSpace(*cursor)) continue;
        if (digits == 0) goto invalid;
        padding = (digits & 3) != 0 ? 4 - (digits & 3) : 0;
        while (padding != 0 && cursor < end && *cursor == '=') { cursor++; padding--; }
        if (padding != 0) goto invalid;
        break;
    }

    decodedSize = ((digits + 3) >> 2) * 3;
    remainder = digits & 3;
    if (remainder == 1 || remainder == 2) decodedSize -= 2;
    else if (remainder == 3) decodedSize -= 1;

    if (output == NULL) {
        *size = decodedSize;
        return 0;
    }
    if (*size < decodedSize) {
        *size = decodedSize;
        SetLastError(ERROR_MORE_DATA);
        return ERROR_MORE_DATA;
    }
    target = output;
    cursor = text;
    while (digits != 0) {
        /* The next group's digits (characters that are not digits skipped);
           a digit missing from a short last group counts as character 0,
           whose table entry is 0x40 -- as in XP's arithmetic. */
        BYTE group[4] = { 0x40, 0x40, 0x40, 0x40 };
        DWORD wanted = digits < 5 ? digits : 4, taken = 0;
        while (taken < wanted) {
            while (!IsBase64Digit(*cursor) && (BYTE)*cursor < 0x80) cursor++;
            group[taken++] = Base64Value(*cursor++);
        }
        *target++ = (BYTE)((group[0] << 2) | (group[1] >> 4));
        if (taken > 2) *target++ = (BYTE)((group[2] >> 2) | (group[1] << 4));
        if (taken > 3) *target++ = (BYTE)((group[2] << 6) | group[3]);
        digits -= taken;
    }
    *size = (DWORD)(target - output);
    return 0;

invalid:
    SetLastError(ERROR_INVALID_DATA);
    return ERROR_INVALID_DATA;
}

/* XP 0x77ab4b4d: one hex digit (isxdigit in the "C" locale). */
static DWORD HexDigitValue(char character, BYTE *value)
{
    if (character >= '0' && character <= '9')      *value = (BYTE)(character - '0');
    else if (character >= 'A' && character <= 'F') *value = (BYTE)(character - 'A' + 10);
    else if (character >= 'a' && character <= 'f') *value = (BYTE)(character - 'a' + 10);
    else {
        SetLastError(ERROR_INVALID_DATA);
        return ERROR_INVALID_DATA;
    }
    return 0;
}

/* XP 0x77ab4ca1: a hex number of minimumDigits..maximumDigits digits at
   *cursor; on success *cursor moves past it. (XP reads one digit beyond the
   maximum before refusing, and the character that ends the number sets the
   last error to ERROR_INVALID_DATA even when the number is fine; both are
   kept.) */
static DWORD ParseHexNumber(const char **cursor, const char *end, DWORD minimumDigits, DWORD maximumDigits,
                            DWORD *value)
{
    const char *position = *cursor;
    DWORD number = 0, digitCount = 0;
    BYTE digit;

    *value = 0;
    for (; position < end && digitCount <= maximumDigits; digitCount++) {
        if (HexDigitValue(*position, &digit) != 0) break;
        number = (number << 4) | digit;
        position++;
    }
    if (digitCount < minimumDigits || digitCount > maximumDigits) {
        SetLastError(ERROR_INVALID_DATA);
        return ERROR_INVALID_DATA;
    }
    *value = number;
    *cursor = position;
    return 0;
}

/* CRYPT_STRING_HEX text -> bytes (XP 0x77ab4bda): pairs of hex digits,
   separated (or not) by separators. *size: as for DecodeBase64. */
static DWORD DecodeHex(const char *text, DWORD textLength, BYTE *output, DWORD *size)
{
    const char *end = text + textLength, *cursor = text;
    DWORD count = 0, error;
    BOOL overflow = FALSE;
    BYTE high, low;

    while (cursor < end) {
        if (IsHexSeparator(*cursor)) { cursor++; continue; }
        error = HexDigitValue(cursor[0], &high);
        if (error != 0) return error;
        if (cursor + 1 >= end) {
            SetLastError(ERROR_INVALID_DATA);
            return ERROR_INVALID_DATA;
        }
        error = HexDigitValue(cursor[1], &low);
        if (error != 0) return error;
        cursor += 2;
        if (output != NULL) {
            if (count < *size) {
                *output++ = (BYTE)((high << 4) | low);
            } else {
                output = NULL;
                overflow = TRUE;
            }
        }
        count++;
    }
    *size = count;
    if (overflow) {
        SetLastError(ERROR_MORE_DATA);
        return ERROR_MORE_DATA;
    }
    return 0;
}

/* The columns of a hex dump line, in order (XP 0x77ab4d1e). */
#define DUMP_ADDRESS     0
#define DUMP_HEX_BYTES   1
#define DUMP_ASCII       2
#define DUMP_LINE_END    3

static const BYTE HexAsciiLine[]     = { DUMP_HEX_BYTES, DUMP_ASCII, DUMP_LINE_END };
static const BYTE HexAddressLine[]   = { DUMP_ADDRESS, DUMP_HEX_BYTES, DUMP_LINE_END };
static const BYTE HexAsciiAddrLine[] = { DUMP_ADDRESS, DUMP_HEX_BYTES, DUMP_ASCII, DUMP_LINE_END };

/* HEXASCII / HEXADDR / HEXASCIIADDR text -> bytes (XP 0x77ab4d1e): the
   lines of a dump of that format. Addresses must go up by 16 from line to
   line, and only the last line may hold fewer than 16 bytes. *size: as for
   DecodeBase64. */
static DWORD DecodeHexDump(const char *text, DWORD textLength, DWORD format, BYTE *output, DWORD *size)
{
    const char *end = text + textLength, *cursor = text;
    const BYTE *line, *column;
    DWORD lineAddress = 0, address, count = 0, index, byteValue, error;
    BOOL overflow = FALSE, hexColumnEnded = FALSE;

    if (format == CRYPT_STRING_HEXASCII)     line = HexAsciiLine;
    else if (format == CRYPT_STRING_HEXADDR) line = HexAddressLine;
    else if (format == CRYPT_STRING_HEXASCIIADDR) line = HexAsciiAddrLine;
    else {
        SetLastError(ERROR_INVALID_DATA);
        return ERROR_INVALID_DATA;
    }

    column = line;
    while (cursor < end) {
        const BYTE *nextColumn = column + 1;
        switch (*column) {
        case DUMP_ADDRESS:
            while (cursor < end && IsHexDumpBlank(*cursor)) cursor++;
            if (cursor >= end) goto done;
            error = ParseHexNumber(&cursor, end, 4, 8, &address);
            if (error != 0) return error;
            if (!hexColumnEnded && lineAddress != 0 && lineAddress + HEX_BYTES_PER_LINE != address)
                goto invalid;
            lineAddress = address;
            break;

        case DUMP_HEX_BYTES:
            for (index = 0; index < HEX_BYTES_PER_LINE; index++) {
                if (cursor >= end) goto done;
                while (cursor < end && IsHexSeparator(*cursor)) cursor++;
                if (cursor >= end) goto done;
                if (hexColumnEnded) goto invalid;
                if (ParseHexNumber(&cursor, end, 2, 2, &byteValue) != 0) {
                    hexColumnEnded = TRUE;          /* a short last line */
                    break;
                }
                if (output != NULL) {
                    if (count < *size) {
                        *output++ = (BYTE)byteValue;
                    } else {
                        overflow = TRUE;
                        output = NULL;
                    }
                }
                count++;
            }
            break;

        case DUMP_ASCII:
            while (cursor < end && IsHexDumpBlank(*cursor)) cursor++;
            for (index = 0; index < HEX_BYTES_PER_LINE; index++) {
                if (cursor >= end) goto done;
                /* XP's signed comparison: 0x80..0xFF end the column too */
                if ((signed char)*cursor < ' ' || *cursor == 0x7F) break;
                cursor++;
            }
            break;

        case DUMP_LINE_END:
            if (cursor >= end) goto done;
            while (cursor < end && IsHexDumpBlank(*cursor)) cursor++;
            if (cursor >= end) goto done;
            if (*cursor != '\n') goto invalid;
            cursor++;
            nextColumn = line;
            break;
        }
        column = nextColumn;
    }

done:
    *size = count;
    if (overflow) {
        SetLastError(ERROR_MORE_DATA);
        return ERROR_MORE_DATA;
    }
    return 0;

invalid:
    SetLastError(ERROR_INVALID_DATA);
    return ERROR_INVALID_DATA;
}

/* A PEM marker line, "-----BEGIN <label>-----" or "-----END <label>-----"
   (XP 0x77ab4251): returns the offset of the marker in the text and sets
   *markerLength to its length, or returns -1. Up to two more dashes before
   the marker belong to it. */
static LONG FindPemMarker(const char *text, DWORD textLength, BOOL beginMarker, DWORD *markerLength)
{
    static const char beginKeyword[] = "-----BEGIN ";
    static const char endKeyword[] = "-----END ";
    const char *keyword = beginMarker ? beginKeyword : endKeyword;
    DWORD keywordLength = beginMarker ? sizeof(beginKeyword) - 1 : sizeof(endKeyword) - 1;
    const char *end = text + textLength, *candidate = text, *afterLabel;
    DWORD extraDashes;

    *markerLength = 0;
    for (;; candidate++) {
        while (candidate < end && *candidate != keyword[0]) candidate++;
        afterLabel = candidate + keywordLength;
        if (afterLabel > end) return -1;
        if (SameBytes(candidate, keyword, keywordLength)) {
            while (afterLabel < end && *afterLabel != '-') afterLabel++;
            if (afterLabel + 5 > end) return -1;
            if (SameBytes(afterLabel, "-----", 5)) break;
        }
    }
    for (extraDashes = 0; extraDashes < 2; extraDashes++) {
        if (candidate <= text || candidate[-1] != '-') break;
        candidate--;
    }
    *markerLength = (DWORD)(afterLabel + 5 - candidate);
    return (LONG)(candidate - text);
}

/* One format, text -> bytes (XP 0x77ab4401). *size: on input the room at
   `output` (when there is an output), on return the bytes decoded. */
static DWORD DecodeFormat(const char *text, DWORD textLength, DWORD format, BYTE *output, DWORD *size,
                          DWORD *skip)
{
    DWORD room = output != NULL ? *size : 0, markerLength, error;
    LONG beginOffset, endOffset;

    switch (format) {
    case CRYPT_STRING_BASE64HEADER:
    case CRYPT_STRING_BASE64REQUESTHEADER:
    case CRYPT_STRING_BASE64X509CRLHEADER:
        /* The Base64 between a BEGIN line (any label) and the END line. */
        beginOffset = FindPemMarker(text, textLength, TRUE, &markerLength);
        if (beginOffset == -1) goto invalid;
        if (skip != NULL) *skip = (DWORD)beginOffset;
        text += beginOffset + markerLength;
        textLength -= (DWORD)beginOffset + markerLength;
        endOffset = FindPemMarker(text, textLength, FALSE, &markerLength);
        if (endOffset == -1) goto invalid;
        textLength = (DWORD)endOffset;
        /* fall through */
    case CRYPT_STRING_BASE64:
        error = DecodeBase64(text, textLength, output, &room);
        break;

    case CRYPT_STRING_BINARY:
        /* The bytes themselves: as many as the buffer holds -- of the input
           only (corrected defect 2, see the top of the file). */
        if (output == NULL) {
            *size = textLength;
            return 0;
        }
        if (room > textLength) room = textLength;
        CopyBytes(output, text, room);
        *size = room;
        return 0;

    case CRYPT_STRING_HEX:
        error = DecodeHex(text, textLength, output, &room);
        break;

    case CRYPT_STRING_HEXASCII:
    case CRYPT_STRING_HEXADDR:
    case CRYPT_STRING_HEXASCIIADDR:
        error = DecodeHexDump(text, textLength, format, output, &room);
        break;

    default:
        return ERROR_INVALID_DATA;                  /* XP sets no error here */
    }
    if (error != 0) return error;
    *size = room;
    return 0;

invalid:
    SetLastError(ERROR_INVALID_DATA);
    return ERROR_INVALID_DATA;
}

/* The formats the three "any" formats try, in XP's order (XP's lists at
   0x77b07a3c). */
static const DWORD HexAnyFormats[]    = { CRYPT_STRING_HEXADDR, CRYPT_STRING_HEXASCIIADDR,
                                          CRYPT_STRING_HEX, CRYPT_STRING_HEXASCII };
static const DWORD Base64AnyFormats[] = { CRYPT_STRING_BASE64HEADER, CRYPT_STRING_BASE64 };
static const DWORD AnyFormats[]       = { CRYPT_STRING_BASE64HEADER, CRYPT_STRING_BASE64,
                                          CRYPT_STRING_BINARY };

/*===========================================================================
  CryptStringToBinaryA (XP 0x77ab452b)
===========================================================================*/
BOOL WINAPI ExCryptStringToBinaryA(LPCSTR string, DWORD stringLength, DWORD flags, BYTE *binary,
                                   DWORD *binarySize, DWORD *skip, DWORD *formatUsed)
{
    const DWORD *formats;
    DWORD formatCount, index, size, error = 0;

    if (string == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* A length of 0 means the whole text -- and XP counts its terminating
       NUL as part of it (0x77ab4550: the string's length plus one), as the
       Unicode form does; Base64 stops at the NUL, the hex formats refuse it. */
    if (stringLength == 0) stringLength = TextLength(string) + 1;
    if (skip != NULL) *skip = 0;
    if (formatUsed != NULL) *formatUsed = 0;
    if (binary == NULL) *binarySize = 0;          /* XP checks no pointer here */

    if (flags == CRYPT_STRING_BASE64_ANY) {
        formats = Base64AnyFormats; formatCount = sizeof(Base64AnyFormats) / sizeof(Base64AnyFormats[0]);
    } else if (flags == CRYPT_STRING_ANY) {
        formats = AnyFormats; formatCount = sizeof(AnyFormats) / sizeof(AnyFormats[0]);
    } else if (flags == CRYPT_STRING_HEX_ANY) {
        formats = HexAnyFormats; formatCount = sizeof(HexAnyFormats) / sizeof(HexAnyFormats[0]);
    } else {
        formats = &flags; formatCount = 1;
    }

    for (index = 0; index < formatCount; index++) {
        size = *binarySize;
        error = DecodeFormat(string, stringLength, formats[index], binary, &size, skip);
        if (error == 0) {
            *binarySize = size;
            if (formatUsed != NULL) *formatUsed = formats[index];
            return TRUE;
        }
    }
    SetLastError(error);
    return FALSE;
}

/*===========================================================================
  CryptStringToBinaryW (XP 0x77ab461d): converted with the ANSI code page --
  a length of 0 means the text and its terminating NUL, and a leading byte
  order mark is skipped -- then the ANSI form. CRYPT_STRING_BINARY hands the
  caller's text to the ANSI form unconverted, as XP does.
===========================================================================*/
BOOL WINAPI ExCryptStringToBinaryW(LPCWSTR string, DWORD stringLength, DWORD flags, BYTE *binary,
                                   DWORD *binarySize, DWORD *skip, DWORD *formatUsed)
{
    char *ansi;
    BOOL decoded;

    if (string == NULL || binarySize == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (flags == CRYPT_STRING_BINARY)
        return ExCryptStringToBinaryA((LPCSTR)string, stringLength, flags, binary, binarySize, skip,
                                      formatUsed);

    if (stringLength == 0) stringLength = WideTextLength(string) + 1;
    if (stringLength != 0 && string[0] == 0xFEFF) {
        string++;
        stringLength--;
    }
    ansi = (char *)LocalAlloc(0, stringLength);
    if (ansi == NULL) {
        SetLastError(ERROR_OUTOFMEMORY);
        return FALSE;
    }
    decoded = FALSE;
    if (WideCharToMultiByte(GetACP(), 0, string, (INT)stringLength, ansi, (INT)stringLength, NULL, NULL) != 0)
        decoded = ExCryptStringToBinaryA(ansi, stringLength, flags, binary, binarySize, skip, formatUsed);
    LocalFree(ansi);
    return decoded;
}
