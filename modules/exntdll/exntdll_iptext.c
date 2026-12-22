/*============================================================================
 * exntdll_iptext.c -- Windows XP's IPv4 and IPv6 text routines for Windows
 *                     2000:
 *                       RtlIpv4StringToAddress{A,W,ExA,ExW}
 *                       RtlIpv6StringToAddress{A,W,ExA,ExW}
 *                       RtlIpv4AddressToString{A,W,ExA,ExW}
 *                       RtlIpv6AddressToString{A,W,ExA,ExW}
 *
 * Windows XP added these sixteen routines to ntdll (ntoskrnl has the same
 * code); Windows 2000 has none of them. ExNtdll exports them, the augmented
 * ntdll forwards the sixteen names here (so a program that imports them from
 * ntdll or looks them up there finds them, as on Windows XP), and ExWsock's
 * getaddrinfo reads numeric host names with them. ExNtos.sys builds this very
 * file as well (EXNTOS_KERNEL_BUILD) and publishes the sixteen in the
 * kernel's export table, for drivers built for Windows XP (http.sys).
 *
 * Reverse engineered from Windows XP SP3's ntoskrnl.exe and ntdll.dll
 * (5.1.2600.5512, with their public symbols) and held to Windows XP's ntdll
 * byte for byte by test/host/exntdll_iptext_hosttest.py, which runs both DLLs
 * in a CPU emulator and compares the status, the terminator, and every byte
 * of every output buffer (partial writes included) over hand-picked and
 * random inputs. Windows XP's behaviour is kept where it is surprising,
 * because that is what programs written for Windows XP met.
 *
 * IPv4 text -> address (RtlIpv4StringToAddress):
 *   - one to four parts separated by dots; a part is decimal, octal after a
 *     leading "0" followed by a digit, or hexadecimal after "0x" / "0X" (a
 *     lone "0" is zero; "08" is no number: 8 is not an octal digit). Strict
 *     allows decimal parts only, and exactly four;
 *   - the parts combine as inet_aton combines them: a.b.c.d; a.b.c with c
 *     16 bits; a.b with b 24 bits; a alone 32 bits -- each within its range;
 *   - a part whose value wraps (the new value below the old one), a part
 *     without digits or a fourth dot: invalid;
 *   - parsing stops at the first character that is no digit of the part and
 *     no dot. *Terminator always receives a position: where parsing stopped
 *     on success; where the problem was found on failure (after the dot when
 *     a part without digits ends in one, so ".1" stops at the "1");
 *   - the Ex forms then accept the end of the text, or ":" and a port:
 *     decimal, octal after a "0", hexadecimal after "0x", at most 65535, at
 *     least one character after any prefix (":0" alone is refused).
 *
 * IPv6 text -> address (RtlIpv6StringToAddress), Windows XP's state machine:
 *   - groups of one to four hexadecimal digits separated by ":", one "::"
 *     for a run of zero groups, and in place of the last two groups an
 *     optional IPv4 tail of four decimal parts (each at most three digits
 *     and 255); a group with a letter cannot start an IPv4 tail;
 *   - the groups are written into the caller's buffer as they are read, so a
 *     failed parse can leave some of them there; at the end the groups after
 *     a "::" are moved to the back and the gap is cleared;
 *   - parsing stops at the first character that does not fit, and the text
 *     read up to there must form an address: "1:2:3:4:5:6:7:8:9" gives
 *     1:2:3:4:5:6:7:8 with *Terminator at the last ":", ":::" gives "::".
 *     *Terminator is written whenever the text was read to its stop (not when
 *     a group was found too long while reading);
 *   - the last group's value is read the way Windows XP reads it, with the C
 *     runtime's strtol / wcstol from the group's start: a "0" group stopped
 *     by "x" followed by hexadecimal digits takes those digits as its value
 *     ("::0x12" is ::12), and wcstol reads on through the decimal digits of
 *     other scripts that end the group ("::1" + Arabic-Indic one is ::11);
 *   - the Ex forms take an optional "[" ... "]", a "%scope" (decimal, 32
 *     bits) and, after the "]", ":port" (decimal, octal after "0",
 *     hexadecimal after "0x", at most 65535; nothing after the ":" is port
 *     0) -- and nothing after that. The scope and port are written only on
 *     success.
 *
 * Address -> text (RtlIpv4AddressToString, RtlIpv6AddressToString):
 *   - IPv4: "%u.%u.%u.%u"; the Ex forms add ":port" only for a port other
 *     than 0;
 *   - IPv6: when the first four groups are 0 and the seventh is not:
 *     "::a.b.c.d" (IPv4-compatible, fifth and sixth groups 0),
 *     "::ffff:a.b.c.d" (IPv4-mapped) and "::ffff:0:a.b.c.d"
 *     (IPv4-translated); for an ISATAP address (fifth group 0 or 0x200,
 *     sixth 0x5efe) the last 32 bits as a.b.c.d; otherwise the groups in
 *     lowercase hexadecimal without leading zeros, the longest run of two or
 *     more zero groups (the first of equal runs) written as "::";
 *   - the Ex forms: "[", the address, "%scope", "]:port" -- the brackets and
 *     port only for a port other than 0, the scope only when it is not 0.
 *     *Size receives the length with the terminator in any case; the text is
 *     copied only when that fits, else STATUS_INVALID_PARAMETER.
 *
 * Only ASCII is read and written: a character of 0x80 or more is none of the
 * characters the grammar knows (Windows XP tests __isascii first). The A and
 * W forms share one implementation that reads its text through a cursor, so
 * neither form has a length limit Windows XP does not have. Ports and
 * addresses are in network byte order, as in Winsock.
 *============================================================================*/
#ifdef EXNTOS_KERNEL_BUILD
/* ExNtos.sys builds this file too: Windows XP's kernel exports the same
   sixteen routines (modules/exntos/exntos_exports.c). The few user-mode
   types the file uses, over the driver's own header. */
#include "exntos.h"
typedef UCHAR         BYTE;
typedef int           BOOL;
typedef unsigned int  SIZE_T;
typedef const char   *PCSTR;
typedef char         *PSTR;
typedef const WCHAR  *PCWSTR;
typedef WCHAR        *PWSTR;
typedef ULONG        *PULONG;
#define WINAPI        __stdcall
#else
#include "excore.h"
#endif

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS            ((NTSTATUS)0x00000000)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER  ((NTSTATUS)0xC000000D)
#endif

#define IPV4_ADDRESS_BYTES   4
#define IPV6_ADDRESS_BYTES   16
#define IPV6_GROUPS          8
#define TEXT_CAPACITY        72        /* the longest text, "[" + 45 + "%4294967295" + "]:65535", and more */

/* The C runtime's LONG_MAX: what strtol returns for a value that does not fit. */
#define CRT_LONG_MAX         0x7FFFFFFFUL

/*===========================================================================
  Reading text: one cursor for single-byte and UTF-16 text.
===========================================================================*/
typedef struct {
    const void *characters;     /* the caller's text                       */
    BOOL        wide;           /* UTF-16 units (W forms) or bytes (A forms) */
} IP_TEXT;

static WCHAR CharacterAt(const IP_TEXT *text, SIZE_T index)
{
    return text->wide ? ((const WCHAR *)text->characters)[index]
                      : (WCHAR)((const BYTE *)text->characters)[index];
}

/* The address of the character at `index`, for *Terminator. */
static const void *PositionOf(const IP_TEXT *text, SIZE_T index)
{
    return text->wide ? (const void *)((const WCHAR *)text->characters + index)
                      : (const void *)((const BYTE *)text->characters + index);
}

static BOOL IsAsciiDigit(WCHAR character)
{
    return character >= L'0' && character <= L'9';
}

static BOOL IsAsciiHexDigit(WCHAR character)
{
    return IsAsciiDigit(character) || (character >= L'a' && character <= L'f') ||
           (character >= L'A' && character <= L'F');
}

/* The value of an ASCII hexadecimal letter (a-f, A-F). */
static ULONG HexLetterValue(WCHAR character)
{
    return (character >= L'a') ? (ULONG)(character - L'a' + 10) : (ULONG)(character - L'A' + 10);
}

/* The decimal digits Windows XP's ntdll wcstol reads besides the ASCII ones
   (the C runtime's _wchartodigit): the first code unit of each block of ten
   -- Arabic-Indic, Extended Arabic-Indic, Devanagari, Bengali, Gurmukhi,
   Gujarati, Oriya, Telugu, Kannada, Malayalam, Thai, Lao, Tibetan, Myanmar,
   Khmer, Mongolian, Fullwidth. Found by running Windows XP SP3's wcstol over
   every UTF-16 code unit; no other code unit is a digit to it, and no letter
   beyond ASCII. Its strtol (the A forms) reads ASCII digits only, and a byte
   never falls in these blocks. */
static const USHORT g_crtDigitBlocks[] = {
    0x0660, 0x06F0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0C66, 0x0CE6,
    0x0D66, 0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x17E0, 0x1810, 0xFF10
};

/* The value of a decimal digit as the C runtime's wcstol reads it, or -1. */
static int CrtDecimalDigit(WCHAR character)
{
    ULONG block;
    if (IsAsciiDigit(character)) return character - L'0';
    for (block = 0; block < sizeof(g_crtDigitBlocks) / sizeof(g_crtDigitBlocks[0]); block++)
        if (character >= g_crtDigitBlocks[block] && character <= g_crtDigitBlocks[block] + 9)
            return character - g_crtDigitBlocks[block];
    return -1;
}

/* The C runtime's strtol / wcstol over the text from `start` (Windows XP
   reads the IPv6 groups and the IPv4 tail's parts with it): base 16 skips a
   "0x" / "0X" prefix, digits (CrtDecimalDigit, then ASCII letters) are read
   while they are digits of the base, and a value that does not fit a LONG
   gives LONG_MAX. The text at `start` always begins with an ASCII digit of
   the base here, so strtol's white-space and sign steps never apply. Only
   the end of the group is unchecked: Windows XP's reader stops at the first
   character outside its grammar, and strtol reads on from the group's start
   -- so "::1" followed by an Arabic-Indic one is ::11. */
static ULONG CrtStringToLong(const IP_TEXT *text, SIZE_T start, ULONG base)
{
    SIZE_T index = start;
    ULONG value = 0;
    BOOL overflow = FALSE;
    WCHAR character;

    if (base == 16 && CharacterAt(text, index) == L'0' &&
        (CharacterAt(text, index + 1) == L'x' || CharacterAt(text, index + 1) == L'X'))
        index += 2;
    for (;; index++) {
        ULONG digit;
        int decimal;
        character = CharacterAt(text, index);
        decimal = CrtDecimalDigit(character);
        if (decimal >= 0) digit = (ULONG)decimal;
        else if ((character >= L'a' && character <= L'z') || (character >= L'A' && character <= L'Z'))
            digit = (ULONG)((character >= L'a' ? character - L'a' : character - L'A') + 10);
        else break;
        if (digit >= base) break;
        if (value < 0xFFFFFFFFUL / base ||
            (value == 0xFFFFFFFFUL / base && digit <= 0xFFFFFFFFUL % base))
            value = value * base + digit;
        else
            overflow = TRUE;
    }
    if (overflow || value > CRT_LONG_MAX) return CRT_LONG_MAX;
    return value;
}

/*===========================================================================
  IPv4 text -> address.
===========================================================================*/
/* Windows XP's RtlIpv4StringToAddress over a cursor; *stop receives the
   index *Terminator points to. The address is written only on success. */
static NTSTATUS ParseIpv4Text(const IP_TEXT *text, BOOLEAN strict, SIZE_T *stop, BYTE *address)
{
    ULONG parts[4];
    ULONG partCount = 0;
    SIZE_T at = 0;

    for (;;) {
        ULONG value = 0, base = 10, combined;
        BOOL sawDigit = FALSE;
        WCHAR character;

        /* the part's prefix: "0" then a digit (octal), "0x" (hexadecimal),
           or a lone "0" */
        if (CharacterAt(text, at) == L'0') {
            WCHAR next = CharacterAt(text, at + 1);
            if (IsAsciiDigit(next)) {
                base = 8;
                at += 1;
            } else if (next == L'x' || next == L'X') {
                base = 16;
                at += 2;
            } else {
                sawDigit = TRUE;
                at += 1;
            }
        }
        if (strict && base != 10) { *stop = at; return STATUS_INVALID_PARAMETER; }

        /* the part's digits; a value that wraps is refused */
        for (; (character = CharacterAt(text, at)) != 0; at++) {
            ULONG next;
            if (IsAsciiDigit(character) && (ULONG)(character - L'0') < base)
                next = value * base + (ULONG)(character - L'0');
            else if (base == 16 && IsAsciiHexDigit(character))
                next = value * 16 + HexLetterValue(character);
            else
                break;
            if (next < value) { *stop = at; return STATUS_INVALID_PARAMETER; }
            value = next;
            sawDigit = TRUE;
        }

        if (character == L'.') {
            if (partCount == 3) { *stop = at; return STATUS_INVALID_PARAMETER; }    /* a fourth dot */
            parts[partCount++] = value;
            at++;
            if (!sawDigit) { *stop = at; return STATUS_INVALID_PARAMETER; }
            continue;
        }

        /* the last part: combine as inet_aton does */
        if (!sawDigit) { *stop = at; return STATUS_INVALID_PARAMETER; }
        parts[partCount++] = value;
        if (strict && partCount != 4) { *stop = at; return STATUS_INVALID_PARAMETER; }
        switch (partCount) {
        case 1:
            combined = parts[0];
            break;
        case 2:
            if (parts[0] > 0xFF || parts[1] > 0xFFFFFF) { *stop = at; return STATUS_INVALID_PARAMETER; }
            combined = (parts[0] << 24) | parts[1];
            break;
        case 3:
            if (parts[0] > 0xFF || parts[1] > 0xFF || parts[2] > 0xFFFF) {
                *stop = at;
                return STATUS_INVALID_PARAMETER;
            }
            combined = (parts[0] << 24) | (parts[1] << 16) | parts[2];
            break;
        default:
            if (parts[0] > 0xFF || parts[1] > 0xFF || parts[2] > 0xFF || parts[3] > 0xFF) {
                *stop = at;
                return STATUS_INVALID_PARAMETER;
            }
            combined = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
            break;
        }
        *stop = at;
        address[0] = (BYTE)(combined >> 24);
        address[1] = (BYTE)(combined >> 16);
        address[2] = (BYTE)(combined >> 8);
        address[3] = (BYTE)combined;
        return STATUS_SUCCESS;
    }
}

/* A port after an address, as the Ex forms read it: decimal, octal after a
   "0", hexadecimal after "0x"; at most 0xFFFF; to the end of the text.
   requireDigit: at least one character must follow the prefix (the IPv4
   form); the IPv6 form takes an empty port as 0. */
static NTSTATUS ParsePort(const IP_TEXT *text, SIZE_T at, BOOL requireDigit, ULONG *port)
{
    ULONG value = 0, base = 10;
    WCHAR character;

    if (CharacterAt(text, at) == L'0') {
        at++;
        base = 8;
        if (CharacterAt(text, at) == L'x' || CharacterAt(text, at) == L'X') {
            base = 16;
            at++;
        }
    }
    if (requireDigit && CharacterAt(text, at) == 0) return STATUS_INVALID_PARAMETER;
    for (; (character = CharacterAt(text, at)) != 0; at++) {
        ULONG digit;
        if (IsAsciiDigit(character) && (ULONG)(character - L'0') < base)
            digit = (ULONG)(character - L'0');
        else if (base == 16 && IsAsciiHexDigit(character))
            digit = HexLetterValue(character);
        else
            return STATUS_INVALID_PARAMETER;
        if (value * base + digit > 0xFFFF) return STATUS_INVALID_PARAMETER;
        value = value * base + digit;
    }
    *port = value;
    return STATUS_SUCCESS;
}

static USHORT NetworkOrder16(ULONG value)
{
    return (USHORT)(((value & 0xFF) << 8) | ((value >> 8) & 0xFF));
}

static NTSTATUS ParseIpv4TextEx(const IP_TEXT *text, BOOLEAN strict, BYTE *address, USHORT *port)
{
    SIZE_T stop;
    ULONG value;
    if (ParseIpv4Text(text, strict, &stop, address) != STATUS_SUCCESS) return STATUS_INVALID_PARAMETER;
    if (CharacterAt(text, stop) == 0) {
        *port = 0;
        return STATUS_SUCCESS;
    }
    if (CharacterAt(text, stop) != L':') return STATUS_INVALID_PARAMETER;
    if (ParsePort(text, stop + 1, TRUE, &value) != STATUS_SUCCESS) return STATUS_INVALID_PARAMETER;
    *port = NetworkOrder16(value);
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI ExNtdllRtlIpv4StringToAddressA(PCSTR S, BOOLEAN Strict, PCSTR *Terminator, void *Addr)
{
    IP_TEXT text = { S, FALSE };
    SIZE_T stop;
    NTSTATUS status = ParseIpv4Text(&text, Strict, &stop, (BYTE *)Addr);
    *Terminator = (PCSTR)PositionOf(&text, stop);
    return status;
}

NTSTATUS WINAPI ExNtdllRtlIpv4StringToAddressW(PCWSTR S, BOOLEAN Strict, PCWSTR *Terminator, void *Addr)
{
    IP_TEXT text = { S, TRUE };
    SIZE_T stop;
    NTSTATUS status = ParseIpv4Text(&text, Strict, &stop, (BYTE *)Addr);
    *Terminator = (PCWSTR)PositionOf(&text, stop);
    return status;
}

NTSTATUS WINAPI ExNtdllRtlIpv4StringToAddressExA(PCSTR S, BOOLEAN Strict, void *Addr, USHORT *Port)
{
    IP_TEXT text = { S, FALSE };
    if (S == NULL || Addr == NULL || Port == NULL) return STATUS_INVALID_PARAMETER;
    return ParseIpv4TextEx(&text, Strict, (BYTE *)Addr, Port);
}

NTSTATUS WINAPI ExNtdllRtlIpv4StringToAddressExW(PCWSTR S, BOOLEAN Strict, void *Addr, USHORT *Port)
{
    IP_TEXT text = { S, TRUE };
    if (S == NULL || Addr == NULL || Port == NULL) return STATUS_INVALID_PARAMETER;
    return ParseIpv4TextEx(&text, Strict, (BYTE *)Addr, Port);
}

/*===========================================================================
  IPv6 text -> address.
===========================================================================*/
/* A 16-bit group into the address, in network order. */
static void WriteGroup(BYTE *address, ULONG groupIndex, ULONG value)
{
    address[groupIndex * 2]     = (BYTE)(value >> 8);
    address[groupIndex * 2 + 1] = (BYTE)value;
}

/* What the reader expects next. */
enum { EXPECT_GROUP = 0, IN_GROUP = 1, AFTER_DOUBLE_COLON = 2 };

/* Windows XP's RtlIpv6StringToAddress over a cursor, from `start`. *stop
   receives the index *Terminator points to, when the text was read to its
   stop (*stopWritten). The groups go into `address` as they are read. */
static NTSTATUS ParseIpv6Text(const IP_TEXT *text, SIZE_T start, SIZE_T *stop, BOOL *stopWritten,
                              BYTE *address)
{
    ULONG state = EXPECT_GROUP;
    BOOL haveGroup = FALSE;       /* a group has been read (groupStart is valid)        */
    SIZE_T groupStart = 0;        /* where the last group began                          */
    ULONG groupDigits = 0;        /* characters in the group being read                  */
    BOOL groupHasLetter = FALSE;  /* the group being read has a letter a-f               */
    ULONG separators = 0;         /* groups the separators so far stand for ("::" counts 2) */
    ULONG dots = 0;               /* dots of the IPv4 tail                               */
    ULONG gapStart = 0;           /* 1 + the index of the first group after "::"; 0: none */
    ULONG nextGroup = 0;          /* the next group to write                             */
    SIZE_T at = start;
    WCHAR character;

    *stopWritten = FALSE;
    for (; (character = CharacterAt(text, at)) != 0; at++) {
        BOOL groupEnded = FALSE;

        if (state == EXPECT_GROUP && character == L':') {
            /* "::" at the very start: group 0 is 0, the gap follows it */
            if (dots != 0 || separators != 0 || CharacterAt(text, at + 1) != L':') break;
            WriteGroup(address, nextGroup++, 0);
            gapStart = 1;
            separators = 2;
            at++;
            state = AFTER_DOUBLE_COLON;
            groupEnded = TRUE;
        } else if (state == EXPECT_GROUP || state == AFTER_DOUBLE_COLON) {
            /* a group begins: with a digit, or with a letter outside the IPv4 tail */
            if (IsAsciiDigit(character)) groupHasLetter = FALSE;
            else if (IsAsciiHexDigit(character) && dots == 0) groupHasLetter = TRUE;
            else break;
            state = IN_GROUP;
            groupDigits = 1;
            groupStart = at;
            haveGroup = TRUE;
        } else if (IsAsciiDigit(character)) {
            groupDigits++;
        } else if (IsAsciiHexDigit(character)) {
            groupDigits++;
            if (dots != 0) break;             /* a letter in the IPv4 tail */
            groupHasLetter = TRUE;
        } else if (character == L':') {
            if (dots != 0 || separators > 6) break;
            if (CharacterAt(text, at + 1) == L':') {
                /* "::" after a group: the gap starts after it */
                if (gapStart != 0 || separators >= 6) break;
                gapStart = separators + 1;
                separators += 2;
                at++;
                state = AFTER_DOUBLE_COLON;
            } else {
                separators++;
                state = EXPECT_GROUP;
            }
            groupEnded = TRUE;
        } else {
            /* a dot: the group just read was the first parts of an IPv4 tail */
            if (character != L'.' || groupHasLetter || dots > 2 || separators > 6) break;
            dots++;
            state = EXPECT_GROUP;
            groupEnded = TRUE;
        }

        if (groupEnded && haveGroup) {
            /* store the group that just ended */
            if (dots == 0) {
                if (groupDigits > 4) return STATUS_INVALID_PARAMETER;
                WriteGroup(address, nextGroup++, CrtStringToLong(text, groupStart, 16));
            } else {
                ULONG value;
                if (groupDigits > 3) return STATUS_INVALID_PARAMETER;
                value = CrtStringToLong(text, groupStart, 10);
                if (value > 0xFF) return STATUS_INVALID_PARAMETER;
                address[nextGroup * 2 + dots - 1] = (BYTE)value;
            }
        }
    }
    *stop = at;
    *stopWritten = TRUE;

    /* an IPv4 tail needs its four parts and stands for two groups */
    if (dots != 0) {
        if (dots != 3) return STATUS_INVALID_PARAMETER;
        separators++;
    }
    if (gapStart == 0 && separators != 7) return STATUS_INVALID_PARAMETER;

    /* the last group */
    if (state == IN_GROUP) {
        if (dots == 0) {
            if (groupDigits > 4) return STATUS_INVALID_PARAMETER;
            WriteGroup(address, nextGroup, CrtStringToLong(text, groupStart, 16));
        } else {
            ULONG value;
            if (groupDigits > 3) return STATUS_INVALID_PARAMETER;
            value = CrtStringToLong(text, groupStart, 10);
            if (value > 0xFF) return STATUS_INVALID_PARAMETER;
            address[nextGroup * 2 + dots] = (BYTE)value;
        }
    } else if (state == AFTER_DOUBLE_COLON) {
        WriteGroup(address, nextGroup, 0);
    } else {
        return STATUS_INVALID_PARAMETER;          /* the text ends after a single ":" or "." */
    }

    /* open the "::" gap: the groups after it go to the back, the gap is cleared */
    if (gapStart != 0) {
        ULONG movedBytes = (separators - gapStart) * 2;
        BYTE *from = address + gapStart * 2;
        BYTE *to = address + IPV6_ADDRESS_BYTES - movedBytes;
        ULONG index;
        for (index = movedBytes; index > 0; index--) to[index - 1] = from[index - 1];   /* memmove, backwards */
        for (index = 0; index < (IPV6_GROUPS - separators) * 2; index++) from[index] = 0;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS ParseIpv6TextEx(const IP_TEXT *text, BYTE *address, ULONG *scopeId, USHORT *port)
{
    BOOL bracketOpen = CharacterAt(text, 0) == L'[';
    SIZE_T at;
    BOOL stopWritten;
    ULONG scope = 0, portValue = 0;
    WCHAR character;

    if (ParseIpv6Text(text, bracketOpen ? 1 : 0, &at, &stopWritten, address) != STATUS_SUCCESS)
        return STATUS_INVALID_PARAMETER;

    /* "%scope": decimal, 32 bits, up to the "]" or the end */
    if (CharacterAt(text, at) == L'%') {
        at++;
        if (!IsAsciiDigit(CharacterAt(text, at))) return STATUS_INVALID_PARAMETER;
        while ((character = CharacterAt(text, at)) != 0 && character != L']') {
            if (!IsAsciiDigit(character)) return STATUS_INVALID_PARAMETER;
            if ((ULONGLONG)scope * 10 + (ULONG)(character - L'0') > 0xFFFFFFFFULL) return STATUS_INVALID_PARAMETER;
            scope = scope * 10 + (ULONG)(character - L'0');
            at++;
        }
    }

    /* "]" and an optional ":port" */
    if (CharacterAt(text, at) == L']') {
        if (!bracketOpen) return STATUS_INVALID_PARAMETER;
        bracketOpen = FALSE;
        at++;
        if (CharacterAt(text, at) == L':') {
            if (ParsePort(text, at + 1, FALSE, &portValue) != STATUS_SUCCESS) return STATUS_INVALID_PARAMETER;
            while (CharacterAt(text, at) != 0) at++;
        }
    }
    if (CharacterAt(text, at) != 0 || bracketOpen) return STATUS_INVALID_PARAMETER;
    *port = NetworkOrder16(portValue);
    *scopeId = scope;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI ExNtdllRtlIpv6StringToAddressA(PCSTR S, PCSTR *Terminator, void *Addr)
{
    IP_TEXT text = { S, FALSE };
    SIZE_T stop;
    BOOL stopWritten;
    NTSTATUS status = ParseIpv6Text(&text, 0, &stop, &stopWritten, (BYTE *)Addr);
    if (stopWritten) *Terminator = (PCSTR)PositionOf(&text, stop);
    return status;
}

NTSTATUS WINAPI ExNtdllRtlIpv6StringToAddressW(PCWSTR S, PCWSTR *Terminator, void *Addr)
{
    IP_TEXT text = { S, TRUE };
    SIZE_T stop;
    BOOL stopWritten;
    NTSTATUS status = ParseIpv6Text(&text, 0, &stop, &stopWritten, (BYTE *)Addr);
    if (stopWritten) *Terminator = (PCWSTR)PositionOf(&text, stop);
    return status;
}

NTSTATUS WINAPI ExNtdllRtlIpv6StringToAddressExA(PCSTR S, void *Addr, ULONG *ScopeId, USHORT *Port)
{
    IP_TEXT text = { S, FALSE };
    if (S == NULL || Addr == NULL || ScopeId == NULL || Port == NULL) return STATUS_INVALID_PARAMETER;
    return ParseIpv6TextEx(&text, (BYTE *)Addr, ScopeId, Port);
}

NTSTATUS WINAPI ExNtdllRtlIpv6StringToAddressExW(PCWSTR S, void *Addr, ULONG *ScopeId, USHORT *Port)
{
    IP_TEXT text = { S, TRUE };
    if (S == NULL || Addr == NULL || ScopeId == NULL || Port == NULL) return STATUS_INVALID_PARAMETER;
    return ParseIpv6TextEx(&text, (BYTE *)Addr, ScopeId, Port);
}

/*===========================================================================
  Address -> text.
===========================================================================*/
/* The text being built (ASCII), always NUL-terminated. */
typedef struct {
    char  characters[TEXT_CAPACITY];
    ULONG length;
} TEXT_BUILDER;

static void AppendCharacters(TEXT_BUILDER *builder, const char *piece)
{
    while (*piece != 0 && builder->length + 1 < TEXT_CAPACITY) builder->characters[builder->length++] = *piece++;
    builder->characters[builder->length] = 0;
}

/* "%u" */
static void AppendDecimal(TEXT_BUILDER *builder, ULONG value)
{
    char digits[11];
    int count = 0;
    do { digits[count++] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    while (count > 0 && builder->length + 1 < TEXT_CAPACITY) builder->characters[builder->length++] = digits[--count];
    builder->characters[builder->length] = 0;
}

/* "%x": lowercase, no leading zeros */
static void AppendHexadecimal(TEXT_BUILDER *builder, ULONG value)
{
    static const char hexDigits[] = "0123456789abcdef";
    char digits[8];
    int count = 0;
    do { digits[count++] = hexDigits[value & 0xF]; value >>= 4; } while (value != 0);
    while (count > 0 && builder->length + 1 < TEXT_CAPACITY) builder->characters[builder->length++] = digits[--count];
    builder->characters[builder->length] = 0;
}

/* "%u.%u.%u.%u" of four address bytes */
static void AppendDottedQuad(TEXT_BUILDER *builder, const BYTE *bytes)
{
    AppendDecimal(builder, bytes[0]);
    AppendCharacters(builder, ".");
    AppendDecimal(builder, bytes[1]);
    AppendCharacters(builder, ".");
    AppendDecimal(builder, bytes[2]);
    AppendCharacters(builder, ".");
    AppendDecimal(builder, bytes[3]);
}

/* Windows XP's RtlIpv6AddressToString text of a 16-byte address. */
static void AppendIpv6Address(TEXT_BUILDER *builder, const BYTE *address)
{
    ULONG groups[IPV6_GROUPS];
    ULONG groupCount = IPV6_GROUPS;   /* the groups written in hexadecimal */
    ULONG runStart = 0, bestStart = 0, bestEnd = 0, index;

    for (index = 0; index < IPV6_GROUPS; index++)
        groups[index] = ((ULONG)address[index * 2] << 8) | address[index * 2 + 1];

    /* the IPv4-compatible, -mapped and -translated forms */
    if (groups[0] == 0 && groups[1] == 0 && groups[2] == 0 && groups[3] == 0 && groups[6] != 0) {
        if (groups[4] == 0 && (groups[5] == 0 || groups[5] == 0xFFFF)) {
            AppendCharacters(builder, groups[5] == 0xFFFF ? "::ffff:" : "::");
            AppendDottedQuad(builder, address + 12);
            return;
        }
        if (groups[4] == 0xFFFF && groups[5] == 0) {
            AppendCharacters(builder, "::ffff:0:");
            AppendDottedQuad(builder, address + 12);
            return;
        }
    }

    /* ISATAP (fifth group 0 or 0x200, sixth 0x5efe): the last 32 bits as IPv4 */
    if ((address[8] & 0xFD) == 0 && address[9] == 0 && groups[5] == 0x5EFE) groupCount = 6;

    /* the longest run of zero groups (the first of equal runs) */
    for (index = 0; index < groupCount; index++) {
        if (groups[index] == 0) {
            if (bestEnd - bestStart < index + 1 - runStart) {
                bestStart = runStart;
                bestEnd = index + 1;
            }
        } else {
            runStart = index + 1;
        }
    }
    if (bestEnd - bestStart < 2) bestStart = bestEnd = 0;     /* one zero group is written out */

    for (index = 0; index < groupCount; index++) {
        if (index < bestStart || index >= bestEnd) {
            if (index != 0 && index != bestEnd) AppendCharacters(builder, ":");
            AppendHexadecimal(builder, groups[index]);
        } else {
            AppendCharacters(builder, "::");
            index = bestEnd - 1;
        }
    }
    if (groupCount < IPV6_GROUPS) {
        AppendCharacters(builder, ":");
        AppendDottedQuad(builder, address + 12);
    }
}

/* Copy the built text and its terminator to the caller's buffer (bytes or
   UTF-16 units); returns the position of the terminator. */
static void *CopyOutText(const TEXT_BUILDER *builder, void *output, BOOL wide)
{
    ULONG index;
    if (wide) {
        WCHAR *target = (WCHAR *)output;
        for (index = 0; index <= builder->length; index++) target[index] = (WCHAR)(BYTE)builder->characters[index];
        return target + builder->length;
    } else {
        char *target = (char *)output;
        for (index = 0; index <= builder->length; index++) target[index] = builder->characters[index];
        return target + builder->length;
    }
}

/* The Ex forms' copy: *Size receives the length with the terminator; the
   text goes out only when that fits. */
static NTSTATUS CopyOutSized(const TEXT_BUILDER *builder, void *output, ULONG *size, BOOL wide)
{
    ULONG needed = builder->length + 1;
    ULONG available = *size;
    *size = needed;
    if (needed > available) return STATUS_INVALID_PARAMETER;
    CopyOutText(builder, output, wide);
    return STATUS_SUCCESS;
}

/* RtlIpv4AddressToStringEx's text: the address, ":port" for a port other than 0. */
static void BuildIpv4Text(TEXT_BUILDER *builder, const BYTE *address, USHORT port)
{
    builder->length = 0;
    builder->characters[0] = 0;
    AppendDottedQuad(builder, address);
    if (port != 0) {
        AppendCharacters(builder, ":");
        AppendDecimal(builder, NetworkOrder16(port));
    }
}

/* RtlIpv6AddressToStringEx's text: "[address%scope]:port", the brackets and
   port only for a port other than 0, the scope only when it is not 0. */
static void BuildIpv6Text(TEXT_BUILDER *builder, const BYTE *address, ULONG scopeId, USHORT port)
{
    builder->length = 0;
    builder->characters[0] = 0;
    if (port != 0) AppendCharacters(builder, "[");
    AppendIpv6Address(builder, address);
    if (scopeId != 0) {
        AppendCharacters(builder, "%");
        AppendDecimal(builder, scopeId);
    }
    if (port != 0) {
        AppendCharacters(builder, "]:");
        AppendDecimal(builder, NetworkOrder16(port));
    }
}

PSTR WINAPI ExNtdllRtlIpv4AddressToStringA(const void *Addr, PSTR S)
{
    TEXT_BUILDER builder;
    BuildIpv4Text(&builder, (const BYTE *)Addr, 0);
    return (PSTR)CopyOutText(&builder, S, FALSE);
}

PWSTR WINAPI ExNtdllRtlIpv4AddressToStringW(const void *Addr, PWSTR S)
{
    TEXT_BUILDER builder;
    BuildIpv4Text(&builder, (const BYTE *)Addr, 0);
    return (PWSTR)CopyOutText(&builder, S, TRUE);
}

NTSTATUS WINAPI ExNtdllRtlIpv4AddressToStringExA(const void *Addr, USHORT Port, PSTR S, PULONG Size)
{
    TEXT_BUILDER builder;
    if (Addr == NULL || S == NULL || Size == NULL) return STATUS_INVALID_PARAMETER;
    BuildIpv4Text(&builder, (const BYTE *)Addr, Port);
    return CopyOutSized(&builder, S, Size, FALSE);
}

NTSTATUS WINAPI ExNtdllRtlIpv4AddressToStringExW(const void *Addr, USHORT Port, PWSTR S, PULONG Size)
{
    TEXT_BUILDER builder;
    if (Addr == NULL || S == NULL || Size == NULL) return STATUS_INVALID_PARAMETER;
    BuildIpv4Text(&builder, (const BYTE *)Addr, Port);
    return CopyOutSized(&builder, S, Size, TRUE);
}

PSTR WINAPI ExNtdllRtlIpv6AddressToStringA(const void *Addr, PSTR S)
{
    TEXT_BUILDER builder;
    BuildIpv6Text(&builder, (const BYTE *)Addr, 0, 0);
    return (PSTR)CopyOutText(&builder, S, FALSE);
}

PWSTR WINAPI ExNtdllRtlIpv6AddressToStringW(const void *Addr, PWSTR S)
{
    TEXT_BUILDER builder;
    BuildIpv6Text(&builder, (const BYTE *)Addr, 0, 0);
    return (PWSTR)CopyOutText(&builder, S, TRUE);
}

NTSTATUS WINAPI ExNtdllRtlIpv6AddressToStringExA(const void *Addr, ULONG ScopeId, USHORT Port, PSTR S, PULONG Size)
{
    TEXT_BUILDER builder;
    if (Addr == NULL || S == NULL || Size == NULL) return STATUS_INVALID_PARAMETER;
    BuildIpv6Text(&builder, (const BYTE *)Addr, ScopeId, Port);
    return CopyOutSized(&builder, S, Size, FALSE);
}

NTSTATUS WINAPI ExNtdllRtlIpv6AddressToStringExW(const void *Addr, ULONG ScopeId, USHORT Port, PWSTR S,
                                                 PULONG Size)
{
    TEXT_BUILDER builder;
    if (Addr == NULL || S == NULL || Size == NULL) return STATUS_INVALID_PARAMETER;
    BuildIpv6Text(&builder, (const BYTE *)Addr, ScopeId, Port);
    return CopyOutSized(&builder, S, Size, TRUE);
}
