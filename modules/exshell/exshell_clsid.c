/*============================================================================
 * exshell_clsid.c -- SHCLSIDFromString for Windows 2000
 *
 * Windows XP's shell32 added SHCLSIDFromString, a thin convenience that parses a
 * string GUID into a CLSID. Windows 2000's shell32 does not export it.
 *
 * Behaviour (recovered by RE of XP shell32): the output CLSID is zeroed first;
 * a NULL input string is accepted and returns S_OK with that zeroed CLSID; any
 * other string is parsed strictly as a brace-delimited GUID, returning S_OK on
 * success and CO_E_CLASSSTRING (0x800401F3) on a malformed string. Native does
 * the parse through shlwapi's GUIDFromStringW; this module performs the same
 * strict parse directly so it has no undocumented ordinal dependency, which also
 * keeps the result identical on every language edition (the format is ASCII hex
 * and punctuation, independent of locale).
 *============================================================================*/
#include "excore.h"

typedef LONG HRESULT;
typedef unsigned short EX_WORD;
typedef unsigned char  EX_BYTE;

typedef struct _EX_CLSID {
    DWORD   Data1;
    EX_WORD Data2;
    EX_WORD Data3;
    EX_BYTE Data4[8];
} EX_CLSID;

#define S_OK_               ((HRESULT)0x00000000)
#define CO_E_CLASSSTRING_   ((HRESULT)0x800401F3)

/* Hex digit value, or -1 if c is not a hex digit. */
static int ExHexValue(WCHAR c)
{
    if (c >= L'0' && c <= L'9') return (int)(c - L'0');
    if (c >= L'a' && c <= L'f') return (int)(c - L'a') + 10;
    if (c >= L'A' && c <= L'F') return (int)(c - L'A') + 10;
    return -1;
}

/* Read 'digits' hex characters starting at s into *out; return 1 on success. */
static int ExReadHex(const WCHAR *s, int digits, unsigned long *out)
{
    unsigned long value = 0;
    int i, v;
    for (i = 0; i < digits; i++) {
        v = ExHexValue(s[i]);
        if (v < 0) return 0;
        value = (value << 4) | (unsigned long)v;
    }
    *out = value;
    return 1;
}

/*
 * Strict brace-delimited GUID parse, matching GUIDFromStringW: the input must be
 * exactly "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" (38 characters plus the NUL),
 * with hyphens at the four fixed positions and hex digits everywhere else.
 * Returns 1 and fills *clsid on success, 0 on any deviation.
 */
static int ExParseGuid(const WCHAR *s, EX_CLSID *clsid)
{
    unsigned long d1, d2, d3, b;
    int i;

    /* Opening brace, closing brace, terminating NUL and the four separators. */
    if (s[0] != L'{' || s[37] != L'}' || s[38] != 0) return 0;
    if (s[9] != L'-' || s[14] != L'-' || s[19] != L'-' || s[24] != L'-') return 0;

    if (!ExReadHex(s + 1,  8, &d1)) return 0;   /* Data1 */
    if (!ExReadHex(s + 10, 4, &d2)) return 0;   /* Data2 */
    if (!ExReadHex(s + 15, 4, &d3)) return 0;   /* Data3 */

    clsid->Data1 = (DWORD)d1;
    clsid->Data2 = (EX_WORD)d2;
    clsid->Data3 = (EX_WORD)d3;

    /* Data4: two bytes from the fourth group, six from the fifth. */
    for (i = 0; i < 2; i++) {
        if (!ExReadHex(s + 20 + i * 2, 2, &b)) return 0;
        clsid->Data4[i] = (EX_BYTE)b;
    }
    for (i = 0; i < 6; i++) {
        if (!ExReadHex(s + 25 + i * 2, 2, &b)) return 0;
        clsid->Data4[2 + i] = (EX_BYTE)b;
    }
    return 1;
}

/*--------------------------------------------------------------------------
 * SHCLSIDFromString
 *--------------------------------------------------------------------------*/
HRESULT WINAPI ExShellSHCLSIDFromString(LPCWSTR psz, EX_CLSID *pclsid)
{
    int i;

    /* Always start from a zeroed CLSID. */
    pclsid->Data1 = 0;
    pclsid->Data2 = 0;
    pclsid->Data3 = 0;
    for (i = 0; i < 8; i++) pclsid->Data4[i] = 0;

    if (psz == NULL)
        return S_OK_;                                   /* NULL is accepted */

    return ExParseGuid(psz, pclsid) ? S_OK_ : CO_E_CLASSSTRING_;
}
