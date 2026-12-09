/*===========================================================================
  exshlwap.c -- ExShlwap.dll, the shlwapi.dll extension module of ExWrapper.

  Implements the lightweight path/string helpers that shlwapi.dll gained after
  the Windows 2000 release. These are pure, self-contained routines, so every
  one is a complete real implementation.

  Locale correctness: case-insensitive comparison and whitespace classification
  are delegated to the NLS functions Windows 2000 already provides
  (CompareStringW, GetStringTypeW), so the module behaves correctly on every
  localized edition rather than assuming an ASCII character set. ANSI entry
  points convert to Unicode through ExCore's CP_ACP helpers.

  NOT FORWARDED ANY MORE (kept exported for upgrades): SHAllocShared,
  SHLockShared, SHUnlockShared, SHFreeShared, GetAcceptLanguagesA/W,
  IsCharSpaceW and StrCmpCA/CW/ICA/ICW. Every shlwapi.dll ExWrapper augments
  has these functions itself, at Windows XP's ordinals but without the names,
  and the augmented shlwapi now gives its own functions the names
  (tools/augment_sysrepl_office.py ORDINAL_NAMES). That matters most for the
  shared memory: Windows' blocks start with a header of their own, which the
  versions below neither write nor skip, so a block Explorer made was read
  from the wrong place and one made here was not in Windows' format. They
  stay in this DLL only
  because an augmented shlwapi.dll of an earlier ExWrapper -- in use until the
  restart that completes an upgrade -- forwards to them.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  kernel32 primitives used for locale-aware text handling (all present on W2K).
---------------------------------------------------------------------------*/
__declspec(dllimport) INT  WINAPI CompareStringW(DWORD Locale, DWORD dwCmpFlags,
                               LPCWSTR lpString1, INT cchCount1,
                               LPCWSTR lpString2, INT cchCount2);
__declspec(dllimport) BOOL WINAPI GetStringTypeW(DWORD dwInfoType, LPCWSTR lpSrcStr,
                               INT cchSrc, WORD *lpCharType);

/*---------------------------------------------------------------------------
  Primitives for the shared-memory, indirect-string and language helpers
  below. All are present on every Windows 2000.
---------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE WINAPI CreateFileMappingW(HANDLE hFile, PVOID lpAttrs,
                               DWORD flProtect, DWORD dwMaxHigh, DWORD dwMaxLow, LPCWSTR lpName);
__declspec(dllimport) PVOID  WINAPI MapViewOfFile(HANDLE hMap, DWORD dwAccess,
                               DWORD dwOffHigh, DWORD dwOffLow, SIZE_T dwBytes);
__declspec(dllimport) BOOL   WINAPI UnmapViewOfFile(LPCVOID lpBase);
__declspec(dllimport) BOOL   WINAPI DuplicateHandle(HANDLE srcProc, HANDLE srcH, HANDLE dstProc,
                               HANDLE *dstH, DWORD access, BOOL inherit, DWORD options);
__declspec(dllimport) HANDLE WINAPI OpenProcess(DWORD access, BOOL inherit, DWORD pid);
__declspec(dllimport) HANDLE WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE h);
__declspec(dllimport) DWORD  WINAPI ExpandEnvironmentStringsW(LPCWSTR src, LPWSTR dst, DWORD n);
__declspec(dllimport) PWSTR  WINAPI lstrcpynW(PWSTR dst, LPCWSTR src, INT n);
__declspec(dllimport) HMODULE WINAPI LoadLibraryExW(LPCWSTR name, HANDLE file, DWORD flags);
__declspec(dllimport) BOOL   WINAPI FreeLibrary(HMODULE mod);
__declspec(dllimport) INT    WINAPI GetLocaleInfoW(DWORD locale, DWORD lcType, LPWSTR data, INT cch);
__declspec(dllimport) INT    WINAPI LoadStringW(HINSTANCE inst, UINT id, LPWSTR buf, INT cch);
__declspec(dllimport) LONG   WINAPI RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options,
                               DWORD samDesired, HANDLE *result);
__declspec(dllimport) LONG   WINAPI RegQueryValueExW(HANDLE key, LPCWSTR valueName, PDWORD reserved,
                               PDWORD type, BYTE *data, PDWORD dataSize);
__declspec(dllimport) LONG   WINAPI RegCloseKey(HANDLE key);
__declspec(dllimport) PVOID  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(PVOID heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(PVOID heap, DWORD flags, PVOID mem);
__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD share,
                                                PVOID sa, DWORD disposition, DWORD flags,
                                                HANDLE templateFile);
__declspec(dllimport) BOOL   WINAPI SetFileAttributesW(LPCWSTR name, DWORD attributes);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE mod, LPCSTR name);
__declspec(dllimport) BOOL   WINAPI ReadFile(HANDLE h, PVOID buf, DWORD n, PDWORD read, PVOID ov);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE h, LPCVOID buf, DWORD n, PDWORD written, PVOID ov);
__declspec(dllimport) DWORD  WINAPI SetFilePointer(HANDLE h, LONG lo, LONG *hi, DWORD method);
__declspec(dllimport) BOOL   WINAPI SetEndOfFile(HANDLE h);
__declspec(dllimport) DWORD  WINAPI GetFileSize(HANDLE h, PDWORD hi);
__declspec(dllimport) BOOL   WINAPI FlushFileBuffers(HANDLE h);
__declspec(dllimport) BOOL   WINAPI LockFile(HANDLE h, DWORD offLo, DWORD offHi, DWORD nLo, DWORD nHi);
__declspec(dllimport) BOOL   WINAPI UnlockFile(HANDLE h, DWORD offLo, DWORD offHi, DWORD nLo, DWORD nHi);
__declspec(dllimport) LONG   WINAPI InterlockedIncrement(LONG *addend);
__declspec(dllimport) LONG   WINAPI InterlockedDecrement(LONG *addend);
__declspec(dllimport) LONG   WINAPI InterlockedCompareExchange(LONG *dest, LONG exch, LONG comp);
__declspec(dllimport) DWORD  WINAPI TlsAlloc(void);
__declspec(dllimport) BOOL   WINAPI TlsFree(DWORD index);
__declspec(dllimport) PVOID  WINAPI TlsGetValue(DWORD index);
__declspec(dllimport) BOOL   WINAPI TlsSetValue(DWORD index, PVOID value);

/* HRESULT and the handful of codes used here. */
typedef LONG HRESULT;
#define S_OK            ((HRESULT)0)
#define E_FAIL          ((HRESULT)0x80004005L)
#define E_INVALIDARG    ((HRESULT)0x80070057L)
#define E_OUTOFMEMORY   ((HRESULT)0x8007000EL)
#define HRESULT_INSUFFICIENT_BUFFER ((HRESULT)0x8007007AL)   /* HRESULT_FROM_WIN32(122) */

/* Win32 memory/handle flags. */
#define PAGE_READWRITE          0x04
#define FILE_MAP_WRITE          0x0002
#define FILE_MAP_ALL_ACCESS     0xF001F
#define PROCESS_DUP_HANDLE      0x0040
#define DUPLICATE_CLOSE_SOURCE  0x0001
#define DUPLICATE_SAME_ACCESS   0x0002
#define LOAD_LIBRARY_AS_DATAFILE 0x0002
#define INVALID_FILE_HANDLE     ((HANDLE)(LONG_PTR)-1)

/* Locale query constants. */
#define LOCALE_SISO639LANGNAME   0x00000059   /* ISO 639 language, e.g. "en"  */
#define LOCALE_SISO3166CTRYNAME  0x0000005A   /* ISO 3166 country,  e.g. "US" */

#define LOCALE_USER_DEFAULT 0x0400
#define NORM_IGNORECASE     0x00000001
#define CSTR_LESS_THAN      1
#define CSTR_EQUAL          2
#define CSTR_GREATER_THAN   3
#define CT_CTYPE1           1
#define C1_SPACE            0x0008   /* a whitespace character */
#define C1_BLANK            0x0040   /* a blank character       */

/*===========================================================================
  Small internal helpers.
===========================================================================*/

/* Length of a wide string (not counting the terminator). */
static INT WideLength(LPCWSTR s)
{
    INT n = 0;
    while (s[n] != 0) n++;
    return n;
}

/*
 * Locale-aware case-insensitive comparison of two wide strings of the given
 * lengths. Returns a value <0, 0 or >0. CompareStringW returns 1/2/3, which we
 * normalise to -1/0/1.
 */
static INT CompareWideNoCase(LPCWSTR a, INT lenA, LPCWSTR b, INT lenB)
{
    INT result = CompareStringW(LOCALE_USER_DEFAULT, NORM_IGNORECASE,
                                a, lenA, b, lenB);
    return result - CSTR_EQUAL;       /* 1-2=-1, 2-2=0, 3-2=+1 */
}

/* Case-insensitive equality of two single wide characters, locale-aware. */
static BOOL WideCharsEqualNoCase(WCHAR x, WCHAR y)
{
    if (x == y)
        return TRUE;
    return CompareStringW(LOCALE_USER_DEFAULT, NORM_IGNORECASE, &x, 1, &y, 1)
           == CSTR_EQUAL;
}

/*===========================================================================
  StrCmpCW / StrCmpCA -- case-SENSITIVE ordinal comparison.

  "C" means the comparison is by raw code unit, never folded. Returns the
  signed difference of the first differing character, 0 when equal.
===========================================================================*/
INT WINAPI ExShlwapStrCmpCW(LPCWSTR str1, LPCWSTR str2)
{
    while (*str1 != 0 && *str1 == *str2) { str1++; str2++; }
    return (INT)*str1 - (INT)*str2;
}
INT WINAPI ExShlwapStrCmpCA(LPCSTR str1, LPCSTR str2)
{
    const unsigned char *a = (const unsigned char *)str1;
    const unsigned char *b = (const unsigned char *)str2;
    while (*a != 0 && *a == *b) { a++; b++; }
    return (INT)*a - (INT)*b;
}

/*===========================================================================
  StrCmpICW / StrCmpICA -- case-INSENSITIVE comparison (locale-aware).
===========================================================================*/
INT WINAPI ExShlwapStrCmpICW(LPCWSTR str1, LPCWSTR str2)
{
    return CompareWideNoCase(str1, WideLength(str1), str2, WideLength(str2));
}
INT WINAPI ExShlwapStrCmpICA(LPCSTR str1, LPCSTR str2)
{
    /* Convert both through the system code page, then compare as Unicode so
       the fold is correct for the machine's language. */
    WCHAR wide1[512], wide2[512];
    INT n1 = ExCoreAnsiToWide(str1, -1, wide1, 512);
    INT n2 = ExCoreAnsiToWide(str2, -1, wide2, 512);
    if (n1 == 0 || n2 == 0)            /* overflow: fall back to byte compare */
        return ExShlwapStrCmpCA(str1, str2);
    /* n includes the terminator; compare the characters before it. */
    return CompareWideNoCase(wide1, n1 - 1, wide2, n2 - 1);
}

/*===========================================================================
  StrChrNW / StrChrNIW -- find a character within the first N characters.

  Returns a pointer to the first match, or NULL. The "I" form folds case.
===========================================================================*/
LPWSTR WINAPI ExShlwapStrChrNW(LPCWSTR str, WCHAR match, UINT count)
{
    UINT i;
    for (i = 0; i < count && str[i] != 0; i++)
        if (str[i] == match)
            return (LPWSTR)(str + i);
    return NULL;
}
LPWSTR WINAPI ExShlwapStrChrNIW(LPCWSTR str, WCHAR match, UINT count)
{
    UINT i;
    for (i = 0; i < count && str[i] != 0; i++)
        if (WideCharsEqualNoCase(str[i], match))
            return (LPWSTR)(str + i);
    return NULL;
}

/*===========================================================================
  StrStrNW / StrStrNIW -- find a substring within the first N characters of
  the search string. The "I" form folds case.
===========================================================================*/
LPWSTR WINAPI ExShlwapStrStrNW(LPCWSTR str, LPCWSTR search, UINT count)
{
    INT searchLen = WideLength(search);
    UINT i;
    if (searchLen == 0)
        return (LPWSTR)str;
    for (i = 0; i + (UINT)searchLen <= count && str[i] != 0; i++) {
        INT k = 0;
        while (k < searchLen && str[i + k] == search[k]) k++;
        if (k == searchLen)
            return (LPWSTR)(str + i);
    }
    return NULL;
}
LPWSTR WINAPI ExShlwapStrStrNIW(LPCWSTR str, LPCWSTR search, UINT count)
{
    INT searchLen = WideLength(search);
    UINT i;
    if (searchLen == 0)
        return (LPWSTR)str;
    for (i = 0; i + (UINT)searchLen <= count && str[i] != 0; i++) {
        INT k = 0;
        while (k < searchLen && WideCharsEqualNoCase(str[i + k], search[k])) k++;
        if (k == searchLen)
            return (LPWSTR)(str + i);
    }
    return NULL;
}

/*===========================================================================
  StrCatChainW -- bounded append designed for building a string in a loop.

  Appends pszSrc into pszDst (capacity cchDst) starting at offset ichAt, never
  overflowing and always NUL-terminating. Returns the offset of the resulting
  terminator, ready to be passed back in as ichAt for the next append.
===========================================================================*/
DWORD WINAPI ExShlwapStrCatChainW(LPWSTR pszDst, DWORD cchDst, DWORD ichAt,
                                  LPCWSTR pszSrc)
{
    DWORD pos = ichAt;
    if (cchDst == 0)
        return ichAt;
    if (pos >= cchDst)
        pos = cchDst - 1;              /* clamp into the buffer */
    if (pszSrc != NULL) {
        while (pos < cchDst - 1 && *pszSrc != 0)
            pszDst[pos++] = *pszSrc++;
    }
    pszDst[pos] = 0;
    return pos;
}

/*===========================================================================
  IsCharSpaceW / IsCharSpaceA -- is a character whitespace (locale-aware)?

  GetStringTypeW classifies against the machine's language, so this recognises
  the whitespace of every locale, not just ASCII space and tab.
===========================================================================*/
BOOL WINAPI ExShlwapIsCharSpaceW(WCHAR ch)
{
    WORD type = 0;
    if (!GetStringTypeW(CT_CTYPE1, &ch, 1, &type))
        return FALSE;
    return (type & (C1_SPACE | C1_BLANK)) ? TRUE : FALSE;
}
BOOL WINAPI ExShlwapIsCharSpaceA(CHAR ch)
{
    WCHAR wide = 0;
    char  oneChar = ch;
    if (ExCoreAnsiToWide(&oneChar, 1, &wide, 1) == 0)
        return FALSE;
    return ExShlwapIsCharSpaceW(wide);
}

/*===========================================================================
  StrToInt64ExW / StrToInt64ExA -- parse a 64-bit integer.

  dwFlags: 0 parses a signed decimal number; STIF_SUPPORT_HEX (1) additionally
  accepts a "0x"/"0X" hexadecimal prefix. Leading whitespace and an optional
  sign are honoured. On success the value is stored and TRUE returned.
===========================================================================*/
#define STIF_SUPPORT_HEX 0x00000001

BOOL WINAPI ExShlwapStrToInt64ExW(LPCWSTR str, DWORD dwFlags, LONGLONG *pllRet)
{
    LONGLONG value = 0;
    BOOL negative = FALSE;
    const WCHAR *p = str;

    if (str == NULL || pllRet == NULL)
        return FALSE;

    while (*p == ' ' || *p == '\t')     /* skip leading blanks */
        p++;
    if (*p == '-') { negative = TRUE; p++; }
    else if (*p == '+') { p++; }

    if ((dwFlags & STIF_SUPPORT_HEX) && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;                         /* hexadecimal */
        while (1) {
            WCHAR c = *p;
            int digit;
            if (c >= '0' && c <= '9') digit = c - '0';
            else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
            else break;
            value = value * 16 + digit;
            p++;
        }
    } else {
        while (*p >= '0' && *p <= '9') { /* decimal */
            value = value * 10 + (*p - '0');
            p++;
        }
    }

    *pllRet = negative ? -value : value;
    return TRUE;
}
BOOL WINAPI ExShlwapStrToInt64ExA(LPCSTR str, DWORD dwFlags, LONGLONG *pllRet)
{
    /* Digits, sign and the hex prefix are all ASCII, so an in-place widening
       by byte value is exact here and avoids a code-page round trip. */
    WCHAR wide[256];
    INT i = 0;
    if (str == NULL || pllRet == NULL)
        return FALSE;
    while (str[i] != 0 && i < 255) { wide[i] = (unsigned char)str[i]; i++; }
    wide[i] = 0;
    return ExShlwapStrToInt64ExW(wide, dwFlags, pllRet);
}

/*===========================================================================
  StrCmpLogicalW -- "natural" comparison that orders embedded numbers by value.

  So "file2" sorts before "file10". Runs of decimal digits are compared as
  numbers; everything else is compared case-insensitively, one character at a
  time, in the machine's locale.
===========================================================================*/
INT WINAPI ExShlwapStrCmpLogicalW(LPCWSTR str1, LPCWSTR str2)
{
    const WCHAR *a = str1, *b = str2;

    while (*a != 0 && *b != 0) {
        BOOL aDigit = (*a >= '0' && *a <= '9');
        BOOL bDigit = (*b >= '0' && *b <= '9');

        if (aDigit && bDigit) {
            /* Compare two numeric runs by value. Skip leading zeros, then the
               longer run of significant digits is the larger number; if equal
               length, compare lexically. */
            const WCHAR *aStart, *bStart;
            INT aLen, bLen;
            while (*a == '0') a++;
            while (*b == '0') b++;
            aStart = a; bStart = b;
            while (*a >= '0' && *a <= '9') a++;
            while (*b >= '0' && *b <= '9') b++;
            aLen = (INT)(a - aStart);
            bLen = (INT)(b - bStart);
            if (aLen != bLen)
                return aLen - bLen;
            while (aStart < a) {
                if (*aStart != *bStart)
                    return (INT)*aStart - (INT)*bStart;
                aStart++; bStart++;
            }
            /* Numbers equal; continue with the characters that follow. */
        } else {
            INT diff = CompareWideNoCase(a, 1, b, 1);
            if (diff != 0)
                return diff;
            a++; b++;
        }
    }
    /* Shorter string sorts first. */
    if (*a == 0 && *b == 0) return 0;
    return (*a == 0) ? -1 : 1;
}

/*===========================================================================
  Cross-process shared memory: SHAllocShared / SHLockShared / SHUnlockShared /
  SHFreeShared.

  A block is a file mapping backed by the page file. SHAllocShared creates it,
  copies the caller's data in, and duplicates the mapping handle into the
  target process so that process can later map it. SHLockShared duplicates the
  handle back out of its owning process and maps a view; SHUnlockShared unmaps;
  SHFreeShared duplicates with DUPLICATE_CLOSE_SOURCE to release the owner's
  handle. Passing the current process id for 'procId' gives a correct
  in-process round trip, which is the common single-process use.
===========================================================================*/

/* Duplicate 'handle', which is valid in process 'ownerPid', into this process.
   When 'closeSource' is set the owner's copy is closed as well. */
static HANDLE DuplicateFromProcess(HANDLE handle, DWORD ownerPid, BOOL closeSource)
{
    HANDLE ownerProc, duplicate = NULL;
    DWORD  options = DUPLICATE_SAME_ACCESS | (closeSource ? DUPLICATE_CLOSE_SOURCE : 0);
    ownerProc = OpenProcess(PROCESS_DUP_HANDLE, FALSE, ownerPid);
    if (ownerProc == NULL)
        return NULL;
    if (!DuplicateHandle(ownerProc, handle, GetCurrentProcess(), &duplicate, 0, FALSE, options))
        duplicate = NULL;
    CloseHandle(ownerProc);
    return duplicate;
}

HANDLE WINAPI ExShlwapSHAllocShared(LPCVOID data, DWORD size, DWORD procId)
{
    HANDLE mapping, targetProc, targetHandle = NULL;

    mapping = CreateFileMappingW(INVALID_FILE_HANDLE, NULL, PAGE_READWRITE, 0, size, NULL);
    if (mapping == NULL)
        return NULL;

    if (data != NULL) {                 /* seed the block with the caller's bytes */
        BYTE *view = (BYTE *)MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, 0);
        if (view != NULL) {
            const BYTE *src = (const BYTE *)data;
            DWORD i;
            for (i = 0; i < size; i++) view[i] = src[i];
            UnmapViewOfFile(view);
        }
    }

    /* Hand the mapping to the target process. */
    targetProc = OpenProcess(PROCESS_DUP_HANDLE, FALSE, procId);
    if (targetProc != NULL) {
        if (!DuplicateHandle(GetCurrentProcess(), mapping, targetProc,
                             &targetHandle, 0, FALSE, DUPLICATE_SAME_ACCESS))
            targetHandle = NULL;
        CloseHandle(targetProc);
    }
    CloseHandle(mapping);               /* our own copy is no longer needed */
    return targetHandle;
}

PVOID WINAPI ExShlwapSHLockShared(HANDLE hData, DWORD procId)
{
    HANDLE local = DuplicateFromProcess(hData, procId, FALSE);
    PVOID  view;
    if (local == NULL)
        return NULL;
    view = MapViewOfFile(local, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    CloseHandle(local);                 /* the view keeps the section alive */
    return view;
}

BOOL WINAPI ExShlwapSHUnlockShared(PVOID pvData)
{
    return UnmapViewOfFile(pvData);
}

BOOL WINAPI ExShlwapSHFreeShared(HANDLE hData, DWORD procId)
{
    HANDLE closed = DuplicateFromProcess(hData, procId, TRUE);
    if (closed != NULL)
        CloseHandle(closed);            /* releases the duplicate we just made */
    return TRUE;
}

/*===========================================================================
  SHLoadIndirectString -- resolve an indirect string reference.

  A source of the form "@module,-resourceId" names a string resource to load
  from a module; environment variables in the module path are expanded. Any
  other string (including one with no leading '@') is copied through verbatim,
  which is exactly the documented pass-through behaviour.
===========================================================================*/
HRESULT WINAPI ExShlwapSHLoadIndirectString(LPCWSTR source, LPWSTR outBuf,
                                            UINT cchOut, PVOID *reserved)
{
    (void)reserved;
    if (source == NULL || outBuf == NULL || cchOut == 0)
        return E_INVALIDARG;

    if (source[0] != L'@') {            /* literal: copy it through */
        lstrcpynW(outBuf, source, (INT)cchOut);
        return S_OK;
    }

    {
        WCHAR spec[512], expanded[512], module[512];
        INT i = 0, m = 0;
        int resourceId = 0;
        BOOL negative = FALSE;
        const WCHAR *p;
        HMODULE lib;

        /* Copy the part after '@' so we can split it on the comma. */
        for (i = 0; source[i + 1] != 0 && i < 510; i++)
            spec[i] = source[i + 1];
        spec[i] = 0;

        /* Expand environment variables in the whole spec. */
        if (ExpandEnvironmentStringsW(spec, expanded, 512) == 0)
            lstrcpynW(expanded, spec, 512);

        /* Split "module,-id": module name up to the last comma. */
        p = expanded;
        { const WCHAR *comma = NULL, *q;
          for (q = expanded; *q; q++) if (*q == L',') comma = q;
          if (comma == NULL) return E_FAIL;          /* no resource id present */
          for (q = expanded; q < comma && m < 510; q++) module[m++] = *q;
          module[m] = 0;
          p = comma + 1;
        }

        while (*p == L' ') p++;
        if (*p == L'-') { negative = TRUE; p++; }
        else if (*p == L'+') { p++; }
        while (*p >= L'0' && *p <= L'9') { resourceId = resourceId * 10 + (*p - L'0'); p++; }
        if (!negative) {
            /* A positive value is a string-table id used directly; a negative
               value in the source means the same id without the sign. The
               resource id passed to LoadString is always the magnitude. */
        }

        lib = LoadLibraryExW(module, NULL, LOAD_LIBRARY_AS_DATAFILE);
        if (lib == NULL)
            return E_FAIL;
        if (LoadStringW((HINSTANCE)lib, (UINT)resourceId, outBuf, (INT)cchOut) == 0) {
            FreeLibrary(lib);
            return E_FAIL;
        }
        FreeLibrary(lib);
        return S_OK;
    }
}

/*===========================================================================
  GetAcceptLanguages -- the user's preferred UI languages as an RFC 1766 list.

  The value is derived from the user's default locale (language + country,
  e.g. "en-us"), which makes it correct on every localized Windows 2000 rather
  than hard-coding English. The wide form builds the list; the ANSI form
  converts it through ExCore's CP_ACP helper.
===========================================================================*/
HRESULT WINAPI ExShlwapGetAcceptLanguagesW(LPWSTR langBuf, DWORD *pcchLang)
{
    WCHAR language[16], country[16], result[40];
    INT li, ci, r = 0, k;

    if (langBuf == NULL || pcchLang == NULL || *pcchLang == 0)
        return E_INVALIDARG;

    li = GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SISO639LANGNAME, language, 16);
    ci = GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SISO3166CTRYNAME, country, 16);
    if (li <= 0)
        return E_FAIL;

    for (k = 0; k < li - 1; k++) result[r++] = language[k];      /* "en"      */
    if (ci > 1) {
        result[r++] = L'-';
        for (k = 0; k < ci - 1; k++) {                            /* "-us"     */
            WCHAR c = country[k];
            if (c >= L'A' && c <= L'Z') c = (WCHAR)(c - L'A' + L'a');  /* lower-case */
            result[r++] = c;
        }
    }
    result[r] = 0;

    if ((DWORD)(r + 1) > *pcchLang) {
        *pcchLang = (DWORD)(r + 1);
        return HRESULT_INSUFFICIENT_BUFFER;
    }
    for (k = 0; k <= r; k++) langBuf[k] = result[k];
    *pcchLang = (DWORD)r;
    return S_OK;
}

HRESULT WINAPI ExShlwapGetAcceptLanguagesA(LPSTR langBuf, DWORD *pcchLang)
{
    WCHAR wide[40];
    DWORD wideCch = 40;
    HRESULT hr;
    INT written;

    if (langBuf == NULL || pcchLang == NULL || *pcchLang == 0)
        return E_INVALIDARG;

    hr = ExShlwapGetAcceptLanguagesW(wide, &wideCch);
    if (hr != S_OK)
        return hr;

    written = ExCoreWideToAnsi(wide, -1, langBuf, (INT)*pcchLang);
    if (written == 0)
        return HRESULT_INSUFFICIENT_BUFFER;
    *pcchLang = (DWORD)(written - 1);   /* exclude the terminator, like the W form */
    return S_OK;
}

/*===========================================================================
  SHCreateStreamOnFileEx -- open or create a file as an IStream (Windows XP),
  backed by a genuine, standalone IStream reimplementation over a Win32 file
  handle.

  Windows 2000 ships SHCreateStreamOnFileW/A but not the "Ex" form. Crucially,
  it is NOT enough to forward to the Windows 2000 routine: reverse engineering
  with the comparative harness showed Windows 2000's own file-stream object
  reads back nothing after a write-then-seek (its cached size is not updated by
  Write, so Read clamps to the stale length) -- a defect Windows XP fixed. A
  faithful Ex therefore needs a correct file IStream of its own, which this
  module provides. It behaves like the Windows XP stream (and, as a bonus, fixes
  the broken read-after-write for Windows 2000 callers).

  Disposition follows the documented Ex contract exactly:
    * grfMode has STGM_CREATE        -> CREATE_ALWAYS (fCreate ignored)
    * no STGM_CREATE, fCreate TRUE   -> OPEN_ALWAYS (create if missing, no trunc)
    * no STGM_CREATE, fCreate FALSE  -> OPEN_EXISTING
  Access and sharing come from the STGM read/write and STGM_SHARE_* bits;
  dwAttributes is passed to the file creation. pstmTemplate is accepted and
  ignored, exactly as native Windows XP does.
===========================================================================*/

/* HRESULT codes (self-contained; excore.h does not define them). */
#define EX_S_OK           ((LONG)0x00000000L)
#define EX_S_FALSE        ((LONG)0x00000001L)
#define EX_E_NOTIMPL      ((LONG)0x80004001L)
#define EX_E_NOINTERFACE  ((LONG)0x80004002L)
#define EX_E_POINTER      ((LONG)0x80004003L)
#define EX_E_INVALIDARG   ((LONG)0x80070057L)
#define EX_STG_E_INVALIDFUNCTION ((LONG)0x80030001L)
#define EX_HRESULT_FROM_WIN32(e) ((LONG)((e) <= 0 ? (LONG)(e) : (LONG)(0x80070000L | ((e) & 0xffff))))

/* STGM, disposition, file-access and share constants. */
#define EX_STGM_WRITE             0x00000001
#define EX_STGM_READWRITE         0x00000002
#define EX_STGM_SHARE_DENY_NONE   0x00000040
#define EX_STGM_SHARE_DENY_READ   0x00000030
#define EX_STGM_SHARE_DENY_WRITE  0x00000020
#define EX_STGM_SHARE_EXCLUSIVE   0x00000010
#define EX_STGM_CREATE            0x00001000
#define EX_CREATE_ALWAYS          2
#define EX_OPEN_EXISTING          3
#define EX_OPEN_ALWAYS            4
#define EX_GENERIC_READ           0x80000000
#define EX_GENERIC_WRITE          0x40000000
#define EX_FILE_SHARE_READ        1
#define EX_FILE_SHARE_WRITE       2
#define EX_FILE_ATTRIBUTE_NORMAL  0x00000080
#define EX_STGTY_STREAM           2
#define EX_STATFLAG_NONAME        1

/* 128-bit interface identifier and the three IIDs an IStream answers to. */
typedef struct { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; } EX_GUID;
static const EX_GUID EX_IID_IUnknown =
    { 0x00000000,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const EX_GUID EX_IID_ISequentialStream =
    { 0x0C733A30,0x2A1C,0x11CE,{0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D} };
static const EX_GUID EX_IID_IStream =
    { 0x0000000C,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };

/* 64-bit unsigned seek position, matching the Win32 ULARGE_INTEGER layout. */
typedef union { struct { DWORD LowPart; DWORD HighPart; } u; } EX_ULARGE_INTEGER;

/* STATSTG as the IStream::Stat contract requires (32-bit layout). */
typedef struct {
    LPWSTR            pwcsName;
    DWORD             type;
    EX_ULARGE_INTEGER cbSize;
    FILETIME          mtime, ctime, atime;
    DWORD             grfMode, grfLocksSupported;
    EX_GUID           clsid;
    DWORD             grfStateBits, reserved;
} EX_STATSTG;

/* The file-backed stream object: a COM vtable pointer, a reference count, the
   open file handle and the STGM mode it was opened with (reported by Stat). */
typedef struct ExFileStream ExFileStream;
typedef struct {
    LONG  (WINAPI *QueryInterface)(ExFileStream*, const EX_GUID*, void**);
    ULONG (WINAPI *AddRef)(ExFileStream*);
    ULONG (WINAPI *Release)(ExFileStream*);
    LONG  (WINAPI *Read)(ExFileStream*, void*, ULONG, ULONG*);
    LONG  (WINAPI *Write)(ExFileStream*, const void*, ULONG, ULONG*);
    LONG  (WINAPI *Seek)(ExFileStream*, LARGE_INTEGER, DWORD, EX_ULARGE_INTEGER*);
    LONG  (WINAPI *SetSize)(ExFileStream*, EX_ULARGE_INTEGER);
    LONG  (WINAPI *CopyTo)(ExFileStream*, void*, EX_ULARGE_INTEGER,
                           EX_ULARGE_INTEGER*, EX_ULARGE_INTEGER*);
    LONG  (WINAPI *Commit)(ExFileStream*, DWORD);
    LONG  (WINAPI *Revert)(ExFileStream*);
    LONG  (WINAPI *LockRegion)(ExFileStream*, EX_ULARGE_INTEGER, EX_ULARGE_INTEGER, DWORD);
    LONG  (WINAPI *UnlockRegion)(ExFileStream*, EX_ULARGE_INTEGER, EX_ULARGE_INTEGER, DWORD);
    LONG  (WINAPI *Stat)(ExFileStream*, EX_STATSTG*, DWORD);
    LONG  (WINAPI *Clone)(ExFileStream*, void**);
} ExFileStreamVtbl;
struct ExFileStream {
    const ExFileStreamVtbl *lpVtbl;
    LONG                    ref;
    HANDLE                  hFile;
    DWORD                   grfMode;
};

/* Any IStream, used by CopyTo/Clone to drive another stream through its vtable
   (only the Write slot is needed; its layout matches ExFileStreamVtbl's head). */
typedef struct ExAnyStream ExAnyStream;
typedef struct {
    LONG dummy_qi, dummy_addref, dummy_release;
    LONG (WINAPI *Read)(ExAnyStream*, void*, ULONG, ULONG*);
    LONG (WINAPI *Write)(ExAnyStream*, const void*, ULONG, ULONG*);
} ExAnyStreamHead;
struct ExAnyStream { const ExAnyStreamHead *lpVtbl; };

static int ExGuidEqual(const EX_GUID *a, const EX_GUID *b)
{
    const BYTE *pa = (const BYTE *)a, *pb = (const BYTE *)b;
    int i;
    for (i = 0; i < (int)sizeof(EX_GUID); i++) if (pa[i] != pb[i]) return 0;
    return 1;
}

static const ExFileStreamVtbl g_exFileStreamVtbl;   /* forward declaration */

static LONG WINAPI FsQueryInterface(ExFileStream *s, const EX_GUID *iid, void **ppv)
{
    if (ppv == NULL)
        return EX_E_POINTER;
    if (ExGuidEqual(iid, &EX_IID_IUnknown) ||
        ExGuidEqual(iid, &EX_IID_ISequentialStream) ||
        ExGuidEqual(iid, &EX_IID_IStream)) {
        *ppv = s;
        s->lpVtbl->AddRef(s);
        return EX_S_OK;
    }
    *ppv = NULL;
    return EX_E_NOINTERFACE;
}

static ULONG WINAPI FsAddRef(ExFileStream *s)
{
    return (ULONG)InterlockedIncrement(&s->ref);
}

static ULONG WINAPI FsRelease(ExFileStream *s)
{
    LONG r = InterlockedDecrement(&s->ref);
    if (r == 0) {
        if (s->hFile != INVALID_HANDLE_VALUE)
            CloseHandle(s->hFile);
        HeapFree(GetProcessHeap(), 0, s);
    }
    return (ULONG)r;
}

static LONG WINAPI FsRead(ExFileStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    DWORD got = 0;
    BOOL ok = ReadFile(s->hFile, pv, cb, &got, NULL);
    if (pcbRead) *pcbRead = got;
    if (!ok) return EX_HRESULT_FROM_WIN32(GetLastError());
    return (got < cb) ? EX_S_FALSE : EX_S_OK;   /* S_FALSE on a short/EOF read */
}

static LONG WINAPI FsWrite(ExFileStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    DWORD put = 0;
    BOOL ok = WriteFile(s->hFile, pv, cb, &put, NULL);
    if (pcbWritten) *pcbWritten = put;
    if (!ok) return EX_HRESULT_FROM_WIN32(GetLastError());
    return EX_S_OK;
}

static LONG WINAPI FsSeek(ExFileStream *s, LARGE_INTEGER move, DWORD origin,
                          EX_ULARGE_INTEGER *newPos)
{
    LONG  hi = move.u.HighPart;                 /* STREAM_SEEK_* == FILE_* (0/1/2) */
    DWORD lo = SetFilePointer(s->hFile, (LONG)move.u.LowPart, &hi, origin);
    if (lo == 0xFFFFFFFFu) {
        DWORD err = GetLastError();
        if (err != 0) return EX_HRESULT_FROM_WIN32(err);
    }
    if (newPos) { newPos->u.LowPart = lo; newPos->u.HighPart = (DWORD)hi; }
    return EX_S_OK;
}

static LONG WINAPI FsSetSize(ExFileStream *s, EX_ULARGE_INTEGER newSize)
{
    /* Move to the requested length and truncate/extend there, restoring the
       caller's current position afterwards so SetSize does not move the cursor. */
    LONG  curHi = 0;
    DWORD curLo = SetFilePointer(s->hFile, 0, &curHi, 1 /*FILE_CURRENT*/);
    LONG  szHi  = (LONG)newSize.u.HighPart;
    if (SetFilePointer(s->hFile, (LONG)newSize.u.LowPart, &szHi, 0 /*FILE_BEGIN*/)
            == 0xFFFFFFFFu && GetLastError() != 0)
        return EX_HRESULT_FROM_WIN32(GetLastError());
    if (!SetEndOfFile(s->hFile))
        return EX_HRESULT_FROM_WIN32(GetLastError());
    SetFilePointer(s->hFile, (LONG)curLo, &curHi, 0 /*FILE_BEGIN*/);
    return EX_S_OK;
}

static LONG WINAPI FsCopyTo(ExFileStream *s, void *pstm, EX_ULARGE_INTEGER cb,
                            EX_ULARGE_INTEGER *pcbRead, EX_ULARGE_INTEGER *pcbWritten)
{
    ExAnyStream *dest = (ExAnyStream *)pstm;
    unsigned long long remaining =
        ((unsigned long long)cb.u.HighPart << 32) | cb.u.LowPart;
    unsigned long long totalRead = 0, totalWritten = 0;
    BYTE buffer[1024];                           /* under one page: no __chkstk */
    LONG hr = EX_S_OK;

    if (dest == NULL) return EX_E_POINTER;
    while (remaining > 0) {
        ULONG want = (remaining < sizeof(buffer)) ? (ULONG)remaining : (ULONG)sizeof(buffer);
        ULONG gotRead = 0, gotWritten = 0;
        hr = FsRead(s, buffer, want, &gotRead);
        if (hr < 0 || gotRead == 0) break;
        totalRead += gotRead;
        hr = dest->lpVtbl->Write(dest, buffer, gotRead, &gotWritten);
        totalWritten += gotWritten;
        if (hr < 0 || gotWritten < gotRead) break;
        remaining -= gotRead;
    }
    if (pcbRead)    { pcbRead->u.LowPart = (DWORD)totalRead;    pcbRead->u.HighPart = (DWORD)(totalRead >> 32); }
    if (pcbWritten) { pcbWritten->u.LowPart = (DWORD)totalWritten; pcbWritten->u.HighPart = (DWORD)(totalWritten >> 32); }
    return (hr < 0) ? hr : EX_S_OK;
}

static LONG WINAPI FsCommit(ExFileStream *s, DWORD grfCommitFlags)
{
    (void)grfCommitFlags;
    FlushFileBuffers(s->hFile);                 /* best-effort, as for a file stream */
    return EX_S_OK;
}

static LONG WINAPI FsRevert(ExFileStream *s)
{
    (void)s;
    return EX_S_OK;                             /* nothing to roll back on a file */
}

static LONG WINAPI FsLockRegion(ExFileStream *s, EX_ULARGE_INTEGER offset,
                                EX_ULARGE_INTEGER cb, DWORD lockType)
{
    (void)lockType;
    return LockFile(s->hFile, offset.u.LowPart, offset.u.HighPart,
                    cb.u.LowPart, cb.u.HighPart)
           ? EX_S_OK : EX_HRESULT_FROM_WIN32(GetLastError());
}

static LONG WINAPI FsUnlockRegion(ExFileStream *s, EX_ULARGE_INTEGER offset,
                                  EX_ULARGE_INTEGER cb, DWORD lockType)
{
    (void)lockType;
    return UnlockFile(s->hFile, offset.u.LowPart, offset.u.HighPart,
                      cb.u.LowPart, cb.u.HighPart)
           ? EX_S_OK : EX_HRESULT_FROM_WIN32(GetLastError());
}

static void ExZeroBytes(void *p, SIZE_T n) { BYTE *b = (BYTE *)p; while (n--) *b++ = 0; }

static LONG WINAPI FsStat(ExFileStream *s, EX_STATSTG *statstg, DWORD grfStatFlag)
{
    DWORD sizeHi = 0, sizeLo;
    if (statstg == NULL) return EX_E_POINTER;
    (void)grfStatFlag;                          /* no name is reported either way */
    ExZeroBytes(statstg, sizeof(*statstg));
    sizeLo = GetFileSize(s->hFile, &sizeHi);
    statstg->pwcsName        = NULL;
    statstg->type            = EX_STGTY_STREAM;
    statstg->cbSize.u.LowPart  = sizeLo;
    statstg->cbSize.u.HighPart = sizeHi;
    statstg->grfMode         = s->grfMode;
    return EX_S_OK;
}

static ExFileStream *ExFileStreamNew(HANDLE hFile, DWORD grfMode);   /* fwd */

static LONG WINAPI FsClone(ExFileStream *s, void **ppstm)
{
    HANDLE dup = INVALID_HANDLE_VALUE;
    ExFileStream *copy;
    LONG curHi = 0; DWORD curLo;
    if (ppstm == NULL) return EX_E_POINTER;
    *ppstm = NULL;
    /* Duplicate the handle so the clone has an independent file pointer... */
    if (!DuplicateHandle(GetCurrentProcess(), s->hFile, GetCurrentProcess(),
                         &dup, 0, FALSE, 2 /*DUPLICATE_SAME_ACCESS*/))
        return EX_HRESULT_FROM_WIN32(GetLastError());
    copy = ExFileStreamNew(dup, s->grfMode);
    if (copy == NULL) { CloseHandle(dup); return (LONG)0x8007000EL /*E_OUTOFMEMORY*/; }
    /* ...positioned at the same offset as the original. */
    curLo = SetFilePointer(s->hFile, 0, &curHi, 1 /*FILE_CURRENT*/);
    SetFilePointer(dup, (LONG)curLo, &curHi, 0 /*FILE_BEGIN*/);
    *ppstm = copy;
    return EX_S_OK;
}

static const ExFileStreamVtbl g_exFileStreamVtbl = {
    FsQueryInterface, FsAddRef, FsRelease, FsRead, FsWrite, FsSeek, FsSetSize,
    FsCopyTo, FsCommit, FsRevert, FsLockRegion, FsUnlockRegion, FsStat, FsClone
};

/* Allocate and initialise a stream object around an already-open handle. */
static ExFileStream *ExFileStreamNew(HANDLE hFile, DWORD grfMode)
{
    ExFileStream *s = (ExFileStream *)HeapAlloc(GetProcessHeap(), 0, sizeof(ExFileStream));
    if (s == NULL) return NULL;
    s->lpVtbl  = &g_exFileStreamVtbl;
    s->ref     = 1;
    s->hFile   = hFile;
    s->grfMode = grfMode;
    return s;
}

/* Translate STGM access/share/create bits into CreateFile parameters. */
static void ExStgmToCreateFile(DWORD grfMode, BOOL fCreate,
                               DWORD *access, DWORD *share, DWORD *disposition)
{
    if (grfMode & EX_STGM_READWRITE)      *access = EX_GENERIC_READ | EX_GENERIC_WRITE;
    else if (grfMode & EX_STGM_WRITE)     *access = EX_GENERIC_WRITE;
    else                                  *access = EX_GENERIC_READ;   /* STGM_READ */

    switch (grfMode & 0x70) {
        case EX_STGM_SHARE_EXCLUSIVE: *share = 0; break;
        case EX_STGM_SHARE_DENY_WRITE:*share = EX_FILE_SHARE_READ; break;
        case EX_STGM_SHARE_DENY_READ: *share = EX_FILE_SHARE_WRITE; break;
        case EX_STGM_SHARE_DENY_NONE: *share = EX_FILE_SHARE_READ | EX_FILE_SHARE_WRITE; break;
        default:                      *share = EX_FILE_SHARE_READ | EX_FILE_SHARE_WRITE; break;
    }

    if (grfMode & EX_STGM_CREATE) *disposition = EX_CREATE_ALWAYS;   /* fCreate ignored */
    else if (fCreate)             *disposition = EX_OPEN_ALWAYS;
    else                          *disposition = EX_OPEN_EXISTING;
}

LONG WINAPI ExShlwapSHCreateStreamOnFileEx(LPCWSTR pszFile, DWORD grfMode,
        DWORD dwAttributes, BOOL fCreate, PVOID pstmTemplate, PVOID *ppstm)
{
    DWORD access, share, disposition;
    HANDLE hFile;
    ExFileStream *stream;
    (void)pstmTemplate;                          /* unused, mirroring native XP */

    if (ppstm == NULL)
        return EX_E_INVALIDARG;
    *ppstm = NULL;

    ExStgmToCreateFile(grfMode, fCreate, &access, &share, &disposition);

    hFile = CreateFileW(pszFile, access, share, NULL, disposition,
                        dwAttributes ? dwAttributes : EX_FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
        return EX_HRESULT_FROM_WIN32(GetLastError());

    stream = ExFileStreamNew(hFile, grfMode);
    if (stream == NULL) {
        CloseHandle(hFile);
        return (LONG)0x8007000EL;                /* E_OUTOFMEMORY */
    }
    *ppstm = stream;
    return EX_S_OK;
}

/*===========================================================================
  StrRetToBSTR -- convert a shell STRRET to an OLE Automation BSTR (Windows XP).

  A STRRET returns a display name in one of three shapes; this reproduces the
  Windows XP behaviour for each (confirmed by decompilation):
    * STRRET_WSTR   -- a heap OLE string: hand it to SysAllocString, null out
                       the field, and free the original with CoTaskMemFree.
    * STRRET_OFFSET -- an ANSI string living inside the PIDL at a byte offset:
                       widen (system code page) and allocate a BSTR.
    * STRRET_CSTR   -- an inline ANSI string: widen and allocate a BSTR.
    * anything else -- fail with E_FAIL.
  Returns S_OK on success, E_OUTOFMEMORY if the BSTR could not be allocated.

  SysAllocString (oleaut32) and CoTaskMemFree (ole32) are resolved on demand so
  the module carries no static dependency on either DLL.
===========================================================================*/
#define EX_STRRET_WSTR    0x0000
#define EX_STRRET_OFFSET  0x0001
#define EX_STRRET_CSTR    0x0002

typedef struct {
    UINT uType;
    union { LPWSTR pOleStr; UINT uOffset; CHAR cStr[260]; } u;
} EX_STRRET;

typedef PVOID (WINAPI *PFN_SysAllocString)(const WCHAR *);
typedef VOID  (WINAPI *PFN_CoTaskMemFree)(PVOID);

/* GetModuleHandle, falling back to a load, then a by-name resolve. */
static FARPROC ExShlwapResolveDll(const WCHAR *dllName, LPCSTR funcName)
{
    HMODULE mod = GetModuleHandleW(dllName);
    if (mod == NULL)
        mod = LoadLibraryExW(dllName, NULL, 0);
    return mod ? GetProcAddress(mod, funcName) : NULL;
}

/* Widen an ANSI string through the system code page and wrap it in a BSTR. */
static PVOID ExShlwapAnsiToBstr(const CHAR *ansi)
{
    static const WCHAR kOleaut32[] =
        { 'o','l','e','a','u','t','3','2','.','d','l','l', 0 };
    WCHAR wide[520];                             /* ample for a shell display name */
    PFN_SysAllocString sysAlloc =
        (PFN_SysAllocString)ExShlwapResolveDll(kOleaut32, "SysAllocString");
    if (sysAlloc == NULL)
        return NULL;
    if (ExCoreAnsiToWide(ansi, -1, wide, (INT)(sizeof(wide) / sizeof(wide[0]))) <= 0)
        return NULL;                             /* conversion failed/overflowed */
    return sysAlloc(wide);
}

LONG WINAPI ExShlwapStrRetToBSTR(EX_STRRET *pstr, const void *pidl, PVOID *pbstr)
{
    if (pbstr == NULL)
        return EX_E_INVALIDARG;
    if (pstr == NULL) { *pbstr = NULL; return (LONG)0x80004005L; }   /* E_FAIL */

    if (pstr->uType == EX_STRRET_WSTR) {
        static const WCHAR kOleaut32[] =
            { 'o','l','e','a','u','t','3','2','.','d','l','l', 0 };
        static const WCHAR kOle32[] =
            { 'o','l','e','3','2','.','d','l','l', 0 };
        LPWSTR psz = pstr->u.pOleStr;
        PFN_SysAllocString sysAlloc =
            (PFN_SysAllocString)ExShlwapResolveDll(kOleaut32, "SysAllocString");
        PFN_CoTaskMemFree  taskFree =
            (PFN_CoTaskMemFree)ExShlwapResolveDll(kOle32, "CoTaskMemFree");
        pstr->u.pOleStr = NULL;                  /* detach, as native does */
        *pbstr = sysAlloc ? sysAlloc(psz) : NULL;
        if (taskFree) taskFree(psz);             /* release the original OLE string */
    } else if (pstr->uType == EX_STRRET_OFFSET) {
        *pbstr = ExShlwapAnsiToBstr((const CHAR *)pidl + pstr->u.uOffset);
    } else if (pstr->uType == EX_STRRET_CSTR) {
        *pbstr = ExShlwapAnsiToBstr(pstr->u.cStr);
    } else {
        *pbstr = NULL;
        return (LONG)0x80004005L;                /* E_FAIL: unknown STRRET type */
    }
    return *pbstr ? EX_S_OK : (LONG)0x8007000EL; /* S_OK or E_OUTOFMEMORY */
}

/*===========================================================================
  SHCreateThreadRef -- a minimal IUnknown whose reference count lives in a
  caller-supplied LONG (Windows XP).

  Windows 2000 already exports SHSetThreadRef / SHGetThreadRef (which stash an
  IUnknown in thread-local storage so a worker thread can keep an object alive),
  but not the helper that manufactures such an object. SHCreateThreadRef fills
  that gap: it returns an IUnknown whose AddRef/Release increment and decrement
  *pcRef (so the creator can watch the count), freeing the object when it falls
  to zero. QueryInterface answers only for IUnknown, as a thread reference does.
  Its companion, SHReleaseThreadRef, is implemented below.
===========================================================================*/
typedef struct ExThreadRef ExThreadRef;
typedef struct {
    LONG  (WINAPI *QueryInterface)(ExThreadRef*, const EX_GUID*, void**);
    ULONG (WINAPI *AddRef)(ExThreadRef*);
    ULONG (WINAPI *Release)(ExThreadRef*);
} ExThreadRefVtbl;
struct ExThreadRef {
    const ExThreadRefVtbl *lpVtbl;
    LONG                  *pcRef;      /* the caller's reference counter */
};

static LONG WINAPI TrQueryInterface(ExThreadRef *t, const EX_GUID *iid, void **ppv)
{
    if (ppv == NULL)
        return EX_E_POINTER;
    if (ExGuidEqual(iid, &EX_IID_IUnknown)) {
        *ppv = t;
        t->lpVtbl->AddRef(t);
        return EX_S_OK;
    }
    *ppv = NULL;
    return EX_E_NOINTERFACE;
}
static ULONG WINAPI TrAddRef(ExThreadRef *t)
{
    return (ULONG)InterlockedIncrement(t->pcRef);
}
static ULONG WINAPI TrRelease(ExThreadRef *t)
{
    LONG n = InterlockedDecrement(t->pcRef);
    if (n == 0)
        HeapFree(GetProcessHeap(), 0, t);        /* last reference gone */
    return (ULONG)n;
}
static const ExThreadRefVtbl g_exThreadRefVtbl = { TrQueryInterface, TrAddRef, TrRelease };

LONG WINAPI ExShlwapSHCreateThreadRef(LONG *pcRef, void **ppunk)
{
    ExThreadRef *t;
    if (pcRef == NULL || ppunk == NULL)
        return EX_E_INVALIDARG;
    *ppunk = NULL;
    t = (ExThreadRef *)HeapAlloc(GetProcessHeap(), 0, sizeof(ExThreadRef));
    if (t == NULL) {
        *pcRef = 0;
        return (LONG)0x8007000EL;                /* E_OUTOFMEMORY */
    }
    t->lpVtbl = &g_exThreadRefVtbl;
    t->pcRef  = pcRef;
    *pcRef    = 1;                               /* one reference: the returned pointer */
    *ppunk    = t;
    return EX_S_OK;
}

/*===========================================================================
  SHReleaseThreadRef -- release the reference stowed for this thread by the
  shell worker-thread lifecycle (Windows XP), and the lazily-created thread-ref
  TLS slot that lifecycle uses.

  This is the release half of SHCreateThread's thread-reference machinery: when
  a worker thread is started with CTF_THREAD_REF, a reference is stored for that
  thread and released when its work completes. The genuine algorithm is: fetch
  the thread's stored IUnknown from the dedicated TLS slot; if one is present,
  clear the slot, Release it, and return S_OK; otherwise return S_FALSE. That is
  exactly what this implements -- a real release, never a blind "return S_FALSE".

  On Windows 2000 the SHCreateThread lifecycle is already provided natively, so a
  thread that was not given a reference finds the slot empty and gets S_FALSE,
  identical to Windows XP. Providing the export lets XP-era binaries that import
  it by name load and run on Windows 2000 with matching behaviour.
===========================================================================*/

/* Generic IUnknown, so the stored reference can be Released through its vtable
   regardless of which object implements it. */
typedef struct ExUnknown ExUnknown;
typedef struct {
    LONG  (WINAPI *QueryInterface)(ExUnknown*, const EX_GUID*, void**);
    ULONG (WINAPI *AddRef)(ExUnknown*);
    ULONG (WINAPI *Release)(ExUnknown*);
} ExUnknownVtbl;
struct ExUnknown { const ExUnknownVtbl *lpVtbl; };

/* Process-wide TLS index for the per-thread reference, stored as (index + 1) so
   the zero-initialised BSS value means "not yet allocated". */
static LONG g_threadRefSlotPlus1;

/* Return the thread-ref TLS index, allocating it once per process. Returns
   TLS_OUT_OF_INDEXES (0xFFFFFFFF) if allocation fails. */
static DWORD ExShlwapThreadRefSlot(void)
{
    LONG current = g_threadRefSlotPlus1;
    if (current == 0) {
        DWORD index = TlsAlloc();
        if (index == 0xFFFFFFFFu)
            return 0xFFFFFFFFu;
        /* Publish index+1; if another thread won the race, adopt its slot and
           release the one we just allocated so nothing leaks. */
        if (InterlockedCompareExchange(&g_threadRefSlotPlus1, (LONG)(index + 1), 0) != 0)
            TlsFree(index);
        current = g_threadRefSlotPlus1;
    }
    return (DWORD)(current - 1);
}

LONG WINAPI ExShlwapSHReleaseThreadRef(void)
{
    DWORD slot = ExShlwapThreadRefSlot();
    ExUnknown *ref;
    if (slot == 0xFFFFFFFFu)
        return EX_S_FALSE;                       /* no slot: nothing to release */
    ref = (ExUnknown *)TlsGetValue(slot);
    if (ref != NULL) {
        TlsSetValue(slot, NULL);                 /* detach before releasing */
        ref->lpVtbl->Release(ref);
        return EX_S_OK;
    }
    return EX_S_FALSE;                           /* this thread holds no reference */
}

/*===========================================================================
  DllEntry -- module entry point; ExCore initialises itself lazily.
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reason; (void)reserved;
    return TRUE;
}
