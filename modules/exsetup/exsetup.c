/*===========================================================================
  exsetup.c -- ExSetup.dll, the setupapi.dll extension module of ExWrapper.

  First batch: the self-contained string-table container and the small memory
  and path helpers that setupapi exposes (the "pSetup*" entry points) and that
  Windows 2000's setupapi lacks. These are general-purpose utilities with no
  device-installation dependency, so each is a complete implementation.

  A string table interns wide strings: adding a string returns a stable integer
  id, adding the same string again returns the same id, and the id maps back to
  the stored string. Each string may carry a block of caller-defined extra data.
  Comparisons are case-insensitive by default (case-sensitive on request), using
  the OS's own locale-aware comparison so the table behaves correctly in every
  system language.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Heap, time and locale primitives (all present on Windows 2000).
---------------------------------------------------------------------------*/
__declspec(dllimport) PVOID WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID hHeap, DWORD dwFlags, SIZE_T dwBytes);
__declspec(dllimport) PVOID WINAPI HeapReAlloc(PVOID hHeap, DWORD dwFlags, PVOID lpMem, SIZE_T dwBytes);
__declspec(dllimport) BOOL  WINAPI HeapFree(PVOID hHeap, DWORD dwFlags, PVOID lpMem);
__declspec(dllimport) VOID  WINAPI GetSystemTime(LPSYSTEMTIME lpSystemTime);
__declspec(dllimport) INT   WINAPI CompareStringW(DWORD Locale, DWORD dwCmpFlags,
                               LPCWSTR s1, INT c1, LPCWSTR s2, INT c2);
__declspec(dllimport) INT   WINAPI LCMapStringW(DWORD Locale, DWORD dwMapFlags,
                               LPCWSTR src, INT cchSrc, LPWSTR dest, INT cchDest);
__declspec(dllimport) INT   WINAPI MultiByteToWideChar(UINT CodePage, DWORD dwFlags,
                               LPCSTR lpMultiByteStr, INT cbMultiByte,
                               LPWSTR lpWideCharStr, INT cchWideChar);
__declspec(dllimport) INT   WINAPI WideCharToMultiByte(UINT CodePage, DWORD dwFlags,
                               LPCWSTR lpWideCharStr, INT cchWideChar,
                               LPSTR lpMultiByteStr, INT cbMultiByte,
                               LPCSTR lpDefaultChar, PBOOL lpUsedDefaultChar);

#define HEAP_ZERO_MEMORY        0x00000008
#define LOCALE_USER_DEFAULT     0x0400
#define NORM_IGNORECASE         0x00000001
#define CSTR_EQUAL              2
#define LCMAP_LOWERCASE         0x00000100
#define STRTAB_CASE_SENSITIVE   0x00000001

/*===========================================================================
  Simple heap wrappers (pSetupMalloc / pSetupFree / pSetupRealloc).
===========================================================================*/
PVOID WINAPI ExSetuppSetupMalloc(DWORD size)
{ return HeapAlloc(GetProcessHeap(), 0, size); }

VOID WINAPI ExSetuppSetupFree(PVOID block)
{ if (block != NULL) HeapFree(GetProcessHeap(), 0, block); }

PVOID WINAPI ExSetuppSetupRealloc(PVOID block, DWORD size)
{
    if (block == NULL) return HeapAlloc(GetProcessHeap(), 0, size);
    return HeapReAlloc(GetProcessHeap(), 0, block, size);
}

/*===========================================================================
  String / path helpers.
===========================================================================*/

/* Length of a wide string, excluding the terminator. */
static INT WideLength(LPCWSTR s) { INT n = 0; while (s[n]) n++; return n; }

/* Allocate a heap copy of a wide string. */
PWSTR WINAPI ExSetuppSetupDuplicateString(LPCWSTR source)
{
    INT length, i;
    PWSTR copy;
    if (source == NULL) return NULL;
    length = WideLength(source);
    copy = (PWSTR)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)(length + 1) * sizeof(WCHAR));
    if (copy != NULL)
        for (i = 0; i <= length; i++) copy[i] = source[i];
    return copy;
}

/*
 * Append 'path' to 'target' (capacity cchTarget characters) inserting exactly
 * one backslash between them. On success returns TRUE; *requiredSize, if
 * provided, receives the character count needed for the full result.
 */
BOOL WINAPI ExSetuppSetupConcatenatePaths(PWSTR target, LPCWSTR path,
                                          DWORD cchTarget, LPDWORD requiredSize)
{
    INT targetLen, pathLen;
    BOOL needSeparator;
    DWORD total;

    if (target == NULL || path == NULL)
        return FALSE;

    targetLen = WideLength(target);
    pathLen   = WideLength(path);

    /* One separator unless the target already ends in a slash or the path
       begins with one. */
    needSeparator = TRUE;
    if (targetLen > 0 && (target[targetLen - 1] == '\\' || target[targetLen - 1] == '/'))
        needSeparator = FALSE;
    if (path[0] == '\\' || path[0] == '/')
        needSeparator = FALSE;

    total = (DWORD)targetLen + (needSeparator ? 1 : 0) + (DWORD)pathLen + 1;
    if (requiredSize != NULL)
        *requiredSize = total;

    if (total > cchTarget)
        return FALSE;                   /* would not fit */

    if (needSeparator)
        target[targetLen++] = '\\';
    { INT i; for (i = 0; i <= pathLen; i++) target[targetLen + i] = path[i]; }
    return TRUE;
}

/* GetSystemTime, exposed under setupapi's internal name. */
VOID WINAPI ExSetuppSetupGetRealSystemTime(LPSYSTEMTIME systemTime)
{ if (systemTime != NULL) GetSystemTime(systemTime); }

/*
 * Return a pointer to the file-title (last component) within a path. The
 * result points inside the caller's buffer; nothing is copied. A path with no
 * separator yields the whole string; a path ending in a separator yields the
 * empty terminator.
 */
PWSTR WINAPI ExSetuppSetupGetFileTitle(LPCWSTR path)
{
    LPCWSTR title = path;
    LPCWSTR p;
    if (path == NULL) return NULL;
    for (p = path; *p; p++)
        if (*p == '\\' || *p == '/' || *p == ':')
            title = p + 1;
    return (PWSTR)title;
}

/*
 * Convert an ANSI (code page) string to a freshly allocated wide string.
 * Returns NULL on failure; the caller frees the result with pSetupFree.
 */
PWSTR WINAPI ExSetuppSetupMultiByteToUnicode(LPCSTR source, UINT codePage)
{
    INT required, converted;
    PWSTR result;
    if (source == NULL) return NULL;
    required = MultiByteToWideChar(codePage, 0, source, -1, NULL, 0);
    if (required <= 0) return NULL;
    result = (PWSTR)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)required * sizeof(WCHAR));
    if (result == NULL) return NULL;
    converted = MultiByteToWideChar(codePage, 0, source, -1, result, required);
    if (converted <= 0) { HeapFree(GetProcessHeap(), 0, result); return NULL; }
    return result;
}

/*
 * Convert a wide string to a freshly allocated ANSI (code page) string.
 * Returns NULL on failure; the caller frees the result with pSetupFree.
 */
PSTR WINAPI ExSetuppSetupUnicodeToMultiByte(LPCWSTR source, UINT codePage)
{
    INT required, converted;
    PSTR result;
    if (source == NULL) return NULL;
    required = WideCharToMultiByte(codePage, 0, source, -1, NULL, 0, NULL, NULL);
    if (required <= 0) return NULL;
    result = (PSTR)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)required);
    if (result == NULL) return NULL;
    converted = WideCharToMultiByte(codePage, 0, source, -1, result, required, NULL, NULL);
    if (converted <= 0) { HeapFree(GetProcessHeap(), 0, result); return NULL; }
    return result;
}

/*
 * Free an array of heap-allocated wide strings and then the array block itself.
 * Null entries are skipped; a null array is a no-op.
 */
VOID WINAPI ExSetuppSetupFreeStringArray(PWSTR *array, DWORD count)
{
    DWORD i;
    if (array == NULL) return;
    for (i = 0; i < count; i++)
        if (array[i] != NULL)
            HeapFree(GetProcessHeap(), 0, array[i]);
    HeapFree(GetProcessHeap(), 0, array);
}

/*===========================================================================
  String table.
===========================================================================*/
typedef struct {
    PWSTR string;           /* interned wide string           */
    BYTE *extra;            /* optional extra data (or NULL)  */
    DWORD extraSize;
} StringEntry;

typedef struct {
    StringEntry *entries;
    INT          count;
    INT          capacity;
    DWORD        defaultExtraSize;
} StringTable;

/*
 * Case-fold a wide string to lower case in place. A case-insensitive string
 * table stores the folded form (matching native setupapi, whose default
 * case-insensitive AddString lower-cases the stored string), so that the id a
 * caller gets back maps to the folded text. Folding is locale-aware via
 * LCMapStringW, keeping the table correct in every system language.
 */
static void LowercaseInPlace(PWSTR s)
{
    WCHAR temp[512];
    INT len = 0, i;
    while (s[len]) len++;
    if (len == 0 || len >= 512) {
        /* Fallback for the rare over-long key: fold ASCII letters directly. */
        for (i = 0; s[i]; i++)
            if (s[i] >= L'A' && s[i] <= L'Z') s[i] = (WCHAR)(s[i] + 32);
        return;
    }
    if (LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_LOWERCASE, s, len, temp, 512) > 0) {
        for (i = 0; i < len; i++) s[i] = temp[i];
    } else {
        for (i = 0; i < len; i++)
            if (s[i] >= L'A' && s[i] <= L'Z') s[i] = (WCHAR)(s[i] + 32);
    }
}

static BOOL WideEqual(LPCWSTR a, LPCWSTR b, BOOL caseSensitive)
{
    if (caseSensitive) {
        INT i = 0;
        while (a[i] && a[i] == b[i]) i++;
        return (a[i] == 0 && b[i] == 0);
    }
    return CompareStringW(LOCALE_USER_DEFAULT, NORM_IGNORECASE, a, -1, b, -1) == CSTR_EQUAL;
}

static INT TableFind(StringTable *t, LPCWSTR string, BOOL caseSensitive)
{
    INT i;
    for (i = 0; i < t->count; i++)
        if (WideEqual(t->entries[i].string, string, caseSensitive))
            return i + 1;               /* ids are 1-based */
    return -1;
}

PVOID WINAPI ExSetuppSetupStringTableInitializeEx(DWORD extraDataSize, DWORD reserved)
{
    StringTable *t;
    (void)reserved;
    t = (StringTable *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(StringTable));
    if (t != NULL)
        t->defaultExtraSize = extraDataSize;
    return t;
}
PVOID WINAPI ExSetuppSetupStringTableInitialize(void)
{ return ExSetuppSetupStringTableInitializeEx(0, 0); }

VOID WINAPI ExSetuppSetupStringTableDestroy(PVOID table)
{
    StringTable *t = (StringTable *)table;
    INT i;
    if (t == NULL) return;
    for (i = 0; i < t->count; i++) {
        if (t->entries[i].string) HeapFree(GetProcessHeap(), 0, t->entries[i].string);
        if (t->entries[i].extra)  HeapFree(GetProcessHeap(), 0, t->entries[i].extra);
    }
    if (t->entries) HeapFree(GetProcessHeap(), 0, t->entries);
    HeapFree(GetProcessHeap(), 0, t);
}

static INT TableAdd(StringTable *t, LPCWSTR string, DWORD flags,
                    const void *extra, DWORD extraSize)
{
    BOOL caseSensitive = (flags & STRTAB_CASE_SENSITIVE) ? TRUE : FALSE;
    INT existing = TableFind(t, string, caseSensitive);
    StringEntry *e;

    if (existing != -1)
        return existing;                /* intern: same string -> same id */

    if (t->count == t->capacity) {       /* grow */
        INT newCap = t->capacity ? t->capacity * 2 : 16;
        StringEntry *grown = (StringEntry *)(t->entries
            ? HeapReAlloc(GetProcessHeap(), 0, t->entries, (SIZE_T)newCap * sizeof(StringEntry))
            : HeapAlloc(GetProcessHeap(), 0, (SIZE_T)newCap * sizeof(StringEntry)));
        if (grown == NULL) return -1;
        t->entries = grown;
        t->capacity = newCap;
    }

    e = &t->entries[t->count];
    e->string = ExSetuppSetupDuplicateString(string);
    if (e->string == NULL) return -1;
    if (!caseSensitive)
        LowercaseInPlace(e->string);    /* store folded, like native setupapi */
    e->extra = NULL; e->extraSize = 0;
    if (extra != NULL && extraSize > 0) {
        e->extra = (BYTE *)HeapAlloc(GetProcessHeap(), 0, extraSize);
        if (e->extra != NULL) {
            DWORD k; for (k = 0; k < extraSize; k++) e->extra[k] = ((const BYTE *)extra)[k];
            e->extraSize = extraSize;
        }
    }
    t->count++;
    return t->count;                     /* new 1-based id */
}

INT WINAPI ExSetuppSetupStringTableAddString(PVOID table, LPWSTR string, DWORD flags)
{
    if (table == NULL || string == NULL) return -1;
    return TableAdd((StringTable *)table, string, flags, NULL, 0);
}
INT WINAPI ExSetuppSetupStringTableAddStringEx(PVOID table, LPWSTR string, DWORD flags,
                                               PVOID extra, DWORD extraSize)
{
    if (table == NULL || string == NULL) return -1;
    return TableAdd((StringTable *)table, string, flags, extra, extraSize);
}

INT WINAPI ExSetuppSetupStringTableLookUpString(PVOID table, LPWSTR string, DWORD flags)
{
    if (table == NULL || string == NULL) return -1;
    return TableFind((StringTable *)table, string,
                     (flags & STRTAB_CASE_SENSITIVE) ? TRUE : FALSE);
}
INT WINAPI ExSetuppSetupStringTableLookUpStringEx(PVOID table, LPWSTR string, DWORD flags,
                                                  PVOID extra, DWORD extraSize)
{
    StringTable *t = (StringTable *)table;
    INT id;
    if (t == NULL || string == NULL) return -1;
    id = TableFind(t, string, (flags & STRTAB_CASE_SENSITIVE) ? TRUE : FALSE);
    if (id != -1 && extra != NULL) {
        StringEntry *e = &t->entries[id - 1];
        DWORD n = (e->extraSize < extraSize) ? e->extraSize : extraSize, k;
        for (k = 0; k < n; k++) ((BYTE *)extra)[k] = e->extra[k];
    }
    return id;
}

PWSTR WINAPI ExSetuppSetupStringTableStringFromId(PVOID table, INT id)
{
    StringTable *t = (StringTable *)table;
    if (t == NULL || id < 1 || id > t->count) return NULL;
    return t->entries[id - 1].string;
}
BOOL WINAPI ExSetuppSetupStringTableStringFromIdEx(PVOID table, INT id, LPWSTR buffer, LPDWORD bufferSize)
{
    StringTable *t = (StringTable *)table;
    PWSTR s;
    INT len, i;
    if (t == NULL || id < 1 || id > t->count || bufferSize == NULL) return FALSE;
    s = t->entries[id - 1].string;
    len = WideLength(s);
    if (buffer == NULL || *bufferSize < (DWORD)(len + 1)) {
        *bufferSize = (DWORD)(len + 1);
        return FALSE;
    }
    for (i = 0; i <= len; i++) buffer[i] = s[i];
    *bufferSize = (DWORD)(len + 1);
    return TRUE;
}

BOOL WINAPI ExSetuppSetupStringTableGetExtraData(PVOID table, INT id, PVOID extra, DWORD extraSize)
{
    StringTable *t = (StringTable *)table;
    StringEntry *e;
    DWORD n, k;
    if (t == NULL || id < 1 || id > t->count || extra == NULL) return FALSE;
    e = &t->entries[id - 1];
    if (e->extra == NULL) return FALSE;
    n = (e->extraSize < extraSize) ? e->extraSize : extraSize;
    for (k = 0; k < n; k++) ((BYTE *)extra)[k] = e->extra[k];
    return TRUE;
}
BOOL WINAPI ExSetuppSetupStringTableSetExtraData(PVOID table, INT id, PVOID extra, DWORD extraSize)
{
    StringTable *t = (StringTable *)table;
    StringEntry *e;
    DWORD k;
    if (t == NULL || id < 1 || id > t->count || extra == NULL) return FALSE;
    e = &t->entries[id - 1];
    if (e->extra != NULL) HeapFree(GetProcessHeap(), 0, e->extra);
    e->extra = (BYTE *)HeapAlloc(GetProcessHeap(), 0, extraSize);
    if (e->extra == NULL) { e->extraSize = 0; return FALSE; }
    for (k = 0; k < extraSize; k++) e->extra[k] = ((BYTE *)extra)[k];
    e->extraSize = extraSize;
    return TRUE;
}

PVOID WINAPI ExSetuppSetupStringTableDuplicate(PVOID table)
{
    StringTable *src = (StringTable *)table;
    StringTable *dup;
    INT i;
    if (src == NULL) return NULL;
    dup = (StringTable *)ExSetuppSetupStringTableInitializeEx(src->defaultExtraSize, 0);
    if (dup == NULL) return NULL;
    for (i = 0; i < src->count; i++)
        TableAdd(dup, src->entries[i].string, 0,
                 src->entries[i].extra, src->entries[i].extraSize);
    return dup;
}

/*===========================================================================
  Privilege / administrator helpers (the setupapi "pSetup" security utilities).

  pSetupIsUserAdmin reports whether the caller is a local administrator;
  pSetupDoesUserHavePrivilege reports whether a named privilege is present in
  the caller's token; pSetupEnablePrivilege enables or disables one. All are
  built from the documented token API Windows 2000 provides, using the
  well-known SIDs/privilege names so they behave correctly in every language.
===========================================================================*/
typedef struct { DWORD LowPart; LONG HighPart; }        SETUP_LUID;
typedef struct { SETUP_LUID Luid; DWORD Attributes; }   SETUP_LUID_AND_ATTR;
typedef struct { DWORD PrivilegeCount; SETUP_LUID_AND_ATTR Privileges[1]; } SETUP_TOKEN_PRIVILEGES;
typedef struct { BYTE Value[6]; }                       SETUP_SID_AUTHORITY;

#define TOKEN_QUERY_ACCESS       0x0008
#define TOKEN_ADJUST_PRIV_ACCESS 0x0020
#define SE_PRIVILEGE_ENABLED_F   0x00000002
#define TokenPrivilegesClass     3
#define SECURITY_BUILTIN_RID     0x00000020
#define DOMAIN_ALIAS_ADMINS_RID  0x00000220

__declspec(dllimport) HANDLE WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE h);
__declspec(dllimport) BOOL   WINAPI OpenProcessToken(HANDLE process, DWORD access, HANDLE *token);
__declspec(dllimport) BOOL   WINAPI GetTokenInformation(HANDLE token, INT infoClass, PVOID info,
                               DWORD infoLen, PDWORD returnLen);
__declspec(dllimport) BOOL   WINAPI LookupPrivilegeValueW(LPCWSTR system, LPCWSTR name, SETUP_LUID *luid);
__declspec(dllimport) BOOL   WINAPI AdjustTokenPrivileges(HANDLE token, BOOL disableAll,
                               SETUP_TOKEN_PRIVILEGES *newState, DWORD bufferLen,
                               SETUP_TOKEN_PRIVILEGES *prevState, PDWORD returnLen);
__declspec(dllimport) BOOL   WINAPI AllocateAndInitializeSid(PVOID auth, BYTE subCount,
                               DWORD r0, DWORD r1, DWORD r2, DWORD r3, DWORD r4, DWORD r5,
                               DWORD r6, DWORD r7, PVOID *sid);
__declspec(dllimport) PVOID  WINAPI FreeSid(PVOID sid);
__declspec(dllimport) BOOL   WINAPI CheckTokenMembership(HANDLE token, PVOID sid, PBOOL isMember);

BOOL WINAPI ExSetuppSetupIsUserAdmin(void)
{
    SETUP_SID_AUTHORITY ntAuthority = { {0,0,0,0,0,5} };     /* SECURITY_NT_AUTHORITY */
    PVOID adminsGroup = NULL;
    BOOL  isMember = FALSE;
    if (AllocateAndInitializeSid(&ntAuthority, 2, SECURITY_BUILTIN_RID, DOMAIN_ALIAS_ADMINS_RID,
                                 0, 0, 0, 0, 0, 0, &adminsGroup)) {
        if (!CheckTokenMembership(NULL, adminsGroup, &isMember))
            isMember = FALSE;
        FreeSid(adminsGroup);
    }
    return isMember;
}

BOOL WINAPI ExSetuppSetupDoesUserHavePrivilege(LPCWSTR privilegeName)
{
    HANDLE token = NULL;
    SETUP_LUID wanted;
    BYTE buffer[1024];
    DWORD needed = 0;
    BOOL found = FALSE;

    if (privilegeName == NULL)
        return FALSE;
    if (!LookupPrivilegeValueW(NULL, privilegeName, &wanted))
        return FALSE;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY_ACCESS, &token))
        return FALSE;

    if (GetTokenInformation(token, TokenPrivilegesClass, buffer, sizeof(buffer), &needed)) {
        SETUP_TOKEN_PRIVILEGES *privileges = (SETUP_TOKEN_PRIVILEGES *)buffer;
        DWORD i;
        for (i = 0; i < privileges->PrivilegeCount; i++) {
            if (privileges->Privileges[i].Luid.LowPart == wanted.LowPart &&
                privileges->Privileges[i].Luid.HighPart == wanted.HighPart) {
                found = TRUE;
                break;
            }
        }
    }
    CloseHandle(token);
    return found;
}

BOOL WINAPI ExSetuppSetupEnablePrivilege(LPCWSTR privilegeName, BOOL enable)
{
    HANDLE token = NULL;
    SETUP_TOKEN_PRIVILEGES privileges;
    BOOL result;

    if (privilegeName == NULL)
        return FALSE;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIV_ACCESS | TOKEN_QUERY_ACCESS, &token))
        return FALSE;

    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED_F : 0;
    if (!LookupPrivilegeValueW(NULL, privilegeName, &privileges.Privileges[0].Luid)) {
        CloseHandle(token);
        return FALSE;
    }

    result = AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), NULL, NULL);
    CloseHandle(token);
    return result;
}

/*===========================================================================
  DllEntry.
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reason; (void)reserved;
    return TRUE;
}
