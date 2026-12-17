/*===========================================================================
  wtssessiontest.c -- WTSSESS.EXE: the sessions of the local machine as the
                      Terminal Services API reports them (wtsapi32.dll's
                      WTSEnumerateSessions and WTSQuerySessionInformation),
                      checked the same way on Windows XP and on Windows 2000.

  Windows XP always runs its terminal server (Fast User Switching and Remote
  Desktop share it), so these functions describe the console session there.
  Windows 2000 Professional has no terminal server: its winsta.dll refuses
  every WinStation call with ERROR_APP_WRONG_OS when SharedUserData's suite
  mask lacks VER_SUITE_TERMINAL, and a program that enumerates the sessions --
  AnyDesk's service ("Could not enumerate sessions (1151)") -- finds none.

  What it does (run in the logged-on session; an administrator is not
  needed):
    1. dumps what the machine answers, one "WTSSESS: DUMP ..." line per call:
       WTSEnumerateSessionsW and A, then WTSQuerySessionInformationW and A for
       every class Windows XP knows (0..16) and one beyond, for every session
       listed and for WTS_CURRENT_SESSION, with the result, the last error
       (set to a marker first, so an error the function leaves alone shows
       as the marker) and the bytes returned, in hexadecimal;
    2. checks the answers against what the program knows of its own session
       (its user and domain from its token, its session id, the window
       station name Windows gives the console) and against the refusals of
       Windows XP's code (wtsapi32.dll 5.1.2600.5512, read with its symbols):
       "WTSSESS: PASS|FAIL <check>" per check, "WTSSESS: RESULT pass=<n>
       fail=<m>" at the end (exit code: failures).
  Console and COM1, hand-formatted (no C runtime). Windows XP SP3 gives the
  reference answers natively.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL    WINAPI ProcessIdToSessionId(DWORD, DWORD *);
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
__declspec(dllimport) BOOL    WINAPI GetTokenInformation(HANDLE, DWORD, PVOID, DWORD, DWORD *);
__declspec(dllimport) BOOL    WINAPI LookupAccountSidW(LPCWSTR, PVOID, LPWSTR, DWORD *, LPWSTR, DWORD *, DWORD *);
__declspec(dllimport) int     WINAPI WideCharToMultiByte(UINT, DWORD, LPCWSTR, int, char *, int, const char *, BOOL *);

/*---------------------------------------------------------------------------
  The Terminal Services API (wtsapi32.h), resolved at run time.
---------------------------------------------------------------------------*/
#define WTS_CURRENT_SERVER_HANDLE_   ((HANDLE)0)
#define WTS_CURRENT_SESSION_         ((DWORD)-1)

/* WTS_INFO_CLASS: the classes Windows XP knows, 0..16. */
#define WTSInitialProgram_       0
#define WTSApplicationName_      1
#define WTSWorkingDirectory_     2
#define WTSOEMId_                3
#define WTSSessionId_            4
#define WTSUserName_             5
#define WTSWinStationName_       6
#define WTSDomainName_           7
#define WTSConnectState_         8
#define WTSClientBuildNumber_    9
#define WTSClientName_           10
#define WTSClientDirectory_      11
#define WTSClientProductId_      12
#define WTSClientHardwareId_     13
#define WTSClientAddress_        14
#define WTSClientDisplay_        15
#define WTSClientProtocolType_   16
#define WTS_XP_CLASS_COUNT       17     /* one more is asked, to see the refusal */

/* WTS_CONNECTSTATE_CLASS */
#define WTSActive_               0
#define WTSConnected_            1

typedef struct { DWORD SessionId; LPWSTR pWinStationName; DWORD State; } WTS_SESSION_INFOW_;
typedef struct { DWORD SessionId; char  *pWinStationName; DWORD State; } WTS_SESSION_INFOA_;

typedef BOOL (WINAPI *PFN_WTSEnumerateSessionsW)(HANDLE, DWORD, DWORD, WTS_SESSION_INFOW_ **, DWORD *);
typedef BOOL (WINAPI *PFN_WTSEnumerateSessionsA)(HANDLE, DWORD, DWORD, WTS_SESSION_INFOA_ **, DWORD *);
typedef BOOL (WINAPI *PFN_WTSQuerySessionInformationW)(HANDLE, DWORD, DWORD, LPWSTR *, DWORD *);
typedef BOOL (WINAPI *PFN_WTSQuerySessionInformationA)(HANDLE, DWORD, DWORD, char **, DWORD *);
typedef VOID (WINAPI *PFN_WTSFreeMemory)(PVOID);

static PFN_WTSEnumerateSessionsW       g_enumerateSessionsW;
static PFN_WTSEnumerateSessionsA       g_enumerateSessionsA;
static PFN_WTSQuerySessionInformationW g_querySessionW;
static PFN_WTSQuerySessionInformationA g_querySessionA;
static PFN_WTSFreeMemory               g_freeMemory;

/* Win32 values used here. */
#define GENERIC_WRITE_               0x40000000UL
#define OPEN_EXISTING_               3UL
#define TOKEN_QUERY_                 0x0008UL
#define TokenUser_                   1UL
#define ERROR_INVALID_PARAMETER_     87UL
#define ERROR_INVALID_USER_BUFFER_   1784UL
#define ERROR_CTX_WINSTATION_NOT_FOUND_ 7022UL
#define CP_ACP_                      0U

/* What Windows XP's terminal server reports as the console's display
   (WTS_CLIENT_DISPLAY), whatever the screen: 640 x 480, ColorDepth 2. */
#define XP_CONSOLE_DISPLAY_WIDTH     640UL
#define XP_CONSOLE_DISPLAY_HEIGHT    480UL
#define XP_CONSOLE_COLOR_DEPTH       2UL

/* Set before every call: an error the function does not set stays this. */
#define LAST_ERROR_MARKER            0x0BADF00DUL

/* A session no machine here has. */
#define MISSING_SESSION_ID           77UL

/*---------------------------------------------------------------------------
  Output: console + COM1.
---------------------------------------------------------------------------*/
static char  g_line[640];
static DWORD g_lineLength;
static int   g_passed, g_failed;

static void Put(const char *text)
{
    while (*text && g_lineLength < sizeof(g_line) - 3) g_line[g_lineLength++] = *text++;
}

static void PutDecimal(DWORD value)
{
    char digits[12]; int k = 11;
    digits[k] = 0;
    do { digits[--k] = (char)('0' + value % 10); value /= 10; } while (value);
    Put(digits + k);
}

static void PutHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    int shift;
    Put("0x");
    for (shift = 28; shift >= 0; shift -= 4) { char one[2]; one[0] = digits[(value >> shift) & 15]; one[1] = 0; Put(one); }
}

static void PutBytes(const BYTE *bytes, DWORD count)
{
    static const char digits[] = "0123456789ABCDEF";
    DWORD i, shown = count < 48 ? count : 48;
    for (i = 0; i < shown; i++) {
        char pair[3];
        pair[0] = digits[bytes[i] >> 4]; pair[1] = digits[bytes[i] & 15]; pair[2] = 0;
        Put(pair);
    }
    if (shown < count) Put("...");
}

/* A wide string, quoted; characters outside printable ASCII as \uXXXX. */
static void PutWide(LPCWSTR text)
{
    static const char digits[] = "0123456789ABCDEF";
    Put("'");
    if (text) {
        for (; *text; text++) {
            if (*text >= 0x20 && *text < 0x7F) { char one[2]; one[0] = (char)*text; one[1] = 0; Put(one); }
            else {
                char escape[7];
                escape[0] = '\\'; escape[1] = 'u';
                escape[2] = digits[(*text >> 12) & 15]; escape[3] = digits[(*text >> 8) & 15];
                escape[4] = digits[(*text >> 4) & 15];  escape[5] = digits[*text & 15]; escape[6] = 0;
                Put(escape);
            }
        }
    }
    Put("'");
}

static void EndLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    Put("\r\n");
    WriteFile(GetStdHandle((DWORD)-11), g_line, g_lineLength, &written, NULL);
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) { WriteFile(port, g_line, g_lineLength, &written, NULL); CloseHandle(port); }
    g_lineLength = 0;
}

static void Report(BOOL passed, const char *check, const char *detail)
{
    if (passed) g_passed++; else g_failed++;
    Put(passed ? "WTSSESS: PASS " : "WTSSESS: FAIL ");
    Put(check);
    if (detail && *detail) { Put(" -- "); Put(detail); }
    EndLine();
}

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static BOOL SameWide(LPCWSTR left, LPCWSTR right)
{
    if (!left || !right) return FALSE;
    while (*left && *left == *right) { left++; right++; }
    return *left == *right;
}

/* Case-insensitive for ASCII letters (account names compare that way). */
static BOOL SameWideIgnoringCase(LPCWSTR left, LPCWSTR right)
{
    if (!left || !right) return FALSE;
    for (;; left++, right++) {
        WCHAR a = *left, b = *right;
        if (a >= 'a' && a <= 'z') a = (WCHAR)(a - 'a' + 'A');
        if (b >= 'a' && b <= 'z') b = (WCHAR)(b - 'a' + 'A');
        if (a != b) return FALSE;
        if (a == 0) return TRUE;
    }
}

static BOOL SameAnsi(const char *left, const char *right)
{
    if (!left || !right) return FALSE;
    while (*left && *left == *right) { left++; right++; }
    return *left == *right;
}

/* The user and domain of this process's token, as LookupAccountSid names
   them: what a terminal server records for the session the user logged on
   to. */
static WCHAR g_tokenUser[260], g_tokenDomain[260];

static BOOL ReadTokenAccount(void)
{
    BYTE buffer[512];
    DWORD returned = 0, userLength = 260, domainLength = 260, use = 0;
    HANDLE token = NULL;
    BOOL ok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY_, &token)) return FALSE;
    ok = GetTokenInformation(token, TokenUser_, buffer, sizeof(buffer), &returned);
    CloseHandle(token);
    if (!ok) return FALSE;
    /* TOKEN_USER: { SID_AND_ATTRIBUTES User } -- the SID pointer first. */
    return LookupAccountSidW(NULL, *(PVOID *)buffer, g_tokenUser, &userLength, g_tokenDomain, &domainLength, &use);
}

/*===========================================================================
  The dump: what the machine answers, as it answers it.
===========================================================================*/
static void DumpQueryW(DWORD sessionId, DWORD infoClass)
{
    LPWSTR buffer = NULL;
    DWORD bytes = 0xFFFFFFFF, error;
    BOOL ok;
    SetLastError(LAST_ERROR_MARKER);
    ok = g_querySessionW(WTS_CURRENT_SERVER_HANDLE_, sessionId, infoClass, &buffer, &bytes);
    error = GetLastError();
    Put("WTSSESS: DUMP QUERYW session="); PutHex(sessionId);
    Put(" class="); PutDecimal(infoClass);
    Put(" ok="); PutDecimal(ok ? 1 : 0);
    Put(" error="); PutHex(error);
    Put(" bytes="); PutHex(bytes);
    if (ok && buffer) { Put(" data="); PutBytes((const BYTE *)buffer, bytes); }
    EndLine();
    if (ok && buffer) g_freeMemory(buffer);
}

static void DumpQueryA(DWORD sessionId, DWORD infoClass)
{
    char *buffer = NULL;
    DWORD bytes = 0xFFFFFFFF, error;
    BOOL ok;
    SetLastError(LAST_ERROR_MARKER);
    ok = g_querySessionA(WTS_CURRENT_SERVER_HANDLE_, sessionId, infoClass, &buffer, &bytes);
    error = GetLastError();
    Put("WTSSESS: DUMP QUERYA session="); PutHex(sessionId);
    Put(" class="); PutDecimal(infoClass);
    Put(" ok="); PutDecimal(ok ? 1 : 0);
    Put(" error="); PutHex(error);
    Put(" bytes="); PutHex(bytes);
    if (ok && buffer) { Put(" data="); PutBytes((const BYTE *)buffer, bytes); }
    EndLine();
    if (ok && buffer) g_freeMemory(buffer);
}

#define MAXIMUM_DUMPED_SESSIONS 8

static void Dump(void)
{
    WTS_SESSION_INFOW_ *sessionsW = NULL;
    WTS_SESSION_INFOA_ *sessionsA = NULL;
    DWORD countW = 0, countA = 0, error, i, infoClass;
    DWORD sessionIds[MAXIMUM_DUMPED_SESSIONS + 2], sessionCount = 0;
    BOOL ok;

    SetLastError(LAST_ERROR_MARKER);
    ok = g_enumerateSessionsW(WTS_CURRENT_SERVER_HANDLE_, 0, 1, &sessionsW, &countW);
    error = GetLastError();
    Put("WTSSESS: DUMP ENUMW ok="); PutDecimal(ok ? 1 : 0);
    Put(" error="); PutHex(error);
    Put(" count="); PutDecimal(ok ? countW : 0);
    EndLine();
    for (i = 0; ok && i < countW; i++) {
        Put("WTSSESS: DUMP ENUMW session="); PutHex(sessionsW[i].SessionId);
        Put(" name="); PutWide(sessionsW[i].pWinStationName);
        Put(" state="); PutDecimal(sessionsW[i].State);
        EndLine();
        if (sessionCount < MAXIMUM_DUMPED_SESSIONS) sessionIds[sessionCount++] = sessionsW[i].SessionId;
    }
    if (ok && sessionsW) g_freeMemory(sessionsW);

    SetLastError(LAST_ERROR_MARKER);
    ok = g_enumerateSessionsA(WTS_CURRENT_SERVER_HANDLE_, 0, 1, &sessionsA, &countA);
    error = GetLastError();
    Put("WTSSESS: DUMP ENUMA ok="); PutDecimal(ok ? 1 : 0);
    Put(" error="); PutHex(error);
    Put(" count="); PutDecimal(ok ? countA : 0);
    EndLine();
    for (i = 0; ok && i < countA; i++) {
        Put("WTSSESS: DUMP ENUMA session="); PutHex(sessionsA[i].SessionId);
        Put(" name='"); Put(sessionsA[i].pWinStationName ? sessionsA[i].pWinStationName : "");
        Put("' state="); PutDecimal(sessionsA[i].State);
        EndLine();
    }
    if (ok && sessionsA) g_freeMemory(sessionsA);

    sessionIds[sessionCount++] = WTS_CURRENT_SESSION_;
    sessionIds[sessionCount++] = MISSING_SESSION_ID;
    for (i = 0; i < sessionCount; i++)
        for (infoClass = 0; infoClass <= WTS_XP_CLASS_COUNT; infoClass++) {
            DumpQueryW(sessionIds[i], infoClass);
            DumpQueryA(sessionIds[i], infoClass);
        }
}

/*===========================================================================
  The checks.
===========================================================================*/

/* The console session as WTSEnumerateSessionsW lists it. */
static void EnumerationChecks(DWORD ownSessionId)
{
    WTS_SESSION_INFOW_ *sessionsW = NULL;
    WTS_SESSION_INFOA_ *sessionsA = NULL;
    DWORD countW = 0, countA = 0, i;
    BOOL okW, okA, ownListed = FALSE, ownActive = FALSE, ownNamedConsole = FALSE, sameInBoth = TRUE;

    okW = g_enumerateSessionsW(WTS_CURRENT_SERVER_HANDLE_, 0, 1, &sessionsW, &countW);
    Report(okW && countW >= 1, "enumerate-sessions-w", okW ? "" : "the function failed");
    okA = g_enumerateSessionsA(WTS_CURRENT_SERVER_HANDLE_, 0, 1, &sessionsA, &countA);
    Report(okA && countA == countW, "enumerate-sessions-a", okA ? "" : "the function failed");
    for (i = 0; okW && i < countW; i++) {
        if (sessionsW[i].SessionId != ownSessionId) continue;
        ownListed = TRUE;
        ownActive = sessionsW[i].State == WTSActive_;
        ownNamedConsole = SameWide(sessionsW[i].pWinStationName, L"Console");
    }
    for (i = 0; okW && okA && i < countW && i < countA; i++) {
        char ansiName[64];
        int converted = WideCharToMultiByte(CP_ACP_, 0, sessionsW[i].pWinStationName, -1, ansiName,
                                            sizeof(ansiName), NULL, NULL);
        if (sessionsA[i].SessionId != sessionsW[i].SessionId || sessionsA[i].State != sessionsW[i].State ||
            converted == 0 || !SameAnsi(sessionsA[i].pWinStationName, ansiName))
            sameInBoth = FALSE;
    }
    Report(ownListed, "own-session-listed", "");
    Report(ownActive, "own-session-active", "a logged-on session is WTSActive");
    Report(ownNamedConsole, "own-session-console", "the console session's window station is \"Console\"");
    Report(okA && sameInBoth, "enumerate-a-matches-w", "same ids, states and names in the ANSI code page");
    if (okW && sessionsW) g_freeMemory(sessionsW);
    if (okA && sessionsA) g_freeMemory(sessionsA);

    /* Windows XP's refusals: only version 1, only Reserved 0, both outputs;
       the outputs that are there come back zeroed. */
    SetLastError(LAST_ERROR_MARKER);
    sessionsW = NULL;
    okW = g_enumerateSessionsW(WTS_CURRENT_SERVER_HANDLE_, 0, 2, &sessionsW, &countW);
    Report(!okW && GetLastError() == ERROR_INVALID_PARAMETER_, "enumerate-version-2-refused", "");
    if (okW && sessionsW) g_freeMemory(sessionsW);
    SetLastError(LAST_ERROR_MARKER);
    sessionsW = NULL;
    okW = g_enumerateSessionsW(WTS_CURRENT_SERVER_HANDLE_, 1, 1, &sessionsW, &countW);
    Report(!okW && GetLastError() == ERROR_INVALID_PARAMETER_, "enumerate-reserved-refused", "");
    if (okW && sessionsW) g_freeMemory(sessionsW);
    SetLastError(LAST_ERROR_MARKER);
    sessionsW = (WTS_SESSION_INFOW_ *)(ULONG_PTR)0x12345678;
    okW = g_enumerateSessionsW(WTS_CURRENT_SERVER_HANDLE_, 0, 1, &sessionsW, NULL);
    Report(!okW && GetLastError() == ERROR_INVALID_USER_BUFFER_ && sessionsW == NULL,
           "enumerate-no-count-refused", "the session pointer zeroed");
}

/* One query, W form: the answer copied out (up to `capacity` bytes) and
   freed; *error is the last error after the call (LAST_ERROR_MARKER when the
   function left it alone). */
static BOOL QueryW(DWORD sessionId, DWORD infoClass, BYTE *answer, DWORD capacity, DWORD *bytes, DWORD *error)
{
    LPWSTR buffer = NULL;
    DWORD i;
    BOOL ok;
    *bytes = 0;
    SetLastError(LAST_ERROR_MARKER);
    ok = g_querySessionW(WTS_CURRENT_SERVER_HANDLE_, sessionId, infoClass, &buffer, bytes);
    *error = GetLastError();
    if (ok && buffer) {
        for (i = 0; i < *bytes && i < capacity; i++) answer[i] = ((const BYTE *)buffer)[i];
        g_freeMemory(buffer);
    }
    return ok;
}

static BOOL QueryA(DWORD sessionId, DWORD infoClass, BYTE *answer, DWORD capacity, DWORD *bytes, DWORD *error)
{
    char *buffer = NULL;
    DWORD i;
    BOOL ok;
    *bytes = 0;
    SetLastError(LAST_ERROR_MARKER);
    ok = g_querySessionA(WTS_CURRENT_SERVER_HANDLE_, sessionId, infoClass, &buffer, bytes);
    *error = GetLastError();
    if (ok && buffer) {
        for (i = 0; i < *bytes && i < capacity; i++) answer[i] = ((const BYTE *)buffer)[i];
        g_freeMemory(buffer);
    }
    return ok;
}

/* The console session's other classes, the class beyond Windows XP's and a
   session that does not exist, against Windows XP SP3's answers. */
static void ConsoleClassChecks(DWORD ownSessionId)
{
    static const DWORD emptyTextClasses[] = { WTSWorkingDirectory_, WTSOEMId_, WTSClientName_, WTSClientDirectory_ };
    BYTE answer[64];
    DWORD bytes, error, i;
    BOOL okW, okA, allEmpty = TRUE;

    /* WTSInitialProgram / WTSApplicationName: refused for the session named
       0 (the last error untouched), "" for WTS_CURRENT_SESSION. */
    if (ownSessionId == 0) {
        BOOL refused = TRUE;
        for (i = WTSInitialProgram_; i <= WTSApplicationName_; i++) {
            if (QueryW(0, i, answer, sizeof(answer), &bytes, &error) || error != LAST_ERROR_MARKER) refused = FALSE;
            if (QueryA(0, i, answer, sizeof(answer), &bytes, &error) || error != LAST_ERROR_MARKER) refused = FALSE;
        }
        Report(refused, "console-initial-program-refused", "session 0 named as 0: FALSE, the last error untouched");
    }
    {
        BOOL emptyForCurrent = TRUE;
        for (i = WTSInitialProgram_; i <= WTSApplicationName_; i++) {
            okW = QueryW(WTS_CURRENT_SESSION_, i, answer, sizeof(answer), &bytes, &error);
            if (!okW || bytes != 2 || answer[0] != 0 || answer[1] != 0) emptyForCurrent = FALSE;
            okA = QueryA(WTS_CURRENT_SESSION_, i, answer, sizeof(answer), &bytes, &error);
            if (!okA || bytes != 1 || answer[0] != 0) emptyForCurrent = FALSE;
        }
        Report(emptyForCurrent, "current-initial-program-empty", "WTS_CURRENT_SESSION: \"\" in both forms");
    }

    for (i = 0; i < sizeof(emptyTextClasses) / sizeof(emptyTextClasses[0]); i++) {
        okW = QueryW(ownSessionId, emptyTextClasses[i], answer, sizeof(answer), &bytes, &error);
        if (!okW || bytes != 2 || answer[0] != 0 || answer[1] != 0) allEmpty = FALSE;
        okA = QueryA(ownSessionId, emptyTextClasses[i], answer, sizeof(answer), &bytes, &error);
        if (!okA || bytes != 1 || answer[0] != 0) allEmpty = FALSE;
    }
    Report(allEmpty, "console-empty-strings", "working directory, OEM id, client name and directory: \"\"");

    {
        BOOL numbers = TRUE;
        okW = QueryW(ownSessionId, WTSClientBuildNumber_, answer, sizeof(answer), &bytes, &error);
        if (!okW || bytes != 4 || *(DWORD *)answer != 0) numbers = FALSE;
        okW = QueryW(ownSessionId, WTSClientHardwareId_, answer, sizeof(answer), &bytes, &error);
        if (!okW || bytes != 4 || *(DWORD *)answer != 0) numbers = FALSE;
        okW = QueryW(ownSessionId, WTSClientProductId_, answer, sizeof(answer), &bytes, &error);
        if (!okW || bytes != 2 || *(USHORT *)answer != 0) numbers = FALSE;
        okA = QueryA(ownSessionId, WTSClientProductId_, answer, sizeof(answer), &bytes, &error);
        if (!okA || bytes != 2 || *(USHORT *)answer != 0) numbers = FALSE;
        Report(numbers, "console-client-numbers", "build number and hardware id DWORD 0, product id USHORT 0");
    }

    okW = QueryW(ownSessionId, WTSClientAddress_, answer, sizeof(answer), &bytes, &error);
    Report(okW && bytes == 24 && *(DWORD *)answer == 0 && answer[4] == 0, "console-client-address",
           "WTS_CLIENT_ADDRESS, AddressFamily 0, Address[0] 0");

    okW = QueryW(ownSessionId, WTSClientDisplay_, answer, sizeof(answer), &bytes, &error);
    Report(okW && bytes == 12 && ((DWORD *)answer)[0] == XP_CONSOLE_DISPLAY_WIDTH &&
           ((DWORD *)answer)[1] == XP_CONSOLE_DISPLAY_HEIGHT && ((DWORD *)answer)[2] == XP_CONSOLE_COLOR_DEPTH,
           "console-client-display", "640 x 480, ColorDepth 2, as Windows XP reports the console");

    okW = QueryW(ownSessionId, WTS_XP_CLASS_COUNT, answer, sizeof(answer), &bytes, &error);
    okA = QueryA(ownSessionId, WTS_XP_CLASS_COUNT, answer, sizeof(answer), &bytes, &error);
    Report(!okW && !okA && error == LAST_ERROR_MARKER, "class-beyond-xp-refused", "FALSE, the last error untouched");

    okW = QueryW(MISSING_SESSION_ID, WTSUserName_, answer, sizeof(answer), &bytes, &error);
    Report(!okW && error == ERROR_CTX_WINSTATION_NOT_FOUND_, "missing-session-refused",
           "ERROR_CTX_WINSTATION_NOT_FOUND");
    okW = QueryW(MISSING_SESSION_ID, WTSSessionId_, answer, sizeof(answer), &bytes, &error);
    Report(okW && bytes == 4 && *(DWORD *)answer == MISSING_SESSION_ID, "missing-session-id-answered",
           "WTSSessionId is never looked up");
}

/* One class of the console session, for both character sets. */
static void QueryChecks(DWORD ownSessionId)
{
    LPWSTR text = NULL;
    char *ansi = NULL;
    DWORD bytes = 0, error;
    BOOL ok;

    /* WTSSessionId: the session asked for -- WTS_CURRENT_SESSION is the caller's. */
    ok = g_querySessionW(WTS_CURRENT_SERVER_HANDLE_, WTS_CURRENT_SESSION_, WTSSessionId_, &text, &bytes);
    Report(ok && bytes == 4 && *(DWORD *)text == ownSessionId, "query-session-id-current", "");
    if (ok) g_freeMemory(text);

    ok = g_querySessionW(WTS_CURRENT_SERVER_HANDLE_, ownSessionId, WTSUserName_, &text, &bytes);
    Report(ok && SameWideIgnoringCase(text, g_tokenUser), "query-user-name", "the user of this process's token");
    if (ok) g_freeMemory(text);

    ok = g_querySessionW(WTS_CURRENT_SERVER_HANDLE_, ownSessionId, WTSDomainName_, &text, &bytes);
    Report(ok && SameWideIgnoringCase(text, g_tokenDomain), "query-domain-name", "the domain of this process's token");
    if (ok) g_freeMemory(text);

    ok = g_querySessionW(WTS_CURRENT_SERVER_HANDLE_, ownSessionId, WTSWinStationName_, &text, &bytes);
    Report(ok && SameWide(text, L"Console"), "query-winstation-name", "");
    if (ok) g_freeMemory(text);

    ok = g_querySessionW(WTS_CURRENT_SERVER_HANDLE_, ownSessionId, WTSConnectState_, &text, &bytes);
    Report(ok && bytes == 4 && *(DWORD *)text == WTSActive_, "query-connect-state", "");
    if (ok) g_freeMemory(text);

    ok = g_querySessionW(WTS_CURRENT_SERVER_HANDLE_, ownSessionId, WTSClientProtocolType_, &text, &bytes);
    Report(ok && bytes == 2 && *(USHORT *)text == 0, "query-protocol-console", "WTS_PROTOCOL_TYPE_CONSOLE");
    if (ok) g_freeMemory(text);

    ok = g_querySessionA(WTS_CURRENT_SERVER_HANDLE_, ownSessionId, WTSUserName_, &ansi, &bytes);
    {
        char expected[260];
        int converted = WideCharToMultiByte(CP_ACP_, 0, g_tokenUser, -1, expected, sizeof(expected), NULL, NULL);
        Report(ok && converted && bytes == (DWORD)converted && SameAnsi(ansi, expected), "query-user-name-a",
               "the same name in the ANSI code page, its length with the NUL");
    }
    if (ok) g_freeMemory(ansi);

    ConsoleClassChecks(ownSessionId);

    /* Windows XP's refusals: no output pointers. */
    SetLastError(LAST_ERROR_MARKER);
    ok = g_querySessionW(WTS_CURRENT_SERVER_HANDLE_, ownSessionId, WTSUserName_, NULL, &bytes);
    error = GetLastError();
    Report(!ok && error == ERROR_INVALID_USER_BUFFER_, "query-no-buffer-refused", "");
    SetLastError(LAST_ERROR_MARKER);
    ok = g_querySessionW(WTS_CURRENT_SERVER_HANDLE_, ownSessionId, WTSUserName_, &text, NULL);
    error = GetLastError();
    Report(!ok && error == ERROR_INVALID_USER_BUFFER_, "query-no-length-refused", "");
}

void __stdcall start(void)
{
    HMODULE wtsapi = LoadLibraryW(L"wtsapi32.dll");
    DWORD ownSessionId = 0;

    if (wtsapi) {
        g_enumerateSessionsW = (PFN_WTSEnumerateSessionsW)GetProcAddress(wtsapi, "WTSEnumerateSessionsW");
        g_enumerateSessionsA = (PFN_WTSEnumerateSessionsA)GetProcAddress(wtsapi, "WTSEnumerateSessionsA");
        g_querySessionW = (PFN_WTSQuerySessionInformationW)GetProcAddress(wtsapi, "WTSQuerySessionInformationW");
        g_querySessionA = (PFN_WTSQuerySessionInformationA)GetProcAddress(wtsapi, "WTSQuerySessionInformationA");
        g_freeMemory = (PFN_WTSFreeMemory)GetProcAddress(wtsapi, "WTSFreeMemory");
    }
    if (!g_enumerateSessionsW || !g_enumerateSessionsA || !g_querySessionW || !g_querySessionA || !g_freeMemory) {
        Report(FALSE, "wtsapi32-functions", "wtsapi32.dll or one of its functions is missing");
    } else {
        ProcessIdToSessionId(GetCurrentProcessId(), &ownSessionId);
        Put("WTSSESS: DUMP OWN session="); PutHex(ownSessionId);
        if (ReadTokenAccount()) { Put(" user="); PutWide(g_tokenUser); Put(" domain="); PutWide(g_tokenDomain); }
        EndLine();
        Dump();
        EnumerationChecks(ownSessionId);
        QueryChecks(ownSessionId);
    }
    Put("WTSSESS: RESULT pass="); PutDecimal((DWORD)g_passed);
    Put(" fail="); PutDecimal((DWORD)g_failed);
    EndLine();
    ExitProcess((UINT)g_failed);
}
