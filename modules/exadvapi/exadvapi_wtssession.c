/*============================================================================
 * exadvapi_wtssession.c -- the sessions of a Windows 2000 machine that has no
 *                          terminal server, as Windows XP's Terminal Services
 *                          API reports them.
 *
 *   BOOL WTSEnumerateSessionsW(HANDLE hServer, DWORD Reserved, DWORD Version,
 *                              PWTS_SESSION_INFOW *ppSessionInfo, DWORD *pCount);
 *   BOOL WTSEnumerateSessionsA(HANDLE hServer, DWORD Reserved, DWORD Version,
 *                              PWTS_SESSION_INFOA *ppSessionInfo, DWORD *pCount);
 *   BOOL WTSQuerySessionInformationW(HANDLE hServer, DWORD SessionId,
 *                                    WTS_INFO_CLASS WTSInfoClass,
 *                                    LPWSTR *ppBuffer, DWORD *pBytesReturned);
 *   BOOL WTSQuerySessionInformationA(HANDLE hServer, DWORD SessionId,
 *                                    WTS_INFO_CLASS WTSInfoClass,
 *                                    LPSTR *ppBuffer, DWORD *pBytesReturned);
 *
 * WHY
 * ---
 * Windows XP always runs its terminal server -- Fast User Switching and
 * Remote Desktop share it -- so these functions describe the console session
 * there. Windows 2000 Professional has none: its winsta.dll refuses every
 * WinStation call with ERROR_APP_WRONG_OS (1151) when SharedUserData's suite
 * mask lacks VER_SUITE_TERMINAL (winsta 5.0.2195, read with its symbols:
 * WinStationEnumerateW -> the local-server binding is "not a terminal
 * server", -3 -> 0x47F), and wtsapi32 passes that on. AnyDesk's service logs
 * "Could not enumerate sessions (1151)"; every program that lists the
 * machine's sessions or asks who is logged on finds nothing.
 *
 * WINDOWS XP'S ANSWERS
 * --------------------
 * wtsapi32.dll 5.1.2600.5512, read with its symbols, and the console
 * session's data as Windows XP SP3 gives it (test/wtssessiontest.c dumps
 * every answer; WTSSESS 16 of 16 there):
 *
 *   WTSEnumerateSessionsW / A
 *     Reserved other than 0 or Version other than 1: ERROR_INVALID_PARAMETER;
 *     no ppSessionInfo or no pCount: ERROR_INVALID_USER_BUFFER; either way
 *     the output pointers present are zeroed and the answer is FALSE.
 *     Otherwise one LocalAlloc block (LMEM_ZEROINIT): the WTS_SESSION_INFO
 *     array, then the window station names, each NUL-terminated, the array's
 *     pointers pointing at them. The console session: SessionId 0, "Console",
 *     WTSActive while a user is logged on, WTSConnected at the logon prompt.
 *     The W form leaves the last error 0 (XP's winsta clears it on the way);
 *     the A form does not touch it.
 *
 *   WTSQuerySessionInformationW
 *     no ppBuffer or no pBytesReturned: ERROR_INVALID_USER_BUFFER;
 *     WTSSessionId: the session asked for -- the caller's own for
 *       WTS_CURRENT_SESSION -- as a DWORD, without looking it up (a session
 *       that does not exist is answered too);
 *     a class above WTSClientProtocolType: FALSE, the last error untouched;
 *     a session that does not exist: ERROR_CTX_WINSTATION_NOT_FOUND;
 *     the console session:
 *       WTSInitialProgram, WTSApplicationName  session named 0: FALSE, the
 *                                              last error untouched (XP's
 *                                              code refuses SessionId 0
 *                                              itself); WTS_CURRENT_SESSION:
 *                                              ""
 *       WTSWorkingDirectory, WTSOEMId,
 *       WTSClientName, WTSClientDirectory      ""
 *       WTSUserName, WTSDomainName             the user logged on, as winlogon
 *                                              named them ("" at the logon
 *                                              prompt)
 *       WTSWinStationName                      "Console"
 *       WTSConnectState                        DWORD, as listed above
 *       WTSClientBuildNumber,
 *       WTSClientHardwareId                    DWORD 0
 *       WTSClientProductId,
 *       WTSClientProtocolType                  USHORT 0 (WTS_PROTOCOL_TYPE_
 *                                              CONSOLE)
 *       WTSClientAddress                       WTS_CLIENT_ADDRESS: AddressFamily
 *                                              0 (AF_UNSPEC), Address[0] 0 --
 *                                              XP leaves Address[1..19]
 *                                              unwritten (its stack's bytes);
 *                                              zero here
 *       WTSClientDisplay                       WTS_CLIENT_DISPLAY: 640 x 480,
 *                                              ColorDepth 2 (256 colours):
 *                                              what XP's terminal server
 *                                              holds for the console whatever
 *                                              the screen (an 800 x 600 x
 *                                              32-bit console answered it) --
 *                                              the console is no remote client
 *     A string's byte count includes its NUL; every buffer is LocalAlloc'd
 *     (LMEM_ZEROINIT), which WTSFreeMemory -- LocalFree on both systems --
 *     releases.
 *
 *   WTSQuerySessionInformationA
 *     the W answer, its strings converted to the ANSI code page. Windows XP
 *     sizes that copy as wcslen + 1 bytes, which cuts short a name in a
 *     double-byte code page (Japanese, Chinese, Korean); here the copy is
 *     sized by the conversion itself, so such a name arrives whole -- in a
 *     single-byte code page the two are the same bytes.
 *
 * HOW
 * ---
 * The augmented wtsapi32.dll repoints these four names here and keeps
 * Windows 2000's own functions at ordinal-only aliases (WTSAPI32_FIRST_ALIAS
 * and on, tools/augment_sysrepl_office.py; the order is the contract below).
 * ExAdvapi answers a call about this machine (hServer
 * WTS_CURRENT_SERVER_HANDLE) when the machine has no terminal server -- the
 * very test winsta.dll makes before it refuses. Any other call -- another
 * server's handle, or a Windows 2000 server running Terminal Services -- is
 * Windows 2000's own function's. Without a terminal server the console is
 * the machine's only session, 0; who is logged on to it comes from
 * ExWinlogon's record of winlogon's logons and logoffs, the knowledge
 * Windows XP's terminal server keeps (include/exsession.h, "THE USER OF EACH
 * SESSION").
 *============================================================================*/
#include "excore.h"
#include "exsession.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) HANDLE  WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) HANDLE  WINAPI LocalFree(HANDLE memory);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) void    WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) BOOL    WINAPI ProcessIdToSessionId(DWORD processId, DWORD *sessionId);
__declspec(dllimport) int     WINAPI WideCharToMultiByte(UINT codePage, DWORD flags, LPCWSTR wide, int wideLength,
                                                         LPSTR multiByte, int multiByteLength, LPCSTR defaultChar,
                                                         BOOL *usedDefaultChar);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);

/*---------------------------------------------------------------------------
  The Terminal Services API's types and values (wtsapi32.h, Windows XP).
---------------------------------------------------------------------------*/
#define WTS_CURRENT_SERVER_HANDLE_    ((HANDLE)0)
#define WTS_CURRENT_SESSION_          ((DWORD)-1)

typedef struct { DWORD SessionId; LPWSTR pWinStationName; DWORD State; } EXWTS_SESSION_INFOW;
typedef struct { DWORD SessionId; LPSTR  pWinStationName; DWORD State; } EXWTS_SESSION_INFOA;

/* WTS_INFO_CLASS: the classes Windows XP answers. */
typedef enum {
    WtsInitialProgram = 0, WtsApplicationName, WtsWorkingDirectory, WtsOemId, WtsSessionId, WtsUserName,
    WtsWinStationName, WtsDomainName, WtsConnectState, WtsClientBuildNumber, WtsClientName,
    WtsClientDirectory, WtsClientProductId, WtsClientHardwareId, WtsClientAddress, WtsClientDisplay,
    WtsClientProtocolType,
    WtsXpClassCount                 /* a class from here on is not Windows XP's */
} EXWTS_INFO_CLASS;

typedef struct {
    DWORD AddressFamily;            /* AF_UNSPEC (0) for the console */
    BYTE  Address[20];
} EXWTS_CLIENT_ADDRESS;

typedef struct {
    DWORD HorizontalResolution;
    DWORD VerticalResolution;
    DWORD ColorDepth;               /* 1: 16 colours, 2: 256, 4: 2^16, 8: 2^24, 16: 2^15 */
} EXWTS_CLIENT_DISPLAY;

/* The console session: the only session of a machine without a terminal
   server, and its window station's name as every terminal server names it. */
#define EXWTS_CONSOLE_SESSION_ID      0
static const WCHAR kConsoleWinStationName[] = { 'C','o','n','s','o','l','e', 0 };

/* What Windows XP's terminal server reports as the console's display. */
#define EXWTS_CONSOLE_DISPLAY_WIDTH   640
#define EXWTS_CONSOLE_DISPLAY_HEIGHT  480
#define EXWTS_CONSOLE_COLOR_DEPTH     2      /* 256 colours */

/* WTS_PROTOCOL_TYPE_CONSOLE */
#define EXWTS_PROTOCOL_TYPE_CONSOLE   0

/* SharedUserData (KUSER_SHARED_DATA, at the same address in every process of
   Windows 2000 and XP) and its suite mask, which winsta.dll reads: without
   VER_SUITE_TERMINAL the machine has no terminal server. The host test
   (test/host/exadvapi_wtssession_hosttest.py) supplies its own suite mask by
   defining EXWTS_SUITE_MASK; the module itself always reads SharedUserData. */
#ifndef EXWTS_SUITE_MASK
#define EXWTS_SUITE_MASK              (*(const volatile DWORD *)0x7FFE02D0)
#endif
#define EXWTS_VER_SUITE_TERMINAL      0x00000010UL

#define EXWTS_LMEM_ZEROINIT           0x0040
#define EXWTS_CP_ACP                  0
#define EXWTS_ERROR_SUCCESS                   0UL
#define EXWTS_ERROR_NOT_ENOUGH_MEMORY         8UL
#define EXWTS_ERROR_INVALID_PARAMETER         87UL
#define EXWTS_ERROR_INVALID_USER_BUFFER       1784UL
#define EXWTS_ERROR_CTX_WINSTATION_NOT_FOUND  7022UL

/*---------------------------------------------------------------------------
  Windows 2000's own functions, kept at ordinal-only aliases of the augmented
  wtsapi32 (WTSAPI32_FIRST_ALIAS + index in tools/augment_sysrepl_office.py;
  the order is the contract).
---------------------------------------------------------------------------*/
#define EXWTS_FIRST_ALIAS_ORDINAL 1100

typedef enum {
    NativeEnumerateSessionsW = 0,                  /* WTSAPI32_REDIRECTS index 0 */
    NativeEnumerateSessionsA,                      /* index 1 */
    NativeQuerySessionInformationW,                /* index 2 */
    NativeQuerySessionInformationA,                /* index 3 */
    NativeWtsRoutineCount
} EXWTS_NATIVE_ROUTINE;

typedef BOOL (WINAPI *PFN_EnumerateSessionsW)(HANDLE, DWORD, DWORD, EXWTS_SESSION_INFOW **, DWORD *);
typedef BOOL (WINAPI *PFN_EnumerateSessionsA)(HANDLE, DWORD, DWORD, EXWTS_SESSION_INFOA **, DWORD *);
typedef BOOL (WINAPI *PFN_QuerySessionInformationW)(HANDLE, DWORD, DWORD, LPWSTR *, DWORD *);
typedef BOOL (WINAPI *PFN_QuerySessionInformationA)(HANDLE, DWORD, DWORD, LPSTR *, DWORD *);

BOOL WINAPI ExAdvapiWTSEnumerateSessionsW(HANDLE server, DWORD reserved, DWORD version,
                                          EXWTS_SESSION_INFOW **sessions, DWORD *count);
BOOL WINAPI ExAdvapiWTSEnumerateSessionsA(HANDLE server, DWORD reserved, DWORD version,
                                          EXWTS_SESSION_INFOA **sessions, DWORD *count);
BOOL WINAPI ExAdvapiWTSQuerySessionInformationW(HANDLE server, DWORD sessionId, DWORD infoClass,
                                                LPWSTR *buffer, DWORD *bytesReturned);
BOOL WINAPI ExAdvapiWTSQuerySessionInformationA(HANDLE server, DWORD sessionId, DWORD infoClass,
                                                LPSTR *buffer, DWORD *bytesReturned);

static const struct {
    const char *name;
    const void *ownEntryPoint;     /* what the name resolves to when wtsapi32 forwards it here */
} kNativeWtsRoutines[NativeWtsRoutineCount] = {
    { "WTSEnumerateSessionsW",       (const void *)ExAdvapiWTSEnumerateSessionsW },
    { "WTSEnumerateSessionsA",       (const void *)ExAdvapiWTSEnumerateSessionsA },
    { "WTSQuerySessionInformationW", (const void *)ExAdvapiWTSQuerySessionInformationW },
    { "WTSQuerySessionInformationA", (const void *)ExAdvapiWTSQuerySessionInformationA },
};

static void *volatile g_nativeWtsRoutines[NativeWtsRoutineCount];

/* Windows 2000's own routine, or NULL when it cannot be reached safely (a
   wtsapi32 that forwards the name here without keeping its original). */
static void *NativeWtsRoutine(EXWTS_NATIVE_ROUTINE routine)
{
    static const WCHAR wtsapiName[] = { 'w','t','s','a','p','i','3','2','.','d','l','l', 0 };
    void *found = g_nativeWtsRoutines[routine];
    HMODULE wtsapi;

    if (found != NULL) return found;
    wtsapi = GetModuleHandleW(wtsapiName);         /* loaded: the caller reached us through it */
    if (wtsapi == NULL) return NULL;
    found = (void *)GetProcAddress(wtsapi, (LPCSTR)(ULONG_PTR)(EXWTS_FIRST_ALIAS_ORDINAL + routine));
    if (found == NULL) {                           /* a plain wtsapi32: its name is the original */
        found = (void *)GetProcAddress(wtsapi, kNativeWtsRoutines[routine].name);
        if (found == kNativeWtsRoutines[routine].ownEntryPoint) found = NULL;
    }
    if (found != NULL)
        InterlockedExchange((LONG volatile *)&g_nativeWtsRoutines[routine], (LONG)(ULONG_PTR)found);
    return found;
}

/* ExAdvapi answers for this machine when it has no terminal server -- the
   test winsta.dll makes; everything else is Windows 2000's own function's. */
static BOOL AnsweredHere(HANDLE server)
{
    return server == WTS_CURRENT_SERVER_HANDLE_ && (EXWTS_SUITE_MASK & EXWTS_VER_SUITE_TERMINAL) == 0;
}

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static DWORD WideLength(LPCWSTR text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}

static void CopyBytes(void *destination, const void *source, DWORD count)
{
    BYTE *to = (BYTE *)destination;
    const BYTE *from = (const BYTE *)source;
    while (count-- != 0) *to++ = *from++;
}

/* The caller's own session (what WTS_CURRENT_SESSION means). */
static DWORD CallerSession(void)
{
    DWORD sessionId = EXWTS_CONSOLE_SESSION_ID;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &sessionId)) sessionId = EXWTS_CONSOLE_SESSION_ID;
    return sessionId;
}

/* The console session's state and user, from ExWinlogon's record. */
static void ReadConsoleSession(EXSESSION_USER *console)
{
    ExCoreReadSessionUser(EXWTS_CONSOLE_SESSION_ID, console);    /* the logon prompt when unrecorded */
}

/* A LocalAlloc'd copy of `bytes` bytes, the answer of a query; FALSE (with
   ERROR_NOT_ENOUGH_MEMORY) when memory runs out. */
static BOOL AnswerBytes(const void *data, DWORD bytes, void **buffer, DWORD *bytesReturned)
{
    void *copy = (void *)LocalAlloc(EXWTS_LMEM_ZEROINIT, bytes);
    if (copy == NULL) { SetLastError(EXWTS_ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    CopyBytes(copy, data, bytes);
    *buffer = copy;
    *bytesReturned = bytes;
    return TRUE;
}

static BOOL AnswerText(LPCWSTR text, LPWSTR *buffer, DWORD *bytesReturned)
{
    return AnswerBytes(text, (WideLength(text) + 1) * sizeof(WCHAR), (void **)buffer, bytesReturned);
}

static BOOL AnswerDword(DWORD value, LPWSTR *buffer, DWORD *bytesReturned)
{
    return AnswerBytes(&value, sizeof(value), (void **)buffer, bytesReturned);
}

static BOOL AnswerUshort(USHORT value, LPWSTR *buffer, DWORD *bytesReturned)
{
    return AnswerBytes(&value, sizeof(value), (void **)buffer, bytesReturned);
}

/* The classes whose answer is a string (WTSQuerySessionInformationA converts
   exactly these, as Windows XP's does). */
static BOOL IsTextClass(DWORD infoClass)
{
    switch (infoClass) {
    case WtsInitialProgram: case WtsApplicationName: case WtsWorkingDirectory: case WtsOemId:
    case WtsUserName: case WtsWinStationName: case WtsDomainName: case WtsClientName: case WtsClientDirectory:
        return TRUE;
    default:
        return FALSE;
    }
}

/*===========================================================================
  WTSEnumerateSessionsW / WTSEnumerateSessionsA
===========================================================================*/

/* Windows XP's argument checks; FALSE (the error set, the outputs zeroed)
   when they refuse. */
static BOOL EnumerationArgumentsAccepted(DWORD reserved, DWORD version, void **sessions, DWORD *count)
{
    DWORD error;
    if (reserved != 0 || version != 1) error = EXWTS_ERROR_INVALID_PARAMETER;
    else if (sessions == NULL || count == NULL) error = EXWTS_ERROR_INVALID_USER_BUFFER;
    else return TRUE;
    SetLastError(error);
    if (sessions != NULL) *sessions = NULL;
    if (count != NULL) *count = 0;
    return FALSE;
}

BOOL WINAPI ExAdvapiWTSEnumerateSessionsW(HANDLE server, DWORD reserved, DWORD version,
                                          EXWTS_SESSION_INFOW **sessions, DWORD *count)
{
    EXSESSION_USER console;
    EXWTS_SESSION_INFOW *block;
    DWORD nameBytes = sizeof(kConsoleWinStationName);

    if (!AnsweredHere(server)) {
        PFN_EnumerateSessionsW native = (PFN_EnumerateSessionsW)NativeWtsRoutine(NativeEnumerateSessionsW);
        if (native == NULL) { SetLastError(EXWTS_ERROR_INVALID_PARAMETER); return FALSE; }
        return native(server, reserved, version, sessions, count);
    }
    if (!EnumerationArgumentsAccepted(reserved, version, (void **)sessions, count)) return FALSE;

    /* One session, the console: the array, then its window station's name. */
    ReadConsoleSession(&console);
    block = (EXWTS_SESSION_INFOW *)LocalAlloc(EXWTS_LMEM_ZEROINIT, sizeof(EXWTS_SESSION_INFOW) + nameBytes);
    if (block == NULL) {
        SetLastError(EXWTS_ERROR_NOT_ENOUGH_MEMORY);
        *sessions = NULL;
        *count = 0;
        return FALSE;
    }
    block[0].SessionId = EXWTS_CONSOLE_SESSION_ID;
    block[0].pWinStationName = (LPWSTR)(block + 1);
    block[0].State = console.ConnectState;
    CopyBytes(block[0].pWinStationName, kConsoleWinStationName, nameBytes);
    *sessions = block;
    *count = 1;
    SetLastError(EXWTS_ERROR_SUCCESS);             /* as Windows XP's winsta leaves it */
    return TRUE;
}

BOOL WINAPI ExAdvapiWTSEnumerateSessionsA(HANDLE server, DWORD reserved, DWORD version,
                                          EXWTS_SESSION_INFOA **sessions, DWORD *count)
{
    static const char consoleName[] = "Console";   /* the same in every ANSI code page */
    EXSESSION_USER console;
    EXWTS_SESSION_INFOA *block;

    if (!AnsweredHere(server)) {
        PFN_EnumerateSessionsA native = (PFN_EnumerateSessionsA)NativeWtsRoutine(NativeEnumerateSessionsA);
        if (native == NULL) { SetLastError(EXWTS_ERROR_INVALID_PARAMETER); return FALSE; }
        return native(server, reserved, version, sessions, count);
    }
    if (!EnumerationArgumentsAccepted(reserved, version, (void **)sessions, count)) return FALSE;

    ReadConsoleSession(&console);
    block = (EXWTS_SESSION_INFOA *)LocalAlloc(EXWTS_LMEM_ZEROINIT, sizeof(EXWTS_SESSION_INFOA) + sizeof(consoleName));
    if (block == NULL) {
        SetLastError(EXWTS_ERROR_NOT_ENOUGH_MEMORY);
        *sessions = NULL;
        *count = 0;
        return FALSE;
    }
    block[0].SessionId = EXWTS_CONSOLE_SESSION_ID;
    block[0].pWinStationName = (LPSTR)(block + 1);
    block[0].State = console.ConnectState;
    CopyBytes(block[0].pWinStationName, consoleName, sizeof(consoleName));
    *sessions = block;
    *count = 1;
    return TRUE;                                   /* the last error untouched, as on Windows XP */
}

/*===========================================================================
  WTSQuerySessionInformationW / WTSQuerySessionInformationA
===========================================================================*/

/* The console session's answer to one class (the caller checked the output
   pointers, the session and the class's range). `sessionAsNamed` is the
   SessionId the caller passed: Windows XP refuses WTSInitialProgram and
   WTSApplicationName for a session named 0, not for WTS_CURRENT_SESSION. */
static BOOL QueryConsoleSession(DWORD sessionAsNamed, DWORD infoClass, LPWSTR *buffer, DWORD *bytesReturned)
{
    static const WCHAR empty[] = { 0 };
    EXSESSION_USER console;
    EXWTS_CLIENT_ADDRESS address;
    EXWTS_CLIENT_DISPLAY display;

    switch (infoClass) {
    case WtsInitialProgram:
    case WtsApplicationName:
        if (sessionAsNamed == EXWTS_CONSOLE_SESSION_ID) return FALSE;   /* the last error untouched */
        return AnswerText(empty, buffer, bytesReturned);
    case WtsWorkingDirectory:
    case WtsOemId:
    case WtsClientName:
    case WtsClientDirectory:
        return AnswerText(empty, buffer, bytesReturned);
    case WtsUserName:
        ReadConsoleSession(&console);
        return AnswerText(console.UserName, buffer, bytesReturned);
    case WtsDomainName:
        ReadConsoleSession(&console);
        return AnswerText(console.DomainName, buffer, bytesReturned);
    case WtsWinStationName:
        return AnswerText(kConsoleWinStationName, buffer, bytesReturned);
    case WtsConnectState:
        ReadConsoleSession(&console);
        return AnswerDword(console.ConnectState, buffer, bytesReturned);
    case WtsClientBuildNumber:
    case WtsClientHardwareId:
        return AnswerDword(0, buffer, bytesReturned);
    case WtsClientProductId:
        return AnswerUshort(0, buffer, bytesReturned);
    case WtsClientProtocolType:
        return AnswerUshort(EXWTS_PROTOCOL_TYPE_CONSOLE, buffer, bytesReturned);
    case WtsClientAddress: {
        DWORD i;
        address.AddressFamily = 0;                 /* AF_UNSPEC: the console has no network address */
        for (i = 0; i < sizeof(address.Address); i++) address.Address[i] = 0;
        return AnswerBytes(&address, sizeof(address), (void **)buffer, bytesReturned);
    }
    case WtsClientDisplay:
        display.HorizontalResolution = EXWTS_CONSOLE_DISPLAY_WIDTH;
        display.VerticalResolution = EXWTS_CONSOLE_DISPLAY_HEIGHT;
        display.ColorDepth = EXWTS_CONSOLE_COLOR_DEPTH;
        return AnswerBytes(&display, sizeof(display), (void **)buffer, bytesReturned);
    default:
        return FALSE;                              /* not reached: the caller checked the range */
    }
}

BOOL WINAPI ExAdvapiWTSQuerySessionInformationW(HANDLE server, DWORD sessionId, DWORD infoClass,
                                                LPWSTR *buffer, DWORD *bytesReturned)
{
    DWORD session;

    if (buffer == NULL || bytesReturned == NULL) {             /* Windows XP checks this first */
        SetLastError(EXWTS_ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    if (!AnsweredHere(server)) {
        PFN_QuerySessionInformationW native =
            (PFN_QuerySessionInformationW)NativeWtsRoutine(NativeQuerySessionInformationW);
        if (native == NULL) { SetLastError(EXWTS_ERROR_INVALID_PARAMETER); return FALSE; }
        return native(server, sessionId, infoClass, buffer, bytesReturned);
    }
    session = sessionId == WTS_CURRENT_SESSION_ ? CallerSession() : sessionId;
    if (infoClass == WtsSessionId) return AnswerDword(session, buffer, bytesReturned);   /* never looked up */
    if (infoClass >= WtsXpClassCount) return FALSE;            /* the last error untouched */
    if (session != EXWTS_CONSOLE_SESSION_ID) {
        SetLastError(EXWTS_ERROR_CTX_WINSTATION_NOT_FOUND);
        return FALSE;
    }
    return QueryConsoleSession(sessionId, infoClass, buffer, bytesReturned);
}

BOOL WINAPI ExAdvapiWTSQuerySessionInformationA(HANDLE server, DWORD sessionId, DWORD infoClass,
                                                LPSTR *buffer, DWORD *bytesReturned)
{
    LPWSTR wideAnswer = NULL;
    DWORD wideBytes = 0;
    LPSTR ansiAnswer;
    int ansiBytes;

    if (buffer == NULL || bytesReturned == NULL) {
        SetLastError(EXWTS_ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    if (!AnsweredHere(server)) {
        PFN_QuerySessionInformationA native =
            (PFN_QuerySessionInformationA)NativeWtsRoutine(NativeQuerySessionInformationA);
        if (native == NULL) { SetLastError(EXWTS_ERROR_INVALID_PARAMETER); return FALSE; }
        return native(server, sessionId, infoClass, buffer, bytesReturned);
    }
    if (!ExAdvapiWTSQuerySessionInformationW(server, sessionId, infoClass, &wideAnswer, &wideBytes))
        return FALSE;
    if (!IsTextClass(infoClass)) {                 /* numbers and structures: the same bytes */
        *buffer = (LPSTR)wideAnswer;
        *bytesReturned = wideBytes;
        return TRUE;
    }
    /* The string in the ANSI code page, its buffer sized by the conversion
       (a double-byte character takes two bytes), the NUL counted. */
    ansiBytes = WideCharToMultiByte(EXWTS_CP_ACP, 0, wideAnswer, -1, NULL, 0, NULL, NULL);
    ansiAnswer = ansiBytes > 0 ? (LPSTR)LocalAlloc(EXWTS_LMEM_ZEROINIT, (SIZE_T)ansiBytes) : NULL;
    if (ansiAnswer == NULL ||
        WideCharToMultiByte(EXWTS_CP_ACP, 0, wideAnswer, -1, ansiAnswer, ansiBytes, NULL, NULL) != ansiBytes) {
        if (ansiAnswer != NULL) LocalFree(ansiAnswer);
        LocalFree(wideAnswer);
        SetLastError(EXWTS_ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    LocalFree(wideAnswer);
    *buffer = ansiAnswer;
    *bytesReturned = (DWORD)ansiBytes;
    return TRUE;
}
