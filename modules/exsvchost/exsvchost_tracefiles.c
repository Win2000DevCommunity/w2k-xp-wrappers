/*============================================================================
 * exsvchost_tracefiles.c -- an event trace session with several files goes on in the
 *                           next one when one is full.
 *
 * WHAT WINDOWS XP DOES
 * --------------------
 * A session begun with EVENT_TRACE_FILE_MODE_NEWFILE and the name "trace%d.etl" writes
 * trace1.etl until that has its MaximumFileSize, then trace2.etl and so on. The logger in
 * the kernel does it between two buffers: it makes the next file, completes the header of
 * the full one (WmipFlushBuffer, WmipFinalizeHeader of ntoskrnl.exe 5.1.2600.5512) and
 * goes on.
 *
 * ON WINDOWS 2000
 * ---------------
 * The logger does not know this mode, and a file of it has no limit. It can go on in another
 * file, though, when UpdateTrace gives it one.
 *
 * HOW IT IS DONE HERE
 * -------------------
 * StartTrace notes such a session (modules/exadvapi/exadvapi_tracestart.c, and
 * include/extracefiles.h for the note). As long as there are notes, a thread of this service
 * looks four times a second how much each session has written, gives one whose file is full
 * its next file and completes the header of the full one (exadvapi_tracefiles.c; StopTrace
 * does it for the last one). A file can become larger than on Windows XP by what the session
 * writes in that time; no event is lost.
 *============================================================================*/
#include "extracefiles.h"
#include "../exadvapi/exadvapi_tracereader.h"

typedef HANDLE HKEY;

__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stack, DWORD (WINAPI *routine)(PVOID), PVOID parameter,
                                                  DWORD flags, DWORD *threadId);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *objects, BOOL waitForAll, DWORD milliseconds);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HKEY key, LPCWSTR subKey, DWORD reserved, LPWSTR className, DWORD options, DWORD access,
                                                     PVOID security, HKEY *result, DWORD *disposition);
__declspec(dllimport) LONG    WINAPI RegEnumValueW(HKEY key, DWORD index, LPWSTR name, DWORD *nameCharacters, DWORD *reserved, DWORD *type,
                                                   BYTE *data, DWORD *bytes);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HKEY key, LPCWSTR name, DWORD reserved, DWORD type, const BYTE *data, DWORD bytes);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HKEY key, LPCWSTR name);
__declspec(dllimport) LONG    WINAPI RegNotifyChangeKeyValue(HKEY key, BOOL subtree, DWORD filter, HANDLE event, BOOL asynchronous);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);
__declspec(dllimport) ULONG   WINAPI ControlTraceW(ULONGLONG sessionHandle, LPCWSTR sessionName, PVOID properties, ULONG controlCode);

#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_                0x0001UL
#define KEY_SET_VALUE_                  0x0002UL
#define KEY_NOTIFY_                     0x0010UL
#define REG_OPTION_VOLATILE_            1UL
#define REG_BINARY_                     3UL
#define REG_NOTIFY_CHANGE_LAST_SET_     0x0004UL
#define WAIT_OBJECT_0_                  0UL
#define WAIT_TIMEOUT_                   258UL
#define INFINITE_                       0xFFFFFFFFUL

#define LOOK_AGAIN_MS                   250
#define STOP_WAIT_MS                    5000

/* A session's properties with room for its names. */
typedef struct {
    EXTR_SESSION_PROPERTIES Is;
    WCHAR Name[EXTF_NAME_CHARACTERS], File[EXTF_NAME_CHARACTERS];
} NAMED_SESSION;

static HANDLE g_filesThread;
static HANDLE g_stopEvent;                          /* the service's; owned by exsvchost.c */

/* The thread's own; too large for its stack. */
static WCHAR         g_sessionName[EXTF_NAME_CHARACTERS], g_nextFile[EXTF_NAME_CHARACTERS];
static EXTF_SESSION  g_noted;
static NAMED_SESSION g_session, g_change;

/*----------------------------------------------------------------------------
 * One session.
 *--------------------------------------------------------------------------*/
static BOOL IsSameText(LPCWSTR first, LPCWSTR second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

static void Prepare(NAMED_SESSION *session)
{
    BYTE volatile *at = (BYTE volatile *)session, *end = at + sizeof(*session);
    while (at != end) *at++ = 0;
    session->Is.WnodeBufferSize = sizeof(*session);
    session->Is.WnodeFlags = EXTR_WNODE_TRACED_GUID;
    session->Is.LoggerNameOffset = (ULONG)((BYTE *)session->Name - (BYTE *)session);
    session->Is.LogFileNameOffset = (ULONG)((BYTE *)session->File - (BYTE *)session);
}

/* The session goes on in g_nextFile. */
static BOOL ChangeFile(void)
{
    ULONG index = 0;
    Prepare(&g_change);
    g_change.Is.LogFileMode = g_session.Is.LogFileMode;         /* what can be changed besides stays as it is */
    g_change.Is.EnableFlags = g_session.Is.EnableFlags;
    g_change.Is.Guid = g_session.Is.Guid;
    do g_change.File[index] = g_nextFile[index]; while (g_nextFile[index++] != 0);
    return ControlTraceW(0, g_sessionName, &g_change, EXTR_CONTROL_UPDATE) == EXTR_ERROR_SUCCESS;
}

/* The one noted in g_noted under g_sessionName. FALSE: its note is of no use any more. */
static BOOL LookAfterSession(HKEY key, DWORD noteBytes)
{
    ULONG error;
    if (!ExTraceFileName(g_noted.Pattern, g_noted.Number, g_nextFile, EXTF_NAME_CHARACTERS)) return FALSE;
    Prepare(&g_session);
    error = ControlTraceW(0, g_sessionName, &g_session, EXTR_CONTROL_QUERY);
    if (error != EXTR_ERROR_SUCCESS) return error != EXTR_ERROR_WMI_INSTANCE_NOT_FOUND;         /* it has ended */
    /* Another one has the name now, or somebody has given this one a file of his own. */
    if ((g_session.Is.LogFileMode & EXTR_MODE_FILE_NEWFILE) == 0 || g_session.Is.MaximumFileSize == 0 ||
        !IsSameText(g_session.File, g_nextFile)) return FALSE;
    if (((ULONGLONG)g_session.Is.BuffersWritten * g_session.Is.BufferSizeInKilobytes) >> 10 < g_session.Is.MaximumFileSize) return TRUE;
    if (!ExTraceFileName(g_noted.Pattern, g_noted.Number + 1, g_nextFile, EXTF_NAME_CHARACTERS)) return FALSE;
    if (!ChangeFile()) return TRUE;                             /* no room, perhaps; it goes on as it is until then */
    g_noted.Number++;
    RegSetValueExW(key, g_sessionName, 0, REG_BINARY_, (const BYTE *)&g_noted, noteBytes);
    ExTraceCompleteHeader(g_session.File, &g_session.Is);
    return TRUE;
}

/* Every noted session. FALSE: there is none. */
static BOOL LookAfterAll(HKEY key)
{
    DWORD index = 0;
    for (;;) {
        DWORD characters = EXTF_NAME_CHARACTERS, bytes = sizeof(g_noted), type = 0;
        LONG error = RegEnumValueW(key, index, g_sessionName, &characters, NULL, &type, (BYTE *)&g_noted, &bytes);
        BOOL isRight = error == 0 && type == REG_BINARY_ && bytes >= EXTF_SESSION_BYTES(1) && bytes % sizeof(WCHAR) == 0 &&
                       g_noted.Pattern[(bytes - sizeof(DWORD)) / sizeof(WCHAR) - 1] == 0;
        if (error != 0 && error != (LONG)234 /* ERROR_MORE_DATA */) return index != 0;
        if (isRight && LookAfterSession(key, bytes)) index++;
        else if (RegDeleteValueW(key, g_sessionName) != 0) index++;
    }
}

/*----------------------------------------------------------------------------
 * The thread.
 *--------------------------------------------------------------------------*/
static DWORD WINAPI LookAfterFiles(PVOID parameter)
{
    HANDLE any[2] = { g_stopEvent, CreateEventW(NULL, FALSE, FALSE, NULL) };
    BOOL goesOn = any[1] != NULL, isWatching = FALSE, hasSessions;
    HKEY key = NULL;
    (void)parameter;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE_, EXTF_SESSIONS_KEY, 0, NULL, REG_OPTION_VOLATILE_, KEY_QUERY_VALUE_ | KEY_SET_VALUE_ | KEY_NOTIFY_,
                        NULL, &key, NULL) != 0) goesOn = FALSE;
    while (goesOn) {
        DWORD event;
        /* first the watch, then the look: a note that comes in between is not missed */
        if (!isWatching && RegNotifyChangeKeyValue(key, FALSE, REG_NOTIFY_CHANGE_LAST_SET_, any[1], TRUE) != 0) break;
        isWatching = TRUE;
        hasSessions = LookAfterAll(key);
        event = WaitForMultipleObjects(2, any, FALSE, hasSessions ? LOOK_AGAIN_MS : INFINITE_);
        if (event == WAIT_OBJECT_0_ + 1) isWatching = FALSE;
        else if (event != WAIT_TIMEOUT_) goesOn = FALSE;
    }
    if (key != NULL) RegCloseKey(key);
    if (any[1] != NULL) CloseHandle(any[1]);
    return 0;
}

void ExsStartTraceFiles(HANDLE stopEvent)
{
    DWORD threadId;
    g_stopEvent = stopEvent;
    g_filesThread = CreateThread(NULL, 0, LookAfterFiles, NULL, 0, &threadId);
}

/* Called with the stop event set, before it is closed. */
void ExsStopTraceFiles(void)
{
    if (g_filesThread == NULL) return;
    WaitForSingleObject(g_filesThread, STOP_WAIT_MS);
    CloseHandle(g_filesThread);
    g_filesThread = NULL;
}
