/*============================================================================
 * exsvchost_wmihost.c -- when a WMI provider host has been ended, whoever listens to
 *                        the events of its providers goes on getting them.
 *
 * WHY
 * The providers of Windows XP's WMI classes run in a process of their own,
 * ExWmiPrv.exe (modules/exwmiprv). When an error of a provider ends it, or somebody
 * does, Windows 2000's WMI service starts another one as soon as it asks a provider
 * for something. But nobody asks a provider of events: it tells. Those who listen
 * would wait for ever, and nothing would say why.
 *
 * WHAT WINDOWS XP DOES
 * Its service watches its provider hosts. When one has ended it loads the event
 * providers that were in it again, with all the queries there are (seen on Windows XP
 * SP3: wmiprvse.exe ended under a listener for RegistryKeyChangeEvent, who gets the
 * next event as if nothing had happened).
 *
 * HOW IT IS DONE HERE
 * The host leaves a note in the registry as long as it runs (include/exwmihostnote.h).
 * A thread of this service waits for the process that is noted. When it has ended and
 * the note is still there, or when the next host has found it there and says so, the
 * thread runs "ExWmiPrv.exe /revive", which makes the WMI service load those providers
 * again and tell them all its queries (exwmiprv_revive.c).
 *
 * Only then: for a moment the events of a provider that is loaded again go to nobody.
 * And not at once: Windows may be shutting down, and then this service is about to be
 * told so. A provider that ends its host again and again gets more and more time in
 * between.
 *============================================================================*/
#include "excore.h"
#include "exwmihostnote.h"
#include "exwmiruns.h"

typedef HANDLE HKEY;

typedef struct {                                 /* STARTUPINFOW */
    DWORD  size;
    LPWSTR reserved, desktop, title;
    DWORD  x, y, width, height, characterColumns, characterRows, fillAttribute, flags;
    WORD   showWindow, reservedBytes;
    BYTE  *reservedData;
    HANDLE standardInput, standardOutput, standardError;
} STARTUP_INFORMATION;
typedef struct { HANDLE process, thread; DWORD processId, threadId; } PROCESS_STARTED;            /* PROCESS_INFORMATION */

__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR directory, UINT characters);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR program, LPWSTR commandLine, PVOID processSecurity,
                                                    PVOID threadSecurity, BOOL inheritHandles, DWORD flags, PVOID environment,
                                                    LPCWSTR directory, STARTUP_INFORMATION *startup, PROCESS_STARTED *started);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD access, BOOL inherit, DWORD processId);
__declspec(dllimport) BOOL    WINAPI GetProcessTimes(HANDLE process, FILETIME *created, FILETIME *ended, FILETIME *kernel, FILETIME *user);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stack, DWORD (WINAPI *routine)(PVOID), PVOID parameter,
                                                  DWORD flags, DWORD *threadId);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *objects, BOOL waitForAll, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *opened);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, DWORD *reserved, DWORD *type, BYTE *data, DWORD *bytes);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HKEY key, LPCWSTR name, DWORD reserved, DWORD type, const BYTE *data, DWORD bytes);
__declspec(dllimport) LONG    WINAPI RegDeleteKeyW(HKEY key, LPCWSTR subKey);
__declspec(dllimport) LONG    WINAPI RegNotifyChangeKeyValue(HKEY key, BOOL subtree, DWORD filter, HANDLE event, BOOL asynchronous);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);

#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_                0x0001UL
#define KEY_SET_VALUE_                  0x0002UL
#define KEY_NOTIFY_                     0x0010UL
#define REG_BINARY_                     3UL
#define REG_NOTIFY_CHANGE_NAME_         0x0001UL
#define REG_NOTIFY_CHANGE_LAST_SET_     0x0004UL
#define SYNCHRONIZE_                    0x00100000UL
#define PROCESS_QUERY_INFORMATION_      0x0400UL
#define CREATE_NO_WINDOW_               0x08000000UL
#define WAIT_OBJECT_0_                  0UL
#define WAIT_TIMEOUT_                   258UL
#define INFINITE_                       0xFFFFFFFFUL

/* The project's key: the note is a key in it. */
static const WCHAR kExWrapperKey[] = L"SOFTWARE\\ExWrapper";

/* The pause before the providers are loaded again. It is there for a provider that ends its
   host again and again: so many ends have the short one, and with each more it is twice as
   long. For every minute a host has lived, one end is forgotten. */
#define FIRST_PAUSE_MS                  1000
#define LAST_PAUSE_MS                   60000
#define ENDS_WITH_FIRST_PAUSE           10
#define ENDS_AT_MOST                    (ENDS_WITH_FIRST_PAUSE + 6)     /* the pause does not grow any more */
#define FORGET_AN_END_MS                60000
#define REVIVAL_LIMIT_MS                120000
#define STOP_WAIT_MS                    5000

static HANDLE g_hostThread;
static HANDLE g_stopEvent;                       /* the service's; owned by exsvchost.c */

/*----------------------------------------------------------------------------
 * The note.
 *--------------------------------------------------------------------------*/
static BOOL ReadNote(EXWMI_HOST_NOTE *note)
{
    DWORD type = 0, bytes = sizeof(*note);
    HKEY key;
    LONG result;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, EXWMI_HOST_NOTE_KEY, 0, KEY_QUERY_VALUE_, &key) != 0) return FALSE;
    result = RegQueryValueExW(key, EXWMI_HOST_NOTE_VALUE, NULL, &type, (BYTE *)note, &bytes);
    RegCloseKey(key);
    return result == 0 && type == REG_BINARY_ && bytes == sizeof(*note);
}

/* The note is taken away, or it says from now on that no query is missing; unless another
   host has made it its own in the meantime. */
static void SettleNote(const EXWMI_HOST_NOTE *settled, BOOL hasEnded)
{
    EXWMI_HOST_NOTE note;
    HKEY key;
    if (!ReadNote(&note) || !ExIsSameWmiHost(&note, settled)) return;
    if (hasEnded) {
        RegDeleteKeyW(HKEY_LOCAL_MACHINE_, EXWMI_HOST_NOTE_KEY);
    } else if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, EXWMI_HOST_NOTE_KEY, 0, KEY_SET_VALUE_, &key) == 0) {
        note.MissesQueries = 0;
        RegSetValueExW(key, EXWMI_HOST_NOTE_VALUE, 0, REG_BINARY_, (const BYTE *)&note, sizeof(note));
        RegCloseKey(key);
    }
}

/* The noted process; NULL when it has ended. (It can be opened longer than it runs: as long
   as anybody has a handle to it.) */
static HANDLE OpenHost(const EXWMI_HOST_NOTE *note)
{
    HANDLE process = OpenProcess(SYNCHRONIZE_ | PROCESS_QUERY_INFORMATION_, FALSE, note->ProcessId);
    FILETIME created, unused;
    if (process == NULL) return NULL;
    if (GetProcessTimes(process, &created, &unused, &unused, &unused) && created.dwLowDateTime == note->StartedLow &&
        created.dwHighDateTime == note->StartedHigh && WaitForSingleObject(process, 0) == WAIT_TIMEOUT_) return process;
    CloseHandle(process);
    return NULL;
}

/*----------------------------------------------------------------------------
 * The event providers loaded again.
 *--------------------------------------------------------------------------*/
/* "<system directory>\wbem\ExWmiPrv.exe" /revive, to its end or this service's. */
static void RunRevival(void)
{
    static const WCHAR name[] = L"\\wbem\\ExWmiPrv.exe", option[] = L"\" /revive";
    WCHAR program[MAX_PATH + sizeof(name) / sizeof(WCHAR)], commandLine[MAX_PATH + 48];
    DWORD length = GetSystemDirectoryW(program, MAX_PATH), index;
    STARTUP_INFORMATION startup;
    PROCESS_STARTED started;
    HANDLE ends[2];

    if (length == 0 || length >= MAX_PATH) return;
    for (index = 0; name[index] != 0; index++) program[length++] = name[index];
    program[length] = 0;
    commandLine[0] = '"';
    for (index = 0; index < length; index++) commandLine[1 + index] = program[index];
    for (index = 0; index < sizeof(option) / sizeof(WCHAR); index++) commandLine[1 + length + index] = option[index];

    for (index = 0; index < sizeof(startup); index++) ((BYTE *)&startup)[index] = 0;
    startup.size = sizeof(startup);
    if (!CreateProcessW(program, commandLine, NULL, NULL, FALSE, CREATE_NO_WINDOW_, NULL, NULL, &startup, &started)) return;
    ends[0] = started.process;
    ends[1] = g_stopEvent;
    WaitForMultipleObjects(2, ends, FALSE, REVIVAL_LIMIT_MS);
    CloseHandle(started.thread);
    CloseHandle(started.process);
}

/* What there is to do for a host that has been ended (`hasEnded`), or for the one behind it,
   after a pause. FALSE: this service is to stop. */
static BOOL SeeToQueries(const EXWMI_HOST_NOTE *note, BOOL hasEnded, DWORD pause)
{
    EXWMI_HOST_NOTE there;
    BOOL isThere;
    if (WaitForSingleObject(g_stopEvent, pause) != WAIT_TIMEOUT_) return FALSE;
    /* The note of one that has ended goes first: the next host is told everything now. So is
       one that has come during the pause; its note says until then that it misses queries. */
    if (hasEnded) SettleNote(note, TRUE);
    isThere = ReadNote(&there);
    if (ExIsWmiRunning()) RunRevival();                         /* else nobody listens: the program would start the service */
    if (isThere) SettleNote(&there, FALSE);
    return WaitForSingleObject(g_stopEvent, 0) == WAIT_TIMEOUT_;
}

/*----------------------------------------------------------------------------
 * The thread.
 *--------------------------------------------------------------------------*/
/* One more host has ended, `lived` milliseconds after the providers were loaded the last time. */
static DWORD PauseAfter(DWORD *ends, DWORD lived)
{
    DWORD forgotten = lived / FORGET_AN_END_MS, pause = FIRST_PAUSE_MS, index;
    *ends = *ends > forgotten ? *ends - forgotten + 1 : 1;
    if (*ends > ENDS_AT_MOST) *ends = ENDS_AT_MOST;
    for (index = ENDS_WITH_FIRST_PAUSE; index < *ends; index++) pause *= 2;
    return pause < LAST_PAUSE_MS ? pause : LAST_PAUSE_MS;
}

static DWORD WINAPI WatchHosts(PVOID parameter)
{
    HANDLE changed = CreateEventW(NULL, FALSE, FALSE, NULL), host = NULL;
    BOOL goesOn = changed != NULL, isWatching = FALSE;
    DWORD ends = 0, loadedAt = GetTickCount();
    HKEY key;
    (void)parameter;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kExWrapperKey, 0, KEY_NOTIFY_, &key) != 0) goesOn = FALSE;
    while (goesOn) {
        EXWMI_HOST_NOTE note;
        /* first the watch, then the look: a note that comes in between is not missed */
        if (!isWatching && RegNotifyChangeKeyValue(key, TRUE, REG_NOTIFY_CHANGE_NAME_ | REG_NOTIFY_CHANGE_LAST_SET_, changed, TRUE) != 0) break;
        isWatching = TRUE;
        if (host != NULL) CloseHandle(host);
        host = NULL;
        if (ReadNote(&note) && ((host = OpenHost(&note)) == NULL || note.MissesQueries != 0)) {
            goesOn = SeeToQueries(&note, host == NULL, PauseAfter(&ends, GetTickCount() - loadedAt));
            loadedAt = GetTickCount();
        } else {
            HANDLE any[3] = { g_stopEvent, changed, host };
            DWORD event = WaitForMultipleObjects(host != NULL ? 3 : 2, any, FALSE, INFINITE_);
            if (event == WAIT_OBJECT_0_ + 1) isWatching = FALSE;
            else if (event != WAIT_OBJECT_0_ + 2) goesOn = FALSE;
        }
    }
    if (host != NULL) CloseHandle(host);
    if (changed != NULL) CloseHandle(changed);
    return 0;
}

void ExsStartWmiHostWatch(HANDLE stopEvent)
{
    DWORD threadId;
    g_stopEvent = stopEvent;
    g_hostThread = CreateThread(NULL, 0, WatchHosts, NULL, 0, &threadId);
}

/* Called with the stop event set, before it is closed. */
void ExsStopWmiHostWatch(void)
{
    if (g_hostThread == NULL) return;
    WaitForSingleObject(g_hostThread, STOP_WAIT_MS);
    CloseHandle(g_hostThread);
    g_hostThread = NULL;
}
