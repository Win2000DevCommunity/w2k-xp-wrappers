/*===========================================================================
  exwmiprv_restart_hostdriver.c -- WMI's service started again after its
  libraries have been registered anew (modules/exwmiprv/exwmiprv_restart.c),
  on the build host: exwmiprv_restart_hosttest.py builds this and runs it.

  The unit is part of this file. Around it is a model of the registry's two
  values, of the service controller and of the service's process, with a clock
  that Sleep and WaitForSingleObject turn on. Each case says what the
  registration changes and how the service behaves, and what must have happened
  in the end; the model itself refuses what Windows refuses, and counts handles.

  Output: lines "FAIL ..." and "RESULT checks failures".
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../modules/exwmiprv/exwmiprv_restart.c"

#define NEVER               0xFFFFFFFFu
#define THE_CONTROLLER      ((HANDLE)(ULONG_PTR)0x100u)
#define THE_SERVICE         ((HANDLE)(ULONG_PTR)0x200u)
#define THE_PROCESS         ((HANDLE)(ULONG_PTR)0x300u)
#define THE_KEY             0x400u                          /* + which class */
#define WAIT_TIMEOUT_       258u
#define STATE_STOP_PENDING  3UL

/*---------------------------------------------------------------------------
  The machine.
---------------------------------------------------------------------------*/
typedef struct {
    const char *Name;
    LPCWSTR Before[CLASSES_OF_THE_SERVICE], After[CLASSES_OF_THE_SERVICE];     /* NULL: no such key */
    DWORD   State;                  /* when the registration is through */
    DWORD   StartsWithin;           /* ms: how long it is START_PENDING */
    BOOL    RefusesStop, HasNoController;
    DWORD   StopsWithin;            /* ms: how long it is STOP_PENDING */
    DWORD   ProcessStaysFor;        /* ms after that */
    /* what must have come of it */
    DWORD   Stops, Starts, StateAtTheEnd;
} CASE;

static const CASE *g_case;
static BOOL  g_isRegistered;                                /* After counts now */
static DWORD g_now, g_state, g_changesAt, g_processEndsAt;
static DWORD g_stops, g_starts, g_controllerAsked;
static int   g_openHandles;
static long  g_checks, g_failures;

static void Check(BOOL isRight, const char *what)
{
    g_checks++;
    if (isRight) return;
    g_failures++;
    printf("FAIL %s: %s\n", g_case->Name, what);
}

/* What has happened by now. */
static void Settle(void)
{
    if (g_changesAt == NEVER || g_now < g_changesAt) return;
    if (g_state == SERVICE_STATE_START_PENDING) g_state = SERVICE_STATE_RUNNING;
    else if (g_state == STATE_STOP_PENDING) {
        g_state = SERVICE_STATE_STOPPED;
        g_processEndsAt = g_case->ProcessStaysFor == NEVER ? NEVER : g_changesAt + g_case->ProcessStaysFor;
    }
    g_changesAt = NEVER;
}

void Sleep(DWORD milliseconds)
{
    Check(milliseconds != 0, "it waits without waiting");
    g_now += milliseconds;
    Settle();
}

static LPCWSTR Server(DWORD index) { return g_isRegistered ? g_case->After[index] : g_case->Before[index]; }

LONG RegOpenKeyExW(HKEY root, LPCWSTR name, DWORD options, DWORD access, HKEY *opened)
{
    DWORD index;
    (void)options;
    Check(root == HKEY_LOCAL_MACHINE_ && access == KEY_QUERY_VALUE_, "another key than one to read");
    for (index = 0; index < CLASSES_OF_THE_SERVICE; index++) if (name == kServerKeys[index]) break;
    if (index == CLASSES_OF_THE_SERVICE || Server(index) == NULL) return 2;
    g_openHandles++;
    *opened = (HKEY)(ULONG_PTR)(THE_KEY + index);
    return 0;
}

LONG RegQueryValueExW(HKEY key, LPCWSTR name, PDWORD reserved, PDWORD type, BYTE *data, PDWORD bytes)
{
    LPCWSTR text = Server((DWORD)(ULONG_PTR)key - THE_KEY);
    DWORD length = 0;
    (void)reserved;
    Check(name == NULL, "another value than the default one");
    while (text[length] != 0) length++;
    length = (length + 1) * sizeof(WCHAR);
    if (length > *bytes) return 234;                        /* ERROR_MORE_DATA */
    memcpy(data, text, length);
    *type = 1;
    *bytes = length;
    return 0;
}

LONG RegCloseKey(HKEY key) { (void)key; g_openHandles--; return 0; }

HANDLE OpenSCManagerW(LPCWSTR machine, LPCWSTR database, DWORD access)
{
    g_controllerAsked++;
    Check(machine == NULL && database == NULL && access == SC_MANAGER_CONNECT_, "more of the controller than needed");
    if (g_case->HasNoController) return NULL;
    g_openHandles++;
    return THE_CONTROLLER;
}

HANDLE OpenServiceW(HANDLE controller, LPCWSTR name, DWORD access)
{
    static const WCHAR expected[] = L"WinMgmt";
    Check(controller == THE_CONTROLLER && memcmp(name, expected, sizeof(expected)) == 0, "another service");
    Check((access & ~(SERVICE_QUERY_STATUS_ | SERVICE_START_ | SERVICE_STOP_)) == 0, "more of the service than needed");
    g_openHandles++;
    return THE_SERVICE;
}

BOOL CloseServiceHandle(HANDLE handle) { Check(handle == THE_CONTROLLER || handle == THE_SERVICE, "closes what it has not"); g_openHandles--; return TRUE; }
BOOL CloseHandle(HANDLE handle) { Check(handle == THE_PROCESS, "closes what it has not"); g_openHandles--; return TRUE; }

BOOL QueryServiceStatus(HANDLE service, SERVICE_STATUS_ *status)
{
    Check(service == THE_SERVICE, "asks for another service");
    memset(status, 0, sizeof(*status));
    status->State = g_state;
    return TRUE;
}

BOOL ControlService(HANDLE service, DWORD control, SERVICE_STATUS_ *status)
{
    Check(service == THE_SERVICE && control == SERVICE_CONTROL_STOP_, "another control");
    Check(g_state == SERVICE_STATE_RUNNING, "stops a service that does not run yet");
    if (g_case->RefusesStop || g_state != SERVICE_STATE_RUNNING) return FALSE;
    g_stops++;
    g_state = STATE_STOP_PENDING;
    g_changesAt = g_case->StopsWithin == NEVER ? NEVER : g_now + g_case->StopsWithin;
    Settle();
    return QueryServiceStatus(service, status);
}

/* A process that has not ended holds WMI's database: the next one would not come up. */
BOOL StartServiceW(HANDLE service, DWORD count, LPCWSTR *arguments)
{
    Check(service == THE_SERVICE && count == 0 && arguments == NULL, "another start");
    Check(g_state == SERVICE_STATE_STOPPED, "starts a service that has not stopped");
    if (g_case->ProcessStaysFor != NEVER) Check(g_now >= g_processEndsAt, "starts it before its process is gone");
    if (g_state != SERVICE_STATE_STOPPED) return FALSE;
    g_starts++;
    g_state = SERVICE_STATE_START_PENDING;
    g_changesAt = g_now + 3000;
    return TRUE;
}

/* (exwmiprv_service.c) */
HANDLE ProcessOfTheService(void)
{
    if (g_state == SERVICE_STATE_STOPPED) return NULL;
    g_openHandles++;
    return THE_PROCESS;
}

DWORD WaitForSingleObject(HANDLE object, DWORD milliseconds)
{
    Check(object == THE_PROCESS && milliseconds != 0xFFFFFFFFu, "waits for something else, or for ever");
    if (g_state == SERVICE_STATE_STOPPED && g_processEndsAt != NEVER && g_processEndsAt <= g_now + milliseconds) {
        if (g_processEndsAt > g_now) g_now = g_processEndsAt;
        return 0;
    }
    g_now += milliseconds;
    return WAIT_TIMEOUT_;
}

/* Two names are compared with it where they have other letters than the 26; the paths here have none. */
int LCMapStringW(DWORD locale, DWORD flags, LPCWSTR text, int length, LPWSTR mapped, int room)
{
    (void)locale; (void)flags; (void)text; (void)length; (void)mapped; (void)room;
    abort();
}

/*---------------------------------------------------------------------------
  The cases.
---------------------------------------------------------------------------*/
#define WINDOWS_LOCATOR     L"C:\\WINNT\\system32\\wbem\\wbemprox.dll"
#define WINDOWS_EVENTS      L"C:\\WINNT\\system32\\wbem\\wbemess.dll"
#define OURS                L"C:\\WINNT\\system32\\wbem\\ExWbem.dll"
#define OURS_WRITTEN_SMALL  L"c:\\winnt\\SYSTEM32\\wbem\\exwbem.DLL"

static const CASE kCases[] = {
    { "nothing is another", { OURS, OURS }, { OURS, OURS }, SERVICE_STATE_RUNNING, 0, FALSE, FALSE, 0, 0, 0, 0, SERVICE_STATE_RUNNING },
    { "the same file, written in another way", { OURS_WRITTEN_SMALL, OURS }, { OURS, OURS }, SERVICE_STATE_RUNNING, 0, FALSE, FALSE, 0, 0, 0, 0, SERVICE_STATE_RUNNING },
    { "the event system is another", { OURS, WINDOWS_EVENTS }, { OURS, OURS }, SERVICE_STATE_RUNNING, 0, FALSE, FALSE, 0, 0, 1, 1, SERVICE_STATE_RUNNING },
    { "the locator is another", { WINDOWS_LOCATOR, OURS }, { OURS, OURS }, SERVICE_STATE_RUNNING, 0, FALSE, FALSE, 700, 0, 1, 1, SERVICE_STATE_RUNNING },
    { "both, and the service takes its time", { WINDOWS_LOCATOR, WINDOWS_EVENTS }, { OURS, OURS }, SERVICE_STATE_RUNNING, 0, FALSE, FALSE, 20000, 4000, 1, 1, SERVICE_STATE_RUNNING },
    { "nothing was registered", { NULL, NULL }, { OURS, OURS }, SERVICE_STATE_RUNNING, 0, FALSE, FALSE, 500, 100, 1, 1, SERVICE_STATE_RUNNING },
    { "it is still starting", { OURS, WINDOWS_EVENTS }, { OURS, OURS }, SERVICE_STATE_START_PENDING, 9000, FALSE, FALSE, 500, 100, 1, 1, SERVICE_STATE_RUNNING },
    { "it starts for ever", { OURS, WINDOWS_EVENTS }, { OURS, OURS }, SERVICE_STATE_START_PENDING, NEVER, FALSE, FALSE, 0, 0, 0, 0, SERVICE_STATE_START_PENDING },
    { "it does not run", { OURS, WINDOWS_EVENTS }, { OURS, OURS }, SERVICE_STATE_STOPPED, 0, FALSE, FALSE, 0, 0, 0, 0, SERVICE_STATE_STOPPED },
    { "another service needs it", { OURS, WINDOWS_EVENTS }, { OURS, OURS }, SERVICE_STATE_RUNNING, 0, TRUE, FALSE, 0, 0, 0, 0, SERVICE_STATE_RUNNING },
    { "it stops for ever", { OURS, WINDOWS_EVENTS }, { OURS, OURS }, SERVICE_STATE_RUNNING, 0, FALSE, FALSE, NEVER, 0, 1, 0, STATE_STOP_PENDING },
    { "its process does not end", { OURS, WINDOWS_EVENTS }, { OURS, OURS }, SERVICE_STATE_RUNNING, 0, FALSE, FALSE, 500, NEVER, 1, 1, SERVICE_STATE_RUNNING },
    { "no controller answers", { OURS, WINDOWS_EVENTS }, { OURS, OURS }, SERVICE_STATE_RUNNING, 0, FALSE, TRUE, 0, 0, 0, 0, SERVICE_STATE_RUNNING },
};

int main(void)
{
    SERVICE_LIBRARIES before;
    BOOL isAnother;
    DWORD index, which;
    for (index = 0; index < sizeof(kCases) / sizeof(kCases[0]); index++) {
        g_case = &kCases[index];
        g_isRegistered = FALSE;
        g_now = 0;
        g_stops = g_starts = g_controllerAsked = 0;
        g_openHandles = 0;
        g_processEndsAt = NEVER;
        g_state = g_case->State;
        g_changesAt = g_state == SERVICE_STATE_START_PENDING ? g_case->StartsWithin : NEVER;
        NoteServiceLibraries(&before);
        g_isRegistered = TRUE;
        RestartServiceWithOtherLibraries(&before);
        for (isAnother = FALSE, which = 0; which < CLASSES_OF_THE_SERVICE; which++)
            if (g_case->Before[which] == NULL || !ExWmiSameName(g_case->Before[which], g_case->After[which])) isAnother = TRUE;
        Check((g_controllerAsked != 0) == isAnother, "the service is looked at when nothing has changed, or not when something has");
        Check(g_stops == g_case->Stops, "how often it was stopped");
        Check(g_starts == g_case->Starts, "how often it was started");
        Check(g_state == g_case->StateAtTheEnd, "its state at the end");
        Check(g_openHandles == 0, "a handle stays open");
        Check(g_now <= 3 * 60000, "it takes longer than three minutes");
    }
    printf("RESULT %ld %ld\n", g_checks, g_failures);
    return 0;
}
