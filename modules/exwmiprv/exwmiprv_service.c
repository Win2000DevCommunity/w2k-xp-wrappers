/*===========================================================================
  exwmiprv_service.c -- the WMI service the host works for, and what the host does
                        when it ends.

  WHY
  ---
  When the WMI service is stopped its process ends, without a word to the providers in
  another one. COM finds out some minutes later that nobody holds their objects any
  more. Until then they are there, beside those the next service asks for, and not every
  provider of Windows XP can bear that: each object of krnlprov.dll's reads the kernel's
  trace session, and all of them tell its events to the sink that was given last. Those
  who listen got each event twice.

  WHAT WINDOWS XP DOES
  --------------------
  Its provider hosts end with the service, within a second, and the trace session of the
  kernel's events ends, too (seen on Windows XP SP3 with "net stop winmgmt").

  HOW IT IS DONE HERE
  -------------------
  The host waits for the end of the process that the service controller names for the WMI
  service. Then it offers its classes no more -- who asks now gets another host --, takes
  the service's references to the providers away as if the service had given them back, and
  ends when the providers are gone, or have had time enough. The next service begins with
  a host of its own. Only when it was so quick that it has been given a provider here does
  this host leave its note (include/exwmihostnote.h), and ExWrapper's service has the event
  providers loaded again (exsvchost_wmihost.c).
===========================================================================*/
#include "exwmiprv.h"

#define SC_MANAGER_CONNECT_             0x0001UL
#define SERVICE_QUERY_STATUS_           0x0004UL
#define SC_STATUS_PROCESS_INFO_         0
#define WAIT_OBJECT_0_                  0u
#define SYNCHRONIZE_                    0x00100000UL
#define PROCESS_QUERY_INFORMATION_      0x0400UL

typedef struct {                                /* SERVICE_STATUS_PROCESS */
    DWORD Type, State, ControlsAccepted, ExitCode, ServiceExitCode, CheckPoint, WaitHint, ProcessId, Flags;
} SERVICE_STATE;

__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR machine, LPCWSTR database, DWORD access);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE controller, LPCWSTR name, DWORD access);
__declspec(dllimport) BOOL    WINAPI QueryServiceStatusEx(HANDLE service, INT level, BYTE *state, DWORD bytes, PDWORD needed);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE handle);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD access, BOOL inherit, DWORD processId);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stack, DWORD (WINAPI *routine)(PVOID), PVOID parameter,
                                                  DWORD flags, PDWORD threadId);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) BOOL    WINAPI GetProcessTimes(HANDLE process, LONGLONG *created, LONGLONG *ended, LONGLONG *kernel, LONGLONG *user);
__declspec(dllimport) void    WINAPI GetSystemTimeAsFileTime(LONGLONG *time);
__declspec(dllimport) void    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) HRESULT WINAPI CoInitializeEx(PVOID reserved, DWORD model);
__declspec(dllimport) void    WINAPI CoUninitialize(void);
__declspec(dllimport) HRESULT WINAPI CoDisconnectObject(PVOID object, DWORD reserved);

#define COINIT_MULTITHREADED_           0x0u
#define PROVIDERS_END_MS                15000u  /* krnlprov.dll waits ten seconds whether the kernel has something more to tell */
#define LOOK_AGAIN_MS                   20u

/*---------------------------------------------------------------------------
  The service's process.
---------------------------------------------------------------------------*/
/* 0: the service does not run. */
static DWORD ProcessIdOf(HANDLE service)
{
    SERVICE_STATE state;
    DWORD needed;
    return QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO_, (BYTE *)&state, sizeof(state), &needed) ? state.ProcessId : 0;
}

HANDLE ProcessOfTheService(void)
{
    HANDLE controller = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT_), service = NULL, process = NULL;
    DWORD processId;
    if (controller != NULL) service = OpenServiceW(controller, L"WinMgmt", SERVICE_QUERY_STATUS_);
    processId = service != NULL ? ProcessIdOf(service) : 0;
    if (processId != 0) process = OpenProcess(SYNCHRONIZE_ | PROCESS_QUERY_INFORMATION_, FALSE, processId);
    /* the number may be another process's by now; and one that has ended keeps its number as
       long as somebody has a handle to it, as this host may */
    if (process != NULL && (ProcessIdOf(service) != processId || WaitForSingleObject(process, 0) == WAIT_OBJECT_0_)) {
        CloseHandle(process);
        process = NULL;
    }
    if (service != NULL) CloseServiceHandle(service);
    if (controller != NULL) CloseServiceHandle(controller);
    return process;
}

/*---------------------------------------------------------------------------
  The providers it has been given.
---------------------------------------------------------------------------*/
static CRITICAL_SECTION_ g_givenLock;           /* for what follows */
static HOSTED_PROVIDER *g_given;
static LONGLONG g_lastGiven;                    /* when the newest one was given */

void PrepareGivenProviders(void) { InitializeCriticalSection(g_givenLock); }

/* HOSTED_PROVIDER.Gone: nobody has it any more. */
static void ForgetGiven(HOSTED_PROVIDER *hosted)
{
    HOSTED_PROVIDER **at;
    EnterCriticalSection(g_givenLock);
    for (at = &g_given; *at != NULL && *at != hosted; at = &(*at)->Next) { }
    if (*at != NULL) *at = hosted->Next;
    LeaveCriticalSection(g_givenLock);
}

void RememberGiven(HOSTED_PROVIDER *hosted)
{
    hosted->Gone = ForgetGiven;
    EnterCriticalSection(g_givenLock);
    hosted->Next = g_given;
    g_given = hosted;
    GetSystemTimeAsFileTime(&g_lastGiven);
    LeaveCriticalSection(g_givenLock);
}

BOOL HasNextServiceAsked(void)
{
    HANDLE service = ProcessOfTheService();
    LONGLONG created, unused, lastGiven;
    BOOL hasAsked;
    if (service == NULL) return FALSE;
    EnterCriticalSection(g_givenLock);
    lastGiven = g_lastGiven;
    LeaveCriticalSection(g_givenLock);
    hasAsked = !GetProcessTimes(service, &created, &unused, &unused, &unused) || lastGiven >= created;
    CloseHandle(service);
    return hasAsked;
}

/* One that has not been taken from the service yet, held for the caller; NULL: none is left. */
static HOSTED_PROVIDER *NextGiven(void)
{
    HOSTED_PROVIDER *hosted;
    EnterCriticalSection(g_givenLock);
    for (hosted = g_given; hosted != NULL; hosted = hosted->Next) {
        if (hosted->IsTakenBack) continue;
        hosted->IsTakenBack = TRUE;
        if (InterlockedIncrement(&hosted->References) > 1) break;
        InterlockedDecrement(&hosted->References);              /* it is going: its last holder waits for the lock */
    }
    LeaveCriticalSection(g_givenLock);
    return hosted;
}

static LONG volatile g_beingTakenBack;

static DWORD WINAPI TakeBack(PVOID parameter)
{
    HOSTED_PROVIDER *hosted = (HOSTED_PROVIDER *)parameter;
    CoInitializeEx(NULL, COINIT_MULTITHREADED_);
    CoDisconnectObject(&hosted->Identity, 0);
    hosted->Identity.Methods->Release(&hosted->Identity);
    CoUninitialize();
    InterlockedDecrement(&g_beingTakenBack);
    return 0;
}

/* Each on a thread of its own: one that takes its time does not hold up the others. */
void TakeProvidersBack(void)
{
    DWORD begun = GetTickCount();
    HOSTED_PROVIDER *hosted;
    while ((hosted = NextGiven()) != NULL) {
        HANDLE thread;
        InterlockedIncrement(&g_beingTakenBack);
        thread = CreateThread(NULL, 0, TakeBack, hosted, 0, NULL);
        if (thread != NULL) CloseHandle(thread);
        else TakeBack(hosted);
    }
    while ((g_beingTakenBack != 0 || g_programsAtWork != 0) && GetTickCount() - begun < PROVIDERS_END_MS) Sleep(LOOK_AGAIN_MS);
}
