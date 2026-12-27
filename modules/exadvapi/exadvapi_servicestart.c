/*===========================================================================
  exadvapi_servicestart.c -- the service controller serves programs while it is
                             still starting the automatic services.

  THE DELAY
  ---------
  Found with the network icon next to the clock. It comes from Explorer
  (netshell.dll), which asks the service "Network Connections" (Netman) for the
  list of connections. Netman starts on demand, and the demand is made as soon
  as Explorer runs -- but the icon came 20 to 30 seconds after the Start button,
  on Windows 2000 alone as with ExWrapper, wherever the network is slow to
  answer. (With ExWrapper the desktop itself is there earlier, so that the wait
  is seen.) It is the wait of every program that needs a service early: the
  dial-up services behind Internet Explorer, Windows Installer, ...

  Two rules of the service controller (services.exe) make it, both the same in
  Windows XP SP3:

  1. A service that is asked for has to wait for all automatic services.
     RStartServiceW calls ScStartServiceAndDependencies, which begins with
     EnterCriticalSection(ScServiceStartCriticalSection). The automatic start is
     one call of the same routine, without a service, and keeps the critical
     section from the first automatic service to the last. The last ones wait
     for the network: the Workstation service until every card has its address
     and the computer's and the workgroup's names are registered, after it the
     Browser and the Messenger, a name each. A name costs 3 seconds on a network
     without a WINS server, 7.5 with one that does not answer -- the network
     that VMware gives its machines is of this kind.

  2. The controller asks the Server service with its own lock held. A service
     that has something to announce on the network (SetServiceBits: the Task
     Scheduler does while Windows starts) gets to RI_ScSetServiceBitsW, which
     takes the lock on all service records for itself alone and then calls
     I_NetServerSetServiceBits, a remote procedure call to the Server service.
     While that service registers its own name with the network it answers
     nobody, for the same 3 to 7.5 seconds, and in that time nobody can as much
     as ask for a service's state. (Netman asks for that of "RemoteAccess" for
     every list of connections.) The automatic start itself stands still, too.

    routine                         5.0.2195.6700  5.0.2195.7035  5.1.2600.5512
    RStartServiceW                  01008FD7       01004EE0       01006915
    ScStartServiceAndDependencies   01007F45       01004D43       010067D9
    ScStartMarkedServices           0100834C       010046E6       010063A1
    RI_ScSetServiceBitsW            01004106       01006CBA       01008245

  WHAT IS DONE HERE
  -----------------
  Windows Vista's controller serves programs while the automatic services are
  starting. Here Windows 2000's own controller does it, with its own means:

  1. The request joins the automatic start. ScStartMarkedServices, the loop that
     starts the automatic services, goes through all service records again and
     again. A record whose start state says "start now" is started as soon as
     everything it depends on runs; when nothing is left to do, the loop pauses
     until a service changes its state. A request during the automatic start
     ends that pause, and the service's record gets that state: the controller
     starts the service on its own thread, under its own locks, by its own
     rules, among the automatic ones. The request returns with the result the
     controller has noted, as it always did. No automatic service is started
     before its load order group for this: a request that needs one whose turn
     has not come waits for that turn. Nor does the automatic start wait for the
     service of a request to report in (only for those that this one needs).

  2. The Server service is told on a thread of its own. What a service announces
     is a state, not an event: the controller passes the bits of all services
     together every time, and only the last value counts. So a thread carries
     the newest value to the Server service, and the controller waits for its
     answer only for a moment -- enough whenever that service is not busy, so
     that a refusal is still reported.

  Not every request joins. The ones below take Windows 2000's own way and wait:
     * a request with arguments (the loop starts services without any);
     * a driver, whose state in the record is brought up to date only on
       request;
     * a service that is disabled -- at all or in the hardware profile in use --
       or marked for deletion, or that needs one which is, or itself, or a load
       order group: the original knows the right answer;
     * a service that is just stopping, or that needs one which is: its stop is
       complete only when the automatic start is over (the thread that completes
       it, RemovalThread, waits for the same locks), and then it can start again;
     * a service the start must not fail for (ErrorControl severe or critical):
       a failure during the automatic start would restart the machine with its
       last known good configuration;
     * everything before the automatic start has begun and once it is over: then
       nothing waits; and once Windows shuts down: then nothing is started.

  HOW IT GETS THERE
  -----------------
  No file and no code is changed. ExCompat, which is in services.exe from the
  start (AppInit_DLLs, loaded with user32), calls ExAdvapiServiceController-
  Startup before the controller's own code runs. It points three of services.exe's
  imports at the routines below:
    RpcServerRegisterIf   The controller registers its interface ("svcctl") with
                          the RPC runtime. It is registered with a copy of its
                          table of routines, in which RStartServiceW and
                          RStartServiceA are the ones below. They see every
                          request first and hand on what they do not serve.
    WaitForSingleObject   The start loop's pause. It is the thread of the automatic
                          start itself that deals with the requests, there.
    GetProcAddress        The controller looks I_NetServerSetServiceBits up.

  The fields of the service record are those of every services.exe that a
  Windows 2000 with Service Pack 4 can have; the start routine itself shows
  whether they are (ReadStartRoutine), and a controller that looks different
  keeps its own way. So does every controller in Safe Mode, the way out of a
  Windows in which something does not work.
===========================================================================*/
#include "excore.h"

typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID parameter);

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR fileName, DWORD characters);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR directory, UINT characters);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName);
__declspec(dllimport) INT     WINAPI lstrcmpiW(LPCWSTR first, LPCWSTR second);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) BOOL    WINAPI DuplicateHandle(HANDLE sourceProcess, HANDLE source, HANDLE targetProcess,
                                                     HANDLE *target, DWORD access, BOOL inherit, DWORD options);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stack, THREAD_ROUTINE routine, PVOID parameter,
                                                  DWORD flags, DWORD *threadId);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *objects, BOOL waitForAll,
                                                            DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID memory);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options, DWORD access, HANDLE *opened);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE key);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *addend);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) LONG    WINAPI InterlockedExchangeAdd(LONG volatile *addend, LONG value);

typedef struct { ULONG_PTR parts[6]; } CRITICAL_SECTION_;             /* RTL_CRITICAL_SECTION, 24 bytes, Windows' own */
__declspec(dllimport) VOID    WINAPI InitializeCriticalSection(CRITICAL_SECTION_ *section);
__declspec(dllimport) VOID    WINAPI EnterCriticalSection(CRITICAL_SECTION_ *section);
__declspec(dllimport) VOID    WINAPI LeaveCriticalSection(CRITICAL_SECTION_ *section);

#define HKEY_LOCAL_MACHINE_             ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_READ_                       0x00020019UL
#define SYNCHRONIZE_                    0x00100000UL
#define WAIT_OBJECT_0_                  0
#define WAIT_TIMEOUT_                   258
#define INFINITE_                       0xFFFFFFFFUL
#define LMEM_ZEROINIT_                  0x0040           /* and fixed */
#define NO_ERROR_                       0
#define ERROR_SERVICE_ALREADY_RUNNING_  1056
#define SERVICE_START_ACCESS            0x0010UL         /* SERVICE_START */

/*===========================================================================
  Section 1 -- the controller's own records (services.exe 5.0.2195.6700 and
  5.0.2195.7035; names from the symbols, fields this file does not use without
  a comment).
===========================================================================*/
#define SERVICE_SIGNATURE_              0x76724573UL     /* "sErv": a service's record, and a handle to it */

/* CONTROLLER_SERVICE.state, SERVICE_STATUS's dwCurrentState. */
#define SERVICE_STATE_STOPPED           1
#define SERVICE_STATE_START_PENDING     2
#define SERVICE_STATE_STOP_PENDING      3
#define SERVICE_STATE_LAST              7                /* paused */
/* .type */
#define SERVICE_TYPE_WIN32              0x00000030UL     /* a process of its own, or a shared one; else a driver */
/* .startType and .errorControl */
#define START_TYPE_DISABLED             4
#define ERROR_CONTROL_NORMAL            1
#define ERROR_CONTROL_LAST              3                /* critical */
/* .flags */
#define SERVICE_FLAG_DELETED            0x00000001UL
#define SERVICE_FLAG_START_REQUESTED    0x00000004UL     /* one of the services the automatic start is about */

/* .startState: how far the start loop is with a service. */
#define START_STATE_NEVER               0                /* not begun */
#define START_STATE_NOW                 1                /* the loop starts it as soon as it can */
#define START_STATE_PENDING             2                /* started, and has not reported in yet */
#define START_STATE_STARTED             3
#define START_STATE_FAILED              4

/* .startError: a Windows error -- or this, while the loop has not come to a
   service that has been marked for a request. */
#define START_ERROR_NOT_YET             0xFFFFFFFFUL

/* CONTROLLER_DEPENDENCY.kind */
#define DEPENDS_ON_SERVICE              0x80             /* the other kind is a load order group */

struct CONTROLLER_SERVICE_;

typedef struct CONTROLLER_DEPENDENCY_ {
    struct CONTROLLER_DEPENDENCY_ *next;
    DWORD                          kind;
    struct CONTROLLER_SERVICE_    *service;
} CONTROLLER_DEPENDENCY;

typedef struct CONTROLLER_SERVICE_ {                     /* SERVICE_RECORD */
    struct CONTROLLER_SERVICE_ *previous, *next;         /* 00 04  the list of all services */
    LPCWSTR        name;                                 /* 08 */
    LPCWSTR        displayName;                          /* 0C */
    DWORD          resumeNumber;                         /* 10 */
    DWORD          announcedBits;                        /* 14 */
    DWORD          signature;                            /* 18     SERVICE_SIGNATURE_ */
    DWORD          useCount;                             /* 1C */
    DWORD          flags;                                /* 20     SERVICE_FLAG_... */
    PVOID          process;                              /* 24 */
    DWORD          type;                                 /* 28     SERVICE_TYPE_..., the first field of its status */
    DWORD volatile state;                                /* 2C     SERVICE_STATE_... */
    DWORD          acceptedControls;                     /* 30 */
    DWORD          exitCode;                             /* 34 */
    DWORD          ownExitCode;                          /* 38 */
    DWORD          checkPoint;                           /* 3C */
    DWORD          waitHint;                             /* 40 */
    DWORD          startType;                            /* 44     START_TYPE_... */
    DWORD          errorControl;                         /* 48     ERROR_CONTROL_... */
    DWORD          tag;                                  /* 4C */
    CONTROLLER_DEPENDENCY *dependencies;                 /* 50     what it needs */
    PVOID          startDependents;                      /* 54 */
    PVOID          stopDependents;                       /* 58 */
    LPCWSTR        dependencyNames;                      /* 5C */
    DWORD volatile startError;                           /* 60     the result of its last start */
    DWORD volatile startState;                           /* 64     START_STATE_... */
    PVOID          group;                                /* 68 */
} CONTROLLER_SERVICE;

typedef struct {                                         /* what a client's handle to a service stands for */
    DWORD               signature;                       /* 00     SERVICE_SIGNATURE_ */
    DWORD               version;                         /* 04 */
    DWORD               grantedAccess;                   /* 08 */
    CONTROLLER_SERVICE *service;                         /* 0C */
} CONTROLLER_HANDLE;

/* The compiler checks the offsets the comments promise. */
#define OFFSET_IS(type, field, offset) \
    _Static_assert(__builtin_offsetof(type, field) == (offset), #type "." #field " is not where services.exe has it")
OFFSET_IS(CONTROLLER_SERVICE, signature, 0x18);
OFFSET_IS(CONTROLLER_SERVICE, state, 0x2C);
OFFSET_IS(CONTROLLER_SERVICE, startType, 0x44);
OFFSET_IS(CONTROLLER_SERVICE, dependencies, 0x50);
OFFSET_IS(CONTROLLER_SERVICE, startError, 0x60);
OFFSET_IS(CONTROLLER_SERVICE, startState, 0x64);
OFFSET_IS(CONTROLLER_HANDLE, service, 0x0C);

/* A record that is what it is taken for: its signature, its place in the list
   of all services, and values that exist. */
static BOOL IsServiceRecord(const CONTROLLER_SERVICE *service)
{
    return service != NULL && service->signature == SERVICE_SIGNATURE_ &&
           service->previous != NULL && service->previous->next == service &&
           service->state >= SERVICE_STATE_STOPPED && service->state <= SERVICE_STATE_LAST &&
           service->startType <= START_TYPE_DISABLED && service->errorControl <= ERROR_CONTROL_LAST &&
           service->startState <= START_STATE_FAILED;
}

/*===========================================================================
  Section 2 -- a request joins the automatic start.

  The moment for it is the start loop's pause. The thread of the automatic start
  holds every lock of the controller that a start needs, from the first service
  to the last, and in its pause it does nothing with what they protect; when it
  goes on, it looks at every record anew. So the thread of a request only puts
  the request into a list, ends the pause and waits. The thread of the automatic
  start goes through the list in its pause: it looks at the records, marks the
  services to start, and hands out the results in a later pause.

  Only one thing changes in the records meanwhile: a service reports its state
  (RSetServiceStatus). With the report that ends a start, that also sets the
  start state, to "started" or "failed" -- without an error, by which an answer
  of the loop is told from it (START_ERROR_NOT_YET).
===========================================================================*/
/* RStartServiceW and RStartServiceA, as the RPC runtime calls them. */
typedef DWORD (WINAPI *START_SERVICE_ROUTINE)(CONTROLLER_HANDLE *handle, DWORD argumentCount, PVOID arguments);

static START_SERVICE_ROUTINE g_startServiceW, g_startServiceA;      /* the controller's own */

/* The controller's own note that Windows shuts down (ScShutdownInProgress). */
static const DWORD volatile *g_shutdownInProgress;

/* The thread that runs services.exe's main routine makes the automatic start
   and ends right behind it. */
static HANDLE g_controllerThread;
static DWORD  g_controllerThreadId;

typedef enum {
    REQUEST_MADE,                                        /* nobody has looked at it yet, or its time has not come */
    REQUEST_ACCEPTED,                                    /* the loop starts the service */
    REQUEST_ANSWERED,
    REQUEST_DECLINED                                     /* one for Windows 2000's own way */
} REQUEST_PROGRESS;

typedef struct START_REQUEST_ {
    struct START_REQUEST_ *next;
    CONTROLLER_SERVICE    *service;
    REQUEST_PROGRESS       progress;
    BOOL                   startedForRequest;            /* it has been marked for this request, not by the controller */
    DWORD                  answer;
    HANDLE                 settled;                      /* event: it is answered or declined */
} START_REQUEST;

static CRITICAL_SECTION_ g_requestsLock;
static START_REQUEST    *g_requests;                     /* oldest first; each lies on its own thread's stack */
static HANDLE            g_requestMade;                  /* event: ends the start loop's pause */
static BOOL volatile     g_automaticStartHasPaused;      /* it has begun, and requests can join */

#define START_LOOP_PAUSE_MS             80000            /* how long the loop pauses at most, its only such wait */
#define MOST_SERVICES_OF_REQUEST        64               /* no service of a real machine needs more than a few others */

/* The Plug and Play manager, a part of services.exe (umpnpmgr.dll). The
   controller asks it whether a service is enabled in the hardware profile in
   use -- the choice on the page "Log On" of a service's properties -- with
   these three of its routines ([MS-PCMR] documents them). */
typedef DWORD (WINAPI *DEVICE_LIST_SIZE_ROUTINE)(HANDLE binding, LPCWSTR filter, DWORD *characters, DWORD flags);
typedef DWORD (WINAPI *DEVICE_LIST_ROUTINE)(HANDLE binding, LPCWSTR filter, LPWSTR devices, DWORD *characters, DWORD flags);
typedef DWORD (WINAPI *HARDWARE_PROFILE_FLAGS_ROUTINE)(HANDLE binding, DWORD action, LPCWSTR device, DWORD profile,
                                                       DWORD *deviceFlags, PVOID vetoType, LPWSTR vetoName,
                                                       DWORD vetoNameCharacters, DWORD flags);
static DEVICE_LIST_SIZE_ROUTINE       g_pnpGetDeviceListSize;
static DEVICE_LIST_ROUTINE            g_pnpGetDeviceList;
static HARDWARE_PROFILE_FLAGS_ROUTINE g_pnpHwProfFlags;

#define DEVICES_OF_SERVICE              0x00000002UL     /* CM_GETIDLIST_FILTER_SERVICE */
#define GET_PROFILE_FLAGS               1                /* PNP_GET_HWPROFFLAGS */
#define PROFILE_IN_USE                  0
#define DEVICE_DISABLED_IN_PROFILE      0x00000003UL     /* CSCONFIGFLAG_DISABLED | CSCONFIGFLAG_DO_NOT_CREATE */
#define LEAST_LIST_CHARACTERS           200              /* room for a first device, which the call for the list may create */

static BOOL FindPlugAndPlayManager(void)
{
    HMODULE manager = GetModuleHandleW(L"umpnpmgr.dll");
    if (manager == NULL) return FALSE;
    g_pnpGetDeviceListSize = (DEVICE_LIST_SIZE_ROUTINE)GetProcAddress(manager, "PNP_GetDeviceListSize");
    g_pnpGetDeviceList = (DEVICE_LIST_ROUTINE)GetProcAddress(manager, "PNP_GetDeviceList");
    g_pnpHwProfFlags = (HARDWARE_PROFILE_FLAGS_ROUTINE)GetProcAddress(manager, "PNP_HwProfFlags");
    return g_pnpGetDeviceListSize != NULL && g_pnpGetDeviceList != NULL && g_pnpHwProfFlags != NULL;
}

/* The controller's ScInHardwareProfile: a service is enabled when one of its
   devices is, or when nothing is known about them. (Every service has one: one
   without hardware is the device ROOT\LEGACY_<name>.) */
static BOOL IsEnabledInHardwareProfile(LPCWSTR serviceName)
{
    DWORD characters, deviceFlags;
    LPWSTR devices, device;
    BOOL enabled = FALSE;

    if (g_pnpGetDeviceListSize(NULL, serviceName, &characters, DEVICES_OF_SERVICE) != 0) return TRUE;
    if (characters < LEAST_LIST_CHARACTERS) characters = LEAST_LIST_CHARACTERS;
    devices = (LPWSTR)LocalAlloc(LMEM_ZEROINIT_, characters * sizeof(WCHAR));
    if (devices == NULL) return TRUE;
    if (g_pnpGetDeviceList(NULL, serviceName, devices, &characters, DEVICES_OF_SERVICE) != 0) enabled = TRUE;
    for (device = devices; !enabled && *device != 0; device++) {
        enabled = g_pnpHwProfFlags(NULL, GET_PROFILE_FLAGS, device, PROFILE_IN_USE, &deviceFlags, NULL, NULL, 0, 0) == 0 &&
                  (deviceFlags & DEVICE_DISABLED_IN_PROFILE) == 0;
        while (*device != 0) device++;                   /* to the end of this name */
    }
    LocalFree(devices);
    return enabled;
}

/* One of the automatic services that the loop has not dealt with yet. */
static BOOL AutomaticStartWillStart(const CONTROLLER_SERVICE *service)
{
    return (service->flags & SERVICE_FLAG_START_REQUESTED) != 0 && service->startState < START_STATE_STARTED;
}

/* Would the start loop do with this service, and with everything it needs, what
   ScStartServiceAndDependencies does with them? The loop knows nothing of
   disabled or deleted services, and takes one that it has started before for
   started even if it has stopped since. And where a service needs one of a
   later load order group, or itself, the loop gives up -- which must happen to
   a request only, never to the automatic start.

   neededBy: NULL for the service of the request. servicesLeft: how many more
   services to look at; a chain without an end uses them up. */
static BOOL StartLoopCanStart(const CONTROLLER_SERVICE *service, const CONTROLLER_SERVICE *neededBy, DWORD *servicesLeft)
{
    const CONTROLLER_DEPENDENCY *dependency;

    if ((*servicesLeft)-- == 0 || !IsServiceRecord(service)) {
        *servicesLeft = 0;
        return FALSE;
    }
    if (service->state == SERVICE_STATE_STOP_PENDING) return FALSE;
    if (AutomaticStartWillStart(service)) return TRUE;
    if (neededBy != NULL) {
        if (service->state != SERVICE_STATE_STOPPED) return TRUE;
        if (service->group != neededBy->group && service->group != NULL && neededBy->group != NULL) return FALSE;
        if (service->startState == START_STATE_NOW) return TRUE;                /* for another request */
        if (service->startState != START_STATE_NEVER) return FALSE;
    }
    if ((service->type & SERVICE_TYPE_WIN32) == 0 || (service->flags & SERVICE_FLAG_DELETED) != 0 ||
        service->startType == START_TYPE_DISABLED || service->errorControl > ERROR_CONTROL_NORMAL ||
        !IsEnabledInHardwareProfile(service->name)) return FALSE;
    for (dependency = service->dependencies; dependency != NULL; dependency = dependency->next)
        if (dependency->kind != DEPENDS_ON_SERVICE ||
            !StartLoopCanStart(dependency->service, service, servicesLeft)) return FALSE;
    return TRUE;
}

/* Does the service need an automatic one whose load order group has not had its
   turn? The loop would start that one at once, before its group. (Here and
   below: services that StartLoopCanStart has approved, so no endless chain.) */
static BOOL NeedsServiceOfLaterGroup(const CONTROLLER_SERVICE *service)
{
    const CONTROLLER_DEPENDENCY *dependency;
    for (dependency = service->dependencies; dependency != NULL; dependency = dependency->next) {
        const CONTROLLER_SERVICE *needed = dependency->service;
        if (needed->state != SERVICE_STATE_STOPPED) continue;
        if (AutomaticStartWillStart(needed) && needed->startState == START_STATE_NEVER) return TRUE;
        if (!AutomaticStartWillStart(needed) && NeedsServiceOfLaterGroup(needed)) return TRUE;
    }
    return FALSE;
}

/* The start loop goes by the start states alone, so whatever runs of what the
   service needs has to have the state for it; the controller sees to that for
   its own requests, too (ScSetServiceStartRequest). */
static void NoteWhatRuns(const CONTROLLER_SERVICE *service)
{
    const CONTROLLER_DEPENDENCY *dependency;
    for (dependency = service->dependencies; dependency != NULL; dependency = dependency->next) {
        CONTROLLER_SERVICE *needed = dependency->service;
        if (needed->state == SERVICE_STATE_STOPPED) {
            if (!AutomaticStartWillStart(needed)) NoteWhatRuns(needed);
        } else if (needed->startState == START_STATE_NEVER || needed->startState == START_STATE_FAILED)
            needed->startState = needed->state == SERVICE_STATE_START_PENDING ? START_STATE_PENDING : START_STATE_STARTED;
    }
}

static void SettleRequest(START_REQUEST *request, REQUEST_PROGRESS progress, DWORD answer)
{
    request->progress = progress;
    request->answer = answer;
    SetEvent(request->settled);
}

/* What came of the start of a marked service. FALSE when the loop has not dealt
   with it, when it came just as an earlier run of the service was stopping, or
   when the service is being started anew: that sets the start state back before
   it touches the error. */
static BOOL ResultOfStart(const CONTROLLER_SERVICE *service, DWORD *result)
{
    if (service->startState < START_STATE_PENDING) return FALSE;
    *result = service->startError;
    return service->startState >= START_STATE_PENDING && *result != START_ERROR_NOT_YET &&
           !(*result == ERROR_SERVICE_ALREADY_RUNNING_ && service->state == SERVICE_STATE_STOP_PENDING);
}

/* Looks at a new request; TRUE when the loop has a service to start for it. */
static BOOL ConsiderRequest(START_REQUEST *request)
{
    CONTROLLER_SERVICE *service = request->service;
    DWORD servicesLeft = MOST_SERVICES_OF_REQUEST;

    if (service->state != SERVICE_STATE_STOPPED && service->state != SERVICE_STATE_STOP_PENDING) {
        SettleRequest(request, REQUEST_ANSWERED, ERROR_SERVICE_ALREADY_RUNNING_);    /* another request was quicker */
        return FALSE;
    }
    if (*g_shutdownInProgress || !StartLoopCanStart(service, NULL, &servicesLeft)) {
        SettleRequest(request, REQUEST_DECLINED, NO_ERROR_);
        return FALSE;
    }
    if (service->startState == START_STATE_PENDING) return FALSE;    /* it has stopped again; the loop has to see that first */
    if (service->startState != START_STATE_NOW && !AutomaticStartWillStart(service)) {
        if (NeedsServiceOfLaterGroup(service)) return FALSE;         /* that group's turn has to come first */
        NoteWhatRuns(service);
        service->startError = START_ERROR_NOT_YET;
        service->startState = START_STATE_NOW;
        request->startedForRequest = TRUE;
    }
    request->progress = REQUEST_ACCEPTED;
    return request->startedForRequest;
}

/* The thread of the automatic start, in the start loop's pause; TRUE when the
   loop has something new to start. */
static BOOL ServeRequests(void)
{
    START_REQUEST *request;
    BOOL somethingToStart = FALSE;

    EnterCriticalSection(&g_requestsLock);
    /* The loop has gone through all records since the last pause, so whatever it
       could start by now is started. */
    for (request = g_requests; request != NULL; request = request->next) {
        DWORD result;
        if (request->progress != REQUEST_ACCEPTED || request->service->startState < START_STATE_PENDING) continue;
        if (ResultOfStart(request->service, &result)) SettleRequest(request, REQUEST_ANSWERED, result);
        else request->progress = REQUEST_MADE;
    }
    /* A service that no automatic one needs leaves the automatic start again:
       the loop would not go on to the next load order group before it has
       reported in, and would take it for started when it is asked for again. */
    for (request = g_requests; request != NULL; request = request->next)
        if (request->progress != REQUEST_ACCEPTED && request->startedForRequest) {
            if ((request->service->flags & SERVICE_FLAG_START_REQUESTED) == 0) request->service->startState = START_STATE_NEVER;
            request->startedForRequest = FALSE;
        }
    for (request = g_requests; request != NULL; request = request->next)
        if (request->progress == REQUEST_MADE && ConsiderRequest(request)) somethingToStart = TRUE;
    LeaveCriticalSection(&g_requestsLock);
    return somethingToStart;
}

static DWORD (WINAPI *g_controllerWaitForSingleObject)(HANDLE object, DWORD milliseconds) = WaitForSingleObject;

/* services.exe's WaitForSingleObject. In the start loop's pause it returns as
   the original does -- when a service has changed its state, or when none has
   for START_LOOP_PAUSE_MS, which makes the controller look for services that
   hang -- and also when there is a service to start for a request; such an
   interruption does not begin the time anew. */
static DWORD WINAPI ControllerWaitForSingleObject(HANDLE object, DWORD milliseconds)
{
    static DWORD pauseBegan;                             /* both belong to the thread of the automatic start */
    static BOOL  interrupted;
    HANDLE events[2];
    DWORD  paused, result;

    if (milliseconds != START_LOOP_PAUSE_MS || GetCurrentThreadId() != g_controllerThreadId)
        return g_controllerWaitForSingleObject(object, milliseconds);

    events[0] = object;
    events[1] = g_requestMade;
    g_automaticStartHasPaused = TRUE;
    if (!interrupted) pauseBegan = GetTickCount();
    do {
        interrupted = ServeRequests();
        if (interrupted) return WAIT_OBJECT_0_;
        paused = GetTickCount() - pauseBegan;
        result = WaitForMultipleObjects(2, events, FALSE, paused < START_LOOP_PAUSE_MS ? START_LOOP_PAUSE_MS - paused : 0);
    } while (result == WAIT_OBJECT_0_ + 1);
    return result;
}

/* Has the service started by the loop. TRUE with the answer for the program;
   FALSE when the request has to go Windows 2000's own way. */
static BOOL JoinAutomaticStart(CONTROLLER_SERVICE *service, DWORD *answer)
{
    START_REQUEST request, **link;
    HANDLE ends[2];

    request.next = NULL;
    request.service = service;
    request.progress = REQUEST_MADE;
    request.startedForRequest = FALSE;
    request.settled = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (request.settled == NULL) return FALSE;

    EnterCriticalSection(&g_requestsLock);
    for (link = &g_requests; *link != NULL; link = &(*link)->next) ;
    *link = &request;
    LeaveCriticalSection(&g_requestsLock);
    SetEvent(g_requestMade);

    ends[0] = request.settled;
    ends[1] = g_controllerThread;
    WaitForMultipleObjects(2, ends, FALSE, INFINITE_);

    EnterCriticalSection(&g_requestsLock);
    for (link = &g_requests; *link != &request; link = &(*link)->next) ;
    *link = request.next;
    LeaveCriticalSection(&g_requestsLock);
    CloseHandle(request.settled);

    /* Accepted and not answered: the automatic start is over, and the loop did
       not pause once more. It has dealt with the request before it ended -- but
       by now another program may have begun to start the same service in Windows
       2000's own way. */
    if (request.progress == REQUEST_ACCEPTED) return ResultOfStart(service, answer);
    *answer = request.answer;
    return request.progress == REQUEST_ANSWERED;
}

static DWORD StartServiceForProgram(START_SERVICE_ROUTINE original, CONTROLLER_HANDLE *handle, DWORD argumentCount,
                                    PVOID arguments)
{
    if (g_automaticStartHasPaused && WaitForSingleObject(g_controllerThread, 0) == WAIT_TIMEOUT_ && !*g_shutdownInProgress &&
        argumentCount == 0 && handle->signature == SERVICE_SIGNATURE_ &&
        (handle->grantedAccess & SERVICE_START_ACCESS) != 0) {
        CONTROLLER_SERVICE *service = handle->service;
        DWORD answer;
        if (service->signature == SERVICE_SIGNATURE_ && (service->type & SERVICE_TYPE_WIN32) != 0 &&
            service->startType != START_TYPE_DISABLED && (service->flags & SERVICE_FLAG_DELETED) == 0 &&
            service->state != SERVICE_STATE_STOP_PENDING) {
            if (service->state != SERVICE_STATE_STOPPED) return ERROR_SERVICE_ALREADY_RUNNING_;
            if (JoinAutomaticStart(service, &answer)) return answer;
        }
    }
    return original(handle, argumentCount, arguments);
}

static DWORD WINAPI ControllerStartServiceW(CONTROLLER_HANDLE *handle, DWORD argumentCount, PVOID arguments)
{
    return StartServiceForProgram(g_startServiceW, handle, argumentCount, arguments);
}

static DWORD WINAPI ControllerStartServiceA(CONTROLLER_HANDLE *handle, DWORD argumentCount, PVOID arguments)
{
    return StartServiceForProgram(g_startServiceA, handle, argumentCount, arguments);
}

/*===========================================================================
  Section 3 -- the controller's interface, registered with these two routines.
===========================================================================*/
typedef struct { BYTE identifier[16]; USHORT majorVersion, minorVersion; } RPC_SYNTAX;            /* RPC_SYNTAX_IDENTIFIER */
typedef struct { ULONG routineCount; const PVOID *stubs; ULONG_PTR reserved; } RPC_STUBS;         /* RPC_DISPATCH_TABLE */

typedef struct {                                         /* MIDL_SERVER_INFO */
    PVOID        stubDescription;
    const PVOID *routines;                               /* one for every operation number */
    PVOID        formats[6];                             /* how their parameters travel */
} SERVER_ROUTINES;

typedef struct {                                         /* RPC_SERVER_INTERFACE */
    ULONG                  length;
    RPC_SYNTAX             interfaceId, transferSyntax;
    const RPC_STUBS       *stubs;
    ULONG                  endpointCount;
    PVOID                  endpoints, defaultManagerRoutines;
    const SERVER_ROUTINES *serverRoutines;
    ULONG                  flags;
} SERVER_INTERFACE;

typedef LONG (WINAPI *RPC_REGISTER_ROUTINE)(const SERVER_INTERFACE *serverInterface, PVOID managerType,
                                            PVOID managerRoutines);
static RPC_REGISTER_ROUTINE g_rpcServerRegisterIf;

/* svcctl, {367ABB81-9844-35F1-AD32-98F038001003}: the service controller's
   interface, and two of its operation numbers ([MS-SCMR] documents them). */
static const BYTE kServiceControllerInterface[16] =
    { 0x81, 0xBB, 0x7A, 0x36, 0x44, 0x98, 0xF1, 0x35, 0xAD, 0x32, 0x98, 0xF0, 0x38, 0x00, 0x10, 0x03 };
#define OPERATION_START_SERVICE_W       19
#define OPERATION_START_SERVICE_A       31
#define MOST_OPERATIONS                 128              /* Windows 2000's controller has 43 */

static BOOL SameBytes(const BYTE *first, const BYTE *second, DWORD bytes)
{
    while (bytes != 0 && *first == *second) { first++; second++; bytes--; }
    return bytes == 0;
}

/* Does the controller use the records as Section 1 describes them? Its start
   routine shows it. Before it starts anything it looks whether Windows shuts
   down and checks the handle and the service -- with these seven instructions,
   one behind the other, in every build known (the registers are part of the
   bytes). The first one names the address of ScShutdownInProgress. */
#define START_ROUTINE_BYTES             0x80             /* the last of them ends well before */
#define ANY_BYTE                        0x100
typedef const BYTE *ADDRESS_IN_CODE __attribute__((aligned(1)));     /* an instruction's operand lies where it lies */
static BOOL ReadStartRoutine(const BYTE *startServiceW)
{
    static const struct { BYTE length; USHORT code[7]; } instructions[] = {
        { 7, { 0x83, 0x3D, ANY_BYTE, ANY_BYTE, ANY_BYTE, ANY_BYTE, 0x00 } },   /* cmp dword ptr [ScShutdownInProgress], 0 */
        { 6, { 0x81, 0x3E, 0x73, 0x45, 0x72, 0x76 } },   /* cmp  dword ptr [esi], "sErv"      the handle's signature */
        { 3, { 0xFF, 0x76, 0x08 } },                     /* push dword ptr [esi+8]            .grantedAccess         */
        { 3, { 0x8B, 0x76, 0x0C } },                     /* mov  esi, [esi+0Ch]               .service               */
        { 4, { 0x83, 0x7E, 0x44, 0x04 } },               /* cmp  dword ptr [esi+44h], 4       .startType             */
        { 4, { 0xF6, 0x46, 0x20, 0x01 } },               /* test byte ptr [esi+20h], 1        .flags                 */
        { 3, { 0x8B, 0x46, 0x60 } }                      /* mov  eax, [esi+60h]               .startError            */
    };
    const BYTE *controller = (const BYTE *)GetModuleHandleW(NULL), *shutdownInProgress = NULL;
    DWORD controllerBytes, position = 0, index, matching;

    for (index = 0; index < sizeof(instructions) / sizeof(instructions[0]); index++) {
        for (;;) {
            const BYTE *code = startServiceW + position;
            for (matching = 0; matching < instructions[index].length; matching++)
                if (instructions[index].code[matching] != ANY_BYTE && instructions[index].code[matching] != code[matching])
                    break;
            if (matching == instructions[index].length) break;
            if (++position > START_ROUTINE_BYTES) return FALSE;
        }
        if (index == 0) shutdownInProgress = *(const ADDRESS_IN_CODE *)(startServiceW + position + 2);
        position += instructions[index].length;
    }
    /* The image's size: its PE header, SizeOfImage. */
    controllerBytes = *(const DWORD *)(controller + *(const DWORD *)(controller + 0x3C) + 0x50);
    if (shutdownInProgress < controller || shutdownInProgress >= controller + controllerBytes) return FALSE;
    g_shutdownInProgress = (const DWORD volatile *)shutdownInProgress;
    return TRUE;
}

/* The controller's interface with a table of routines of its own; NULL when the
   controller is to keep the original. Everything else in the copy still points
   at the controller's descriptions. */
static const SERVER_INTERFACE *InterfaceWithJoiningStart(const SERVER_INTERFACE *original)
{
    static SERVER_INTERFACE serverInterface;             /* the runtime keeps using all three */
    static SERVER_ROUTINES  serverRoutines;
    static PVOID            routines[MOST_OPERATIONS];
    const PVOID *originalRoutines;
    DWORD index, count;

    if (original->serverRoutines == NULL || original->stubs == NULL) return NULL;
    count = original->stubs->routineCount;
    originalRoutines = original->serverRoutines->routines;
    if (count <= OPERATION_START_SERVICE_A || count > MOST_OPERATIONS || originalRoutines == NULL ||
        !ReadStartRoutine((const BYTE *)originalRoutines[OPERATION_START_SERVICE_W]) || !FindPlugAndPlayManager()) return NULL;
    for (index = 0; index < count; index++) routines[index] = originalRoutines[index];
    g_startServiceW = (START_SERVICE_ROUTINE)routines[OPERATION_START_SERVICE_W];
    g_startServiceA = (START_SERVICE_ROUTINE)routines[OPERATION_START_SERVICE_A];
    routines[OPERATION_START_SERVICE_W] = (PVOID)ControllerStartServiceW;
    routines[OPERATION_START_SERVICE_A] = (PVOID)ControllerStartServiceA;
    serverRoutines = *original->serverRoutines;
    serverRoutines.routines = routines;
    serverInterface = *original;
    serverInterface.serverRoutines = &serverRoutines;
    return &serverInterface;
}

/* services.exe's RpcServerRegisterIf. */
static LONG WINAPI ControllerRpcServerRegisterIf(const SERVER_INTERFACE *serverInterface, PVOID managerType,
                                                 PVOID managerRoutines)
{
    if (serverInterface != NULL && serverInterface->length == sizeof(*serverInterface) &&
        SameBytes(serverInterface->interfaceId.identifier, kServiceControllerInterface, sizeof(kServiceControllerInterface))) {
        const SERVER_INTERFACE *joining = InterfaceWithJoiningStart(serverInterface);
        if (joining != NULL) serverInterface = joining;
    }
    return g_rpcServerRegisterIf(serverInterface, managerType, managerRoutines);
}

/*===========================================================================
  Section 4 -- the Server service is told on a thread of its own what the
  services announce.
===========================================================================*/
typedef DWORD (WINAPI *SET_SERVICE_BITS_ROUTINE)(LPWSTR server, LPWSTR transport, DWORD serviceBits,
                                                 DWORD updateImmediately);
static SET_SERVICE_BITS_ROUTINE g_netServerSetServiceBits;           /* I_NetServerSetServiceBits, netapi32.dll */
static FARPROC (WINAPI *g_controllerGetProcAddress)(HMODULE module, LPCSTR procedureName) = GetProcAddress;

/* How long the controller, with its records locked, waits for the answer. */
#define ANNOUNCEMENT_PATIENCE_MS        100

static LONG volatile  g_announcementsWaiting;            /* made by services, not yet told to the Server service */
static DWORD volatile g_bitsToAnnounce;                  /* the newest value ... */
static LONG volatile  g_announceImmediately;             /* ... and whether one of them cannot wait */
static DWORD volatile g_announcementAnswer;
static HANDLE         g_announcementAnswered;            /* event */

/* Carries the newest value over, again if there has been a newer one since. */
static DWORD WINAPI AnnouncementThread(PVOID parameter)
{
    LONG carried;
    (void)parameter;
    do {
        carried = g_announcementsWaiting;
        g_announcementAnswer = g_netServerSetServiceBits(NULL, NULL, g_bitsToAnnounce,
                                                         (DWORD)InterlockedExchange(&g_announceImmediately, FALSE));
        SetEvent(g_announcementAnswered);
    } while (InterlockedExchangeAdd(&g_announcementsWaiting, -carried) != carried);
    return 0;
}

/* I_NetServerSetServiceBits, as the controller finds it. The controller calls it
   with the lock on its records held, so there is only one call at a time. */
static DWORD WINAPI AnnounceServiceBits(LPWSTR server, LPWSTR transport, DWORD serviceBits, DWORD updateImmediately)
{
    HANDLE thread;
    DWORD  threadId;

    if (g_announcementAnswered == NULL) g_announcementAnswered = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (server != NULL || transport != NULL || g_announcementAnswered == NULL)        /* never seen */
        return g_netServerSetServiceBits(server, transport, serviceBits, updateImmediately);

    g_bitsToAnnounce = serviceBits;
    if (updateImmediately) InterlockedExchange(&g_announceImmediately, TRUE);
    if (InterlockedIncrement(&g_announcementsWaiting) != 1) return NO_ERROR_;         /* the thread is on its way */

    ResetEvent(g_announcementAnswered);
    thread = CreateThread(NULL, 0, AnnouncementThread, NULL, 0, &threadId);
    if (thread == NULL) {
        InterlockedExchange(&g_announcementsWaiting, 0);
        return g_netServerSetServiceBits(NULL, NULL, serviceBits, updateImmediately);
    }
    CloseHandle(thread);
    return WaitForSingleObject(g_announcementAnswered, ANNOUNCEMENT_PATIENCE_MS) == WAIT_OBJECT_0_ ? g_announcementAnswer
                                                                                                   : NO_ERROR_;
}

/* services.exe's GetProcAddress. A name below 65536 is an ordinal. */
static FARPROC WINAPI ControllerGetProcAddress(HMODULE module, LPCSTR procedureName)
{
    static const char setServiceBits[] = "I_NetServerSetServiceBits";
    FARPROC address = g_controllerGetProcAddress(module, procedureName);
    DWORD index = 0;
    if (address == NULL || (ULONG_PTR)procedureName < 0x10000) return address;
    while (procedureName[index] == setServiceBits[index] && setServiceBits[index] != 0) index++;
    if (procedureName[index] != setServiceBits[index]) return address;
    g_netServerSetServiceBits = (SET_SERVICE_BITS_ROUTINE)address;
    return (FARPROC)AnnounceServiceBits;
}

/*===========================================================================
  Section 5 -- the start.
===========================================================================*/
/* services.exe of the system directory, not some other program of that name. */
static BOOL ProcessIsServiceController(void)
{
    static const WCHAR controllerFile[] = L"\\services.exe";
    WCHAR controllerPath[MAX_PATH + sizeof(controllerFile) / sizeof(controllerFile[0])], ownPath[MAX_PATH];
    DWORD length = GetSystemDirectoryW(controllerPath, MAX_PATH), ownLength = GetModuleFileNameW(NULL, ownPath, MAX_PATH);
    DWORD index;
    if (length == 0 || length >= MAX_PATH || ownLength == 0 || ownLength >= MAX_PATH) return FALSE;
    for (index = 0; index < sizeof(controllerFile) / sizeof(controllerFile[0]); index++)
        controllerPath[length + index] = controllerFile[index];
    return lstrcmpiW(controllerPath, ownPath) == 0;
}

/* The kernel makes this key when Windows starts in Safe Mode, with or without
   networking; the controller goes by it, too. */
static BOOL IsSafeMode(void)
{
    HANDLE option;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Option", 0, KEY_READ_, &option) != 0)
        return FALSE;
    RegCloseKey(option);
    return TRUE;
}

/* Called by ExCompat in a process whose program is named services.exe, on its
   first thread and before the program's own code runs. */
void WINAPI ExAdvapiServiceControllerStartup(void)
{
    HMODULE controller = GetModuleHandleW(NULL);

    if (!ProcessIsServiceController() || IsSafeMode()) return;
    InitializeCriticalSection(&g_requestsLock);
    g_requestMade = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_controllerThreadId = GetCurrentThreadId();
    if (g_requestMade != NULL &&
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &g_controllerThread, SYNCHRONIZE_,
                        FALSE, 0) &&
        ExCoreRedirectImport(controller, "kernel32.dll", "WaitForSingleObject", (PVOID)ControllerWaitForSingleObject,
                             (PVOID *)&g_controllerWaitForSingleObject))
        ExCoreRedirectImport(controller, "rpcrt4.dll", "RpcServerRegisterIf", (PVOID)ControllerRpcServerRegisterIf,
                             (PVOID *)&g_rpcServerRegisterIf);
    ExCoreRedirectImport(controller, "kernel32.dll", "GetProcAddress", (PVOID)ControllerGetProcAddress,
                         (PVOID *)&g_controllerGetProcAddress);
}
