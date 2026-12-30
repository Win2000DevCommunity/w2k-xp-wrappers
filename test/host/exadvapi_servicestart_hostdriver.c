/*============================================================================
 * exadvapi_servicestart_hostdriver.c -- ExAdvapi's part of the service
 * controller (modules/exadvapi/exadvapi_servicestart.c) against a model of
 * Windows 2000's service controller, with real threads.
 *
 * The module's own source is part of this file, so that its state can be reset
 * between two rounds. Around it stands what it meets in services.exe:
 *
 *   * the kernel32 it calls (events, threads, waits), on pthreads, with time
 *     running TIME_SCALE times faster than on Windows;
 *   * an image of the controller: a header with its size, a start routine that
 *     contains the instructions ReadStartRoutine looks for, the interface
 *     "svcctl" with its table of 43 routines;
 *   * the controller itself, a model written from the analysis in
 *     DEFERRED_LOWLEVEL.md: the marks (ScSetServiceStartRequest,
 *     ScMarkGroupStartNow), the start loop (ScStartMarkedServices,
 *     ScDependenciesStarted, ScLookForHungServices), what holds them together
 *     (ScStartServiceAndDependencies under its critical section) and what
 *     changes under them (RSetServiceStatus, RemovalThread). The
 *     model checks the controller's own rules at every start: nothing disabled
 *     or deleted is started, nothing before what it needs, and no automatic
 *     service before its load order group has its turn;
 *   * the Plug and Play manager, as far as it knows in which hardware profile a
 *     service is switched off;
 *   * in place of the module's other files, exadvapi_serviceevents.c and
 *     exadvapi_wmidelivery.c (which have tests of their own), what notes that they
 *     are called as they should be.
 *
 * Every round has another set of services -- groups, dependencies, services
 * that take long, fail, or stop again at once -- and programs that ask for
 * them at random moments while the automatic start is going on. Every request
 * has to return, and with what the controller would have answered.
 *
 * Output: "PASS ..." and "FAIL ..." lines, then "RESULT ...".
 * Usage: exadvapi_servicestart_hostdriver ROUNDS SEED [START_ROUTINE_FILE]...
 * START_ROUTINE_FILE holds the bytes of a real controller's RStartServiceW,
 * with the image base of services.exe (0x01000000) in them.
 *==========================================================================*/
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "../../modules/exadvapi/exadvapi_servicestart.c"

#define TIME_SCALE 20                            /* 20 ms of the module's are 1 ms here */

static int g_failures;
static pthread_mutex_t g_reportLock = PTHREAD_MUTEX_INITIALIZER;

static void Report(int passed, const char *format, ...)
{
    va_list arguments;
    pthread_mutex_lock(&g_reportLock);
    if (!passed) g_failures++;
    if (passed || g_failures <= 40) {
        printf(passed ? "PASS " : "FAIL ");
        va_start(arguments, format);
        vprintf(format, arguments);
        va_end(arguments);
        printf("\n");
        fflush(stdout);
    }
    pthread_mutex_unlock(&g_reportLock);
}

/*============================================================================
 * Windows underneath: objects that can be waited for.
 *==========================================================================*/
typedef struct { int signaled, manualReset; } HOST_OBJECT;

static pthread_mutex_t g_objectLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_objectChanged;
static HOST_OBJECT     g_mainThreadObject;       /* the controller's first thread */
static int             g_threadsAlive;           /* made by CreateThread          */
static __thread DWORD  g_threadId;
static DWORD           g_lastThreadId = 100;

static double HostSeconds(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec + (double)now.tv_nsec / 1e9;
}

static void HostPause(double milliseconds)       /* in the module's time */
{
    struct timespec pause;
    double seconds = milliseconds / 1000 / TIME_SCALE;
    pause.tv_sec = (time_t)seconds;
    pause.tv_nsec = (long)((seconds - (double)pause.tv_sec) * 1e9);
    nanosleep(&pause, NULL);
}

DWORD WINAPI GetCurrentThreadId(void)
{
    if (g_threadId == 0) g_threadId = __sync_add_and_fetch(&g_lastThreadId, 4);
    return g_threadId;
}

HANDLE WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name)
{
    HOST_OBJECT *event = calloc(1, sizeof(*event));
    (void)security; (void)name;
    event->manualReset = manualReset;
    event->signaled = initialState;
    return event;
}

static void HostSignal(HANDLE object, int signaled)
{
    pthread_mutex_lock(&g_objectLock);
    ((HOST_OBJECT *)object)->signaled = signaled;
    if (signaled) pthread_cond_broadcast(&g_objectChanged);
    pthread_mutex_unlock(&g_objectLock);
}

BOOL WINAPI SetEvent(HANDLE event)   { HostSignal(event, 1); return TRUE; }
BOOL WINAPI ResetEvent(HANDLE event) { HostSignal(event, 0); return TRUE; }
BOOL WINAPI CloseHandle(HANDLE object)
{
    if (object != (HANDLE)1) free(object);       /* 1: a thread, see CreateThread */
    return TRUE;
}

DWORD WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *objects, BOOL waitForAll, DWORD milliseconds)
{
    struct timespec deadline;
    long long nanoseconds;
    DWORD result = 258, index;
    if (waitForAll) abort();
    clock_gettime(CLOCK_MONOTONIC, &deadline);
    if (milliseconds == INFINITE_) milliseconds = 0x7FFFFFFF;
    nanoseconds = deadline.tv_nsec + (long long)milliseconds * 1000000LL / TIME_SCALE;
    deadline.tv_sec += (time_t)(nanoseconds / 1000000000LL);
    deadline.tv_nsec = (long)(nanoseconds % 1000000000LL);
    pthread_mutex_lock(&g_objectLock);
    for (;;) {
        int timedOut;
        for (index = 0; index < count && !((HOST_OBJECT *)objects[index])->signaled; index++) ;
        if (index < count) {
            HOST_OBJECT *object = objects[index];
            if (!object->manualReset) object->signaled = 0;
            result = index;
            break;
        }
        timedOut = milliseconds == 0 || pthread_cond_timedwait(&g_objectChanged, &g_objectLock, &deadline) == ETIMEDOUT;
        if (timedOut) {
            for (index = 0; index < count && !((HOST_OBJECT *)objects[index])->signaled; index++) ;
            if (index == count) break;
        }
    }
    pthread_mutex_unlock(&g_objectLock);
    return result;
}

DWORD WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds)
{
    return WaitForMultipleObjects(1, &object, FALSE, milliseconds);
}

DWORD WINAPI GetTickCount(void) { return (DWORD)(ULONGLONG)(HostSeconds() * 1000 * TIME_SCALE); }

_Static_assert(sizeof(pthread_mutex_t) <= sizeof(CRITICAL_SECTION_), "a mutex fits into a critical section");
VOID WINAPI InitializeCriticalSection(CRITICAL_SECTION_ *section)
{
    pthread_mutexattr_t recursive;
    pthread_mutexattr_init(&recursive);
    pthread_mutexattr_settype(&recursive, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init((pthread_mutex_t *)section, &recursive);
}
VOID WINAPI EnterCriticalSection(CRITICAL_SECTION_ *section) { pthread_mutex_lock((pthread_mutex_t *)section); }
VOID WINAPI LeaveCriticalSection(CRITICAL_SECTION_ *section) { pthread_mutex_unlock((pthread_mutex_t *)section); }

PVOID WINAPI LocalAlloc(UINT flags, SIZE_T bytes) { (void)flags; return calloc(1, bytes); }
PVOID WINAPI LocalFree(PVOID memory)              { free(memory); return NULL; }

typedef struct { THREAD_ROUTINE routine; PVOID parameter; } HOST_THREAD;
static void *HostThread(void *parameter)
{
    HOST_THREAD thread = *(HOST_THREAD *)parameter;
    free(parameter);
    thread.routine(thread.parameter);
    __sync_sub_and_fetch(&g_threadsAlive, 1);
    return NULL;
}

HANDLE WINAPI CreateThread(PVOID security, SIZE_T stack, THREAD_ROUTINE routine, PVOID parameter, DWORD flags, DWORD *threadId)
{
    HOST_THREAD *thread = malloc(sizeof(*thread));
    pthread_t created;
    (void)security; (void)stack; (void)flags;
    *threadId = 1;
    thread->routine = routine;
    thread->parameter = parameter;
    __sync_add_and_fetch(&g_threadsAlive, 1);
    if (pthread_create(&created, NULL, HostThread, thread) != 0) abort();
    pthread_detach(created);
    return (HANDLE)1;
}

HANDLE WINAPI GetCurrentProcess(void) { return (HANDLE)-1; }
HANDLE WINAPI GetCurrentThread(void)  { return (HANDLE)-2; }
BOOL WINAPI DuplicateHandle(HANDLE sourceProcess, HANDLE source, HANDLE targetProcess, HANDLE *target, DWORD access,
                            BOOL inherit, DWORD options)
{
    (void)sourceProcess; (void)source; (void)targetProcess; (void)access; (void)inherit; (void)options;
    *target = &g_mainThreadObject;               /* the only thread that asks for itself */
    return TRUE;
}

LONG WINAPI InterlockedIncrement(LONG volatile *addend)                      { return __sync_add_and_fetch(addend, 1); }
LONG WINAPI InterlockedExchange(LONG volatile *target, LONG value)           { return __atomic_exchange_n(target, value, __ATOMIC_SEQ_CST); }
LONG WINAPI InterlockedExchangeAdd(LONG volatile *addend, LONG value)        { return __sync_fetch_and_add(addend, value); }

/* The program's path: the service controller's unless a test says otherwise. */
static const WCHAR *g_programPath = L"X:\\Fenêtres\\system32\\services.exe";
DWORD WINAPI GetModuleFileNameW(HMODULE module, LPWSTR fileName, DWORD characters)
{
    DWORD length = 0;
    (void)module;
    while (g_programPath[length] != 0 && length + 1 < characters) { fileName[length] = g_programPath[length]; length++; }
    fileName[length] = 0;
    return length;
}
UINT WINAPI GetSystemDirectoryW(LPWSTR directory, UINT characters)
{
    static const WCHAR systemDirectory[] = L"X:\\FENÊTRES\\System32";
    (void)characters;
    memcpy(directory, systemDirectory, sizeof(systemDirectory));
    return sizeof(systemDirectory) / sizeof(WCHAR) - 1;
}
static WCHAR HostUpper(WCHAR character)
{
    return (character >= 'a' && character <= 'z') || character == 0xEA ? (WCHAR)(character - 0x20) : character;
}
/* The one key the module looks for: it is there in Safe Mode. */
static int g_safeMode;
LONG WINAPI RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options, DWORD access, HANDLE *opened)
{
    (void)key; (void)subKey; (void)options; (void)access;
    *opened = &g_safeMode;
    return g_safeMode ? 0 : 2;
}
LONG WINAPI RegCloseKey(HANDLE key) { if (key != (HANDLE)&g_safeMode) abort(); return 0; }

INT WINAPI lstrcmpiW(LPCWSTR first, LPCWSTR second)
{
    while (*first != 0 && HostUpper(*first) == HostUpper(*second)) { first++; second++; }
    return (INT)HostUpper(*first) - (INT)HostUpper(*second);
}

/*============================================================================
 * The controller's image and its imports.
 *==========================================================================*/
static BYTE *g_image;                            /* one readable, writable, executable block */
typedef DWORD DWORD_IN_CODE __attribute__((aligned(1)));
#define IMAGE_BYTES           0x3000
#define IMAGE_START_ROUTINE   0x0400
#define IMAGE_SHUTDOWN_FLAG   0x2000

static int g_plugAndPlayManagerLoaded;           /* the object that stands for umpnpmgr.dll */
HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName)
{
    return moduleName == NULL ? (HMODULE)g_image : lstrcmpiW(moduleName, L"umpnpmgr.dll") == 0 && g_plugAndPlayManagerLoaded ?
           (HMODULE)&g_plugAndPlayManagerLoaded : NULL;
}

/* What the controller calls through its import table; redirected by the module. */
static DWORD (WINAPI *g_importWaitForSingleObject)(HANDLE, DWORD);
static LONG  (WINAPI *g_importRpcServerRegisterIf)(const SERVER_INTERFACE *, PVOID, PVOID);
static FARPROC (WINAPI *g_importGetProcAddress)(HMODULE, LPCSTR);

BOOL WINAPI ExCoreRedirectImport(HMODULE module, LPCSTR importedDllName, LPCSTR functionName, PVOID replacement, PVOID *original)
{
    PVOID *slot = NULL;
    if (module != (HMODULE)g_image) return FALSE;
    if (!strcmp(importedDllName, "kernel32.dll") && !strcmp(functionName, "WaitForSingleObject"))
        slot = (PVOID *)&g_importWaitForSingleObject;
    if (!strcmp(importedDllName, "kernel32.dll") && !strcmp(functionName, "GetProcAddress"))
        slot = (PVOID *)&g_importGetProcAddress;
    if (!strcmp(importedDllName, "rpcrt4.dll") && !strcmp(functionName, "RpcServerRegisterIf"))
        slot = (PVOID *)&g_importRpcServerRegisterIf;
    if (slot == NULL) return FALSE;
    *original = *slot;
    *slot = replacement;
    return TRUE;
}

static const SERVER_INTERFACE *g_registeredInterface;
static int g_wmiDeliveriesLookedFor;             /* since the last interface was registered */
static LONG WINAPI HostRpcServerRegisterIf(const SERVER_INTERFACE *serverInterface, PVOID managerType, PVOID managerRoutines)
{
    (void)managerType; (void)managerRoutines;
    if (g_wmiDeliveriesLookedFor != 1) Report(0, "the WMI service is looked for before each interface is registered, once");
    g_wmiDeliveriesLookedFor = 0;
    g_registeredInterface = serverInterface;
    return 0;
}

/*============================================================================
 * The model of the service controller.
 *==========================================================================*/
#define OPERATION_OF_THE_EVENTS 7                /* RSetServiceStatus: one the module's other file takes */
#define MOST_SERVICES    40
#define NAME_CHARACTERS  8
#define GROUPS           4                       /* load order groups, in this order; then the services without one */
#define NO_GROUP         GROUPS
#define NEVER_STARTED    1077                    /* ERROR_SERVICE_NEVER_STARTED */

typedef struct {
    CONTROLLER_SERVICE    record;                /* first, so that a record is its service */
    CONTROLLER_DEPENDENCY needs[4];
    WCHAR  name[NAME_CHARACTERS];                /* "S" and two digits */
    int    group;
    enum { NO_DEVICE_LIST, ENABLED, SECOND_ENABLED, SWITCHED_OFF } hardwareProfile;     /* what is known of its devices */
    DWORD  launchError;                          /* what starting its program ends with */
    double launchTime, pendingTime;              /* milliseconds */
    int    stopsAtOnce, hangs;
    double startedAt, reportedAt;                /* host seconds */
    double reportsAt;                            /* host seconds; 0: nothing to report */
    int    timesStarted;
    int    markedByController, hasBeenTried;     /* "start now" is the model's own mark; it has been started, or failed to */
} MODEL_SERVICE;

static MODEL_SERVICE   g_services[MOST_SERVICES];
static int             g_serviceCount;
static struct { CONTROLLER_SERVICE *unused, *first; } g_listHead;    /* as in services.exe: "previous" of the first */
static int             g_groupNames[GROUPS];     /* only their addresses matter */
static pthread_mutex_t g_startLock;              /* ScServiceStartCriticalSection */
static pthread_mutex_t g_recordLock;             /* ScServiceRecordLock           */
static HANDLE          g_statusChanged;
static int volatile    g_automaticStartPhase;    /* the group whose turn it is; -1: not begun or over */
static int volatile    g_automaticStartOver;
static double volatile g_automaticStartEnded;
static int volatile    g_lastKnownGoodReverted;
static int volatile    g_servicesRun;            /* the thread behind the services' programs */

static MODEL_SERVICE *ServiceOf(CONTROLLER_SERVICE *record) { return (MODEL_SERVICE *)record; }

/*----------------------------------------------------------------------------
 * The Plug and Play manager: a service has two devices, and is switched off in
 * the hardware profile when both are.
 *--------------------------------------------------------------------------*/
static MODEL_SERVICE *ServiceNamed(LPCWSTR name)
{
    return &g_services[(name[1] - '0') * 10 + name[2] - '0'];
}
static DWORD WINAPI ModelGetDeviceListSize(HANDLE binding, LPCWSTR filter, DWORD *characters, DWORD flags)
{
    if (binding != NULL || flags != 2) Report(0, "the Plug and Play manager was asked for something else");
    *characters = 5;                             /* less than the list takes, as for a service that has no device yet */
    return ServiceNamed(filter)->hardwareProfile == NO_DEVICE_LIST ? 0x25 : 0;
}
static DWORD WINAPI ModelGetDeviceList(HANDLE binding, LPCWSTR filter, LPWSTR devices, DWORD *characters, DWORD flags)
{
    static const WCHAR list[] = L"ROOT\\LEGACY_Sxx\\0000\0ROOT\\LEGACY_Sxx\\0001\0";
    const DWORD length = sizeof(list) / sizeof(WCHAR);
    DWORD index;
    if (binding != NULL || flags != 2 || *characters < 200) Report(0, "the Plug and Play manager was given too little room");
    for (index = 0; index < length; index++) devices[index] = list[index];
    for (index = 0; index < 2; index++) {
        devices[13 + 21 * index] = filter[1];
        devices[14 + 21 * index] = filter[2];
    }
    *characters = length;
    return 0;
}
static DWORD WINAPI ModelHwProfFlags(HANDLE binding, DWORD action, LPCWSTR device, DWORD profile, DWORD *deviceFlags,
                                     PVOID vetoType, LPWSTR vetoName, DWORD vetoNameCharacters, DWORD flags)
{
    int state = ServiceNamed(device + 12)->hardwareProfile, second = device[19] == '1';
    if (binding != NULL || action != 1 || profile != 0 || vetoType != NULL || vetoName != NULL || vetoNameCharacters != 0 || flags != 0)
        Report(0, "the Plug and Play manager was asked for something else about a device");
    if (device[0] != 'R' || device[16] != '0') Report(0, "the Plug and Play manager was asked about something that is no device");
    *deviceFlags = state == ENABLED || (state == SECOND_ENABLED && second) ? 0 : second ? 2 : 1;
    return 0;
}
FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName)
{
    if (module != (HMODULE)&g_plugAndPlayManagerLoaded) abort();
    if (!strcmp(procedureName, "PNP_GetDeviceListSize")) return (FARPROC)ModelGetDeviceListSize;
    if (!strcmp(procedureName, "PNP_GetDeviceList")) return (FARPROC)ModelGetDeviceList;
    return !strcmp(procedureName, "PNP_HwProfFlags") ? (FARPROC)ModelHwProfFlags : NULL;
}

/* ScCleanupStartFailure: first the state, then the error. */
static void ModelFail(CONTROLLER_SERVICE *record, DWORD error)
{
    record->startState = START_STATE_FAILED;
    record->startError = error;
}

/* ScStartService: starts a service's program; the service reports in later. */
static DWORD ModelLaunch(CONTROLLER_SERVICE *record, BOOL onMainThread)
{
    MODEL_SERVICE *service = ServiceOf(record);
    const CONTROLLER_DEPENDENCY *dependency;
    int automatic = onMainThread && (record->flags & SERVICE_FLAG_START_REQUESTED) != 0;

    pthread_mutex_lock(&g_recordLock);           /* waits for a report that is being noted */
    pthread_mutex_unlock(&g_recordLock);
    if (record->state != SERVICE_STATE_STOPPED) return ERROR_SERVICE_ALREADY_RUNNING_;
    if (record->startType == START_TYPE_DISABLED) Report(0, "service %d was started although it is disabled", (int)(service - g_services));
    if (record->flags & SERVICE_FLAG_DELETED) Report(0, "service %d was started although it is deleted", (int)(service - g_services));
    if (service->hardwareProfile == SWITCHED_OFF)
        Report(0, "service %d was started although the hardware profile switches it off", (int)(service - g_services));
    /* The controller itself starts one early when another automatic one needs it; a request must not. */
    if (automatic && service->group > g_automaticStartPhase && !service->markedByController && !service->hasBeenTried)
        Report(0, "automatic service %d of group %d was started in the turn of group %d", (int)(service - g_services),
               service->group, g_automaticStartPhase);
    service->markedByController = 0;
    service->hasBeenTried = 1;
    for (dependency = record->dependencies; dependency != NULL; dependency = dependency->next)
        if (dependency->kind == DEPENDS_ON_SERVICE && dependency->service->state != 4 && !ServiceOf(dependency->service)->stopsAtOnce)
            Report(0, "service %d was started before service %d, which it needs, ran", (int)(service - g_services),
                   (int)(ServiceOf(dependency->service) - g_services));
    HostPause(service->launchTime);
    if (service->launchError != 0) return service->launchError;
    pthread_mutex_lock(&g_recordLock);
    service->timesStarted++;
    record->state = 2;                           /* start pending */
    record->exitCode = 0;
    service->startedAt = HostSeconds();
    service->reportedAt = 0;
    service->reportsAt = service->hangs ? 0 : service->startedAt + service->pendingTime / 1000 / TIME_SCALE;
    pthread_mutex_unlock(&g_recordLock);
    return 0;
}

/* The services' programs: each reports "running" (or "stopped") in its time, and
   RSetServiceStatus notes it: the state first, then, at the end of a start, the
   start state. A service that has stopped is stopping for the controller until
   RemovalThread has got the locks that the automatic start holds; in between its
   state says "stopped" for a moment (here for a long one). */
static void *ServicePrograms(void *parameter)
{
    (void)parameter;
    while (g_servicesRun) {
        int index;
        double now = HostSeconds();
        for (index = 0; index < g_serviceCount; index++) {
            MODEL_SERVICE *service = &g_services[index];
            CONTROLLER_SERVICE *record = &service->record;
            if (record->state == SERVICE_STATE_STOP_PENDING && g_automaticStartOver) record->state = SERVICE_STATE_STOPPED;
            if (service->reportsAt == 0 || service->reportsAt > now) continue;
            pthread_mutex_lock(&g_recordLock);
            service->reportsAt = 0;
            service->reportedAt = now;
            record->state = service->stopsAtOnce ? SERVICE_STATE_STOPPED : 4;
            if (service->stopsAtOnce) HostPause(1);
            record->startState = service->stopsAtOnce ? START_STATE_FAILED : START_STATE_STARTED;
            SetEvent(g_statusChanged);
            if (service->stopsAtOnce) {
                HostPause(3);
                record->state = SERVICE_STATE_STOP_PENDING;
            }
            pthread_mutex_unlock(&g_recordLock);
        }
        HostPause(2);
    }
    return NULL;
}

/* ScSetServiceStartRequest */
static void ModelRequest(CONTROLLER_SERVICE *record, BOOL onDemand)
{
    CONTROLLER_DEPENDENCY *dependency;
    if (record->flags & SERVICE_FLAG_START_REQUESTED) return;
    record->flags |= SERVICE_FLAG_START_REQUESTED;
    if (record->startType == START_TYPE_DISABLED || ServiceOf(record)->hardwareProfile == SWITCHED_OFF) {
        record->startState = START_STATE_FAILED;
        record->startError = 1058;
    }
    else if (record->flags & SERVICE_FLAG_DELETED) { record->startState = START_STATE_FAILED; record->startError = 1072; }
    else if (record->state == SERVICE_STATE_STOPPED)
        record->startState = onDemand || record->exitCode == NEVER_STARTED ? START_STATE_NEVER : START_STATE_FAILED;
    else record->startState = record->state == 2 ? START_STATE_PENDING : START_STATE_STARTED;
    for (dependency = record->dependencies; dependency != NULL; dependency = dependency->next)
        if (dependency->kind == DEPENDS_ON_SERVICE) ModelRequest(dependency->service, onDemand);
}

/* ScMarkGroupStartNow */
static BOOL ModelMarkGroup(int group)
{
    CONTROLLER_SERVICE *record;
    BOOL any = FALSE;
    for (record = g_listHead.first; record != NULL; record = record->next) {
        if (ServiceOf(record)->group != group || !(record->flags & SERVICE_FLAG_START_REQUESTED)) continue;
        if (record->startState == START_STATE_NEVER) {
            record->startError = 0;
            ServiceOf(record)->markedByController = 1;
            record->startState = START_STATE_NOW;
        }
        if (record->startState == START_STATE_NOW || record->startState == START_STATE_PENDING) any = TRUE;
    }
    return any;
}

/* ScDependenciesStarted */
static BOOL ModelDependenciesStarted(CONTROLLER_SERVICE *record, BOOL *circular, BOOL *done, BOOL *wait)
{
    CONTROLLER_DEPENDENCY *dependency;
    BOOL ready = TRUE;
    for (dependency = record->dependencies; dependency != NULL; dependency = dependency->next) {
        CONTROLLER_SERVICE *needed = dependency->service;
        if (dependency->kind != DEPENDS_ON_SERVICE) continue;
        if (needed->startState == START_STATE_FAILED) {
            ModelFail(record, 1068);
            *done = FALSE;
            return FALSE;
        }
        if (needed->startState == START_STATE_NEVER) {
            int group = ServiceOf(record)->group, neededGroup = ServiceOf(needed)->group;
            if (group != NO_GROUP && neededGroup != NO_GROUP && neededGroup > group) {
                *circular = TRUE;
                ModelFail(record, 1059);
                return FALSE;
            }
            needed->startError = 0;
            ServiceOf(needed)->markedByController = 1;
            needed->startState = START_STATE_NOW;
            *done = FALSE;
        }
        if (needed->startState != START_STATE_STARTED) { ready = FALSE; *wait = TRUE; }
    }
    return ready;
}

/* ScStartMarkedServices */
static DWORD ModelStartMarked(CONTROLLER_SERVICE *request, BOOL waitForAll, BOOL onMainThread)
{
    BOOL done;
    ResetEvent(g_statusChanged);
    do {
        BOOL pending = FALSE, wait = FALSE, circular = FALSE;
        CONTROLLER_SERVICE *record;
        done = TRUE;
        for (record = g_listHead.first; record != NULL; record = record->next) {
            /* ScHandleServiceFailure */
            if (request == NULL && record->startState == START_STATE_FAILED && record->errorControl > ERROR_CONTROL_NORMAL &&
                (record->flags & SERVICE_FLAG_START_REQUESTED) && record->startError != 1069) g_lastKnownGoodReverted++;
            if (record->startState == START_STATE_NOW) {
                DWORD error;
                if (!ModelDependenciesStarted(record, &circular, &done, &wait)) continue;
                error = ModelLaunch(record, onMainThread);
                record->startError = error;
                if (record != request) done = FALSE;
                if (error != 0 && error != ERROR_SERVICE_ALREADY_RUNNING_) record->startState = START_STATE_FAILED;
                else {
                    DWORD state = record->state;
                    if (state == 2) pending = TRUE;
                    record->startState = state == SERVICE_STATE_STOPPED ? START_STATE_FAILED : state == 2 ? START_STATE_PENDING
                                                                                                         : START_STATE_STARTED;
                }
            } else if (record->startState == START_STATE_PENDING && record != request) {
                DWORD state = record->state;
                if (state == SERVICE_STATE_STOPPED) record->startState = START_STATE_FAILED;
                else if (state == 4) record->startState = START_STATE_STARTED;
                else { done = FALSE; pending = wait = TRUE; }
            }
        }
        if (!pending || (!wait && !waitForAll)) {
            if ((done && wait) || circular) {
                if (request == NULL) Report(0, "the automatic start gave a load order group up because of circular dependencies");
                return 1059;
            }
        } else if (g_importWaitForSingleObject(g_statusChanged, 80000) == 258) {
            /* ScLookForHungServices */
            for (record = g_listHead.first; record != NULL; record = record->next)
                if (record->startState == START_STATE_PENDING && record->state == 2) ModelFail(record, 1070);
        } else ResetEvent(g_statusChanged);
    } while (!done);
    return 0;
}

/* ScStartServiceAndDependencies; without a service: the automatic start. The
   caller of a request reads the service's start error after it has left the
   critical section (RStartServiceW), and so two programs that ask for the same
   failing service at the same time can see each other's. The model reads it
   before: what the module answers is to be exact. */
static DWORD ModelStart(CONTROLLER_SERVICE *request)
{
    CONTROLLER_SERVICE *record;
    DWORD error = 0, firstError = 0;
    int group, marked = 0;
    pthread_mutex_lock(&g_startLock);
    if (request != NULL) {
        if (ServiceOf(request)->hardwareProfile == SWITCHED_OFF) error = 1058;
        else if (request->state != SERVICE_STATE_STOPPED) error = ERROR_SERVICE_ALREADY_RUNNING_;
        else ModelRequest(request, TRUE);
    } else {
        for (record = g_listHead.first; record != NULL; record = record->next)
            if (record->startType == 2) ModelRequest(record, FALSE);
    }
    marked = error == 0;
    for (group = 0; error == 0 && group <= NO_GROUP; group++) {
        if (request == NULL) g_automaticStartPhase = group;
        if (ModelMarkGroup(group)) {
            DWORD groupError = ModelStartMarked(request, request == NULL || ServiceOf(request)->group != group, request == NULL);
            if (firstError == 0) firstError = groupError;
        }
    }
    if (error == 0) error = firstError;
    if (marked)
        for (record = g_listHead.first; record != NULL; record = record->next) record->flags &= ~SERVICE_FLAG_START_REQUESTED;
    if (request == NULL) { g_automaticStartPhase = -1; g_automaticStartEnded = HostSeconds(); g_automaticStartOver = 1; }
    else if (error == 0) error = request->startError;
    pthread_mutex_unlock(&g_startLock);
    return error;
}

/* RStartServiceW. The image holds the instructions the module looks for, behind
   a jump to this routine. */
static int volatile g_originalCalls;
static __thread int g_threadWentOriginalWay;     /* the module handed this thread's request on */
static DWORD WINAPI ModelRStartService(CONTROLLER_HANDLE *handle, DWORD argumentCount, PVOID arguments)
{
    (void)argumentCount; (void)arguments;
    __sync_add_and_fetch(&g_originalCalls, 1);
    g_threadWentOriginalWay = 1;
    if (*(DWORD *)(g_image + IMAGE_SHUTDOWN_FLAG)) return 1115;
    if (handle->signature != SERVICE_SIGNATURE_) return 6;
    if (!(handle->grantedAccess & SERVICE_START_ACCESS)) return 5;
    if (handle->service->startType == START_TYPE_DISABLED) return 1058;
    if (handle->service->flags & SERVICE_FLAG_DELETED) return 1072;
    return ModelStart(handle->service);
}

/*============================================================================
 * What the module tells exadvapi_wmidelivery.c and exadvapi_serviceevents.c.
 *==========================================================================*/
void ExaTakeWmiDeliveries(void) { g_wmiDeliveriesLookedFor++; }

static int g_eventsBegun, g_eventTablesGiven;
static __thread int g_threadStartedService;      /* this thread's request has started a service, says the module */

void ExaBeginServiceEvents(HMODULE controller, HANDLE controllerThread)
{
    if (controller != (HMODULE)g_image || controllerThread != (HANDLE)&g_mainThreadObject)
        Report(0, "the events are begun with the controller and its first thread");
    g_eventsBegun++;
}

void ExaTakeEventRoutines(PVOID *routines, DWORD count)
{
    if (count != 43 || g_eventsBegun == 0) Report(0, "the events get the controller's whole table, after they have begun");
    routines[OPERATION_OF_THE_EVENTS] = (PVOID)OPERATION_OF_THE_EVENTS;         /* the controller's own table must not have it */
    g_eventTablesGiven++;
}

void ExaServiceWasStarted(const CONTROLLER_HANDLE *handle)
{
    if (!IsServiceHandle(handle)) Report(0, "the events are told of a service");
    g_threadStartedService++;
}

/*============================================================================
 * The controller's start: image, interface, imports, module.
 *==========================================================================*/
static SERVER_INTERFACE g_originalInterface;
static SERVER_ROUTINES  g_originalRoutines;
static RPC_STUBS        g_originalStubs;
static PVOID            g_originalTable[43];

static void WriteStartRoutine(BYTE *routine)
{
    static const BYTE instructions[] = {
        0x83, 0x3D, 0, 0, 0, 0, 0x00,  0x56, 0x57,  0x8B, 0x75, 0x08,  0x81, 0x3E, 0x73, 0x45, 0x72, 0x76,  0x6A, 0x10,
        0xFF, 0x76, 0x08,  0x90,  0x8B, 0x76, 0x0C,  0x83, 0x7E, 0x44, 0x04,  0xF6, 0x46, 0x20, 0x01,  0x90,  0x8B, 0x46, 0x60 };
    routine[0] = 0xE9;                           /* jmp ModelRStartService */
    *(DWORD_IN_CODE *)(routine + 1) = (DWORD)((ULONG_PTR)ModelRStartService - (ULONG_PTR)(routine + 5));
    memcpy(routine + 5, instructions, sizeof(instructions));
    *(DWORD_IN_CODE *)(routine + 7) = (DWORD)(ULONG_PTR)(g_image + IMAGE_SHUTDOWN_FLAG);
}

static void ResetModule(void)
{
    g_startServiceW = g_startServiceA = NULL;
    g_controllerThread = NULL;
    g_controllerThreadId = 0;
    if (g_requests != NULL) Report(0, "a request was left in the list");
    g_requests = NULL;
    if (g_requestMade != NULL) CloseHandle(g_requestMade);
    g_requestMade = NULL;
    g_automaticStartHasPaused = FALSE;
    g_plugAndPlayManagerLoaded = 1;
    g_shutdownInProgress = NULL;
    g_controllerWaitForSingleObject = WaitForSingleObject;
    g_rpcServerRegisterIf = NULL;
    g_controllerGetProcAddress = NULL;
    g_importWaitForSingleObject = WaitForSingleObject;
    g_importRpcServerRegisterIf = HostRpcServerRegisterIf;
    g_importGetProcAddress = NULL;
    g_registeredInterface = NULL;
    memset(&g_mainThreadObject, 0, sizeof(g_mainThreadObject));
    g_mainThreadObject.manualReset = 1;
    *(DWORD *)(g_image + IMAGE_SHUTDOWN_FLAG) = 0;
}

static void BuildInterface(void)
{
    int index;
    for (index = 0; index < 43; index++) g_originalTable[index] = (PVOID)(ULONG_PTR)(0x1000 + index);
    WriteStartRoutine(g_image + IMAGE_START_ROUTINE);
    g_originalTable[OPERATION_START_SERVICE_W] = g_image + IMAGE_START_ROUTINE;
    g_originalTable[OPERATION_START_SERVICE_A] = (PVOID)ModelRStartService;
    g_originalRoutines.stubDescription = (PVOID)0x2000;
    g_originalRoutines.routines = (const PVOID *)g_originalTable;
    g_originalRoutines.formats[0] = (PVOID)0x3000;
    g_originalStubs.routineCount = 43;
    memset(&g_originalInterface, 0, sizeof(g_originalInterface));
    g_originalInterface.length = sizeof(g_originalInterface);
    memcpy(g_originalInterface.interfaceId.identifier, kServiceControllerInterface, 16);
    g_originalInterface.interfaceId.majorVersion = 2;
    g_originalInterface.stubs = &g_originalStubs;
    g_originalInterface.serverRoutines = &g_originalRoutines;
}

static START_SERVICE_ROUTINE RegisteredRoutine(int operation)
{
    return (START_SERVICE_ROUTINE)g_registeredInterface->serverRoutines->routines[operation];
}

/*============================================================================
 * Services and requests.
 *==========================================================================*/
static CONTROLLER_SERVICE *AddService(int group, DWORD startType, double launchTime, double pendingTime)
{
    MODEL_SERVICE *service = &g_services[g_serviceCount++];
    CONTROLLER_SERVICE *record = &service->record, *last = (CONTROLLER_SERVICE *)&g_listHead;
    memset(service, 0, sizeof(*service));
    while (last->next != NULL) last = last->next;
    last->next = record;
    record->previous = last;
    record->signature = SERVICE_SIGNATURE_;
    record->type = 0x10;
    record->state = SERVICE_STATE_STOPPED;
    record->exitCode = NEVER_STARTED;
    record->startType = startType;
    record->errorControl = ERROR_CONTROL_NORMAL;
    service->name[0] = 'S';
    service->name[1] = (WCHAR)('0' + (g_serviceCount - 1) / 10);
    service->name[2] = (WCHAR)('0' + (g_serviceCount - 1) % 10);
    record->name = service->name;
    service->hardwareProfile = g_serviceCount % 3 == 0 ? NO_DEVICE_LIST : g_serviceCount % 3 == 1 ? ENABLED : SECOND_ENABLED;
    record->group = group == NO_GROUP ? NULL : &g_groupNames[group];
    service->group = group;
    service->launchTime = launchTime;
    service->pendingTime = pendingTime;
    return record;
}

static void AddNeed(CONTROLLER_SERVICE *record, CONTROLLER_SERVICE *needed)
{
    MODEL_SERVICE *service = ServiceOf(record);
    int count = 0;
    CONTROLLER_DEPENDENCY **end = &record->dependencies;
    while (*end != NULL) { end = &(*end)->next; count++; }
    service->needs[count].kind = needed != NULL ? DEPENDS_ON_SERVICE : 0x81;
    service->needs[count].service = needed;
    *end = &service->needs[count];
}

static void ForgetServices(void)
{
    g_serviceCount = 0;
    g_listHead.first = NULL;
    g_automaticStartPhase = -1;
    g_automaticStartOver = 0;
    g_automaticStartEnded = 0;
    g_originalCalls = 0;
    g_lastKnownGoodReverted = 0;
}

/* The controller's main routine, on its first thread. */
static void *ControllerThread(void *parameter)
{
    (void)parameter;
    g_threadId = 0;                              /* a new thread: a new number */
    ExAdvapiServiceControllerStartup();
    g_importRpcServerRegisterIf(&g_originalInterface, NULL, NULL);
    ModelStart(NULL);
    HostPause(5);                                /* what is left to do before the thread ends */
    HostSignal(&g_mainThreadObject, 1);
    return NULL;
}

typedef struct {
    CONTROLLER_SERVICE *record;
    double  askAt;                               /* milliseconds after the controller's start; -1: as soon as it can join */
    int     operation;
    DWORD   argumentCount, access;
    DWORD   answer;
    double  asked, answered;                     /* host seconds */
    int     joined;                              /* answered by the module, not by the controller's own routine */
    int     told;                                /* how often it has been told as a start */
    pthread_t thread;
} REQUEST;

static double g_controllerStarted;
static void *RequestThread(void *parameter)
{
    REQUEST *request = parameter;
    CONTROLLER_HANDLE handle = { SERVICE_SIGNATURE_, 0, request->access, request->record };
    if (request->askAt >= 0) {
        double left = request->askAt - (HostSeconds() - g_controllerStarted) * 1000 * TIME_SCALE;
        if (left > 0) HostPause(left);
    } else {
        while (!g_automaticStartHasPaused && !g_automaticStartOver) HostPause(1);
    }
    while (g_registeredInterface == NULL) HostPause(1);
    g_threadWentOriginalWay = g_threadStartedService = 0;
    request->asked = HostSeconds();
    request->answer = RegisteredRoutine(request->operation)(&handle, request->argumentCount, NULL);
    request->answered = HostSeconds();
    request->joined = !g_threadWentOriginalWay;
    request->told = g_threadStartedService;
    return NULL;
}

static void RunController(REQUEST *requests, int requestCount)
{
    pthread_t controller, programs;
    int index;
    g_statusChanged = CreateEventW(NULL, TRUE, FALSE, NULL);
    ResetModule();
    g_servicesRun = 1;
    g_controllerStarted = HostSeconds();
    pthread_create(&programs, NULL, ServicePrograms, NULL);
    pthread_create(&controller, NULL, ControllerThread, NULL);
    for (index = 0; index < requestCount; index++) pthread_create(&requests[index].thread, NULL, RequestThread, &requests[index]);
    for (index = 0; index < requestCount; index++) pthread_join(requests[index].thread, NULL);
    pthread_join(controller, NULL);
    for (index = 0; index < requestCount; index++)
        if (requests[index].told != (requests[index].answer == 0))
            Report(0, "a request answered %u was told %d times as a start", (unsigned)requests[index].answer, requests[index].told);
    g_servicesRun = 0;
    pthread_join(programs, NULL);
    free(g_statusChanged);
}

static REQUEST Ask(CONTROLLER_SERVICE *record, double askAt)
{
    REQUEST request;
    memset(&request, 0, sizeof(request));
    request.record = record;
    request.askAt = askAt;
    request.operation = OPERATION_START_SERVICE_W;
    request.access = SERVICE_START_ACCESS;
    return request;
}

/*============================================================================
 * The scenes of the comment in the module, one by one.
 *==========================================================================*/
#define SCENE(number, expected, joins, text) \
    Report(requests[number].answer == (expected) && requests[number].joined == (joins), \
           text " (answer %u after %.0f ms, %s)", (unsigned)requests[number].answer, WaitedFor(&requests[number]), \
           requests[number].joined ? "with the automatic start" : "from the controller's own routine")

static double WaitedFor(const REQUEST *request)          /* milliseconds */
{
    return (request->answered - request->asked) * 1000 * TIME_SCALE;
}

static void TestScenes(void)
{
    CONTROLLER_SERVICE *early, *slow, *needsSlow, *demand, *chainEnd, *chainMiddle, *chain, *disabled, *needsDisabled, *missing,
                       *severe, *driver, *deleted, *needsGroup, *stopsAtOnce, *runs, *later, *needsLater, *switchedOff,
                       *needsSwitchedOff, *runsLater, *groupNeedsRunning, *stopsLater, *groupNeedsStopped;
    REQUEST requests[24];
    int count = 0;

    ForgetServices();
    early       = AddService(0, 2, 5, 60);                    /* the loop's first pause */
    later       = AddService(3, 2, 5, 20);
    AddService(1, 2, 5, 400);                                 /* holds the loop in group 1 for a while */
    slow        = AddService(NO_GROUP, 2, 5, 3000);           /* the Workstation service on a slow network */
    needsSlow   = AddService(NO_GROUP, 3, 5, 10);
    demand      = AddService(NO_GROUP, 3, 5, 10);
    chainEnd    = AddService(NO_GROUP, 3, 5, 10);
    chainMiddle = AddService(NO_GROUP, 3, 5, 10); AddNeed(chainMiddle, chainEnd); AddNeed(chainMiddle, early);
    chain       = AddService(NO_GROUP, 3, 5, 10); AddNeed(chain, chainMiddle); AddNeed(chain, chainEnd);
    disabled    = AddService(NO_GROUP, 4, 5, 10);
    needsDisabled = AddService(NO_GROUP, 3, 5, 10); AddNeed(needsDisabled, disabled);
    missing     = AddService(NO_GROUP, 3, 5, 10); ServiceOf(missing)->launchError = 2;
    severe      = AddService(NO_GROUP, 3, 5, 10); severe->errorControl = 2; ServiceOf(severe)->launchError = 2;
    driver      = AddService(NO_GROUP, 3, 5, 10); driver->type = 1;
    deleted     = AddService(NO_GROUP, 3, 5, 10); deleted->flags = SERVICE_FLAG_DELETED;
    needsGroup  = AddService(NO_GROUP, 3, 5, 10); AddNeed(needsGroup, NULL);
    stopsAtOnce = AddService(NO_GROUP, 3, 5, 10); ServiceOf(stopsAtOnce)->stopsAtOnce = 1;
    runs        = AddService(NO_GROUP, 3, 5, 10); runs->state = 4;
    needsLater  = AddService(NO_GROUP, 3, 5, 10); AddNeed(needsLater, later);
    AddNeed(needsSlow, slow);
    switchedOff = AddService(NO_GROUP, 3, 5, 10); ServiceOf(switchedOff)->hardwareProfile = SWITCHED_OFF;
    needsSwitchedOff = AddService(NO_GROUP, 3, 5, 10); AddNeed(needsSwitchedOff, switchedOff);

    requests[count++] = Ask(demand, -1);
    requests[count++] = Ask(chain, -1); requests[count - 1].operation = OPERATION_START_SERVICE_A;
    requests[count++] = Ask(missing, 1500);
    requests[count++] = Ask(disabled, 1500);
    requests[count++] = Ask(deleted, 1500);
    requests[count++] = Ask(runs, 1500);
    requests[count++] = Ask(stopsAtOnce, 1500);
    requests[count++] = Ask(needsLater, -1);
    requests[count++] = Ask(needsSlow, 1500);
    requests[count++] = Ask(needsDisabled, 1500);
    requests[count++] = Ask(severe, 1500);
    requests[count++] = Ask(driver, 1500);
    requests[count++] = Ask(needsGroup, 1500);
    requests[count++] = Ask(slow, 1500);
    requests[count++] = Ask(demand, 2000);
    requests[count++] = Ask(chainEnd, 1500); requests[count - 1].argumentCount = 1;
    requests[count++] = Ask(chainEnd, 1500); requests[count - 1].access = 4;
    requests[count++] = Ask(switchedOff, 1500);
    requests[count++] = Ask(needsSwitchedOff, 1500);
    runsLater   = AddService(2, 3, 5, 10); runsLater->state = 4;
    groupNeedsRunning = AddService(1, 3, 5, 10); AddNeed(groupNeedsRunning, runsLater);
    stopsLater  = AddService(2, 3, 5, 10);
    groupNeedsStopped = AddService(1, 3, 5, 10); AddNeed(groupNeedsStopped, stopsLater);
    requests[count++] = Ask(groupNeedsRunning, 1500);
    requests[count++] = Ask(groupNeedsStopped, 1500);
    requests[count++] = Ask(stopsAtOnce, 2200);
    RunController(requests, count);
    SCENE(0, 0, 1, "a service on demand starts while the automatic start waits for a slow one");
    SCENE(1, 0, 1, "so does one that needs others (RStartServiceA), and they with it");
    Report(chainMiddle->state == 4 && chainEnd->state == 4, "the services it needs run");
    SCENE(2, 2, 1, "a service whose program is missing: its error, at once");
    SCENE(3, 1058, 0, "a disabled service: the controller's own answer");
    SCENE(4, 1072, 0, "a deleted service: the controller's own answer");
    SCENE(5, 1056, 1, "a running service: already running, at once");
    SCENE(6, 0, 1, "a service that stops again at once: started");
    SCENE(7, 0, 1, "a service that needs an automatic one of a later group waits for that group's turn");
    SCENE(8, 0, 1, "a service that needs the slow one starts behind it");
    SCENE(9, 1068, 0, "a service that needs a disabled one: Windows 2000's way");
    SCENE(10, 2, 0, "a service that must not fail (ErrorControl severe): Windows 2000's way");
    Report(g_lastKnownGoodReverted == 0, "... and its failure does not restart the machine with the last known good configuration");
    SCENE(11, 0, 0, "a driver: Windows 2000's way");
    SCENE(12, 0, 0, "a service that needs a load order group: Windows 2000's way");
    SCENE(13, 1056, 1, "the slow service itself: already starting, at once");
    SCENE(14, 1056, 1, "a service on demand, asked for again: already running, at once");
    SCENE(15, 1056, 0, "a request with arguments: Windows 2000's way");
    SCENE(16, 5, 0, "a handle without the right to start: refused by the controller");
    SCENE(17, 1058, 0, "a service switched off in the hardware profile: Windows 2000's way");
    SCENE(18, 1068, 0, "a service that needs one that is: Windows 2000's way");
    SCENE(19, 0, 1, "a service that needs a running one of a later load order group");
    SCENE(20, 1059, 0, "a service that needs a stopped one of a later load order group: Windows 2000's way");
    SCENE(21, 0, 0, "the service that has stopped again, asked for once more: Windows 2000's way");
    Report(ServiceOf(stopsAtOnce)->timesStarted == 2, "... and it is really started a second time (%d times)",
           ServiceOf(stopsAtOnce)->timesStarted);
    Report(WaitedFor(&requests[0]) < 1000 && WaitedFor(&requests[2]) < 1000 && WaitedFor(&requests[3]) < 1000 &&
           WaitedFor(&requests[4]) < 1000 && WaitedFor(&requests[5]) < 1000 && WaitedFor(&requests[6]) < 1000 &&
           WaitedFor(&requests[13]) < 1000 && WaitedFor(&requests[14]) < 1000 && WaitedFor(&requests[16]) < 1000,
           "whoever need not wait for the slow service is answered at once");
}

/* The automatic services do not wait for what a program has asked for: neither
   for a service that takes its time to report in, nor for one that never does.
   But one that needs that service does wait for it. */
static void TestOrderBesideRequests(void)
{
    CONTROLLER_SERVICE *slowDemand, *hangingDemand, *next, *needsSlowDemand;
    REQUEST requests[2];
    ForgetServices();
    AddService(0, 2, 5, 300);
    next = AddService(2, 2, 5, 50);
    slowDemand = AddService(NO_GROUP, 3, 5, 4000);
    needsSlowDemand = AddService(NO_GROUP, 3, 5, 50); AddNeed(needsSlowDemand, slowDemand);
    hangingDemand = AddService(NO_GROUP, 3, 5, 0); ServiceOf(hangingDemand)->hangs = 1;
    AddService(NO_GROUP, 2, 5, 1000);
    requests[0] = Ask(slowDemand, -1);
    requests[1] = Ask(hangingDemand, -1);
    RunController(requests, 2);
    SCENE(0, 0, 1, "a service that takes its time to report in: started");
    SCENE(1, 0, 1, "a service that never reports in: started");
    Report(WaitedFor(&requests[0]) < 1500 && WaitedFor(&requests[1]) < 1500, "neither request waits for the report");
    Report(ServiceOf(next)->startedAt < ServiceOf(slowDemand)->startedAt + 1.5 / TIME_SCALE &&
           (g_automaticStartEnded - g_controllerStarted) * TIME_SCALE < 3.9,
           "the automatic services go on beside them (the automatic start took %.1f s)",
           (g_automaticStartEnded - g_controllerStarted) * TIME_SCALE);

    ForgetServices();
    AddService(0, 2, 5, 300);
    slowDemand = AddService(NO_GROUP, 3, 5, 1500);
    next = AddService(NO_GROUP, 2, 5, 50); AddNeed(next, slowDemand);
    /* The controller counts what an automatic service needs among the automatic ones. */
    requests[0] = Ask(slowDemand, -1);
    RunController(requests, 1);
    SCENE(0, 0, 1, "a service that an automatic one needs starts in its turn");
    Report(ServiceOf(slowDemand)->timesStarted == 1 && next->state == 4 &&
           ServiceOf(next)->startedAt >= ServiceOf(slowDemand)->reportedAt, "... and the automatic one behind it");
}

/* Services that need each other: the controller refuses the request, but the
   automatic start is over by then. (Windows 2000 leaves the marks of such
   services behind, and refuses every request after that, too.) */
static void TestServicesThatNeedEachOther(void)
{
    CONTROLLER_SERVICE *ring[3], *last;
    REQUEST requests[1];
    int index, other;
    ForgetServices();
    AddService(0, 2, 5, 300);
    for (index = 0; index < 3; index++) ring[index] = AddService(NO_GROUP, 3, 5, 10);
    for (index = 0; index < 3; index++)
        for (other = 0; other < 3; other++)
            if (other != index) AddNeed(ring[index], ring[other]);
    last = AddService(NO_GROUP, 2, 5, 1000);
    requests[0] = Ask(ring[1], -1);
    RunController(requests, 1);
    SCENE(0, 1059, 0, "a service that needs others that need it: Windows 2000's way");
    Report(last->state == 4, "... and every automatic service has started");
}

/* A service that is about to start for one request, and that something for
   another request needs although its load order group comes later. Once the
   first request is answered the service leaves the automatic start again, and
   the loop would take it for one that is still to come -- and give up. */
static void TestLaterGroupBesideAnotherRequest(void)
{
    CONTROLLER_SERVICE *slow, *wanted, *between, *outer, *last;
    REQUEST requests[2];
    ForgetServices();
    AddService(0, 2, 5, 1500);
    last = AddService(3, 2, 5, 10);
    slow = AddService(NO_GROUP, 3, 5, 600);
    wanted = AddService(2, 3, 5, 10); AddNeed(wanted, slow);
    between = AddService(1, 3, 5, 10); AddNeed(between, wanted); AddNeed(between, slow);
    outer = AddService(NO_GROUP, 3, 5, 10); AddNeed(outer, between);
    requests[0] = Ask(wanted, -1);
    requests[1] = Ask(outer, 400);
    RunController(requests, 2);
    SCENE(0, 0, 1, "a service of a load order group starts for a request behind the one it needs");
    Report((requests[1].answer == 0 || requests[1].answer == 1059) && !requests[1].joined && last->state == 4,
           "what needs it from an earlier group goes Windows 2000's way (%u), and no automatic service suffers",
           (unsigned)requests[1].answer);
}

/* A service that hangs is found out after 80 seconds without a change of any
   service, however often programs ask for something in that time. */
static void TestHungService(void)
{
    CONTROLLER_SERVICE *hangs, *missing, *needsHung;
    REQUEST requests[9];
    double took;
    int index;
    ForgetServices();
    AddService(0, 2, 5, 20);
    hangs = AddService(1, 2, 5, 0); ServiceOf(hangs)->hangs = 1;
    missing = AddService(NO_GROUP, 3, 5, 10); ServiceOf(missing)->launchError = 2;
    needsHung = AddService(NO_GROUP, 3, 5, 10); AddNeed(needsHung, hangs);
    requests[0] = Ask(needsHung, 500);
    for (index = 1; index < 9; index++) requests[index] = Ask(missing, 9000 * index);
    RunController(requests, 9);
    took = (g_automaticStartEnded - g_controllerStarted) * TIME_SCALE;
    Report(hangs->startState == START_STATE_FAILED && took > 79.5 && took < 84,
           "a hanging service is given up after 80 s, eight other requests notwithstanding (%.1f s)", took);
    Report(requests[0].answer == 1068, "what needs it fails with it (%u)", (unsigned)requests[0].answer);
    for (index = 1; index < 9 && requests[index].answer == 2 && requests[index].joined && WaitedFor(&requests[index]) < 1000; index++) ;
    Report(index == 9, "and the others were answered at once");
}
#undef SCENE

/* A shutdown while Windows starts: the controller refuses, nothing is marked --
   also for a request that has been waiting for a load order group's turn. */
static void TestShutdown(void)
{
    CONTROLLER_SERVICE *demand, *later, *needsLater;
    CONTROLLER_HANDLE handle;
    REQUEST waiting;
    pthread_t controller, programs, requester;
    DWORD answer;
    ForgetServices();
    AddService(0, 2, 5, 900);
    later = AddService(3, 2, 5, 20);
    demand = AddService(NO_GROUP, 3, 5, 10);
    needsLater = AddService(NO_GROUP, 3, 5, 10); AddNeed(needsLater, later);
    waiting = Ask(needsLater, -1);
    g_statusChanged = CreateEventW(NULL, TRUE, FALSE, NULL);
    ResetModule();
    g_servicesRun = 1;
    g_controllerStarted = HostSeconds();
    pthread_create(&programs, NULL, ServicePrograms, NULL);
    pthread_create(&controller, NULL, ControllerThread, NULL);
    pthread_create(&requester, NULL, RequestThread, &waiting);
    while (!g_automaticStartHasPaused || g_requests == NULL) HostPause(1);
    HostPause(100);
    *(DWORD *)(g_image + IMAGE_SHUTDOWN_FLAG) = 1;
    handle.signature = SERVICE_SIGNATURE_; handle.version = 0; handle.grantedAccess = 0x10; handle.service = demand;
    answer = RegisteredRoutine(OPERATION_START_SERVICE_W)(&handle, 0, NULL);
    Report(answer == 1115 && demand->startState == START_STATE_NEVER, "Windows shuts down: the controller refuses (%u)", (unsigned)answer);
    pthread_join(requester, NULL);
    Report(waiting.answer == 1115 && needsLater->startState == START_STATE_NEVER,
           "... also a request that has been waiting for the turn of a load order group (%u after %.0f ms)", (unsigned)waiting.answer,
           (waiting.answered - waiting.asked) * 1000 * TIME_SCALE);
    pthread_join(controller, NULL);
    g_servicesRun = 0;
    pthread_join(programs, NULL);
    free(g_statusChanged);
}

/*============================================================================
 * Rounds of chance.
 *==========================================================================*/
static unsigned g_random;
static int Chance(int below)
{
    g_random = g_random * 1103515245u + 12345u;
    return (int)((g_random >> 16) % (unsigned)below);
}

/* Does it, or something it needs, need a service of a later load order group?
   The controller starts it if that one runs, and refuses it if it does not. */
static int NeedsLaterGroup(CONTROLLER_SERVICE *record)
{
    const CONTROLLER_DEPENDENCY *dependency;
    for (dependency = record->dependencies; dependency != NULL; dependency = dependency->next) {
        int group = ServiceOf(record)->group, neededGroup = ServiceOf(dependency->service)->group;
        if ((group != NO_GROUP && neededGroup != NO_GROUP && neededGroup > group) || NeedsLaterGroup(dependency->service)) return 1;
    }
    return 0;
}

/* The latest group among the service and everything it needs. */
static int LatestGroup(CONTROLLER_SERVICE *record)
{
    const CONTROLLER_DEPENDENCY *dependency;
    int latest = ServiceOf(record)->group;
    for (dependency = record->dependencies; dependency != NULL; dependency = dependency->next) {
        int group = LatestGroup(dependency->service);
        if (group > latest) latest = group;
    }
    return latest;
}

/* What the controller answers for a service that nobody has started yet: 0 or
   an error; a request may also find it started by another. */
static DWORD ExpectedAnswer(const CONTROLLER_SERVICE *record)
{
    const CONTROLLER_DEPENDENCY *dependency;
    if (record->startType == START_TYPE_DISABLED) return 1058;
    if (record->flags & SERVICE_FLAG_DELETED) return 1072;
    if (((const MODEL_SERVICE *)record)->hardwareProfile == SWITCHED_OFF) return 1058;
    for (dependency = record->dependencies; dependency != NULL; dependency = dependency->next)
        if (dependency->kind == DEPENDS_ON_SERVICE && ExpectedAnswer(dependency->service) != 0) return 1068;
    return ((const MODEL_SERVICE *)record)->launchError;
}

/* No real machine starts a service that must not fail, and does, with Windows:
   it would go back to its last known good configuration every time. */
static void LetFail(CONTROLLER_SERVICE *record)
{
    const CONTROLLER_DEPENDENCY *dependency;
    record->errorControl = ERROR_CONTROL_NORMAL;
    for (dependency = record->dependencies; dependency != NULL; dependency = dependency->next)
        if (dependency->kind == DEPENDS_ON_SERVICE) LetFail(dependency->service);
}

/* The services and requests of a round in which something went wrong. */
static void DescribeRound(const REQUEST *requests, int count)
{
    int index;
    for (index = 0; index < g_serviceCount; index++) {
        const MODEL_SERVICE *service = &g_services[index];
        const CONTROLLER_DEPENDENCY *dependency;
        printf("     service %d: group %d, start type %u, error control %u, flags %u, launch error %u, profile %d, started %d times, needs",
               index, service->group, (unsigned)service->record.startType, (unsigned)service->record.errorControl,
               (unsigned)service->record.flags, (unsigned)service->launchError, service->hardwareProfile, service->timesStarted);
        for (dependency = service->record.dependencies; dependency != NULL; dependency = dependency->next)
            printf(" %d", (int)(ServiceOf(dependency->service) - g_services));
        printf("\n");
    }
    for (index = 0; index < count; index++)
        printf("     request for service %d at %.0f ms (answered at %.0f): %u%s\n",
               (int)(ServiceOf(requests[index].record) - g_services), (requests[index].asked - g_controllerStarted) * 1000 * TIME_SCALE,
               (requests[index].answered - g_controllerStarted) * 1000 * TIME_SCALE, (unsigned)requests[index].answer,
               requests[index].joined ? "" : ", Windows 2000's way");
}

/* Is it, or something it needs, a service that stops again? */
static int NeedsStoppingService(CONTROLLER_SERVICE *record)
{
    const CONTROLLER_DEPENDENCY *dependency;
    if (ServiceOf(record)->stopsAtOnce) return 1;
    for (dependency = record->dependencies; dependency != NULL; dependency = dependency->next)
        if (NeedsStoppingService(dependency->service)) return 1;
    return 0;
}

static int g_joined, g_original, g_requestsMade;

static void RunRound(int round)
{
    static REQUEST requests[64];
    int failuresBefore = g_failures;
    int automatic = 3 + Chance(10), onDemand = 3 + Chance(12), index, count = 4 + Chance(40), before;
    ForgetServices();
    AddService(0, 2, Chance(5), 20 + Chance(60));
    for (index = 1; index < automatic + onDemand; index++) {
        int isAutomatic = Chance(automatic + onDemand) < automatic;
        CONTROLLER_SERVICE *record = AddService(isAutomatic ? Chance(GROUPS + 3) % (GROUPS + 1) : Chance(4) ? NO_GROUP : Chance(GROUPS),
                                                isAutomatic ? 2 : 3, Chance(12), Chance(8) ? Chance(60) : 200 + Chance(400));
        if (!isAutomatic && Chance(8) == 0) record->startType = START_TYPE_DISABLED;
        if (!isAutomatic && Chance(20) == 0) record->flags = SERVICE_FLAG_DELETED;
        if (!isAutomatic && Chance(15) == 0) record->errorControl = 2 + Chance(2);
        if (!isAutomatic && Chance(12) == 0) ServiceOf(record)->hardwareProfile = SWITCHED_OFF;
        if (Chance(9) == 0) ServiceOf(record)->launchError = 2;
        else if (!isAutomatic && Chance(8) == 0) ServiceOf(record)->stopsAtOnce = 1;
        for (before = Chance(3); before > 0; before--) {
            CONTROLLER_SERVICE *needed = &g_services[Chance(index)].record;
            const CONTROLLER_DEPENDENCY *known;
            /* Among what the controller starts by itself, nothing needs a service of a later group. */
            if (isAutomatic && (NeedsLaterGroup(needed) || LatestGroup(needed) > ServiceOf(record)->group)) continue;
            for (known = record->dependencies; known != NULL && known->service != needed; known = known->next) ;
            if (known == NULL) AddNeed(record, needed);
        }
    }
    for (index = 0; index < g_serviceCount; index++)
        if (g_services[index].record.startType == 2) LetFail(&g_services[index].record);
    for (index = 0; index < count; index++) {
        requests[index] = Ask(&g_services[Chance(g_serviceCount)].record, Chance(6) ? Chance(900) : -1);
        requests[index].operation = Chance(2) ? OPERATION_START_SERVICE_W : OPERATION_START_SERVICE_A;
        requests[index].argumentCount = Chance(12) == 0;
    }
    RunController(requests, count);
    for (index = 0; index < count; index++) {
        const REQUEST *request = &requests[index];
        DWORD expected = ExpectedAnswer(request->record);
        if (NeedsLaterGroup(request->record) || NeedsStoppingService(request->record)) {
            if (request->answer != expected && request->answer != ERROR_SERVICE_ALREADY_RUNNING_ && request->answer != 1068 &&
                !(request->answer == 1059 && NeedsLaterGroup(request->record)))
                Report(0, "round %d: service %d, which needs a later group or a stopping service, answered %u", round,
                       (int)(ServiceOf(request->record) - g_services), (unsigned)request->answer);
            continue;
        }
        if (request->answer != expected && !(expected == 0 && request->answer == ERROR_SERVICE_ALREADY_RUNNING_))
            Report(0, "round %d: service %d answered %u, expected %u", round, (int)(ServiceOf(request->record) - g_services),
                   (unsigned)request->answer, (unsigned)expected);
        if (expected == 0 && request->record->state != 4 && request->record->state != 2)
            Report(0, "round %d: service %d was asked for and does not run", round, (int)(ServiceOf(request->record) - g_services));
    }
    for (index = 0; index < g_serviceCount; index++) {
        const MODEL_SERVICE *service = &g_services[index];
        if (service->timesStarted > 1 && !service->stopsAtOnce) Report(0, "round %d: service %d was started %d times", round, index, service->timesStarted);
        if (service->record.startState == START_STATE_NOW) Report(0, "round %d: a request for service %d was left behind", round, index);
        if (service->record.startType == 2 && ExpectedAnswer(&service->record) == 0 && service->timesStarted == 0 &&
            !NeedsLaterGroup(&g_services[index].record) && !NeedsStoppingService(&g_services[index].record))
            Report(0, "round %d: automatic service %d was never started", round, index);
    }
    if (g_lastKnownGoodReverted) Report(0, "round %d: the last known good configuration", round);
    if (g_failures != failuresBefore) DescribeRound(requests, count);
    g_requestsMade += count;
    g_original += g_originalCalls;
    g_joined += count - g_originalCalls;
}

/*============================================================================
 * The Server service's thread.
 *==========================================================================*/
static double volatile g_serverBusyFor;          /* milliseconds */
static DWORD volatile  g_serverBits;
static int volatile    g_serverCalls, g_serverImmediateCalls;
static DWORD volatile  g_serverAnswer;
static int volatile    g_serverInside;

static DWORD WINAPI ModelNetServerSetServiceBits(LPWSTR server, LPWSTR transport, DWORD serviceBits, DWORD updateImmediately)
{
    if (server != NULL || transport != NULL) Report(0, "the Server service was given a name");
    if (__sync_add_and_fetch(&g_serverInside, 1) != 1) Report(0, "two calls to the Server service at a time");
    HostPause(g_serverBusyFor);
    g_serverBits = serviceBits;
    g_serverCalls++;
    if (updateImmediately) g_serverImmediateCalls++;
    __sync_sub_and_fetch(&g_serverInside, 1);
    return g_serverAnswer;
}

static FARPROC WINAPI HostGetProcAddress(HMODULE module, LPCSTR name)
{
    (void)module;
    if ((ULONG_PTR)name < 0x10000) return (FARPROC)7;
    if (!strcmp(name, "I_NetServerSetServiceBits")) return (FARPROC)ModelNetServerSetServiceBits;
    return strcmp(name, "I_NetServerSetServiceBitsEx") ? NULL : (FARPROC)8;
}

static void WaitForAnnouncements(void)
{
    int index;
    for (index = 0; index < 20000 && g_threadsAlive != 0; index++) HostPause(5);
}

static void TestAnnouncements(void)
{
    SET_SERVICE_BITS_ROUTINE setServiceBits;
    double began, longest = 0, took;
    DWORD answer, bits = 0;
    int index;

    ResetModule();
    g_importGetProcAddress = g_controllerGetProcAddress = HostGetProcAddress;
    ExAdvapiServiceControllerStartup();
    Report(g_importGetProcAddress(NULL, "I_NetServerSetServiceBitsEx") == (FARPROC)8 && g_importGetProcAddress(NULL, (LPCSTR)5) == (FARPROC)7 &&
           g_importGetProcAddress(NULL, "Nothing") == NULL, "the controller finds every other routine as before");
    setServiceBits = (SET_SERVICE_BITS_ROUTINE)g_importGetProcAddress(NULL, "I_NetServerSetServiceBits");
    Report(setServiceBits == AnnounceServiceBits, "I_NetServerSetServiceBits is the module's");

    g_serverAnswer = 0;
    answer = setServiceBits(NULL, NULL, 0x11, TRUE);
    Report(answer == 0 && g_serverBits == 0x11 && g_serverImmediateCalls == 1, "a Server service that answers: told at once");
    WaitForAnnouncements();
    g_serverAnswer = 87;
    answer = setServiceBits(NULL, NULL, 0x12, FALSE);
    Report(answer == 87 && g_serverBits == 0x12, "... and its refusal is reported (%u)", (unsigned)answer);
    WaitForAnnouncements();
    g_serverAnswer = 0;

    g_serverBusyFor = 7500;
    began = HostSeconds();
    answer = setServiceBits(NULL, NULL, 0x21, FALSE);
    took = (HostSeconds() - began) * 1000 * TIME_SCALE;
    Report(answer == 0 && took >= 80 && took < 1500, "a Server service that is busy for 7.5 s holds the controller up for %.0f ms", took);
    for (index = 0; index < 20; index++) {
        began = HostSeconds();
        setServiceBits(NULL, NULL, bits = 0x100u + (DWORD)index, index == 7);
        took = (HostSeconds() - began) * 1000 * TIME_SCALE;
        if (took > longest) longest = took;
    }
    Report(longest < 1500, "... and what is announced meanwhile not at all (%.0f ms at most)", longest);
    WaitForAnnouncements();
    Report(g_serverBits == bits && g_serverCalls == 4 && g_serverImmediateCalls == 2,
           "it is told the newest value, once, and that one of them was urgent (value %x, %d calls, %d urgent)",
           (unsigned)g_serverBits, g_serverCalls, g_serverImmediateCalls);

    g_serverBusyFor = 0;
    for (index = 0; index < 3000; index++) {
        g_serverBusyFor = Chance(40) == 0 ? Chance(300) : 0;
        setServiceBits(NULL, NULL, bits = (DWORD)Chance(0x10000), Chance(2));
        if (Chance(3) == 0) HostPause(Chance(30));
    }
    WaitForAnnouncements();
    Report(g_serverBits == bits && g_threadsAlive == 0 && g_announcementsWaiting == 0,
           "3000 announcements to a Server service that is busy now and then: the last value arrives, no thread stays");
}

/*============================================================================
 * What the module takes for the controller.
 *==========================================================================*/
static void TestRecognition(int fileCount, char **files)
{
    SERVER_INTERFACE other;
    BYTE *routine = g_image + IMAGE_START_ROUTINE;
    int index;

    ResetModule();
    ExAdvapiServiceControllerStartup();
    g_importRpcServerRegisterIf(&g_originalInterface, NULL, NULL);
    Report(g_registeredInterface != &g_originalInterface && RegisteredRoutine(19) == ControllerStartServiceW &&
           RegisteredRoutine(31) == ControllerStartServiceA, "the interface is registered with the two start routines");
    for (index = 0; index < 43; index++)
        if (index != 19 && index != 31 && index != OPERATION_OF_THE_EVENTS &&
            g_registeredInterface->serverRoutines->routines[index] != g_originalTable[index]) break;
    Report(g_eventsBegun == 1 && g_eventTablesGiven == 1 && RegisteredRoutine(OPERATION_OF_THE_EVENTS) == (START_SERVICE_ROUTINE)OPERATION_OF_THE_EVENTS &&
           g_originalTable[OPERATION_OF_THE_EVENTS] == (PVOID)(ULONG_PTR)(0x1000 + OPERATION_OF_THE_EVENTS),
           "the events are begun once and may change the table that is registered, not the controller's own");
    Report(index == 43 && g_registeredInterface->stubs == &g_originalStubs && g_registeredInterface->length == 0x44 &&
           g_registeredInterface->serverRoutines->stubDescription == (PVOID)0x2000 &&
           g_registeredInterface->serverRoutines->formats[0] == (PVOID)0x3000 && g_originalTable[19] == routine,
           "everything else in it is the controller's, whose own table is as it was");

    other = g_originalInterface;
    other.interfaceId.identifier[3]++;
    g_importRpcServerRegisterIf(&other, NULL, NULL);
    Report(g_registeredInterface == &other, "another interface is registered as it is");

    g_originalStubs.routineCount = 31;
    g_importRpcServerRegisterIf(&g_originalInterface, NULL, NULL);
    Report(g_registeredInterface == &g_originalInterface, "one with too few routines, too");
    g_originalStubs.routineCount = 43;
    g_plugAndPlayManagerLoaded = 0;
    g_importRpcServerRegisterIf(&g_originalInterface, NULL, NULL);
    Report(g_registeredInterface == &g_originalInterface, "and that of a controller without its Plug and Play manager");
    g_plugAndPlayManagerLoaded = 1;
    g_originalStubs.routineCount = 43;
    for (index = 5; index < 44; index++) {
        BYTE original = routine[index];
        BOOL counts = !(index >= 7 && index <= 10) && original != 0x56 && original != 0x57 && original != 0x90 && original != 0x6A &&
                      original != 0x10 && !(index >= 14 && index <= 16);
        if (!counts) continue;
        routine[index] = (BYTE)(original ^ 0x04);
        g_importRpcServerRegisterIf(&g_originalInterface, NULL, NULL);
        routine[index] = original;
        if (g_registeredInterface != &g_originalInterface) break;
    }
    Report(index == 44, "a start routine with one other byte in its seven instructions is not taken for the known one (%d)", index);
    *(DWORD_IN_CODE *)(routine + 7) = (DWORD)(ULONG_PTR)(g_image + IMAGE_BYTES);
    g_importRpcServerRegisterIf(&g_originalInterface, NULL, NULL);
    Report(g_registeredInterface == &g_originalInterface, "nor one whose note of a shutdown lies outside the program");
    WriteStartRoutine(routine);

    ResetModule();
    g_programPath = L"X:\\Programme\\services.exe";
    ExAdvapiServiceControllerStartup();
    Report(g_importWaitForSingleObject == WaitForSingleObject && g_importRpcServerRegisterIf == HostRpcServerRegisterIf,
           "another program named services.exe is left alone");
    g_programPath = L"X:\\Fenêtres\\system32\\services.exe";

    ResetModule();
    g_safeMode = 1;
    ExAdvapiServiceControllerStartup();
    g_safeMode = 0;
    Report(g_importWaitForSingleObject == WaitForSingleObject && g_importRpcServerRegisterIf == HostRpcServerRegisterIf,
           "and so is the controller in Safe Mode");

    for (index = 0; index < fileCount; index++) {
        /* A real controller's routine, moved into the image: its data address with it. */
        FILE *file = fopen(files[index], "rb");
        size_t bytes = file != NULL ? fread(g_image + 0x800, 1, 0x100, file) : 0;
        BOOL known;
        DWORD position;
        if (file != NULL) fclose(file);
        for (position = 0; position + 7 < bytes; position++)
            if (g_image[0x800 + position] == 0x83 && g_image[0x801 + position] == 0x3D) {
                *(DWORD_IN_CODE *)(g_image + 0x802 + position) = (DWORD)(ULONG_PTR)(g_image + IMAGE_SHUTDOWN_FLAG);
                break;
            }
        known = bytes != 0 && ReadStartRoutine(g_image + 0x800) && (const BYTE *)g_shutdownInProgress == g_image + IMAGE_SHUTDOWN_FLAG;
        Report(known, "the start routine of %s is the known one", files[index]);
    }
}

static void *Watchdog(void *parameter)
{
    int seconds = *(int *)parameter;
    sleep((unsigned)seconds);
    printf("FAIL a request or the controller hangs (watchdog)\n");
    fflush(stdout);
    _exit(3);
}

int main(int argumentCount, char **arguments)
{
    int rounds = argumentCount > 1 ? atoi(arguments[1]) : 100, round, failuresBefore, seconds;
    pthread_condattr_t attributes;
    pthread_mutexattr_t recursive;
    pthread_t watchdog;

    g_random = argumentCount > 2 ? (unsigned)strtoul(arguments[2], NULL, 0) : 1;
    pthread_condattr_init(&attributes);
    pthread_condattr_setclock(&attributes, CLOCK_MONOTONIC);
    pthread_cond_init(&g_objectChanged, &attributes);
    pthread_mutexattr_init(&recursive);
    pthread_mutexattr_settype(&recursive, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&g_startLock, &recursive);
    pthread_mutex_init(&g_recordLock, &recursive);
    seconds = 120 + rounds;
    pthread_create(&watchdog, NULL, Watchdog, &seconds);

    g_image = mmap(NULL, IMAGE_BYTES, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_image == MAP_FAILED) return 2;
    *(DWORD *)(g_image + 0x3C) = 0x80;
    *(DWORD *)(g_image + 0x80 + 0x50) = IMAGE_BYTES;
    BuildInterface();

    TestRecognition(argumentCount > 3 ? argumentCount - 3 : 0, arguments + 3);
    TestScenes();
    TestOrderBesideRequests();
    TestServicesThatNeedEachOther();
    TestLaterGroupBesideAnotherRequest();
    TestHungService();
    TestShutdown();
    TestAnnouncements();
    failuresBefore = g_failures;
    for (round = 0; round < rounds; round++) RunRound(round);
    Report(g_failures == failuresBefore, "%d rounds of chance: %d requests, %d joined the automatic start, %d went Windows 2000's way",
           rounds, g_requestsMade, g_joined, g_original);
    Report(g_joined > g_requestsMade / 3, "enough of them joined to mean something");
    printf("RESULT failures=%d\n", g_failures);
    return g_failures != 0;
}
