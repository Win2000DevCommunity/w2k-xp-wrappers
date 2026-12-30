/*============================================================================
 * exadvapi_svcsession.c -- Windows XP's SERVICE_ACCEPT_SESSIONCHANGE: a
 * service that accepts it is told SERVICE_CONTROL_SESSIONCHANGE when a user
 * logs on, logs off, locks or unlocks the workstation.
 *
 * WHO NEEDS IT
 * ------------
 * AnyDesk's service reports SERVICE_RUNNING with dwControlsAccepted 0xC5
 * (STOP | SHUTDOWN | POWEREVENT | SESSIONCHANGE), seen live in Windows 2000's
 * service controller. Windows 2000's services.exe (5.0.2195.7035,
 * RSetServiceStatus @ 0x01004227) refuses every bit above 0x7F with
 * ERROR_INVALID_DATA; XP's (5.1.2600.5512, @ 0x01005e90) refuses those above
 * 0xFF -- its every other check of the status is Windows 2000's. So the
 * service never left SERVICE_START_PENDING ("Could not update the service
 * status"), and AnyDesk's installer gave up waiting for it.
 *
 * WHAT WINDOWS XP DOES
 * --------------------
 * The controller accepts the bit and keeps it in the service's status. For
 * each session event (XP's winlogon and termsrv call I_ScSendTSMessage),
 * RI_ScSendTSMessage (@ 0x01008124) sends SERVICE_CONTROL_SESSIONCHANGE to
 * every Win32 service that accepts it and is neither stopped nor stopping;
 * the service's dispatcher thread calls its HandlerEx(SERVICE_CONTROL_
 * SESSIONCHANGE, event, &WTSSESSION_NOTIFICATION { 8, session }, context) --
 * like every control, never while another call of that HandlerEx runs.
 *
 * HOW IT IS DONE HERE
 * -------------------
 * The augmented advapi32 repoints SetServiceStatus and RegisterServiceCtrl-
 * HandlerExW/A here (ADVAPI32_SERVICE_REDIRECTS; the originals stay at the
 * ordinal-only aliases 1160..1162):
 *   * RegisterServiceCtrlHandlerEx registers the service's HandlerEx with
 *     Windows 2000's and remembers it, its context and the service's name;
 *   * SetServiceStatus passes every status to Windows 2000's controller --
 *     with SERVICE_ACCEPT_SESSIONCHANGE taken off, the one bit it refuses --
 *     and remembers what the service accepts and its state;
 *   * a service that accepts the control gets, from then on, a HandlerEx of
 *     ExAdvapi's in front of its own (registered again under its name, as
 *     Windows 2000 allows): it calls the service's HandlerEx under the
 *     service's lock, and so does the delivery of session events, so the
 *     service's HandlerEx is never entered twice at a time, as on XP;
 *   * the session events come from ExWinlogon through ExCore's record
 *     (include/exsession.h): for each one, every service of this process that
 *     accepts the control and is neither stopped nor stopping gets
 *     SERVICE_CONTROL_SESSIONCHANGE with XP's event code and a
 *     WTSSESSION_NOTIFICATION, in the order the events happened.
 * A service that never accepts the control goes on exactly as before:
 * nothing stands in front of its HandlerEx.
 *
 * Not done: another process's QueryServiceStatus(Ex) shows the accepted
 * controls without SERVICE_ACCEPT_SESSIONCHANGE (Windows 2000's controller
 * keeps the status it was given).
 *============================================================================*/
#include "excore.h"
#include "exsession.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD errorCode);
__declspec(dllimport) LONG    WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                                LONG comparand);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID block);

typedef struct _EXSVC_CRITICAL_SECTION {         /* RTL_CRITICAL_SECTION, 24 bytes */
    PVOID DebugInfo;
    LONG  LockCount;
    LONG  RecursionCount;
    PVOID OwningThread;
    PVOID LockSemaphore;
    ULONG SpinCount;
} EXSVC_CRITICAL_SECTION;
__declspec(dllimport) VOID WINAPI InitializeCriticalSection(EXSVC_CRITICAL_SECTION *section);
__declspec(dllimport) VOID WINAPI EnterCriticalSection(EXSVC_CRITICAL_SECTION *section);
__declspec(dllimport) VOID WINAPI LeaveCriticalSection(EXSVC_CRITICAL_SECTION *section);
__declspec(dllimport) VOID WINAPI DeleteCriticalSection(EXSVC_CRITICAL_SECTION *section);

/* winsvc.h (x86) */
typedef struct _EXSVC_SERVICE_STATUS {
    DWORD dwServiceType;
    DWORD dwCurrentState;
    DWORD dwControlsAccepted;
    DWORD dwWin32ExitCode;
    DWORD dwServiceSpecificExitCode;
    DWORD dwCheckPoint;
    DWORD dwWaitHint;
} EXSVC_SERVICE_STATUS;

typedef DWORD (WINAPI *EXSVC_HANDLER_EX)(DWORD control, DWORD eventType, PVOID eventData, PVOID context);
typedef HANDLE (WINAPI *PFN_RegisterServiceCtrlHandlerExW)(LPCWSTR serviceName, EXSVC_HANDLER_EX handler,
                                                           PVOID context);
typedef HANDLE (WINAPI *PFN_RegisterServiceCtrlHandlerExA)(LPCSTR serviceName, EXSVC_HANDLER_EX handler,
                                                           PVOID context);
typedef BOOL   (WINAPI *PFN_SetServiceStatus)(HANDLE statusHandle, EXSVC_SERVICE_STATUS *status);

#define SERVICE_STOPPED_              0x00000001UL
#define SERVICE_STOP_PENDING_         0x00000003UL
#define ERROR_PROC_NOT_FOUND_         127UL
#define ERROR_CALL_NOT_IMPLEMENTED_   120UL
#define HEAP_ZERO_MEMORY_             0x00000008UL
#define MAXIMUM_SERVICE_NAME          256          /* winsvc.h: a service name is at most 256 characters */

/*---------------------------------------------------------------------------
  The originals: Windows 2000's routines, kept at ordinal-only aliases of the
  augmented advapi32 (ADVAPI32_SERVICE_FIRST_ALIAS + index in
  tools/augment_sysrepl_office.py; the order is the contract).
---------------------------------------------------------------------------*/
#define EXSVC_FIRST_ALIAS_ORDINAL 1160

/* Entries 3..8 of ADVAPI32_SERVICE_REDIRECTS (CreateService,
   ChangeServiceConfig, StartService) belong to exadvapi_serviceaccounts.c, which
   reaches their originals the same way. */
typedef enum {
    NativeSetServiceStatus = 0,                    /* ADVAPI32_SERVICE_REDIRECTS index 0 */
    NativeRegisterServiceCtrlHandlerExW,           /* index 1 */
    NativeRegisterServiceCtrlHandlerExA,           /* index 2 */
    NativeServiceRoutineCount
} EXSVC_NATIVE_ROUTINE;

BOOL   WINAPI ExAdvapiSetServiceStatus(HANDLE statusHandle, EXSVC_SERVICE_STATUS *status);
HANDLE WINAPI ExAdvapiRegisterServiceCtrlHandlerExW(LPCWSTR serviceName, EXSVC_HANDLER_EX handler,
                                                    PVOID context);
HANDLE WINAPI ExAdvapiRegisterServiceCtrlHandlerExA(LPCSTR serviceName, EXSVC_HANDLER_EX handler,
                                                    PVOID context);

static const struct {
    const char *name;
    const void *ownEntryPoint;     /* what the name resolves to when advapi32 forwards it here */
} kNativeServiceRoutines[NativeServiceRoutineCount] = {
    { "SetServiceStatus",              (const void *)ExAdvapiSetServiceStatus },
    { "RegisterServiceCtrlHandlerExW", (const void *)ExAdvapiRegisterServiceCtrlHandlerExW },
    { "RegisterServiceCtrlHandlerExA", (const void *)ExAdvapiRegisterServiceCtrlHandlerExA },
};

static void *volatile g_nativeServiceRoutines[NativeServiceRoutineCount];

/* The genuine routine, or NULL when it cannot be reached safely (an
   advapi32 that forwards the name here without keeping its original). */
static void *NativeServiceRoutine(EXSVC_NATIVE_ROUTINE routine)
{
    static const WCHAR advapiName[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    void *found = g_nativeServiceRoutines[routine];
    HMODULE advapi;

    if (found != NULL) return found;
    advapi = GetModuleHandleW(advapiName);
    if (advapi == NULL) return NULL;
    found = (void *)GetProcAddress(advapi, (LPCSTR)(ULONG_PTR)(EXSVC_FIRST_ALIAS_ORDINAL + routine));
    if (found == NULL) {                           /* a plain advapi32: its name is the original */
        found = (void *)GetProcAddress(advapi, kNativeServiceRoutines[routine].name);
        if (found == kNativeServiceRoutines[routine].ownEntryPoint) found = NULL;
    }
    if (found != NULL)
        InterlockedExchange((LONG volatile *)&g_nativeServiceRoutines[routine], (LONG)(ULONG_PTR)found);
    return found;
}

/*---------------------------------------------------------------------------
  What is known of each service of this process that registered a HandlerEx.
  Records are never freed: a process hosts a handful of services, and a
  service that registers again (a shared process restarting it) reuses its
  record, found by its name.
---------------------------------------------------------------------------*/
typedef struct _EXSVC_SERVICE {
    struct _EXSVC_SERVICE *next;
    HANDLE                 statusHandle;          /* what RegisterServiceCtrlHandlerEx returned */
    BOOL                   registeredWide;        /* the name below is the W (TRUE) or A form */
    WCHAR                  nameWide[MAXIMUM_SERVICE_NAME + 1];
    char                   nameAnsi[2 * MAXIMUM_SERVICE_NAME + 1];
    EXSVC_HANDLER_EX       handler;               /* the service's own HandlerEx and its context */
    PVOID                  context;
    DWORD                  currentState;          /* the state it reported last (0: none yet) */
    BOOL                   acceptsSessionChange;  /* it reported SERVICE_ACCEPT_SESSIONCHANGE last */
    BOOL                   serialized;            /* ExAdvapi's HandlerEx stands in front of its own */
    EXSVC_CRITICAL_SECTION handlerLock;           /* held around every call of its HandlerEx */
} EXSVC_SERVICE;

static EXSVC_SERVICE         *g_services;
static EXSVC_CRITICAL_SECTION g_servicesLock;     /* guards the list and every record's fields */
static LONG volatile          g_servicesLockState;  /* 0 none, 1 initializing, 2 ready */
static LONG volatile          g_watchingSessions;

static void AcquireServicesLock(void)
{
    if (InterlockedCompareExchange(&g_servicesLockState, 0, 0) != 2) {
        if (InterlockedCompareExchange(&g_servicesLockState, 1, 0) == 0) {
            InitializeCriticalSection(&g_servicesLock);
            InterlockedExchange(&g_servicesLockState, 2);     /* publishes the lock */
        } else {
            while (InterlockedCompareExchange(&g_servicesLockState, 0, 0) != 2) Sleep(0);
        }
    }
    EnterCriticalSection(&g_servicesLock);
}

static void ReleaseServicesLock(void)
{
    LeaveCriticalSection(&g_servicesLock);
}

static WCHAR UpperWide(WCHAR c)  { return (c >= L'a' && c <= L'z') ? (WCHAR)(c - 32) : c; }

/* Service names compare case-insensitively (the controller's rule). */
static BOOL SameName(const WCHAR *first, const WCHAR *second)
{
    while (*first != 0 && UpperWide(*first) == UpperWide(*second)) { first++; second++; }
    return UpperWide(*first) == UpperWide(*second);
}

/* Called with the services lock held. */
static EXSVC_SERVICE *FindByHandle(HANDLE statusHandle)
{
    EXSVC_SERVICE *service;
    for (service = g_services; service != NULL; service = service->next)
        if (service->statusHandle == statusHandle) return service;
    return NULL;
}

/* Called with the services lock held. */
static EXSVC_SERVICE *FindByName(const WCHAR *nameWide)
{
    EXSVC_SERVICE *service;
    for (service = g_services; service != NULL; service = service->next)
        if (SameName(service->nameWide, nameWide)) return service;
    return NULL;
}

/*---------------------------------------------------------------------------
  The HandlerEx ExAdvapi puts in front of a service that accepts session
  changes: the service's own, under its lock.
---------------------------------------------------------------------------*/
static DWORD WINAPI SerializedHandler(DWORD control, DWORD eventType, PVOID eventData, PVOID context)
{
    EXSVC_SERVICE *service = (EXSVC_SERVICE *)context;
    EXSVC_HANDLER_EX handler;
    PVOID handlerContext;
    DWORD result;

    EnterCriticalSection(&service->handlerLock);
    AcquireServicesLock();
    handler = service->handler;
    handlerContext = service->context;
    ReleaseServicesLock();
    result = handler != NULL ? handler(control, eventType, eventData, handlerContext)
                             : ERROR_CALL_NOT_IMPLEMENTED_;
    LeaveCriticalSection(&service->handlerLock);
    return result;
}

/* Registers `handler` with Windows 2000's dispatcher under the service's
   name, in the form the service registered with. */
static HANDLE RegisterWithDispatcher(EXSVC_SERVICE *service, EXSVC_HANDLER_EX handler, PVOID context)
{
    if (service->registeredWide) {
        PFN_RegisterServiceCtrlHandlerExW registerWide =
            (PFN_RegisterServiceCtrlHandlerExW)NativeServiceRoutine(NativeRegisterServiceCtrlHandlerExW);
        if (registerWide == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return NULL; }
        return registerWide(service->nameWide, handler, context);
    } else {
        PFN_RegisterServiceCtrlHandlerExA registerAnsi =
            (PFN_RegisterServiceCtrlHandlerExA)NativeServiceRoutine(NativeRegisterServiceCtrlHandlerExA);
        if (registerAnsi == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return NULL; }
        return registerAnsi(service->nameAnsi, handler, context);
    }
}

/*---------------------------------------------------------------------------
  Session events (ExCore's watcher thread): SERVICE_CONTROL_SESSIONCHANGE
  for every service that accepts it and is neither stopped nor stopping
  (XP's RI_ScSendTSMessage filter), one service after the other.
---------------------------------------------------------------------------*/
#define EXSVC_MAXIMUM_SERVICES_PER_EVENT 64

static VOID WINAPI DeliverSessionChange(DWORD eventType, DWORD sessionId, PVOID unused)
{
    EXSVC_SERVICE *recipients[EXSVC_MAXIMUM_SERVICES_PER_EVENT];
    EXSVC_SERVICE *service;
    int count = 0, i;

    (void)unused;
    AcquireServicesLock();
    for (service = g_services; service != NULL && count < EXSVC_MAXIMUM_SERVICES_PER_EVENT;
         service = service->next)
        if (service->serialized) recipients[count++] = service;
    ReleaseServicesLock();

    for (i = 0; i < count; i++) {
        WTSSESSION_NOTIFICATION_ notification;
        EXSVC_HANDLER_EX handler;
        PVOID handlerContext;
        BOOL wanted;

        service = recipients[i];
        EnterCriticalSection(&service->handlerLock);
        AcquireServicesLock();
        wanted = service->serialized && service->acceptsSessionChange &&
                 service->currentState != SERVICE_STOPPED_ && service->currentState != SERVICE_STOP_PENDING_;
        handler = service->handler;
        handlerContext = service->context;
        ReleaseServicesLock();
        if (wanted && handler != NULL) {
            notification.cbSize = sizeof(notification);
            notification.dwSessionId = sessionId;
            handler(SERVICE_CONTROL_SESSIONCHANGE_, eventType, &notification, handlerContext);
        }
        LeaveCriticalSection(&service->handlerLock);
    }
}

/*---------------------------------------------------------------------------
  RegisterServiceCtrlHandlerExW / RegisterServiceCtrlHandlerExA
---------------------------------------------------------------------------*/
static HANDLE RegisterHandler(BOOL wide, const void *serviceName, EXSVC_HANDLER_EX handler, PVOID context)
{
    WCHAR nameWide[MAXIMUM_SERVICE_NAME + 1];
    EXSVC_SERVICE *service, *created = NULL;
    HANDLE statusHandle;
    int i;

    /* The name as the dispatcher will be asked for it again. A missing or
       overlong name, or a missing handler, goes to Windows 2000's routine as
       it is, which gives the answer. */
    if (serviceName == NULL || handler == NULL) goto passThrough;
    if (wide) {
        const WCHAR *source = (const WCHAR *)serviceName;
        for (i = 0; source[i] != 0 && i < MAXIMUM_SERVICE_NAME; i++) nameWide[i] = source[i];
        if (source[i] != 0) goto passThrough;
        nameWide[i] = 0;
    } else {
        const char *source = (const char *)serviceName;
        for (i = 0; source[i] != 0 && i < 2 * MAXIMUM_SERVICE_NAME; i++) {}
        if (source[i] != 0) goto passThrough;
        if (ExCoreAnsiToWide(source, -1, nameWide, MAXIMUM_SERVICE_NAME + 1) == 0) goto passThrough;
    }

    AcquireServicesLock();
    service = FindByName(nameWide);
    ReleaseServicesLock();
    if (service == NULL) {
        created = (EXSVC_SERVICE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, sizeof(EXSVC_SERVICE));
        if (created == NULL) goto passThrough;
        for (i = 0; nameWide[i] != 0; i++) created->nameWide[i] = nameWide[i];
        InitializeCriticalSection(&created->handlerLock);
        service = created;
    }

    /* Under the service's lock: no call of its HandlerEx runs meanwhile. A
       service ExAdvapi already serialises keeps ExAdvapi's HandlerEx in front
       of the one it registers now. */
    EnterCriticalSection(&service->handlerLock);
    AcquireServicesLock();
    service->registeredWide = wide;
    if (!wide) {
        const char *source = (const char *)serviceName;
        for (i = 0; source[i] != 0; i++) service->nameAnsi[i] = source[i];
        service->nameAnsi[i] = 0;
    }
    service->handler = handler;
    service->context = context;
    ReleaseServicesLock();
    if (service->serialized)
        statusHandle = RegisterWithDispatcher(service, SerializedHandler, service);
    else
        statusHandle = RegisterWithDispatcher(service, handler, context);
    AcquireServicesLock();
    if (statusHandle != NULL) {
        service->statusHandle = statusHandle;
        if (created != NULL) { created->next = g_services; g_services = created; created = NULL; }
    }
    ReleaseServicesLock();
    LeaveCriticalSection(&service->handlerLock);

    if (created != NULL) {                         /* refused: the record was never published */
        DeleteCriticalSection(&created->handlerLock);
        HeapFree(GetProcessHeap(), 0, created);
    }
    return statusHandle;

passThrough:
    if (wide) {
        PFN_RegisterServiceCtrlHandlerExW registerWide =
            (PFN_RegisterServiceCtrlHandlerExW)NativeServiceRoutine(NativeRegisterServiceCtrlHandlerExW);
        if (registerWide == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return NULL; }
        return registerWide((LPCWSTR)serviceName, handler, context);
    } else {
        PFN_RegisterServiceCtrlHandlerExA registerAnsi =
            (PFN_RegisterServiceCtrlHandlerExA)NativeServiceRoutine(NativeRegisterServiceCtrlHandlerExA);
        if (registerAnsi == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return NULL; }
        return registerAnsi((LPCSTR)serviceName, handler, context);
    }
}

HANDLE WINAPI ExAdvapiRegisterServiceCtrlHandlerExW(LPCWSTR serviceName, EXSVC_HANDLER_EX handler, PVOID context)
{
    return RegisterHandler(TRUE, serviceName, handler, context);
}

HANDLE WINAPI ExAdvapiRegisterServiceCtrlHandlerExA(LPCSTR serviceName, EXSVC_HANDLER_EX handler, PVOID context)
{
    return RegisterHandler(FALSE, serviceName, handler, context);
}

/*---------------------------------------------------------------------------
  SetServiceStatus
---------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiSetServiceStatus(HANDLE statusHandle, EXSVC_SERVICE_STATUS *status)
{
    PFN_SetServiceStatus setStatus = (PFN_SetServiceStatus)NativeServiceRoutine(NativeSetServiceStatus);
    EXSVC_SERVICE_STATUS toldController;
    EXSVC_SERVICE *service;
    BOOL acceptsSessionChange, reported, serializeNow = FALSE;

    if (setStatus == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return FALSE; }
    if (status == NULL) return setStatus(statusHandle, status);        /* Windows 2000's answer */

    acceptsSessionChange = (status->dwControlsAccepted & SERVICE_ACCEPT_SESSIONCHANGE_) != 0;
    if (!acceptsSessionChange) {
        reported = setStatus(statusHandle, status);
    } else {
        /* Windows 2000's controller refuses only this bit; XP keeps it. */
        toldController = *status;
        toldController.dwControlsAccepted &= ~SERVICE_ACCEPT_SESSIONCHANGE_;
        reported = setStatus(statusHandle, &toldController);
    }
    if (!reported) return FALSE;

    AcquireServicesLock();
    service = FindByHandle(statusHandle);
    if (service != NULL) {
        service->currentState = status->dwCurrentState;
        service->acceptsSessionChange = acceptsSessionChange;
        serializeNow = acceptsSessionChange && !service->serialized;
    }
    ReleaseServicesLock();

    if (serializeNow) {
        /* From now on ExAdvapi's HandlerEx stands in front of the service's.
           Under the service's lock, so no call of its HandlerEx runs now. */
        EnterCriticalSection(&service->handlerLock);
        if (RegisterWithDispatcher(service, SerializedHandler, service) != NULL) {
            AcquireServicesLock();
            service->serialized = TRUE;
            ReleaseServicesLock();
        }
        LeaveCriticalSection(&service->handlerLock);
        if (InterlockedCompareExchange(&g_watchingSessions, 1, 0) == 0 &&
            !ExCoreWatchSessionChanges(DeliverSessionChange, NULL))
            InterlockedExchange(&g_watchingSessions, 0);
    }
    return TRUE;
}
