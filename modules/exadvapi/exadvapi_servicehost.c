/*============================================================================
 * exadvapi_servicehost.c -- Windows XP's service host: what svchost.exe does
 * for the services it runs, done in Windows 2000's for the services made for
 * Windows XP.
 *
 * WHO NEEDS IT
 * ------------
 * A service can be a DLL. svchost.exe, started by the service controller for one
 * group of such services, loads the DLL the registry names for each of them
 * (Services\<name>\Parameters, ServiceDll) and calls its ServiceMain. Windows
 * XP's svchost.exe does more for a service than Windows 2000's:
 *   * It gives a DLL that exports SvchostPushServiceGlobals a table of SIDs and
 *     routines the services of a process share (SVCHOST_GLOBAL_DATA), among them
 *     RegisterStopCallback: a service need not keep a thread waiting for its own
 *     end; the host waits for the service's stop event and calls it then.
 *   * It unloads the DLL of a stopped service whose Parameters say
 *     ServiceDllUnloadOnStop: the next start begins with fresh data, and the DLL
 *     can be replaced while the service does not run.
 *   * It reports a service whose DLL or ServiceMain is not there to the service
 *     controller, as stopped with that error. Windows 2000's returns without a
 *     word, and the controller waits for the service until it gives it up.
 * The service of Microsoft's User-Mode Driver Framework, WudfSvc, needs the
 * first two: without the table it cannot register its stop callback and ends at
 * once, with error 31.
 *
 * WHAT WINDOWS XP DOES (svchost.exe 5.1.2600.5512 with its symbols)
 * -----------------------------------------------------------------
 *   ServiceStarter              @ 0x010016a5   the ServiceMain the host registers
 *       for every service of its group: finds the service, loads its DLL
 *       (GetServiceMainFunctions @ 0x010012d1), makes the table the first time a
 *       DLL wants it, counts a use of the service, hands the table over and calls
 *       the service's ServiceMain; when that returns, the use has ended.
 *   UnloadServiceDll            @ 0x01001721   the end of a use: the DLL goes when
 *       nobody uses it any more and ServiceDllUnloadOnStop is 1.
 *   SvcRegisterStopCallback     @ 0x0100195a   another use of the service, which
 *       ends after the callback (SvchostStopCallback @ 0x01002eb3, on a thread of
 *       the system's pool).
 *   SvchostBuildSharedGlobals   @ 0x01001ae3   the table, 100 bytes.
 *   AbortSvchostService         @ 0x01002e52   the report to the controller.
 *   RpcpStartRpcServer ...      @ 0x01001de0   one RPC server for the process, on
 *       a named pipe for each service, listening while any service wants it; and
 *   SvcNetBiosOpen ...          @ 0x0100182d   a NetBIOS adapter reset once for all
 *       the services of the process.
 *
 * HOW IT IS DONE HERE
 * -------------------
 * svchost.exe hands its service table to StartServiceCtrlDispatcherW, which the
 * augmented advapi32 leads here. In Windows' own svchost.exe -- told by the
 * file's path, which Windows gives -- the table goes on to Windows 2000's
 * function with ServiceStarter, below, in the place of the host's own routine.
 * A DLL that knows Windows XP's host -- it exports SvchostPushServiceGlobals, or
 * its service says ServiceDllUnloadOnStop -- is run by Windows XP's rules. Every
 * other service, all of Windows 2000's own among them, goes on to the host's
 * routine and runs as it always did. Any other program that calls the function
 * gets Windows 2000's, unchanged.
 *
 * Nothing here is text a user sees; names and paths come from the registry and
 * from Windows, so every language and every Windows directory is the same.
 *============================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Win32 values (SDK).
---------------------------------------------------------------------------*/
typedef VOID (WINAPI *SERVICE_MAIN_ROUTINE)(DWORD argumentCount, LPWSTR *arguments);
typedef struct _SERVICE_TABLE_ENTRYW_ {
    LPWSTR               name;
    SERVICE_MAIN_ROUTINE serviceMain;
} SERVICE_TABLE_ENTRYW_;

typedef struct _SERVICE_STATUS_ {
    DWORD serviceType;
    DWORD currentState;
    DWORD controlsAccepted;
    DWORD win32ExitCode;
    DWORD serviceSpecificExitCode;
    DWORD checkPoint;
    DWORD waitHint;
} SERVICE_STATUS_;
#define SERVICE_WIN32_                  0x00000030UL
#define SERVICE_STOPPED_                1UL
#define SERVICE_ACCEPT_STOP_            1UL

#define ERROR_FILE_NOT_FOUND_           2UL
#define ERROR_NOT_ENOUGH_MEMORY_        8UL
#define ERROR_INVALID_DATA_             13UL
#define ERROR_PROC_NOT_FOUND_           127UL

#define HKEY_LOCAL_MACHINE_             ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_READ_                       0x00020019UL
#define REG_SZ_                         1UL
#define REG_EXPAND_SZ_                  2UL
#define REG_DWORD_                      4UL
#define LOAD_WITH_ALTERED_SEARCH_PATH_  0x00000008UL
#define HEAP_ZERO_MEMORY_               0x00000008UL
#define WAIT_FOREVER                    0xFFFFFFFFUL

typedef struct _CRITICAL_SECTION_ {             /* RTL_CRITICAL_SECTION, 24 bytes */
    PVOID DebugInfo;
    LONG  LockCount;
    LONG  RecursionCount;
    PVOID OwningThread;
    PVOID LockSemaphore;
    ULONG SpinCount;
} CRITICAL_SECTION_;

__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR path, DWORD capacity);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR path, UINT capacity);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryExW(LPCWSTR path, HANDLE reserved, DWORD flags);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) int     WINAPI lstrcmpiW(LPCWSTR first, LPCWSTR second);
__declspec(dllimport) DWORD   WINAPI ExpandEnvironmentStringsW(LPCWSTR source, LPWSTR destination, DWORD capacity);
__declspec(dllimport) int     WINAPI WideCharToMultiByte(UINT codePage, DWORD flags, LPCWSTR wide, int wideChars, LPSTR bytes,
                                                         int capacity, LPCSTR defaultChar, BOOL *usedDefault);
__declspec(dllimport) VOID    WINAPI InitializeCriticalSection(CRITICAL_SECTION_ *section);
__declspec(dllimport) VOID    WINAPI EnterCriticalSection(CRITICAL_SECTION_ *section);
__declspec(dllimport) VOID    WINAPI LeaveCriticalSection(CRITICAL_SECTION_ *section);
typedef VOID (WINAPI *WAIT_ROUTINE)(PVOID context, BOOLEAN timedOut);
__declspec(dllimport) BOOL    WINAPI RegisterWaitForSingleObject(HANDLE *wait, HANDLE object, WAIT_ROUTINE routine, PVOID context,
                                                                 DWORD milliseconds, ULONG flags);

__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options, DWORD access, HANDLE *result);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE key, LPCWSTR value, DWORD *reserved, DWORD *type, PVOID data, DWORD *bytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE key);
typedef VOID (WINAPI *CONTROL_ROUTINE)(DWORD control);
__declspec(dllimport) HANDLE  WINAPI RegisterServiceCtrlHandlerW(LPCWSTR serviceName, CONTROL_ROUTINE routine);
__declspec(dllimport) BOOL    WINAPI SetServiceStatus(HANDLE statusHandle, SERVICE_STATUS_ *status);

/*===========================================================================
  The services of this host.
===========================================================================*/
typedef VOID (WINAPI *PUSH_GLOBALS_ROUTINE)(PVOID globals);

typedef struct _HOSTED_SERVICE {
    LPWSTR               name;              /* the host's own string, for the life of the process */
    SERVICE_MAIN_ROUTINE hostsRoutine;      /* what Windows 2000's host runs for it              */
    HMODULE              dll;               /* loaded; NULL: not now                             */
    SERVICE_MAIN_ROUTINE serviceMain;       /* of the loaded DLL                                 */
    PUSH_GLOBALS_ROUTINE pushGlobals;       /* of the loaded DLL; NULL: it has none              */
    BOOL                 knowsXpHost;       /* the DLL or its registration speaks of XP's host   */
    LONG                 uses;              /* its ServiceMain runs, its stop is waited for      */
    WAIT_ROUTINE         stopCallback;      /* NULL: none is registered                          */
} HOSTED_SERVICE;

static HOSTED_SERVICE   *g_services;
static ULONG             g_serviceCount;
static CRITICAL_SECTION_ g_servicesLock;    /* the services, their loading and the shared table   */

static HOSTED_SERVICE *ServiceNamed(LPCWSTR name)
{
    ULONG index;
    for (index = 0; index < g_serviceCount; index++)
        if (lstrcmpiW(name, g_services[index].name) == 0) return &g_services[index];
    return NULL;
}

/*---------------------------------------------------------------------------
  The registration of a service: HKLM\SYSTEM\CurrentControlSet\Services\
  <name>\Parameters.
---------------------------------------------------------------------------*/
static LONG OpenParameters(LPCWSTR serviceName, HANDLE *parameters)
{
    HANDLE services, service;
    LONG   error = RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"System\\CurrentControlSet\\Services", 0, KEY_READ_, &services);

    if (error != 0) return error;
    error = RegOpenKeyExW(services, serviceName, 0, KEY_READ_, &service);
    if (error == 0) {
        error = RegOpenKeyExW(service, L"Parameters", 0, KEY_READ_, parameters);
        RegCloseKey(service);
    }
    RegCloseKey(services);
    return error;
}

/* ServiceDllUnloadOnStop; *isThere gets whether the service has the value. */
static BOOL UnloadsOnStop(HANDLE parameters, BOOL *isThere)
{
    DWORD value = 0, type = 0, bytes = sizeof(value);
    BOOL  found = RegQueryValueExW(parameters, L"ServiceDllUnloadOnStop", NULL, &type, &value, &bytes) == 0 && type == REG_DWORD_;

    if (isThere != NULL) *isThere = found;
    return found && value == 1;
}

/* The name of the DLL's routine for this service: the value ServiceMain, or the
   name "ServiceMain" itself. */
static void NameOfServiceMain(HANDLE parameters, char *name, int capacity)
{
    static const char kUsualName[] = "ServiceMain";
    WCHAR wideName[MAX_PATH];
    DWORD type, bytes = sizeof(wideName) - sizeof(WCHAR);
    ULONG index;

    if (RegQueryValueExW(parameters, L"ServiceMain", NULL, &type, wideName, &bytes) == 0 && type == REG_SZ_) {
        wideName[bytes / sizeof(WCHAR)] = 0;
        if (wideName[0] != 0 && WideCharToMultiByte(CP_ACP, 0, wideName, -1, name, capacity, NULL, NULL) != 0) return;
    }
    for (index = 0; index < sizeof(kUsualName); index++) name[index] = kUsualName[index];
}

/*---------------------------------------------------------------------------
  The DLL. The lock is held, as Windows XP and Windows 2000 hold theirs while
  they load: two services of one DLL start one after the other.
---------------------------------------------------------------------------*/
static DWORD LoadServiceDll(HOSTED_SERVICE *service)
{
    WCHAR  registeredPath[MAX_PATH + 2], path[MAX_PATH + 2];
    char   routineName[MAX_PATH];
    DWORD  type, bytes = sizeof(registeredPath) - sizeof(WCHAR), error;
    HANDLE parameters;
    BOOL   saysHowToUnload;

    error = (DWORD)OpenParameters(service->name, &parameters);
    if (error != 0) return error;
    error = (DWORD)RegQueryValueExW(parameters, L"ServiceDll", NULL, &type, registeredPath, &bytes);
    if (error == 0) {
        registeredPath[bytes / sizeof(WCHAR)] = 0;
        if (type != REG_EXPAND_SZ_ || registeredPath[0] == 0) error = ERROR_FILE_NOT_FOUND_;
    }
    if (error == 0 && service->dll == NULL) {
        NameOfServiceMain(parameters, routineName, sizeof(routineName));
        (void)UnloadsOnStop(parameters, &saysHowToUnload);
        ExpandEnvironmentStringsW(registeredPath, path, sizeof(path) / sizeof(path[0]));
        service->dll = LoadLibraryExW(path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH_);
        if (service->dll == NULL) {
            error = GetLastError();
        } else {
            service->serviceMain = (SERVICE_MAIN_ROUTINE)GetProcAddress(service->dll, routineName);
            if (service->serviceMain == NULL) error = GetLastError();
            service->pushGlobals = (PUSH_GLOBALS_ROUTINE)GetProcAddress(service->dll, "SvchostPushServiceGlobals");
            service->knowsXpHost = service->pushGlobals != NULL || saysHowToUnload;
        }
    }
    RegCloseKey(parameters);
    return error;
}

/* A use of the service has ended: unload its DLL when that was the last one and
   the service wants it so. */
static void EndUseOfService(HOSTED_SERVICE *service)
{
    HANDLE parameters;

    EnterCriticalSection(&g_servicesLock);
    service->uses--;
    if (service->uses == 0 && service->dll != NULL && OpenParameters(service->name, &parameters) == 0) {
        if (UnloadsOnStop(parameters, NULL)) {
            FreeLibrary(service->dll);
            service->dll = NULL;
            service->serviceMain = NULL;
            service->pushGlobals = NULL;
        }
        RegCloseKey(parameters);
    }
    LeaveCriticalSection(&g_servicesLock);
}

/*===========================================================================
  The table the services share: SVCHOST_GLOBAL_DATA.
===========================================================================*/

/* A SID of one or two sub-authorities, laid out as Windows does. */
typedef struct _SHARED_SID {
    BYTE  revision;
    BYTE  subAuthorityCount;
    BYTE  identifierAuthority[6];
    DWORD subAuthority[2];
} SHARED_SID;
#define WELL_KNOWN_SID(authority, relativeId)   { 1, 1, { 0, 0, 0, 0, 0, authority }, { relativeId, 0 } }
#define BUILTIN_SID(relativeId)                 { 1, 2, { 0, 0, 0, 0, 0, 5 }, { 32, relativeId } }

/* In the order of the table. */
static SHARED_SID g_sharedSids[] = {
    WELL_KNOWN_SID(0, 0),           /* Nobody                       */
    WELL_KNOWN_SID(1, 0),           /* Everyone                     */
    WELL_KNOWN_SID(2, 0),           /* Local                        */
    WELL_KNOWN_SID(5, 2),           /* Network                      */
    WELL_KNOWN_SID(5, 18),          /* Local System                 */
    WELL_KNOWN_SID(5, 19),          /* Local Service                */
    WELL_KNOWN_SID(5, 20),          /* Network Service              */
    WELL_KNOWN_SID(5, 32),          /* the domain of the local groups */
    WELL_KNOWN_SID(5, 11),          /* Authenticated Users          */
    WELL_KNOWN_SID(5, 7),           /* Anonymous Logon              */
    BUILTIN_SID(544),               /* Administrators               */
    BUILTIN_SID(545),               /* Users                        */
    BUILTIN_SID(546),               /* Guests                       */
    BUILTIN_SID(547),               /* Power Users                  */
    BUILTIN_SID(548),               /* Account Operators            */
    BUILTIN_SID(549),               /* Server Operators             */
    BUILTIN_SID(550),               /* Print Operators              */
    BUILTIN_SID(551),               /* Backup Operators             */
};
#define SHARED_SID_COUNT (sizeof(g_sharedSids) / sizeof(g_sharedSids[0]))

typedef struct _SVCHOST_GLOBAL_DATA_ {
    PVOID    sids[SHARED_SID_COUNT];
    NTSTATUS (WINAPI *startRpcServer)(LPWSTR interfaceName, PVOID interfaceHandle);
    NTSTATUS (WINAPI *stopRpcServer)(PVOID interfaceHandle);
    NTSTATUS (WINAPI *stopRpcServerEx)(PVOID interfaceHandle);
    VOID     (WINAPI *netBiosOpen)(void);
    VOID     (WINAPI *netBiosClose)(void);
    DWORD    (WINAPI *netBiosReset)(BYTE adapter);
    DWORD    (WINAPI *registerStopCallback)(HANDLE *wait, LPCWSTR serviceName, HANDLE stopEvent, WAIT_ROUTINE callback,
                                            PVOID context, DWORD flags);
} SVCHOST_GLOBAL_DATA_;
typedef char SVCHOST_GLOBAL_DATA_IS_WINDOWS_XPS[sizeof(SVCHOST_GLOBAL_DATA_) == 100 ? 1 : -1];

static SVCHOST_GLOBAL_DATA_ g_sharedGlobals;
static BOOL                 g_sharedGlobalsBuilt;

/*---------------------------------------------------------------------------
  The RPC server of the process. rpcrt4.dll is loaded when a service first
  wants a server.
---------------------------------------------------------------------------*/
#define RPC_SERVER_MAXIMUM_CALLS            12345UL     /* as Windows XP's host asks for */
#define RPC_PIPE_BACKLOG                    10UL
#define RPC_S_OUT_OF_MEMORY_                14L
#define RPC_S_ALREADY_LISTENING_            1713L
#define RPC_S_DUPLICATE_ENDPOINT_           1740L
#define STATUS_NO_MEMORY_                   ((NTSTATUS)0xC0000017L)

typedef struct _RPC_ROUTINES {
    LONG     (WINAPI *useProtocolSequence)(const WCHAR *protocol, UINT maximumCalls, const WCHAR *endpoint, PVOID securityDescriptor);
    LONG     (WINAPI *registerInterface)(PVOID interfaceHandle, PVOID managerType, PVOID managerVector);
    LONG     (WINAPI *unregisterInterface)(PVOID interfaceHandle, PVOID managerType, UINT waitForCalls);
    LONG     (WINAPI *unregisterInterfaceEx)(PVOID interfaceHandle, PVOID managerType, int rundownContexts);
    LONG     (WINAPI *listen)(UINT minimumThreads, UINT maximumCalls, UINT dontWait);
    LONG     (WINAPI *stopListening)(PVOID binding);
    LONG     (WINAPI *waitForEnd)(void);
    NTSTATUS (WINAPI *statusOf)(LONG rpcStatus);
} RPC_ROUTINES;
static const char *const kRpcRoutineNames[] = {         /* in the order of RPC_ROUTINES */
    "RpcServerUseProtseqEpW", "RpcServerRegisterIf", "RpcServerUnregisterIf", "RpcServerUnregisterIfEx", "RpcServerListen",
    "RpcMgmtStopServerListening", "RpcMgmtWaitServerListen", "I_RpcMapWin32Status"
};
static RPC_ROUTINES      g_rpc;
static BOOL              g_rpcFound;
static LONG              g_rpcServerUses;               /* interfaces registered now */
static CRITICAL_SECTION_ g_rpcLock;

/* With g_rpcLock held. */
static BOOL FindRpcRoutines(void)
{
    HMODULE rpcrt4;
    ULONG   index;

    if (g_rpcFound) return TRUE;
    rpcrt4 = LoadLibraryW(L"rpcrt4.dll");
    if (rpcrt4 == NULL) return FALSE;
    for (index = 0; index < sizeof(kRpcRoutineNames) / sizeof(kRpcRoutineNames[0]); index++) {
        FARPROC routine = GetProcAddress(rpcrt4, kRpcRoutineNames[index]);
        if (routine == NULL) return FALSE;
        ((FARPROC *)&g_rpc)[index] = routine;
    }
    g_rpcFound = TRUE;
    return TRUE;
}

/* The interface on its pipe, \PIPE\<name> (RpcpAddInterface @ 0x01001e47), which
   everybody may open: the interface itself decides whom it serves. (Windows XP's
   host has a descriptor for one pipe, the event log's, which no service of a host
   opens.) */
static LONG AddRpcInterface(LPCWSTR interfaceName, PVOID interfaceHandle)
{
    static const WCHAR kPipePrefix[] = { '\\','P','I','P','E','\\', 0 };
    HANDLE heap = GetProcessHeap();
    ULONG  prefixLength = sizeof(kPipePrefix) / sizeof(WCHAR) - 1, nameLength = 0, index;
    WCHAR *endpoint;
    LONG   rpcStatus;

    while (interfaceName[nameLength] != 0) nameLength++;
    endpoint = (WCHAR *)HeapAlloc(heap, 0, (prefixLength + nameLength + 1) * sizeof(WCHAR));
    if (endpoint == NULL) return RPC_S_OUT_OF_MEMORY_;
    for (index = 0; index < prefixLength; index++) endpoint[index] = kPipePrefix[index];
    for (index = 0; index <= nameLength; index++) endpoint[prefixLength + index] = interfaceName[index];

    rpcStatus = g_rpc.useProtocolSequence(L"ncacn_np", RPC_PIPE_BACKLOG, endpoint, NULL);
    if (rpcStatus == 0 || rpcStatus == RPC_S_DUPLICATE_ENDPOINT_) rpcStatus = g_rpc.registerInterface(interfaceHandle, NULL, NULL);
    HeapFree(heap, 0, endpoint);
    return rpcStatus;
}

static NTSTATUS WINAPI SharedStartRpcServer(LPWSTR interfaceName, PVOID interfaceHandle)
{
    LONG rpcStatus;

    EnterCriticalSection(&g_rpcLock);
    if (!FindRpcRoutines()) {
        LeaveCriticalSection(&g_rpcLock);
        return STATUS_NO_MEMORY_;
    }
    rpcStatus = AddRpcInterface(interfaceName, interfaceHandle);
    if (rpcStatus == 0 && ++g_rpcServerUses == 1) {
        rpcStatus = g_rpc.listen(1, RPC_SERVER_MAXIMUM_CALLS, TRUE);
        if (rpcStatus == RPC_S_ALREADY_LISTENING_) rpcStatus = 0;
    }
    LeaveCriticalSection(&g_rpcLock);
    return g_rpc.statusOf(rpcStatus);
}

/* The common end of the two routines that take an interface away. */
static NTSTATUS EndUseOfRpcServer(LONG rpcStatus)
{
    EnterCriticalSection(&g_rpcLock);
    if (--g_rpcServerUses == 0) {
        g_rpc.stopListening(NULL);
        g_rpc.waitForEnd();
    }
    LeaveCriticalSection(&g_rpcLock);
    return g_rpc.statusOf(rpcStatus);
}

static BOOL RpcServerWasStarted(void)
{
    BOOL started;
    EnterCriticalSection(&g_rpcLock);
    started = FindRpcRoutines();
    LeaveCriticalSection(&g_rpcLock);
    return started;
}

static NTSTATUS WINAPI SharedStopRpcServer(PVOID interfaceHandle)
{
    if (!RpcServerWasStarted()) return STATUS_NO_MEMORY_;
    return EndUseOfRpcServer(g_rpc.unregisterInterface(interfaceHandle, NULL, 1));
}

static NTSTATUS WINAPI SharedStopRpcServerEx(PVOID interfaceHandle)
{
    if (!RpcServerWasStarted()) return STATUS_NO_MEMORY_;
    return EndUseOfRpcServer(g_rpc.unregisterInterfaceEx(interfaceHandle, NULL, 1));
}

/*---------------------------------------------------------------------------
  NetBIOS: an adapter is reset once, however many services of the process use
  it; when none uses NetBIOS any more, the next one resets it again.
---------------------------------------------------------------------------*/
typedef struct _NETBIOS_REQUEST {               /* NCB (nb30.h), x86 */
    BYTE  command;
    BYTE  returnCode;
    BYTE  localSession;
    BYTE  nameNumber;
    PVOID buffer;
    WORD  length;
    BYTE  callName[16];
    BYTE  name[16];
    BYTE  receiveTimeout;
    BYTE  sendTimeout;
    PVOID postRoutine;
    BYTE  adapter;
    BYTE  commandComplete;
    BYTE  reserved[10];
    HANDLE event;
} NETBIOS_REQUEST;
typedef char NETBIOS_REQUEST_IS_64_BYTES[sizeof(NETBIOS_REQUEST) == 64 ? 1 : -1];
#define NETBIOS_RESET               0x32
#define NETBIOS_SESSIONS_AT_MOST    0xFE
#define NETBIOS_NAMES_AT_MOST       0xFD
#define NETBIOS_ADAPTERS            256

static CRITICAL_SECTION_ g_netBiosLock;
static ULONG             g_netBiosUses;
static BYTE              g_adapterWasReset[NETBIOS_ADAPTERS];

static VOID WINAPI SharedNetBiosOpen(void)
{
    EnterCriticalSection(&g_netBiosLock);
    g_netBiosUses++;
    LeaveCriticalSection(&g_netBiosLock);
}

static VOID WINAPI SharedNetBiosClose(void)
{
    ULONG index;

    EnterCriticalSection(&g_netBiosLock);
    if (g_netBiosUses > 0 && --g_netBiosUses == 0)
        for (index = 0; index < NETBIOS_ADAPTERS; index++) g_adapterWasReset[index] = FALSE;
    LeaveCriticalSection(&g_netBiosLock);
}

/* The network error a NetBIOS return code stands for
   (SvcNetBiosStatusToApiStatus @ 0x01002f38). */
static DWORD NetworkErrorOf(BYTE returnCode)
{
    switch (returnCode) {
    case 0x00: return 0;
    case 0x09: return 2105;                     /* NERR_NoNetworkResource          */
    case 0x0D: return 2276;                     /* the name is used already        */
    case 0x0E: return 2277;                     /* the name table is full          */
    case 0x0F: return 2298;                     /* the name has sessions           */
    case 0x12: return 51;                       /* ERROR_REM_NOT_LIST              */
    case 0x14: return 2273;                     /* the name is not there           */
    case 0x15:
    case 0x17: return ERROR_INVALID_PARAMETER;
    case 0x16:
    case 0x19: return 2297;                     /* duplicate name on the network   */
    default:   return 2136;                     /* NERR_NetworkError               */
    }
}

static DWORD WINAPI SharedNetBiosReset(BYTE adapter)
{
    typedef BYTE (WINAPI *PFN_NETBIOS)(NETBIOS_REQUEST *request);
    HMODULE         netapi32;
    PFN_NETBIOS     netBios = NULL;
    NETBIOS_REQUEST request;
    ULONG           index;
    DWORD           error = 0;

    EnterCriticalSection(&g_netBiosLock);
    if (!g_adapterWasReset[adapter]) {
        netapi32 = LoadLibraryW(L"netapi32.dll");
        if (netapi32 != NULL) netBios = (PFN_NETBIOS)GetProcAddress(netapi32, "Netbios");
        if (netBios == NULL) {
            error = ERROR_PROC_NOT_FOUND_;
        } else {
            for (index = 0; index < sizeof(request); index++) ((volatile BYTE *)&request)[index] = 0;
            request.command     = NETBIOS_RESET;
            request.callName[0] = NETBIOS_SESSIONS_AT_MOST;
            request.callName[2] = NETBIOS_NAMES_AT_MOST;
            request.adapter     = adapter;
            error = NetworkErrorOf(netBios(&request));
            if (error == 0) g_adapterWasReset[adapter] = TRUE;
        }
    }
    LeaveCriticalSection(&g_netBiosLock);
    return error;
}

/*---------------------------------------------------------------------------
  The stop callback.
---------------------------------------------------------------------------*/
typedef struct _STOP_WAIT {
    PVOID           callersContext;
    HOSTED_SERVICE *service;
} STOP_WAIT;

/* The stop event of a service was set: on a thread of the system's pool. */
static VOID WINAPI ServiceHasStopped(PVOID context, BOOLEAN timedOut)
{
    STOP_WAIT      *wait = (STOP_WAIT *)context;
    HOSTED_SERVICE *service = wait->service;
    WAIT_ROUTINE    callback;

    EnterCriticalSection(&g_servicesLock);
    callback = service->stopCallback;
    service->stopCallback = NULL;
    LeaveCriticalSection(&g_servicesLock);

    callback(wait->callersContext, timedOut);
    EndUseOfService(service);                   /* its DLL may be gone after this */
    HeapFree(GetProcessHeap(), 0, wait);
}

static DWORD WINAPI SharedRegisterStopCallback(HANDLE *waitHandle, LPCWSTR serviceName, HANDLE stopEvent, WAIT_ROUTINE callback,
                                               PVOID context, DWORD flags)
{
    HOSTED_SERVICE *service;
    STOP_WAIT      *wait;
    DWORD           error = 0;

    if (waitHandle == NULL || serviceName == NULL || stopEvent == NULL || callback == NULL) return ERROR_INVALID_PARAMETER;

    EnterCriticalSection(&g_servicesLock);
    service = ServiceNamed(serviceName);
    if (service == NULL || service->stopCallback != NULL) {
        error = ERROR_INVALID_DATA_;
    } else {
        wait = (STOP_WAIT *)HeapAlloc(GetProcessHeap(), 0, sizeof(*wait));
        if (wait == NULL) {
            error = ERROR_NOT_ENOUGH_MEMORY_;
        } else {
            wait->callersContext = context;
            wait->service = service;
            if (RegisterWaitForSingleObject(waitHandle, stopEvent, ServiceHasStopped, wait, WAIT_FOREVER, flags)) {
                service->uses++;                /* the callback cannot run before the lock is free */
                service->stopCallback = callback;
            } else {
                error = GetLastError();
                HeapFree(GetProcessHeap(), 0, wait);
            }
        }
    }
    LeaveCriticalSection(&g_servicesLock);
    return error;
}

/* The table itself; the lock is held. */
static void BuildSharedGlobals(void)
{
    ULONG index;

    if (g_sharedGlobalsBuilt) return;
    for (index = 0; index < SHARED_SID_COUNT; index++) g_sharedGlobals.sids[index] = &g_sharedSids[index];
    g_sharedGlobals.startRpcServer       = SharedStartRpcServer;
    g_sharedGlobals.stopRpcServer        = SharedStopRpcServer;
    g_sharedGlobals.stopRpcServerEx      = SharedStopRpcServerEx;
    g_sharedGlobals.netBiosOpen          = SharedNetBiosOpen;
    g_sharedGlobals.netBiosClose         = SharedNetBiosClose;
    g_sharedGlobals.netBiosReset         = SharedNetBiosReset;
    g_sharedGlobals.registerStopCallback = SharedRegisterStopCallback;
    g_sharedGlobalsBuilt = TRUE;
}

/*===========================================================================
  The start of a service.
===========================================================================*/
static VOID WINAPI IgnoreControl(DWORD control)
{
    (void)control;
}

/* The service cannot run: tell the controller why (AbortSvchostService). */
static void ReportServiceStopped(LPCWSTR serviceName, DWORD error)
{
    SERVICE_STATUS_ status;
    HANDLE          statusHandle = RegisterServiceCtrlHandlerW(serviceName, IgnoreControl);

    if (statusHandle == NULL) return;
    status.serviceType             = SERVICE_WIN32_;
    status.currentState            = SERVICE_STOPPED_;
    status.controlsAccepted        = SERVICE_ACCEPT_STOP_;
    status.win32ExitCode           = error;
    status.serviceSpecificExitCode = 0;
    status.checkPoint              = 0;
    status.waitHint                = 0;
    SetServiceStatus(statusHandle, &status);
}

/* What the host runs for every service of its group, on the service's thread;
   the first argument is the service's name. */
static VOID WINAPI ServiceStarter(DWORD argumentCount, LPWSTR *arguments)
{
    HOSTED_SERVICE      *service = ServiceNamed(arguments[0]);
    SERVICE_MAIN_ROUTINE serviceMain;
    PUSH_GLOBALS_ROUTINE pushGlobals;
    BOOL                 knowsXpHost;
    DWORD                error;

    if (service == NULL) return;                /* cannot be: the controller starts what the table names */

    EnterCriticalSection(&g_servicesLock);
    error = LoadServiceDll(service);
    serviceMain = service->serviceMain;
    pushGlobals = service->pushGlobals;
    knowsXpHost = service->knowsXpHost;
    if (pushGlobals != NULL) BuildSharedGlobals();
    if (error == 0 && serviceMain != NULL && knowsXpHost) service->uses++;
    LeaveCriticalSection(&g_servicesLock);

    if (error != 0 || serviceMain == NULL) {
        ReportServiceStopped(service->name, error != 0 ? error : ERROR_PROC_NOT_FOUND_);
        return;
    }
    if (!knowsXpHost) {
        /* Windows 2000's service, by Windows 2000's host: it finds the DLL loaded. */
        service->hostsRoutine(argumentCount, arguments);
        return;
    }
    if (pushGlobals != NULL) pushGlobals(&g_sharedGlobals);
    serviceMain(argumentCount, arguments);
    EndUseOfService(service);
}

/*===========================================================================
  StartServiceCtrlDispatcherW.
===========================================================================*/
typedef BOOL (WINAPI *PFN_START_DISPATCHER)(const SERVICE_TABLE_ENTRYW_ *table);

/* The alias ordinal of the original (tools/augment_sysrepl_office.py,
   ADVAPI32_SERVICE_HOST_REDIRECTS). */
#define ORIGINAL_START_DISPATCHER   1210
BOOL WINAPI ExAdvapiStartServiceCtrlDispatcherW(const SERVICE_TABLE_ENTRYW_ *table);

static PFN_START_DISPATCHER OriginalDispatcher(void)
{
    HMODULE              advapi32 = GetModuleHandleW(L"advapi32.dll");
    PFN_START_DISPATCHER original;

    if (advapi32 == NULL) return NULL;
    original = (PFN_START_DISPATCHER)GetProcAddress(advapi32, (LPCSTR)(ULONG_PTR)ORIGINAL_START_DISPATCHER);
    if (original == NULL) {                     /* a plain advapi32: its name is the original */
        original = (PFN_START_DISPATCHER)GetProcAddress(advapi32, "StartServiceCtrlDispatcherW");
        if (original == ExAdvapiStartServiceCtrlDispatcherW) original = NULL;
    }
    return original;
}

/* Whether this process is Windows' own service host: svchost.exe of the system
   directory, which Windows names. */
static BOOL ProcessIsServiceHost(void)
{
    static const WCHAR kHost[] = { '\\','s','v','c','h','o','s','t','.','e','x','e', 0 };
    WCHAR program[MAX_PATH + 1], host[MAX_PATH + 1 + sizeof(kHost) / sizeof(WCHAR)];
    UINT  length = GetSystemDirectoryW(host, MAX_PATH);
    DWORD programLength = GetModuleFileNameW(NULL, program, MAX_PATH);
    ULONG index;

    if (length == 0 || length >= MAX_PATH || programLength == 0 || programLength >= MAX_PATH) return FALSE;
    program[programLength] = 0;
    for (index = 0; index < sizeof(kHost) / sizeof(WCHAR); index++) host[length + index] = kHost[index];
    return lstrcmpiW(program, host) == 0;
}

/* The host's table with ServiceStarter for every service; NULL when it cannot be
   made, and the host then runs as Windows 2000's. */
static SERVICE_TABLE_ENTRYW_ *TableOfXpHost(const SERVICE_TABLE_ENTRYW_ *table)
{
    HANDLE                 heap = GetProcessHeap();
    SERVICE_TABLE_ENTRYW_ *newTable;
    ULONG                  count = 0, index;

    while (table[count].name != NULL && table[count].serviceMain != NULL) count++;
    if (count == 0) return NULL;
    newTable = (SERVICE_TABLE_ENTRYW_ *)HeapAlloc(heap, HEAP_ZERO_MEMORY_, (count + 1) * sizeof(*newTable));
    g_services = (HOSTED_SERVICE *)HeapAlloc(heap, HEAP_ZERO_MEMORY_, count * sizeof(*g_services));
    if (newTable == NULL || g_services == NULL) return NULL;
    for (index = 0; index < count; index++) {
        g_services[index].name         = table[index].name;
        g_services[index].hostsRoutine = table[index].serviceMain;
        newTable[index].name           = table[index].name;
        newTable[index].serviceMain    = ServiceStarter;
    }
    g_serviceCount = count;
    InitializeCriticalSection(&g_servicesLock);
    InitializeCriticalSection(&g_rpcLock);
    InitializeCriticalSection(&g_netBiosLock);
    return newTable;
}

BOOL WINAPI ExAdvapiStartServiceCtrlDispatcherW(const SERVICE_TABLE_ENTRYW_ *table)
{
    PFN_START_DISPATCHER         original = OriginalDispatcher();
    const SERVICE_TABLE_ENTRYW_ *newTable = NULL;

    if (original == NULL) {
        SetLastError(ERROR_PROC_NOT_FOUND_);
        return FALSE;
    }
    /* The host calls once, from its one thread, before any service runs. */
    if (table != NULL && g_services == NULL && ProcessIsServiceHost()) newTable = TableOfXpHost(table);
    return original(newTable != NULL ? newTable : table);
}
