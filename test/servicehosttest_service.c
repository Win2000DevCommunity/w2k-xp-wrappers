/*===========================================================================
  servicehosttest_service.c -- SVCHTST1.DLL and SVCHTST2.DLL: the services of the
                    test of Windows XP's service host (test/servicehosttest.c,
                    SVCHTEST.EXE).

  Both DLLs are this file. SVCHTST1.DLL exports SvchostPushServiceGlobals and is
  so a service made for Windows XP's svchost.exe: it gets the table the services
  of a process share, looks at what the table holds, starts and stops the
  process's RPC server with it, and has its end waited for by the host
  (RegisterStopCallback): its ServiceMain returns at once. SVCHTST2.DLL does not
  export the routine and is a service as Windows 2000 has them: its ServiceMain
  waits for the end itself.

  What the services find they write into the registry (servicehosttest.h).
===========================================================================*/
#include "excore.h"
#include "servicehosttest.h"

typedef struct { DWORD type, state, accepted, win32Exit, serviceExit, checkPoint, waitHint; } SERVICE_STATUS_;
typedef VOID (WINAPI *STOP_CALLBACK)(PVOID context, BOOLEAN timedOut);

__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) BOOL    WINAPI UnregisterWait(HANDLE wait);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD share, PVOID security, DWORD disposition,
                                                 DWORD flags, HANDLE template);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options, DWORD access, HANDLE *result);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HANDLE key, LPCWSTR subKey, DWORD reserved, LPWSTR class, DWORD options,
                                                     DWORD access, PVOID security, HANDLE *result, DWORD *disposition);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HANDLE key, LPCWSTR value, DWORD reserved, DWORD type, LPCVOID data, DWORD bytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE key);
__declspec(dllimport) HANDLE  WINAPI RegisterServiceCtrlHandlerW(LPCWSTR service, VOID (WINAPI *routine)(DWORD control));
__declspec(dllimport) BOOL    WINAPI SetServiceStatus(HANDLE statusHandle, SERVICE_STATUS_ *status);

#define HKEY_LOCAL_MACHINE_             ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_ALL_ACCESS_                 0x000F003FUL
#define REG_DWORD_                      4UL
#define GENERIC_READ_WRITE_             0xC0000000UL
#define OPEN_EXISTING_                  3UL
#define INFINITE_                       0xFFFFFFFFUL
#define ERROR_INVALID_DATA_             13UL
#define ERROR_PIPE_BUSY_                231UL
#define WT_EXECUTEONLYONCE_             0x00000008UL
#define SERVICE_WIN32_SHARE_PROCESS_    0x00000020UL
#define SERVICE_STOPPED_                1UL
#define SERVICE_STOP_PENDING_           3UL
#define SERVICE_RUNNING_                4UL
#define SERVICE_ACCEPT_STOP_            0x00000001UL
#define SERVICE_CONTROL_STOP_           1UL

/*---------------------------------------------------------------------------
  The table of Windows XP's host.
---------------------------------------------------------------------------*/
typedef struct {
    BYTE  revision;
    BYTE  subAuthorityCount;
    BYTE  identifierAuthority[6];
    DWORD subAuthority[2];
} TEST_SID;
typedef struct { BYTE authority; BYTE subAuthorityCount; DWORD subAuthority[2]; } EXPECTED_SID;
static const EXPECTED_SID kExpectedSids[] = {           /* in the order of the table */
    { 0, 1, {   0, 0 } },                               /* Nobody              */
    { 1, 1, {   0, 0 } },                               /* Everyone            */
    { 2, 1, {   0, 0 } },                               /* Local               */
    { 5, 1, {   2, 0 } },                               /* Network             */
    { 5, 1, {  18, 0 } },                               /* Local System        */
    { 5, 1, {  19, 0 } },                               /* Local Service       */
    { 5, 1, {  20, 0 } },                               /* Network Service     */
    { 5, 1, {  32, 0 } },                               /* the local groups    */
    { 5, 1, {  11, 0 } },                               /* Authenticated Users */
    { 5, 1, {   7, 0 } },                               /* Anonymous Logon     */
    { 5, 2, {  32, 544 } },                             /* Administrators      */
    { 5, 2, {  32, 545 } },                             /* Users               */
    { 5, 2, {  32, 546 } },                             /* Guests              */
    { 5, 2, {  32, 547 } },                             /* Power Users         */
    { 5, 2, {  32, 548 } },                             /* Account Operators   */
    { 5, 2, {  32, 549 } },                             /* Server Operators    */
    { 5, 2, {  32, 550 } },                             /* Print Operators     */
    { 5, 2, {  32, 551 } },                             /* Backup Operators    */
};
#define EXPECTED_SID_COUNT (sizeof(kExpectedSids) / sizeof(kExpectedSids[0]))

typedef struct {
    const TEST_SID *sids[EXPECTED_SID_COUNT];
    LONG  (WINAPI *startRpcServer)(LPCWSTR interfaceName, PVOID interfaceHandle);
    LONG  (WINAPI *stopRpcServer)(PVOID interfaceHandle);
    LONG  (WINAPI *stopRpcServerEx)(PVOID interfaceHandle);
    VOID  (WINAPI *netBiosOpen)(void);
    VOID  (WINAPI *netBiosClose)(void);
    DWORD (WINAPI *netBiosReset)(BYTE adapter);
    DWORD (WINAPI *registerStopCallback)(HANDLE *wait, LPCWSTR service, HANDLE stopEvent, STOP_CALLBACK callback, PVOID context,
                                         DWORD flags);
} SHARED_GLOBALS;

/*---------------------------------------------------------------------------
  This service. The data lives as long as the DLL is loaded.
---------------------------------------------------------------------------*/
static const SHARED_GLOBALS *g_globals;
static LPCWSTR  g_serviceName;
static HANDLE   g_statusHandle, g_stopEvent, g_stopWait, g_results;
static DWORD    g_starts;
static int      g_callbackContext;                      /* its address is the context */

static void WriteNumber(LPCWSTR name, DWORD value)
{
    RegSetValueExW(g_results, name, 0, REG_DWORD_, &value, sizeof(value));
}
static void Check(LPCWSTR name, BOOL holds)
{
    WriteNumber(name, holds ? 1 : 0);
}

static void OpenResults(LPCWSTR serviceName)
{
    HANDLE services, service, parameters;
    DWORD  disposition;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"System\\CurrentControlSet\\Services", 0, KEY_ALL_ACCESS_, &services) != 0) return;
    if (RegOpenKeyExW(services, serviceName, 0, KEY_ALL_ACCESS_, &service) == 0) {
        if (RegOpenKeyExW(service, L"Parameters", 0, KEY_ALL_ACCESS_, &parameters) == 0) {
            RegCreateKeyExW(parameters, RESULTS_KEY_NAME, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &g_results, &disposition);
            RegCloseKey(parameters);
        }
        RegCloseKey(service);
    }
    RegCloseKey(services);
}

static void ReportState(DWORD state)
{
    SERVICE_STATUS_ status;
    status.type        = SERVICE_WIN32_SHARE_PROCESS_;
    status.state       = state;
    status.accepted    = state == SERVICE_RUNNING_ ? SERVICE_ACCEPT_STOP_ : 0;
    status.win32Exit   = 0;
    status.serviceExit = 0;
    status.checkPoint  = 0;
    status.waitHint    = state == SERVICE_STOP_PENDING_ ? 10000 : 0;
    SetServiceStatus(g_statusHandle, &status);
}

static VOID WINAPI ControlRoutine(DWORD control)
{
    if (control != SERVICE_CONTROL_STOP_) { ReportState(SERVICE_RUNNING_); return; }
    ReportState(SERVICE_STOP_PENDING_);
    SetEvent(g_stopEvent);
}

/* The end of both kinds of service. The DLL may be gone after the last line. */
static void EndService(void)
{
    RegCloseKey(g_results);
    CloseHandle(g_stopEvent);
    ReportState(SERVICE_STOPPED_);
}

/*---------------------------------------------------------------------------
  The service made for Windows XP's host.
---------------------------------------------------------------------------*/
static BOOL SidIsExpected(const TEST_SID *sid, const EXPECTED_SID *expected)
{
    ULONG index;
    if (sid == NULL || sid->revision != 1 || sid->subAuthorityCount != expected->subAuthorityCount) return FALSE;
    for (index = 0; index < 5; index++) if (sid->identifierAuthority[index] != 0) return FALSE;
    if (sid->identifierAuthority[5] != expected->authority) return FALSE;
    for (index = 0; index < expected->subAuthorityCount; index++)
        if (sid->subAuthority[index] != expected->subAuthority[index]) return FALSE;
    return TRUE;
}

static void CheckSharedGlobals(void)
{
    BOOL  sidsAreRight = TRUE;
    ULONG index;
    for (index = 0; index < EXPECTED_SID_COUNT; index++)
        if (!SidIsExpected(g_globals->sids[index], &kExpectedSids[index])) sidsAreRight = FALSE;
    Check(L"globals-sids", sidsAreRight);
    Check(L"globals-routines", g_globals->startRpcServer != NULL && g_globals->stopRpcServer != NULL &&
          g_globals->stopRpcServerEx != NULL && g_globals->netBiosOpen != NULL && g_globals->netBiosClose != NULL &&
          g_globals->netBiosReset != NULL && g_globals->registerStopCallback != NULL);
}

/* An RPC interface as MIDL writes it (RPC_SERVER_INTERFACE, rpcdcep.h), with one
   routine nobody calls: the test wants the server and its pipe. */
typedef struct { DWORD data1; WORD data2, data3; BYTE data4[8]; } INTERFACE_UUID;
typedef struct { INTERFACE_UUID id; USHORT majorVersion, minorVersion; } SYNTAX_IDENTIFIER;
typedef struct { UINT count; VOID (WINAPI **routines)(PVOID message); LONG reserved; } DISPATCH_TABLE;
typedef struct {
    UINT                  length;
    SYNTAX_IDENTIFIER     interfaceId, transferSyntax;
    const DISPATCH_TABLE *dispatchTable;
    UINT                  endpointCount;
    PVOID                 endpoints, managerVector;
    LPCVOID               interpreterInformation;
    UINT                  flags;
} SERVER_INTERFACE;
static VOID WINAPI NobodyCallsThis(PVOID message) { (void)message; }
static VOID (WINAPI *g_dispatchRoutines[])(PVOID message) = { NobodyCallsThis, NULL };
static const DISPATCH_TABLE kDispatchTable = { 1, g_dispatchRoutines, 0 };
static const SERVER_INTERFACE kTestInterface = {
    sizeof(SERVER_INTERFACE),
    { { 0x5D0E2C61, 0x7B0B, 0x4E0C, { 0x9A, 0x41, 0x2D, 0x15, 0x6C, 0x3B, 0x8F, 0x70 } }, 1, 0 },
    { { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, 2, 0 },   /* NDR */
    &kDispatchTable, 0, NULL, NULL, NULL, 0
};
#define TEST_PIPE_NAME  L"SvcHostTestPipe"

static BOOL TestPipeIsThere(void)
{
    HANDLE pipe = CreateFileW(L"\\\\.\\pipe\\" TEST_PIPE_NAME, GENERIC_READ_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
    if (pipe == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_PIPE_BUSY_;
    CloseHandle(pipe);
    return TRUE;
}

static void CheckRpcServer(void)
{
    PVOID interfaceHandle = (PVOID)&kTestInterface;

    Check(L"rpc-server-starts", g_globals->startRpcServer(TEST_PIPE_NAME, interfaceHandle) == 0);
    Check(L"rpc-server-has-its-pipe", TestPipeIsThere());
    Check(L"rpc-server-stops", g_globals->stopRpcServer(interfaceHandle) == 0);
    Check(L"rpc-server-starts-again", g_globals->startRpcServer(TEST_PIPE_NAME, interfaceHandle) == 0);
    Check(L"rpc-server-stops-with-rundown", g_globals->stopRpcServerEx(interfaceHandle) == 0);
}

static void ShowNetBios(void)
{
    g_globals->netBiosOpen();
    WriteNumber(VALUE_NETBIOS_RESET, g_globals->netBiosReset(0));
    g_globals->netBiosClose();
}

static VOID WINAPI ServiceIsToStop(PVOID context, BOOLEAN timedOut)
{
    Check(L"stop-callback-context", context == &g_callbackContext);
    Check(L"stop-callback-because-of-the-event", !timedOut);
    UnregisterWait(g_stopWait);
    EndService();
}

static void CheckStopCallback(void)
{
    HANDLE unusedWait;
    DWORD  flags = WT_EXECUTEONLYONCE_;

    Check(L"stop-callback-without-a-place", g_globals->registerStopCallback(NULL, g_serviceName, g_stopEvent, ServiceIsToStop, NULL,
                                                                            flags) == ERROR_INVALID_PARAMETER);
    Check(L"stop-callback-without-an-event", g_globals->registerStopCallback(&unusedWait, g_serviceName, NULL, ServiceIsToStop, NULL,
                                                                             flags) == ERROR_INVALID_PARAMETER);
    Check(L"stop-callback-of-no-service", g_globals->registerStopCallback(&unusedWait, L"SvcHostTestNobody", g_stopEvent,
                                                                          ServiceIsToStop, NULL, flags) == ERROR_INVALID_DATA_);
    Check(L"stop-callback-registered", g_globals->registerStopCallback(&g_stopWait, g_serviceName, g_stopEvent, ServiceIsToStop,
                                                                       &g_callbackContext, flags) == 0);
    Check(L"stop-callback-only-one", g_globals->registerStopCallback(&unusedWait, g_serviceName, g_stopEvent, ServiceIsToStop, NULL,
                                                                     flags) == ERROR_INVALID_DATA_);
}

/* Exported by SVCHTST1.DLL alone: the mark of a service made for Windows XP's host. */
VOID WINAPI SvchostPushServiceGlobals(PVOID globals)
{
    g_globals = (const SHARED_GLOBALS *)globals;
}

/*---------------------------------------------------------------------------
  The service.
---------------------------------------------------------------------------*/
VOID WINAPI ServiceMain(DWORD argumentCount, LPWSTR *arguments)
{
    if (argumentCount == 0) return;
    g_serviceName = arguments[0];                       /* the host's string */
    g_stopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_statusHandle = RegisterServiceCtrlHandlerW(g_serviceName, ControlRoutine);
    if (g_statusHandle == NULL || g_stopEvent == NULL) return;
    OpenResults(g_serviceName);
    WriteNumber(VALUE_PROCESS_ID, GetCurrentProcessId());
    WriteNumber(VALUE_STARTS_OF_THIS_DLL, ++g_starts);

    if (g_globals != NULL) {
        CheckSharedGlobals();
        CheckRpcServer();
        ShowNetBios();
        CheckStopCallback();
        ReportState(SERVICE_RUNNING_);
        return;                                         /* the host waits for the end */
    }
    ReportState(SERVICE_RUNNING_);
    WaitForSingleObject(g_stopEvent, INFINITE_);
    EndService();
}

/* The same service, registered by another name (the value ServiceMain). */
VOID WINAPI ServiceMainByAnotherName(DWORD argumentCount, LPWSTR *arguments)
{
    ServiceMain(argumentCount, arguments);
}

BOOL WINAPI DllEntry(HINSTANCE module, DWORD reason, LPVOID reserved)
{
    (void)module; (void)reason; (void)reserved;
    return TRUE;
}
