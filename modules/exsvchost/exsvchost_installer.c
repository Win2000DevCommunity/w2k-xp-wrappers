/*============================================================================
 * exsvchost_installer.c -- Windows Installer 4.5's registration, in the first
 *                          start of Windows after ExWrapper's Setup.
 *
 * Setup puts Windows Installer 4.5's files into system32. They can run once the
 * restart has made the augmented system DLLs active, and then the program has to
 * register itself: "msiexec /regserver" marks the service "MSIServer" for
 * deletion, registers the program's classes and creates the service anew.
 *
 * WHY HERE
 * Setup left the command in RunOnce until 2026-12-27. Explorer runs those
 * commands and waits for each before it shows the desktop -- and the service
 * controller deletes a service at any time but creates one only when every
 * automatic service has been started, which on a network that is slow to answer
 * takes half a minute. So the user looked at an empty screen for that time, and
 * the machine was without Windows Installer: a reset in front of the empty
 * screen would have left it so.
 *
 * WHAT HAPPENS
 * Setup writes "RegisterWindowsInstaller" = 1 into its install record
 * (HKLM\SOFTWARE\ExWrapper). A thread of this service, which is there from the
 * start, whoever logs on, waits until the automatic services have been started,
 * runs the registration -- now the service is gone for a moment only -- and
 * takes the value away when msiexec has reported success and the service is
 * there. While somebody installs something msiexec refuses; the thread tries
 * again after a while. If Windows is shut down in between, the next start does
 * it all again.
 *============================================================================*/
#include "excore.h"

typedef HANDLE HKEY, SC_HANDLE_;

typedef struct {                                 /* STARTUPINFOW */
    DWORD  size;
    LPWSTR reserved, desktop, title;
    DWORD  x, y, width, height, characterColumns, characterRows, fillAttribute, flags;
    WORD   showWindow, reservedBytes;
    BYTE  *reservedData;
    HANDLE standardInput, standardOutput, standardError;
} STARTUP_INFORMATION;
typedef struct { HANDLE process, thread; DWORD processId, threadId; } PROCESS_STARTED;            /* PROCESS_INFORMATION */
typedef struct { DWORD isLocked; LPWSTR owner; DWORD lockedForSeconds; } SERVICE_LOCK_STATUS;     /* QUERY_SERVICE_LOCK_STATUSW */

__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR directory, UINT characters);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR program, LPWSTR commandLine, PVOID processSecurity,
                                                    PVOID threadSecurity, BOOL inheritHandles, DWORD flags, PVOID environment,
                                                    LPCWSTR directory, STARTUP_INFORMATION *startup, PROCESS_STARTED *started);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE process, DWORD *exitCode);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stack, DWORD (WINAPI *routine)(PVOID), PVOID parameter,
                                                  DWORD flags, DWORD *threadId);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *objects, BOOL waitForAll, DWORD milliseconds);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) SC_HANDLE_ WINAPI OpenSCManagerW(LPCWSTR machine, LPCWSTR database, DWORD access);
__declspec(dllimport) SC_HANDLE_ WINAPI OpenServiceW(SC_HANDLE_ manager, LPCWSTR name, DWORD access);
__declspec(dllimport) BOOL    WINAPI QueryServiceLockStatusW(SC_HANDLE_ manager, SERVICE_LOCK_STATUS *status, DWORD bytes, DWORD *needed);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(SC_HANDLE_ handle);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *opened);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, DWORD *reserved, DWORD *type, BYTE *data, DWORD *bytes);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HKEY key, LPCWSTR name);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);

#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_                0x0001UL
#define KEY_SET_VALUE_                  0x0002UL
#define REG_DWORD_                      4UL
#define SC_MANAGER_CONNECT_             0x0001UL
#define SC_MANAGER_QUERY_LOCK_STATUS_   0x0010UL
#define SERVICE_QUERY_STATUS_           0x0004UL
#define CREATE_NO_WINDOW_               0x08000000UL
#define WAIT_OBJECT_0_                  0UL
#define WAIT_TIMEOUT_                   258UL

/* The install record; Setup writes the value (exwrapsetup.c, Step 6). */
static const WCHAR kInstallRecordKey[] = L"SOFTWARE\\ExWrapper";
static const WCHAR kRegistrationDue[]  = L"RegisterWindowsInstaller";
static const WCHAR kInstallerService[] = L"MSIServer";

#define LOOK_INTERVAL_MS                500      /* are the automatic services started? */
#define ATTEMPT_INTERVAL_MS             30000
#define ATTEMPTS                        20       /* ten minutes; then the next start of Windows goes on */
#define REGISTRATION_LIMIT_MS           120000   /* it takes a moment */
#define STOP_WAIT_MS                    5000

static HANDLE g_registrationThread;
static HANDLE g_stopEvent;                       /* the service's; owned by exsvchost.c */

/* TRUE when the service is to stop; else after `milliseconds`. */
static BOOL StopsWithin(DWORD milliseconds)
{
    return WaitForSingleObject(g_stopEvent, milliseconds) != WAIT_TIMEOUT_;
}

static BOOL IsRegistrationDue(void)
{
    HKEY record;
    DWORD due = 0, type = 0, bytes = sizeof(due);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kInstallRecordKey, 0, KEY_QUERY_VALUE_, &record) != 0) return FALSE;
    if (RegQueryValueExW(record, kRegistrationDue, NULL, &type, (BYTE *)&due, &bytes) != 0 || type != REG_DWORD_) due = 0;
    RegCloseKey(record);
    return due != 0;
}

static void RegistrationIsDone(void)
{
    HKEY record;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kInstallRecordKey, 0, KEY_SET_VALUE_, &record) != 0) return;
    RegDeleteValueW(record, kRegistrationDue);
    RegCloseKey(record);
}

/* The service controller keeps its database locked while it starts the automatic
   services; until then it creates no service. */
static BOOL AutomaticServicesAreStarted(SC_HANDLE_ manager)
{
    BYTE buffer[1024];                           /* the status and, behind it, the name of who holds the lock */
    SERVICE_LOCK_STATUS *status = (SERVICE_LOCK_STATUS *)buffer;
    DWORD needed;
    return QueryServiceLockStatusW(manager, status, sizeof(buffer), &needed) && !status->isLocked;
}

static BOOL ServiceExists(SC_HANDLE_ manager, LPCWSTR name)
{
    SC_HANDLE_ service = OpenServiceW(manager, name, SERVICE_QUERY_STATUS_);
    if (service == NULL) return FALSE;
    CloseServiceHandle(service);
    return TRUE;
}

/* Runs "<system directory>\msiexec.exe" /regserver. TRUE when it has ended with
   success; a msiexec that takes too long, or longer than this service, is left
   alone. */
static BOOL RunRegistration(void)
{
    static const WCHAR programName[] = L"\\msiexec.exe", option[] = L"\" /regserver";
    WCHAR program[MAX_PATH + sizeof(programName) / sizeof(WCHAR)];
    WCHAR commandLine[sizeof(program) / sizeof(WCHAR) + sizeof(option) / sizeof(WCHAR) + 1];
    STARTUP_INFORMATION startup;
    PROCESS_STARTED started;
    HANDLE ends[2];
    DWORD length = GetSystemDirectoryW(program, MAX_PATH), index, position = 0, exitCode = 1;

    if (length == 0 || length >= MAX_PATH) return FALSE;
    for (index = 0; index < sizeof(programName) / sizeof(WCHAR); index++) program[length + index] = programName[index];
    commandLine[position++] = '"';
    for (index = 0; program[index] != 0; index++) commandLine[position++] = program[index];
    for (index = 0; index < sizeof(option) / sizeof(WCHAR); index++) commandLine[position++] = option[index];

    for (index = 0; index < sizeof(startup); index++) ((BYTE *)&startup)[index] = 0;
    startup.size = sizeof(startup);
    if (!CreateProcessW(program, commandLine, NULL, NULL, FALSE, CREATE_NO_WINDOW_, NULL, NULL, &startup, &started)) return FALSE;
    ends[0] = started.process;
    ends[1] = g_stopEvent;
    if (WaitForMultipleObjects(2, ends, FALSE, REGISTRATION_LIMIT_MS) != WAIT_OBJECT_0_ ||
        !GetExitCodeProcess(started.process, &exitCode)) exitCode = 1;
    CloseHandle(started.thread);
    CloseHandle(started.process);
    return exitCode == 0;
}

static DWORD WINAPI RegistrationThread(PVOID parameter)
{
    SC_HANDLE_ manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT_ | SC_MANAGER_QUERY_LOCK_STATUS_);
    BOOL stops = manager == NULL;
    DWORD attempt;
    (void)parameter;

    while (!stops && !AutomaticServicesAreStarted(manager)) stops = StopsWithin(LOOK_INTERVAL_MS);
    for (attempt = 0; !stops && attempt < ATTEMPTS; attempt++) {
        if (RunRegistration() && ServiceExists(manager, kInstallerService)) {
            RegistrationIsDone();
            break;
        }
        stops = StopsWithin(ATTEMPT_INTERVAL_MS);
    }
    if (manager != NULL) CloseServiceHandle(manager);
    return 0;
}

/* Called while the service starts; there is something to do only in the first
   start after Setup. */
void ExsStartInstallerRegistration(HANDLE stopEvent)
{
    DWORD threadId;
    g_stopEvent = stopEvent;
    if (IsRegistrationDue()) g_registrationThread = CreateThread(NULL, 0, RegistrationThread, NULL, 0, &threadId);
}

/* Called with the stop event set, before it is closed. */
void ExsStopInstallerRegistration(void)
{
    if (g_registrationThread == NULL) return;
    WaitForSingleObject(g_registrationThread, STOP_WAIT_MS);
    CloseHandle(g_registrationThread);
    g_registrationThread = NULL;
}
