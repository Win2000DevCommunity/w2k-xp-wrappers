/*============================================================================
 * exsvchost_bootstatus.c -- keeps Windows XP's boot status file up to date,
 *                           and owns the cache of the programs that need no
 *                           compatibility layer.
 *
 * THE BOOT STATUS
 * ---------------
 * ntdll's RtlGetSetBootStatusData (modules/exntdll/exntdll_bootstatus.c) reads
 * and writes \SystemRoot\bootstat.dat. Two of its values are about the running
 * system, and on Windows XP they are kept by three parts of it:
 *   - the boot loader (ntldr) sets "the last start succeeded" and "the last
 *     session ended with a shutdown" back to no when Windows starts;
 *   - the service controller says that the start has succeeded, when the
 *     automatic services have been started (services.exe,
 *     ScCheckLastKnownGood);
 *   - the kernel says that Windows was shut down, when it is
 *     (NtShutdownSystem).
 * None of them does it on Windows 2000, so this service does: it is started by
 * the service controller before the automatic services are all there, and is
 * told when Windows is shut down. It also makes the file when there is none, as
 * Windows XP's Setup does.
 *
 * THE CACHE
 * ---------
 * On Windows XP winlogon.exe makes the cache behind BaseCheckAppcompatCache
 * when Windows starts and saves it in the registry when it is shut down
 * (modules/exkernel/exkernel_appcompatcache.c). Here it is this service.
 *============================================================================*/
#include "excore.h"

#define BOOT_STATUS_LAST_BOOT_SUCCEEDED 4               /* RTL_BSD_ITEM_TYPE                            */
#define BOOT_STATUS_LAST_BOOT_SHUTDOWN  5

#define SC_MANAGER_QUERY_LOCK_STATUS_   0x0010UL
#define WAIT_TIMEOUT_                   258UL
#define LOOK_INTERVAL_MS                500             /* are the automatic services started?          */
#define STOP_WAIT_MS                    5000
#define FILE_ATTEMPTS                   50              /* another program has the file: five seconds   */
#define FILE_ATTEMPT_INTERVAL_MS        100

typedef PVOID SC_HANDLE_;
typedef struct { DWORD isLocked; LPWSTR owner; DWORD duration; } SERVICE_LOCK_STATUS;   /* QUERY_SERVICE_LOCK_STATUSW */

typedef NTSTATUS (WINAPI *PFN_RtlCreateBootStatusDataFile)(void);
typedef NTSTATUS (WINAPI *PFN_RtlLockBootStatusData)(HANDLE *file);
typedef VOID     (WINAPI *PFN_RtlUnlockBootStatusData)(HANDLE file);
typedef NTSTATUS (WINAPI *PFN_RtlGetSetBootStatusData)(HANDLE file, BOOLEAN isRead, ULONG item, PVOID buffer, ULONG bufferLength,
                                                       ULONG *returnedLength);
typedef BOOL     (WINAPI *PFN_BaseInitAppcompatCacheSupport)(void);
typedef BOOL     (WINAPI *PFN_BaseCleanupAppcompatCacheSupport)(BOOL isToBeSaved);

__declspec(dllimport) SC_HANDLE_ WINAPI OpenSCManagerW(LPCWSTR machine, LPCWSTR database, DWORD access);
__declspec(dllimport) BOOL       WINAPI QueryServiceLockStatusW(SC_HANDLE_ manager, SERVICE_LOCK_STATUS *status, DWORD bytes, DWORD *needed);
__declspec(dllimport) BOOL       WINAPI CloseServiceHandle(SC_HANDLE_ handle);
__declspec(dllimport) HMODULE    WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC    WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) HANDLE     WINAPI CreateThread(PVOID security, DWORD stackBytes, DWORD (WINAPI *routine)(PVOID), PVOID parameter,
                                                     DWORD flags, DWORD *threadId);
__declspec(dllimport) DWORD      WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) BOOL       WINAPI CloseHandle(HANDLE handle);

static HMODULE g_ntdllPart;                             /* ExNtdll.dll  */
static HMODULE g_kernelPart;                            /* ExKernel.dll */
static HANDLE  g_bootThread;
static HANDLE  g_stopEvent;                             /* the service's; owned by exsvchost.c */

/* One of the two values. Somebody who has the file open has it for a moment only. */
static void SetBootStatus(ULONG item, BOOLEAN value)
{
    PFN_RtlLockBootStatusData lock = (PFN_RtlLockBootStatusData)GetProcAddress(g_ntdllPart, "RtlLockBootStatusData");
    PFN_RtlUnlockBootStatusData unlock = (PFN_RtlUnlockBootStatusData)GetProcAddress(g_ntdllPart, "RtlUnlockBootStatusData");
    PFN_RtlGetSetBootStatusData getSet = (PFN_RtlGetSetBootStatusData)GetProcAddress(g_ntdllPart, "RtlGetSetBootStatusData");
    HANDLE file = NULL;
    DWORD attempt;

    if (lock == NULL || unlock == NULL || getSet == NULL) return;
    for (attempt = 0; lock(&file) < 0; attempt++) {
        if (attempt == FILE_ATTEMPTS) return;
        Sleep(FILE_ATTEMPT_INTERVAL_MS);
    }
    getSet(file, FALSE, item, &value, sizeof(value), NULL);
    unlock(file);
}

/* The service controller keeps its database locked while it starts the automatic services. */
static BOOL IsWindowsStillStarting(SC_HANDLE_ manager)
{
    ULONG buffer[256];                                  /* the status and, behind it, who holds the lock */
    SERVICE_LOCK_STATUS *status = (SERVICE_LOCK_STATUS *)buffer;
    DWORD needed;
    return !QueryServiceLockStatusW(manager, status, sizeof(buffer), &needed) || status->isLocked;
}

static DWORD WINAPI ReportSuccessfulStart(PVOID parameter)
{
    SC_HANDLE_ manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_QUERY_LOCK_STATUS_);
    (void)parameter;
    if (manager == NULL) return 0;
    while (IsWindowsStillStarting(manager)) {
        if (WaitForSingleObject(g_stopEvent, LOOK_INTERVAL_MS) != WAIT_TIMEOUT_) {
            CloseServiceHandle(manager);
            return 0;                                   /* stopped before Windows was there            */
        }
    }
    CloseServiceHandle(manager);
    SetBootStatus(BOOT_STATUS_LAST_BOOT_SUCCEEDED, TRUE);
    return 0;
}

static void StartBootStatus(void)
{
    PFN_RtlCreateBootStatusDataFile createFile;
    SC_HANDLE_ manager;
    BOOL isStarting;

    g_ntdllPart = LoadLibraryW(L"ExNtdll.dll");
    if (g_ntdllPart == NULL) return;
    createFile = (PFN_RtlCreateBootStatusDataFile)GetProcAddress(g_ntdllPart, "RtlCreateBootStatusDataFile");
    if (createFile != NULL) createFile();               /* nothing when the file is there already      */

    /* Only a start of Windows is one: the service may have been stopped and started again. */
    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_QUERY_LOCK_STATUS_);
    isStarting = manager != NULL && IsWindowsStillStarting(manager);
    if (manager != NULL) CloseServiceHandle(manager);
    if (isStarting) SetBootStatus(BOOT_STATUS_LAST_BOOT_SUCCEEDED, FALSE);
    SetBootStatus(BOOT_STATUS_LAST_BOOT_SHUTDOWN, FALSE);
    g_bootThread = CreateThread(NULL, 0, ReportSuccessfulStart, NULL, 0, NULL);
}

/* Nothing of this may hold the service up: what cannot be done is left. */
void ExsStartBootStatus(HANDLE stopEvent)
{
    PFN_BaseInitAppcompatCacheSupport makeCache;

    g_stopEvent = stopEvent;
    StartBootStatus();
    g_kernelPart = LoadLibraryW(L"ExKernel.dll");
    makeCache = g_kernelPart != NULL ?
                (PFN_BaseInitAppcompatCacheSupport)GetProcAddress(g_kernelPart, "BaseInitAppcompatCacheSupport") : NULL;
    if (makeCache != NULL) makeCache();
}

/* The service ends; isShutdown: because Windows does. The stop event is set already. */
void ExsStopBootStatus(BOOL isShutdown)
{
    PFN_BaseCleanupAppcompatCacheSupport saveCache = g_kernelPart != NULL ?
        (PFN_BaseCleanupAppcompatCacheSupport)GetProcAddress(g_kernelPart, "BaseCleanupAppcompatCacheSupport") : NULL;

    if (g_bootThread != NULL) {
        WaitForSingleObject(g_bootThread, STOP_WAIT_MS);
        CloseHandle(g_bootThread);
        g_bootThread = NULL;
    }
    if (isShutdown && g_ntdllPart != NULL) SetBootStatus(BOOT_STATUS_LAST_BOOT_SHUTDOWN, TRUE);
    if (saveCache != NULL) saveCache(TRUE);
}
