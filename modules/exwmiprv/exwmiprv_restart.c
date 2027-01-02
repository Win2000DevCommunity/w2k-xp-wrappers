/*===========================================================================
  exwmiprv_restart.c -- WMI's service, started again when it works with other
                        libraries than those that are registered now.

  WHY
  ---
  WMI's service asks COM for its event system when it starts to work, and for the
  locator. ExWrapper's library ExWbem.dll stands in front of Windows 2000's for both
  (modules/exwbem/exwbem.c, REGISTRATION). Setup registers it at once where there was
  no ExWrapper before. In an upgrade it is registered in the first start of Windows,
  by this program (exwmiprv_register.c): the new library can only be loaded with the
  new modules, which take their places with the restart.
  By then Windows has started WMI's service. When the ExWrapper before had registered
  less, the service worked with Windows 2000's own event system until the next start
  of Windows: queries with LIKE were refused, permanent consumers got nothing, and an
  ordinary user saw none of the loaded providers.

  WHAT IS DONE
  ------------
  The servers of both classes are noted before the libraries are registered, and
  compared afterwards. Only when one of them is another, the service is stopped and
  started; the class files are compiled after that. Programs that are connected at
  this moment lose their connection, as with every stop of the service; this is why
  nothing is done when the registration has changed nothing, as in an upgrade from
  one of the last versions.
  A service that cannot be stopped goes on as it is, to the next start of Windows.
===========================================================================*/
#include "exwmiprv.h"

#define SC_MANAGER_CONNECT_             0x0001UL
#define SERVICE_QUERY_STATUS_           0x0004UL
#define SERVICE_START_                  0x0010UL
#define SERVICE_STOP_                   0x0020UL
#define SERVICE_CONTROL_STOP_           1UL
#define SERVICE_STATE_STOPPED           1UL
#define SERVICE_STATE_START_PENDING     2UL
#define SERVICE_STATE_RUNNING           4UL
#define KEY_QUERY_VALUE_                0x0001UL

typedef struct {                                /* SERVICE_STATUS */
    DWORD Type, State, ControlsAccepted, ExitCode, ServiceExitCode, CheckPoint, WaitHint;
} SERVICE_STATUS_;

__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR machine, LPCWSTR database, DWORD access);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE controller, LPCWSTR name, DWORD access);
__declspec(dllimport) BOOL    WINAPI QueryServiceStatus(HANDLE service, SERVICE_STATUS_ *status);
__declspec(dllimport) BOOL    WINAPI ControlService(HANDLE service, DWORD control, SERVICE_STATUS_ *status);
__declspec(dllimport) BOOL    WINAPI StartServiceW(HANDLE service, DWORD count, LPCWSTR *arguments);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) void    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *opened);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, PDWORD reserved, PDWORD type, BYTE *data, PDWORD bytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);

#define STATE_CHANGES_WITHIN_MS         60000u
#define PROCESS_ENDS_WITHIN_MS          30000u
#define LOOK_AGAIN_MS                   200u

/*---------------------------------------------------------------------------
  Which libraries the service gets from COM.
---------------------------------------------------------------------------*/
static const LPCWSTR kServerKeys[CLASSES_OF_THE_SERVICE] = {
    L"SOFTWARE\\Classes\\CLSID\\{4590F811-1D3A-11D0-891F-00AA004B2E24}\\InprocServer32",      /* CLSID_WbemLocator        */
    L"SOFTWARE\\Classes\\CLSID\\{5D08B586-343A-11D0-AD46-00C04FD8FDFF}\\InprocServer32"       /* CLSID_WbemEventSubsystem */
};

void NoteServiceLibraries(SERVICE_LIBRARIES *libraries)
{
    DWORD index, type, bytes;
    HKEY key;
    for (index = 0; index < CLASSES_OF_THE_SERVICE; index++) {
        WCHAR *path = libraries->Path[index];
        path[0] = 0;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kServerKeys[index], 0, KEY_QUERY_VALUE_, &key) != 0) continue;
        bytes = (MAX_PATH - 1) * sizeof(WCHAR);
        if (RegQueryValueExW(key, NULL, NULL, &type, (BYTE *)path, &bytes) != 0) bytes = 0;
        path[bytes / sizeof(WCHAR)] = 0;
        RegCloseKey(key);
    }
}

static BOOL HaveChangedSince(const SERVICE_LIBRARIES *before)
{
    SERVICE_LIBRARIES now;
    DWORD index;
    NoteServiceLibraries(&now);
    for (index = 0; index < CLASSES_OF_THE_SERVICE; index++)
        if (!ExWmiSameName(now.Path[index], before->Path[index])) return TRUE;
    return FALSE;
}

/*---------------------------------------------------------------------------
  The service.
---------------------------------------------------------------------------*/
/* The service's state, once it is no longer `passing`; 0 when nobody can say it. */
static DWORD StateAfter(HANDLE service, DWORD passing)
{
    SERVICE_STATUS_ status;
    DWORD waited;
    for (waited = 0; waited < STATE_CHANGES_WITHIN_MS; waited += LOOK_AGAIN_MS) {
        if (!QueryServiceStatus(service, &status)) return 0;
        if (status.State != passing) return status.State;
        Sleep(LOOK_AGAIN_MS);
    }
    return passing;
}

/* Not before its process is gone, which holds WMI's database. */
static BOOL StopService(HANDLE service)
{
    HANDLE process = ProcessOfTheService();
    SERVICE_STATUS_ status;
    DWORD waited;
    BOOL isStopped = FALSE;
    if (ControlService(service, SERVICE_CONTROL_STOP_, &status)) {
        for (waited = 0; waited < STATE_CHANGES_WITHIN_MS && !isStopped; waited += LOOK_AGAIN_MS) {
            isStopped = QueryServiceStatus(service, &status) && status.State == SERVICE_STATE_STOPPED;
            if (!isStopped) Sleep(LOOK_AGAIN_MS);
        }
        if (isStopped && process != NULL) WaitForSingleObject(process, PROCESS_ENDS_WITHIN_MS);
    }
    if (process != NULL) CloseHandle(process);
    return isStopped;
}

void RestartServiceWithOtherLibraries(const SERVICE_LIBRARIES *before)
{
    HANDLE controller, service;
    if (!HaveChangedSince(before)) return;
    controller = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT_);
    if (controller == NULL) return;
    service = OpenServiceW(controller, L"WinMgmt", SERVICE_QUERY_STATUS_ | SERVICE_START_ | SERVICE_STOP_);
    if (service != NULL) {
        /* One that does not run finds the new libraries when it is started. */
        if (StateAfter(service, SERVICE_STATE_START_PENDING) == SERVICE_STATE_RUNNING && StopService(service) &&
            StartServiceW(service, 0, NULL))
            StateAfter(service, SERVICE_STATE_START_PENDING);
        CloseServiceHandle(service);
    }
    CloseServiceHandle(controller);
}
