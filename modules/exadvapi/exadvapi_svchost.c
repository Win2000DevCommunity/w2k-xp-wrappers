/*============================================================================
 * exadvapi_svchost.c -- the service-account host: the brains of the small
 *                       LocalSystem bridge service (ExSvcHost.exe) that runs
 *                       programs under LocalService / NetworkService on W2K
 *                       without patching services.exe.
 *
 * Reverse engineering of the Windows 2000 Service Control Manager showed that
 * the stock, signed services.exe cannot launch a service under the built-in
 * accounts -- it has no recognition of them and no passwordless logon path
 * (see DEFERRED_LOWLEVEL.md). But the W2K SCM *does* fully support starting a
 * service as LocalSystem. This module is the logic of a LocalSystem service
 * that the SCM starts normally and that, in turn, launches the configured
 * target programs under LocalService / NetworkService through the supported
 * LSA path (ExRunAsServiceAccount in ExW2kSvc.dll). The service shell that
 * hosts this logic is ExSvcHost.exe.
 *
 * The functions here are deliberately placed in ExAdvapi (which is never loaded
 * into lsass) rather than in the ExW2kSvc LSA package, so the package stays
 * minimal, and so the config model is independently testable: the enumerator
 * reads configuration with no privilege and no side effects, and the launcher
 * fails closed exactly like the primitives beneath it.
 *
 * Configuration (clear, admin-editable):
 *   HKLM\SOFTWARE\ExWrapper\ServiceAccountHost
 *     <any subkey name per target>
 *         Account  REG_SZ          "LocalService" | "NetworkService"
 *         Command  REG_EXPAND_SZ    the command line to launch
 *         Enabled  REG_DWORD        optional; non-zero (default) to launch
 *
 * The "Account" value is the invariant moniker Microsoft itself uses in service
 * ObjectNames on every localized Windows, so it is matched literally and the
 * module is correct on every W2K language.
 *============================================================================*/
#include "excore.h"
#include "exadvapi_svctoken.h"   /* EX_SERVICE_ACCOUNT_LOCAL / _NETWORK (1 / 2) */

#ifndef PSID
typedef PVOID PSID;
#endif

/*---------------------------------------------------------------------------
  Registry, Service Control Manager, and process primitives (all present on
  Windows 2000; verified against the W2K advapi32/kernel32 export tables).
---------------------------------------------------------------------------*/
typedef PVOID EXH_HANDLE;   /* HKEY / SC_HANDLE / module handle, all opaque */

__declspec(dllimport) LONG  WINAPI RegOpenKeyExW(EXH_HANDLE, LPCWSTR, DWORD, DWORD, EXH_HANDLE *);
__declspec(dllimport) LONG  WINAPI RegCreateKeyExW(EXH_HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD,
                                                   void *, EXH_HANDLE *, DWORD *);
__declspec(dllimport) LONG  WINAPI RegEnumKeyExW(EXH_HANDLE, DWORD, LPWSTR, DWORD *, DWORD *,
                                                 LPWSTR, DWORD *, void *);
__declspec(dllimport) LONG  WINAPI RegQueryValueExW(EXH_HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG  WINAPI RegCloseKey(EXH_HANDLE);

__declspec(dllimport) EXH_HANDLE WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) EXH_HANDLE WINAPI CreateServiceW(EXH_HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD,
                                                       DWORD, DWORD, LPCWSTR, LPCWSTR, DWORD *,
                                                       LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) EXH_HANDLE WINAPI OpenServiceW(EXH_HANDLE, LPCWSTR, DWORD);
__declspec(dllimport) BOOL  WINAPI DeleteService(EXH_HANDLE);
__declspec(dllimport) BOOL  WINAPI ControlService(EXH_HANDLE, DWORD, void *);
__declspec(dllimport) BOOL  WINAPI CloseServiceHandle(EXH_HANDLE);

__declspec(dllimport) DWORD WINAPI ExpandEnvironmentStringsW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) VOID  WINAPI SetLastError(DWORD);
__declspec(dllimport) DWORD WINAPI GetLastError(void);

typedef PVOID EXH_HMODULE;
__declspec(dllimport) EXH_HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC     WINAPI GetProcAddress(EXH_HMODULE, LPCSTR);

/* PROCESS_INFORMATION as returned by ExRunAsServiceAccount (ExW2kSvc.dll). */
typedef struct _EXH_PROCESS_INFORMATION {
    HANDLE hProcess;
    HANDLE hThread;
    DWORD  dwProcessId;
    DWORD  dwThreadId;
} EXH_PROCESS_INFORMATION;
typedef NTSTATUS (WINAPI *PFN_ExRunAsServiceAccount)(int whichAccount, WCHAR *commandLine,
                                                     EXH_PROCESS_INFORMATION *processInformation);

/* Register / unregister the ExW2kSvc LSA package (ExW2kSvc.dll), resolved
   lazily. Both return a Win32 error code (0 = success). */
typedef LONG (WINAPI *PFN_ExRegisterServiceAuthPackage)(void);
typedef LONG (WINAPI *PFN_ExUnregisterServiceAuthPackage)(void);

/*---------------------------------------------------------------------------
  Constants.
---------------------------------------------------------------------------*/
#define EXH_HKEY_LOCAL_MACHINE   ((EXH_HANDLE)(ULONG_PTR)0x80000002u)
#define EXH_KEY_READ             0x20019u
#define EXH_KEY_WRITE            0x20006u
#define EXH_ERROR_SUCCESS        0L
#define EXH_ERROR_NO_MORE_ITEMS  259L
#define EXH_REG_SZ               1u
#define EXH_REG_EXPAND_SZ        2u
#define EXH_REG_DWORD            4u

/* Service Control Manager constants (winsvc.h). */
#define EXH_SC_MANAGER_CONNECT          0x0001u
#define EXH_SC_MANAGER_CREATE_SERVICE   0x0002u
#define EXH_SERVICE_WIN32_OWN_PROCESS   0x00000010u
#define EXH_SERVICE_AUTO_START          0x00000002u
#define EXH_SERVICE_ERROR_NORMAL        0x00000001u
#define EXH_SERVICE_ALL_ACCESS          0xF01FFu
#define EXH_SERVICE_CONTROL_STOP        0x00000001u
#define EXH_DELETE                      0x00010000u
#define EXH_ERROR_SERVICE_EXISTS        1073L   /* ERROR_SERVICE_EXISTS            */
#define EXH_ERROR_INVALID_PARAMETER     87L

/* The bridge service's own identity. */
static const WCHAR kHostServiceName[] =
    { 'E','x','W','2','k','S','e','r','v','i','c','e','A','c','c','o','u','n','t','H','o','s','t', 0 };
static const WCHAR kHostDisplayName[] =
    { 'E','x','W','r','a','p','p','e','r',' ','S','e','r','v','i','c','e',' ',
      'A','c','c','o','u','n','t',' ','H','o','s','t', 0 };
static const WCHAR kConfigKeyPath[] =
    { 'S','O','F','T','W','A','R','E','\\','E','x','W','r','a','p','p','e','r','\\',
      'S','e','r','v','i','c','e','A','c','c','o','u','n','t','H','o','s','t', 0 };
static const WCHAR kValAccount[] = { 'A','c','c','o','u','n','t', 0 };
static const WCHAR kValCommand[] = { 'C','o','m','m','a','n','d', 0 };
static const WCHAR kValEnabled[] = { 'E','n','a','b','l','e','d', 0 };

/* Expose the service name/key to the EXE shell. */
const WCHAR *ExServiceAccountHostServiceName(void) { return kHostServiceName; }

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/

/* Case-insensitive (ASCII) comparison of a wide string to an ASCII literal. */
static int ExhEqualAsciiNoCase(const WCHAR *s, const char *ascii)
{
    ULONG i = 0;
    for (;;) {
        WCHAR a = s[i], b = (WCHAR)(unsigned char)ascii[i];
        if (a >= L'A' && a <= L'Z') a = (WCHAR)(a - L'A' + L'a');
        if (b >= L'A' && b <= L'Z') b = (WCHAR)(b - L'A' + L'a');
        if (a != b) return 0;
        if (a == 0) return 1;
        i++;
    }
}

/* Map a configured "Account" value to a service-account selector (1 / 2 / 0). */
static int ExhAccountToWhich(const WCHAR *account)
{
    if (ExhEqualAsciiNoCase(account, "LocalService"))   return EX_SERVICE_ACCOUNT_LOCAL;
    if (ExhEqualAsciiNoCase(account, "NetworkService")) return EX_SERVICE_ACCOUNT_NETWORK;
    return 0;
}

/*===========================================================================
  Configuration enumeration (privilege-free, no side effects).
===========================================================================*/

/*
 * ExServiceAccountHostEnumEntryW -- read one configured target by index.
 *   index       - 0-based position among the config subkeys.
 *   pWhich      - receives EX_SERVICE_ACCOUNT_LOCAL / _NETWORK.
 *   command     - receives the (environment-expanded) command line.
 *   cchCommand  - size of 'command' in WCHARs.
 *   pEnabled    - receives the Enabled flag (defaults to TRUE when absent).
 * Returns TRUE for a valid, well-formed entry; FALSE when 'index' is past the
 * last entry or the entry is malformed (its Account/Command missing). Reads
 * only; a caller or the test harness can probe it without any privilege.
 */
BOOL WINAPI ExServiceAccountHostEnumEntryW(DWORD index, int *pWhich,
                                           WCHAR *command, DWORD cchCommand, BOOL *pEnabled)
{
    EXH_HANDLE rootKey = (EXH_HANDLE)0;
    EXH_HANDLE entryKey = (EXH_HANDLE)0;
    WCHAR  subkeyName[256];
    DWORD  cchSubkey = 256;
    WCHAR  accountValue[64];
    WCHAR  commandRaw[1024];
    DWORD  type = 0, cb, enabled = 1;
    LONG   rc;
    int    which;

    if (pWhich != NULL)  *pWhich = 0;
    if (pEnabled != NULL) *pEnabled = TRUE;
    if (command != NULL && cchCommand > 0) command[0] = 0;
    if (pWhich == NULL || command == NULL || cchCommand == 0)
        return FALSE;

    if (RegOpenKeyExW(EXH_HKEY_LOCAL_MACHINE, kConfigKeyPath, 0, EXH_KEY_READ, &rootKey)
            != EXH_ERROR_SUCCESS)
        return FALSE;                               /* no configuration at all   */

    rc = RegEnumKeyExW(rootKey, index, subkeyName, &cchSubkey, 0, 0, 0, 0);
    if (rc != EXH_ERROR_SUCCESS) {                  /* past the last entry        */
        RegCloseKey(rootKey);
        return FALSE;
    }

    if (RegOpenKeyExW(rootKey, subkeyName, 0, EXH_KEY_READ, &entryKey) != EXH_ERROR_SUCCESS) {
        RegCloseKey(rootKey);
        return FALSE;
    }
    RegCloseKey(rootKey);

    /* Account (REG_SZ). */
    cb = (DWORD)sizeof(accountValue);
    if (RegQueryValueExW(entryKey, kValAccount, 0, &type, (BYTE *)accountValue, &cb)
            != EXH_ERROR_SUCCESS || type != EXH_REG_SZ) {
        RegCloseKey(entryKey);
        return FALSE;
    }
    accountValue[(sizeof(accountValue) / sizeof(WCHAR)) - 1] = 0;
    which = ExhAccountToWhich(accountValue);
    if (which == 0) { RegCloseKey(entryKey); return FALSE; }

    /* Command (REG_SZ or REG_EXPAND_SZ). */
    cb = (DWORD)sizeof(commandRaw);
    if (RegQueryValueExW(entryKey, kValCommand, 0, &type, (BYTE *)commandRaw, &cb)
            != EXH_ERROR_SUCCESS ||
        (type != EXH_REG_SZ && type != EXH_REG_EXPAND_SZ)) {
        RegCloseKey(entryKey);
        return FALSE;
    }
    commandRaw[(sizeof(commandRaw) / sizeof(WCHAR)) - 1] = 0;

    /* Enabled (REG_DWORD, optional). */
    cb = (DWORD)sizeof(enabled);
    type = 0;
    if (RegQueryValueExW(entryKey, kValEnabled, 0, &type, (BYTE *)&enabled, &cb)
            != EXH_ERROR_SUCCESS || type != EXH_REG_DWORD)
        enabled = 1;                                /* default: enabled          */

    RegCloseKey(entryKey);

    /* Expand environment references for an EXPAND_SZ command; copy otherwise. */
    if (type == EXH_REG_EXPAND_SZ ||
        ExpandEnvironmentStringsW(commandRaw, command, cchCommand) == 0) {
        /* Either a plain string, or expansion failed: copy raw, bounded. */
        DWORD i = 0;
        while (commandRaw[i] != 0 && i + 1 < cchCommand) { command[i] = commandRaw[i]; i++; }
        command[i] = 0;
    }
    /* (ExpandEnvironmentStringsW already wrote 'command' on success above.) */

    *pWhich = which;
    if (pEnabled != NULL) *pEnabled = (enabled != 0) ? TRUE : FALSE;
    return TRUE;
}

/*===========================================================================
  Launch all configured targets (fails closed; no fake launch).
===========================================================================*/

/* Obtain ExRunAsServiceAccount from ExW2kSvc.dll, resolved lazily. */
static PFN_ExRunAsServiceAccount ExhResolveRunAs(void)
{
    static PFN_ExRunAsServiceAccount fn = (PFN_ExRunAsServiceAccount)0;
    static int done = 0;
    if (!done) {
        EXH_HMODULE pkg = LoadLibraryW(L"ExW2kSvc.dll");
        if (pkg != (EXH_HMODULE)0)
            fn = (PFN_ExRunAsServiceAccount)GetProcAddress(pkg, "ExRunAsServiceAccount");
        done = 1;
    }
    return fn;
}

/*
 * ExServiceAccountHostLaunchAll -- launch every enabled configured target under
 * its service account.
 *   children    - receives up to maxChildren launched process handles (the
 *                 caller owns them and must close/terminate them); may be NULL.
 *   maxChildren - capacity of 'children'.
 *   pLaunched   - receives the number of processes successfully started.
 *   pFailed     - receives the number of entries that failed to start.
 * Returns TRUE if the configuration was read (even when some launches failed),
 * FALSE if the launch primitive is unavailable. Each launch goes through
 * ExRunAsServiceAccount, so it fails closed when the package is not installed
 * or the host lacks the required privileges -- no process is counted as
 * launched unless it actually started.
 */
BOOL WINAPI ExServiceAccountHostLaunchAll(HANDLE *children, DWORD maxChildren,
                                          DWORD *pLaunched, DWORD *pFailed)
{
    PFN_ExRunAsServiceAccount runAs;
    DWORD index = 0, launched = 0, failed = 0;

    if (pLaunched != NULL) *pLaunched = 0;
    if (pFailed != NULL)   *pFailed = 0;

    runAs = ExhResolveRunAs();
    if (runAs == (PFN_ExRunAsServiceAccount)0)
        return FALSE;                               /* package DLL not present    */

    for (;;) {
        int   which = 0;
        BOOL  enabled = TRUE;
        WCHAR command[1024];
        EXH_PROCESS_INFORMATION info;
        NTSTATUS status;

        if (!ExServiceAccountHostEnumEntryW(index, &which, command, 1024, &enabled))
            break;                                  /* no more entries            */
        index++;
        if (!enabled)
            continue;

        status = runAs(which, command, &info);
        if (((LONG)status) >= 0) {
            if (children != NULL && launched < maxChildren)
                children[launched] = info.hProcess;
            else if (info.hProcess != (HANDLE)0)
                { /* no room to track: the handle is still owned by the caller's
                     process; leave it running and let process teardown reap it */ }
            launched++;
        } else {
            failed++;
        }
    }

    if (pLaunched != NULL) *pLaunched = launched;
    if (pFailed != NULL)   *pFailed = failed;
    return TRUE;
}

/*===========================================================================
  Install / uninstall the bridge as a LocalSystem service.
===========================================================================*/

/*
 * ExInstallServiceAccountHostW -- register ExSvcHost as a LocalSystem, auto-start
 * service and register the ExW2kSvc LSA package so lsass loads it at the next
 * boot. Idempotent (an already-installed service is treated as success).
 *   imagePath - full path to ExSvcHost.exe, in quotation marks.
 * Returns a Win32 error code (0 = success). Requires administrative rights to
 * create the service; that requirement is surfaced as the genuine error.
 */
LONG WINAPI ExInstallServiceAccountHostW(const WCHAR *imagePath)
{
    EXH_HANDLE scm, service;
    LONG result = EXH_ERROR_SUCCESS;

    if (imagePath == NULL || imagePath[0] == 0)
        return EXH_ERROR_INVALID_PARAMETER;

    scm = OpenSCManagerW(0, 0, EXH_SC_MANAGER_CONNECT | EXH_SC_MANAGER_CREATE_SERVICE);
    if (scm == (EXH_HANDLE)0)
        return (LONG)GetLastError();

    /* LocalSystem own-process service, auto-start -- a configuration the W2K SCM
       starts without any of the account support it lacks. ObjectName NULL means
       LocalSystem; no dependencies, no password. */
    service = CreateServiceW(scm, kHostServiceName, kHostDisplayName,
                             EXH_SERVICE_ALL_ACCESS, EXH_SERVICE_WIN32_OWN_PROCESS,
                             EXH_SERVICE_AUTO_START, EXH_SERVICE_ERROR_NORMAL,
                             imagePath, 0, 0, 0, 0, 0);
    if (service == (EXH_HANDLE)0) {
        result = (LONG)GetLastError();
        if (result == EXH_ERROR_SERVICE_EXISTS)
            result = EXH_ERROR_SUCCESS;             /* already installed: fine    */
    } else {
        CloseServiceHandle(service);
    }
    CloseServiceHandle(scm);

    /* Register the LSA package too, so the passwordless logons will work once
       lsass is restarted. Resolved lazily to avoid a static dependency. */
    {
        EXH_HMODULE pkg = LoadLibraryW(L"ExW2kSvc.dll");
        if (pkg != (EXH_HMODULE)0) {
            PFN_ExRegisterServiceAuthPackage reg =
                (PFN_ExRegisterServiceAuthPackage)GetProcAddress(pkg, "ExRegisterServiceAuthPackage");
            if (reg != (PFN_ExRegisterServiceAuthPackage)0) {
                LONG regResult = reg();
                if (result == EXH_ERROR_SUCCESS && regResult != EXH_ERROR_SUCCESS)
                    result = regResult;
            }
        }
    }
    return result;
}

/*
 * ExUninstallServiceAccountHost -- the exact inverse of
 * ExInstallServiceAccountHostW: stop and remove the bridge service, and take
 * the ExW2kSvc LSA package back out of lsass's "Authentication Packages" list.
 *
 * The LSA registration must go with the files: the uninstall deletes
 * ExW2kSvc.dll at the next restart, and lsass reads that list at every boot.
 * It is unregistered whether or not the service still exists, so an
 * uninstall that runs after a partial or failed install cleans it up too.
 *
 * Returns a Win32 error code (0 = success; "service does not exist" and
 * "package not listed" are success). The first failure is the one reported.
 */
LONG WINAPI ExUninstallServiceAccountHost(void)
{
    EXH_HANDLE scm, service;
    LONG result = EXH_ERROR_SUCCESS;

    scm = OpenSCManagerW(0, 0, EXH_SC_MANAGER_CONNECT);
    if (scm == (EXH_HANDLE)0) {
        result = (LONG)GetLastError();
    } else {
        service = OpenServiceW(scm, kHostServiceName, EXH_SERVICE_ALL_ACCESS | EXH_DELETE);
        if (service == (EXH_HANDLE)0) {
            result = (LONG)GetLastError();
            if (result == 1060L)                    /* ERROR_SERVICE_DOES_NOT_EXIST */
                result = EXH_ERROR_SUCCESS;
        } else {
            /* Best-effort stop (ignored if already stopped), then delete. */
            { unsigned char statusBuf[36]; ControlService(service, EXH_SERVICE_CONTROL_STOP, statusBuf); }
            if (!DeleteService(service))
                result = (LONG)GetLastError();
            CloseServiceHandle(service);
        }
        CloseServiceHandle(scm);
    }

    /* Take the LSA package out of lsass's list (resolved lazily, like the
       registration in ExInstallServiceAccountHostW). When ExW2kSvc.dll cannot
       be loaded, or lacks the export, the entry cannot be taken out through
       it; that is reported as the result rather than ignored, because a
       listed package whose DLL is missing is exactly the dangling
       registration this step exists to prevent. */
    {
        EXH_HMODULE pkg = LoadLibraryW(L"ExW2kSvc.dll");
        LONG unregResult = 126L;                    /* ERROR_MOD_NOT_FOUND          */
        if (pkg != (EXH_HMODULE)0) {
            PFN_ExUnregisterServiceAuthPackage unreg =
                (PFN_ExUnregisterServiceAuthPackage)GetProcAddress(pkg, "ExUnregisterServiceAuthPackage");
            unregResult = (unreg != (PFN_ExUnregisterServiceAuthPackage)0)
                              ? unreg()
                              : 127L;               /* ERROR_PROC_NOT_FOUND         */
        }
        if (result == EXH_ERROR_SUCCESS && unregResult != EXH_ERROR_SUCCESS)
            result = unregResult;
    }
    return result;
}
