/*============================================================================
 * exsvchost.c -- ExSvcHost.exe, the small LocalSystem bridge service that runs
 *                programs under LocalService / NetworkService on Windows 2000
 *                without patching services.exe.
 *
 * The Windows 2000 Service Control Manager cannot launch a service under the
 * built-in LocalService / NetworkService accounts -- reverse engineering of the
 * W2K services.exe shows it has no recognition of them and no passwordless
 * logon path (see DEFERRED_LOWLEVEL.md). It CAN, however, start an ordinary
 * LocalSystem service. This program is exactly that: a tiny LocalSystem service
 * the SCM starts normally, which then launches the configured target programs
 * under the service accounts through the supported LSA path.
 *
 * All of the real work -- reading the configuration, obtaining the account
 * token through the ExW2kSvc LSA package, and launching each target with
 * CreateProcessAsUserW -- lives in ExAdvapi's service-account host functions
 * (exadvapi_svchost.c), which are independently tested. This file is only the
 * service shell: the SCM dispatch plumbing plus an install / uninstall mode.
 * It resolves the ExAdvapi functions with GetProcAddress so it needs no import
 * library and degrades to a clean error if ExAdvapi.dll is absent.
 *
 * As the one ExWrapper component that runs for the life of the system in user
 * mode, it also ends a job's processes when the job's last handle is closed,
 * for the jobs whose limits include JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
 * (exsvchost_jobclose.c -- Chromium's sandbox, Steam's web helper), which the
 * Windows 2000 kernel cannot do; it runs what Windows XP's "Nla" service runs:
 * Network Location Awareness, the service half of the NS_NLA name space
 * (exsvchost_nla.c -- Chromium asks it whether the machine is connected to a
 * network); it answers ExNtos.sys's kernel-mode WMI consumer routines from
 * Windows 2000's WMI service (exsvchost_wmibridge.c); and it registers Windows
 * Installer 4.5 and Windows XP's WMI classes in the first start after Setup
 * (exsvchost_installer.c). It keeps Windows XP's boot status file
 * (exsvchost_bootstatus.c).
 * (Windows XP's memory-resource condition events are ExNtos.sys's, as XP's
 * kernel's.)
 *
 * Usage:
 *     ExSvcHost.exe /install     register as a LocalSystem auto-start service,
 *                                and the ExW2kSvc LSA package with lsass
 *     ExSvcHost.exe /uninstall   stop and remove the service, and take the
 *                                ExW2kSvc LSA package back out of lsass's list
 *     ExSvcHost.exe              (run by the SCM) host the configured targets
 *============================================================================*/
#include "excore.h"   /* base Win32 types only; no ExCore runtime dependency */

/*---------------------------------------------------------------------------
  Service Control Manager + process primitives (all present on Windows 2000).
---------------------------------------------------------------------------*/
typedef PVOID EXS_SERVICE_STATUS_HANDLE;

/* SERVICE_STATUS (winsvc.h): seven DWORDs. */
typedef struct _EXS_SERVICE_STATUS {
    DWORD dwServiceType;
    DWORD dwCurrentState;
    DWORD dwControlsAccepted;
    DWORD dwWin32ExitCode;
    DWORD dwServiceSpecificExitCode;
    DWORD dwCheckPoint;
    DWORD dwWaitHint;
} EXS_SERVICE_STATUS;

typedef VOID (WINAPI *EXS_HANDLER)(DWORD control);
typedef VOID (WINAPI *EXS_SERVICE_MAIN)(DWORD argc, WCHAR **argv);

/* SERVICE_TABLE_ENTRYW. */
typedef struct _EXS_SERVICE_TABLE_ENTRY {
    WCHAR            *lpServiceName;
    EXS_SERVICE_MAIN  lpServiceProc;
} EXS_SERVICE_TABLE_ENTRY;

__declspec(dllimport) BOOL WINAPI StartServiceCtrlDispatcherW(const EXS_SERVICE_TABLE_ENTRY *table);
__declspec(dllimport) EXS_SERVICE_STATUS_HANDLE WINAPI RegisterServiceCtrlHandlerW(const WCHAR *name,
                                                                                   EXS_HANDLER handler);
__declspec(dllimport) BOOL WINAPI SetServiceStatus(EXS_SERVICE_STATUS_HANDLE h, EXS_SERVICE_STATUS *s);
__declspec(dllimport) HANDLE WINAPI OpenSCManagerW(const WCHAR *machine, const WCHAR *database, DWORD access);
__declspec(dllimport) HANDLE WINAPI OpenServiceW(HANDLE controller, const WCHAR *name, DWORD access);
__declspec(dllimport) BOOL WINAPI ChangeServiceConfigW(HANDLE service, DWORD type, DWORD start, DWORD errorControl, const WCHAR *program,
                                                       const WCHAR *group, DWORD *tag, const WCHAR *dependencies, const WCHAR *account,
                                                       const WCHAR *password, const WCHAR *displayName);
__declspec(dllimport) BOOL WINAPI CloseServiceHandle(HANDLE handle);

typedef PVOID EXS_HMODULE;
__declspec(dllimport) EXS_HMODULE WINAPI LoadLibraryW(const WCHAR *name);
__declspec(dllimport) FARPROC     WINAPI GetProcAddress(EXS_HMODULE mod, const char *proc);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(EXS_HMODULE mod, WCHAR *buf, DWORD cch);
__declspec(dllimport) WCHAR  *WINAPI GetCommandLineW(void);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(void *sa, BOOL manualReset, BOOL initial, const WCHAR *name);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE h, DWORD ms);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE h);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE h);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE h, UINT exitCode);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT exitCode);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);

/* ExAdvapi service-account host functions, resolved at run time. */
typedef BOOL (WINAPI *PFN_LaunchAll)(HANDLE *children, DWORD maxChildren,
                                     DWORD *pLaunched, DWORD *pFailed);
typedef LONG (WINAPI *PFN_InstallW)(const WCHAR *imagePath);
typedef LONG (WINAPI *PFN_Uninstall)(void);
typedef const WCHAR * (WINAPI *PFN_ServiceName)(void);

/* Persistent service-account base + ObjectName watcher, driven at service start
   so LocalService / NetworkService are always established and any account-service
   (e.g. Office's osppsvc) can always start -- no per-install bring-up required.
   ExRegisterServiceAccounts() also mounts the S-1-5-19/20 hives internally. */
typedef BOOL   (WINAPI *PFN_RegisterAccounts)(void);
typedef VOID   (WINAPI *PFN_WatchNames)(void);
typedef HANDLE (WINAPI *PFN_CreateThread)(void *sa, DWORD stack, void *startAddr,
                                          void *param, DWORD flags, DWORD *threadId);

/*---------------------------------------------------------------------------
  Service-state constants (winsvc.h).
---------------------------------------------------------------------------*/
#define EXS_SERVICE_WIN32_OWN_PROCESS 0x00000010u
#define EXS_SERVICE_STOPPED           0x00000001u
#define EXS_SERVICE_START_PENDING     0x00000002u
#define EXS_SERVICE_STOP_PENDING      0x00000003u
#define EXS_SERVICE_RUNNING           0x00000004u
#define EXS_SERVICE_ACCEPT_STOP       0x00000001u
#define EXS_SERVICE_ACCEPT_SHUTDOWN   0x00000004u
#define EXS_SERVICE_CONTROL_STOP      0x00000001u
#define EXS_SERVICE_CONTROL_SHUTDOWN  0x00000005u
#define EXS_SERVICE_CONTROL_INTERROGATE 0x00000004u
#define EXS_INFINITE                  0xFFFFFFFFu
#define EXS_SC_MANAGER_CONNECT        0x00000001u
#define EXS_SERVICE_CHANGE_CONFIG     0x00000002u
#define EXS_SERVICE_NO_CHANGE         0xFFFFFFFFu
#define EXS_PATH_CHARACTERS           520
#define EXS_MAX_CHILDREN              64
/* The stop's wait for the threads of the seven parts below: each Stop function waits at most
   5 seconds (they end at once in practice). */
#define EXS_THREADS_STOP_WAIT_HINT    35000u

/* Windows XP's kill-on-job-close (exsvchost_jobclose.c). Its two threads end
   with the stop event; the Stop function waits for them. */
void ExsStartJobCloseGuardian(HANDLE stopEvent);
void ExsStopJobCloseGuardian(void);

/* Windows XP's Network Location Awareness service (exsvchost_nla.c). */
BOOL ExsStartNetworkLocationAwareness(void);
void ExsStopNetworkLocationAwareness(void);

/* The WMI bridge: Windows 2000's WMI answers for Windows XP's kernel-mode WMI
   consumer routines in ExNtos.sys (exsvchost_wmibridge.c,
   include/exwmibridge.h). Its thread ends with the stop event; the Stop
   function waits for it. */
void ExsStartWmiBridge(HANDLE stopEvent);
void ExsStopWmiBridge(void);

/* The registration of Windows Installer 4.5 and of Windows XP's WMI classes,
   once after Setup (exsvchost_installer.c). Its thread ends with the stop event; the Stop
   function waits for it. */
void ExsStartInstallerRegistration(HANDLE stopEvent);
void ExsStopInstallerRegistration(void);

/* When a WMI provider host has been ended: its event providers loaded again
   (exsvchost_wmihost.c). Its thread ends with the stop event; the Stop function waits
   for it. */
void ExsStartWmiHostWatch(HANDLE stopEvent);
void ExsStopWmiHostWatch(void);

/* Trace sessions with several files: the next one when one is full
   (exsvchost_tracefiles.c). Its thread ends with the stop event; the Stop function waits
   for it. */
void ExsStartTraceFiles(HANDLE stopEvent);
void ExsStopTraceFiles(void);

/* Windows XP's boot status file, and the cache of the programs that need no compatibility
   layer (exsvchost_bootstatus.c). Its thread ends with the stop event; the Stop function
   waits for it. */
void ExsStartBootStatus(HANDLE stopEvent);
void ExsStopBootStatus(BOOL isShutdown);

/* Windows XP's idle tasks (exsvchost_idletasks.c). Its two threads end with the stop event; the
   Stop function waits for them. */
void ExsStartIdleTasks(HANDLE stopEvent);
void ExsStopIdleTasks(void);

/* Fallback service name, matching ExServiceAccountHostServiceName(). */
static const WCHAR kServiceName[] =
    { 'E','x','W','2','k','S','e','r','v','i','c','e','A','c','c','o','u','n','t','H','o','s','t', 0 };

/*---------------------------------------------------------------------------
  Shared service state. The service runs single-instance, so file-scope state
  is appropriate; it is touched only by ServiceMain and the control handler.
---------------------------------------------------------------------------*/
static EXS_SERVICE_STATUS_HANDLE g_statusHandle = (EXS_SERVICE_STATUS_HANDLE)0;
static EXS_SERVICE_STATUS        g_status;
static HANDLE                    g_stopEvent = (HANDLE)0;
static HANDLE                    g_children[EXS_MAX_CHILDREN];
static DWORD                     g_childCount = 0;
static BOOL                      g_isShutdown = FALSE;   /* stopped because Windows is shut down */

/* Resolve a named export from ExAdvapi.dll (cached module handle). */
static FARPROC ExsResolveAdvapi(const char *name)
{
    static EXS_HMODULE advapi = (EXS_HMODULE)0;
    if (advapi == (EXS_HMODULE)0)
        advapi = LoadLibraryW(L"ExAdvapi.dll");
    if (advapi == (EXS_HMODULE)0)
        return (FARPROC)0;
    return GetProcAddress(advapi, name);
}

/* Push the current status to the SCM. */
static void ExsReport(DWORD state, DWORD checkPoint, DWORD waitHint)
{
    g_status.dwServiceType             = EXS_SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState            = state;
    g_status.dwControlsAccepted        = (state == EXS_SERVICE_START_PENDING)
                                         ? 0
                                         : (EXS_SERVICE_ACCEPT_STOP | EXS_SERVICE_ACCEPT_SHUTDOWN);
    g_status.dwWin32ExitCode           = 0;
    g_status.dwServiceSpecificExitCode = 0;
    g_status.dwCheckPoint              = checkPoint;
    g_status.dwWaitHint                = waitHint;
    if (g_statusHandle != (EXS_SERVICE_STATUS_HANDLE)0)
        SetServiceStatus(g_statusHandle, &g_status);
}

/* SCM control handler: begin an orderly stop on STOP / SHUTDOWN. */
static VOID WINAPI ExsControlHandler(DWORD control)
{
    switch (control) {
    case EXS_SERVICE_CONTROL_STOP:
    case EXS_SERVICE_CONTROL_SHUTDOWN:
        g_isShutdown = control == EXS_SERVICE_CONTROL_SHUTDOWN;
        ExsReport(EXS_SERVICE_STOP_PENDING, 1, 3000);
        if (g_stopEvent != (HANDLE)0)
            SetEvent(g_stopEvent);                 /* wake ServiceMain to tear down */
        break;
    default:
        ExsReport(g_status.dwCurrentState, 0, 0);  /* re-report current state       */
        break;
    }
}

/* Watcher thread: normalize account-service ObjectNames from the full
   "NT AUTHORITY\<account>" form (which makes the W2K SCM inject an unstartable
   Net Logon dependency) to the ".\<account>" local form, continuously, for the
   life of the service. Runs on its own thread so ServiceMain stays responsive to
   the SCM; it is abandoned (dies with the process) on service stop. */
static DWORD WINAPI ExsAccountWatchThread(void *param)
{
    PFN_WatchNames watchNames = (PFN_WatchNames)ExsResolveAdvapi("ExWatchServiceAccountNames");
    (void)param;
    if (watchNames != (PFN_WatchNames)0)
        watchNames();          /* returns only if the service DB can no longer be watched */
    return 0;
}

/* Establish the persistent LocalService/NetworkService account base (ProfileList
   footprint + SeServiceLogonRight + mounted S-1-5-19/20 hives) and start the
   ObjectName watcher. Called once at service start so the accounts are always up
   from boot. Every step is idempotent, so a re-start simply re-asserts them. */
static void ExsEstablishAccountBase(void)
{
    PFN_RegisterAccounts registerAccounts =
        (PFN_RegisterAccounts)ExsResolveAdvapi("ExRegisterServiceAccounts");
    EXS_HMODULE          k32;
    PFN_CreateThread     createThread;

    if (registerAccounts != (PFN_RegisterAccounts)0)
        registerAccounts();        /* accounts + service-logon right + hives (idempotent) */

    /* Start the ObjectName watcher on its own thread (CreateThread resolved at run
       time to avoid adding an import; kernel32 is already loaded). */
    k32 = LoadLibraryW(L"kernel32.dll");
    createThread = (k32 != (EXS_HMODULE)0)
                 ? (PFN_CreateThread)GetProcAddress(k32, "CreateThread")
                 : (PFN_CreateThread)0;
    if (createThread != (PFN_CreateThread)0) {
        HANDLE th = createThread(0, 0, (void *)ExsAccountWatchThread, 0, 0, 0);
        if (th != (HANDLE)0)
            CloseHandle(th);       /* detached: the watcher runs until the process exits */
    }
}

/* Service body: establish the account base + watcher, launch the configured
   targets, then wait for a stop request. */
static VOID WINAPI ExsServiceMain(DWORD argc, WCHAR **argv)
{
    PFN_LaunchAll launchAll;
    DWORD launched = 0, failed = 0, i;

    (void)argc; (void)argv;

    g_statusHandle = RegisterServiceCtrlHandlerW(kServiceName, ExsControlHandler);
    if (g_statusHandle == (EXS_SERVICE_STATUS_HANDLE)0)
        return;                                    /* cannot run without a handle   */

    ExsReport(EXS_SERVICE_START_PENDING, 1, 3000);

    g_stopEvent = CreateEventW(0, TRUE /*manual reset*/, FALSE /*nonsignaled*/, 0);
    if (g_stopEvent == (HANDLE)0) {
        ExsReport(EXS_SERVICE_STOPPED, 0, 0);
        return;
    }

    /* Make LocalService / NetworkService always available, from boot, and keep the
       ObjectName watcher running -- so any account-service installed later (such as
       Office's osppsvc) can always start without a per-install bring-up. */
    ExsEstablishAccountBase();

    /* (Windows XP's low/high memory-resource condition events are the
       kernel's, as on XP: ExNtos.sys keeps \KernelObjects\LowMemoryCondition
       and HighMemoryCondition -- modules/exntos/exntos_memevents.c.) */

    /* End the processes of a job whose limits include Windows XP's
       JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE when its last handle is closed, which
       the Windows 2000 kernel cannot do; ExKernel's SetInformationJobObject
       asks over a named pipe (exsvchost_jobclose.c, include/exjobclose.h). */
    ExsStartJobCloseGuardian(g_stopEvent);

    /* Serve Windows XP's Network Location Awareness: the LPC ports
       \NLAPublicPort and \NLAPrivatePort that the NS_NLA name space provider
       (ExWsock's NSPStartup) asks which networks the machine is connected to
       and when that changes (exsvchost_nla.c, include/exnla.h). */
    ExsStartNetworkLocationAwareness();

    /* Answer the kernel-mode WMI consumers of drivers built for Windows XP
       (http.sys's traffic control among them) from Windows 2000's WMI
       service, which holds Windows 2000's WMI registrations
       (exsvchost_wmibridge.c, include/exwmibridge.h). */
    ExsStartWmiBridge(g_stopEvent);

    /* In the first start after Setup: register Windows Installer 4.5 and
       Windows XP's WMI classes, once the automatic services have been started
       (exsvchost_installer.c). */
    ExsStartInstallerRegistration(g_stopEvent);

    /* When the process of Windows XP's WMI providers is ended by an error or by
       somebody, those who listen to events go on getting them, as on Windows XP
       (exsvchost_wmihost.c). */
    ExsStartWmiHostWatch(g_stopEvent);

    /* Windows XP's trace sessions with several files (exsvchost_tracefiles.c,
       include/extracefiles.h). */
    ExsStartTraceFiles(g_stopEvent);

    /* How this start of Windows went, for ntdll's RtlGetSetBootStatusData, and the
       cache behind kernel32's BaseCheckAppcompatCache (exsvchost_bootstatus.c). */
    ExsStartBootStatus(g_stopEvent);

    /* The work of programs for the time when nobody uses the computer: advapi32's
       RegisterIdleTask (exsvchost_idletasks.c, include/exidletasks.h). */
    ExsStartIdleTasks(g_stopEvent);

    /* Launch the configured LocalService / NetworkService targets. A launch that
       fails (package not yet active, missing privilege) is counted, not faked;
       the service still runs so it can be managed and retried. */
    launchAll = (PFN_LaunchAll)ExsResolveAdvapi("ExServiceAccountHostLaunchAll");
    if (launchAll != (PFN_LaunchAll)0)
        launchAll(g_children, EXS_MAX_CHILDREN, &launched, &failed);
    g_childCount = (launched < EXS_MAX_CHILDREN) ? launched : EXS_MAX_CHILDREN;

    ExsReport(EXS_SERVICE_RUNNING, 0, 0);

    /* Run until the SCM asks us to stop. */
    WaitForSingleObject(g_stopEvent, EXS_INFINITE);

    /* Orderly shutdown: complete the programs' NLA notifications (they learn
       the service is gone); let the installer registration, the WMI bridge and
       the job guardian finish -- their threads wait on the stop event, which
       must not be closed while they do, or they would find their wait failing
       instead of ending; stop the children we launched; then report stopped. */
    ExsReport(EXS_SERVICE_STOP_PENDING, 2, 3000);
    ExsStopNetworkLocationAwareness();
    ExsReport(EXS_SERVICE_STOP_PENDING, 3, EXS_THREADS_STOP_WAIT_HINT);
    ExsStopIdleTasks();
    ExsStopBootStatus(g_isShutdown);
    ExsStopTraceFiles();
    ExsStopWmiHostWatch();
    ExsStopInstallerRegistration();
    ExsStopWmiBridge();
    ExsStopJobCloseGuardian();
    for (i = 0; i < g_childCount; i++) {
        if (g_children[i] != (HANDLE)0) {
            TerminateProcess(g_children[i], 0);
            CloseHandle(g_children[i]);
            g_children[i] = (HANDLE)0;
        }
    }
    CloseHandle(g_stopEvent);
    g_stopEvent = (HANDLE)0;
    ExsReport(EXS_SERVICE_STOPPED, 0, 0);
}

/* Does the command line contain the given ASCII option (case-insensitive)? */
static int ExsHasOption(const WCHAR *cmd, const char *opt)
{
    ULONG i, j;
    if (cmd == (const WCHAR *)0) return 0;
    for (i = 0; cmd[i] != 0; i++) {
        for (j = 0; opt[j] != 0; j++) {
            WCHAR a = cmd[i + j];
            WCHAR b = (WCHAR)(unsigned char)opt[j];
            if (a >= L'A' && a <= L'Z') a = (WCHAR)(a - L'A' + L'a');
            if (b >= L'A' && b <= L'Z') b = (WCHAR)(b - L'A' + L'a');
            if (a != b) break;
        }
        if (opt[j] == 0) return 1;                 /* matched the whole option      */
    }
    return 0;
}

/* This program's path as the service controller has to have it: in quotation marks. Without
   them a path with a blank in it is a program and its arguments, too, and the controller tries
   the beginnings first: for the folder "Program Files" a file "Program" beside it. */
static BOOL ExsProgramInQuotes(WCHAR program[EXS_PATH_CHARACTERS + 2])
{
    DWORD length = GetModuleFileNameW((EXS_HMODULE)0, program + 1, EXS_PATH_CHARACTERS);
    if (length == 0 || length >= EXS_PATH_CHARACTERS - 1) return FALSE;
    program[0] = '"';
    program[length + 1] = '"';
    program[length + 2] = 0;
    return TRUE;
}

/* The service may be there from an earlier package, which had no quotation marks: it gets the
   path, and keeps what else somebody has set. */
static DWORD ExsCorrectProgram(const WCHAR *program)
{
    HANDLE controller = OpenSCManagerW((const WCHAR *)0, (const WCHAR *)0, EXS_SC_MANAGER_CONNECT);
    HANDLE service = controller != (HANDLE)0 ? OpenServiceW(controller, kServiceName, EXS_SERVICE_CHANGE_CONFIG) : (HANDLE)0;
    DWORD error = 0;
    if (service == (HANDLE)0 || !ChangeServiceConfigW(service, EXS_SERVICE_NO_CHANGE, EXS_SERVICE_NO_CHANGE, EXS_SERVICE_NO_CHANGE, program,
                                                      0, 0, 0, 0, 0, 0)) error = GetLastError();
    if (service != (HANDLE)0) CloseServiceHandle(service);
    if (controller != (HANDLE)0) CloseServiceHandle(controller);
    return error;
}

/* Program body: dispatch to install / uninstall / run-as-service. */
static int ExsMain(void)
{
    const WCHAR *cmd = GetCommandLineW();

    if (ExsHasOption(cmd, "/install") || ExsHasOption(cmd, "-install")) {
        PFN_InstallW install = (PFN_InstallW)ExsResolveAdvapi("ExInstallServiceAccountHostW");
        WCHAR program[EXS_PATH_CHARACTERS + 2];
        DWORD error;
        if (install == (PFN_InstallW)0) return 2;  /* ExAdvapi.dll not found        */
        if (!ExsProgramInQuotes(program)) return 3;
        error = (DWORD)install(program);           /* 0 = success, else Win32 error */
        return (int)(error != 0 ? error : ExsCorrectProgram(program));
    }

    if (ExsHasOption(cmd, "/uninstall") || ExsHasOption(cmd, "-uninstall")) {
        PFN_Uninstall uninstall = (PFN_Uninstall)ExsResolveAdvapi("ExUninstallServiceAccountHost");
        if (uninstall == (PFN_Uninstall)0) return 2;
        return (int)uninstall();
    }

    /* No option: we were launched by the SCM. Enter the dispatcher. */
    {
        EXS_SERVICE_TABLE_ENTRY table[2];
        table[0].lpServiceName = (WCHAR *)kServiceName;
        table[0].lpServiceProc = ExsServiceMain;
        table[1].lpServiceName = (WCHAR *)0;       /* NULL-terminated table         */
        table[1].lpServiceProc = (EXS_SERVICE_MAIN)0;
        if (!StartServiceCtrlDispatcherW(table))
            return 1;                              /* not started by the SCM        */
    }
    return 0;
}

/* Freestanding entry point: no CRT, so run the body and exit with its result. */
void __stdcall start(void) { ExitProcess((UINT)ExsMain()); }
