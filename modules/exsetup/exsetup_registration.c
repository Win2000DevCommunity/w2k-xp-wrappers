/*===========================================================================
  exsetup_registration.c -- the modules an INF section registers and
                            unregisters, as Windows XP's setupapi does it.

  WHAT HAPPENS
  ------------
  An install section names lists of modules to register and to unregister
  (RegisterDlls, UnregisterDlls). For each entry setupapi starts a thread that
  loads the module and calls DllRegisterServer, DllUnregisterServer or
  DllInstall, or starts the program when it is one, and waits for it as long as
  the entry allows.

  WHAT WAS WRONG
  --------------
  Windows 2000 (setupapi 5.0.2195.6622, the routines at 778C2217 and 778C1D5A)
  stops at the first module with which that fails: the modules after it are left
  out, the whole section fails, and with it the installation. Windows XP
  (5.1.2600.5512, pSetupInstallRegisterUnregisterDlls 7797DB2D and
  pSetupProcessRegSvrSection 7797D051) writes the failure to setupapi.log and
  goes on with the next entry; only an entry without a folder or a name ends the
  section. Packages for Windows XP count on it: the first one of Windows Media
  Player 10 unregisters ten codecs of earlier versions, of which a system has
  some or none. Windows 2000 answered ERROR_MOD_NOT_FOUND at the first that was
  not there, and the player's setup failed.

  Windows XP also tells the callback of a caller that asks for it
  (SPINST_REGISTERCALLBACKAWARE) about each entry, before and after, and lets it
  leave the entry out or end the installation. Windows 2000 refused the flag.

  HOW IT IS DONE
  --------------
  Windows 2000's own routine reads the section, finds each folder and writes the
  log, as before. It starts its thread through _beginthreadex, which setupapi
  uses for nothing else; ExSetup takes that one import of setupapi's in this
  process's memory (ExCoreRedirectImport). What is called in its place does the
  entry's work completely, as Windows XP does it -- the callback, the thread, the
  wait, in which the caller's windows go on getting their messages, the callback
  again -- and then hands setupapi a thread that is about to end, with the answer
  Windows XP would go on with: no error, or the error of a callback that ended
  the installation. So every way to setupapi's routine has Windows XP's rules,
  the installation of a device among them, which comes to it from inside
  setupapi.

  Without a callback the thread runs Windows 2000's own routine, which writes the
  failures to setupapi.log. For a callback it has to be known at which step a
  module failed, which that routine does not tell; the thread then runs Windows
  XP's steps (pSetupRegisterUnregisterDll 7797CE0D and what it calls), which are
  below. (Their failures are in what the callback is told, not in setupapi.log:
  the log belongs to setupapi and has no way in.)

  Not done: Windows XP looks at each module's signature before it registers it
  and, unless an administrator has forbidden unsigned files other than drivers,
  registers it whatever the signature says.
===========================================================================*/
#include "exsetup_private.h"
#include "exsetup_registration.h"

/*---------------------------------------------------------------------------
  Declarations.
---------------------------------------------------------------------------*/
/* What setupapi hands its thread (the routine at 778C1D5A fills it, in its own frame). */
typedef struct _EXS_MODULE_ENTRY {
    PCWSTR FilePath;
    DWORD  Calls;                   /* EXS_CALL_... */
    PVOID  LogContext;
    BOOL   IsRegistration;          /* FALSE: to be unregistered */
    DWORD  TimeLimit;               /* for the module, in milliseconds */
    PCWSTR Argument;                /* DllInstall's text or a program's command line; NULL: none given */
    HANDLE HasTaken;                /* an event: the thread has its own copy of all this */
    DWORD  WaitLimit;               /* how long setupapi then waits for the thread */
} EXS_MODULE_ENTRY;
#define EXS_CALL_SERVER             1u      /* FLG_REGSVR_DLLREGISTER */
#define EXS_CALL_INSTALL            2u      /* FLG_REGSVR_DLLINSTALL  */

/* What a callback is told (setupapi.h, SP_REGISTER_CONTROL_STATUS; an ANSI callback gets an ANSI path). */
typedef struct _EXS_REGISTRATION_STATUS {
    DWORD       cbSize;
    const VOID *FileName;
    DWORD       Win32Error;
    DWORD       FailureCode;        /* EXS_FAILED_... */
} EXS_REGISTRATION_STATUS;
#define EXS_FAILED_NOWHERE          0u              /* SPREG_SUCCESS     */
#define EXS_FAILED_LOADING          1u              /* SPREG_LOADLIBRARY */
#define EXS_FAILED_FINDING_FUNCTION 2u              /* SPREG_GETPROCADDR */
#define EXS_FAILED_IN_SERVER        3u              /* SPREG_REGSVR      */
#define EXS_FAILED_IN_INSTALL       4u              /* SPREG_DLLINSTALL  */
#define EXS_FAILED_IN_TIME          5u              /* SPREG_TIMEOUT     */
#define EXS_FAILED_ELSEWHERE        0xFFFFFFFFu     /* SPREG_UNKNOWN     */

#define EXS_ERROR_OPERATION_ABORTED 995u
#define EXS_INFINITE                0xFFFFFFFFu
#define EXS_WAIT_OBJECT_0           0u
#define EXS_WAIT_IO_COMPLETION      0xC0u
#define EXS_WAIT_TIMEOUT            0x102u
#define EXS_QS_ALLINPUT             0xFFu
#define EXS_MWMO_ALERTABLE_AND_INPUTAVAILABLE  0x6u
#define EXS_PM_REMOVE               1u
#define EXS_CP_ACP                  0u
#define EXS_STARTF_USESHOWWINDOW    1u
#define EXS_DETACHED_NORMAL_PRIORITY 0x28u          /* DETACHED_PROCESS | NORMAL_PRIORITY_CLASS */
#define EXS_TLS_OUT_OF_INDEXES      0xFFFFFFFFu

typedef struct _EXS_MESSAGE {                       /* MSG */
    HANDLE  Window;
    UINT    Number;
    UINT    WParam;
    LONG    LParam;
    DWORD   Time;
    LONG    X, Y;
} EXS_MESSAGE;

typedef struct _EXS_STARTUP_INFORMATION {           /* STARTUPINFOW */
    DWORD  cb;
    PWSTR  Reserved, Desktop, Title;
    DWORD  X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
    WORD   ShowWindow, ReservedBytes;
    PVOID  ReservedPointer;
    HANDLE StandardInput, StandardOutput, StandardError;
} EXS_STARTUP_INFORMATION;

typedef struct _EXS_PROCESS_INFORMATION {           /* PROCESS_INFORMATION */
    HANDLE Process, Thread;
    DWORD  ProcessId, ThreadId;
} EXS_PROCESS_INFORMATION;

typedef UINT (WINAPI *EXS_THREAD_ROUTINE)(PVOID argument);
typedef ULONG_PTR (__cdecl *EXS_BEGIN_THREAD)(PVOID security, UINT stackBytes, EXS_THREAD_ROUTINE routine, PVOID argument,
                                              UINT flags, UINT *threadId);

__declspec(dllimport) DWORD   WINAPI TlsAlloc(void);
__declspec(dllimport) PVOID   WINAPI TlsGetValue(DWORD slot);
__declspec(dllimport) BOOL    WINAPI TlsSetValue(DWORD slot, PVOID value);
__declspec(dllimport) LONG    WINAPI InterlockedDecrement(LONG volatile *value);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(PCWSTR fileName);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) VOID    WINAPI GetStartupInfoW(EXS_STARTUP_INFORMATION *information);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(PCWSTR application, PWSTR commandLine, PVOID processSecurity,
                                                    PVOID threadSecurity, BOOL inheritHandles, DWORD flags,
                                                    PVOID environment, PCWSTR currentFolder,
                                                    EXS_STARTUP_INFORMATION *startup, EXS_PROCESS_INFORMATION *process);
__declspec(dllimport) INT     WINAPI lstrcmpiW(PCWSTR first, PCWSTR second);
__declspec(dllimport) INT     WINAPI WideCharToMultiByte(UINT codePage, DWORD flags, PCWSTR text, INT characters,
                                                         PSTR converted, INT convertedBytes, PCSTR defaultCharacter,
                                                         BOOL *usedDefault);
__declspec(dllimport) DWORD   WINAPI MsgWaitForMultipleObjectsEx(DWORD count, const HANDLE *handles, DWORD milliseconds,
                                                                 DWORD wakeMask, DWORD flags);
__declspec(dllimport) BOOL    WINAPI PeekMessageW(EXS_MESSAGE *message, HANDLE window, UINT first, UINT last, UINT remove);
__declspec(dllimport) BOOL    WINAPI TranslateMessage(const EXS_MESSAGE *message);
__declspec(dllimport) LONG    WINAPI DispatchMessageW(const EXS_MESSAGE *message);

static EXS_BEGIN_THREAD g_beginThread;      /* msvcrt's _beginthreadex, as setupapi imported it */
static DWORD            g_callbackSlot = EXS_TLS_OUT_OF_INDEXES;    /* a thread's EXS_REGISTRATION_CALLBACK */

/*---------------------------------------------------------------------------
  The callback.
---------------------------------------------------------------------------*/
const EXS_REGISTRATION_CALLBACK *ExSetupTellOfRegistrations(const EXS_REGISTRATION_CALLBACK *callback)
{
    const EXS_REGISTRATION_CALLBACK *before;

    if (g_callbackSlot == EXS_TLS_OUT_OF_INDEXES) return NULL;
    before = (const EXS_REGISTRATION_CALLBACK *)TlsGetValue(g_callbackSlot);
    TlsSetValue(g_callbackSlot, (PVOID)callback);
    return before;
}

/* Tell the callback, and take its answer (FILEOP_...). The return value is the error the
   installation ends with when it says so. */
static DWORD Tell(const EXS_REGISTRATION_CALLBACK *callback, UINT notification, const EXS_MODULE_ENTRY *entry,
                  DWORD error, DWORD failureCode, UINT *answer)
{
    CHAR ansiPath[2 * EXS_MAX_PATH];
    EXS_REGISTRATION_STATUS status;
    DWORD abortError;

    status.cbSize = sizeof(status);
    status.FileName = entry->FilePath;
    status.Win32Error = error;
    status.FailureCode = failureCode;
    if (callback->IsAnsi) {
        ansiPath[0] = 0;
        WideCharToMultiByte(EXS_CP_ACP, 0, entry->FilePath, -1, ansiPath, sizeof(ansiPath), NULL, NULL);
        status.FileName = ansiPath;
    }
    SetLastError(EXS_NO_ERROR);
    *answer = callback->Routine(callback->Context, notification, (ULONG_PTR)&status, (ULONG_PTR)entry->IsRegistration);
    if (*answer != EXS_FILEOP_ABORT) return EXS_NO_ERROR;
    abortError = GetLastError();
    return abortError != EXS_NO_ERROR ? abortError : EXS_ERROR_OPERATION_ABORTED;
}

/*---------------------------------------------------------------------------
  Windows XP's steps, for an installation with a callback.
---------------------------------------------------------------------------*/
/* One module's registration. Whoever waits for it may give up before its thread ends, so
   both hold it and the last of them frees it. */
typedef struct _EXS_REGISTRATION {
    LONG    Holders;
    PWSTR   FilePath;
    PWSTR   Argument;
    DWORD   Calls;
    BOOL    IsRegistration;
    DWORD   Error;
    DWORD   FailureCode;
    /* the thread's own: */
    HMODULE Module;
    FARPROC Function;
    LONG    Answer;                 /* the function's HRESULT */
} EXS_REGISTRATION;

static VOID LetGo(EXS_REGISTRATION *registration)
{
    if (InterlockedDecrement(&registration->Holders) != 0) return;
    if (registration->FilePath != NULL) MyFree(registration->FilePath);
    if (registration->Argument != NULL) MyFree(registration->Argument);
    MyFree(registration);
}

static EXS_REGISTRATION *NewRegistration(const EXS_MODULE_ENTRY *entry)
{
    EXS_REGISTRATION *registration = (EXS_REGISTRATION *)MyMalloc(sizeof(EXS_REGISTRATION));
    if (registration == NULL) return NULL;
    registration->Holders = 1;
    registration->FilePath = DuplicateString(entry->FilePath);
    registration->Argument = entry->Argument != NULL ? DuplicateString(entry->Argument) : NULL;
    registration->Calls = entry->Calls;
    registration->IsRegistration = entry->IsRegistration;
    registration->Error = EXS_NO_ERROR;
    registration->FailureCode = EXS_FAILED_NOWHERE;
    registration->Module = NULL;
    registration->Function = NULL;
    registration->Answer = 0;
    if (registration->FilePath == NULL || (entry->Argument != NULL && registration->Argument == NULL)) {
        LetGo(registration);
        return NULL;
    }
    return registration;
}

/* The module's own code runs in these three; each is called with an exception handler
   around it, and an exception's code is the error. */
static void __cdecl LoadTheModule(void *argument)
{
    EXS_REGISTRATION *registration = (EXS_REGISTRATION *)argument;
    registration->Module = LoadLibraryW(registration->FilePath);
    registration->Error = registration->Module != NULL ? EXS_NO_ERROR : GetLastError();
}

static void __cdecl CallServerFunction(void *argument)
{
    EXS_REGISTRATION *registration = (EXS_REGISTRATION *)argument;
    registration->Answer = ((LONG (WINAPI *)(void))registration->Function)();
}

static void __cdecl CallInstallFunction(void *argument)
{
    EXS_REGISTRATION *registration = (EXS_REGISTRATION *)argument;
    registration->Answer = ((LONG (WINAPI *)(BOOL, PCWSTR))registration->Function)(registration->IsRegistration,
                                                                                  registration->Argument);
}

static VOID Call(EXS_REGISTRATION *registration, EXCORE_GUARDED_ROUTINE routine, DWORD failureCode)
{
    ULONG exceptionCode;

    registration->FailureCode = failureCode;
    registration->Answer = 0;
    exceptionCode = ExCoreGuardedCall(routine, registration);
    if (exceptionCode != 0) registration->Error = exceptionCode;
    else if (registration->Answer < 0) registration->Error = (DWORD)registration->Answer;
}

/* DllRegisterServer or DllUnregisterServer (pSetupRegisterDllRegister 77979625): a module without it has failed. */
static VOID CallServer(EXS_REGISTRATION *registration)
{
    registration->Function = GetProcAddress(registration->Module,
                                            registration->IsRegistration ? "DllRegisterServer" : "DllUnregisterServer");
    if (registration->Function == NULL) {
        registration->Error = GetLastError();
        registration->FailureCode = EXS_FAILED_FINDING_FUNCTION;
        return;
    }
    Call(registration, CallServerFunction, EXS_FAILED_IN_SERVER);
}

/* DllInstall (pSetupRegisterDllInstall 7797937B): a module without it has nothing to install. */
static VOID CallInstall(EXS_REGISTRATION *registration)
{
    registration->Function = GetProcAddress(registration->Module, "DllInstall");
    if (registration->Function != NULL) Call(registration, CallInstallFunction, EXS_FAILED_IN_INSTALL);
}

static UINT WINAPI RegisterInOwnThread(PVOID argument)
{
    EXS_REGISTRATION *registration = (EXS_REGISTRATION *)argument;
    HMODULE ole32 = LoadLibraryW(L"ole32.dll");
    LONG (WINAPI *initialize)(PVOID) = (LONG (WINAPI *)(PVOID))GetProcAddress(ole32, "OleInitialize");
    VOID (WINAPI *uninitialize)(void) = (VOID (WINAPI *)(void))GetProcAddress(ole32, "OleUninitialize");
    ULONG exceptionCode;

    registration->Error = initialize != NULL && uninitialize != NULL ? (DWORD)initialize(NULL) : EXS_ERROR_PROC_NOT_FOUND;
    if (registration->Error != EXS_NO_ERROR) {
        registration->FailureCode = EXS_FAILED_ELSEWHERE;
    } else {
        exceptionCode = ExCoreGuardedCall(LoadTheModule, registration);
        if (exceptionCode != 0) registration->Error = exceptionCode;
        if (registration->Error != EXS_NO_ERROR) registration->FailureCode = EXS_FAILED_LOADING;

        if (registration->IsRegistration) {
            if (registration->Error == EXS_NO_ERROR && (registration->Calls & EXS_CALL_SERVER)) CallServer(registration);
            if (registration->Error == EXS_NO_ERROR && (registration->Calls & EXS_CALL_INSTALL)) CallInstall(registration);
        } else {
            if (registration->Error == EXS_NO_ERROR && (registration->Calls & EXS_CALL_INSTALL)) CallInstall(registration);
            if (registration->Error == EXS_NO_ERROR && (registration->Calls & EXS_CALL_SERVER)) CallServer(registration);
        }
        if (registration->Module != NULL) FreeLibrary(registration->Module);
        uninitialize();
        if (registration->Error == EXS_NO_ERROR) registration->FailureCode = EXS_FAILED_NOWHERE;
    }
    if (ole32 != NULL) FreeLibrary(ole32);
    LetGo(registration);
    return 0;
}

/* A program that registers itself (pSetupRegisterExe 77979B89): started without a window. The
   return value is its process to wait for; NULL with the error when it cannot be started. */
static HANDLE StartRegisteringProgram(const EXS_REGISTRATION *registration, DWORD *error)
{
    PCWSTR argument = registration->Argument != NULL ? registration->Argument
                      : registration->IsRegistration ? L"/RegServer" : L"/UnRegServer";
    INT pathLength = lstrlenW(registration->FilePath);
    PWSTR commandLine = (PWSTR)MyMalloc((DWORD)(pathLength + 1 + lstrlenW(argument) + 1) * sizeof(WCHAR));
    EXS_STARTUP_INFORMATION startup;
    EXS_PROCESS_INFORMATION process;
    BOOL isStarted;

    if (commandLine == NULL) {
        *error = EXS_ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    lstrcpyW(commandLine, registration->FilePath);
    commandLine[pathLength] = ' ';
    lstrcpyW(commandLine + pathLength + 1, argument);

    GetStartupInfoW(&startup);
    startup.Flags |= EXS_STARTF_USESHOWWINDOW;
    startup.ShowWindow = 0;
    isStarted = CreateProcessW(registration->FilePath, commandLine, NULL, NULL, FALSE, EXS_DETACHED_NORMAL_PRIORITY, NULL,
                               NULL, &startup, &process) ||
                CreateProcessW(NULL, commandLine, NULL, NULL, FALSE, EXS_DETACHED_NORMAL_PRIORITY, NULL, NULL, &startup,
                               &process);
    *error = isStarted ? EXS_NO_ERROR : GetLastError();
    MyFree(commandLine);
    if (!isStarted) return NULL;
    CloseHandle(process.Thread);
    return process.Process;
}

/*---------------------------------------------------------------------------
  One entry of the section.
---------------------------------------------------------------------------*/
/* Wait for the thread or program, with the caller's windows going on. FALSE: the time is over. */
static BOOL WaitWithMessages(HANDLE worker, DWORD timeLimit)
{
    EXS_MESSAGE message;

    for (;;) {
        DWORD reason = MsgWaitForMultipleObjectsEx(1, &worker, timeLimit, EXS_QS_ALLINPUT,
                                                   EXS_MWMO_ALERTABLE_AND_INPUTAVAILABLE);
        if (reason == EXS_WAIT_OBJECT_0 + 1) {
            while (PeekMessageW(&message, NULL, 0, 0, EXS_PM_REMOVE)) {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        } else if (reason == EXS_WAIT_TIMEOUT) {
            return FALSE;
        } else if (reason != EXS_WAIT_IO_COMPLETION) {
            return TRUE;
        }
    }
}

/* Windows XP's way, when a callback wants to know how it went. */
static VOID RegisterForCallback(const EXS_MODULE_ENTRY *entry, DWORD *error, DWORD *failureCode)
{
    EXS_REGISTRATION *registration = NewRegistration(entry);
    PCWSTR extension = NULL, scan;
    HANDLE worker;
    BOOL isProgram;

    *failureCode = EXS_FAILED_ELSEWHERE;
    if (registration == NULL) {
        *error = EXS_ERROR_NOT_ENOUGH_MEMORY;
        return;
    }
    for (scan = registration->FilePath; *scan != 0; scan++) if (*scan == '.') extension = scan + 1;
    if (extension == NULL) {
        *error = EXS_ERROR_INVALID_DATA;
        LetGo(registration);
        return;
    }
    isProgram = lstrcmpiW(extension, L"exe") == 0;
    if (isProgram) {
        worker = StartRegisteringProgram(registration, error);
    } else {
        registration->Holders = 2;
        worker = (HANDLE)g_beginThread(NULL, 0, RegisterInOwnThread, registration, 0, NULL);
        if (worker == NULL) {
            *error = EXS_ERROR_NOT_ENOUGH_MEMORY;
            registration->Holders = 1;
        }
    }
    if (worker != NULL) {
        if (!WaitWithMessages(worker, entry->TimeLimit)) {
            *error = EXS_WAIT_TIMEOUT;
            *failureCode = EXS_FAILED_IN_TIME;
        } else if (isProgram) {                     /* what a program returns is not looked at */
            *error = EXS_NO_ERROR;
            *failureCode = EXS_FAILED_NOWHERE;
        } else {
            *error = registration->Error;
            *failureCode = registration->FailureCode;
        }
        CloseHandle(worker);
    }
    LetGo(registration);
}

/* The thread setupapi waits for: the entry's work is done, this is what comes of it. */
static UINT WINAPI AnswerSetupapi(PVOID error)
{
    return (UINT)(ULONG_PTR)error;
}

/* What setupapi calls to start the thread that registers a module. */
static ULONG_PTR __cdecl RegisterModule(PVOID security, UINT stackBytes, EXS_THREAD_ROUTINE windows2000Routine, PVOID argument,
                                        UINT flags, UINT *threadId)
{
    EXS_MODULE_ENTRY *entry = (EXS_MODULE_ENTRY *)argument;
    const EXS_REGISTRATION_CALLBACK *callback = g_callbackSlot == EXS_TLS_OUT_OF_INDEXES
        ? NULL : (const EXS_REGISTRATION_CALLBACK *)TlsGetValue(g_callbackSlot);
    DWORD endsWith = EXS_NO_ERROR, error = EXS_NO_ERROR, failureCode = EXS_FAILED_NOWHERE;
    UINT answer = EXS_FILEOP_DOIT;

    if (callback == NULL) {
        HANDLE worker = (HANDLE)g_beginThread(security, stackBytes, windows2000Routine, argument, flags, threadId);
        if (worker == NULL) return 0;
        WaitWithMessages(worker, entry->TimeLimit);
        CloseHandle(worker);
    } else {
        endsWith = Tell(callback, EXS_NOTICE_START_REGISTRATION, entry, error, failureCode, &answer);
        if (endsWith == EXS_NO_ERROR && answer == EXS_FILEOP_DOIT) {
            RegisterForCallback(entry, &error, &failureCode);
            endsWith = Tell(callback, EXS_NOTICE_END_REGISTRATION, entry, error, failureCode, &answer);
        }
    }
    entry->WaitLimit = EXS_INFINITE;
    SetEvent(entry->HasTaken);
    return g_beginThread(NULL, 0, AnswerSetupapi, (PVOID)(ULONG_PTR)endsWith, 0, threadId);
}

VOID ExSetupRegisterModulesAsWindowsXp(void)
{
    g_callbackSlot = TlsAlloc();
    ExCoreRedirectImport(GetModuleHandleW(L"setupapi.dll"), "MSVCRT.dll", "_beginthreadex", (PVOID)RegisterModule,
                         (PVOID *)&g_beginThread);
}

/*===========================================================================
  SetupDefaultQueueCallback, A and W -- setupapi's own callback, which a
  caller's callback passes on what it does not handle itself. Windows XP's
  (SetupDefaultQueueCallback 7797110E) also knows the two notices above: the
  module is to be registered, and the progress display moves on by one when it
  is. Windows 2000's answers 0 to what it does not know, which would end the
  installation. Everything else is Windows 2000's.
===========================================================================*/
typedef UINT (WINAPI *EXS_QUEUE_CALLBACK)(PVOID context, UINT notification, ULONG_PTR first, ULONG_PTR second);

static UINT AnswerAsWindowsXp(EXS_QUEUE_CALLBACK windows2000Callback, PVOID context, UINT notification, ULONG_PTR first,
                              ULONG_PTR second)
{
    if (windows2000Callback == NULL) return EXS_FILEOP_ABORT;
    if (notification == EXS_NOTICE_START_REGISTRATION) return EXS_FILEOP_DOIT;
    if (notification == EXS_NOTICE_END_REGISTRATION) {
        /* the end of a deletion moves the same display on, and is not looked at further */
        windows2000Callback(context, EXS_NOTICE_END_DELETE, 0, 0);
        return EXS_FILEOP_DOIT;
    }
    return windows2000Callback(context, notification, first, second);
}

UINT WINAPI ExSetupSetupDefaultQueueCallbackW(PVOID context, UINT notification, ULONG_PTR first, ULONG_PTR second)
{
    static FARPROC volatile cache;
    return AnswerAsWindowsXp((EXS_QUEUE_CALLBACK)ExSetupOriginalRoutine(&cache, EXSETUP_ORIGINAL_DEFAULT_CALLBACK_W,
                                                                       "SetupDefaultQueueCallbackW",
                                                                       (FARPROC)ExSetupSetupDefaultQueueCallbackW),
                             context, notification, first, second);
}

UINT WINAPI ExSetupSetupDefaultQueueCallbackA(PVOID context, UINT notification, ULONG_PTR first, ULONG_PTR second)
{
    static FARPROC volatile cache;
    return AnswerAsWindowsXp((EXS_QUEUE_CALLBACK)ExSetupOriginalRoutine(&cache, EXSETUP_ORIGINAL_DEFAULT_CALLBACK_A,
                                                                       "SetupDefaultQueueCallbackA",
                                                                       (FARPROC)ExSetupSetupDefaultQueueCallbackA),
                             context, notification, first, second);
}

/* The name without a letter, which is the wide one in both systems. */
UINT WINAPI ExSetupSetupDefaultQueueCallback(PVOID context, UINT notification, ULONG_PTR first, ULONG_PTR second)
{
    return ExSetupSetupDefaultQueueCallbackW(context, notification, first, second);
}
