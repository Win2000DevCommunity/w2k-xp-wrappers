/*===========================================================================
  exwerfault_recovery.c -- the crashed program's recovery callback, run in
                           the program the way Windows Vista's wer.dll runs
                           it, with Vista's progress window.

  WHERE IT COMES FROM
  -------------------
  Windows Vista SP2's wer.dll (6.0.6002.18005, read with Microsoft's
  symbols):
    CWatson::DefaultDocRecoveryHandler (71453666): GetApplicationRecoveryCallback
      on the crashed process; when a callback is registered, WerpDoRecovery
      with the ping interval it registered and the cancel event of the
      window that shows the recovery;
    WerpDoRecovery (7149BB37): a ping interval of 0 is 5 seconds, more than 5
      minutes is 5 minutes; WerpGetRecoveryRoutine reads the registration;
      DuplicateRecoveryHandles (7149BA3B) copies the program's "finished",
      "alive" and "cancel" events into this process; InitiateRecovery
      (7149B95E) starts a thread in the program at kernel32's
      WerpInitiateRemoteRecovery (WerpGetRecoveryEntryPointInProcess
      7149A9F5), which runs the callback there; then it waits, one ping
      interval at a time, for the program to end, "finished", "alive", the
      program's "cancel" or the window's cancel:
        the program ended, or "finished":   done (S_OK);
        "alive":                            the callback is still working:
                                            another interval;
        the window's cancel:                the program's "cancel" is set (its
                                            next ApplicationRecoveryInProgress
                                            reports it), and the callback has
                                            one more interval to finish:
                                            HRESULT_FROM_WIN32(ERROR_CANCELLED);
        an interval without a sign of life: HRESULT_FROM_WIN32(ERROR_TIMEOUT);
        anything else:                      S_OK.

  ON WINDOWS 2000
  ---------------
    * The thread starts at ExKernel's WerpInitiateRemoteRecovery (the name
      the augmented kernel32 forwards there; exkernel_apprecovery.c). Vista
      finds kernel32's routine at the same address in every process; ExKernel
      has an address of its own too, but this port reads where ExKernel is in
      the crashed program (psapi's module list of it) and starts the thread
      at the routine's offset from there, so it is right even in a program
      that had to load ExKernel elsewhere.
    * Vista waits for the events only. A callback that returns without
      calling ApplicationRecoveryFinished leaves Vista waiting out the ping
      interval; but once the callback has returned, its "in recovery" is
      clear and neither "alive" nor "finished" can be set anymore. So this
      port also waits for the recovery thread and is done when it ends.
    * The window: Vista's "<program> is attempting to recover your
      information..." (exlang.h, in the running Windows' language), the
      program's own name and icon, a progress bar that moves while the
      callback works (Windows 2000's progress bar has no "marquee" style:
      it is stepped by a timer), and a Cancel button named as every message
      box of this Windows names it (user32's MB_GetString). Without a
      desktop to show it on, the recovery runs without it.
===========================================================================*/
#include "exwerfault_private.h"
#include "exlang.h"
#include "resource.h"

/* What the remote thread starts at, by name, in ExKernel.dll. */
#define RECOVERY_ENTRY_NAME             "WerpInitiateRemoteRecovery"
static const WCHAR kExKernelModuleName[] = L"ExKernel.dll";

/* HRESULT_FROM_NT(STATUS_ENTRYPOINT_NOT_FOUND): InitiateRecovery's answer
   when the entry point cannot be found. */
#define HRESULT_ENTRY_POINT_NOT_FOUND   ((HRESULT)0xD0000139L)

/* The progress window. */
#define WM_RECOVERY_DONE                (WERFAULT_WM_APP + 1)
#define PROGRESS_TIMER_ID               1
#define PROGRESS_TIMER_PERIOD_MS        150
#define PROGRESS_RANGE                  100
#define PROGRESS_STEP                   4
#define MB_STRING_CANCEL                1        /* MB_GetString: IDCANCEL - 1 */
#define RECOVERY_TEXT_CHARACTERS        (WERFAULT_PATH_CHARACTERS + 128)

/* comctl32 / psapi / shell32, found when needed. */
typedef struct _RECOVERY_INIT_COMMON_CONTROLS {
    DWORD dwSize;
    DWORD dwICC;
} RECOVERY_INIT_COMMON_CONTROLS;
#define ICC_PROGRESS_CLASS              0x00000020UL
typedef BOOL  (WINAPI *PFN_InitCommonControlsEx)(const RECOVERY_INIT_COMMON_CONTROLS *controls);
typedef BOOL  (WINAPI *PFN_EnumProcessModules)(HANDLE process, HMODULE *modules, DWORD size, DWORD *needed);
typedef DWORD (WINAPI *PFN_GetModuleBaseNameW)(HANDLE process, HMODULE module, LPWSTR name, DWORD size);
typedef HICON (WINAPI *PFN_ExtractIconW)(HINSTANCE instance, LPCWSTR file, UINT index);

/* One recovery: what the worker thread and the window share. */
typedef struct _RECOVERY_SESSION {
    WERFAULT_CRASH *Crash;
    DWORD           PingInterval;        /* as registered                       */
    HANDLE          UserCancelEvent;     /* set by the window's Cancel button   */
    HWND            Window;              /* the progress window (NULL: none)    */
    HANDLE          Worker;              /* the thread running DoRecovery       */
    HRESULT         Result;
    int             ProgressPosition;
} RECOVERY_SESSION;

static HRESULT HresultFromWin32(DWORD error)
{
    return (LONG)error <= 0 ? (HRESULT)error : (HRESULT)((error & 0xFFFFUL) | 0x80070000UL);
}

/*---------------------------------------------------------------------------
  WerpGetRecoveryEntryPointInProcess, for a program whose ExKernel may be
  anywhere: ExKernel's base in the crashed program plus the routine's offset
  in this process's ExKernel.
---------------------------------------------------------------------------*/
static LPTHREAD_START_ROUTINE RecoveryEntryPointInProcess(HANDLE process)
{
    HMODULE ownExKernel = GetModuleHandleW(kExKernelModuleName);
    FARPROC ownEntry = ownExKernel != NULL ? GetProcAddress(ownExKernel, RECOVERY_ENTRY_NAME) : NULL;
    HMODULE psapi;
    PFN_EnumProcessModules enumProcessModules;
    PFN_GetModuleBaseNameW getModuleBaseName;
    HMODULE *modules;
    DWORD needed = 0, count, i;
    LPTHREAD_START_ROUTINE entry = NULL;

    if (ownEntry == NULL) return NULL;
    psapi = LoadLibraryW(L"psapi.dll");
    if (psapi == NULL) return NULL;
    enumProcessModules = (PFN_EnumProcessModules)GetProcAddress(psapi, "EnumProcessModules");
    getModuleBaseName = (PFN_GetModuleBaseNameW)GetProcAddress(psapi, "GetModuleBaseNameW");
    modules = (HMODULE *)HeapAlloc(GetProcessHeap(), 0, 1024 * sizeof(HMODULE));
    if (enumProcessModules != NULL && getModuleBaseName != NULL && modules != NULL &&
        enumProcessModules(process, modules, 1024 * sizeof(HMODULE), &needed)) {
        count = needed / sizeof(HMODULE);
        if (count > 1024) count = 1024;
        for (i = 0; i < count; i++) {
            WCHAR name[64];
            if (getModuleBaseName(process, modules[i], name, 64) != 0 &&
                WerFaultSameTextNoCase(name, kExKernelModuleName)) {
                entry = (LPTHREAD_START_ROUTINE)((ULONG_PTR)modules[i] +
                                                 ((ULONG_PTR)ownEntry - (ULONG_PTR)ownExKernel));
                break;
            }
        }
    }
    if (modules != NULL) HeapFree(GetProcessHeap(), 0, modules);
    FreeLibrary(psapi);
    return entry;
}

/* DuplicateRecoveryHandles: one of the program's events, in this process. */
static BOOL DuplicateProgramEvent(HANDLE process, ULONGLONG programHandle, HANDLE *ownHandle)
{
    return DuplicateHandle(process, (HANDLE)(ULONG_PTR)programHandle, GetCurrentProcess(), ownHandle,
                           0, FALSE, WERFAULT_DUPLICATE_SAME_ACCESS);
}

/*---------------------------------------------------------------------------
  WerpDoRecovery.
---------------------------------------------------------------------------*/
enum {
    WAIT_PROGRAM_ENDED = 0,              /* Vista's five, in Vista's order ...   */
    WAIT_FINISHED,
    WAIT_ALIVE,
    WAIT_PROGRAM_CANCEL,
    WAIT_USER_CANCEL,
    WAIT_RECOVERY_THREAD_ENDED,          /* ... and this port's sixth (see top)  */
    WAIT_HANDLE_COUNT
};

static HRESULT DoRecovery(HANDLE process, HANDLE userCancelEvent, DWORD pingInterval)
{
    EXWER_RECOVERY_INFO recovery;
    HANDLE waits[WAIT_HANDLE_COUNT] = { 0 };
    LPTHREAD_START_ROUTINE entry;
    DWORD threadId, waited;
    HRESULT result = EXWER_S_OK;
    int i;

    if (pingInterval == 0) pingInterval = EXWER_DEFAULT_PING_INTERVAL;
    else if (pingInterval > EXWER_MAX_PING_INTERVAL) pingInterval = EXWER_MAX_PING_INTERVAL;
    if (ExKernelWerpGetRecoveryRoutine(process, &recovery) != EXWER_S_OK) return EXWER_S_OK;

    waits[WAIT_PROGRAM_ENDED] = process;
    waits[WAIT_USER_CANCEL] = userCancelEvent;
    if (!DuplicateProgramEvent(process, recovery.FinishedEvent, &waits[WAIT_FINISHED]) ||
        !DuplicateProgramEvent(process, recovery.AliveEvent, &waits[WAIT_ALIVE]) ||
        !DuplicateProgramEvent(process, recovery.CancelEvent, &waits[WAIT_PROGRAM_CANCEL])) {
        result = HresultFromWin32(GetLastError());          /* "Failed to duplicate the handle" */
        goto cleanup;
    }

    /* InitiateRecovery: the thread in the program. */
    entry = RecoveryEntryPointInProcess(process);
    if (entry == NULL) { result = HRESULT_ENTRY_POINT_NOT_FOUND; goto cleanup; }
    waits[WAIT_RECOVERY_THREAD_ENDED] = CreateRemoteThread(process, NULL, 0, entry, NULL, 0, &threadId);
    if (waits[WAIT_RECOVERY_THREAD_ENDED] == NULL) { result = HresultFromWin32(GetLastError()); goto cleanup; }

    do {
        waited = WaitForMultipleObjects(WAIT_HANDLE_COUNT, waits, FALSE, pingInterval);
    } while (waited == WERFAULT_WAIT_OBJECT_0 + WAIT_ALIVE);
    if (waited == WERFAULT_WAIT_OBJECT_0 + WAIT_USER_CANCEL) {
        /* "Cancel requested by infrastructure": tell the callback, give it
           one more interval to end. */
        HANDLE endOrFinish[2];
        SetEvent(waits[WAIT_PROGRAM_CANCEL]);
        endOrFinish[0] = process;
        endOrFinish[1] = waits[WAIT_FINISHED];
        (void)WaitForMultipleObjects(2, endOrFinish, FALSE, pingInterval);
        result = EXWER_E_CANCELLED;
    } else if (waited == WERFAULT_WAIT_TIMEOUT) {
        result = EXWER_E_TIMEOUT;                           /* no sign of life for an interval */
    } else {
        result = EXWER_S_OK;                                /* ended, finished, or as Vista: any other wait value */
    }

cleanup:
    for (i = WAIT_FINISHED; i < WAIT_HANDLE_COUNT; i++)
        if (i != WAIT_USER_CANCEL && waits[i] != NULL) CloseHandle(waits[i]);
    return result;
}

/*---------------------------------------------------------------------------
  The progress window.
---------------------------------------------------------------------------*/
static DWORD WINAPI RecoveryWorker(PVOID parameter)
{
    RECOVERY_SESSION *session = (RECOVERY_SESSION *)parameter;
    session->Result = DoRecovery(session->Crash->Process, session->UserCancelEvent, session->PingInterval);
    if (session->Window != NULL) PostMessageW(session->Window, WM_RECOVERY_DONE, 0, 0);
    return 0;
}

/* The crashed program's own icon (its first), else Windows' application icon. */
static HICON ProgramIcon(const WCHAR *imagePath)
{
    HMODULE shell32 = imagePath[0] != 0 ? LoadLibraryW(L"shell32.dll") : NULL;
    PFN_ExtractIconW extractIcon = shell32 != NULL ? (PFN_ExtractIconW)GetProcAddress(shell32, "ExtractIconW") : NULL;
    HICON icon = extractIcon != NULL ? extractIcon(GetModuleHandleW(NULL), imagePath, 0) : NULL;
    /* ExtractIcon answers 1 for "not an icon file": no icon. */
    if ((ULONG_PTR)icon <= 1) icon = LoadIconW(NULL, (LPCWSTR)(ULONG_PTR)32512);   /* IDI_APPLICATION */
    return icon;                          /* shell32 stays loaded: the icon is its */
}

static void ShowRecoveryTexts(HWND dialog, const RECOVERY_SESSION *session)
{
    static WCHAR message[RECOVERY_TEXT_CHARACTERS];
    LPCWSTR cancelText = MB_GetString(MB_STRING_CANCEL);

    SetWindowTextW(dialog, session->Crash->DisplayName);
    /* "%s is attempting to recover your information..." */
    if (WerFaultTextLength(session->Crash->DisplayName) + WerFaultTextLength(ExLangGet(EX_STR_WER_RECOVERING)) <
        1000)                                                /* wsprintfW writes at most 1024 */
        wsprintfW(message, ExLangGet(EX_STR_WER_RECOVERING), session->Crash->DisplayName);
    else
        WerFaultCopyText(message, RECOVERY_TEXT_CHARACTERS, session->Crash->DisplayName);
    SetDlgItemTextW(dialog, IDC_RECOVERY_TEXT, message);
    SetDlgItemTextW(dialog, IDCANCEL, cancelText != NULL && cancelText[0] != 0 ? cancelText : ExLangGet(EX_STR_CANCEL));
}

static INT_PTR CALLBACK RecoveryDialogProcedure(HWND dialog, UINT message, WPARAM wParam, LPARAM lParam)
{
    static RECOVERY_SESSION *session;
    DWORD threadId;

    switch (message) {
    case WERFAULT_WM_INITDIALOG: {
        HICON icon;
        session = (RECOVERY_SESSION *)lParam;
        session->Window = dialog;
        ShowRecoveryTexts(dialog, session);
        icon = ProgramIcon(session->Crash->ImagePath);
        if (icon != NULL) {
            SendMessageW(GetDlgItem(dialog, IDC_RECOVERY_ICON), WERFAULT_STM_SETICON, (WPARAM)icon, 0);
            SendMessageW(dialog, WERFAULT_WM_SETICON, WERFAULT_ICON_BIG, (LPARAM)icon);
        }
        SendMessageW(GetDlgItem(dialog, IDC_RECOVERY_PROGRESS), WERFAULT_PBM_SETRANGE32, 0, PROGRESS_RANGE);
        SetTimer(dialog, PROGRESS_TIMER_ID, PROGRESS_TIMER_PERIOD_MS, NULL);
        SetForegroundWindow(dialog);
        /* The recovery starts once the window can be told it is over. */
        session->Worker = CreateThread(NULL, 0, RecoveryWorker, session, 0, &threadId);
        if (session->Worker == NULL) {
            session->Result = HresultFromWin32(GetLastError());
            PostMessageW(dialog, WM_RECOVERY_DONE, 0, 0);
        }
        return TRUE;
    }
    case WERFAULT_WM_TIMER:
        session->ProgressPosition = (session->ProgressPosition + PROGRESS_STEP) % (PROGRESS_RANGE + PROGRESS_STEP);
        SendMessageW(GetDlgItem(dialog, IDC_RECOVERY_PROGRESS), WERFAULT_PBM_SETPOS,
                     (WPARAM)session->ProgressPosition, 0);
        return TRUE;
    case WERFAULT_WM_COMMAND:
        if ((wParam & 0xFFFF) == IDCANCEL) {
            /* Cancel (or Esc, or the close box): ask the callback to stop. */
            SetEvent(session->UserCancelEvent);
            EnableWindow(GetDlgItem(dialog, IDCANCEL), FALSE);
        }
        return TRUE;
    case WM_RECOVERY_DONE:
        KillTimer(dialog, PROGRESS_TIMER_ID);
        EndDialog(dialog, 0);
        return TRUE;
    }
    (void)lParam;
    return FALSE;
}

/*---------------------------------------------------------------------------
  CWatson::DefaultDocRecoveryHandler.
---------------------------------------------------------------------------*/
HRESULT WerFaultRunRecovery(WERFAULT_CRASH *crash)
{
    static RECOVERY_SESSION session;
    PVOID callback = NULL;
    DWORD pingInterval = 0;
    HMODULE comctl32;
    PFN_InitCommonControlsEx initCommonControls;

    if (crash->Process == NULL) return EXWER_E_INVALIDARG;
    if (WerFaultGetApplicationRecoveryCallback(crash->Process, &callback, NULL, &pingInterval, NULL) != EXWER_S_OK ||
        callback == NULL)
        return EXWER_S_OK;                                  /* the program registered no callback */

    session.Crash = crash;
    session.PingInterval = pingInterval;
    session.Window = NULL;
    session.Worker = NULL;
    session.Result = EXWER_S_OK;
    session.ProgressPosition = 0;
    session.UserCancelEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (session.UserCancelEvent == NULL) return HresultFromWin32(GetLastError());

    /* The progress bar's window class. */
    comctl32 = LoadLibraryW(L"comctl32.dll");
    initCommonControls = comctl32 != NULL
        ? (PFN_InitCommonControlsEx)GetProcAddress(comctl32, "InitCommonControlsEx") : NULL;
    if (initCommonControls != NULL) {
        RECOVERY_INIT_COMMON_CONTROLS controls = { sizeof(RECOVERY_INIT_COMMON_CONTROLS), ICC_PROGRESS_CLASS };
        initCommonControls(&controls);
    }

    if (DialogBoxParamW(GetModuleHandleW(NULL), (LPCWSTR)(ULONG_PTR)IDD_RECOVERY, NULL,
                        RecoveryDialogProcedure, (LPARAM)&session) == -1 && session.Worker == NULL) {
        /* No window (no desktop to show it on): the recovery without it. */
        session.Result = DoRecovery(crash->Process, session.UserCancelEvent, pingInterval);
    }
    if (session.Worker != NULL) {
        WaitForSingleObject(session.Worker, WERFAULT_INFINITE);
        CloseHandle(session.Worker);
    }
    CloseHandle(session.UserCancelEvent);
    return session.Result;
}
