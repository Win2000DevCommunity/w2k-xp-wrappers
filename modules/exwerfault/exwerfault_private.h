/*===========================================================================
  exwerfault_private.h -- what the parts of ExWerFault.exe share: the
  freestanding Win32 declarations they use (no <windows.h> in this build),
  the crash being handled, and each part's entry points.

  The parts:
    exwerfault.c           start: the AeDebug arguments, the crashed program,
                           the configuration Windows 2000 had before ExWrapper,
                           and the order of the work
    exwerfault_recovery.c  the program's recovery callback run in the program
                           (Windows Vista wer.dll's WerpDoRecovery), with its
                           progress window
    exwerfault_handover.c  the crash handed to what Windows 2000 was set to do
                           with it: the previous AeDebug debugger, or Windows
                           2000's own "Application Error" message
    exwerfault_restart.c   the program started again with its registered
                           command line (Vista wer.dll's WerpRestartApplication)
===========================================================================*/
#ifndef EXWERFAULT_PRIVATE_H
#define EXWERFAULT_PRIVATE_H

#include "excore.h"
#include "exwer.h"

/*---------------------------------------------------------------------------
  Win32 types this freestanding build declares itself.
---------------------------------------------------------------------------*/
typedef LONG         HRESULT;
typedef ULONG_PTR    UINT_PTR;
typedef ULONG_PTR    WPARAM;
typedef LONG_PTR     INT_PTR;
typedef LONG_PTR     LRESULT;
typedef HANDLE       HWND;
typedef HANDLE       HKEY;
typedef HANDLE       HICON;

#ifndef WINAPIV
#define WINAPIV      __cdecl                 /* the variadic Win32 convention */
#endif

typedef INT_PTR (CALLBACK *DLGPROC)(HWND, UINT, WPARAM, LPARAM);
typedef DWORD   (WINAPI *LPTHREAD_START_ROUTINE)(PVOID);

typedef struct _WERFAULT_SECURITY_ATTRIBUTES {
    DWORD  nLength;
    PVOID  lpSecurityDescriptor;
    BOOL   bInheritHandle;
} WERFAULT_SECURITY_ATTRIBUTES;

typedef struct _WERFAULT_STARTUPINFOW {
    DWORD  cb;
    LPWSTR lpReserved, lpDesktop, lpTitle;
    DWORD  dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars;
    DWORD  dwFillAttribute, dwFlags;
    WORD   wShowWindow, cbReserved2;
    BYTE  *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} WERFAULT_STARTUPINFOW;

typedef struct _WERFAULT_PROCESS_INFORMATION {
    HANDLE hProcess, hThread;
    DWORD  dwProcessId, dwThreadId;
} WERFAULT_PROCESS_INFORMATION;

/* What a debugger receives (winnt.h / winbase.h, x86 layouts). */
#define WERFAULT_EXCEPTION_MAXIMUM_PARAMETERS 15
typedef struct _WERFAULT_EXCEPTION_RECORD {
    DWORD     ExceptionCode;
    DWORD     ExceptionFlags;
    struct _WERFAULT_EXCEPTION_RECORD *ExceptionRecord;
    PVOID     ExceptionAddress;
    DWORD     NumberParameters;
    ULONG_PTR ExceptionInformation[WERFAULT_EXCEPTION_MAXIMUM_PARAMETERS];
} WERFAULT_EXCEPTION_RECORD;

typedef struct _WERFAULT_EXCEPTION_DEBUG_INFO {
    WERFAULT_EXCEPTION_RECORD ExceptionRecord;
    DWORD                     dwFirstChance;
} WERFAULT_EXCEPTION_DEBUG_INFO;

typedef struct _WERFAULT_CREATE_PROCESS_DEBUG_INFO {
    HANDLE hFile, hProcess, hThread;
    PVOID  lpBaseOfImage;
    DWORD  dwDebugInfoFileOffset, nDebugInfoSize;
    PVOID  lpThreadLocalBase, lpStartAddress, lpImageName;
    WORD   fUnicode;
} WERFAULT_CREATE_PROCESS_DEBUG_INFO;

typedef struct _WERFAULT_LOAD_DLL_DEBUG_INFO {
    HANDLE hFile;
    PVOID  lpBaseOfDll;
    DWORD  dwDebugInfoFileOffset, nDebugInfoSize;
    PVOID  lpImageName;
    WORD   fUnicode;
} WERFAULT_LOAD_DLL_DEBUG_INFO;

typedef struct _WERFAULT_DEBUG_EVENT {
    DWORD dwDebugEventCode;
    DWORD dwProcessId;
    DWORD dwThreadId;
    union {
        WERFAULT_EXCEPTION_DEBUG_INFO      Exception;
        WERFAULT_CREATE_PROCESS_DEBUG_INFO CreateProcessInfo;
        WERFAULT_LOAD_DLL_DEBUG_INFO       LoadDll;
        BYTE                               Raw[84];
    } u;
} WERFAULT_DEBUG_EVENT;

/*---------------------------------------------------------------------------
  Win32 constants (documented values).
---------------------------------------------------------------------------*/
#define WERFAULT_INFINITE                   0xFFFFFFFFUL
#define WERFAULT_WAIT_OBJECT_0              0UL
#define WERFAULT_WAIT_TIMEOUT               0x102UL
#define WERFAULT_PROCESS_ALL_ACCESS         0x001F0FFFUL      /* Windows 2000's value */
#define WERFAULT_DUPLICATE_SAME_ACCESS      0x00000002UL
#define WERFAULT_SEM_FAILCRITICALERRORS     0x0001U
#define WERFAULT_SEM_NOGPFAULTERRORBOX      0x0002U
#define WERFAULT_CREATE_UNICODE_ENVIRONMENT 0x00000400UL
#define WERFAULT_CREATE_DEFAULT_ERROR_MODE  0x04000000UL
#define WERFAULT_ERROR_INSUFFICIENT_BUFFER  122UL
#define WERFAULT_TOKEN_ASSIGN_PRIMARY       0x0001UL
#define WERFAULT_TOKEN_DUPLICATE            0x0002UL
#define WERFAULT_TOKEN_QUERY                0x0008UL
#define WERFAULT_DACL_SECURITY_INFORMATION  0x00000004UL
#define WERFAULT_HKEY_CURRENT_USER          ((HKEY)(ULONG_PTR)0x80000001UL)
#define WERFAULT_HKEY_LOCAL_MACHINE         ((HKEY)(ULONG_PTR)0x80000002UL)
#define WERFAULT_KEY_READ                   0x00020019UL
#define WERFAULT_REG_SZ                     1UL
#define WERFAULT_REG_EXPAND_SZ              2UL
#define WERFAULT_REG_DWORD                  4UL

#define WERFAULT_EXCEPTION_DEBUG_EVENT      1UL
#define WERFAULT_CREATE_PROCESS_DEBUG_EVENT 3UL
#define WERFAULT_EXIT_PROCESS_DEBUG_EVENT   5UL
#define WERFAULT_LOAD_DLL_DEBUG_EVENT       6UL
#define WERFAULT_DBG_CONTINUE               0x00010002UL
#define WERFAULT_DBG_EXCEPTION_NOT_HANDLED  0x80010001UL

#define WERFAULT_LOAD_LIBRARY_AS_DATAFILE      0x00000002UL

#define WERFAULT_WM_INITDIALOG              0x0110U
#define WERFAULT_WM_COMMAND                 0x0111U
#define WERFAULT_WM_TIMER                   0x0113U
#define WERFAULT_WM_CLOSE                   0x0010U
#define WERFAULT_WM_SETICON                 0x0080U
#define WERFAULT_WM_APP                     0x8000U
#define WERFAULT_IDCANCEL                   2
#define WERFAULT_ICON_BIG                   1
#define WERFAULT_STM_SETICON                0x0170U
#define WERFAULT_PBM_SETRANGE32             0x0406U
#define WERFAULT_PBM_SETPOS                 0x0402U
#define WERFAULT_MB_OK                      0x00000000UL
#define WERFAULT_MB_ICONHAND                0x00000010UL
#define WERFAULT_MB_SETFOREGROUND           0x00010000UL
#define WERFAULT_MB_TOPMOST                 0x00040000UL

/*---------------------------------------------------------------------------
  Windows 2000 functions (kernel32, user32, advapi32, version), and the
  kernel32 ones ExWrapper adds (GetApplicationRecoveryCallback,
  GetApplicationRestartSettings: ExKernel, through the augmented kernel32).
---------------------------------------------------------------------------*/
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT exitCode);
__declspec(dllimport) UINT    WINAPI SetErrorMode(UINT mode);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD access, BOOL inherit, DWORD processId);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE process, UINT exitCode);
__declspec(dllimport) BOOL    WINAPI GetProcessTimes(HANDLE process, FILETIME *creation, FILETIME *exit,
                                                     FILETIME *kernel, FILETIME *user);
__declspec(dllimport) VOID    WINAPI GetSystemTimeAsFileTime(FILETIME *now);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) BOOL    WINAPI DuplicateHandle(HANDLE sourceProcess, HANDLE source, HANDLE targetProcess,
                                                     HANDLE *target, DWORD access, BOOL inherit, DWORD options);
__declspec(dllimport) HANDLE  WINAPI CreateRemoteThread(HANDLE process, WERFAULT_SECURITY_ATTRIBUTES *attributes,
                                                        SIZE_T stackSize, LPTHREAD_START_ROUTINE start,
                                                        PVOID parameter, DWORD flags, DWORD *threadId);
__declspec(dllimport) HANDLE  WINAPI CreateThread(WERFAULT_SECURITY_ATTRIBUTES *attributes, SIZE_T stackSize,
                                                  LPTHREAD_START_ROUTINE start, PVOID parameter, DWORD flags,
                                                  DWORD *threadId);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(WERFAULT_SECURITY_ATTRIBUTES *attributes, BOOL manualReset,
                                                  BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL waitAll,
                                                            DWORD milliseconds);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR application, LPWSTR commandLine,
                                                    WERFAULT_SECURITY_ATTRIBUTES *processAttributes,
                                                    WERFAULT_SECURITY_ATTRIBUTES *threadAttributes,
                                                    BOOL inheritHandles, DWORD flags, PVOID environment,
                                                    LPCWSTR currentDirectory, WERFAULT_STARTUPINFOW *startup,
                                                    WERFAULT_PROCESS_INFORMATION *information);
__declspec(dllimport) BOOL    WINAPI DebugActiveProcess(DWORD processId);
__declspec(dllimport) BOOL    WINAPI WaitForDebugEvent(WERFAULT_DEBUG_EVENT *event, DWORD milliseconds);
__declspec(dllimport) BOOL    WINAPI ContinueDebugEvent(DWORD processId, DWORD threadId, DWORD continueStatus);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryExW(LPCWSTR name, HANDLE file, DWORD flags);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) PVOID   WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(PVOID heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(PVOID heap, DWORD flags, PVOID memory);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
/* Windows Vista's GetApplicationRecoveryCallback and
   GetApplicationRestartSettings -- ExKernel's, behind the augmented kernel32 --
   reached through WerFaultGetApplicationRecoveryCallback /
   WerFaultGetApplicationRestartSettings (exwerfault.c), which look them up when
   first needed: imported, they would keep ExWerFault from starting at all
   against a kernel32 without them (Windows 2000's own, or between an upgrade of
   ExWrapper and the restart that augments kernel32 again). */
HRESULT WerFaultGetApplicationRecoveryCallback(HANDLE process, PVOID *callback, PVOID *parameter,
                                               DWORD *pingInterval, DWORD *flags);
HRESULT WerFaultGetApplicationRestartSettings(HANDLE process, PWSTR commandLine, DWORD *size, DWORD *flags);

__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *result);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, DWORD *reserved, DWORD *type,
                                                      BYTE *data, DWORD *size);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE process, DWORD access, HANDLE *token);
__declspec(dllimport) BOOL    WINAPI GetKernelObjectSecurity(HANDLE object, DWORD requested, PVOID descriptor,
                                                             DWORD length, DWORD *needed);

__declspec(dllimport) INT_PTR WINAPI DialogBoxParamW(HINSTANCE instance, LPCWSTR templateName, HWND parent,
                                                     DLGPROC procedure, LPARAM parameter);
__declspec(dllimport) BOOL    WINAPI EndDialog(HWND dialog, INT_PTR result);
__declspec(dllimport) BOOL    WINAPI SetDlgItemTextW(HWND dialog, int id, LPCWSTR text);
__declspec(dllimport) HWND    WINAPI GetDlgItem(HWND dialog, int id);
__declspec(dllimport) BOOL    WINAPI SetWindowTextW(HWND window, LPCWSTR text);
__declspec(dllimport) LRESULT WINAPI SendMessageW(HWND window, UINT message, WPARAM wParam, LPARAM lParam);
__declspec(dllimport) BOOL    WINAPI PostMessageW(HWND window, UINT message, WPARAM wParam, LPARAM lParam);
__declspec(dllimport) UINT_PTR WINAPI SetTimer(HWND window, UINT_PTR id, UINT elapse, PVOID timerProcedure);
__declspec(dllimport) BOOL    WINAPI KillTimer(HWND window, UINT_PTR id);
__declspec(dllimport) BOOL    WINAPI SetForegroundWindow(HWND window);
__declspec(dllimport) BOOL    WINAPI EnableWindow(HWND window, BOOL enable);
__declspec(dllimport) int     WINAPI MessageBoxW(HWND parent, LPCWSTR text, LPCWSTR caption, UINT type);
__declspec(dllimport) HICON   WINAPI LoadIconW(HINSTANCE instance, LPCWSTR name);
__declspec(dllimport) int     WINAPIV wsprintfW(LPWSTR buffer, LPCWSTR format, ...);
/* Windows 2000's user32 exports the localized text of the message-box
   buttons (MB_GetString, 77E62A3B in 5.0.2195.7006): index 1 is "Cancel". */
__declspec(dllimport) LPCWSTR WINAPI MB_GetString(UINT button);

__declspec(dllimport) DWORD   WINAPI GetFileVersionInfoSizeW(LPCWSTR file, DWORD *handle);
__declspec(dllimport) BOOL    WINAPI GetFileVersionInfoW(LPCWSTR file, DWORD handle, DWORD size, PVOID data);
__declspec(dllimport) BOOL    WINAPI VerQueryValueW(const void *block, LPCWSTR subBlock, PVOID *buffer, UINT *length);

/* ExKernel's interface to this program (include/exwer.h). */
__declspec(dllimport) HRESULT WINAPI ExKernelWerpGetRecoveryRoutine(HANDLE process, EXWER_RECOVERY_INFO *recovery);

/*---------------------------------------------------------------------------
  The crash being handled.
---------------------------------------------------------------------------*/
#define WERFAULT_PATH_CHARACTERS            520
#define WERFAULT_AEDEBUG_COMMAND_CHARACTERS 520

typedef struct _WERFAULT_CRASH {
    DWORD    ProcessId;                  /* -p: the crashed program                         */
    HANDLE   ReleaseEvent;               /* -e: the event the crashed thread waits on in
                                            Windows 2000's UnhandledExceptionFilter (an
                                            inherited handle, valid here as it is there)    */
    HANDLE   Process;                    /* the crashed program, all access (NULL if it
                                            could not be opened)                             */
    BOOL     ReleaseEventSignalled;      /* this program (or the debugger it started)
                                            let the crashed thread go on                     */
    WCHAR    ImagePath[WERFAULT_PATH_CHARACTERS];      /* the program's file              */
    WCHAR    ImageName[WERFAULT_PATH_CHARACTERS];      /* its file name, "notepad.exe"    */
    WCHAR    DisplayName[WERFAULT_PATH_CHARACTERS];    /* its FileDescription, else name  */
    FILETIME HandlerStartTime;           /* when this program started: Vista's measure of
                                            how long the crashed program had run             */
    BOOL     RestartRegistered;          /* RegisterApplicationRestart was called            */
    DWORD    RestartFlags;
    WCHAR    RestartArguments[EXWER_RESTART_COMMAND_LINE_CHARACTERS];
    HANDLE   RestartToken;               /* the program's token, taken while it ran          */
    PVOID    RestartSecurityDescriptor;  /* the program's DACL, for the new process          */
} WERFAULT_CRASH;

/* How Windows 2000 was set to handle a crash before ExWrapper (the AeDebug
   values the installer kept, HKLM\SOFTWARE\ExWrapper\AeDebug), and how it is
   set now. */
typedef struct _WERFAULT_AEDEBUG {
    BOOL  AutoNow;                       /* AeDebug\Auto is "1": Windows 2000 started this
                                            handler without asking the user                  */
    BOOL  PreviousDebuggerPresent;       /* a debugger was configured before ExWrapper       */
    BOOL  PreviousAuto;                  /* ... and started without asking                   */
    WCHAR PreviousDebugger[WERFAULT_AEDEBUG_COMMAND_CHARACTERS];   /* its command, as
                                            Windows 2000 formats it: "... -p %ld -e %ld"     */
} WERFAULT_AEDEBUG;

/*---------------------------------------------------------------------------
  The parts.
---------------------------------------------------------------------------*/
/* exwerfault_recovery.c: run the program's recovery callback when it
   registered one, with the progress window; the HRESULT of Vista's
   WerpDoRecovery (S_OK also when nothing was registered). */
HRESULT WerFaultRunRecovery(WERFAULT_CRASH *crash);

/* exwerfault_handover.c: hand the crash over as Windows 2000 was set to
   handle it. Returns TRUE when the program ends without a debugger session
   (so a restart is in order once it has ended). */
BOOL    WerFaultHandOver(WERFAULT_CRASH *crash, const WERFAULT_AEDEBUG *configuration);
/* Let the crashed thread go on (once). */
void    WerFaultReleaseCrashedThread(WERFAULT_CRASH *crash);

/* exwerfault_restart.c: whether the program is to be started again (its
   registration, its flags, how long it ran); what the new process needs
   from the program while it still runs; the restart, once it has ended. */
BOOL    WerFaultRestartWanted(const WERFAULT_CRASH *crash);
void    WerFaultPrepareRestart(WERFAULT_CRASH *crash);
HRESULT WerFaultRestartApplication(WERFAULT_CRASH *crash);

/* exwerfault.c: small helpers the parts share. */
DWORD   WerFaultTextLength(const WCHAR *text);
void    WerFaultCopyText(WCHAR *destination, DWORD capacity, const WCHAR *source);
void    WerFaultAppendText(WCHAR *destination, DWORD capacity, const WCHAR *source);
BOOL    WerFaultSameTextNoCase(const WCHAR *first, const WCHAR *second);
BOOL    WerFaultReadRegistryText(HKEY root, LPCWSTR subKey, LPCWSTR name, WCHAR *value, DWORD capacity);

#endif /* EXWERFAULT_PRIVATE_H */
