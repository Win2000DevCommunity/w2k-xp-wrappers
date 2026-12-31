/*===========================================================================
  exsetup_computertype.c -- a co-installer of the device class Computer:
                            ExWrapper follows another type of computer.

  Who puts a second processor into a machine tells Windows 2000 so in Device
  Manager: Computer, "ACPI Uniprocessor PC", Update Driver, "ACPI Multiprocessor
  PC". Windows installs the new "driver" -- hal.inf: another HAL, another kernel,
  and Windows' multiprocessor builds of ntdll.dll, kernel32.dll and winsrv.dll --
  and asks for a restart. Those three DLLs are ones that ExWrapper has augmented,
  and after the restart they were Windows' plain ones: the functions of Windows
  XP that live in them were gone until ExWrapper was installed once more.

  Windows calls a class's co-installers for every step of an installation (MSDN,
  "Registering a Class Co-installer"; the order below was recorded on Windows
  2000 SP4 while Device Manager changed the type):
      DIF_INSTALLDEVICEFILES   afterwards all new files are in system32
      DIF_REGISTER_COINSTALLERS, DIF_INSTALLINTERFACES, ...
      DIF_INSTALLDEVICE        the new type is installed; a co-installer that
                               asks for it is called once more afterwards
  At that last call "ExWrapperSetup.exe /follow" is started, which augments the
  new files (modules/exsetupgui/exwrapsetup.c, Section 10r), and Device Manager
  goes on when it has ended. Whatever comes of it, the new type of computer stays
  installed: ExWrapper's service looks once more after the next start.

  Registered by ExWrapper's Setup under
      HKLM\SYSTEM\CurrentControlSet\Control\CoDeviceInstallers
          {4D36E966-E325-11CE-BFC1-08002BE10318} = "ExSetup.dll,ExSetupComputerTypeCoInstaller"
===========================================================================*/
#include "exsetup_private.h"

typedef struct _EXS_STARTUPINFOW {
    DWORD  cb;
    LPWSTR lpReserved, lpDesktop, lpTitle;
    DWORD  dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD   wShowWindow, cbReserved2;
    BYTE  *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} EXS_STARTUPINFOW;
typedef struct _EXS_PROCESS_INFORMATION { HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId; } EXS_PROCESS_INFORMATION;
typedef struct _EXS_MSG { HANDLE hwnd; UINT message; ULONG_PTR wParam; LONG_PTR lParam; DWORD time; LONG x, y; } EXS_MSG;

__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR application, LPWSTR commandLine, void *processSecurity,
                                                    void *threadSecurity, BOOL inheritHandles, DWORD flags, void *environment,
                                                    LPCWSTR directory, EXS_STARTUPINFOW *startup, EXS_PROCESS_INFORMATION *process);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) DWORD   WINAPI MsgWaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL waitForAll,
                                                               DWORD milliseconds, DWORD wakeMask);
__declspec(dllimport) BOOL    WINAPI PeekMessageW(EXS_MSG *message, HANDLE window, UINT first, UINT last, UINT remove);
__declspec(dllimport) LONG_PTR WINAPI DispatchMessageW(const EXS_MSG *message);

/* What Windows hands a co-installer (setupapi.h: COINSTALLER_CONTEXT_DATA). */
typedef struct _EXS_COINSTALLER_CONTEXT_DATA {
    BOOL  PostProcessing;                         /* the step has been done */
    DWORD InstallResult;                          /* and this came of it    */
    PVOID PrivateData;
} EXS_COINSTALLER_CONTEXT_DATA;

#define EXS_DIF_INSTALLDEVICE                   0x00000002u
#define EXS_ERROR_DI_POSTPROCESSING_REQUIRED    0xE0000226u     /* "call me again afterwards" */

#define EXS_KEY_QUERY_VALUE                     0x0001u
#define EXS_REG_SZ                              1u
#define EXS_REG_DWORD                           4u
#define EXS_CREATE_NO_WINDOW                    0x08000000u
#define EXS_WAIT_OBJECT_0                       0u
#define EXS_QS_PAINT                            0x0020u
#define EXS_QS_SENDMESSAGE                      0x0040u
#define EXS_WM_PAINT                            0x000Fu
#define EXS_PM_REMOVE                           1u

#define EXS_PATH_CHARACTERS                     520u
#define EXS_FOLLOW_LIMIT_MS                     300000u         /* it takes some seconds */
#define EXS_PAINTS_AT_ONCE                      64u

static BOOL ExsReadMachineValue(LPCWSTR keyName, LPCWSTR valueName, DWORD type, void *data, DWORD bytes)
{
    EXS_HKEY key;
    DWORD    foundType = 0;
    BOOL     isRead;
    if (RegOpenKeyExW(EXS_HKEY_LOCAL_MACHINE, keyName, 0, EXS_KEY_QUERY_VALUE, &key) != 0) return FALSE;
    isRead = RegQueryValueExW(key, valueName, NULL, &foundType, (BYTE *)data, &bytes) == 0 && foundType == type;
    RegCloseKey(key);
    return isRead;
}

/* Windows' own Setup is at work (a repair installation): files come and go
   until it has finished, and the service will look after it. */
static BOOL ExsWindowsSetupIsRunning(void)
{
    DWORD inProgress = 0;
    return ExsReadMachineValue(L"SYSTEM\\Setup", L"SystemSetupInProgress", EXS_REG_DWORD, &inProgress, sizeof(inProgress)) &&
           inProgress != 0;
}

/* Device Manager's window waits here. What is uncovered of it is painted
   meanwhile, and nothing else happens in it: no button can be pressed. */
static void ExsWaitWhilePainting(HANDLE process)
{
    DWORD   began = GetTickCount(), elapsed;
    EXS_MSG message;
    ULONG   paints;

    for (;;) {
        elapsed = GetTickCount() - began;
        if (elapsed >= EXS_FOLLOW_LIMIT_MS ||
            MsgWaitForMultipleObjects(1, &process, FALSE, EXS_FOLLOW_LIMIT_MS - elapsed,
                                      EXS_QS_PAINT | EXS_QS_SENDMESSAGE) != EXS_WAIT_OBJECT_0 + 1)
            return;
        /* (Looking for a message is also what lets sent ones through.) */
        for (paints = 0; paints < EXS_PAINTS_AT_ONCE &&
                         PeekMessageW(&message, NULL, EXS_WM_PAINT, EXS_WM_PAINT, EXS_PM_REMOVE); paints++)
            DispatchMessageW(&message);
    }
}

static WCHAR *ExsAppend(WCHAR *end, LPCWSTR text)
{
    while (*text != 0) *end++ = *text++;
    *end = 0;
    return end;
}

static void ExsFollowComputerType(void)
{
    static const WCHAR kSetup[] = L"\\ExWrapperSetup.exe";
    WCHAR *commandLine, *program, *end;
    EXS_STARTUPINFOW startup;
    EXS_PROCESS_INFORMATION process;
    ULONG i;

    if (ExsWindowsSetupIsRunning()) return;
    program = (WCHAR *)HeapAlloc(GetProcessHeap(), 8 /* HEAP_ZERO_MEMORY */, 3 * EXS_PATH_CHARACTERS * sizeof(WCHAR));
    if (program == NULL) return;
    commandLine = program + EXS_PATH_CHARACTERS;
    /* (The memory is zero, so the text ends even if the value does not say so.) */
    if (ExsReadMachineValue(L"SOFTWARE\\ExWrapper", L"InstallDir", EXS_REG_SZ, program,
                            (EXS_PATH_CHARACTERS - sizeof(kSetup) / sizeof(kSetup[0]) - 1) * sizeof(WCHAR)) && program[0] != 0) {
        for (end = program; *end != 0; end++) { }
        ExsAppend(end, kSetup);
        ExsAppend(ExsAppend(ExsAppend(commandLine, L"\""), program), L"\" /follow");
        for (i = 0; i < sizeof(startup); i++) ((BYTE *)&startup)[i] = 0;
        startup.cb = sizeof(startup);
        if (CreateProcessW(program, commandLine, NULL, NULL, FALSE, EXS_CREATE_NO_WINDOW, NULL, NULL, &startup, &process)) {
            CloseHandle(process.hThread);
            ExsWaitWhilePainting(process.hProcess);
            CloseHandle(process.hProcess);
        }
    }
    HeapFree(GetProcessHeap(), 0, program);
}

DWORD WINAPI ExSetupComputerTypeCoInstaller(DWORD installFunction, HANDLE deviceInfoSet, void *deviceInfoData,
                                            EXS_COINSTALLER_CONTEXT_DATA *context)
{
    (void)deviceInfoSet; (void)deviceInfoData;
    if (installFunction != EXS_DIF_INSTALLDEVICE || context == NULL) return EXS_NO_ERROR;
    if (!context->PostProcessing) return EXS_ERROR_DI_POSTPROCESSING_REQUIRED;
    if (context->InstallResult == EXS_NO_ERROR) ExsFollowComputerType();
    return context->InstallResult;                /* the installation's own result stands */
}
