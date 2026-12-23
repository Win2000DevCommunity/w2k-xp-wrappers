/*===========================================================================
  exwerfault_restart.c -- the crashed program started again with the command
                          line it registered, as Windows Vista's wer.dll
                          starts it.

  WHERE IT COMES FROM
  -------------------
  Windows Vista SP2's wer.dll (6.0.6002.18005, read with Microsoft's
  symbols):
    UtilOkToRestartForFlagsAndType (7149D007): after a crash, not when the
      program registered RESTART_NO_CRASH (after a hang, not with
      RESTART_NO_HANG);
    UtilCheckProcessExecutionTimeForRestart (7149DC46): unless the
      registered flags carry 0x80000000, the program must have run for
      longer than RestartRunTime seconds -- HKLM, else HKCU, "Software\
      Microsoft\Windows\Windows Error Reporting", 60 by default -- counted
      from its start to the crash handler's start (or to now, for a program
      that started after the handler);
    WerpRestartApplication (7143CDE3): the program's own security (its DACL)
      for the new process; the command line read again while the program
      still runs, and the program ended (TerminateProcess, 0xFF); its token;
      "\"%s\" %s" (the program's file, the registered arguments); the
      program's folder as the current directory; the user's environment
      block (CreateEnvironmentBlock); CreateProcessAsUserW with
      CREATE_UNICODE_ENVIRONMENT, while impersonating the user, under
      SEM_FAILCRITICALERRORS.

  ON WINDOWS 2000
  ---------------
    * Windows 2000's UnhandledExceptionFilter starts this handler with the
      crashed program's own token, so CreateProcessW gives the new process
      the token Vista's CreateProcessAsUserW gives it -- Vista's WerFault may
      run as another account, and CreateProcessAsUserW would need a
      privilege the user does not hold. The token is still taken from the
      program while it runs (WerFaultPrepareRestart), for the environment
      block, as Vista takes it before ending the program; so is its DACL.
    * The program is normally over by then (Dr. Watson or the "Application
      Error" message ended it); a program still running is read and ended
      as Vista does.
    * The new process gets the default error mode (CREATE_DEFAULT_ERROR_MODE):
      this handler runs with SEM_NOGPFAULTERRORBOX so that its own crash
      starts no handler, and the restarted program must not inherit that.
===========================================================================*/
#include "exwerfault_private.h"

static const WCHAR kErrorReportingKey[] = L"Software\\Microsoft\\Windows\\Windows Error Reporting";
#define RESTART_RUN_TIME_DEFAULT_SECONDS    60UL
#define FILETIME_UNITS_PER_SECOND           10000000ULL
#define RESTART_EXIT_CODE                   0xFFUL      /* Vista ends a still-running program with it */
#define RESTART_EXIT_WAIT_MS                3000UL      /* and waits that long for it to end          */
#define RESTART_COMMAND_CHARACTERS          (WERFAULT_PATH_CHARACTERS + EXWER_RESTART_COMMAND_LINE_CHARACTERS + 8)

/* userenv (Windows 2000 has it in system32), found when needed. */
typedef BOOL (WINAPI *PFN_CreateEnvironmentBlock)(PVOID *environment, HANDLE token, BOOL inherit);
typedef BOOL (WINAPI *PFN_DestroyEnvironmentBlock)(PVOID environment);

static ULONGLONG FileTimeValue(const FILETIME *time)
{
    return ((ULONGLONG)time->dwHighDateTime << 32) | time->dwLowDateTime;
}

/* UtilRegGetDWORD: a REG_DWORD value, or the default; *found tells. */
static DWORD ReadRegistryDword(HKEY root, LPCWSTR subKey, LPCWSTR name, DWORD defaultValue, BOOL *found)
{
    HKEY key;
    DWORD type = 0, value = 0, size = sizeof(value);
    BOOL present = FALSE;
    if (RegOpenKeyExW(root, subKey, 0, WERFAULT_KEY_READ, &key) == 0) {
        present = RegQueryValueExW(key, name, NULL, &type, (BYTE *)&value, &size) == 0 &&
                  type == WERFAULT_REG_DWORD && size == sizeof(value);
        RegCloseKey(key);
    }
    if (found != NULL) *found = present;
    return present ? value : defaultValue;
}

/* UtilCheckProcessExecutionTimeForRestart. */
static BOOL RanLongEnough(const WERFAULT_CRASH *crash)
{
    FILETIME created, exited, kernel, user, now;
    ULONGLONG programStart, handlerStart, ranFor;
    DWORD limitSeconds;
    BOOL found = FALSE;

    if ((crash->RestartFlags & EXWER_RESTART_ALWAYS_PRIVATE) != 0) return TRUE;
    if (!GetProcessTimes(crash->Process, &created, &exited, &kernel, &user)) return FALSE;
    programStart = FileTimeValue(&created);
    handlerStart = FileTimeValue(&crash->HandlerStartTime);
    if (programStart < handlerStart) {
        ranFor = handlerStart - programStart;
    } else {
        GetSystemTimeAsFileTime(&now);
        ranFor = FileTimeValue(&now) - programStart;
    }
    limitSeconds = ReadRegistryDword(WERFAULT_HKEY_LOCAL_MACHINE, kErrorReportingKey, L"RestartRunTime",
                                     RESTART_RUN_TIME_DEFAULT_SECONDS, &found);
    if (!found)
        limitSeconds = ReadRegistryDword(WERFAULT_HKEY_CURRENT_USER, kErrorReportingKey, L"RestartRunTime",
                                         RESTART_RUN_TIME_DEFAULT_SECONDS, NULL);
    /* Vista: whole seconds (ranFor / 10^7) greater than the limit -- the
       same as ranFor reaching (limit + 1) seconds, which needs no 64-bit
       division (this build has no C runtime to supply one). */
    return ranFor >= (ULONGLONG)limitSeconds * (ULONG)FILETIME_UNITS_PER_SECOND + FILETIME_UNITS_PER_SECOND;
}

BOOL WerFaultRestartWanted(const WERFAULT_CRASH *crash)
{
    if (crash->Process == NULL || !crash->RestartRegistered) return FALSE;
    /* UtilOkToRestartForFlagsAndType, for a crash. */
    if ((crash->RestartFlags & EXWER_RESTART_NO_CRASH) != 0) return FALSE;
    return RanLongEnough(crash);
}

void WerFaultPrepareRestart(WERFAULT_CRASH *crash)
{
    DWORD needed = 0;

    if (crash->RestartToken == NULL &&
        !OpenProcessToken(crash->Process,
                          WERFAULT_TOKEN_ASSIGN_PRIMARY | WERFAULT_TOKEN_DUPLICATE | WERFAULT_TOKEN_QUERY,
                          &crash->RestartToken))
        crash->RestartToken = NULL;

    /* The program's DACL, given to the new process as Vista gives it. */
    if (crash->RestartSecurityDescriptor == NULL &&
        !GetKernelObjectSecurity(crash->Process, WERFAULT_DACL_SECURITY_INFORMATION, NULL, 0, &needed) &&
        GetLastError() == WERFAULT_ERROR_INSUFFICIENT_BUFFER && needed != 0) {
        PVOID descriptor = HeapAlloc(GetProcessHeap(), 0, needed);
        if (descriptor != NULL &&
            GetKernelObjectSecurity(crash->Process, WERFAULT_DACL_SECURITY_INFORMATION, descriptor, needed, &needed))
            crash->RestartSecurityDescriptor = descriptor;
        else if (descriptor != NULL)
            HeapFree(GetProcessHeap(), 0, descriptor);
    }
}

/* "\"<file>\" <arguments>" -- Vista's L"\"%s\" %s" (a space even when there
   are no arguments). */
static void BuildRestartCommand(const WERFAULT_CRASH *crash, WCHAR *command)
{
    command[0] = 0;
    WerFaultAppendText(command, RESTART_COMMAND_CHARACTERS, L"\"");
    WerFaultAppendText(command, RESTART_COMMAND_CHARACTERS, crash->ImagePath);
    WerFaultAppendText(command, RESTART_COMMAND_CHARACTERS, L"\" ");
    WerFaultAppendText(command, RESTART_COMMAND_CHARACTERS, crash->RestartArguments);
}

/* The program's folder (its file with the last component taken off). */
static void ProgramFolder(const WCHAR *imagePath, WCHAR *folder)
{
    DWORD i, cut = 0;
    WerFaultCopyText(folder, WERFAULT_PATH_CHARACTERS, imagePath);
    for (i = 0; folder[i] != 0; i++)
        if (folder[i] == L'\\' || folder[i] == L'/') cut = i;
    /* Keep the separator of a drive root ("C:\"). */
    if (cut == 2 && folder[1] == L':') cut = 3;
    folder[cut] = 0;
}

HRESULT WerFaultRestartApplication(WERFAULT_CRASH *crash)
{
    static WCHAR command[RESTART_COMMAND_CHARACTERS], folder[WERFAULT_PATH_CHARACTERS];
    WERFAULT_SECURITY_ATTRIBUTES processSecurity;
    WERFAULT_STARTUPINFOW startup;
    WERFAULT_PROCESS_INFORMATION started;
    HMODULE userenv = NULL;
    PFN_CreateEnvironmentBlock createEnvironmentBlock = NULL;
    PFN_DestroyEnvironmentBlock destroyEnvironmentBlock = NULL;
    PVOID environment = NULL;
    UINT previousErrorMode;
    HRESULT result;
    BYTE *clear;
    DWORD i;

    if (crash->Process == NULL || crash->ImagePath[0] == 0 || !crash->RestartRegistered) return EXWER_E_FAIL;

    if (WaitForSingleObject(crash->Process, 0) != WERFAULT_WAIT_OBJECT_0) {
        /* Still running: its command line as it is now, then its end. */
        DWORD size = EXWER_RESTART_COMMAND_LINE_CHARACTERS, flags = 0;
        if (WerFaultGetApplicationRestartSettings(crash->Process, crash->RestartArguments, &size, &flags) != EXWER_S_OK)
            crash->RestartArguments[0] = 0;
        WerFaultPrepareRestart(crash);
        TerminateProcess(crash->Process, RESTART_EXIT_CODE);
        WaitForSingleObject(crash->Process, RESTART_EXIT_WAIT_MS);
    }

    BuildRestartCommand(crash, command);
    ProgramFolder(crash->ImagePath, folder);

    /* The user's own environment, as a fresh logon gives it. */
    if (crash->RestartToken != NULL) {
        userenv = LoadLibraryW(L"userenv.dll");
        if (userenv != NULL) {
            createEnvironmentBlock = (PFN_CreateEnvironmentBlock)GetProcAddress(userenv, "CreateEnvironmentBlock");
            destroyEnvironmentBlock = (PFN_DestroyEnvironmentBlock)GetProcAddress(userenv, "DestroyEnvironmentBlock");
        }
        if (createEnvironmentBlock == NULL || !createEnvironmentBlock(&environment, crash->RestartToken, FALSE))
            environment = NULL;
    }

    processSecurity.nLength = sizeof(processSecurity);
    processSecurity.lpSecurityDescriptor = crash->RestartSecurityDescriptor;
    processSecurity.bInheritHandle = FALSE;
    clear = (BYTE *)&startup;
    for (i = 0; i < sizeof(startup); i++) clear[i] = 0;
    startup.cb = sizeof(startup);

    previousErrorMode = SetErrorMode(WERFAULT_SEM_FAILCRITICALERRORS | WERFAULT_SEM_NOGPFAULTERRORBOX);
    if (CreateProcessW(crash->ImagePath, command,
                       crash->RestartSecurityDescriptor != NULL ? &processSecurity : NULL, NULL, FALSE,
                       WERFAULT_CREATE_UNICODE_ENVIRONMENT | WERFAULT_CREATE_DEFAULT_ERROR_MODE,
                       environment, folder[0] != 0 ? folder : NULL, &startup, &started)) {
        CloseHandle(started.hThread);
        CloseHandle(started.hProcess);
        result = EXWER_S_OK;
    } else {
        DWORD error = GetLastError();
        result = (LONG)error <= 0 ? (HRESULT)error : (HRESULT)((error & 0xFFFFUL) | 0x80070000UL);
    }
    SetErrorMode(previousErrorMode);

    if (environment != NULL && destroyEnvironmentBlock != NULL) destroyEnvironmentBlock(environment);
    if (userenv != NULL) FreeLibrary(userenv);
    if (crash->RestartToken != NULL) { CloseHandle(crash->RestartToken); crash->RestartToken = NULL; }
    if (crash->RestartSecurityDescriptor != NULL) {
        HeapFree(GetProcessHeap(), 0, crash->RestartSecurityDescriptor);
        crash->RestartSecurityDescriptor = NULL;
    }
    return result;
}
