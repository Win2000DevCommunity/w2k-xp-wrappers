/*===========================================================================
  exwerfault.c -- ExWerFault.exe: Windows Vista's crash-time recovery and
                  restart for Windows 2000, as the AeDebug crash handler.

  WHAT IT DOES
  ------------
  A program built for Windows Vista registers a recovery callback (to save
  the user's work) and a restart command line with
  RegisterApplicationRecoveryCallback / RegisterApplicationRestart
  (ExKernel, modules/exkernel/exkernel_apprecovery.c, keeps them in Vista's
  block behind the program's PEB). When such a program crashes, Windows
  Vista's error reporting (WerFault.exe and wer.dll) runs the callback in the
  program, waits for it while it reports progress, ends the program, and
  starts it again with the registered command line. This program does the
  same on Windows 2000.

  HOW WINDOWS 2000 STARTS IT
  --------------------------
  When a program has an unhandled exception, Windows 2000's
  UnhandledExceptionFilter (kernel32 5.0.2195.6688, 7C51BD2B) reads the
  AeDebug key (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug):
  with a "Debugger" and "Auto" = "1" it starts that debugger at once;
  with "Auto" = "0" it first shows its "Application Error" message, whose
  Cancel button ("Click on CANCEL to debug the program") starts it. It
  formats the command with the process ID and an inheritable event, starts
  it on the interactive desktop with the program's handles to inherit, and
  waits on the event: the crashed thread stays where it is until a debugger
  sets that event. ExWrapper's installer makes this program the AeDebug
  debugger ("...\ExWerFault.exe" -p %ld -e %ld) and keeps what was there
  before (HKLM\SOFTWARE\ExWrapper\AeDebug): Windows 2000's own Dr. Watson
  ("drwtsn32 -p %ld -e %ld -g", Auto "1") on most machines.

  THE ORDER OF THE WORK -- Windows Vista's
  ----------------------------------------
  Vista's UnhandledExceptionFilter (kernel32 6.0.6002.18005, 77E8FD89) runs
  error reporting first -- recovery, the report, the restart -- and turns to
  the AeDebug debugger only when the user asked to debug. So, when Windows
  2000 started this program without asking (Auto "1"):
    1. the program's recovery callback runs in the program, with a progress
       window, the way Vista's wer.dll runs it (exwerfault_recovery.c);
    2. the restart registration is read -- after the recovery, which may
       change it, and before the program ends, as Vista reads it;
    3. the crash goes on as Windows 2000 was set to handle it before
       ExWrapper (exwerfault_handover.c): the previous automatic debugger is
       started with the same process ID and event (Dr. Watson: its log, its
       message, the end of the program), or, with no debugger before,
       Windows 2000's own "Application Error" message is shown and the
       program ends;
    4. once the program has ended without a debugger session (Dr. Watson
       counts as none), it is started again if it registered a restart, did
       not exclude one after a crash, and had run for longer than Vista's
       minimum (exwerfault_restart.c).
  When Windows 2000 asked the user first (Auto "0") and the user chose to
  debug, this program hands the crash straight to the previous debugger:
  the program's state is left as the user wants to debug it.

  This program must never leave the crashed thread waiting: whatever fails,
  the event is set before it exits, unless a debugger it started took that
  over. A crash of this program itself ends it without starting another one
  (SEM_NOGPFAULTERRORBOX).

  It imports what stock Windows 2000 exports, ExWrapper's kernel32 additions
  (GetApplicationRecoveryCallback, GetApplicationRestartSettings) and
  ExKernel's interface (ExKernelWerpGetRecoveryRoutine); psapi, userenv,
  comctl32 and shell32 are loaded when needed. Every text it shows is the
  system's own (user32's button names, ntdll's and winsrv's messages) or one
  of exlang.h's translations, in the running Windows' language.
===========================================================================*/
#include "exwerfault_private.h"
#include "exlang.h"

/* The AeDebug key and the installer's record of the values it replaced. */
static const WCHAR kAeDebugKey[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug";
static const WCHAR kPreviousAeDebugKey[] = L"SOFTWARE\\ExWrapper\\AeDebug";

/* psapi (Windows 2000 has psapi.dll in system32), found when needed. */
typedef DWORD (WINAPI *PFN_GetModuleFileNameExW)(HANDLE process, HMODULE module, LPWSTR name, DWORD size);

/*---------------------------------------------------------------------------
  Text helpers shared by the parts (no C runtime in this build).
---------------------------------------------------------------------------*/
DWORD WerFaultTextLength(const WCHAR *text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}

/* Copy as much of source as fits, always terminated. */
void WerFaultCopyText(WCHAR *destination, DWORD capacity, const WCHAR *source)
{
    DWORD i = 0;
    if (capacity == 0) return;
    while (source[i] != 0 && i + 1 < capacity) { destination[i] = source[i]; i++; }
    destination[i] = 0;
}

void WerFaultAppendText(WCHAR *destination, DWORD capacity, const WCHAR *source)
{
    DWORD length = WerFaultTextLength(destination);
    if (length < capacity) WerFaultCopyText(destination + length, capacity - length, source);
}

static WCHAR FoldAsciiCase(WCHAR character)
{
    return (character >= L'A' && character <= L'Z') ? (WCHAR)(character - L'A' + L'a') : character;
}

/* Equal, ASCII letters compared without case (file and value names). */
BOOL WerFaultSameTextNoCase(const WCHAR *first, const WCHAR *second)
{
    DWORD i = 0;
    while (FoldAsciiCase(first[i]) == FoldAsciiCase(second[i])) {
        if (first[i] == 0) return TRUE;
        i++;
    }
    return FALSE;
}

/* A REG_SZ / REG_EXPAND_SZ value (not expanded), terminated; FALSE when it
   is absent or of another type. */
BOOL WerFaultReadRegistryText(HKEY root, LPCWSTR subKey, LPCWSTR name, WCHAR *value, DWORD capacity)
{
    HKEY key;
    DWORD type = 0, size = (capacity - 1) * sizeof(WCHAR);
    LONG status;

    value[0] = 0;
    if (RegOpenKeyExW(root, subKey, 0, WERFAULT_KEY_READ, &key) != 0) return FALSE;
    status = RegQueryValueExW(key, name, NULL, &type, (BYTE *)value, &size);
    RegCloseKey(key);
    if (status != 0 || (type != WERFAULT_REG_SZ && type != WERFAULT_REG_EXPAND_SZ)) {
        value[0] = 0;
        return FALSE;
    }
    value[size / sizeof(WCHAR)] = 0;                    /* a stored value may lack its NUL */
    return TRUE;
}

/*---------------------------------------------------------------------------
  The arguments: "-p <process ID> -e <event handle>", as Windows 2000's
  UnhandledExceptionFilter formats them ("%ld": decimal). Hexadecimal with
  0x and the "/" form are accepted too.
---------------------------------------------------------------------------*/
static const WCHAR *SkipSpaces(const WCHAR *text)
{
    while (*text == L' ' || *text == L'\t') text++;
    return text;
}

/* The program's own name, quoted or not. */
static const WCHAR *SkipProgramName(const WCHAR *commandLine)
{
    const WCHAR *position = SkipSpaces(commandLine);
    if (*position == L'"') {
        position++;
        while (*position != 0 && *position != L'"') position++;
        if (*position == L'"') position++;
    } else {
        while (*position != 0 && *position != L' ' && *position != L'\t') position++;
    }
    return position;
}

static BOOL ParseNumber(const WCHAR **cursor, ULONG *number)
{
    const WCHAR *position = SkipSpaces(*cursor);
    ULONG value = 0, base = 10;
    int digits = 0;

    if (position[0] == L'0' && (position[1] == L'x' || position[1] == L'X')) { base = 16; position += 2; }
    for (;; position++, digits++) {
        WCHAR c = *position;
        ULONG digit;
        if (c >= L'0' && c <= L'9') digit = (ULONG)(c - L'0');
        else if (base == 16 && c >= L'a' && c <= L'f') digit = (ULONG)(c - L'a' + 10);
        else if (base == 16 && c >= L'A' && c <= L'F') digit = (ULONG)(c - L'A' + 10);
        else break;
        value = value * base + digit;
    }
    *cursor = position;
    *number = value;
    return digits > 0;
}

static BOOL ParseArguments(WERFAULT_CRASH *crash)
{
    const WCHAR *position = SkipProgramName(GetCommandLineW());
    BOOL haveProcess = FALSE, haveEvent = FALSE;

    for (;;) {
        ULONG number;
        position = SkipSpaces(position);
        if (*position == 0) break;
        if ((position[0] == L'-' || position[0] == L'/') && (position[1] == L'p' || position[1] == L'P')) {
            position += 2;
            if (!ParseNumber(&position, &number)) return FALSE;
            crash->ProcessId = number;
            haveProcess = TRUE;
        } else if ((position[0] == L'-' || position[0] == L'/') && (position[1] == L'e' || position[1] == L'E')) {
            position += 2;
            if (!ParseNumber(&position, &number)) return FALSE;
            crash->ReleaseEvent = (HANDLE)(ULONG_PTR)number;
            haveEvent = TRUE;
        } else {
            /* Something else (an option a later version may add): skip it. */
            while (*position != 0 && *position != L' ' && *position != L'\t') position++;
        }
    }
    return haveProcess && haveEvent && crash->ProcessId != 0;
}

/*---------------------------------------------------------------------------
  The configuration.
---------------------------------------------------------------------------*/
static void ReadAeDebugConfiguration(WERFAULT_AEDEBUG *configuration)
{
    WCHAR value[16];
    static const WCHAR one[] = { L'1', 0 };

    configuration->AutoNow =
        WerFaultReadRegistryText(WERFAULT_HKEY_LOCAL_MACHINE, kAeDebugKey, L"Auto", value, 16) &&
        WerFaultSameTextNoCase(value, one);
    configuration->PreviousDebuggerPresent =
        WerFaultReadRegistryText(WERFAULT_HKEY_LOCAL_MACHINE, kPreviousAeDebugKey, L"PreviousDebugger",
                                 configuration->PreviousDebugger, WERFAULT_AEDEBUG_COMMAND_CHARACTERS) &&
        configuration->PreviousDebugger[0] != 0;
    configuration->PreviousAuto =
        WerFaultReadRegistryText(WERFAULT_HKEY_LOCAL_MACHINE, kPreviousAeDebugKey, L"PreviousAuto", value, 16) &&
        WerFaultSameTextNoCase(value, one);
}

/*---------------------------------------------------------------------------
  The crashed program: its file, its name and the name the user knows it by
  (FileDescription, which Vista's dialogs show).
---------------------------------------------------------------------------*/
static const WCHAR *FileNameOf(const WCHAR *path)
{
    const WCHAR *name = path, *position;
    for (position = path; *position != 0; position++)
        if (*position == L'\\' || *position == L'/' || *position == L':') name = position + 1;
    return name;
}

/* The FileDescription of the file's first language, when it has one. */
static BOOL ReadFileDescription(const WCHAR *path, WCHAR *description, DWORD capacity)
{
    static const WCHAR hexDigits[] = L"0123456789abcdef";
    DWORD unused = 0, size = GetFileVersionInfoSizeW(path, &unused);
    PVOID block, value = NULL;
    UINT valueLength = 0;
    BOOL found = FALSE;

    if (size == 0) return FALSE;
    block = HeapAlloc(GetProcessHeap(), 0, size);
    if (block == NULL) return FALSE;
    if (GetFileVersionInfoW(path, 0, size, block) &&
        VerQueryValueW(block, L"\\VarFileInfo\\Translation", &value, &valueLength) && valueLength >= 4) {
        /* "\StringFileInfo\<language><code page>\FileDescription" */
        WCHAR query[64];
        DWORD languageAndCodePage = ((DWORD)((WORD *)value)[0] << 16) | ((WORD *)value)[1];
        int digit;
        WerFaultCopyText(query, 64, L"\\StringFileInfo\\");
        for (digit = 7; digit >= 0; digit--) {
            WCHAR hex[2];
            hex[0] = hexDigits[(languageAndCodePage >> (digit * 4)) & 0xF];
            hex[1] = 0;
            WerFaultAppendText(query, 64, hex);
        }
        WerFaultAppendText(query, 64, L"\\FileDescription");
        if (VerQueryValueW(block, query, &value, &valueLength) && valueLength > 1 && ((WCHAR *)value)[0] != 0) {
            WerFaultCopyText(description, capacity, (const WCHAR *)value);
            found = TRUE;
        }
    }
    HeapFree(GetProcessHeap(), 0, block);
    return found;
}

static void IdentifyProgram(WERFAULT_CRASH *crash)
{
    HMODULE psapi = LoadLibraryW(L"psapi.dll");
    PFN_GetModuleFileNameExW getModuleFileNameEx =
        psapi != NULL ? (PFN_GetModuleFileNameExW)GetProcAddress(psapi, "GetModuleFileNameExW") : NULL;

    crash->ImagePath[0] = 0;
    if (getModuleFileNameEx != NULL)
        getModuleFileNameEx(crash->Process, NULL, crash->ImagePath, WERFAULT_PATH_CHARACTERS);
    WerFaultCopyText(crash->ImageName, WERFAULT_PATH_CHARACTERS, FileNameOf(crash->ImagePath));
    if (crash->ImagePath[0] == 0 ||
        !ReadFileDescription(crash->ImagePath, crash->DisplayName, WERFAULT_PATH_CHARACTERS))
        WerFaultCopyText(crash->DisplayName, WERFAULT_PATH_CHARACTERS, crash->ImageName);
    if (psapi != NULL) FreeLibrary(psapi);
}

/*---------------------------------------------------------------------------
  Windows Vista's GetApplicationRecoveryCallback / GetApplicationRestartSettings,
  looked up when first needed: kernel32's (the augmented kernel32 forwards
  both to ExKernel), or -- with a kernel32 that does not have them yet, as
  between an upgrade of ExWrapper and its restart -- ExKernel's own exports of
  the same names. Neither there: HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND),
  which every caller here takes as "nothing registered".
---------------------------------------------------------------------------*/
#define WERFAULT_E_PROC_NOT_FOUND ((HRESULT)0x8007007FL)

typedef HRESULT (WINAPI *PFN_GET_APPLICATION_RECOVERY_CALLBACK)(HANDLE process, PVOID *callback, PVOID *parameter,
                                                                DWORD *pingInterval, DWORD *flags);
typedef HRESULT (WINAPI *PFN_GET_APPLICATION_RESTART_SETTINGS)(HANDLE process, PWSTR commandLine, DWORD *size,
                                                               DWORD *flags);

static FARPROC WerFaultVistaRoutine(const char *name)
{
    HMODULE module = GetModuleHandleW(L"kernel32.dll");
    FARPROC routine = module != NULL ? GetProcAddress(module, name) : NULL;
    if (routine == NULL) {
        module = GetModuleHandleW(L"ExKernel.dll");        /* imported by ExWerFault: loaded */
        if (module != NULL) routine = GetProcAddress(module, name);
    }
    return routine;
}

HRESULT WerFaultGetApplicationRecoveryCallback(HANDLE process, PVOID *callback, PVOID *parameter,
                                               DWORD *pingInterval, DWORD *flags)
{
    static PFN_GET_APPLICATION_RECOVERY_CALLBACK routine;
    if (routine == NULL)
        routine = (PFN_GET_APPLICATION_RECOVERY_CALLBACK)WerFaultVistaRoutine("GetApplicationRecoveryCallback");
    if (routine == NULL) return WERFAULT_E_PROC_NOT_FOUND;
    return routine(process, callback, parameter, pingInterval, flags);
}

HRESULT WerFaultGetApplicationRestartSettings(HANDLE process, PWSTR commandLine, DWORD *size, DWORD *flags)
{
    static PFN_GET_APPLICATION_RESTART_SETTINGS routine;
    if (routine == NULL)
        routine = (PFN_GET_APPLICATION_RESTART_SETTINGS)WerFaultVistaRoutine("GetApplicationRestartSettings");
    if (routine == NULL) return WERFAULT_E_PROC_NOT_FOUND;
    return routine(process, commandLine, size, flags);
}

/* The restart registration (GetApplicationRestartSettings on the crashed
   program, as Vista's wer.dll reads it: CWatson::SaveRestartCmdLine). */
static void ReadRestartRegistration(WERFAULT_CRASH *crash)
{
    DWORD size = EXWER_RESTART_COMMAND_LINE_CHARACTERS, flags = 0;
    crash->RestartRegistered =
        WerFaultGetApplicationRestartSettings(crash->Process, crash->RestartArguments, &size, &flags) == EXWER_S_OK;
    crash->RestartFlags = crash->RestartRegistered ? flags : 0;
    if (!crash->RestartRegistered) crash->RestartArguments[0] = 0;
}

/*---------------------------------------------------------------------------
  The entry point.
---------------------------------------------------------------------------*/
static WERFAULT_CRASH g_crash;               /* large (paths): off the stack */
static WERFAULT_AEDEBUG g_configuration;

void start(void)
{
    FILETIME unusedExit, unusedKernel, unusedUser;
    BOOL restartWanted = FALSE, endedWithoutDebugger;

    /* A crash in here must end this program, not start another handler. */
    SetErrorMode(WERFAULT_SEM_NOGPFAULTERRORBOX | WERFAULT_SEM_FAILCRITICALERRORS);
    ExLangInit();
    if (!ParseArguments(&g_crash)) ExitProcess(1);
    GetProcessTimes(GetCurrentProcess(), &g_crash.HandlerStartTime, &unusedExit, &unusedKernel, &unusedUser);
    ReadAeDebugConfiguration(&g_configuration);

    g_crash.Process = OpenProcess(WERFAULT_PROCESS_ALL_ACCESS, FALSE, g_crash.ProcessId);
    if (g_crash.Process != NULL) IdentifyProgram(&g_crash);

    if (!g_configuration.AutoNow) {
        /* Windows 2000 asked the user first, and the user chose to debug:
           the debugger gets the program as it is. */
        (void)WerFaultHandOver(&g_crash, &g_configuration);
    } else {
        if (g_crash.Process != NULL) {
            (void)WerFaultRunRecovery(&g_crash);
            ReadRestartRegistration(&g_crash);
            restartWanted = WerFaultRestartWanted(&g_crash);
            if (restartWanted) WerFaultPrepareRestart(&g_crash);
        }
        endedWithoutDebugger = WerFaultHandOver(&g_crash, &g_configuration);
        if (restartWanted && endedWithoutDebugger) (void)WerFaultRestartApplication(&g_crash);
    }

    /* Never leave the crashed thread waiting. */
    WerFaultReleaseCrashedThread(&g_crash);
    if (g_crash.Process != NULL) CloseHandle(g_crash.Process);
    ExitProcess(0);
}
