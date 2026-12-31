/*============================================================================
 * exspoof.c -- ExSpoof.exe: an intelligent, per-process OS-version spoofer.
 *
 * PURPOSE
 *   Some Windows XP-era installers (Office 2010's setup.exe among them) refuse
 *   to run, or take a broken code path, when the reported OS is older than
 *   Windows XP. ExSpoof launches one such program so that THE TARGET PROCESS
 *   (and, through the companion hook, the child processes it spawns) sees a
 *   chosen, newer Windows version -- Windows XP SP3 by default -- while every
 *   other process on the machine keeps seeing the genuine Windows 2000.
 *
 *   Unlike a system-wide version lie (which forces winlogon, the service
 *   controller and every driver host to believe they run on XP and promptly
 *   destabilises the box), ExSpoof touches nothing outside the one process tree
 *   it starts: no registry value, no patched system DLL, no global environment
 *   variable (the one variable it sets, __COMPAT_LAYER, lives only in that
 *   tree's own environments). When ExSpoof exits, there is nothing to undo.
 *
 * MECHANISM
 *   Windows reports its version from per-process fields in the Process
 *   Environment Block (PEB). kernel32!GetVersion, GetVersionEx and
 *   ntdll!RtlGetVersion all read these fields; disassembling kernel32 on
 *   Windows 2000 SP4 confirms the exact layout this file hard-codes below
 *   (GetVersion loads [PEB+0xA4..0xB0]; GetVersionExW additionally copies the
 *   service-pack string whose pointer lives at [PEB+0x1E0]).
 *
 *   So ExSpoof:
 *     1. starts the target with CreateProcessW(CREATE_SUSPENDED) -- it exists
 *        but has not executed a single instruction yet;
 *     2. locates the target's PEB with NtQueryInformationProcess;
 *     3. overwrites the OS-version fields in that PEB (major, minor, build,
 *        service pack and platform id) with the impersonated version, and
 *        points the service-pack string at a freshly allocated, language-
 *        neutral "Service Pack N" string inside the target;
 *     4. resumes the target, waits for it, and returns its exit code.
 *
 *   Because the PEB is written before the first instruction runs, the target
 *   sees the impersonated version from its C-runtime startup onward -- there is
 *   no window in which it observes the real version.
 *
 * THE PROGRAMS THE TARGET STARTS
 *   Many installers start a second program that checks the version again:
 *   Adobe Creative Suite 4's disc Setup.exe copies the installer into Common
 *   Files and starts the copy. Windows XP hands a compatibility choice down a
 *   process tree in the environment variable __COMPAT_LAYER (reverse-
 *   engineered from Windows XP SP3; include/exlayers.h), so before it starts
 *   the target ExSpoof sets that variable, in the environment the target
 *   inherits, to the Windows XP layer naming exactly the version chosen --
 *   WINXPSP3 for Windows XP SP3 -- and ExCompat, in every process the target
 *   starts, applies Windows XP's rules to it: the programs the target starts
 *   see the same version (system programs excepted, as on Windows XP), and
 *   pass it on in turn. When no layer names the version, or the version is the
 *   running Windows' own, ExSpoof removes the variable instead, so the target
 *   sees exactly the version it was given and nothing it inherited.
 *
 * WHAT IS REMEMBERED ABOUT A PROGRAM
 *   A saved entry for the target's name, or a layer saved for its path, does not
 *   count for a run with ExSpoof: the version chosen here does (include/exgiven.h).
 *
 * LEAVING THE CHOICE TO EXSPOOF
 *   With /newer ("Run as newer NT") nobody has to know which Windows a program
 *   wants. ExSpoof looks at its file -- the header, what it imports, the
 *   libraries beside it; a package's launch conditions -- and takes the oldest
 *   Windows that is enough, Windows XP SP3 at least (exspoof_choice.c). The
 *   word NEWERNT beside the layer in __COMPAT_LAYER hands that down as well: a
 *   program made for a newer Windows than the first one gets that Windows when
 *   it is started by it (include/exlayers.h).
 *
 *   The packages a program installs follow it as well: Windows Installer's
 *   service, which installs them, tells each package the version that the
 *   program sees that asked for it (modules/exmsi/exmsi_private.h).
 *
 * A PACKAGE INSTEAD OF A PROGRAM
 *   A Windows Installer package (.msi) or patch (.msp) is no program; opening
 *   one starts Windows Installer's with it. ExSpoof does the same: the target
 *   is then the system directory's msiexec.exe with the option /i or /p, the
 *   file, and whatever follows it on the command line.
 *
 * SIDE-BY-SIDE FOR THE TARGET
 *   A process every other program creates gets Windows XP's Side-by-Side at
 *   creation from ExKernel (modules/exkernel/exsxs_loader.c): the assemblies
 *   its manifest names on its DLL search path, and the Known DLLs its
 *   activation contexts redirect -- Common Controls 6.0's comctl32.dll above
 *   all -- named to ExNtos.sys so its loader takes the assembly's file
 *   (modules/exntos/exntos_knowndlls.c). ExKernel installs that layer in each
 *   process through ExCompat, which only processes with user32 load; this
 *   launcher has no user32, so before it creates the target it asks ExKernel
 *   for the layer itself (ExKernelSxsInitializeProcess, from the system
 *   directory). Without it Adobe's update installer, an XP program with a
 *   Common Controls 6.0 manifest, got the system's comctl32.dll for its own
 *   imports and the 6.0 one besides for its later LoadLibrary calls -- two
 *   copies, as no Windows ever gives such a program. When ExKernel is not
 *   there the target simply starts as before.
 *
 * LANGUAGE INDEPENDENCE
 *   The only text ExSpoof writes is the service-pack string, and Windows itself
 *   stores that untranslated ("Service Pack 3") in szCSDVersion on every
 *   localized build, so the result is correct on all Windows 2000 languages.
 *   Everything else is numeric.
 *
 * USAGE
 *     ExSpoof [options] <program> [program arguments...]
 *   Options (each optional; sensible Windows XP SP3 defaults otherwise):
 *     /osver:MAJOR.MINOR.BUILD   version to impersonate      (default 5.1.2600)
 *     /sp:N                      service-pack major number   (default 3)
 *     /platform:ID               platform id (2 == Win32/NT) (default 2)
 *     /newer[:NAME]              choose the version for the program: as new as it
 *                                needs, and no older than the preset NAME of
 *                                exverpresets.h ("vista"; default "xpsp3")
 *     /newconsole                give a console program a window of its own
 *     /report:HANDLE             tell the program that started ExSpoof what became
 *                                of it (exspoof_report.h)
 *     /quiet                     suppress ExSpoof's own diagnostics
 *   Everything from the first non-option token onward is the command line of
 *   the program to launch, passed through untouched (or, for a package, given
 *   to msiexec.exe). ExSpoof's diagnostics go
 *   to stderr (unless /quiet) and always to ExSpoof.log in the user's
 *   temporary folder (%TEMP%), which each launch rewrites.
 *
 *   Example (drive the Office 2010 installer as Windows XP SP3):
 *     ExSpoof E:\OFF\setup.exe /config C:\OIC.XML
 *   and a package by itself, with a log:
 *     ExSpoof "D:\Reader\Reader.msi" /l*v C:\READER.LOG
 *
 * This program is a thin, self-contained launcher: it needs no import library
 * beyond kernel32 and resolves ntdll!NtQueryInformationProcess at run time, so
 * it loads and runs on a bare Windows 2000 install.
 *============================================================================*/
#include "excore.h"   /* base Win32 types + PROCESS_BASIC_INFORMATION only */
#include "exlayers.h" /* Windows XP's version layers (the programs the target starts) */
#include "exgiven.h"        /* the target's ExCompat learns that the version is this run's */
#include "exspoof_choice.h" /* /newer */
#include "exspoof_report.h" /* /report */

/*--------------------------------------------------------------------------
  Win32 and NT entry points this launcher uses, declared directly so the tool
  depends on nothing but kernel32 (and ntdll, resolved at run time).
--------------------------------------------------------------------------*/
typedef struct _EXS_STARTUPINFOW {
    DWORD   cb;
    LPWSTR  lpReserved;
    LPWSTR  lpDesktop;
    LPWSTR  lpTitle;
    DWORD   dwX, dwY, dwXSize, dwYSize;
    DWORD   dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD    wShowWindow, cbReserved2;
    BYTE   *lpReserved2;
    HANDLE  hStdInput, hStdOutput, hStdError;
} EXS_STARTUPINFOW;

typedef struct _EXS_PROCESS_INFORMATION {
    HANDLE  hProcess;
    HANDLE  hThread;
    DWORD   dwProcessId;
    DWORD   dwThreadId;
} EXS_PROCESS_INFORMATION;

#define EXS_CREATE_SUSPENDED   0x00000004u
#define EXS_CREATE_NEW_CONSOLE 0x00000010u
#define EXS_STARTF_USESHOWWINDOW 0x00000001u
#define EXS_FILE_MAP_WRITE     0x00000002u
#define EXS_ERROR_WRONG_PROCESSOR 216u           /* ERROR_EXE_MACHINE_TYPE_MISMATCH */
#define EXS_COMMAND_LINE_CAPACITY 32768u         /* CreateProcess takes no longer one */
#define EXS_INFINITE           0xFFFFFFFFu
#define EXS_MEM_COMMIT         0x00001000u
#define EXS_MEM_RESERVE        0x00002000u
#define EXS_PAGE_READWRITE     0x00000004u
#define EXS_STD_ERROR_HANDLE   ((DWORD)-12)

__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(const WCHAR *appName, WCHAR *commandLine,
                                 void *procAttrs, void *threadAttrs, BOOL inheritHandles,
                                 DWORD creationFlags, void *environment, const WCHAR *currentDir,
                                 EXS_STARTUPINFOW *startupInfo, EXS_PROCESS_INFORMATION *procInfo);
__declspec(dllimport) DWORD   WINAPI ResumeThread(HANDLE thread);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE process, DWORD *exitCode);
__declspec(dllimport) BOOL    WINAPI ReadProcessMemory(HANDLE process, const void *baseAddress,
                                 void *buffer, SIZE_T size, SIZE_T *bytesRead);
__declspec(dllimport) BOOL    WINAPI WriteProcessMemory(HANDLE process, void *baseAddress,
                                 const void *buffer, SIZE_T size, SIZE_T *bytesWritten);
__declspec(dllimport) PVOID   WINAPI VirtualAllocEx(HANDLE process, PVOID address, SIZE_T size,
                                 DWORD allocationType, DWORD protect);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(const WCHAR *moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, const char *procName);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(const WCHAR *fileName);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(WCHAR *buffer, UINT size);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD which);
__declspec(dllimport) HANDLE  WINAPI CreateFileA(const char *name, DWORD access, DWORD shareMode,
                                 void *security, DWORD creation, DWORD flags, HANDLE templateFile);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE handle, const void *buffer, DWORD toWrite,
                                 DWORD *written, void *overlapped);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetTempPathA(DWORD bufferLength, char *buffer);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT exitCode);
__declspec(dllimport) BOOL    WINAPI SetEnvironmentVariableW(const WCHAR *name, const WCHAR *value);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL isSet, const WCHAR *name);
__declspec(dllimport) VOID    WINAPI GetStartupInfoW(EXS_STARTUPINFOW *startupInfo);
__declspec(dllimport) BOOL    WINAPI GetProcessTimes(HANDLE process, ULONGLONG *created, ULONGLONG *ended,
                                 ULONGLONG *kernelTime, ULONGLONG *userTime);
__declspec(dllimport) DWORD   WINAPI SearchPathW(const WCHAR *path, const WCHAR *fileName, const WCHAR *extension,
                                 DWORD capacity, WCHAR *found, WCHAR **filePart);
__declspec(dllimport) PVOID   WINAPI MapViewOfFile(HANDLE mapping, DWORD access, DWORD offsetHigh, DWORD offsetLow,
                                 SIZE_T bytes);
/* For relaxing this launcher's own subsystem-version loader gate (see
   ExsRelaxImageVersionGate below) so it can CreateProcess an XP-era (5.1) image. */
__declspec(dllimport) BOOL    WINAPI VirtualProtect(PVOID addr, SIZE_T size, DWORD newProtect, DWORD *oldProtect);
__declspec(dllimport) BOOL    WINAPI FlushInstructionCache(HANDLE process, PVOID base, SIZE_T size);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);

#define EXS_GENERIC_WRITE      0x40000000u
#define EXS_FILE_SHARE_READ    0x00000001u
#define EXS_CREATE_ALWAYS      2u
#define EXS_INVALID_HANDLE     ((HANDLE)(LONG_PTR)-1)

/*--------------------------------------------------------------------------
  PEB OS-version field offsets on Windows 2000 (x86). Verified by disassembling
  kernel32!GetVersion and kernel32!GetVersionExW on this image:

      GetVersion:   mov eax,fs:[0x18]; mov ecx,[eax+0x30]  ; ecx = PEB
                    [ecx+0xA4]=major [ecx+0xA8]=minor
                    [ecx+0xAC]=build [ecx+0xB0]=platformId
      GetVersionExW additionally: mov eax,[PEB+0x1E0]       ; service-pack
                    string pointer, wcscpy'd into szCSDVersion.

  These offsets are fixed across all Windows 2000 service packs (the PEB layout
  did not change within the 5.0 line), so they are safe to hard-code for the
  Windows 2000 target this tool runs on.
--------------------------------------------------------------------------*/
#define PEB_OFF_OSMAJORVERSION   0x0A4   /* ULONG  */
#define PEB_OFF_OSMINORVERSION   0x0A8   /* ULONG  */
#define PEB_OFF_OSBUILDNUMBER    0x0AC   /* USHORT */
#define PEB_OFF_OSCSDVERSION     0x0AE   /* USHORT: (ServicePackMajor<<8)|Minor */
#define PEB_OFF_OSPLATFORMID     0x0B0   /* ULONG  */
#define PEB_OFF_CSDVERSION_PTR   0x1E0   /* PVOID -> wide "Service Pack N" string */

/* The impersonated version. Initialised to the Windows XP SP3 defaults and
   then optionally overridden from the command line. */
typedef struct _EXS_SPOOF_VERSION {
    ULONG   majorVersion;        /* e.g. 5                                  */
    ULONG   minorVersion;        /* e.g. 1  (5.1 == Windows XP)             */
    USHORT  buildNumber;         /* e.g. 2600                               */
    USHORT  servicePackMajor;    /* e.g. 3                                  */
    ULONG   platformId;          /* 2 == VER_PLATFORM_WIN32_NT              */
} EXS_SPOOF_VERSION;

/* What the command line asks for. */
typedef struct _EXS_OPTIONS {
    EXS_SPOOF_VERSION version;
    BOOL              choosesNewer;      /* /newer: `version` is found by looking at the target */
    int               atLeast;           /* ... and is this preset or a newer one               */
    BOOL              newConsole;        /* /newconsole                                         */
} EXS_OPTIONS;

/*==========================================================================
  Tiny, CRT-free helpers (this launcher links no C runtime).
==========================================================================*/

/* ExKernel's Side-by-Side process creation for the target (see SIDE-BY-SIDE
   FOR THE TARGET): ExKernel.dll from the system directory -- never from a
   search path --, its ExKernelSxsInitializeProcess, which interposes on this
   launcher's kernel32 calls into the loader exactly as ExCompat has it do in
   every process with user32. TRUE when the layer is in place. */
typedef BOOL (WINAPI *EXS_PFN_SxsInitializeProcess)(void);
#define EXS_SYSTEM_PATH_CAPACITY 300
static BOOL ExsBringSideBySideToTarget(void)
{
    static const WCHAR kExKernelFile[] = { '\\','E','x','K','e','r','n','e','l','.','d','l','l', 0 };
    WCHAR path[EXS_SYSTEM_PATH_CAPACITY];
    UINT length = GetSystemDirectoryW(path, EXS_SYSTEM_PATH_CAPACITY), i;
    HMODULE exKernel;
    EXS_PFN_SxsInitializeProcess initializeProcess;
    if (length == 0 || length + sizeof(kExKernelFile) / sizeof(WCHAR) > EXS_SYSTEM_PATH_CAPACITY) return FALSE;
    for (i = 0; kExKernelFile[i] != 0; i++) path[length + i] = kExKernelFile[i];
    path[length + i] = 0;
    exKernel = LoadLibraryW(path);
    if (exKernel == NULL) return FALSE;
    initializeProcess = (EXS_PFN_SxsInitializeProcess)GetProcAddress(exKernel, "ExKernelSxsInitializeProcess");
    return (initializeProcess != NULL && initializeProcess()) ? TRUE : FALSE;
}

/* Write a NUL-terminated ASCII diagnostic line to stderr and, so the output
   survives even when ExSpoof is driven from a batch file whose console closes,
   to the log file ExSpoof.log in the user's temporary folder (see
   ExsOpenLogFile). */
#define EXS_LOG_PATH_CAPACITY  300      /* the temporary folder plus "ExSpoof.log" */
static BOOL   g_quiet = FALSE;
static HANDLE g_logHandle = NULL;
static void ExsPrint(const char *text)
{
    DWORD length = 0, written = 0;
    while (text[length] != '\0') length++;
    if (g_logHandle != NULL)
        WriteFile(g_logHandle, text, length, &written, NULL);
    if (!g_quiet) {
        HANDLE errorHandle = GetStdHandle(EXS_STD_ERROR_HANDLE);
        if (errorHandle != NULL) WriteFile(errorHandle, text, length, &written, NULL);
    }
}

/*
 * Open (and truncate) ExSpoof.log in the temporary folder Windows gives this
 * user -- GetTempPathA, i.e. %TEMP% -- so the log is written wherever that
 * user may write, whatever the system drive and the Windows folder are called
 * on this installation. The previous run's log is replaced. Leaves
 * g_logHandle NULL when the folder is unknown or the file cannot be created;
 * ExSpoof then reports on stderr only.
 */
static void ExsOpenLogFile(void)
{
    static const char logFileName[] = "ExSpoof.log";
    char   logPath[EXS_LOG_PATH_CAPACITY];
    DWORD  folderLength, nameIndex;
    HANDLE logHandle;

    folderLength = GetTempPathA(EXS_LOG_PATH_CAPACITY, logPath);
    if (folderLength == 0 ||
        folderLength + sizeof(logFileName) > EXS_LOG_PATH_CAPACITY)
        return;
    for (nameIndex = 0; nameIndex < sizeof(logFileName); nameIndex++)
        logPath[folderLength + nameIndex] = logFileName[nameIndex];

    logHandle = CreateFileA(logPath, EXS_GENERIC_WRITE, EXS_FILE_SHARE_READ,
                            NULL, EXS_CREATE_ALWAYS, 0, NULL);
    if (logHandle != EXS_INVALID_HANDLE)
        g_logHandle = logHandle;
}

/* Where /report says, or NULL. */
static EXS_REPORT *g_report = NULL;
static void ExsReport(EXS_REPORT_STATE state, DWORD error)
{
    if (g_report == NULL) return;
    g_report->Error = error;
    g_report->State = state;
}

/* Append an unsigned decimal number to the diagnostic stream. */
static void ExsPrintUnsigned(ULONG value)
{
    char  digits[12];
    int   index = (int)sizeof(digits);
    digits[--index] = '\0';
    do { digits[--index] = (char)('0' + (value % 10)); value /= 10; } while (value != 0);
    ExsPrint(&digits[index]);
}

/*
 * Parse an unsigned decimal number out of a wide string, advancing *cursor past
 * the digits it consumes. Returns the value; leaves *cursor unmoved when the
 * first character is not a digit.
 */
static ULONG ExsParseUnsigned(const WCHAR **cursor)
{
    const WCHAR *scan = *cursor;
    ULONG value = 0;
    while (*scan >= '0' && *scan <= '9') {
        value = value * 10 + (ULONG)(*scan - '0');
        scan++;
    }
    *cursor = scan;
    return value;
}

/* Case-insensitive compare of a wide string against an ASCII literal prefix.
   Returns the number of characters matched when the whole prefix matches, or 0
   otherwise. Used to recognise "/osver:", "/sp:", etc. */
static ULONG ExsMatchPrefix(const WCHAR *text, const char *prefix)
{
    ULONG index = 0;
    while (prefix[index] != '\0') {
        WCHAR a = text[index];
        char  b = prefix[index];
        if (a >= 'A' && a <= 'Z') a = (WCHAR)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
        if (a != (WCHAR)b) return 0;
        index++;
    }
    return index;
}

/*==========================================================================
  Command-line handling.

  GetCommandLineW gives the whole line, starting with ExSpoof's own quoted or
  unquoted program name. We must (a) skip that first token exactly the way the
  Windows loader does, (b) consume any leading "/option" tokens, and (c) return
  a pointer to the remainder -- the target's command line -- which we pass to
  CreateProcessW verbatim.
==========================================================================*/

/* Advance past one whitespace-delimited token, honouring double quotes the way
   the CRT/loader argument splitter does (a quote toggles "inside quotes"; only
   unquoted whitespace ends the token). Returns the position just after it. */
static WCHAR *ExsSkipToken(WCHAR *cursor)
{
    BOOL insideQuotes = FALSE;
    while (*cursor == ' ' || *cursor == '\t') cursor++;      /* leading spaces */
    while (*cursor != 0) {
        if (*cursor == '"') { insideQuotes = !insideQuotes; cursor++; continue; }
        if (!insideQuotes && (*cursor == ' ' || *cursor == '\t')) break;
        cursor++;
    }
    return cursor;
}

/* Skip run of spaces/tabs. */
static WCHAR *ExsSkipSpaces(WCHAR *cursor)
{
    while (*cursor == ' ' || *cursor == '\t') cursor++;
    return cursor;
}

/*
 * The option Windows Installer's program takes the target with, when the
 * target (the first token of `commandLine`) is a package or a patch; NULL for
 * a program. Windows decides by the file name's extension, too.
 */
static const char *ExsInstallerOption(WCHAR *commandLine)
{
    static const struct { const char *extension, *option; } kFiles[] = { { ".msi", "/i" }, { ".msp", "/p" } };
    WCHAR *end = ExsSkipToken(commandLine);
    ULONG  i;

    if (end != commandLine && end[-1] == '"') end--;
    for (i = 0; i < sizeof(kFiles) / sizeof(kFiles[0]); i++)
        if (end - commandLine > 4 && ExsMatchPrefix(end - 4, kFiles[i].extension) == 4) return kFiles[i].option;
    return NULL;
}

/*
 * Write '"<system directory>\msiexec.exe" <option> ' to `text` and return the
 * number of characters; 0 when it does not fit.
 */
static ULONG ExsInstallerCommand(const char *option, WCHAR *text, ULONG capacity)
{
    static const char kProgram[] = "\\msiexec.exe\" ";
    WCHAR directory[EXS_SYSTEM_PATH_CAPACITY];
    UINT  directoryLength = GetSystemDirectoryW(directory, EXS_SYSTEM_PATH_CAPACITY), i;
    ULONG length = 0;

    if (directoryLength == 0 || directoryLength + sizeof(kProgram) + 8 > capacity) return 0;
    text[length++] = '"';
    for (i = 0; i < directoryLength; i++) text[length++] = directory[i];
    for (i = 0; kProgram[i] != '\0'; i++) text[length++] = (WCHAR)kProgram[i];
    for (i = 0; option[i] != '\0'; i++) text[length++] = (WCHAR)option[i];
    text[length++] = ' ';
    return length;
}

/* The preset an option names, "vista": up to the next space. -1: none. */
static int ExsPresetNamed(const WCHAR *name)
{
    int preset;
    for (preset = 0; preset < EX_VER_PRESET_COUNT; preset++) {
        ULONG length = ExsMatchPrefix(name, kExVerPresets[preset].token);
        if (length != 0 && (name[length] == 0 || name[length] == ' ' || name[length] == '\t')) return preset;
    }
    return -1;
}

/*
 * Parse one "/option" token at *cursor into `options`. Returns TRUE
 * and advances *cursor past the token when it recognised an option; returns
 * FALSE (leaving *cursor unmoved) when the token is not an ExSpoof option, which
 * is the signal that the target command line begins here.
 */
static BOOL ExsParseOption(WCHAR **cursor, EXS_OPTIONS *options)
{
    WCHAR *token = ExsSkipSpaces(*cursor);
    EXS_SPOOF_VERSION *version = &options->version;
    const WCHAR *scan;
    ULONG matched;

    if (*token != '/' && *token != '-') return FALSE;

    if ((matched = ExsMatchPrefix(token + 1, "osver:")) != 0) {
        scan = token + 1 + matched;
        version->majorVersion = ExsParseUnsigned(&scan);
        if (*scan == '.') { scan++; version->minorVersion = ExsParseUnsigned(&scan); }
        if (*scan == '.') { scan++; version->buildNumber   = (USHORT)ExsParseUnsigned(&scan); }
    } else if ((matched = ExsMatchPrefix(token + 1, "sp:")) != 0) {
        scan = token + 1 + matched;
        version->servicePackMajor = (USHORT)ExsParseUnsigned(&scan);
    } else if ((matched = ExsMatchPrefix(token + 1, "platform:")) != 0) {
        scan = token + 1 + matched;
        version->platformId = ExsParseUnsigned(&scan);
    } else if ((matched = ExsMatchPrefix(token + 1, "newer")) != 0) {
        scan = token + 1 + matched;
        if (*scan == ':') {
            int preset = ExsPresetNamed(scan + 1);
            if (preset >= 0) options->atLeast = preset;
        } else if (*scan != 0 && *scan != ' ' && *scan != '\t') {
            return FALSE;
        }
        options->choosesNewer = TRUE;
    } else if (ExsMatchPrefix(token + 1, "newconsole") != 0) {
        options->newConsole = TRUE;
    } else if ((matched = ExsMatchPrefix(token + 1, "report:")) != 0) {
        /* (The handle itself is not closed, but the target must not inherit it:
           a view stays without it.) */
        HANDLE mapping;
        scan = token + 1 + matched;
        mapping = (HANDLE)(ULONG_PTR)ExsParseUnsigned(&scan);
        g_report = (EXS_REPORT *)MapViewOfFile(mapping, EXS_FILE_MAP_WRITE, 0, 0, sizeof(EXS_REPORT));
        CloseHandle(mapping);
    } else if (ExsMatchPrefix(token + 1, "quiet") != 0) {
        g_quiet = TRUE;
        scan = token + 1 + 5;
    } else {
        return FALSE;                       /* unknown token -> target begins */
    }
    *cursor = ExsSkipToken(token);          /* consume the whole option token */
    return TRUE;
}

/*==========================================================================
  The core: write the impersonated version into a suspended target's PEB.
==========================================================================*/

/*
 * ExsPatchProcessVersion
 *   Rewrite the OS-version fields of the (suspended) process whose PEB is at
 *   pebBaseAddress. Returns TRUE when every field was written.
 *
 *   The service-pack *string* is placed in a small block freshly allocated in
 *   the target (rather than overwriting the existing string in place), so the
 *   patch is safe whatever the original string's length -- nothing adjacent is
 *   ever disturbed.
 */
static BOOL ExsPatchProcessVersion(HANDLE processHandle, PVOID pebBaseAddress,
                                   const EXS_SPOOF_VERSION *version)
{
    BYTE   *peb = (BYTE *)pebBaseAddress;
    ULONG   majorValue    = version->majorVersion;
    ULONG   minorValue    = version->minorVersion;
    USHORT  buildValue    = version->buildNumber;
    ULONG   platformValue = version->platformId;
    /* OSCSDVersion packs the service pack as (major<<8)|minor; we never spoof a
       minor service pack, so the low byte stays zero. */
    USHORT  csdPacked     = (USHORT)((version->servicePackMajor & 0xFF) << 8);
    BOOL    allWritten    = TRUE;

    /* The language-neutral service-pack string "Service Pack N" (wide), built
       by hand so the tool pulls in no string library. A zero service pack is
       expressed as an empty string, exactly as Windows does. */
    WCHAR   servicePackText[16];
    ULONG   servicePackChars = 0;
    PVOID   remoteStringAddress;

    if (version->servicePackMajor != 0) {
        static const WCHAR prefix[] = { 'S','e','r','v','i','c','e',' ',
                                        'P','a','c','k',' ', 0 };
        ULONG i = 0;
        while (prefix[i] != 0) { servicePackText[servicePackChars++] = prefix[i]; i++; }
        servicePackText[servicePackChars++] =
            (WCHAR)('0' + (version->servicePackMajor % 10));
    }
    servicePackText[servicePackChars] = 0;    /* terminate (possibly empty)    */

    if (!WriteProcessMemory(processHandle, peb + PEB_OFF_OSMAJORVERSION,
                            &majorValue, sizeof(majorValue), NULL))   allWritten = FALSE;
    if (!WriteProcessMemory(processHandle, peb + PEB_OFF_OSMINORVERSION,
                            &minorValue, sizeof(minorValue), NULL))   allWritten = FALSE;
    if (!WriteProcessMemory(processHandle, peb + PEB_OFF_OSBUILDNUMBER,
                            &buildValue, sizeof(buildValue), NULL))   allWritten = FALSE;
    if (!WriteProcessMemory(processHandle, peb + PEB_OFF_OSCSDVERSION,
                            &csdPacked, sizeof(csdPacked), NULL))     allWritten = FALSE;
    if (!WriteProcessMemory(processHandle, peb + PEB_OFF_OSPLATFORMID,
                            &platformValue, sizeof(platformValue), NULL)) allWritten = FALSE;

    /* Allocate the service-pack string inside the target and repoint the PEB's
       CSD pointer at it, so GetVersionEx copies our string into szCSDVersion. */
    remoteStringAddress = VirtualAllocEx(processHandle, NULL,
                                         (servicePackChars + 1) * sizeof(WCHAR),
                                         EXS_MEM_COMMIT | EXS_MEM_RESERVE, EXS_PAGE_READWRITE);
    if (remoteStringAddress != NULL) {
        if (!WriteProcessMemory(processHandle, remoteStringAddress, servicePackText,
                                (servicePackChars + 1) * sizeof(WCHAR), NULL))
            allWritten = FALSE;
        if (!WriteProcessMemory(processHandle, peb + PEB_OFF_CSDVERSION_PTR,
                                &remoteStringAddress, sizeof(remoteStringAddress), NULL))
            allWritten = FALSE;
    }
    /* A failure to place the CSD string is not fatal: the numeric version (which
       is what installers gate on) is already in place, so we press on. */
    return allWritten;
}

/*==========================================================================
  Subsystem-version loader-gate relaxation (in memory, no file modified).

  The Windows 2000 loader refuses to CreateProcess an image whose PE subsystem
  version is newer than 5.0; Office 2010's setup.exe declares 5.1, so a plain
  CreateProcessW of it fails in THIS launcher with ERROR_BAD_EXE_FORMAT (193).
  The gate is kernel32's internal BasepIsImageVersionOk, which compares the
  image's subsystem version against SharedUserData->NtMajorVersion/NtMinorVersion.

  This neutralises the check -- making it accept any subsystem version -- in
  ExSpoof's OWN process only, by overwriting the function's entry with
  "mov eax,1 ; ret 8" on kernel32's copy-on-write code page. The on-disk
  kernel32.dll and every other process stay untouched, and the relaxation lives
  only for this short-lived launcher. Without it ExSpoof cannot perform its stated
  job (launching the XP-era Office installer), so the gate relax is a required part
  of the launcher, not an optional extra.

  The signature, anchor and replacement are the SAME RE-verified Windows 2000 SP4
  kernel32!BasepIsImageVersionOk bytes the resident uses in
  modules/excompat/excompat.c (ExcRelaxImageVersionGate). The logic is duplicated
  here rather than shared because ExSpoof is deliberately a freestanding,
  kernel32-only launcher with no ExCore/ExCompat link; if a third consumer ever
  needs it, factor these into a shared header.
==========================================================================*/
/* BasepIsImageVersionOk prologue: `mov ecx,[esp+4]; cmp ecx,3` (MajorSubsystem
   vs 3). We deliberately stop BEFORE the conditional jump: Windows 2000 SP4's
   kernel32 encodes it as a near jump (0f 82) while the Update Rollup 1 kernel32
   uses a short jump (72). Matching only the version-independent prefix and then
   confirming with the unique KUSER_SHARED_DATA OS-version anchor nearby makes the
   locator correct on both service-pack levels. */
static const BYTE kExsBivoSignature[] = { 0x8b,0x4c,0x24,0x04, 0x83,0xf9,0x03 };
static const BYTE kExsBivoAnchor[]    = { 0xa1,0x6c,0x02,0xfe,0x7f };
static const BYTE kExsBivoPatch[]     = { 0xb8,0x01,0x00,0x00,0x00, 0xc2,0x08,0x00 };

/* Does memory at `at` equal the `length`-byte `pattern`? */
static BOOL ExsBytesMatch(const BYTE *at, const BYTE *pattern, ULONG length)
{
    ULONG i;
    for (i = 0; i < length; i++)
        if (at[i] != pattern[i]) return FALSE;
    return TRUE;
}

/*
 * Locate BasepIsImageVersionOk in the loaded kernel32 by its prologue signature
 * (confirmed by the nearby NtMajorVersion read) and overwrite its entry with
 * "mov eax,1 ; ret 8" in a private copy-on-write page. Returns TRUE when the gate
 * was patched; a layout we do not positively recognise is left untouched and the
 * function returns FALSE (the caller reports it and still attempts the launch).
 */
static BOOL ExsRelaxImageVersionGate(void)
{
    static const WCHAR kKernel32[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    HMODULE k32 = GetModuleHandleW(kKernel32);
    BYTE   *base, *scan, *limit;
    DWORD   sizeOfImage, oldProtect;
    ULONG   i;

    if (k32 == NULL) return FALSE;
    base = (BYTE *)k32;

    /* SizeOfImage from the in-memory PE optional header: base+e_lfanew -> PE
       header; optional header at PE+0x18; SizeOfImage at its offset 0x38. */
    sizeOfImage = *(DWORD *)(base + *(DWORD *)(base + 0x3C) + 0x18 + 0x38);
    if (sizeOfImage == 0 || sizeOfImage > 0x04000000) return FALSE;   /* sanity bound  */
    limit = base + sizeOfImage - sizeof(kExsBivoSignature);

    for (scan = base; scan < limit; scan++) {
        BYTE *a, *anchorLimit;
        BOOL  anchored = FALSE;
        if (!ExsBytesMatch(scan, kExsBivoSignature, sizeof(kExsBivoSignature)))
            continue;
        anchorLimit = scan + 0x30;
        if (anchorLimit > limit) anchorLimit = limit;
        for (a = scan; a + sizeof(kExsBivoAnchor) <= anchorLimit; a++)
            if (ExsBytesMatch(a, kExsBivoAnchor, sizeof(kExsBivoAnchor))) { anchored = TRUE; break; }
        if (!anchored) continue;

        if (VirtualProtect(scan, sizeof(kExsBivoPatch), 0x40 /* PAGE_EXECUTE_READWRITE */, &oldProtect)) {
            for (i = 0; i < sizeof(kExsBivoPatch); i++) scan[i] = kExsBivoPatch[i];
            VirtualProtect(scan, sizeof(kExsBivoPatch), oldProtect, &oldProtect);
            FlushInstructionCache(GetCurrentProcess(), scan, sizeof(kExsBivoPatch));
            return TRUE;
        }
        return FALSE;
    }
    return FALSE;
}

/*==========================================================================
  The layer the programs the target starts inherit (see THE PROGRAMS THE
  TARGET STARTS).
==========================================================================*/
/* The running Windows' own version, which no process can change: the kernel
   keeps it in KUSER_SHARED_DATA (NtMajorVersion, NtMinorVersion). */
#define EXS_SHARED_NT_MAJOR_VERSION (*(const volatile ULONG *)0x7FFE026Cu)
#define EXS_SHARED_NT_MINOR_VERSION (*(const volatile ULONG *)0x7FFE0270u)
#define EXS_LAYER_NAME_CAPACITY     32

/*
 * Set __COMPAT_LAYER, in the environment the target inherits, to the Windows
 * XP layer that names exactly the chosen version, or remove it when no layer
 * does or when the version is the running Windows' own. `newerNt`: every
 * program the target starts may see a newer one that it needs. Reports which.
 */
static void ExsHandDownVersionLayer(const EXS_SPOOF_VERSION *version, BOOL newerNt)
{
    static const WCHAR kLayerVariable[] = EX_LAYER_VARIABLE_INITIALIZER;
    EX_LAYER_REQUEST flags = { 0, 0, 0, NULL };
    const EX_VERSION_LAYER *layer = ExLayerForVersion(version->majorVersion, version->minorVersion,
                                                      version->buildNumber, version->servicePackMajor);
    BOOL runningWindowsOwn = (version->majorVersion == EXS_SHARED_NT_MAJOR_VERSION &&
                              version->minorVersion == EXS_SHARED_NT_MINOR_VERSION);
    WCHAR layerName[EXS_LAYER_NAME_CAPACITY];

    if (layer == NULL || runningWindowsOwn) {
        SetEnvironmentVariableW(kLayerVariable, NULL);
        ExsPrint(runningWindowsOwn
                 ? "ExSpoof: the running Windows' own version -- the programs it starts are not given another.\r\n"
                 : "ExSpoof: no Windows layer names this version -- only the program itself sees it.\r\n");
        return;
    }
    flags.newerNt = newerNt;
    ExLayerBuildPropagatedValue(&flags, layer, layerName, EXS_LAYER_NAME_CAPACITY);
    if (SetEnvironmentVariableW(kLayerVariable, layerName)) {
        ExsPrint("ExSpoof: the programs it starts inherit the compatibility layer ");
        ExsPrint(layer->name);
        ExsPrint(newerNt ? ", or see the newer Windows they were made for (__COMPAT_LAYER).\r\n"
                         : " (__COMPAT_LAYER).\r\n");
    } else {
        ExsPrint("ExSpoof: warning -- could not set __COMPAT_LAYER; only the program itself is given the version.\r\n");
    }
}

/*==========================================================================
  /newer: the version for the target, by its file.
==========================================================================*/
#define EXS_TARGET_PATH_CAPACITY    600

/*
 * The file the target's command line begins with: its first token without
 * quotation marks, found the way a program is (in the folders of the search
 * path, ".exe" added). The token itself when it is not found: whatever is wrong
 * with it, CreateProcess will say so.
 */
static void ExsFindTargetFile(WCHAR *targetCommandLine, WCHAR path[EXS_TARGET_PATH_CAPACITY])
{
    static const WCHAR kExtension[] = { '.','e','x','e', 0 };
    WCHAR  name[EXS_TARGET_PATH_CAPACITY], *end = ExsSkipToken(targetCommandLine), *scan;
    ULONG  length = 0, i;
    DWORD  found;

    for (scan = targetCommandLine; scan < end && length + 1 < EXS_TARGET_PATH_CAPACITY; scan++)
        if (*scan != '"') name[length++] = *scan;
    name[length] = 0;
    found = SearchPathW(NULL, name, kExtension, EXS_TARGET_PATH_CAPACITY, path, NULL);
    if (found == 0 || found >= EXS_TARGET_PATH_CAPACITY) for (i = 0; i <= length; i++) path[i] = name[i];
}

/* Say what has been chosen, and why. */
static void ExsPrintChoice(const EXS_CHOICE *choice)
{
    ExsPrint("ExSpoof: chosen: ");
    ExsPrint(kExVerPresets[choice->PresetIndex].displayName);
    if (choice->Needs.Library[0] != 0) {
        ExsPrint(" -- it needs ");
        ExsPrint(choice->Needs.Library);
        if (choice->Needs.Function[0] != 0) { ExsPrint("'s "); ExsPrint(choice->Needs.Function); }
        ExsPrint(", which came with Windows ");
    } else if (choice->Needs.Major != 0) {
        ExsPrint(" -- it was made for Windows ");
    } else {
        ExsPrint(".\r\n");
        return;
    }
    ExsPrintUnsigned(choice->Needs.Major); ExsPrint(".");
    ExsPrintUnsigned(choice->Needs.Minor); ExsPrint(" or later.\r\n");
}

/*
 * Fill in options->version for the target. FALSE: the target gets none -- a
 * program for DOS or 16-bit Windows, which runs in a program of Windows' own.
 * Does not return for a program that no version would help to run here.
 */
static BOOL ExsChooseVersion(EXS_OPTIONS *options, WCHAR *targetCommandLine, const char *installerOption)
{
    static EXS_CHOICE choice;
    WCHAR path[EXS_TARGET_PATH_CAPACITY];
    const EX_VER_PRESET *preset;

    choice.PresetIndex = options->atLeast;
    choice.Needs.Kind  = ExsProgramForWindows;
    if (installerOption == NULL || installerOption[1] == 'i') {      /* (a patch says nothing about it) */
        ExsFindTargetFile(targetCommandLine, path);
        ExsChooseWindows(path, options->atLeast, &choice);
    }
    if (choice.Needs.Kind == ExsProgramForOtherProcessor) {
        ExsPrint("ExSpoof: it is for another processor (a 64-bit program?), this Windows cannot run it.\r\n");
        ExsReport(ExsReportFailed, EXS_ERROR_WRONG_PROCESSOR);
        ExitProcess(4);
    }
    if (choice.Needs.Kind == ExsProgramForDos) {
        ExsPrint("ExSpoof: a program for DOS or 16-bit Windows -- started as it is.\r\n");
        return FALSE;
    }
    ExsPrintChoice(&choice);
    preset = &kExVerPresets[choice.PresetIndex];
    options->version.majorVersion     = preset->major;
    options->version.minorVersion     = preset->minor;
    options->version.buildNumber      = (USHORT)preset->build;
    options->version.servicePackMajor = (USHORT)preset->servicePack;
    if (g_report != NULL) g_report->PresetIndex = choice.PresetIndex;
    return TRUE;
}

/*==========================================================================
  Program entry point.
==========================================================================*/
void start(void)
{
    /* Windows XP SP3 defaults; overridable from the command line. */
    EXS_OPTIONS options = { { 5u, 1u, 2600u, 3u, 2u }, FALSE, EX_VER_PRESET_DEFAULT, FALSE };

    WCHAR  *commandLine;
    WCHAR  *cursor;
    /* CreateProcessW may write into lpCommandLine (it NUL-terminates the program
       path), so the target command line must live in writable memory of our own,
       not in the read-only tail of GetCommandLineW's buffer. */
    static WCHAR targetCommandLine[EXS_COMMAND_LINE_CAPACITY];
    const char *installerOption;
    ULONG  targetLength, prefixLength = 0;
    EXS_STARTUPINFOW        startupInfo, ownStartupInfo;
    EXS_PROCESS_INFORMATION processInfo;
    PROCESS_BASIC_INFORMATION basicInfo;
    PFN_NtQueryInformationProcess queryProcess;
    HMODULE ntdllModule;
    NTSTATUS status;
    BOOL    givesVersion = TRUE;
    DWORD   exitCode = 0, error;
    ULONG   i;

    ExsOpenLogFile();

    /* 1) Split our own program name and any options off the command line; the
          remainder is the target's command line, which we copy verbatim into a
          private writable buffer for CreateProcessW. */
    commandLine = GetCommandLineW();
    cursor = ExsSkipToken(commandLine);         /* skip "ExSpoof.exe"           */
    while (ExsParseOption(&cursor, &options)) { /* consume leading /options     */ }
    if (g_report != NULL) g_report->PresetIndex = -1;
    cursor = ExsSkipSpaces(cursor);
    if (*cursor == 0) {
        ExsPrint("ExSpoof: no program specified.\r\n"
                 "Usage: ExSpoof [/newer] [/osver:5.1.2600] [/sp:3] [/platform:2] [/newconsole] [/quiet] "
                 "<program or .msi> [args...]\r\n");
        ExitProcess(2);
    }

    installerOption = ExsInstallerOption(cursor);
    if (installerOption != NULL) {
        prefixLength = ExsInstallerCommand(installerOption, targetCommandLine, EXS_COMMAND_LINE_CAPACITY - 1);
        ExsPrint("ExSpoof: a Windows Installer file -- msiexec.exe installs it.\r\n");
    }
    targetLength = 0;
    while (cursor[targetLength] != 0 && prefixLength + targetLength < EXS_COMMAND_LINE_CAPACITY - 1) {
        targetCommandLine[prefixLength + targetLength] = cursor[targetLength];
        targetLength++;
    }
    targetCommandLine[prefixLength + targetLength] = 0;

    /* 2) Resolve NtQueryInformationProcess (always present in ntdll). */
    {
        static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
        ntdllModule = GetModuleHandleW(ntdllName);
    }
    queryProcess = (PFN_NtQueryInformationProcess)
                   (ntdllModule ? GetProcAddress(ntdllModule, "NtQueryInformationProcess") : NULL);
    if (queryProcess == NULL) {
        ExsPrint("ExSpoof: ntdll!NtQueryInformationProcess unavailable.\r\n");
        ExitProcess(3);
    }

    /* 2b) Relax this launcher's subsystem-version gate so CreateProcessW can start
          an XP-era (5.1-subsystem) image such as Office 2010's setup.exe; without
          this the launch fails on Windows 2000 with ERROR_BAD_EXE_FORMAT. (Before
          a package is looked at: that brings user32 here, and with it ExCompat,
          which has a gate of its own for kernel32's -- unless it finds this one.) */
    if (ExsRelaxImageVersionGate())
        ExsPrint("ExSpoof: subsystem-version loader gate relaxed for this launcher.\r\n");
    else
        ExsPrint("ExSpoof: warning -- could not relax the loader gate; a 5.1 image may not start.\r\n");

    /* 2c) Windows XP's Side-by-Side process creation for the target: its
          manifest's assemblies and the Known DLLs its contexts redirect, as
          every process creation with ExCompat present gives them. */
    if (ExsBringSideBySideToTarget())
        ExsPrint("ExSpoof: side-by-side process creation in place for the target.\r\n");

    /* 2d) Which version it is to be, and Windows XP's way to give the programs the
          target starts the same one: the layer naming it, in the environment the
          target inherits. */
    if (options.choosesNewer)
        givesVersion = ExsChooseVersion(&options, cursor, installerOption);
    if (givesVersion) {
        ExsPrint("ExSpoof: launching target as Windows ");
        ExsPrintUnsigned(options.version.majorVersion); ExsPrint(".");
        ExsPrintUnsigned(options.version.minorVersion); ExsPrint(" build ");
        ExsPrintUnsigned(options.version.buildNumber);  ExsPrint(" SP ");
        ExsPrintUnsigned(options.version.servicePackMajor); ExsPrint("\r\n");
        ExsHandDownVersionLayer(&options.version, options.choosesNewer);
    }

    /* 3) Start the target suspended -- created but not yet running. */
    for (i = 0; i < sizeof(startupInfo); i++) ((BYTE *)&startupInfo)[i] = 0;
    for (i = 0; i < sizeof(processInfo); i++) ((BYTE *)&processInfo)[i] = 0;
    startupInfo.cb = sizeof(startupInfo);
    if (options.newConsole) {
        /* Started from a window: how the target's is to appear is said to us. */
        GetStartupInfoW(&ownStartupInfo);
        startupInfo.dwFlags     = ownStartupInfo.dwFlags & EXS_STARTF_USESHOWWINDOW;
        startupInfo.wShowWindow = ownStartupInfo.wShowWindow;
    }

    if (!CreateProcessW(NULL, targetCommandLine, NULL, NULL, TRUE,
                        EXS_CREATE_SUSPENDED | (options.newConsole ? EXS_CREATE_NEW_CONSOLE : 0),
                        NULL, NULL, &startupInfo, &processInfo)) {
        error = GetLastError();
        ExsPrint("ExSpoof: CreateProcess failed, error ");
        ExsPrintUnsigned(error); ExsPrint("\r\n");
        ExsReport(ExsReportFailed, error);
        ExitProcess(4);
    }

    /* 4) Locate the target's PEB and rewrite its version fields. */
    for (i = 0; i < sizeof(basicInfo); i++) ((BYTE *)&basicInfo)[i] = 0;
    status = queryProcess(processInfo.hProcess, ProcessBasicInformation,
                          &basicInfo, sizeof(basicInfo), NULL);
    if (!givesVersion) {
        /* (nothing to write) */
    } else if (status != 0 || basicInfo.PebBaseAddress == NULL) {
        ExsPrint("ExSpoof: could not read the target's PEB address.\r\n");
        /* Fall through and still run the target rather than leaving it stuck. */
    } else if (ExsPatchProcessVersion(processInfo.hProcess, basicInfo.PebBaseAddress, &options.version)) {
        ExsPrint("ExSpoof: version spoof applied to the target process.\r\n");
    } else {
        ExsPrint("ExSpoof: warning -- the version spoof was only partly applied.\r\n");
    }

    /* 4b) The version is meant for this run, whatever is remembered about a program
           of that name (exgiven.h). The event is there until we end. */
    {
        WCHAR eventName[EX_GIVEN_EVENT_NAME_CAPACITY];
        ExGivenEventName(processInfo.dwProcessId, eventName);
        if (givesVersion) CreateEventW(NULL, TRUE, FALSE, eventName);
    }

    /* 5) Run the target, wait for it, and surface its exit code as ours. */
    if (g_report != NULL) {
        ULONGLONG created = 0, ended, kernelTime, userTime;
        GetProcessTimes(processInfo.hProcess, &created, &ended, &kernelTime, &userTime);
        g_report->ProcessId      = processInfo.dwProcessId;
        g_report->ProcessCreated = created;
    }
    ExsReport(ExsReportStarted, 0);
    ResumeThread(processInfo.hThread);
    WaitForSingleObject(processInfo.hProcess, EXS_INFINITE);
    if (!GetExitCodeProcess(processInfo.hProcess, &exitCode)) exitCode = 0;

    CloseHandle(processInfo.hThread);
    CloseHandle(processInfo.hProcess);

    ExsPrint("ExSpoof: target exited with code ");
    ExsPrintUnsigned(exitCode); ExsPrint("\r\n");
    ExitProcess(exitCode);
}
