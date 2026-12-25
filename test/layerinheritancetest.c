/*===========================================================================
  layerinheritancetest.c -- LAYERINH.EXE / LAYERCON.EXE: on-target test of
                            Windows XP's compatibility-layer inheritance
                            through the __COMPAT_LAYER environment variable,
                            checked the same way on Windows XP and on
                            Windows 2000 with ExWrapper.

  WHAT WINDOWS XP DOES (reverse-engineered from XP SP3's apphelp.dll,
  shimeng.dll and kernel32.dll; include/exlayers.h has the details)
    * A program's layers are the ones its environment names in __COMPAT_LAYER
      plus the ones saved for its full path under AppCompatFlags\Layers.
      kernel32's CreateProcess asks apphelp (SdbGetMatchingExe) with the
      environment the new process will get -- the caller's block, or the
      caller's own environment when it passes none.
    * A process that got layers writes their names back into its own
      __COMPAT_LAYER (shimeng!SeiSetLayerEnvVar), so its children inherit
      them -- unless the value it inherited starts with '!'.
    * A program in the system directory, or directly in the Windows directory,
      gets no layers unless the value carries the '#' flag, and it removes the
      variable so its own children do not inherit it -- except cmd.exe, which
      keeps it for the programs a batch file starts (shimeng!SeiLayersCheck).
  On Windows 2000, ExSpoof names the layer of the version it gives a program
  in __COMPAT_LAYER, and ExCompat follows these rules (modules/excompat).

  HOW EACH PROCESS REPORTS WHAT IT SEES
    "LAYERINH /report TAG" (or LAYERCON, the same program without user32, so
    no AppInit DLL reaches it) writes one INFO line and exits with its view:
        view = variable state * 10000 + major * 1000 + minor * 100 + SP major
    variable state: 0 = no __COMPAT_LAYER, 1 = present, 2 = present and
    starting with '!'. Windows XP SP3 with the variable: 15103.
    "LAYERINH /spawn PROGRAM TAG" starts "PROGRAM /report TAG" with its own
    environment and exits with  own view * 100000 + the child's view.

  MODES
    LAYERINH /tree LAYERED GENUINE LAYERNAME
        run with a layer -- on Windows 2000 as
            ExSpoof /osver:5.1.2600 /sp:3 LAYERINH.EXE /tree 5103 5004 WINXPSP3
        on Windows XP after "set __COMPAT_LAYER=WIN2000" as
            LAYERINH.EXE /tree <WIN2000's version> 5103 WIN2000
        LAYERED and GENUINE are the version parts of the views a layered and
        an unlayered process have (major*1000 + minor*100 + SP). Checks:
          self                    this process: layered, variable present
          gui-child-inherits      a child with this environment (none passed)
          console-child-inherits  the same, a child without user32
          gui-child-block-without a child given this environment without the
                                  variable (Unicode block): genuine
          console-child-ansi-block-with
                                  a child without user32 given an ANSI block
                                  naming the layer: layered
          gui-child-block-with    a child given a Unicode block naming it
          bang-flag               "!LAYER": layered, the value kept as given
          system-dir-child        a copy in the system directory: genuine,
                                  and the variable removed
          system-dir-grandchild   that copy's own child: genuine
          console-system-dir-child a copy without user32 in the system
                                  directory: genuine, variable removed
          hash-flag-system-dir    the system directory copy given "#LAYER":
                                  the variable passed on, but the version
                                  genuine (Windows XP hooks no module in the
                                  system directory)
          windows-dir-child       a copy directly in the Windows directory:
                                  genuine, variable removed
          hash-flag-windows-dir   that copy given "#LAYER": layered
          windows-subdir-child    a copy in a folder under the Windows
                                  directory: layered
          cmd-keeps-variable      cmd.exe /c "LAYERINH /report": cmd.exe is
                                  not layered but its child is
          registry-layer-propagates
                                  a copy in the temporary folder with a layer
                                  saved for its long path under
                                  HKLM\...\AppCompatFlags\Layers, started by
                                  its short path without the variable:
                                  layered and the variable set for its child,
                                  which is layered
    LAYERINH /plain GENUINE
        run without a layer: this process and its children see the genuine
        version and no variable.

  The copies (LAYERSYS.EXE, LAYERCSY.EXE, LAYERWIN.EXE, LAYERDIR\LAYERSUB.EXE,
  LAYERREG.EXE) and the registry value are removed again at the end. The
  system, Windows and temporary directories are asked of Windows
  (GetSystemDirectoryW, GetWindowsDirectoryW, GetTempPathW), never assumed.

  Windows XP SP3's answers (the WIN2000 layer, which presents 5.0.2195 with
  no service pack there; run with /tree 5000 5103 WIN2000): every check
  passes, the propagated value reading "Win2000 ".

  One "LAYERINH: PASS|FAIL|INFO <check> ..." line per check (console and
  COM1), "LAYERINH: RESULT pass=<n> fail=<m>" at the end; the exit code of
  /tree and /plain is the number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) BOOL    WINAPI GetVersionExW(PVOID);
__declspec(dllimport) DWORD   WINAPI GetEnvironmentVariableW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetEnvironmentStringsW(void);
__declspec(dllimport) BOOL    WINAPI FreeEnvironmentStringsW(LPWSTR);
__declspec(dllimport) INT     WINAPI WideCharToMultiByte(UINT, DWORD, LPCWSTR, INT, LPSTR, INT, LPCSTR, PBOOL);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) UINT    WINAPI GetWindowsDirectoryW(LPWSTR, UINT);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) DWORD   WINAPI GetLongPathNameW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI CreateDirectoryW(LPCWSTR, PVOID);
__declspec(dllimport) BOOL    WINAPI RemoveDirectoryW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID,
                                                    LPCWSTR, PVOID, PVOID);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, PDWORD);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE, DWORD, PVOID);

#ifndef LAYERTEST_CONSOLE_ONLY
/* advapi32: the layer saved for a program's path. */
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID,
                                                     HANDLE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);
/* user32: linked so that AppInit_DLLs (ExCompat on Windows 2000) loads into
   LAYERINH, as into every program with user32; LAYERCON is built without it. */
__declspec(dllimport) int     WINAPI GetSystemMetrics(int);
#endif

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_WRITE_              0x40000000UL
#define OPEN_EXISTING_              3UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define INFINITE_                   0xFFFFFFFFUL
#define CREATE_UNICODE_ENVIRONMENT_ 0x00000400UL
#define CP_ACP_                     0U
#define HKEY_LOCAL_MACHINE_         ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_SET_VALUE_              0x0002UL
#define REG_SZ_                     1UL
#define SM_CLEANBOOT_               67
#define HEAP_ZERO_MEMORY_           0x00000008UL

/* The view a process reports (see the header). */
#define VIEW_VARIABLE_UNIT          10000UL   /* variable state digit        */
#define VIEW_VARIABLE_PRESENT       1UL
#define VIEW_VARIABLE_BANG          2UL       /* present, starts with '!'    */
#define SPAWN_VIEW_UNIT             100000UL  /* own view in a /spawn answer */

#define PATH_CAPACITY               300
#define COMMAND_CAPACITY            900
#define LAYER_VALUE_CAPACITY        300
#define ENVIRONMENT_CAPACITY_CHARS  32768     /* the largest Windows allows  */

static const WCHAR kLayerVariable[] = L"__COMPAT_LAYER";

typedef struct {
    DWORD dwOSVersionInfoSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformId;
    WCHAR szCSDVersion[128];
    WORD  wServicePackMajor;
    WORD  wServicePackMinor;
    WORD  wSuiteMask;
    BYTE  wProductType;
    BYTE  wReserved;
} TEST_OSVERSIONINFOEXW;

typedef struct {
    DWORD  cb;
    LPWSTR lpReserved, lpDesktop, lpTitle;
    DWORD  dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD   wShowWindow, cbReserved2;
    BYTE  *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} TEST_STARTUPINFOW;

typedef struct {
    HANDLE hProcess, hThread;
    DWORD  dwProcessId, dwThreadId;
} TEST_PROCESS_INFORMATION;

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other on-target tests).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
#ifndef LAYERTEST_CONSOLE_ONLY
static int   g_passed, g_failed;              /* the parent's check tally */
#endif

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = L"COM1";
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE_) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE_) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitUnsigned(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

/* A wide string, its characters above ASCII shown as '?' (a value or a path
   is only ever shown, never parsed back). */
static void EmitWide(LPCWSTR text)
{
    char narrow[2] = { 0, 0 };
    for (; *text != 0; text++) {
        narrow[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(narrow);
    }
}

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static ULONG WideLength(LPCWSTR text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

static void CopyWide(WCHAR *target, LPCWSTR source)
{
    while ((*target++ = *source++) != 0) { }
}

static void AppendWide(WCHAR *target, LPCWSTR source)
{
    CopyWide(target + WideLength(target), source);
}

static WCHAR UpperAscii(WCHAR c)
{
    return (c >= 'a' && c <= 'z') ? (WCHAR)(c - ('a' - 'A')) : c;
}

#ifndef LAYERTEST_CONSOLE_ONLY
/* Whether an environment entry ("NAME=value") is the layer variable. Names
   compare without regard to case, as Windows compares them. */
static BOOL EntryIsLayerVariable(LPCWSTR entry)
{
    ULONG i;
    for (i = 0; kLayerVariable[i] != 0; i++)
        if (UpperAscii(entry[i]) != UpperAscii(kLayerVariable[i])) return FALSE;
    return entry[i] == '=';
}
#endif

#ifndef LAYERTEST_CONSOLE_ONLY
/* Parse an unsigned decimal number at *cursor, skipping leading blanks
   (the /tree and /plain modes' numbers). */
static DWORD ParseUnsigned(LPCWSTR *cursor)
{
    LPCWSTR scan = *cursor;
    DWORD value = 0;
    while (*scan == ' ' || *scan == '\t') scan++;
    while (*scan >= '0' && *scan <= '9') value = value * 10 + (DWORD)(*scan++ - '0');
    *cursor = scan;
    return value;
}
#endif

/* Copy the next blank-separated token at *cursor into token (quotes are not
   needed for the tokens this program reads). */
static void ParseToken(LPCWSTR *cursor, WCHAR *token, ULONG capacity)
{
    LPCWSTR scan = *cursor;
    ULONG length = 0;
    while (*scan == ' ' || *scan == '\t') scan++;
    while (*scan != 0 && *scan != ' ' && *scan != '\t' && length + 1 < capacity) token[length++] = *scan++;
    token[length] = 0;
    *cursor = scan;
}

/* The command line after the program's own (possibly quoted) name. */
static LPCWSTR ArgumentsAfterProgramName(void)
{
    LPCWSTR scan = GetCommandLineW();
    BOOL insideQuotes = FALSE;
    while (*scan == ' ' || *scan == '\t') scan++;
    for (; *scan != 0; scan++) {
        if (*scan == '"') { insideQuotes = !insideQuotes; continue; }
        if (!insideQuotes && (*scan == ' ' || *scan == '\t')) break;
    }
    return scan;
}

/* Case-insensitive test of whether the arguments start with an ASCII switch,
   advancing past it when they do. */
static BOOL TakeSwitch(LPCWSTR *cursor, const char *switchText)
{
    LPCWSTR scan = *cursor;
    ULONG i;
    while (*scan == ' ' || *scan == '\t') scan++;
    for (i = 0; switchText[i] != 0; i++)
        if (UpperAscii(scan[i]) != UpperAscii((WCHAR)(unsigned char)switchText[i])) return FALSE;
    if (scan[i] != 0 && scan[i] != ' ' && scan[i] != '\t') return FALSE;
    *cursor = scan + i;
    return TRUE;
}

/*---------------------------------------------------------------------------
  What this process sees.
---------------------------------------------------------------------------*/
/* The version part of a view: major*1000 + minor*100 + service pack major. */
static DWORD CurrentVersionCode(DWORD *build)
{
    TEST_OSVERSIONINFOEXW info;
    ULONG i;
    for (i = 0; i < sizeof(info); i++) ((BYTE *)&info)[i] = 0;
    info.dwOSVersionInfoSize = sizeof(info);
    if (!GetVersionExW(&info)) return 0;
    if (build != NULL) *build = info.dwBuildNumber & 0xFFFF;
    return info.dwMajorVersion * 1000 + info.dwMinorVersion * 100 + info.wServicePackMajor;
}

/* The variable state digit of a view, with the value itself in value. */
static DWORD CurrentVariableState(WCHAR *value, DWORD capacity)
{
    DWORD length = GetEnvironmentVariableW(kLayerVariable, value, capacity);
    if (length == 0 || length >= capacity) { value[0] = 0; return 0; }
    return value[0] == '!' ? VIEW_VARIABLE_BANG : VIEW_VARIABLE_PRESENT;
}

/* This process's whole view, announced as "INFO <tag> ..." when tag is given. */
static DWORD CurrentView(LPCWSTR tag)
{
    WCHAR value[LAYER_VALUE_CAPACITY];
    DWORD build = 0;
    DWORD versionCode = CurrentVersionCode(&build);
    DWORD variableState = CurrentVariableState(value, LAYER_VALUE_CAPACITY);
    if (tag != NULL) {
        Emit("LAYERINH: INFO "); EmitWide(tag);
        Emit(" version="); EmitUnsigned(versionCode / 1000); Emit(".");
        EmitUnsigned((versionCode / 100) % 10); Emit("."); EmitUnsigned(build);
        Emit(" sp="); EmitUnsigned(versionCode % 100);
        Emit(" variable=\""); EmitWide(value); Emit("\"");
        Emit(variableState == 0 ? " (none)\r\n" : "\r\n");
    }
    return variableState * VIEW_VARIABLE_UNIT + versionCode;
}

/*---------------------------------------------------------------------------
  Starting children.
---------------------------------------------------------------------------*/
/*
 * Start "PROGRAM ARGUMENTS" (PROGRAM quoted) with the given environment block
 * (NULL: this process's own) and return its exit code, or (DWORD)-1 when it
 * could not be started.
 */
static DWORD RunChild(LPCWSTR program, LPCWSTR arguments, PVOID environment, BOOL unicodeEnvironment)
{
    WCHAR commandLine[COMMAND_CAPACITY];
    TEST_STARTUPINFOW startupInfo;
    TEST_PROCESS_INFORMATION processInfo;
    DWORD exitCode = (DWORD)-1;
    ULONG i;

    commandLine[0] = '"'; commandLine[1] = 0;
    AppendWide(commandLine, program);
    AppendWide(commandLine, L"\" ");
    AppendWide(commandLine, arguments);

    for (i = 0; i < sizeof(startupInfo); i++) ((BYTE *)&startupInfo)[i] = 0;
    for (i = 0; i < sizeof(processInfo); i++) ((BYTE *)&processInfo)[i] = 0;
    startupInfo.cb = sizeof(startupInfo);
    if (!CreateProcessW(NULL, commandLine, NULL, NULL, FALSE,
                        unicodeEnvironment ? CREATE_UNICODE_ENVIRONMENT_ : 0,
                        environment, NULL, &startupInfo, &processInfo)) {
        Emit("LAYERINH: INFO could not start "); EmitWide(program);
        Emit(" error="); EmitUnsigned(GetLastError()); Emit("\r\n");
        return (DWORD)-1;
    }
    WaitForSingleObject(processInfo.hProcess, INFINITE_);
    if (!GetExitCodeProcess(processInfo.hProcess, &exitCode)) exitCode = (DWORD)-1;
    CloseHandle(processInfo.hThread);
    CloseHandle(processInfo.hProcess);
    return exitCode;
}

#ifndef LAYERTEST_CONSOLE_ONLY
/*
 * A Unicode environment block: this process's environment without
 * __COMPAT_LAYER, followed by "__COMPAT_LAYER=<layerValue>" when layerValue is
 * not NULL. Allocated from the process heap (the caller frees it).
 */
static WCHAR *BuildUnicodeEnvironment(LPCWSTR layerValue)
{
    LPWSTR current = GetEnvironmentStringsW();
    WCHAR *block = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_,
                                      ENVIRONMENT_CAPACITY_CHARS * 2 * sizeof(WCHAR));
    ULONG used = 0;
    LPCWSTR entry;

    if (block == NULL || current == NULL) {
        if (current != NULL) FreeEnvironmentStringsW(current);
        return block;
    }
    for (entry = current; *entry != 0; entry += WideLength(entry) + 1) {
        ULONG length = WideLength(entry);
        if (EntryIsLayerVariable(entry)) continue;
        if (used + length + 2 >= ENVIRONMENT_CAPACITY_CHARS) break;
        CopyWide(block + used, entry);
        used += length + 1;
    }
    FreeEnvironmentStringsW(current);
    if (layerValue != NULL) {
        CopyWide(block + used, kLayerVariable);
        used += WideLength(kLayerVariable);
        block[used++] = '=';
        CopyWide(block + used, layerValue);
        used += WideLength(layerValue) + 1;
    }
    block[used] = 0;                              /* the block's final NUL */
    return block;
}

/* The same block in the system's ANSI code page (a program passing an ANSI
   block to CreateProcessW without CREATE_UNICODE_ENVIRONMENT). */
static char *BuildAnsiEnvironment(LPCWSTR layerValue)
{
    WCHAR *unicodeBlock = BuildUnicodeEnvironment(layerValue);
    char  *ansiBlock;
    ULONG  unicodeChars = 0, written;
    if (unicodeBlock == NULL) return NULL;
    while (unicodeBlock[unicodeChars] != 0 || unicodeBlock[unicodeChars + 1] != 0) unicodeChars++;
    unicodeChars += 2;                            /* last entry's NUL + the block's */
    ansiBlock = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, unicodeChars * 2 + 2);
    if (ansiBlock != NULL) {
        written = (ULONG)WideCharToMultiByte(CP_ACP_, 0, unicodeBlock, (INT)unicodeChars,
                                             ansiBlock, (INT)(unicodeChars * 2), NULL, NULL);
        if (written == 0) { HeapFree(GetProcessHeap(), 0, ansiBlock); ansiBlock = NULL; }
    }
    HeapFree(GetProcessHeap(), 0, unicodeBlock);
    return ansiBlock;
}
#endif

/*---------------------------------------------------------------------------
  Checks.
---------------------------------------------------------------------------*/
#ifndef LAYERTEST_CONSOLE_ONLY
static void Check(const char *name, DWORD seen, DWORD expected)
{
    BOOL passed = (seen == expected);
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "LAYERINH: PASS " : "LAYERINH: FAIL ");
    Emit(name); Emit(" view="); EmitUnsigned(seen);
    Emit(" expected="); EmitUnsigned(expected); Emit("\r\n");
}
#endif

/* The view of "PROGRAM /report TAG" started with the given environment. */
static DWORD ChildView(LPCWSTR program, LPCWSTR tag, PVOID environment, BOOL unicodeEnvironment)
{
    WCHAR arguments[PATH_CAPACITY];
    CopyWide(arguments, L"/report ");
    AppendWide(arguments, tag);
    return RunChild(program, arguments, environment, unicodeEnvironment);
}

#ifndef LAYERTEST_CONSOLE_ONLY
/* Directory of this program (with its trailing backslash) and its sibling. */
static void ProgramDirectory(WCHAR *directory)
{
    ULONG i, cut = 0;
    GetModuleFileNameW(NULL, directory, PATH_CAPACITY);
    for (i = 0; directory[i] != 0; i++) if (directory[i] == '\\') cut = i + 1;
    directory[cut] = 0;
}

static void SiblingPath(WCHAR *path, LPCWSTR fileName)
{
    ProgramDirectory(path);
    AppendWide(path, fileName);
}

/* "<folder>\<fileName>", the folder given without its trailing backslash. */
static void JoinPath(WCHAR *path, LPCWSTR folder, LPCWSTR fileName)
{
    CopyWide(path, folder);
    if (path[0] != 0 && path[WideLength(path) - 1] != '\\') AppendWide(path, L"\\");
    AppendWide(path, fileName);
}

static const WCHAR kLayersKey[] =
    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers";

/* Save (layerName != NULL) or remove the layer for a program's full path. */
static BOOL SetSavedLayer(LPCWSTR programPath, LPCWSTR layerName)
{
    HANDLE key = NULL;
    DWORD disposition = 0;
    LONG status = RegCreateKeyExW(HKEY_LOCAL_MACHINE_, kLayersKey, 0, NULL, 0, KEY_SET_VALUE_,
                                  NULL, &key, &disposition);
    if (status != 0) return FALSE;
    if (layerName != NULL)
        status = RegSetValueExW(key, programPath, 0, REG_SZ_, (const BYTE *)layerName,
                                (WideLength(layerName) + 1) * sizeof(WCHAR));
    else
        status = RegDeleteValueW(key, programPath);
    RegCloseKey(key);
    return status == 0;
}

/*
 * /tree LAYERED GENUINE LAYERNAME: the layered parent (see the header).
 */
static void RunTree(LPCWSTR arguments)
{
    DWORD layered = ParseUnsigned(&arguments);
    DWORD genuine = ParseUnsigned(&arguments);
    DWORD layeredView = VIEW_VARIABLE_PRESENT * VIEW_VARIABLE_UNIT + layered;
    /* The paths are static: together they would exceed the one stack page a
       freestanding build may use without stack probes, and the test is
       single-threaded. */
    static WCHAR layerName[64], bangValue[80], hashValue[80];
    static WCHAR guiProgram[PATH_CAPACITY], consoleProgram[PATH_CAPACITY];
    static WCHAR systemDirectory[PATH_CAPACITY], windowsDirectory[PATH_CAPACITY];
    static WCHAR systemCopy[PATH_CAPACITY], systemConsoleCopy[PATH_CAPACITY];
    static WCHAR windowsCopy[PATH_CAPACITY], windowsSubfolder[PATH_CAPACITY];
    static WCHAR windowsSubfolderCopy[PATH_CAPACITY], registryCopy[PATH_CAPACITY];
    static WCHAR commandProcessor[PATH_CAPACITY], spawnArguments[COMMAND_CAPACITY];
    static WCHAR registryLongPath[PATH_CAPACITY];
    WCHAR *unicodeBlock;
    char  *ansiBlock;

    ParseToken(&arguments, layerName, 64);
    SiblingPath(guiProgram, L"LAYERINH.EXE");
    SiblingPath(consoleProgram, L"LAYERCON.EXE");
    GetSystemDirectoryW(systemDirectory, PATH_CAPACITY);
    GetWindowsDirectoryW(windowsDirectory, PATH_CAPACITY);

    Emit("LAYERINH: INFO tree layer="); EmitWide(layerName);
    Emit(" layered="); EmitUnsigned(layered); Emit(" genuine="); EmitUnsigned(genuine); Emit("\r\n");

    Check("self", CurrentView(L"self"), layeredView);
    Check("gui-child-inherits", ChildView(guiProgram, L"gui-child-inherits", NULL, FALSE), layeredView);
    Check("console-child-inherits",
          ChildView(consoleProgram, L"console-child-inherits", NULL, FALSE), layeredView);

    unicodeBlock = BuildUnicodeEnvironment(NULL);
    Check("gui-child-block-without",
          ChildView(guiProgram, L"gui-child-block-without", unicodeBlock, TRUE), genuine);
    if (unicodeBlock != NULL) HeapFree(GetProcessHeap(), 0, unicodeBlock);

    ansiBlock = BuildAnsiEnvironment(layerName);
    Check("console-child-ansi-block-with",
          ChildView(consoleProgram, L"console-child-ansi-block-with", ansiBlock, FALSE), layeredView);
    if (ansiBlock != NULL) HeapFree(GetProcessHeap(), 0, ansiBlock);

    unicodeBlock = BuildUnicodeEnvironment(layerName);
    Check("gui-child-block-with",
          ChildView(guiProgram, L"gui-child-block-with", unicodeBlock, TRUE), layeredView);
    if (unicodeBlock != NULL) HeapFree(GetProcessHeap(), 0, unicodeBlock);

    CopyWide(bangValue, L"!"); AppendWide(bangValue, layerName);
    unicodeBlock = BuildUnicodeEnvironment(bangValue);
    Check("bang-flag", ChildView(guiProgram, L"bang-flag", unicodeBlock, TRUE),
          VIEW_VARIABLE_BANG * VIEW_VARIABLE_UNIT + layered);
    if (unicodeBlock != NULL) HeapFree(GetProcessHeap(), 0, unicodeBlock);

    /* Copies in the system directory: the GUI program and the console one. */
    JoinPath(systemCopy, systemDirectory, L"LAYERSYS.EXE");
    JoinPath(systemConsoleCopy, systemDirectory, L"LAYERCSY.EXE");
    if (CopyFileW(guiProgram, systemCopy, FALSE)) {
        Check("system-dir-child", ChildView(systemCopy, L"system-dir-child", NULL, FALSE), genuine);
        CopyWide(spawnArguments, L"/spawn \"");
        AppendWide(spawnArguments, guiProgram);
        AppendWide(spawnArguments, L"\" system-dir-grandchild");
        Check("system-dir-grandchild", RunChild(systemCopy, spawnArguments, NULL, FALSE),
              genuine * SPAWN_VIEW_UNIT + genuine);
        CopyWide(hashValue, L"#"); AppendWide(hashValue, layerName);
        unicodeBlock = BuildUnicodeEnvironment(hashValue);
        Check("hash-flag-system-dir",
              ChildView(systemCopy, L"hash-flag-system-dir", unicodeBlock, TRUE),
              VIEW_VARIABLE_PRESENT * VIEW_VARIABLE_UNIT + genuine);
        if (unicodeBlock != NULL) HeapFree(GetProcessHeap(), 0, unicodeBlock);
        DeleteFileW(systemCopy);
    } else {
        Check("system-dir-copy", GetLastError(), 0);
    }
    if (CopyFileW(consoleProgram, systemConsoleCopy, FALSE)) {
        Check("console-system-dir-child",
              ChildView(systemConsoleCopy, L"console-system-dir-child", NULL, FALSE), genuine);
        DeleteFileW(systemConsoleCopy);
    } else {
        Check("system-dir-console-copy", GetLastError(), 0);
    }

    /* Directly in the Windows directory, and in a folder under it. */
    JoinPath(windowsCopy, windowsDirectory, L"LAYERWIN.EXE");
    if (CopyFileW(guiProgram, windowsCopy, FALSE)) {
        Check("windows-dir-child", ChildView(windowsCopy, L"windows-dir-child", NULL, FALSE), genuine);
        CopyWide(hashValue, L"#"); AppendWide(hashValue, layerName);
        unicodeBlock = BuildUnicodeEnvironment(hashValue);
        Check("hash-flag-windows-dir",
              ChildView(windowsCopy, L"hash-flag-windows-dir", unicodeBlock, TRUE), layeredView);
        if (unicodeBlock != NULL) HeapFree(GetProcessHeap(), 0, unicodeBlock);
        DeleteFileW(windowsCopy);
    } else {
        Check("windows-dir-copy", GetLastError(), 0);
    }
    JoinPath(windowsSubfolder, windowsDirectory, L"LAYERDIR");
    CreateDirectoryW(windowsSubfolder, NULL);
    JoinPath(windowsSubfolderCopy, windowsSubfolder, L"LAYERSUB.EXE");
    if (CopyFileW(guiProgram, windowsSubfolderCopy, FALSE)) {
        Check("windows-subdir-child",
              ChildView(windowsSubfolderCopy, L"windows-subdir-child", NULL, FALSE), layeredView);
        DeleteFileW(windowsSubfolderCopy);
    } else {
        Check("windows-subdir-copy", GetLastError(), 0);
    }
    RemoveDirectoryW(windowsSubfolder);

    /* cmd.exe keeps the variable for the programs it starts. */
    JoinPath(commandProcessor, systemDirectory, L"cmd.exe");
    CopyWide(spawnArguments, L"/c \"\"");
    AppendWide(spawnArguments, guiProgram);
    AppendWide(spawnArguments, L"\" /report cmd-grandchild\"");
    Check("cmd-keeps-variable", RunChild(commandProcessor, spawnArguments, NULL, FALSE), layeredView);

    /* A layer saved for a program's path reaches that program's children. The
       copy goes to the temporary folder: the program's own folder may be a
       read-only or full medium. */
    GetTempPathW(PATH_CAPACITY, registryCopy);
    AppendWide(registryCopy, L"LAYERREG.EXE");
    /* Saved under the copy's long path, as the Compatibility tab saves it and
       as Windows XP looks it up; started by the temporary folder's own
       (often short, "C:\DOCUME~1\...") path. */
    if (CopyFileW(guiProgram, registryCopy, FALSE) &&
        GetLongPathNameW(registryCopy, registryLongPath, PATH_CAPACITY) != 0 &&
        SetSavedLayer(registryLongPath, layerName)) {
        unicodeBlock = BuildUnicodeEnvironment(NULL);
        CopyWide(spawnArguments, L"/spawn \"");
        AppendWide(spawnArguments, guiProgram);
        AppendWide(spawnArguments, L"\" registry-layer-grandchild");
        Check("registry-layer-propagates", RunChild(registryCopy, spawnArguments, unicodeBlock, TRUE),
              layeredView * SPAWN_VIEW_UNIT + layeredView);
        if (unicodeBlock != NULL) HeapFree(GetProcessHeap(), 0, unicodeBlock);
    } else {
        Check("registry-layer-setup", GetLastError(), 0);
    }
    if (registryLongPath[0] != 0) SetSavedLayer(registryLongPath, NULL);
    DeleteFileW(registryCopy);
}

/*
 * /plain GENUINE: a process nobody layered, and its children.
 */
static void RunPlain(LPCWSTR arguments)
{
    DWORD genuine = ParseUnsigned(&arguments);
    WCHAR guiProgram[PATH_CAPACITY], consoleProgram[PATH_CAPACITY];
    SiblingPath(guiProgram, L"LAYERINH.EXE");
    SiblingPath(consoleProgram, L"LAYERCON.EXE");
    Check("plain-self", CurrentView(L"plain-self"), genuine);
    Check("plain-gui-child", ChildView(guiProgram, L"plain-gui-child", NULL, FALSE), genuine);
    Check("plain-console-child", ChildView(consoleProgram, L"plain-console-child", NULL, FALSE), genuine);
}
#endif /* !LAYERTEST_CONSOLE_ONLY */

/*
 * /spawn PROGRAM TAG: own view * 100000 + the view of "PROGRAM /report TAG"
 * started with this process's environment.
 */
static DWORD RunSpawn(LPCWSTR arguments)
{
    WCHAR program[PATH_CAPACITY], tag[64];
    LPCWSTR scan = arguments;
    ULONG length = 0;
    DWORD ownView, childView;

    while (*scan == ' ' || *scan == '\t') scan++;
    if (*scan == '"') {                          /* the program path is quoted */
        scan++;
        while (*scan != 0 && *scan != '"' && length + 1 < PATH_CAPACITY) program[length++] = *scan++;
        if (*scan == '"') scan++;
    } else {
        while (*scan != 0 && *scan != ' ' && length + 1 < PATH_CAPACITY) program[length++] = *scan++;
    }
    program[length] = 0;
    ParseToken(&scan, tag, 64);

    ownView = CurrentView(tag);
    childView = ChildView(program, tag, NULL, FALSE);
    return ownView * SPAWN_VIEW_UNIT + childView;
}

void start(void)
{
    LPCWSTR arguments = ArgumentsAfterProgramName();
    WCHAR tag[64];

#ifndef LAYERTEST_CONSOLE_ONLY
    (void)GetSystemMetrics(SM_CLEANBOOT_);       /* keep the user32 import */
#endif
    if (TakeSwitch(&arguments, "/report")) {
        ParseToken(&arguments, tag, 64);
        ExitProcess((UINT)CurrentView(tag[0] != 0 ? tag : L"report"));
    }
    if (TakeSwitch(&arguments, "/spawn"))
        ExitProcess((UINT)RunSpawn(arguments));
#ifndef LAYERTEST_CONSOLE_ONLY
    if (TakeSwitch(&arguments, "/tree")) {
        RunTree(arguments);
    } else if (TakeSwitch(&arguments, "/plain")) {
        RunPlain(arguments);
    } else {
        Emit("usage: LAYERINH /tree LAYERED GENUINE LAYERNAME | /plain GENUINE"
             " | /report TAG | /spawn PROGRAM TAG\r\n");
        ExitProcess(2);
    }
    Emit("LAYERINH: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\r\n");
    ExitProcess((UINT)g_failed);
#else
    Emit("usage: LAYERCON /report TAG | /spawn PROGRAM TAG\r\n");
    ExitProcess(2);
#endif
}
