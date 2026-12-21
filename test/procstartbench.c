/*===========================================================================
  procstartbench.c -- PROCBNCH.EXE: what starting a program costs on this
                      Windows, measured from inside it.

  WHY
  ---
  Every program that loads user32 also loads the DLLs named in AppInit_DLLs
  (user32's own initialisation does it). ExWrapper registers its resident,
  ExCompat.dll, there, and ExCompat starts ExKernel's Side-by-Side layer in
  every such process -- so a log-on, which starts a dozen programs (userinit,
  Explorer, the tray programs, the Run key), pays that cost a dozen times.
  This program measures it, so the cost can be compared with and without
  ExWrapper on the same machine and kept small.

  WHAT
  ----
  The program starts copies of itself and times them:

    * "kernel32" children: the copy exits at once. It loads only ntdll and
      kernel32 -- the cost of a process that never touches user32, the
      baseline;
    * "user32" children: the copy loads user32.dll (LoadLibraryW) and exits.
      Loading user32 runs its initialisation and with it the AppInit_DLLs,
      exactly as a window program's start does.

  For each kind it starts the copies one after the other (CreateProcessW, then
  WaitForSingleObject until the copy has exited), PROCBNCH_CHILDREN of them,
  and reports the average wall time of one start-to-exit, from the system's
  millisecond tick count (its 10-16 ms steps spread over the 20 starts). A copy's exit code is the number of modules (DLLs) it
  had loaded when it exited, from the loader's own list, so the report also
  says what a program carries because of user32 and its AppInit_DLLs.

  Output: one line per value on COM1 (and the console),
      "PROCBNCH: <kind> children=<n> average-us=<microseconds> modules=<n>",
  then, from one more user32 copy, "PROCBNCH: module <name>" for each module
  it had loaded, then "PROCBNCH: DONE". Nothing here depends on a path, a drive letter or a
  language: the copies are started from this program's own path, from
  GetModuleFileNameW.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD,
                                                    PVOID, LPCWSTR, PVOID, PVOID);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, PDWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);

#define STD_OUTPUT_HANDLE_       ((DWORD)-11)
#define GENERIC_WRITE_           0x40000000UL
#define OPEN_EXISTING_           3UL
#define INVALID_HANDLE_VALUE_    ((HANDLE)(LONG_PTR)-1)
#define INFINITE_                0xFFFFFFFFUL
#define MAX_PATH_                260
#define PROCBNCH_CHILDREN        20      /* copies started per kind             */
#define PROCBNCH_WARMUP_CHILDREN 2       /* started first and not counted: the
                                            first starts read the files from disk */

/* The two kinds of copy, by the switch on their command line. */
#define SWITCH_KERNEL32_CHILD    L" /child-kernel32"
#define SWITCH_USER32_CHILD      L" /child-user32"
#define SWITCH_USER32_LIST_CHILD L" /child-user32-list"

/* STARTUPINFOW and PROCESS_INFORMATION, as CreateProcessW takes them (x86). */
typedef struct {
    DWORD cb; LPWSTR reserved; LPWSTR desktop; LPWSTR title;
    DWORD x, y, xSize, ySize, xCountChars, yCountChars, fillAttribute, flags;
    WORD showWindow, reserved2; BYTE *reserved3; HANDLE stdInput, stdOutput, stdError;
} STARTUP_INFO_W;
typedef struct { HANDLE process; HANDLE thread; DWORD processId; DWORD threadId; } PROCESS_INFO;

/*---------------------------------------------------------------------------
  Output: COM1 (opened per line, as the other on-target tests do) + console
---------------------------------------------------------------------------*/
static char  g_line[256];
static DWORD g_lineLength;

static void FlushLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    DWORD written;
    HANDLE port = INVALID_HANDLE_VALUE_;
    int attempt;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), g_line, g_lineLength, &written, NULL);
    for (attempt = 0; attempt < 25 && port == INVALID_HANDLE_VALUE_; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port == INVALID_HANDLE_VALUE_) Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE_) {
        WriteFile(port, g_line, g_lineLength, &written, NULL);
        CloseHandle(port);
    }
    g_lineLength = 0;
}

static void Put(const char *text)
{
    while (*text != 0 && g_lineLength < sizeof(g_line) - 2) {
        g_line[g_lineLength++] = *text;
        if (*text++ == '\n') FlushLine();
    }
}

static void PutUnsigned(DWORD value)
{
    char digits[11];
    int position = 10;
    digits[position] = 0;
    do { digits[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Put(digits + position);
}

/*---------------------------------------------------------------------------
  The number of modules in this process's loader list: PEB (fs:[30h]) -> Ldr
  (+0Ch) -> InLoadOrderModuleList (+0Ch), a circular list headed there.
---------------------------------------------------------------------------*/
static DWORD LoadedModuleCount(void)
{
    BYTE *processEnvironmentBlock, *loaderData;
    void **head, **link;                         /* LIST_ENTRY: Flink first */
    DWORD count = 0;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(processEnvironmentBlock));
    loaderData = *(BYTE **)(processEnvironmentBlock + 0x0C);
    head = (void **)(loaderData + 0x0C);
    for (link = (void **)head[0]; link != head && count < 1000; link = (void **)link[0]) count++;
    return count;
}

/*---------------------------------------------------------------------------
  Report every module of this process by its base name, in load order:
  "PROCBNCH: module <name>". LDR_DATA_TABLE_ENTRY (x86, Windows 2000 and XP):
  InLoadOrderLinks at 0, BaseDllName (UNICODE_STRING) at 2Ch.
---------------------------------------------------------------------------*/
static void ReportLoadedModules(void)
{
    BYTE *processEnvironmentBlock, *loaderData;
    void **head, **link;
    DWORD count = 0;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(processEnvironmentBlock));
    loaderData = *(BYTE **)(processEnvironmentBlock + 0x0C);
    head = (void **)(loaderData + 0x0C);
    for (link = (void **)head[0]; link != head && count < 1000; link = (void **)link[0], count++) {
        const BYTE *entry = (const BYTE *)link;
        USHORT nameBytes = *(const USHORT *)(entry + 0x2C);
        const WCHAR *name = *(const WCHAR *const *)(entry + 0x30);
        char one[2] = { 0, 0 };
        USHORT index;
        Put("PROCBNCH: module ");
        for (index = 0; name != NULL && index < nameBytes / sizeof(WCHAR); index++) {
            one[0] = (name[index] > 0x20 && name[index] < 0x7F) ? (char)name[index] : '?';
            Put(one);
        }
        Put("\n");
    }
}

/* Does the command line end with the given switch? */
static BOOL CommandLineEndsWith(const WCHAR *commandLine, const WCHAR *ending)
{
    SIZE_T lineLength = 0, endingLength = 0, index;
    while (commandLine[lineLength] != 0) lineLength++;
    while (ending[endingLength] != 0) endingLength++;
    if (lineLength < endingLength) return FALSE;
    for (index = 0; index < endingLength; index++)
        if (commandLine[lineLength - endingLength + index] != ending[index]) return FALSE;
    return TRUE;
}

/*---------------------------------------------------------------------------
  Start one copy of this program with the given switch and wait for it to end.
  Returns the copy's exit code (its module count), or 0 when it did not start.
---------------------------------------------------------------------------*/
static DWORD RunOneChild(const WCHAR *programPath, const WCHAR *childSwitch)
{
    WCHAR commandLine[MAX_PATH_ + 40];
    STARTUP_INFO_W startupInformation;
    PROCESS_INFO processInformation;
    SIZE_T length = 0, index;
    DWORD exitCode = 0;

    /* "<program path>" /child-...  (quoted: the path may hold spaces) */
    commandLine[length++] = L'"';
    for (index = 0; programPath[index] != 0 && length < MAX_PATH_ + 1; index++)
        commandLine[length++] = programPath[index];
    commandLine[length++] = L'"';
    for (index = 0; childSwitch[index] != 0; index++) commandLine[length++] = childSwitch[index];
    commandLine[length] = 0;

    __builtin_memset(&startupInformation, 0, sizeof(startupInformation));
    startupInformation.cb = sizeof(startupInformation);
    if (!CreateProcessW(programPath, commandLine, NULL, NULL, FALSE, 0, NULL, NULL,
                        &startupInformation, &processInformation))
        return 0;
    WaitForSingleObject(processInformation.process, INFINITE_);
    GetExitCodeProcess(processInformation.process, &exitCode);
    CloseHandle(processInformation.thread);
    CloseHandle(processInformation.process);
    return exitCode;
}

/* Time PROCBNCH_CHILDREN starts of one kind and report the average. */
static void MeasureKind(const WCHAR *programPath, const WCHAR *childSwitch, const char *kindName)
{
    DWORD child, modules = 0, startTick, elapsedMilliseconds;

    for (child = 0; child < PROCBNCH_WARMUP_CHILDREN; child++) RunOneChild(programPath, childSwitch);

    startTick = GetTickCount();
    for (child = 0; child < PROCBNCH_CHILDREN; child++) modules = RunOneChild(programPath, childSwitch);
    elapsedMilliseconds = GetTickCount() - startTick;     /* wraps correctly */

    /* microseconds per start: the total in milliseconds * 1000 / children
       (a 32-bit product: 20 starts never take 4,294 seconds) */
    Put("PROCBNCH: "); Put(kindName);
    Put(" children="); PutUnsigned(PROCBNCH_CHILDREN);
    Put(" average-us="); PutUnsigned(elapsedMilliseconds * 1000u / PROCBNCH_CHILDREN);
    Put(" modules="); PutUnsigned(modules); Put("\n");
}

/* The entry point the build links every on-target test with (/entry:start). */
void __stdcall start(void)
{
    static const WCHAR user32Name[] = { 'u','s','e','r','3','2','.','d','l','l', 0 };
    const WCHAR *commandLine = GetCommandLineW();
    WCHAR programPath[MAX_PATH_ + 1];

    /* The copies: report the module count through the exit code. */
    if (CommandLineEndsWith(commandLine, SWITCH_KERNEL32_CHILD))
        ExitProcess(LoadedModuleCount());
    if (CommandLineEndsWith(commandLine, SWITCH_USER32_LIST_CHILD)) {
        LoadLibraryW(user32Name);
        ReportLoadedModules();
        ExitProcess(LoadedModuleCount());
    }
    if (CommandLineEndsWith(commandLine, SWITCH_USER32_CHILD)) {
        LoadLibraryW(user32Name);              /* user32 + its AppInit_DLLs */
        ExitProcess(LoadedModuleCount());
    }

    /* The measuring parent. */
    if (GetModuleFileNameW(NULL, programPath, MAX_PATH_) == 0) {
        Put("PROCBNCH: FAIL no program path\n");
        ExitProcess(1);
    }
    MeasureKind(programPath, SWITCH_KERNEL32_CHILD, "kernel32");
    MeasureKind(programPath, SWITCH_USER32_CHILD, "user32");
    RunOneChild(programPath, SWITCH_USER32_LIST_CHILD);   /* names what user32 brought */
    Put("PROCBNCH: DONE\n");
    ExitProcess(0);
}
