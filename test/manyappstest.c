/*===========================================================================
  manyappstest.c -- MANYAPPS.EXE: many programs at the same time, as a full
               desktop has them.

  WHY
  ---
  Every program is tested by itself; a user has twenty of them open, closes
  some, opens others and opens the same one twice. What breaks then is not in
  any one program: a list in a module of ExWrapper's that each process adds to
  and never takes from, a lock two of them take in different orders, the
  desktop's heap, the handles of GDI, the memory of the kernel.

  WHAT IT DOES
  ------------
  The programs are the shortcuts of the Start menu, whatever is installed --
  Windows' own programs, the games, Office -- started like a click starts
  them. They are found by looking, not by their names, so the test works with
  Windows and programs of any language. Left out are those that change the
  machine, take over the screen or are no programs (kNotStarted).

    together   all of them are started at once, from several threads;
    dwell      they stay open for a while; each second every window has to
               answer;
    rounds     some are closed; while they are closing, half of them are
               started again, and as many others, which may be open already;
               all stay for a while, again and again;
    the end    all are closed.

  What counts as a failure: a program that ends with an exception, or because
  a DLL cannot start (0xC0000142: no memory for its windows); a message of
  Windows about such an error; a window that does not answer for a minute; a
  program that must be ended by force; and in the end, compared with the first
  time all had been closed, memory of the kernel or handles that are not given
  back. Only told is which programs show no window of their own (the starters
  of the Internet games, whose client shows it, stay behind it), which end at
  once, because one that runs already has taken the click over, and which run
  on when their windows are closed (SharePoint Workspace, next to the clock).

  Which process belongs to which shortcut: the shell gives a program the path
  of the shortcut it has been started from, in the title of its start-up
  information; the test reads it from its children.

  When a window does not answer, the report has the program that uses the
  processor most. Pinball draws as fast as it can, up to a hundred pictures a
  second, and with a higher priority than others: on a slow machine nothing is
  left for them, on Windows XP either (/without Pinball).

  Usage:  MANYAPPS.EXE [/programs N] [/copies N] [/rounds N] [/dwell SECONDS] [/wait SECONDS] [/close SECONDS] [/seed N]
                       [/hold SECONDS] [/without NAME] [/list]
    /programs N   so many of the shortcuts, chosen by chance (all)
    /without NAME not the shortcuts whose names begin so
    /copies N     each of them so many times at once (1)
    /rounds N     (4)
    /dwell S      how long they stay open each time (60)
    /wait S       for a program's window, on a slow machine longer (300)
    /close S      from the first click on the cross to the end, for browsers on a slow machine longer (90)
    /seed N       another choice by chance (2000)
    /hold S       after a failure everything stays as it is for so long, for a debugger
    /list         only says which programs there are

  Output: "MANYAPPS: ..." lines on the console and COM1, the last one
  "RESULT pass=... fail=...". Exit code: the number of failed checks.
===========================================================================*/
#include "excore.h"

#define REPORT_PREFIX               "MANYAPPS: "
#define LINE_CAPACITY               400
#define SERIAL_OPEN_ATTEMPTS        25
#define SERIAL_RETRY_DELAY_MS       4
#define PATH_CAPACITY               520
#define NAME_CAPACITY               44          /* of a program's, in the report           */

#define PROGRAMS_AT_MOST            160
#define INSTANCES_AT_MOST           400
#define WINDOWS_AT_MOST             2000
#define PROCESSES_AT_MOST           600
#define STARTING_THREADS            6           /* clicks that overlap                      */
#define SILENT_AT_MOST_MS           60000       /* a window that does not answer            */
#define CLOSE_AGAIN_MS              3000
#define ANSWER_WAIT_MS              1500
#define SETTLE_MS                   20000       /* after all have been closed               */
#define WATCH_MS                    500

/* What may be missing after the last round compared with the first time all
   were closed: caches grow for a while. */
#define KERNEL_KB_AT_MOST           6000
#define HANDLES_AT_MOST             1500

typedef LONG      HRESULT;
typedef HANDLE    HWND;
typedef ULONG_PTR WPARAM;
typedef LONG_PTR  LRESULT;
typedef BOOL (CALLBACK *WINDOW_ENUMERATOR)(HWND, LPARAM);

#define GENERIC_WRITE_              0x40000000UL
#define OPEN_EXISTING_              3UL
#define FILE_ATTRIBUTE_DIRECTORY_   0x10
#define TH32CS_SNAPPROCESS_         0x00000002
#define CLSCTX_INPROC_SERVER_       1
#define PROCESS_TERMINATE_          0x0001
#define PROCESS_VM_READ_            0x0010
#define PROCESS_QUERY_INFORMATION_  0x0400
#define PROCESS_SYNCHRONIZE_        0x00100000
#define WAIT_OBJECT_0_              0
#define STILL_ACTIVE_               259
#define SMTO_ABORTIFHUNG_           0x0002
#define SEE_MASK_NOCLOSEPROCESS_    0x00000040
#define SEE_MASK_FLAG_NO_UI_        0x00000400
#define SW_SHOWNORMAL_              1
#define CSIDL_PROGRAMS_             0x0002
#define CSIDL_COMMON_PROGRAMS_      0x0017
#define WM_NULL_                    0x0000
#define WM_GETTEXT_                 0x000D
#define WM_CLOSE_                   0x0010
#define WM_SYSCOMMAND_              0x0112
#define SC_CLOSE_                   0xF060
#define SPI_GETFOREGROUNDLOCKTIMEOUT_ 0x2000
#define SPI_SETFOREGROUNDLOCKTIMEOUT_ 0x2001
#define WM_COMMAND_                 0x0111
#define DM_GETDEFID_                0x0400
#define DC_HASDEFID_                0x534B
#define IDOK_                       1
#define IDCANCEL_                   2
#define IDYES_                      6
#define IDNO_                       7
#define GR_GDIOBJECTS_              0
#define GR_USEROBJECTS_             1
#define STATUS_DLL_INIT_FAILED_     0xC0000142UL
#define STATUS_CONTROL_C_EXIT_      0xC000013AUL    /* a console program whose window has been closed */

typedef struct TEST_GUID { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } TEST_GUID;
static const TEST_GUID kShellLinkClass       = { 0x00021401, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const TEST_GUID kShellLinkInterface   = { 0x000214F9, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const TEST_GUID kPersistFileInterface = { 0x0000010B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

/* IShellLinkW and IPersistFile, as far as they are used (shlobj.h, objidl.h). */
typedef struct TEST_SHELL_LINK TEST_SHELL_LINK;
typedef struct TEST_SHELL_LINK_VTABLE {
    HRESULT (WINAPI *QueryInterface)(TEST_SHELL_LINK *, const TEST_GUID *, void **);
    ULONG   (WINAPI *AddRef)(TEST_SHELL_LINK *);
    ULONG   (WINAPI *Release)(TEST_SHELL_LINK *);
    HRESULT (WINAPI *GetPath)(TEST_SHELL_LINK *, LPWSTR, int, PVOID, DWORD);
} TEST_SHELL_LINK_VTABLE;
struct TEST_SHELL_LINK { const TEST_SHELL_LINK_VTABLE *Vtbl; };

typedef struct TEST_PERSIST_FILE TEST_PERSIST_FILE;
typedef struct TEST_PERSIST_FILE_VTABLE {
    HRESULT (WINAPI *QueryInterface)(TEST_PERSIST_FILE *, const TEST_GUID *, void **);
    ULONG   (WINAPI *AddRef)(TEST_PERSIST_FILE *);
    ULONG   (WINAPI *Release)(TEST_PERSIST_FILE *);
    PVOID   GetClassID, IsDirty;
    HRESULT (WINAPI *Load)(TEST_PERSIST_FILE *, LPCWSTR, DWORD);
} TEST_PERSIST_FILE_VTABLE;
struct TEST_PERSIST_FILE { const TEST_PERSIST_FILE_VTABLE *Vtbl; };

typedef struct {
    DWORD size, usage, processId; ULONG_PTR defaultHeapId; DWORD moduleId, threads, parentProcessId;
    LONG priorityClassBase; DWORD flags; WCHAR exeFile[260];
} TEST_PROCESS_ENTRY;
typedef struct {
    DWORD attributes; DWORD times[6]; DWORD sizeHigh, sizeLow, reserved0, reserved1; WCHAR name[260]; WCHAR shortName[14];
} TEST_FIND_DATA;
typedef struct {
    DWORD size, mask; HWND window; LPCWSTR verb, file, parameters, directory; int show; HANDLE instance;
    PVOID idList; LPCWSTR className; HANDLE classKey; DWORD hotKey; HANDLE icon, process;
} TEST_SHELL_EXECUTE;
typedef struct {                                 /* PERFORMANCE_INFORMATION (psapi.h), in pages */
    DWORD size; SIZE_T commitTotal, commitLimit, commitPeak, physicalTotal, physicalAvailable, systemCache,
    kernelTotal, kernelPaged, kernelNonpaged, pageSize; DWORD handles, processes, threads;
} TEST_PERFORMANCE;
typedef struct { LONG exitStatus; BYTE *peb; ULONG_PTR affinity; LONG priority; ULONG_PTR processId, parentId; } TEST_BASIC_INFORMATION;
typedef struct { WORD length, capacity; BYTE *text; } TEST_UNICODE_STRING;

/* Of a 32-bit process, on Windows 2000 and Windows XP. */
#define PEB_PROCESS_PARAMETERS_     0x10
#define PARAMETERS_WINDOW_TITLE_    0x70

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD, BOOL, DWORD);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI ReadProcessMemory(HANDLE, LPCVOID, PVOID, SIZE_T, SIZE_T *);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, DWORD (WINAPI *)(PVOID), PVOID, DWORD, PDWORD);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
__declspec(dllimport) HANDLE  WINAPI CreateToolhelp32Snapshot(DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI Process32FirstW(HANDLE, TEST_PROCESS_ENTRY *);
__declspec(dllimport) BOOL    WINAPI Process32NextW(HANDLE, TEST_PROCESS_ENTRY *);
__declspec(dllimport) HANDLE  WINAPI FindFirstFileW(LPCWSTR, TEST_FIND_DATA *);
__declspec(dllimport) BOOL    WINAPI FindNextFileW(HANDLE, TEST_FIND_DATA *);
__declspec(dllimport) BOOL    WINAPI FindClose(HANDLE);
__declspec(dllimport) HRESULT WINAPI CoInitialize(PVOID);
__declspec(dllimport) VOID    WINAPI CoUninitialize(void);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const TEST_GUID *, PVOID, DWORD, const TEST_GUID *, void **);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) BOOL    WINAPI EnumWindows(WINDOW_ENUMERATOR, LPARAM);
__declspec(dllimport) BOOL    WINAPI EnumChildWindows(HWND, WINDOW_ENUMERATOR, LPARAM);
__declspec(dllimport) DWORD   WINAPI GetWindowThreadProcessId(HWND, PDWORD);
__declspec(dllimport) BOOL    WINAPI IsWindow(HWND);
__declspec(dllimport) BOOL    WINAPI IsWindowVisible(HWND);
__declspec(dllimport) BOOL    WINAPI IsWindowEnabled(HWND);
__declspec(dllimport) int     WINAPI GetClassNameW(HWND, LPWSTR, int);
__declspec(dllimport) int     WINAPI GetWindowTextW(HWND, LPWSTR, int);
__declspec(dllimport) HWND    WINAPI GetDlgItem(HWND, int);
__declspec(dllimport) BOOL    WINAPI GetProcessTimes(HANDLE, FILETIME *, FILETIME *, FILETIME *, FILETIME *);
__declspec(dllimport) BOOL    WINAPI PostMessageW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) BOOL    WINAPI SetForegroundWindow(HWND);
__declspec(dllimport) BOOL    WINAPI SystemParametersInfoW(UINT, UINT, PVOID, UINT);
__declspec(dllimport) LRESULT WINAPI SendMessageTimeoutW(HWND, UINT, WPARAM, LPARAM, UINT, UINT, ULONG_PTR *);
__declspec(dllimport) HWND    WINAPI CreateWindowExW(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HANDLE, HANDLE, PVOID);
__declspec(dllimport) BOOL    WINAPI DestroyWindow(HWND);

/* Looked up at run time: the build has no import library for them. */
static BOOL (WINAPI *g_shellExecuteEx)(TEST_SHELL_EXECUTE *);
static BOOL (WINAPI *g_getSpecialFolderPath)(HWND, LPWSTR, int, BOOL);
static BOOL (WINAPI *g_getPerformanceInfo)(TEST_PERFORMANCE *, DWORD);
static LONG (WINAPI *g_queryInformationProcess)(HANDLE, DWORD, PVOID, ULONG, PULONG);
static DWORD (WINAPI *g_getGuiResources)(HANDLE, DWORD);

/* A program of the Start menu, and what became of it. */
typedef struct PROGRAM {
    WCHAR Shortcut[PATH_CAPACITY];
    char  Name[NAME_CAPACITY];                  /* the shortcut's, for the report */
    ULONG Starts, Processes, WindowsShown, Refused, Crashes, NoWindow, Silent, Forced, RunsOn;
    ULONG SlowestMs;                            /* until a window came            */
} PROGRAM;

/* One start of it. */
typedef struct INSTANCE {
    PROGRAM *Program;                           /* NULL: the place is free        */
    HANDLE   Process;
    DWORD    ProcessId, SeenAt;
    BOOL     HasShownWindow, IsJudged;          /* why it failed is said once     */
    BOOL     IsSilent, IsClosing;               /* a window does not answer; it has been told to close */
    DWORD    SilentSince, ClosingSince, LastClose;
    ULONG    CloseAttempts, Answers;
} INSTANCE;

typedef struct SEEN_WINDOW { HWND Window; DWORD ProcessId; BOOL IsEnabled; } SEEN_WINDOW;
typedef struct SEEN_PROCESS { DWORD ProcessId, ParentId; WCHAR Name[32]; } SEEN_PROCESS;

/* What the whole machine uses. */
typedef struct USAGE { ULONG PagedKb, NonpagedKb, CommitKb, FreeKb, Handles, Processes, Threads, GdiObjects, UserObjects; } USAGE;

static PROGRAM       g_programs[PROGRAMS_AT_MOST];
static ULONG         g_programCount;
static INSTANCE      g_instances[INSTANCES_AT_MOST];
static SEEN_WINDOW   g_windows[WINDOWS_AT_MOST];
static ULONG         g_windowCount;
static SEEN_PROCESS  g_processes[PROCESSES_AT_MOST];
static ULONG         g_processCount;
static DWORD         g_before[PROCESSES_AT_MOST];       /* what ran when the test began */
static ULONG         g_beforeCount;
static HWND          g_windowsBefore[WINDOWS_AT_MOST];
static ULONG         g_windowsBeforeCount;
static DWORD         g_windowWaitMs = 300000, g_closeWaitMs = 90000, g_random = 2000, g_holdMs;
static HWND          g_reportedMessages[64];
static ULONG         g_reportedMessageCount;
static int           g_passed, g_failed;
static char          g_serialLine[LINE_CAPACITY + 2];
static ULONG         g_serialLineLength;

/*---------------------------------------------------------------------------
  Output: the console and COM1, without the C runtime.
---------------------------------------------------------------------------*/
static void WriteSerialLine(void)
{
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS && port == INVALID_HANDLE_VALUE; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port == INVALID_HANDLE_VALUE) Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Print(const char *text)
{
    DWORD length = 0, written, index;
    while (text[length]) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (index = 0; index < length; index++) {
        g_serialLine[g_serialLineLength++] = text[index];
        if (text[index] == '\n' || g_serialLineLength == LINE_CAPACITY) WriteSerialLine();
    }
}

static char *AppendText(char *to, const char *text)
{
    while (*text) *to++ = *text++;
    *to = 0;
    return to;
}

static char *AppendDecimal(char *to, ULONG value)
{
    char digits[12];
    int count = 0;
    do { digits[count++] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    while (count > 0) *to++ = digits[--count];
    *to = 0;
    return to;
}

static char *AppendHex(char *to, ULONG value)
{
    int shift;
    to = AppendText(to, "0x");
    for (shift = 28; shift >= 0; shift -= 4) *to++ = "0123456789ABCDEF"[(value >> shift) & 15];
    *to = 0;
    return to;
}

/* A wide text for the report, at most capacity characters: control characters
   become blanks, those outside ASCII '?'. */
static char *AppendWide(char *to, const WCHAR *text, ULONG capacity)
{
    ULONG index;
    for (index = 0; text[index] && index + 1 < capacity; index++)
        *to++ = text[index] < 0x20 ? ' ' : text[index] < 0x7F ? (char)text[index] : '?';
    *to = 0;
    return to;
}

/* " <name>=<value>" */
static char *AppendNumber(char *to, const char *name, ULONG value)
{
    return AppendDecimal(AppendText(AppendText(AppendText(to, " "), name), "="), value);
}

/* One report line: "MANYAPPS: PASS|FAIL|INFO <check> <detail>". */
static void Report(const char *verdict, const char *check, const char *detail)
{
    static char line[LINE_CAPACITY * 2];
    char *end = AppendText(AppendText(line, REPORT_PREFIX), verdict);
    end = AppendText(AppendText(end, " "), check);
    if (detail != NULL && detail[0]) end = AppendText(AppendText(end, " "), detail);
    AppendText(end, "\r\n");
    Print(line);
}

static BOOL Check(BOOL passed, const char *check, const char *detail)
{
    if (passed) g_passed++; else g_failed++;
    Report(passed ? "PASS" : "FAIL", check, detail);
    return passed;
}

/*---------------------------------------------------------------------------
  Texts and the command line.
---------------------------------------------------------------------------*/
static ULONG WideLength(const WCHAR *text)
{
    ULONG length = 0;
    while (text[length]) length++;
    return length;
}

static WCHAR UpperCase(WCHAR letter) { return letter >= L'a' && letter <= L'z' ? (WCHAR)(letter - L'a' + L'A') : letter; }

static BOOL SameName(const WCHAR *first, const WCHAR *second)
{
    while (*first && UpperCase(*first) == UpperCase(*second)) { first++; second++; }
    return UpperCase(*first) == UpperCase(*second);
}

static BOOL EndsWith(const WCHAR *text, const WCHAR *ending)
{
    ULONG length = WideLength(text), endingLength = WideLength(ending);
    return length >= endingLength && SameName(text + length - endingLength, ending);
}

static const WCHAR *FileNameOf(const WCHAR *path)
{
    const WCHAR *name = path;
    for (; *path; path++) if (*path == L'\\') name = path + 1;
    return name;
}

/* What follows a switch on the command line; NULL: it is not there. */
static const WCHAR *SwitchValue(const WCHAR *name)
{
    const WCHAR *text = GetCommandLineW();
    ULONG length = WideLength(name), index;
    for (; *text; text++) {
        for (index = 0; index < length && UpperCase(text[index]) == UpperCase(name[index]); index++) { }
        if (index == length && (text[index] == 0 || text[index] == L' ')) {
            for (text += length; *text == L' '; text++) { }
            return text;
        }
    }
    return NULL;
}

static ULONG SwitchNumber(const WCHAR *name, ULONG otherwise)
{
    const WCHAR *text = SwitchValue(name);
    ULONG number = 0;
    if (text == NULL || *text < L'0' || *text > L'9') return otherwise;
    for (; *text >= L'0' && *text <= L'9'; text++) number = number * 10 + (ULONG)(*text - L'0');
    return number;
}

/* The next number by chance, below `limit`: the same ones for the same seed. */
static ULONG Chance(ULONG limit)
{
    g_random = g_random * 1103515245 + 12345;
    return (g_random >> 8) % limit;
}

/*---------------------------------------------------------------------------
  The programs of the Start menu.
---------------------------------------------------------------------------*/
/* Not started: what changes the machine, asks for something that is not there,
   takes the screen, the keyboard or the voice, or is only a way to something. */
static const WCHAR *const kNotStarted[] = {
    L"msiexec.exe", L"setup.exe", L"ExWrapperSetup.exe", L"rundll32.exe", L"wupdmgr.exe", L"cleanmgr.exe",
    L"mobsync.exe", L"accwiz.exe", L"magnify.exe", L"narrator.exe", L"osk.exe", L"utilman.exe",
    L"icwconn1.exe", L"icwconn2.exe", L"inetwiz.exe", L"rcimlby.exe", L"tourstart.exe", L"msnsusii.exe",
};

/* The program (or document) a shortcut leads to. For one that Windows
   Installer keeps (Office's) it is the file with its icon. */
static BOOL TargetOf(const WCHAR *shortcut, WCHAR *target)
{
    TEST_SHELL_LINK *link = NULL;
    TEST_PERSIST_FILE *file = NULL;
    BOOL isRead = FALSE;
    target[0] = 0;
    if (CoCreateInstance(&kShellLinkClass, NULL, CLSCTX_INPROC_SERVER_, &kShellLinkInterface, (void **)&link) < 0) return FALSE;
    if (link->Vtbl->QueryInterface(link, &kPersistFileInterface, (void **)&file) >= 0) {
        isRead = file->Vtbl->Load(file, shortcut, 0) >= 0 && link->Vtbl->GetPath(link, target, PATH_CAPACITY, NULL, 0) >= 0;
        file->Vtbl->Release(file);
    }
    link->Vtbl->Release(link);
    return isRead && target[0] != 0;
}

static BOOL IsStarted(const WCHAR *shortcut)
{
    static WCHAR target[PATH_CAPACITY];
    const WCHAR *name;
    ULONG index;
    if (!TargetOf(shortcut, target)) return FALSE;
    name = FileNameOf(target);
    if (!EndsWith(name, L".exe") && !EndsWith(name, L".msc") && !EndsWith(name, L".cpl")) return FALSE;
    for (index = 0; index < sizeof(kNotStarted) / sizeof(kNotStarted[0]); index++) if (SameName(name, kNotStarted[index])) return FALSE;
    return !(UpperCase(name[0]) == L'U' && UpperCase(name[1]) == L'N' && UpperCase(name[2]) == L'I' && UpperCase(name[3]) == L'N');  /* unins000.exe */
}

/* The name begins with the word behind /without. */
static BOOL IsLeftOut(const WCHAR *name)
{
    const WCHAR *leftOut = SwitchValue(L"/without");
    ULONG index;
    if (leftOut == NULL) return FALSE;
    for (index = 0; leftOut[index] != 0 && leftOut[index] != L' '; index++) if (UpperCase(name[index]) != UpperCase(leftOut[index])) return FALSE;
    return index != 0;
}

/* Every shortcut in a folder and those below it. */
static void AddPrograms(const WCHAR *folder)
{
    WCHAR path[PATH_CAPACITY];
    TEST_FIND_DATA found;
    ULONG length = WideLength(folder), index;
    HANDLE search;
    if (length + 3 > PATH_CAPACITY) return;
    for (index = 0; index < length; index++) path[index] = folder[index];
    path[length] = L'\\'; path[length + 1] = L'*'; path[length + 2] = 0;
    search = FindFirstFileW(path, &found);
    if (search == INVALID_HANDLE_VALUE) return;
    do {
        if (found.name[0] == L'.' || length + WideLength(found.name) + 2 > PATH_CAPACITY) continue;
        for (index = 0; found.name[index]; index++) path[length + 1 + index] = found.name[index];
        path[length + 1 + index] = 0;
        if (found.attributes & FILE_ATTRIBUTE_DIRECTORY_) AddPrograms(path);
        else if (EndsWith(found.name, L".lnk") && !IsLeftOut(found.name) && g_programCount < PROGRAMS_AT_MOST && IsStarted(path)) {
            PROGRAM *program = &g_programs[g_programCount++];
            for (index = 0; path[index]; index++) program->Shortcut[index] = path[index];
            program->Shortcut[index] = 0;
            AppendWide(program->Name, found.name, NAME_CAPACITY);
            for (index = 0; program->Name[index]; index++) if (program->Name[index] == ' ') program->Name[index] = '_';
            if (index > 4) program->Name[index - 4] = 0;                        /* ".lnk" */
        }
    } while (FindNextFileW(search, &found));
    FindClose(search);
}

static void ReadStartMenu(void)
{
    static WCHAR folder[PATH_CAPACITY];
    ULONG wanted = SwitchNumber(L"/programs", PROGRAMS_AT_MOST);
    if (g_getSpecialFolderPath(NULL, folder, CSIDL_COMMON_PROGRAMS_, FALSE)) AddPrograms(folder);
    if (g_getSpecialFolderPath(NULL, folder, CSIDL_PROGRAMS_, FALSE)) AddPrograms(folder);
    for (; g_programCount > wanted; g_programCount--) {         /* the last one takes the place of one by chance */
        BYTE *to = (BYTE *)&g_programs[Chance(g_programCount)];
        const BYTE *from = (const BYTE *)&g_programs[g_programCount - 1];
        ULONG index;
        for (index = 0; index < sizeof(PROGRAM); index++) to[index] = from[index];
    }
}

/*---------------------------------------------------------------------------
  What runs, and which windows there are.
---------------------------------------------------------------------------*/
static BOOL CALLBACK AddWindow(HWND window, LPARAM unused)
{
    (void)unused;
    if (g_windowCount < WINDOWS_AT_MOST && IsWindowVisible(window)) {
        SEEN_WINDOW *seen = &g_windows[g_windowCount++];
        seen->Window = window;
        seen->ProcessId = 0;
        GetWindowThreadProcessId(window, &seen->ProcessId);
        seen->IsEnabled = IsWindowEnabled(window);
    }
    return TRUE;
}

static void LookAround(void)
{
    static TEST_PROCESS_ENTRY entry;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS_, 0);
    BOOL more;
    ULONG index;
    g_processCount = g_windowCount = 0;
    entry.size = sizeof(entry);
    if (snapshot != INVALID_HANDLE_VALUE) {
        for (more = Process32FirstW(snapshot, &entry); more && g_processCount < PROCESSES_AT_MOST; more = Process32NextW(snapshot, &entry)) {
            SEEN_PROCESS *seen = &g_processes[g_processCount++];
            const WCHAR *name = FileNameOf(entry.exeFile);
            seen->ProcessId = entry.processId;
            seen->ParentId = entry.parentProcessId;
            for (index = 0; name[index] && index < 31; index++) seen->Name[index] = name[index];
            seen->Name[index] = 0;
        }
        CloseHandle(snapshot);
    }
    EnumWindows(AddWindow, 0);
}

static const SEEN_PROCESS *ProcessWithId(DWORD processId)
{
    ULONG index;
    for (index = 0; index < g_processCount; index++) if (g_processes[index].ProcessId == processId) return &g_processes[index];
    return NULL;
}

/* A process that is one, or has been started by one, however far away. */
static BOOL IsOfFamily(DWORD processId, DWORD ancestorId)
{
    ULONG steps;
    for (steps = 0; steps < 8 && processId != 0; steps++) {
        const SEEN_PROCESS *seen;
        if (processId == ancestorId) return TRUE;
        seen = ProcessWithId(processId);
        processId = seen != NULL ? seen->ParentId : 0;
    }
    return FALSE;
}

static BOOL IsWindowOf(const SEEN_WINDOW *seen, const INSTANCE *instance)
{
    return instance->ProcessId != 0 && IsOfFamily(seen->ProcessId, instance->ProcessId);
}

static void Measure(USAGE *usage)
{
    static TEST_PERFORMANCE performance;
    ULONG index, pageKb;
    for (index = 0; index < sizeof(*usage) / sizeof(ULONG); index++) ((ULONG *)usage)[index] = 0;
    if (g_getPerformanceInfo != NULL && g_getPerformanceInfo(&performance, sizeof(performance))) {
        pageKb = (ULONG)performance.pageSize / 1024;
        usage->PagedKb = (ULONG)performance.kernelPaged * pageKb;
        usage->NonpagedKb = (ULONG)performance.kernelNonpaged * pageKb;
        usage->CommitKb = (ULONG)performance.commitTotal * pageKb;
        usage->FreeKb = (ULONG)performance.physicalAvailable * pageKb;
        usage->Handles = performance.handles;
        usage->Processes = performance.processes;
        usage->Threads = performance.threads;
    }
    for (index = 0; index < g_processCount; index++) {
        HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION_, FALSE, g_processes[index].ProcessId);
        if (process == NULL) continue;
        usage->GdiObjects += g_getGuiResources(process, GR_GDIOBJECTS_);
        usage->UserObjects += g_getGuiResources(process, GR_USEROBJECTS_);
        CloseHandle(process);
    }
}

static void ReportUsage(const char *when, const USAGE *usage)
{
    char detail[LINE_CAPACITY], *end = detail;
    end = AppendNumber(end, "processes", usage->Processes);
    end = AppendNumber(end, "threads", usage->Threads);
    end = AppendNumber(end, "windows", g_windowCount);
    end = AppendNumber(end, "handles", usage->Handles);
    end = AppendNumber(end, "commit-kb", usage->CommitKb);
    end = AppendNumber(end, "free-kb", usage->FreeKb);
    end = AppendNumber(end, "paged-kb", usage->PagedKb);
    end = AppendNumber(end, "nonpaged-kb", usage->NonpagedKb);
    end = AppendNumber(end, "gdi", usage->GdiObjects);
    AppendNumber(end, "user", usage->UserObjects);
    Report("INFO", when, detail + 1);
}

/*---------------------------------------------------------------------------
  Messages of Windows about a program that failed.
---------------------------------------------------------------------------*/
typedef struct { char *End; ULONG Room; } GATHERED_TEXT;
static BOOL CALLBACK GatherText(HWND child, LPARAM parameter)
{
    GATHERED_TEXT *gathered = (GATHERED_TEXT *)parameter;
    static WCHAR text[200];
    ULONG_PTR length = 0;
    text[0] = 0;
    SendMessageTimeoutW(child, WM_GETTEXT_, 200, (LPARAM)text, SMTO_ABORTIFHUNG_, ANSWER_WAIT_MS, &length);
    if (text[0] == 0 || gathered->Room < 60) return TRUE;
    gathered->End = AppendWide(AppendText(gathered->End, " | "), text, gathered->Room - 40);
    gathered->Room -= WideLength(text) < gathered->Room - 40 ? WideLength(text) + 4 : gathered->Room - 40;
    return TRUE;
}

/* The title of a window and the texts in it. */
static void DescribeWindow(HWND window, char *detail)
{
    static WCHAR title[160];
    GATHERED_TEXT gathered;
    title[0] = 0;
    GetWindowTextW(window, title, 160);
    gathered.End = AppendWide(AppendText(detail, "\""), title, 160);
    gathered.End = AppendText(gathered.End, "\"");
    gathered.Room = 220;
    EnumChildWindows(window, GatherText, (LPARAM)&gathered);
}

static BOOL IsDialog(HWND window)
{
    WCHAR className[32];
    return GetClassNameW(window, className, 32) != 0 && SameName(className, L"#32770");
}

/* A message box of csrss.exe is a hard error: a program that crashed, or a DLL
   that is missing or did not start. Said once, then answered. */
static void LookForErrors(void)
{
    static const WCHAR *const kReporters[] = { L"drwtsn32.exe", L"dwwin.exe", L"dw20.exe" };
    static char detail[LINE_CAPACITY];
    ULONG index, reported, reporter;
    for (index = 0; index < g_windowCount; index++) {
        const SEEN_PROCESS *owner = ProcessWithId(g_windows[index].ProcessId);
        BOOL isError = FALSE;
        if (owner == NULL) continue;
        if (SameName(owner->Name, L"csrss.exe")) isError = IsDialog(g_windows[index].Window);
        for (reporter = 0; reporter < sizeof(kReporters) / sizeof(kReporters[0]); reporter++) if (SameName(owner->Name, kReporters[reporter])) isError = TRUE;
        if (!isError) continue;
        for (reported = 0; reported < g_reportedMessageCount && g_reportedMessages[reported] != g_windows[index].Window; reported++) { }
        if (reported == g_reportedMessageCount) {
            DescribeWindow(g_windows[index].Window, detail);
            Check(FALSE, "Windows-reports-an-error", detail);
            if (g_reportedMessageCount < 64) g_reportedMessages[g_reportedMessageCount++] = g_windows[index].Window;
        }
        PostMessageW(g_windows[index].Window, WM_COMMAND_, IDCANCEL_, 0);
        PostMessageW(g_windows[index].Window, WM_COMMAND_, IDOK_, 0);
    }
}

/*---------------------------------------------------------------------------
  Starting, watching and closing.
---------------------------------------------------------------------------*/
static ULONG Running(void)
{
    ULONG index, count = 0;
    for (index = 0; index < INSTANCES_AT_MOST; index++) if (g_instances[index].Program != NULL) count++;
    return count;
}

/* The starts still to be made, and the threads that make them: a click after the other. */
static PROGRAM      *g_toStart[INSTANCES_AT_MOST];
static ULONG         g_toStartCount;
static LONG volatile g_nextStart;

static DWORD WINAPI StartThem(PVOID unused)
{
    LONG place;
    (void)unused;
    CoInitialize(NULL);
    while ((place = InterlockedIncrement(&g_nextStart) - 1) < (LONG)g_toStartCount) {
        TEST_SHELL_EXECUTE execute = { 0 };
        PROGRAM *program = g_toStart[place];
        InterlockedIncrement((LONG volatile *)&program->Starts);
        execute.size = sizeof(execute);
        execute.mask = SEE_MASK_FLAG_NO_UI_;
        execute.file = program->Shortcut;
        execute.show = SW_SHOWNORMAL_;
        if (!g_shellExecuteEx(&execute)) InterlockedIncrement((LONG volatile *)&program->Refused);
    }
    CoUninitialize();
    return 0;
}

/* The program from whose shortcut a process has been started; NULL: none of them. */
static PROGRAM *ProgramOf(HANDLE process)
{
    static WCHAR title[PATH_CAPACITY];
    TEST_BASIC_INFORMATION basic = { 0 };
    TEST_UNICODE_STRING text = { 0 };
    BYTE *parameters = NULL;
    SIZE_T count = 0;
    ULONG index;
    if (g_queryInformationProcess(process, 0, &basic, sizeof(basic), NULL) < 0 || basic.peb == NULL ||
        !ReadProcessMemory(process, basic.peb + PEB_PROCESS_PARAMETERS_, &parameters, sizeof(parameters), &count) || parameters == NULL ||
        !ReadProcessMemory(process, parameters + PARAMETERS_WINDOW_TITLE_, &text, sizeof(text), &count) || text.length >= sizeof(title)) return NULL;
    /* The program's own start-up code turns an offset into an address; before that, and after. */
    if (text.text < parameters) text.text += (ULONG_PTR)parameters;
    if (!ReadProcessMemory(process, text.text, title, text.length, &count)) return NULL;
    title[text.length / sizeof(WCHAR)] = 0;
    for (index = 0; index < g_programCount; index++) if (SameName(title, g_programs[index].Shortcut)) return &g_programs[index];
    return NULL;
}

/* The children that are not known yet. */
static void AdoptChildren(void)
{
    DWORD self = GetCurrentProcessId();
    ULONG index, known, place;
    for (index = 0; index < g_processCount; index++) {
        INSTANCE *instance = NULL;
        HANDLE process;
        PROGRAM *program;
        if (g_processes[index].ParentId != self) continue;
        for (known = 0; known < INSTANCES_AT_MOST && !(g_instances[known].Program != NULL && g_instances[known].ProcessId == g_processes[index].ProcessId); known++) { }
        if (known < INSTANCES_AT_MOST) continue;
        for (place = 0; place < INSTANCES_AT_MOST && instance == NULL; place++) if (g_instances[place].Program == NULL) instance = &g_instances[place];
        process = OpenProcess(PROCESS_QUERY_INFORMATION_ | PROCESS_VM_READ_ | PROCESS_TERMINATE_ | PROCESS_SYNCHRONIZE_, FALSE, g_processes[index].ProcessId);
        if (instance == NULL || process == NULL) continue;
        program = ProgramOf(process);
        if (program == NULL) { CloseHandle(process); continue; }
        program->Processes++;
        instance->Process = process;
        instance->ProcessId = g_processes[index].ProcessId;
        instance->SeenAt = GetTickCount();
        instance->HasShownWindow = instance->IsJudged = FALSE;
        instance->IsSilent = instance->IsClosing = FALSE;
        instance->CloseAttempts = instance->Answers = 0;
        instance->Program = program;
    }
}

static void Judge(INSTANCE *instance, const char *check, const char *detail)
{
    static char line[LINE_CAPACITY];
    if (instance->IsJudged) return;
    instance->IsJudged = TRUE;
    AppendText(AppendText(AppendText(line, instance->Program->Name), " "), detail);
    Check(FALSE, check, line);
    if (g_holdMs != 0) Sleep(g_holdMs);
}

/* The time a process has used the processor, in units of 8192 * 100 ns. */
static DWORD TimeUsed(DWORD processId)
{
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION_, FALSE, processId);
    FILETIME made, ended, kernel = { 0, 0 }, user = { 0, 0 };
    if (process == NULL) return 0;
    GetProcessTimes(process, &made, &ended, &kernel, &user);
    CloseHandle(process);
    return (kernel.dwHighDateTime << 19 | kernel.dwLowDateTime >> 13) + (user.dwHighDateTime << 19 | user.dwLowDateTime >> 13);
}

static void ReportBusiest(void)
{
    static DWORD used[PROCESSES_AT_MOST];
    ULONG index, busiest = 0;
    DWORD begin = GetTickCount(), most = 0, elapsed;
    char detail[80];
    for (index = 0; index < g_processCount; index++) used[index] = TimeUsed(g_processes[index].ProcessId);
    Sleep(3000);
    for (index = 0; index < g_processCount; index++) {
        DWORD now = TimeUsed(g_processes[index].ProcessId);
        if (now > used[index] && now - used[index] > most) { most = now - used[index]; busiest = index; }
    }
    elapsed = GetTickCount() - begin;
    AppendNumber(AppendWide(detail, g_processes[busiest].Name, 32), "percent", most * 82 / elapsed);
    Report("INFO", "uses-the-processor-most", detail);
}

static void LetGo(INSTANCE *instance)
{
    CloseHandle(instance->Process);
    instance->Process = NULL;
    instance->ProcessId = 0;
    instance->Program = NULL;                                   /* last: the place is free now */
}

/* It has ended: by itself, or by an exception. */
static void TakeEnd(INSTANCE *instance)
{
    DWORD exitCode = 0;
    char detail[60];
    GetExitCodeProcess(instance->Process, &exitCode);
    if (exitCode >= 0xC0000000UL && exitCode < 0xD0000000UL && exitCode != STATUS_CONTROL_C_EXIT_) {
        instance->Program->Crashes++;
        AppendHex(AppendText(detail, exitCode == STATUS_DLL_INIT_FAILED_ ? "a DLL did not start " : "exit code "), exitCode);
        Judge(instance, "ends-with-an-exception", detail);
    }
    LetGo(instance);
}

/* What a message box is answered with, one after the other, as it comes again, until the program
   ends: "Save the changes?" wants a no; most are gone with a click on their cross; "Do you want
   to leave the wizard?", which comes again after a no, wants a yes; and "Stop Phone Dialer now?"
   has a yes with a number of its own, the button for the Enter key. Of the buttons with numbers
   that Windows knows only those the box has. */
#define THE_CROSS                   0
static int ButtonFor(HWND box, ULONG answer)
{
    static const int kNumbers[] = { IDNO_, THE_CROSS, IDYES_, IDOK_ };
    int buttons[sizeof(kNumbers) / sizeof(kNumbers[0]) + 1];
    ULONG count = 0, index;
    ULONG_PTR standard = 0;
    for (index = 0; index < sizeof(kNumbers) / sizeof(kNumbers[0]); index++)
        if (kNumbers[index] == THE_CROSS || GetDlgItem(box, kNumbers[index]) != NULL) buttons[count++] = kNumbers[index];
    if (SendMessageTimeoutW(box, DM_GETDEFID_, 0, 0, SMTO_ABORTIFHUNG_, ANSWER_WAIT_MS, &standard) &&
        standard >> 16 == DC_HASDEFID_ && GetDlgItem(box, (int)(standard & 0xFFFF)) != NULL) buttons[count++] = (int)(standard & 0xFFFF);
    return buttons[answer % count];
}

/* A click on the cross in the title, as Windows passes it on: Character Map, for one, answers that
   and not WM_CLOSE alone. A window without a title may do nothing for it: every third time the
   other way.

   The first time the window stays where it is, like those of a group the task bar closes; after that
   the click brings it to the front, as a user's does. Windows' own Pinball needs that: while it is not
   in front, it asks only for the messages of its big window. One that somebody has sent to all windows
   then waits for its second, hidden window, and as long as a message waits, Windows does not tell the
   program that it is to end. */
static void ClickCross(HWND window, ULONG attempt)
{
    if (attempt != 0) SetForegroundWindow(window);
    if (attempt % 3 != 2) PostMessageW(window, WM_SYSCOMMAND_, SC_CLOSE_, 0);
    else PostMessageW(window, WM_CLOSE_, 0, 0);
}

static void CloseOrAnswer(HWND window, ULONG attempt, ULONG *answers)
{
    int button = IsDialog(window) ? ButtonFor(window, (*answers)++) : THE_CROSS;
    if (button == THE_CROSS) ClickCross(window, attempt);
    else PostMessageW(window, WM_COMMAND_, (WPARAM)button, (LPARAM)GetDlgItem(window, button));
}

/* Closes what can be closed: a message in front of a window first. */
static void CloseWindowsOf(INSTANCE *instance)
{
    ULONG attempt = instance->CloseAttempts++, index;
    instance->LastClose = GetTickCount();
    for (index = 0; index < g_windowCount; index++)
        if (g_windows[index].IsEnabled && IsWindowOf(&g_windows[index], instance)) CloseOrAnswer(g_windows[index].Window, attempt, &instance->Answers);
}

/* The windows it still has, for the report: class, title, the texts in it. */
static void ReportWindowsOf(const INSTANCE *instance)
{
    static char detail[LINE_CAPACITY];
    WCHAR className[32];
    ULONG index;
    for (index = 0; index < g_windowCount; index++) {
        char *end;
        if (!IsWindowOf(&g_windows[index], instance)) continue;
        className[0] = 0;
        GetClassNameW(g_windows[index].Window, className, 32);
        end = AppendWide(AppendText(detail, g_windows[index].IsEnabled ? "" : "(disabled) "), className, 32);
        DescribeWindow(g_windows[index].Window, AppendText(end, " "));
        Report("INFO", "a-window-that-stays", detail);
    }
}

/* One look at every program; returns how many are not yet as they should be:
   without a window, silent, or still closing. */
static ULONG Watch(void)
{
    ULONG index, seenIndex, unsettled = 0;
    DWORD now;
    LookAround();
    LookForErrors();
    AdoptChildren();
    for (index = 0; index < INSTANCES_AT_MOST; index++) {
        INSTANCE *instance = &g_instances[index];
        BOOL hasWindow = FALSE, isSilent = FALSE;
        if (instance->Program == NULL) continue;
        for (seenIndex = 0; seenIndex < g_windowCount; seenIndex++) {
            ULONG_PTR answer;
            if (!IsWindowOf(&g_windows[seenIndex], instance)) continue;
            hasWindow = TRUE;
            if (!isSilent && !SendMessageTimeoutW(g_windows[seenIndex].Window, WM_NULL_, 0, 0, SMTO_ABORTIFHUNG_, ANSWER_WAIT_MS, &answer) &&
                IsWindow(g_windows[seenIndex].Window)) isSilent = TRUE;
        }
        now = GetTickCount();
        if (hasWindow && !instance->HasShownWindow) {
            instance->HasShownWindow = TRUE;
            instance->Program->WindowsShown++;
            if (now - instance->SeenAt > instance->Program->SlowestMs) instance->Program->SlowestMs = now - instance->SeenAt;
        }
        if (WaitForSingleObject(instance->Process, 0) == WAIT_OBJECT_0_) { TakeEnd(instance); continue; }
        if (isSilent && !instance->IsSilent) instance->SilentSince = now;
        instance->IsSilent = isSilent;
        if (instance->IsClosing) {
            unsettled++;
            if (now - instance->ClosingSince > g_closeWaitMs) {
                if (hasWindow) {
                    instance->Program->Forced++;
                    Judge(instance, "does-not-close", isSilent ? "its window does not answer" : "its window stays");
                    ReportWindowsOf(instance);
                } else {
                    instance->Program->RunsOn++;
                }
                TerminateProcess(instance->Process, 1);
                WaitForSingleObject(instance->Process, 5000);
                LetGo(instance);
            } else if (instance->CloseAttempts == 0 || now - instance->LastClose > CLOSE_AGAIN_MS) {
                CloseWindowsOf(instance);
            }
        } else if (isSilent) {
            unsettled++;
            if (now - instance->SilentSince > SILENT_AT_MOST_MS && now - instance->SeenAt > g_windowWaitMs) {
                instance->Program->Silent++;
                if (!instance->IsJudged) ReportBusiest();
                Judge(instance, "does-not-answer", "");
            }
        } else if (!instance->HasShownWindow) {
            unsettled++;
            if (now - instance->SeenAt > g_windowWaitMs) {
                instance->Program->NoWindow++;
                instance->HasShownWindow = TRUE;                /* nothing more to wait for */
            }
        }
    }
    return unsettled;
}

/* The clicks, while everything is watched. */
static void StartAll(void)
{
    HANDLE threads[STARTING_THREADS];
    char detail[80];
    ULONG index, running = Running();
    DWORD start = GetTickCount();
    if (g_toStartCount + running > INSTANCES_AT_MOST) g_toStartCount = INSTANCES_AT_MOST - running;
    g_nextStart = 0;
    for (index = 0; index < STARTING_THREADS; index++) threads[index] = CreateThread(NULL, 0, StartThem, NULL, 0, NULL);
    for (index = 0; index < STARTING_THREADS; index++) if (threads[index] != NULL) {
        while (WaitForSingleObject(threads[index], WATCH_MS) != WAIT_OBJECT_0_) Watch();
        CloseHandle(threads[index]);
    }
    Watch();
    AppendNumber(AppendNumber(AppendNumber(detail, "programs", g_toStartCount), "ms", GetTickCount() - start), "running", Running());
    Report("INFO", "started", detail + 1);
}

/* Each program, `copies` times; the copies are not neighbours. */
static void StartEveryProgram(ULONG copies)
{
    ULONG copy, index;
    g_toStartCount = 0;
    for (copy = 0; copy < copies; copy++)
        for (index = 0; index < g_programCount && g_toStartCount < INSTANCES_AT_MOST; index++) g_toStart[g_toStartCount++] = &g_programs[index];
    StartAll();
}

static void WatchUntilSettled(DWORD atMostMs)
{
    DWORD start = GetTickCount();
    while (Watch() != 0 && GetTickCount() - start < atMostMs) Sleep(1000);
}

static void WatchFor(DWORD milliseconds)
{
    DWORD start = GetTickCount();
    do {
        Watch();
        Sleep(1000);
    } while (GetTickCount() - start < milliseconds);
}

/* Chosen by chance. Their programs are the first ones in the list of the starts to be made. */
static void CloseSome(ULONG howMany)
{
    ULONG open = 0, index;
    g_toStartCount = 0;
    for (index = 0; index < INSTANCES_AT_MOST; index++) if (g_instances[index].Program != NULL && !g_instances[index].IsClosing) open++;
    for (; howMany > 0 && open > 0; howMany--, open--) {
        ULONG skipped = Chance(open);
        for (index = 0; index < INSTANCES_AT_MOST; index++) {
            INSTANCE *instance = &g_instances[index];
            if (instance->Program == NULL || instance->IsClosing) continue;
            if (skipped-- != 0) continue;
            instance->IsClosing = TRUE;
            instance->ClosingSince = GetTickCount();
            g_toStart[g_toStartCount++] = instance->Program;
            break;
        }
    }
}

/* A window, as every program needs one: it cannot be made when the desktop has no memory left. */
static void CheckDesktop(const char *when)
{
    HWND window = CreateWindowExW(0, L"Edit", L"MANYAPPS", 0, 0, 0, 300, 100, NULL, NULL, NULL, NULL);
    Check(window != NULL, "a-window-can-be-made", when);
    if (window != NULL) DestroyWindow(window);
}

static BOOL RanBefore(DWORD processId)
{
    ULONG index;
    for (index = 0; index < g_beforeCount && g_before[index] != processId; index++) { }
    return index < g_beforeCount;
}

/* A folder is a window of the desktop's own program, whichever shortcut has opened it. The names
   of the two classes are the same in every language. */
static BOOL IsNewFolder(HWND window)
{
    WCHAR className[32];
    ULONG index;
    if (GetClassNameW(window, className, 32) == 0 || (!SameName(className, L"CabinetWClass") && !SameName(className, L"ExploreWClass"))) return FALSE;
    for (index = 0; index < g_windowsBeforeCount && g_windowsBefore[index] != window; index++) { }
    return index == g_windowsBeforeCount;
}

static void CloseSomeFolders(void)
{
    ULONG index;
    for (index = 0; index < g_windowCount; index++) if (IsNewFolder(g_windows[index].Window) && Chance(3) == 0) ClickCross(g_windows[index].Window, 0);
}

/* What the programs have started themselves -- the client of the Internet games, a wizard --, and
   the folders. */
static void CloseTheRest(void)
{
    DWORD start = GetTickCount();
    ULONG attempt, index, windows, answers = 0;
    for (attempt = 0; GetTickCount() - start < g_closeWaitMs; attempt++) {
        LookAround();
        for (index = windows = 0; index < g_windowCount; index++) {
            const SEEN_WINDOW *seen = &g_windows[index];
            if (!seen->IsEnabled || (RanBefore(seen->ProcessId) && !IsNewFolder(seen->Window))) continue;
            windows++;
            CloseOrAnswer(seen->Window, attempt, &answers);
        }
        if (windows == 0) break;
        Sleep(CLOSE_AGAIN_MS);
    }
}

static void CloseAll(USAGE *usage, const char *when)
{
    CloseSome(INSTANCES_AT_MOST);
    WatchUntilSettled(g_closeWaitMs * 2);
    CloseTheRest();
    Sleep(SETTLE_MS);
    LookAround();
    Measure(usage);
    ReportUsage(when, usage);
}

/*---------------------------------------------------------------------------
  The summary.
---------------------------------------------------------------------------*/
static void ReportPrograms(void)
{
    ULONG index;
    char detail[LINE_CAPACITY], *end;
    for (index = 0; index < g_programCount; index++) {
        const PROGRAM *program = &g_programs[index];
        end = AppendNumber(detail, "starts", program->Starts);
        end = AppendNumber(end, "processes", program->Processes);
        end = AppendNumber(end, "windows", program->WindowsShown);
        end = AppendNumber(end, "slowest-ms", program->SlowestMs);
        if (program->Refused) end = AppendNumber(end, "refused", program->Refused);
        if (program->Crashes) end = AppendNumber(end, "crashes", program->Crashes);
        if (program->NoWindow) end = AppendNumber(end, "no-window", program->NoWindow);
        if (program->Silent) end = AppendNumber(end, "silent", program->Silent);
        if (program->Forced) end = AppendNumber(end, "forced", program->Forced);
        if (program->RunsOn) AppendNumber(end, "runs-on-without-a-window", program->RunsOn);
        Check(program->Refused + program->Crashes + program->Silent + program->Forced == 0, program->Name, detail + 1);
    }
}

static void CheckGivenBack(const USAGE *first, const USAGE *last)
{
    char detail[120];
    ULONG firstKb = first->PagedKb + first->NonpagedKb, lastKb = last->PagedKb + last->NonpagedKb;
    AppendNumber(AppendNumber(detail, "first-kb", firstKb), "last-kb", lastKb);
    Check(lastKb <= firstKb + KERNEL_KB_AT_MOST, "the-kernel's-memory-is-given-back", detail + 1);
    AppendNumber(AppendNumber(detail, "first", first->Handles), "last", last->Handles);
    Check(last->Handles <= first->Handles + HANDLES_AT_MOST, "handles-are-given-back", detail + 1);
}

/* Programs that are still there although all have been closed. */
static void ReportLeftOver(void)
{
    char detail[LINE_CAPACITY], *end = detail;
    ULONG index, count = 0;
    detail[0] = 0;
    for (index = 0; index < g_processCount; index++) {
        if (RanBefore(g_processes[index].ProcessId)) continue;
        count++;
        if (end - detail < LINE_CAPACITY - 80) end = AppendText(AppendWide(end, g_processes[index].Name, 32), " ");
    }
    Report("INFO", count != 0 ? "processes-that-stay" : "no-process-stays", detail);
}

/* Windows lets only the program in front bring another one there. This one, started a moment ago, is still
   allowed to lift that for a while (until the end of the session, if it does not come to its own end). */
static DWORD g_foregroundLockMs;
static BOOL  g_foregroundLockIsLifted;

static void LiftForegroundLock(void)
{
    g_foregroundLockIsLifted = SystemParametersInfoW(SPI_GETFOREGROUNDLOCKTIMEOUT_, 0, &g_foregroundLockMs, 0) &&
                               SystemParametersInfoW(SPI_SETFOREGROUNDLOCKTIMEOUT_, 0, NULL, 0);
}

static void RestoreForegroundLock(void)
{
    if (g_foregroundLockIsLifted) SystemParametersInfoW(SPI_SETFOREGROUNDLOCKTIMEOUT_, 0, (PVOID)(ULONG_PTR)g_foregroundLockMs, 0);
}

static void PrintResult(void)
{
    char line[80];
    AppendText(AppendNumber(AppendNumber(AppendText(line, REPORT_PREFIX "RESULT"), "pass", (ULONG)g_passed), "fail", (ULONG)g_failed), "\r\n");
    Print(line);
}

void start(void)
{
    static USAGE usage, firstClosed, lastClosed;
    HMODULE shell = LoadLibraryA("shell32.dll"), processStatus = LoadLibraryA("psapi.dll");
    ULONG rounds = SwitchNumber(L"/rounds", 4), dwellMs = SwitchNumber(L"/dwell", 60) * 1000, copies = SwitchNumber(L"/copies", 1);
    ULONG round, index;
    char detail[80];
    g_windowWaitMs = SwitchNumber(L"/wait", 300) * 1000;
    g_closeWaitMs = SwitchNumber(L"/close", 90) * 1000;
    g_random = SwitchNumber(L"/seed", 2000);
    g_holdMs = SwitchNumber(L"/hold", 0) * 1000;
    g_shellExecuteEx = (BOOL (WINAPI *)(TEST_SHELL_EXECUTE *))GetProcAddress(shell, "ShellExecuteExW");
    g_getSpecialFolderPath = (BOOL (WINAPI *)(HWND, LPWSTR, int, BOOL))GetProcAddress(shell, "SHGetSpecialFolderPathW");
    g_getPerformanceInfo = (BOOL (WINAPI *)(TEST_PERFORMANCE *, DWORD))GetProcAddress(processStatus, "GetPerformanceInfo");
    g_queryInformationProcess = (LONG (WINAPI *)(HANDLE, DWORD, PVOID, ULONG, PULONG))GetProcAddress(LoadLibraryA("ntdll.dll"), "NtQueryInformationProcess");
    g_getGuiResources = (DWORD (WINAPI *)(HANDLE, DWORD))GetProcAddress(LoadLibraryA("user32.dll"), "GetGuiResources");
    CoInitialize(NULL);
    ReadStartMenu();
    for (index = 0; index < g_programCount; index++) if (SwitchValue(L"/list") != NULL) Report("INFO", "program", g_programs[index].Name);
    AppendNumber(detail, "count", g_programCount);
    Check(g_programCount != 0, "programs-of-the-Start-menu", detail + 1);
    if (g_programCount == 0 || SwitchValue(L"/list") != NULL) { PrintResult(); ExitProcess((UINT)g_failed); }

    LookAround();
    for (index = 0; index < g_processCount; index++) g_before[index] = g_processes[index].ProcessId;        /* this program, too */
    g_beforeCount = g_processCount;
    for (index = 0; index < g_windowCount; index++) g_windowsBefore[index] = g_windows[index].Window;
    g_windowsBeforeCount = g_windowCount;
    Measure(&usage);
    ReportUsage("before", &usage);

    LiftForegroundLock();
    StartEveryProgram(copies);
    WatchUntilSettled(g_windowWaitMs + SILENT_AT_MOST_MS);
    Measure(&usage);
    ReportUsage("all-open", &usage);
    CheckDesktop("with all open");
    WatchFor(dwellMs);
    CloseAll(&firstClosed, "all-closed");

    StartEveryProgram(copies);
    for (round = 0; round < rounds; round++) {
        WatchUntilSettled(g_windowWaitMs + SILENT_AT_MOST_MS);
        WatchFor(dwellMs);
        Measure(&usage);
        ReportUsage("round", &usage);
        CheckDesktop("in a round");
        CloseSome(Running() / 3 + 1);
        CloseSomeFolders();
        for (index = g_toStartCount / 2; index < g_toStartCount; index++) g_toStart[index] = &g_programs[Chance(g_programCount)];
        StartAll();                                             /* while the others are closing */
    }
    WatchUntilSettled(g_windowWaitMs + SILENT_AT_MOST_MS);
    CloseAll(&lastClosed, "all-closed-again");
    ReportLeftOver();
    ReportPrograms();
    CheckGivenBack(&firstClosed, &lastClosed);
    CheckDesktop("afterwards");
    RestoreForegroundLock();
    CoUninitialize();
    PrintResult();
    ExitProcess((UINT)g_failed);
}
