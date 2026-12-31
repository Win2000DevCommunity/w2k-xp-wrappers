/*===========================================================================
  newernttest.c -- NEWERNT.EXE: "Run as newer NT". A program gets the Windows it
                   needs, and a newer one when it refuses that (modules/exspoof,
                   modules/exspoofgui, modules/excompat, the menu entry of Setup).

  WHAT
  ----
  The programs that are started are copies of this one in a folder of their own
  below the temporary one; what is different is in their files -- the Windows the
  header names, a function they import -- and in their command lines. Each writes
  down the version it sees.

    - ExSpoof.exe /newer: programs made for Windows NT 4.0 up to Windows 10 see
      the oldest Windows that is enough, Windows XP SP3 at least; one whose
      header says 4.0, but which imports a function of Windows Vista, sees
      Windows Vista. The exit code comes through;
    - what such a program starts sees the same Windows, or the newer one it was
      made for -- also a program without windows (NEWERNTC.EXE), into which
      ExCompat does not get by itself, and one that a batch file starts; a
      program that was given Windows XP for itself (/osver) hands down just that;
    - ExSpoofGui.exe /newer, with the user's part played by this program: one
      that refuses with a message and ends is offered the Windows it names;
      "Yes" starts it again with that one and is remembered for the file, until
      the file is another one; "No" does nothing; a second refusal leads
      further; messages in other languages; a refusal by a program that the
      first one has unpacked, whether that waits for it or not. A program with
      another message, or that goes on after it, is left alone. A damaged program,
      or one for x64: Windows' own message;
    - the entries Setup makes in the menu of Windows Explorer, for programs,
      packages and patches; a program started by it through the shell, from a
      folder and with a name that is not easy: spaces, "&", "%", letters of
      three scripts;
    - ExCompatCfg.exe takes the same names of Windows as ExSpoof. What it
      remembers for a program's name does not count for a run with ExSpoof; a
      program that such a run starts sees at least the run's Windows.

  Run it on Windows 2000 with ExWrapper, as a user who may administer it, with
  NEWERNTC.EXE beside it. It leaves nothing behind. No check depends on the
  language of Windows.

  Output: "NEWERNT: PASS|FAIL|INFO ..." on the console and COM1, the last line
  "NEWERNT: RESULT pass=... fail=...". Exit code: the number of failed checks.
===========================================================================*/
#include "excore.h"
#include "exverpresets.h"

#define REPORT_PREFIX            "NEWERNT: "
#define LINE_BYTES               900u
#define PATH_CHARACTERS          600u
#define ANSWER_LIMIT_MS          60000u           /* a window or a program that does not come by then never will */
#define INVALID_HANDLE_          ((HANDLE)(LONG_PTR)-1)

typedef HANDLE HWND;
typedef BOOL (CALLBACK *WINDOW_CALLBACK)(HWND window, LPARAM parameter);
typedef struct { DWORD Bytes; DWORD Unused[16]; } STARTUP;                    /* STARTUPINFOW */
typedef struct { HANDLE Process, Thread; DWORD ProcessId, ThreadId; } PROCESS;
typedef struct {                                                              /* OSVERSIONINFOEXW */
    DWORD Size, Major, Minor, Build, Platform;
    WCHAR ServicePackText[128];
    WORD  ServicePackMajor, ServicePackMinor, Suites;
    BYTE  ProductType, Reserved;
} SEEN_WINDOWS;
typedef struct {                                                              /* SHELLEXECUTEINFOW */
    DWORD   Size, Mask;
    HWND    Window;
    LPCWSTR Verb, File, Parameters, Directory;
    int     Show;
    HANDLE  Instance;
    PVOID   IdList;
    LPCWSTR Class;
    HANDLE  ClassKey;
    DWORD   HotKey;
    HANDLE  Icon, Process;
} SHELL_EXECUTE;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) DWORD   WINAPI GetFileSize(HANDLE, PDWORD);
__declspec(dllimport) BOOL    WINAPI SetFileTime(HANDLE, const DWORD *, const DWORD *, const DWORD *);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI CreateDirectoryW(LPCWSTR, PVOID);
__declspec(dllimport) BOOL    WINAPI RemoveDirectoryW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) HANDLE  WINAPI CreateFileMappingW(HANDLE, PVOID, DWORD, DWORD, DWORD, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenFileMappingW(DWORD, BOOL, LPCWSTR);
__declspec(dllimport) PVOID   WINAPI MapViewOfFile(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
__declspec(dllimport) BOOL    WINAPI GetVersionExW(SEEN_WINDOWS *);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR, STARTUP *, PROCESS *);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, DWORD *);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) int     WINAPI MessageBoxW(HWND, LPCWSTR, LPCWSTR, UINT);
__declspec(dllimport) HWND    WINAPI FindWindowExW(HWND, HWND, LPCWSTR, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI EnumChildWindows(HWND, WINDOW_CALLBACK, LPARAM);
__declspec(dllimport) int     WINAPI GetWindowTextW(HWND, LPWSTR, int);
__declspec(dllimport) HWND    WINAPI GetDlgItem(HWND, int);
__declspec(dllimport) BOOL    WINAPI PostMessageW(HWND, UINT, ULONG_PTR, LPARAM);
__declspec(dllimport) BOOL    WINAPI IsWindow(HWND);
__declspec(dllimport) BOOL    WINAPI IsWindowVisible(HWND);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, DWORD *, DWORD *, PVOID, DWORD *);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);
__declspec(dllimport) BOOL    WINAPI ShellExecuteExW(SHELL_EXECUTE *);

#define CURRENT_USER_            ((HANDLE)(ULONG_PTR)0x80000001u)
#define LOCAL_MACHINE_           ((HANDLE)(ULONG_PTR)0x80000002u)
#define CLASSES_ROOT_            ((HANDLE)(ULONG_PTR)0x80000000u)
#define KEY_READ_                0x20019u
#define KEY_WRITE_               0x20006u
#define WM_COMMAND_              0x0111u
#define IDOK_                    1
#define IDCANCEL_                2
#define IDYES_                   6
#define IDNO_                    7

/*---------------------------------------------------------------------------
  What the started programs write down: a piece of memory they share.
---------------------------------------------------------------------------*/
#define RUNS                     64
typedef struct { DWORD Major, Minor, Build, ServicePack; } RUN;
typedef struct { LONG volatile Count, Written; RUN Runs[RUNS]; } NOTEBOOK;
static const WCHAR kNotebookName[] = L"ExWrapper NEWERNT.EXE notebook";

/* What a target returns. */
#define TARGET_RUNS              77u
#define TARGET_REFUSES           1u

/* Write down what this program sees. */
static void WriteDownWindows(SEEN_WINDOWS *seen)
{
    HANDLE    mapping = OpenFileMappingW(0x000F001Fu, FALSE, kNotebookName);
    NOTEBOOK *notebook = mapping == NULL ? NULL : (NOTEBOOK *)MapViewOfFile(mapping, 0x000F001Fu, 0, 0, sizeof(NOTEBOOK));
    LONG      index;

    seen->Size = sizeof(*seen);
    GetVersionExW(seen);
    if (notebook == NULL) return;
    index = InterlockedIncrement(&notebook->Count) - 1;
    if (index >= RUNS) return;
    notebook->Runs[index].Major       = seen->Major;
    notebook->Runs[index].Minor       = seen->Minor;
    notebook->Runs[index].Build       = seen->Build & 0xFFFFu;
    notebook->Runs[index].ServicePack = seen->ServicePackMajor;
    InterlockedIncrement(&notebook->Written);
}

#ifdef NEWERNT_CONSOLE_ONLY
/* NEWERNTC.EXE: a program without windows. Nothing brings ExCompat into it; what
   it sees is its parent's doing. */
void start(void)
{
    SEEN_WINDOWS seen;
    WriteDownWindows(&seen);
    ExitProcess(TARGET_RUNS);
}
#else

static NOTEBOOK *g_notebook;
static DWORD g_passed, g_failed;
static WCHAR g_program[PATH_CHARACTERS];                  /* this program */
static WCHAR g_folder[PATH_CHARACTERS];                   /* where the copies are, with its last backslash */
static WCHAR g_installed[PATH_CHARACTERS];                /* ExWrapper's folder, likewise */

/*---------------------------------------------------------------------------
  Text and the report.
---------------------------------------------------------------------------*/
static char *PutText(char *to, const char *text)
{
    while (*text != 0) *to++ = *text++;
    *to = 0;
    return to;
}

static char *PutWide(char *to, const WCHAR *text)
{
    DWORD count = 0;
    for (; *text != 0 && count < 400; text++, count++) *to++ = *text >= ' ' && *text < 0x7F ? (char)*text : '?';
    *to = 0;
    return to;
}

static char *PutNumber(char *to, DWORD number)
{
    char digits[12];
    int  count = 0;
    do { digits[count++] = (char)('0' + number % 10); number /= 10; } while (number != 0);
    while (count > 0) *to++ = digits[--count];
    *to = 0;
    return to;
}

static void Say(const char *line)
{
    DWORD  length = 0, written, attempt;
    HANDLE port = INVALID_HANDLE_;
    while (line[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11), line, length, &written, NULL);
    for (attempt = 0; attempt < 50 && port == INVALID_HANDLE_; attempt++) {
        port = CreateFileW(L"COM1", 0x40000000u, 0, NULL, 3, 0, NULL);
        if (port == INVALID_HANDLE_) Sleep(4);
    }
    if (port == INVALID_HANDLE_) return;
    WriteFile(port, line, length, &written, NULL);
    CloseHandle(port);
}

/* One check: "<step>: <what>", and what was found when it fails. */
static void Check(BOOL holds, const char *step, const char *what, const char *found)
{
    char line[LINE_BYTES], *end = PutText(line, REPORT_PREFIX);
    if (holds) g_passed++; else g_failed++;
    end = PutText(PutText(PutText(PutText(end, holds ? "PASS " : "FAIL "), step), ": "), what);
    if (!holds) end = PutText(PutText(end, " -- "), found);
    PutText(end, "\r\n");
    Say(line);
}

static void CheckNumber(DWORD number, DWORD expected, const char *step, const char *what)
{
    char found[12];
    PutNumber(found, number);
    Check(number == expected, step, what, found);
}

static WCHAR *Append(WCHAR *to, LPCWSTR text)
{
    while (*text != 0) *to++ = *text++;
    *to = 0;
    return to;
}

static BOOL SameText(LPCWSTR first, LPCWSTR second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

/* Whether a text has a part, given in ASCII. */
static BOOL HasPart(LPCWSTR text, const char *part)
{
    DWORD i;
    for (; *text != 0; text++) {
        for (i = 0; part[i] != 0 && text[i] == (WCHAR)part[i]; i++) { }
        if (part[i] == 0) return TRUE;
    }
    return FALSE;
}

/*---------------------------------------------------------------------------
  The programs that are started.
---------------------------------------------------------------------------*/

/* The next argument, without its quotation marks; `rest` moves behind it. */
static BOOL NextArgument(LPCWSTR *rest, WCHAR *argument, DWORD capacity)
{
    LPCWSTR text = *rest;
    DWORD   length = 0;
    BOOL    isQuoted = FALSE;

    while (*text == ' ' || *text == '\t') text++;
    if (*text == 0) return FALSE;
    for (; *text != 0 && (isQuoted || (*text != ' ' && *text != '\t')); text++) {
        if (*text == '"') isQuoted = !isQuoted;
        else if (length + 1 < capacity) argument[length++] = *text;
    }
    argument[length] = 0;
    while (*text == ' ' || *text == '\t') text++;
    *rest = text;
    return TRUE;
}

static DWORD Number(LPCWSTR text)
{
    DWORD number = 0;
    for (; *text >= '0' && *text <= '9'; text++) number = number * 10 + (*text - '0');
    return number;
}

static DWORD RunCommand(LPCWSTR program, LPCWSTR arguments, BOOL waits)
{
    static WCHAR commandLine[4 * PATH_CHARACTERS];
    STARTUP startup;
    PROCESS process;
    DWORD   exitCode = 0xFFFFFFFFu, i;

    for (i = 0; i < sizeof(startup); i++) ((BYTE *)&startup)[i] = 0;
    startup.Bytes = sizeof(startup);
    Append(Append(Append(Append(commandLine, L"\""), program), L"\" "), arguments);
    if (!CreateProcessW(program, commandLine, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process)) return 0xFFFFFFFEu;
    CloseHandle(process.Thread);
    if (waits) {
        if (WaitForSingleObject(process.Process, ANSWER_LIMIT_MS) == 0) GetExitCodeProcess(process.Process, &exitCode);
        else TerminateProcess(process.Process, 1);
    }
    CloseHandle(process.Process);
    return exitCode;
}

/*
 * "/target ...": write down what is seen, then
 *     /refuse MAJOR MINOR "MESSAGE"  older than that: show the message and end
 *     /tell "MESSAGE"                show it and end, whatever is seen
 *     /goon "MESSAGE"                show it, and work on for ten seconds
 *     /start "PROGRAM" ARGUMENTS     start another program and wait for it
 *     /leave "PROGRAM" ARGUMENTS     start it and end
 */
static DWORD BeTarget(LPCWSTR rest)
{
    static WCHAR option[16], number[16], text[PATH_CHARACTERS];
    SEEN_WINDOWS seen;
    DWORD major, minor;

    WriteDownWindows(&seen);
    if (!NextArgument(&rest, option, 16)) return TARGET_RUNS;
    if (SameText(option, L"/refuse")) {
        NextArgument(&rest, number, 16); major = Number(number);
        NextArgument(&rest, number, 16); minor = Number(number);
        NextArgument(&rest, text, PATH_CHARACTERS);
        if (seen.Major > major || (seen.Major == major && seen.Minor >= minor)) return TARGET_RUNS;
        MessageBoxW(NULL, text, L"NEWERNT target", 0x10);
        return TARGET_REFUSES;
    }
    NextArgument(&rest, text, PATH_CHARACTERS);
    if (SameText(option, L"/tell") || SameText(option, L"/goon")) {
        MessageBoxW(NULL, text, L"NEWERNT target", 0x40);
        if (SameText(option, L"/goon")) Sleep(10000);
        return TARGET_RUNS;
    }
    if (SameText(option, L"/start") || SameText(option, L"/leave"))
        return RunCommand(text, rest, SameText(option, L"/start"));
    return TARGET_RUNS;
}

/*---------------------------------------------------------------------------
  Making them.
---------------------------------------------------------------------------*/
typedef struct { BYTE *Bytes; DWORD Size; } IMAGE;        /* a program's file */
static IMAGE g_self, g_console;                           /* this one's, and NEWERNTC.EXE's */

static DWORD Load32(const BYTE *bytes)
{
    return (DWORD)bytes[0] | (DWORD)bytes[1] << 8 | (DWORD)bytes[2] << 16 | (DWORD)bytes[3] << 24;
}

static BOOL ReadProgram(LPCWSTR path, IMAGE *image)
{
    HANDLE file = CreateFileW(path, 0x80000000u, 1, NULL, 3, 0, NULL);
    BOOL   isRead;
    if (file == INVALID_HANDLE_) return FALSE;
    image->Size  = GetFileSize(file, NULL);
    image->Bytes = (BYTE *)HeapAlloc(GetProcessHeap(), 0, image->Size);
    isRead = image->Bytes != NULL && ReadFile(file, image->Bytes, image->Size, &image->Size, NULL);
    CloseHandle(file);
    return isRead;
}

/*
 * A copy of a program, whose header names the Windows major.minor. withNewFunction:
 * it imports CreateMutexExW, which came with Windows Vista, where this one
 * imports GetProcessHeap (a copy that is a target does not call it).
 */
static void MakeProgramOf(IMAGE *image, WCHAR path[PATH_CHARACTERS], LPCWSTR name, DWORD major, DWORD minor,
                          BOOL withNewFunction)
{
    static const char kOld[] = "GetProcessHeap", kNew[] = "CreateMutexExW";
    BYTE  *version = image->Bytes + Load32(image->Bytes + 0x3C) + 24 + 48;
    BYTE   former[4];
    BYTE  *function = NULL;
    DWORD  i, k, written;
    HANDLE file;

    Append(Append(path, g_folder), name);
    for (i = 0; i < 4; i++) former[i] = version[i];
    version[0] = (BYTE)major; version[1] = 0; version[2] = (BYTE)minor; version[3] = 0;
    for (i = 0; withNewFunction && function == NULL && i + sizeof(kOld) <= image->Size; i += 2) {
        /* (An import's name stands at an even address, behind its hint; the file
           has the array above, too, but not before the imports.) */
        for (k = 0; k < sizeof(kOld) && image->Bytes[i + k] == (BYTE)kOld[k]; k++) { }
        if (k == sizeof(kOld)) function = image->Bytes + i;
    }
    if (function != NULL) for (k = 0; k < sizeof(kNew); k++) function[k] = (BYTE)kNew[k];
    file = CreateFileW(path, 0x40000000u, 0, NULL, 2, 0x80, NULL);
    if (file != INVALID_HANDLE_) {
        WriteFile(file, image->Bytes, image->Size, &written, NULL);
        CloseHandle(file);
    }
    if (function != NULL) for (k = 0; k < sizeof(kOld); k++) function[k] = (BYTE)kOld[k];
    for (i = 0; i < 4; i++) version[i] = former[i];
}

static void MakeProgram(WCHAR path[PATH_CHARACTERS], LPCWSTR name, DWORD major, DWORD minor, BOOL withNewFunction)
{
    MakeProgramOf(&g_self, path, name, major, minor, withNewFunction);
}

/* A small file with a text in ASCII, or the beginning of a program. */
static void MakeFile(WCHAR path[PATH_CHARACTERS], LPCWSTR name, const void *content, DWORD bytes)
{
    HANDLE file;
    DWORD  written;
    Append(Append(path, g_folder), name);
    file = CreateFileW(path, 0x40000000u, 0, NULL, 2, 0x80, NULL);
    if (file == INVALID_HANDLE_) return;
    WriteFile(file, content, bytes, &written, NULL);
    CloseHandle(file);
}

/* What was seen in the runs since the last call; TRUE when there was exactly the
   `index`th and it saw that. */
static void ForgetRuns(void)
{
    g_notebook->Count = g_notebook->Written = 0;
}

static void CheckSeen(LONG index, const char *preset, const char *step, const char *what)
{
    char  found[200], *end;
    const RUN *run = &g_notebook->Runs[index];
    const EX_VER_PRESET *windows = NULL;
    DWORD began = GetTickCount();
    int   i, k;

    while (g_notebook->Written <= index && GetTickCount() - began < ANSWER_LIMIT_MS) Sleep(50);
    for (i = 0; i < EX_VER_PRESET_COUNT && windows == NULL; i++) {
        for (k = 0; preset[k] != 0 && kExVerPresets[i].token[k] == preset[k]; k++) { }
        if (kExVerPresets[i].token[k] == preset[k]) windows = &kExVerPresets[i];
    }
    if (g_notebook->Written <= index) {
        PutText(PutNumber(PutText(found, "it did not run; runs: "), (DWORD)g_notebook->Written), "");
        Check(FALSE, step, what, found);
        return;
    }
    end = PutNumber(PutText(PutNumber(PutText(found, "it saw "), run->Major), "."), run->Minor);
    end = PutNumber(PutText(PutNumber(PutText(end, "."), run->Build), "."), run->ServicePack);
    Check(windows != NULL && run->Major == windows->major && run->Minor == windows->minor &&
          run->Build == windows->build && run->ServicePack == windows->servicePack, step, what, found);
}

/*---------------------------------------------------------------------------
  ExSpoof.exe /newer.
---------------------------------------------------------------------------*/
static DWORD RunSpoof(LPCWSTR options, LPCWSTR program, LPCWSTR arguments)
{
    static WCHAR spoof[PATH_CHARACTERS], commandLine[3 * PATH_CHARACTERS];
    Append(Append(spoof, g_installed), L"ExSpoof.exe");
    Append(Append(Append(Append(Append(commandLine, options), L" \""), program), L"\" "), arguments);
    return RunCommand(spoof, commandLine, TRUE);
}

static void CheckChoice(void)
{
    static const struct { DWORD Major, Minor; const char *Preset, *What; } kinds[] = {
        { 4, 0, "xpsp3", "made for Windows NT 4.0: sees Windows XP SP3" },
        { 5, 0, "xpsp3", "made for Windows 2000: sees Windows XP SP3" },
        { 5, 1, "xpsp3", "made for Windows XP: sees Windows XP SP3" },
        { 5, 2, "2003",  "made for Windows Server 2003: sees that" },
        { 6, 0, "vista", "made for Windows Vista: sees that" },
        { 6, 1, "win7",  "made for Windows 7: sees that" },
        { 6, 2, "win8",  "made for Windows 8: sees that" },
        { 6, 3, "win81", "made for Windows 8.1: sees that" },
        { 10, 0, "win10", "made for Windows 10: sees that" }
    };
    static const char step[] = "ExSpoof /newer";
    WCHAR path[PATH_CHARACTERS];
    DWORD i;

    for (i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
        MakeProgram(path, L"NNTKIND.EXE", kinds[i].Major, kinds[i].Minor, FALSE);
        ForgetRuns();
        CheckNumber(RunSpoof(L"/quiet /newer", path, L"/target"), TARGET_RUNS, step, "its exit code");
        CheckSeen(0, kinds[i].Preset, step, kinds[i].What);
    }
    MakeProgram(path, L"NNTKIND.EXE", 4, 0, TRUE);
    ForgetRuns();
    CheckNumber(RunSpoof(L"/quiet /newer", path, L"/target"), TARGET_RUNS, step, "its exit code");
    CheckSeen(0, "vista", step, "the header says NT 4.0, but it imports CreateMutexExW: sees Windows Vista");
    ForgetRuns();
    RunSpoof(L"/quiet /newer:win7", path, L"/target");
    CheckSeen(0, "win7", step, "with a preset (/newer:win7): sees that");
    MakeProgram(path, L"NNTKIND.EXE", 6, 1, FALSE);
    ForgetRuns();
    RunSpoof(L"/quiet /newer:vista", path, L"/target");
    CheckSeen(0, "win7", step, "/newer:vista, but it was made for Windows 7: sees Windows 7");
    DeleteFileW(path);
}

static void CheckChildren(void)
{
    static const char step[] = "what a program starts";
    static const char kBatch[] = "@\"%~dp0NNTOLD.EXE\" /target\r\n@\"%~dp0NNTSEVEN.EXE\"\r\n";
    static WCHAR parent[PATH_CHARACTERS], old[PATH_CHARACTERS], seven[PATH_CHARACTERS], batch[PATH_CHARACTERS],
                 arguments[3 * PATH_CHARACTERS];
    WCHAR *end;

    MakeProgram(parent, L"NNTPARNT.EXE", 5, 1, FALSE);
    MakeProgram(old, L"NNTOLD.EXE", 4, 0, FALSE);
    MakeProgram(seven, L"NNTSEVEN.EXE", 6, 1, FALSE);

    ForgetRuns();
    Append(Append(Append(arguments, L"/target /start \""), old), L"\" /target");
    CheckNumber(RunSpoof(L"/quiet /newer", parent, arguments), TARGET_RUNS, step, "an older program is started");
    CheckSeen(1, "xpsp3", step, "it sees the same Windows");
    ForgetRuns();
    end = Append(Append(Append(arguments, L"/target /start \""), seven), L"\" /target /start \"");
    Append(Append(end, old), L"\" /target");
    CheckNumber(RunSpoof(L"/quiet /newer", parent, arguments), TARGET_RUNS, step, "one made for Windows 7, which starts an older one");
    CheckSeen(0, "xpsp3", step, "the first sees Windows XP SP3");
    CheckSeen(1, "win7", step, "the second, made for Windows 7, sees that");
    CheckSeen(2, "win7", step, "the third what the second sees");
    ForgetRuns();
    Append(Append(Append(arguments, L"/target /start \""), seven), L"\" /target");
    RunSpoof(L"/quiet /osver:5.1.2600 /sp:3", parent, arguments);
    CheckSeen(1, "xpsp3", step, "of one that was given Windows XP SP3 and no more (/osver): that is what it sees");
    DeleteFileW(seven);

    /* Without windows: ExCompat gives it its version from the parent. */
    MakeProgramOf(&g_console, seven, L"NNTSEVEN.EXE", 6, 1, FALSE);
    ForgetRuns();
    Append(Append(Append(arguments, L"/target /start \""), seven), L"\"");
    CheckNumber(RunSpoof(L"/quiet /newer", parent, arguments), TARGET_RUNS, step, "a program without windows, for Windows 7");
    CheckSeen(1, "win7", step, "it sees that");
    ForgetRuns();
    RunSpoof(L"/quiet /osver:5.1.2600 /sp:3", parent, arguments);
    CheckSeen(1, "xpsp3", step, "the same started by one that was given Windows XP SP3 and no more");
    ForgetRuns();
    CheckNumber(RunSpoof(L"/quiet /newer", seven, L""), TARGET_RUNS, step, "the same started by ExSpoof itself");
    CheckSeen(0, "win7", step, "sees Windows 7, too");

    /* A batch file: the command processor sees the running Windows, and hands on. */
    MakeFile(batch, L"NNTBATCH.CMD", kBatch, sizeof(kBatch) - 1);
    ForgetRuns();
    CheckNumber(RunSpoof(L"/quiet /newer", batch, L""), TARGET_RUNS, step, "a batch file that starts two");
    CheckSeen(0, "xpsp3", step, "the older one sees Windows XP SP3");
    CheckSeen(1, "win7", step, "the one for Windows 7 sees that");
    DeleteFileW(batch);
    DeleteFileW(parent);
    DeleteFileW(old);
    DeleteFileW(seven);
}

/*---------------------------------------------------------------------------
  ExSpoofGui.exe /newer, and its user.
---------------------------------------------------------------------------*/
static HANDLE StartGui(LPCWSTR program, LPCWSTR arguments)
{
    static WCHAR gui[PATH_CHARACTERS], commandLine[4 * PATH_CHARACTERS];
    STARTUP startup;
    PROCESS process;
    DWORD   i;

    for (i = 0; i < sizeof(startup); i++) ((BYTE *)&startup)[i] = 0;
    startup.Bytes = sizeof(startup);
    Append(Append(gui, g_installed), L"ExSpoofGui.exe");
    Append(Append(Append(Append(Append(Append(commandLine, L"\""), gui), L"\" /newer \""), program), L"\" "), arguments);
    if (!CreateProcessW(gui, commandLine, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process)) return NULL;
    CloseHandle(process.Thread);
    return process.Process;
}

static BOOL CALLBACK KeepLongestText(HWND control, LPARAM parameter)
{
    WCHAR *longest = (WCHAR *)parameter;
    static WCHAR text[1000];
    DWORD length = 0, former = 0;
    GetWindowTextW(control, text, 1000);
    while (text[length] != 0) length++;
    while (longest[former] != 0) former++;
    if (length > former) Append(longest, text);
    return TRUE;
}

/* Wait for a message window with a title, take its text and press a button. FALSE:
   it has not come -- before `gui`, when that is not NULL, ended. */
static BOOL AnswerWindow(LPCWSTR title, int button, WCHAR text[1000], HANDLE gui)
{
    DWORD began = GetTickCount();
    HWND  window = NULL;

    text[0] = 0;
    while (window == NULL || !IsWindowVisible(window)) {
        if (GetTickCount() - began > ANSWER_LIMIT_MS) return FALSE;
        if (gui != NULL && WaitForSingleObject(gui, 0) == 0) return FALSE;
        Sleep(50);
        window = FindWindowExW(NULL, NULL, L"#32770", title);
    }
    Sleep(300);                                            /* a user is slower still */
    EnumChildWindows(window, KeepLongestText, (LPARAM)text);
    /* (A single "OK" has the number of "Cancel", so that Esc presses it.) */
    if (GetDlgItem(window, button) == NULL) button = IDCANCEL_;
    PostMessageW(window, WM_COMMAND_, (ULONG_PTR)button, (LPARAM)GetDlgItem(window, button));
    while (IsWindow(window) && GetTickCount() - began <= ANSWER_LIMIT_MS) Sleep(20);
    return TRUE;
}

static void CheckGuiEnds(HANDLE gui, const char *step, const char *what)
{
    BOOL hasEnded = gui != NULL && WaitForSingleObject(gui, ANSWER_LIMIT_MS) == 0;
    Check(hasEnded, step, what, gui == NULL ? "ExSpoofGui.exe was not started" : "ExSpoofGui.exe goes on");
    if (gui != NULL && !hasEnded) TerminateProcess(gui, 1);
    if (gui != NULL) CloseHandle(gui);
}

/* A question of ExSpoofGui's that names two Windows; `button` is the answer. */
static void AnswerQuestion(HANDLE gui, LPCWSTR name, const char *seen, const char *next, int button, const char *step)
{
    static WCHAR text[1000];
    static char  what[300];
    char found[LINE_BYTES];
    BOOL came = AnswerWindow(name, button, text, gui);
    PutText(PutText(PutText(PutText(what, "the user is asked: "), seen), " -> "), next);
    PutWide(PutText(found, came ? "the question is: " : "no question"), text);
    Check(came && HasPart(text, seen) && HasPart(text, next), step, what, found);
}

/* The target's own message. */
static void ReadRefusal(const char *step)
{
    static WCHAR text[1000];
    Check(AnswerWindow(L"NEWERNT target", IDOK_, text, NULL), step, "the program refuses", "no message");
}

/* The note for a file; empty when there is none. */
static void ReadNote(LPCWSTR path, WCHAR note[100])
{
    HANDLE key;
    DWORD  bytes = 99 * sizeof(WCHAR), type = 0;
    note[0] = 0;
    if (RegOpenKeyExW(CURRENT_USER_, L"Software\\ExWrapper\\NewerNT", 0, KEY_READ_, &key) != 0) return;
    if (RegQueryValueExW(key, path, NULL, &type, note, &bytes) == 0) note[bytes / sizeof(WCHAR)] = 0;
    else note[0] = 0;
    RegCloseKey(key);
}

static void ForgetNote(LPCWSTR path)
{
    HANDLE key;
    if (RegOpenKeyExW(CURRENT_USER_, L"Software\\ExWrapper\\NewerNT", 0, KEY_WRITE_, &key) != 0) return;
    RegDeleteValueW(key, path);
    RegCloseKey(key);
}

static void CheckRefusal(void)
{
    static WCHAR path[PATH_CHARACTERS], child[PATH_CHARACTERS], arguments[3 * PATH_CHARACTERS], note[100];
    static const WCHAR kVista[] = L"/target /refuse 6 0 \"This program requires Windows Vista or later.\"";
    static const DWORD kOtherTime[2] = { 0x12345678u, 0x01D00000u };
    const char *step = "a program that refuses Windows XP";
    char   found[LINE_BYTES];
    HANDLE gui, file;

    MakeProgram(path, L"NNTSETUP.EXE", 4, 0, FALSE);
    ForgetNote(path);

    /* No. */
    ForgetRuns();
    gui = StartGui(path, kVista);
    ReadRefusal(step);
    AnswerQuestion(gui, L"NNTSETUP.EXE", "Windows XP SP3", "Windows Vista SP2", IDNO_, step);
    CheckGuiEnds(gui, step, "\"No\": that is all");
    CheckNumber((DWORD)g_notebook->Written, 1, step, "it has run once");
    ReadNote(path, note);
    Check(note[0] == 0, step, "and nothing is remembered", "a note");

    /* Yes. */
    ForgetRuns();
    gui = StartGui(path, kVista);
    ReadRefusal(step);
    AnswerQuestion(gui, L"NNTSETUP.EXE", "Windows XP SP3", "Windows Vista SP2", IDYES_, step);
    CheckSeen(1, "vista", step, "\"Yes\": it runs again and sees Windows Vista SP2");
    CheckGuiEnds(gui, step, "and now it runs well");
    ReadNote(path, note);
    PutWide(PutText(found, "the note: "), note);
    Check(HasPart(note, "vista "), step, "the answer is remembered", found);
    ForgetRuns();
    CheckGuiEnds(StartGui(path, kVista), step, "the next time nothing is asked");
    CheckSeen(0, "vista", step, "it sees Windows Vista SP2 at once");

    /* Another file with the same name. */
    file = CreateFileW(path, 0x40000000u, 0, NULL, 3, 0, NULL);
    SetFileTime(file, NULL, NULL, kOtherTime);
    CloseHandle(file);
    ForgetRuns();
    CheckGuiEnds(StartGui(path, L"/target"), step, "another file takes its place");
    CheckSeen(0, "xpsp3", step, "that one sees Windows XP SP3");

    step = "one that refuses twice";
    ForgetNote(path);
    ForgetRuns();
    gui = StartGui(path, L"/target /refuse 6 1 \"This version of Windows is not supported.\"");
    ReadRefusal(step);
    AnswerQuestion(gui, L"NNTSETUP.EXE", "Windows XP SP3", "Windows Vista SP2", IDYES_, step);
    ReadRefusal(step);
    AnswerQuestion(gui, L"NNTSETUP.EXE", "Windows Vista SP2", "Windows 7 SP1", IDYES_, step);
    CheckSeen(2, "win7", step, "the third time it sees Windows 7 SP1");
    CheckGuiEnds(gui, step, "and runs");

    step = "one that says it in French, the number first";
    ForgetNote(path);
    ForgetRuns();
    gui = StartGui(path, L"/target /refuse 6 1 \"Ce programme requiert la version 6.1 ou sup\x00E9rieure de Windows.\"");
    ReadRefusal(step);
    AnswerQuestion(gui, L"NNTSETUP.EXE", "Windows XP SP3", "Windows 7 SP1", IDYES_, step);
    CheckSeen(1, "win7", step, "it sees Windows 7 SP1");
    CheckGuiEnds(gui, step, "and runs");

    /* The one that refuses is not the one that was started. */
    MakeProgram(child, L"NNTCHILD.TMP", 4, 0, FALSE);
    step = "one that has unpacked another one, which refuses";
    ForgetNote(path);
    ForgetRuns();
    Append(Append(Append(Append(arguments, L"/target /start \""), child), L"\" "), kVista);
    gui = StartGui(path, arguments);
    ReadRefusal(step);
    AnswerQuestion(gui, L"NNTSETUP.EXE", "Windows XP SP3", "Windows Vista SP2", IDYES_, step);
    CheckSeen(3, "vista", step, "the unpacked one sees Windows Vista SP2 then");
    CheckGuiEnds(gui, step, "and runs");
    step = "one that has unpacked another one and does not wait for it";
    ForgetNote(path);
    ForgetRuns();
    Append(Append(Append(Append(arguments, L"/target /leave \""), child), L"\" "), kVista);
    gui = StartGui(path, arguments);
    ReadRefusal(step);
    AnswerQuestion(gui, L"NNTSETUP.EXE", "Windows XP SP3", "Windows Vista SP2", IDYES_, step);
    CheckSeen(3, "vista", step, "the unpacked one sees Windows Vista SP2 then");
    CheckGuiEnds(gui, step, "and runs");
    DeleteFileW(child);

    ForgetNote(path);
    DeleteFileW(path);
}

/* Programs that are not to be asked about. */
static void CheckNoRefusal(void)
{
    static const struct { LPCWSTR Arguments; const char *What; } others[] = {
        { L"/target /tell \"The installation is complete.\"", "a program with another message" },
        { L"/target /tell \"Windows Media Player 10 is required.\"", "one that asks for something else" },
        { L"/target /goon \"This version of Windows is not supported.\"", "one that goes on after its message" }
    };
    static WCHAR path[PATH_CHARACTERS], text[1000];
    DWORD  i;
    HANDLE gui;

    MakeProgram(path, L"NNTOTHER.EXE", 4, 0, FALSE);
    for (i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
        ForgetRuns();
        gui = StartGui(path, others[i].Arguments);
        AnswerWindow(L"NEWERNT target", IDOK_, text, NULL);
        CheckGuiEnds(gui, others[i].What, "nothing is asked");
        CheckNumber((DWORD)g_notebook->Written, 1, others[i].What, "it has run once");
    }
    DeleteFileW(path);
}

/* Files that Windows does not start: its own message, in a window named after
   the file. */
static void CheckErrors(void)
{
    static WCHAR path[PATH_CHARACTERS], text[1000];
    BYTE  *machine = g_self.Bytes + Load32(g_self.Bytes + 0x3C) + 4, former = machine[0], formerHigh = machine[1];
    char   found[LINE_BYTES];
    HANDLE gui;
    BOOL   came;

    machine[0] = 0x64; machine[1] = 0x86;
    MakeProgram(path, L"NNTX64.EXE", 6, 0, FALSE);
    machine[0] = former; machine[1] = formerHigh;
    gui = StartGui(path, L"");
    came = AnswerWindow(L"NNTX64.EXE", IDOK_, text, gui);
    PutWide(PutText(found, "the message: "), text);
    Check(came && HasPart(text, "NNTX64.EXE"), "a 64-bit program", "Windows says why it is not started", found);
    CheckGuiEnds(gui, "a 64-bit program", "that is all");
    DeleteFileW(path);

    /* (The headers alone. A file without them Windows takes for a DOS program.) */
    MakeFile(path, L"NNTHALF.EXE", g_self.Bytes, 1024);
    gui = StartGui(path, L"");
    came = AnswerWindow(L"NNTHALF.EXE", IDOK_, text, gui);
    PutWide(PutText(found, "the message: "), text);
    Check(came && HasPart(text, "NNTHALF.EXE"), "a damaged program", "Windows says why it is not started", found);
    CheckGuiEnds(gui, "a damaged program", "that is all");
    DeleteFileW(path);
}

/*---------------------------------------------------------------------------
  The menu of Windows Explorer.
---------------------------------------------------------------------------*/
#define MENU_KEY L"ExWrapperNewerNT"

/* A key's default value. */
static BOOL ReadDefault(LPCWSTR keyName, WCHAR text[PATH_CHARACTERS])
{
    HANDLE key;
    DWORD  bytes = (PATH_CHARACTERS - 1) * sizeof(WCHAR), type = 0;
    LONG   status;
    text[0] = 0;
    if (RegOpenKeyExW(CLASSES_ROOT_, keyName, 0, KEY_READ_, &key) != 0) return FALSE;
    status = RegQueryValueExW(key, NULL, NULL, &type, text, &bytes);
    RegCloseKey(key);
    text[status == 0 ? bytes / sizeof(WCHAR) : 0] = 0;
    return status == 0;
}

static void CheckMenu(void)
{
    static const struct { LPCWSTR Extension; const char *What; } files[] = {
        { L".exe", "programs (.exe)" }, { L".msi", "packages (.msi)" }, { L".msp", "patches (.msp)" }
    };
    static const char step[] = "the menu of Windows Explorer";
    /* Spaces, signs of the command line, Greek, Cyrillic, Japanese. */
    static const WCHAR kName[] = L"NNT menu & 100% \x03B1\x0416\x65E5.EXE";
    static WCHAR class[PATH_CHARACTERS], key[2 * PATH_CHARACTERS], text[PATH_CHARACTERS], expected[2 * PATH_CHARACTERS],
                 path[PATH_CHARACTERS];
    SHELL_EXECUTE execute;
    char  found[LINE_BYTES];
    DWORD i;

    Append(Append(Append(expected, L"\""), g_installed), L"ExSpoofGui.exe\" /newer \"%1\" %*");
    for (i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        ReadDefault(files[i].Extension, class);
        Append(Append(Append(key, class), L"\\shell\\"), MENU_KEY);
        ReadDefault(key, text);
        PutWide(PutText(found, "no name in "), key);
        Check(text[0] != 0, step, files[i].What, found);
        Append(Append(Append(Append(key, class), L"\\shell\\"), MENU_KEY), L"\\command");
        ReadDefault(key, text);
        PutWide(PutText(found, "its command: "), text);
        Check(SameText(text, expected), step, "its command", found);
    }

    MakeProgram(path, kName, 6, 0, FALSE);
    ForgetRuns();
    for (i = 0; i < sizeof(execute); i++) ((BYTE *)&execute)[i] = 0;
    execute.Size       = sizeof(execute);
    execute.Mask       = 0x00000440u;                      /* SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI */
    execute.Verb       = MENU_KEY;
    execute.File       = path;
    execute.Parameters = L"/target";
    execute.Show       = 1;
    PutNumber(PutText(found, "error "), ShellExecuteExW(&execute) ? 0 : GetLastError());
    Check(execute.Process != NULL, step, "the shell starts a program with a difficult name by it", found);
    if (execute.Process != NULL) {
        CheckGuiEnds(execute.Process, step, "and it runs");
        CheckSeen(0, "vista", step, "it was made for Windows Vista, and sees that");
    }
    DeleteFileW(path);
}

/*---------------------------------------------------------------------------
  ExCompatCfg.exe: a program that is remembered with one of the same names.
---------------------------------------------------------------------------*/
static void Remember(const char *preset)
{
    static WCHAR tool[PATH_CHARACTERS], arguments[100];
    WCHAR *end = Append(arguments, L"/set NNTKNOWN.EXE ");
    while (*preset != 0) *end++ = (WCHAR)*preset++;
    *end = 0;
    Append(Append(tool, g_installed), L"ExCompatCfg.exe");
    RunCommand(tool, arguments, TRUE);
}

static void CheckRemembered(void)
{
    static const char *const names[] = { "xpsp3", "2003", "vista", "win7", "win8", "win81", "win10" };
    static const char step[] = "a remembered program";
    static WCHAR path[PATH_CHARACTERS], parent[PATH_CHARACTERS], tool[PATH_CHARACTERS], arguments[2 * PATH_CHARACTERS];
    char  what[100];
    DWORD i;

    MakeProgram(path, L"NNTKNOWN.EXE", 5, 0, FALSE);
    MakeProgram(parent, L"NNTPARNT.EXE", 5, 0, FALSE);
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        Remember(names[i]);
        ForgetRuns();
        RunCommand(path, L"/target", TRUE);
        PutText(PutText(what, "as "), names[i]);
        CheckSeen(0, names[i], step, what);
    }

    /* Many programs have the same name; a run with ExSpoof means this one. */
    Remember("xpsp3");
    ForgetRuns();
    RunSpoof(L"/quiet /newer:vista", path, L"/target");
    CheckSeen(0, "vista", step, "Windows XP SP3 is remembered, but it is run as Windows Vista: sees that");
    ForgetRuns();
    RunSpoof(L"/quiet /osver:5.0.2195 /sp:4", path, L"/target");
    CheckSeen(0, "2000", step, "Windows XP SP3 is remembered, but it is run as Windows 2000: sees that");
    Append(Append(Append(arguments, L"/target /start \""), path), L"\" /target");
    ForgetRuns();
    RunSpoof(L"/quiet /newer:vista", parent, arguments);
    CheckSeen(1, "vista", step, "Windows XP SP3 is remembered, a run as newer NT with Windows Vista starts it: sees Vista");
    ForgetRuns();
    RunSpoof(L"/quiet /osver:6.0.6002 /sp:2", parent, arguments);
    CheckSeen(1, "xpsp3", step, "Windows XP SP3 is remembered, a program given Vista and no more starts it: sees Windows XP");
    Remember("win7");
    ForgetRuns();
    RunSpoof(L"/quiet /newer:vista", parent, arguments);
    CheckSeen(1, "win7", step, "Windows 7 is remembered, a run as newer NT with Windows Vista starts it: sees Windows 7");

    Append(Append(tool, g_installed), L"ExCompatCfg.exe");
    RunCommand(tool, L"/del NNTKNOWN.EXE", TRUE);
    DeleteFileW(parent);
    DeleteFileW(path);
}

/*---------------------------------------------------------------------------
  The command line.
---------------------------------------------------------------------------*/
static BOOL Prepare(void)
{
    HANDLE mapping, key;
    DWORD  bytes = (PATH_CHARACTERS - 20) * sizeof(WCHAR), type = 0, length;

    mapping = CreateFileMappingW(INVALID_HANDLE_, NULL, 4, 0, sizeof(NOTEBOOK), kNotebookName);
    g_notebook = mapping == NULL ? NULL : (NOTEBOOK *)MapViewOfFile(mapping, 0x000F001Fu, 0, 0, sizeof(NOTEBOOK));
    if (g_notebook == NULL || !ReadProgram(g_program, &g_self)) return FALSE;
    Append(g_folder, g_program);                           /* NEWERNTC.EXE stands beside this program */
    for (length = 0; g_folder[length] != 0; length++) if (g_folder[length] == '\\') type = length + 1;
    Append(g_folder + type, L"NEWERNTC.EXE");
    type = 0;
    if (!ReadProgram(g_folder, &g_console)) return FALSE;
    length = GetTempPathW(MAX_PATH, g_folder);
    Append(g_folder + length, L"ExWrapper Newer NT Test");
    CreateDirectoryW(g_folder, NULL);
    for (length = 0; g_folder[length] != 0; length++) { }
    Append(g_folder + length, L"\\");
    if (RegOpenKeyExW(LOCAL_MACHINE_, L"SOFTWARE\\ExWrapper", 0, KEY_READ_, &key) != 0) return FALSE;
    if (RegQueryValueExW(key, L"InstallDir", NULL, &type, g_installed, &bytes) != 0) bytes = 0;
    RegCloseKey(key);
    g_installed[bytes / sizeof(WCHAR)] = 0;
    for (length = 0; g_installed[length] != 0; length++) { }
    if (length != 0 && g_installed[length - 1] != '\\') Append(g_installed + length, L"\\");
    return length != 0;
}

void start(void)
{
    static WCHAR argument[PATH_CHARACTERS];
    LPCWSTR rest = GetCommandLineW();
    char    line[LINE_BYTES], error[40];
    DWORD   length;

    GetModuleFileNameW(NULL, g_program, PATH_CHARACTERS);
    NextArgument(&rest, argument, PATH_CHARACTERS);        /* the program itself */
    if (NextArgument(&rest, argument, PATH_CHARACTERS) && SameText(argument, L"/target")) ExitProcess(BeTarget(rest));

    if (Prepare()) {
        CheckChoice();
        CheckChildren();
        CheckRefusal();
        CheckNoRefusal();
        CheckErrors();
        CheckMenu();
        CheckRemembered();
    } else {
        PutNumber(PutText(error, "error "), GetLastError());
        Check(FALSE, "ExWrapper", "is installed", error);
    }
    for (length = 0; g_folder[length] != 0; length++) { }
    if (length != 0) g_folder[length - 1] = 0;
    RemoveDirectoryW(g_folder);
    PutText(PutNumber(PutText(PutNumber(PutText(PutText(line, REPORT_PREFIX), "RESULT pass="), g_passed), " fail="), g_failed), "\r\n");
    Say(line);
    ExitProcess(g_failed);
}
#endif /* NEWERNT_CONSOLE_ONLY */
