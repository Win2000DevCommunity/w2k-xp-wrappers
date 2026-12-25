/*===========================================================================
  attachconsoletest.c -- ATTACHC.EXE: Windows XP's AttachConsole, checked the
                         same way on Windows XP and on Windows 2000.

  Windows 2000's console server could not attach a running process to a
  console; ExWrapper's ExConsrv.dll extends it inside csrss and ExKernel's
  AttachConsole uses it (include/exconsole.h, modules/exconsrv/exconsrv.c,
  modules/exkernel/exkernel_console.c).

  What it does (run it from a console -- a command prompt or a batch file):
    the parent (this program in its console) starts a copy of itself with
    DETACHED_PROCESS and CREATE_NEW_PROCESS_GROUP -- a process without a
    console, as a GUI program is -- and waits for it. The child:
      no-console-at-start   GetConsoleWindow() is NULL
      attach-missing-process AttachConsole(a process id nobody has) fails
      attach-parent         AttachConsole(ATTACH_PARENT_PROCESS) succeeds
      console-window        GetConsoleWindow() is the parent's console window
      standard-handles      GetStdHandle(input/output/error): XP's 3, 7, 11
      write-console         WriteConsoleW of a mark to the parent's console
      attach-twice          a second AttachConsole: ERROR_ACCESS_DENIED
      ctrl-break            GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, its own
                            group) reaches its SetConsoleCtrlHandler handler
      free-console          FreeConsole(); GetConsoleWindow() NULL again
      attach-after-free     AttachConsole(ATTACH_PARENT_PROCESS) once more
      attach-self           AttachConsole(its own id), no console there
    and writes "PASS|FAIL <check> <what it saw>" lines to a log file; the
    parent prints them, then checks that the child's mark is in its own
    console's screen buffer and that the child ended without failures.

  Then the console cmd.exe leaves after a command run with "> file 2>&1":
  the parent closes its handle 7 (its output kept in another slot) and starts
  a second child, which attaches and writes a second mark through its
  standard output:
      freed-slot-attach     AttachConsole(ATTACH_PARENT_PROCESS) succeeds
      freed-slot-standard-output
                            Windows XP's SrvAttachConsole names handle 7 as
                            standard output all the same: on Windows XP the
                            child has no handle 7 (WriteConsoleW:
                            ERROR_INVALID_HANDLE); with ExWrapper's
                            AttachConsole the slot is filled with the
                            console's screen buffer -- still handle 7 -- and
                            the write works (exkernel_console.c, "STANDARD
                            HANDLES THAT WORK"; DEFERRED_LOWLEVEL.md B37)
      freed-slot-mark       the parent finds the second mark in its console
                            with ExWrapper's AttachConsole, and not on XP
  Which of the two answers is expected is decided by whose AttachConsole
  kernel32 hands out: ExKernel.dll's (Windows 2000 + ExWrapper) or its own
  (Windows XP).
  "ATTACHC: PASS|FAIL <check>" per check, "ATTACHC: RESULT pass=<n> fail=<m>"
  at the end (exit code: failures). Console and COM1, hand-formatted (no C
  runtime).
===========================================================================*/
#include "excore.h"

typedef HANDLE HWND;

typedef struct {
    DWORD cb; LPWSTR reserved, desktop, title;
    DWORD x, y, xSize, ySize, xCountChars, yCountChars, fillAttribute, flags;
    WORD showWindow, reserved2; BYTE *reserved3; HANDLE stdInput, stdOutput, stdError;
} STARTUP_INFO_W;
typedef struct { HANDLE process, thread; DWORD processId, threadId; } PROCESS_INFO;
typedef struct { SHORT x, y; } CONSOLE_COORD;
typedef struct { SHORT left, top, right, bottom; } CONSOLE_RECT;
typedef struct {
    CONSOLE_COORD size, cursorPosition; WORD attributes; CONSOLE_RECT window; CONSOLE_COORD maximumWindowSize;
} CONSOLE_SCREEN_BUFFER_INFO_;
typedef BOOL (WINAPI *CTRL_HANDLER)(DWORD);

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR,
                                                    STARTUP_INFO_W *, PROCESS_INFO *);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, PDWORD);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) BOOL    WINAPI AttachConsole(DWORD);
__declspec(dllimport) BOOL    WINAPI FreeConsole(void);
__declspec(dllimport) HWND    WINAPI GetConsoleWindow(void);
__declspec(dllimport) BOOL    WINAPI WriteConsoleW(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI SetConsoleCtrlHandler(CTRL_HANDLER, BOOL);
__declspec(dllimport) BOOL    WINAPI GenerateConsoleCtrlEvent(DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI GetConsoleScreenBufferInfo(HANDLE, CONSOLE_SCREEN_BUFFER_INFO_ *);
__declspec(dllimport) BOOL    WINAPI ReadConsoleOutputCharacterW(HANDLE, LPWSTR, DWORD, CONSOLE_COORD, PDWORD);
__declspec(dllimport) BOOL    WINAPI GetConsoleMode(HANDLE, PDWORD);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL    WINAPI DuplicateHandle(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD);
__declspec(dllimport) BOOL    WINAPI SetStdHandle(DWORD, HANDLE);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) PVOID   WINAPI GetProcAddress(HMODULE, const char *);

#define GENERIC_READ_             0x80000000UL
#define GENERIC_WRITE_            0x40000000UL
#define FILE_SHARE_READ_WRITE_    0x00000003UL
#define CREATE_ALWAYS_            2UL
#define OPEN_EXISTING_            3UL
#define STD_INPUT_HANDLE_         ((DWORD)-10)
#define STD_OUTPUT_HANDLE_        ((DWORD)-11)
#define STD_ERROR_HANDLE_         ((DWORD)-12)
#define DETACHED_PROCESS_         0x00000008UL
#define CREATE_NEW_PROCESS_GROUP_ 0x00000200UL
#define CTRL_BREAK_EVENT_         1UL
#define ATTACH_PARENT_PROCESS_    ((DWORD)-1)
#define WAIT_OBJECT_0_            0UL
#define ERROR_INVALID_HANDLE_     6UL
#define ERROR_ACCESS_DENIED_      5UL
#define ERROR_GEN_FAILURE_        31UL
#define CHILD_TIMEOUT_MS          60000UL
#define MISSING_PROCESS_ID        0x7FFFFFFCUL       /* process ids are multiples of 4; nobody has this */

/*---------------------------------------------------------------------------
  Output: lines to the console and COM1 (the parent) or to the log (the child).
---------------------------------------------------------------------------*/
static char   g_line[512];
static DWORD  g_lineLength;
static int    g_passed, g_failed;
static HANDLE g_childLog = INVALID_HANDLE_VALUE;   /* the child writes here */

static void Put(const char *text)
{
    while (*text && g_lineLength < sizeof(g_line) - 3) g_line[g_lineLength++] = *text++;
}

static void PutDecimal(DWORD value)
{
    char digits[12]; int k = 11;
    digits[k] = 0;
    do { digits[--k] = (char)('0' + value % 10); value /= 10; } while (value);
    Put(digits + k);
}

static void PutHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    int shift;
    Put("0x");
    for (shift = 28; shift >= 0; shift -= 4) { char one[2]; one[0] = digits[(value >> shift) & 15]; one[1] = 0; Put(one); }
}

static void EndLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    Put("\r\n");
    if (g_childLog != INVALID_HANDLE_VALUE) {
        WriteFile(g_childLog, g_line, g_lineLength, &written, NULL);
        g_lineLength = 0;
        return;
    }
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), g_line, g_lineLength, &written, NULL);
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) { WriteFile(port, g_line, g_lineLength, &written, NULL); CloseHandle(port); }
    g_lineLength = 0;
}

/* One check: "<prefix> PASS|FAIL <check>", then the caller adds what it saw. */
static void Report(const char *prefix, BOOL passed, const char *check)
{
    if (passed) g_passed++; else g_failed++;
    Put(prefix);
    Put(passed ? " PASS " : " FAIL ");
    Put(check);
}

/* For the record: the console handles a process holds (3, 7, 11, ... --
   the console server's handle table, index * 4 + 3), each with its kind:
   I an input buffer, O a screen buffer (GetConsoleMode answers for both; a
   screen buffer also answers GetConsoleScreenBufferInfo). A process attached
   to a console holds what Windows XP's attach gives it. */
static void PutConsoleHandles(void)
{
    DWORD index, mode;
    for (index = 0; index < 12; index++) {
        HANDLE handle = (HANDLE)(ULONG_PTR)(index * 4 + 3);
        CONSOLE_SCREEN_BUFFER_INFO_ info;
        if (!GetConsoleMode(handle, &mode)) continue;
        Put(" "); PutDecimal(index * 4 + 3);
        Put(GetConsoleScreenBufferInfo(handle, &info) ? "O" : "I");
    }
}

/*---------------------------------------------------------------------------
  Command-line helpers.
---------------------------------------------------------------------------*/
static const WCHAR *SkipProgramName(const WCHAR *commandLine)
{
    if (*commandLine == '"') {
        commandLine++;
        while (*commandLine && *commandLine != '"') commandLine++;
        if (*commandLine == '"') commandLine++;
    } else {
        while (*commandLine && *commandLine != ' ' && *commandLine != '\t') commandLine++;
    }
    while (*commandLine == ' ' || *commandLine == '\t') commandLine++;
    return commandLine;
}

static const WCHAR *ReadDecimal(const WCHAR *text, DWORD *value)
{
    *value = 0;
    while (*text >= '0' && *text <= '9') *value = *value * 10 + (DWORD)(*text++ - '0');
    while (*text == ' ') text++;
    return text;
}

static WCHAR *AppendText(WCHAR *at, const WCHAR *text)
{
    while (*text) *at++ = *text++;
    *at = 0;
    return at;
}

static WCHAR *AppendDecimal(WCHAR *at, DWORD value)
{
    WCHAR digits[12]; int k = 11;
    digits[k] = 0;
    do { digits[--k] = (WCHAR)('0' + value % 10); value /= 10; } while (value);
    return AppendText(at, digits + k);
}

/*===========================================================================
  The child: a process without a console, as a GUI program is.
===========================================================================*/
static HANDLE g_ctrlBreakSeen;

static BOOL WINAPI CtrlHandler(DWORD controlType)
{
    if (controlType == CTRL_BREAK_EVENT_) {
        SetEvent(g_ctrlBreakSeen);
        return TRUE;
    }
    return FALSE;
}

#define DUPLICATE_SAME_ACCESS_  0x00000002UL

static const char kChild[] = "ATTACHC-CHILD:";

static void ReportAttach(const char *check, BOOL expectedResult, DWORD expectedError, BOOL result, DWORD error)
{
    BOOL passed = result == expectedResult && (result || error == expectedError);
    Report(kChild, passed, check);
    Put(" result="); PutDecimal((DWORD)result);
    if (!result) { Put(" error="); PutDecimal(error); }
    EndLine();
}

static int ChildMain(const WCHAR *arguments)
{
    DWORD parentWindow, written, error;
    const WCHAR *logPath;
    WCHAR mark[64], *at;
    HWND window;
    BOOL result;

    arguments = ReadDecimal(arguments, &parentWindow);
    logPath = arguments;
    g_childLog = CreateFileW(logPath, GENERIC_WRITE_, FILE_SHARE_READ_WRITE_, NULL, CREATE_ALWAYS_, 0, NULL);
    if (g_childLog == INVALID_HANDLE_VALUE)
        return 100;
    g_ctrlBreakSeen = CreateEventW(NULL, TRUE, FALSE, NULL);

    window = GetConsoleWindow();
    Report(kChild, window == NULL, "no-console-at-start");
    Put(" window="); PutHex((DWORD)(ULONG_PTR)window); EndLine();

    SetLastError(0);
    result = AttachConsole(MISSING_PROCESS_ID);
    error = GetLastError();
    ReportAttach("attach-missing-process", FALSE, ERROR_GEN_FAILURE_, result, error);

    SetLastError(0);
    result = AttachConsole(ATTACH_PARENT_PROCESS_);
    error = GetLastError();
    ReportAttach("attach-parent", TRUE, 0, result, error);

    Put(kChild); Put(" INFO console-handles"); PutConsoleHandles(); EndLine();
    window = GetConsoleWindow();
    Report(kChild, window != NULL && (DWORD)(ULONG_PTR)window == parentWindow, "console-window");
    Put(" window="); PutHex((DWORD)(ULONG_PTR)window); Put(" parent="); PutHex(parentWindow); EndLine();

    {
        HANDLE input = GetStdHandle(STD_INPUT_HANDLE_), output = GetStdHandle(STD_OUTPUT_HANDLE_);
        HANDLE errorOutput = GetStdHandle(STD_ERROR_HANDLE_);
        Report(kChild, input == (HANDLE)3 && output == (HANDLE)7 && errorOutput == (HANDLE)11, "standard-handles");
        Put(" input="); PutHex((DWORD)(ULONG_PTR)input); Put(" output="); PutHex((DWORD)(ULONG_PTR)output);
        Put(" error="); PutHex((DWORD)(ULONG_PTR)errorOutput); EndLine();
    }

    at = AppendText(mark, L"ATTACHC-MARK-");
    at = AppendDecimal(at, GetCurrentProcessId());
    at = AppendText(at, L"\r\n");
    written = 0;
    result = WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE_), mark, (DWORD)(at - mark), &written, NULL);
    error = GetLastError();
    Report(kChild, result && written == (DWORD)(at - mark), "write-console");
    Put(" result="); PutDecimal((DWORD)result); Put(" written="); PutDecimal(written);
    if (!result) { Put(" error="); PutDecimal(error); }
    EndLine();

    SetLastError(0);
    result = AttachConsole(ATTACH_PARENT_PROCESS_);
    error = GetLastError();
    ReportAttach("attach-twice", FALSE, ERROR_ACCESS_DENIED_, result, error);

    {
        BOOL registered = SetConsoleCtrlHandler(CtrlHandler, TRUE);
        BOOL generated = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT_, GetCurrentProcessId());
        DWORD wait = WaitForSingleObject(g_ctrlBreakSeen, 10000);
        Report(kChild, registered && generated && wait == WAIT_OBJECT_0_, "ctrl-break");
        Put(" registered="); PutDecimal((DWORD)registered); Put(" generated="); PutDecimal((DWORD)generated);
        Put(" wait="); PutDecimal(wait); EndLine();
        SetConsoleCtrlHandler(CtrlHandler, FALSE);
    }

    result = FreeConsole();
    window = GetConsoleWindow();
    Report(kChild, result && window == NULL, "free-console");
    Put(" result="); PutDecimal((DWORD)result); Put(" window="); PutHex((DWORD)(ULONG_PTR)window); EndLine();

    SetLastError(0);
    result = AttachConsole(ATTACH_PARENT_PROCESS_);
    error = GetLastError();
    ReportAttach("attach-after-free", TRUE, 0, result, error);
    if (result) {
        window = GetConsoleWindow();
        Report(kChild, (DWORD)(ULONG_PTR)window == parentWindow, "console-window-again");
        Put(" window="); PutHex((DWORD)(ULONG_PTR)window); EndLine();
        FreeConsole();
    }

    SetLastError(0);
    result = AttachConsole(GetCurrentProcessId());
    error = GetLastError();
    ReportAttach("attach-self", FALSE, ERROR_INVALID_HANDLE_, result, error);

    Put(kChild); Put(" RESULT pass="); PutDecimal((DWORD)g_passed); Put(" fail="); PutDecimal((DWORD)g_failed);
    EndLine();
    CloseHandle(g_childLog);
    return g_failed;
}

/* TRUE when kernel32's AttachConsole is ExKernel.dll's (Windows 2000 +
   ExWrapper: the augmented kernel32 forwards it there) rather than kernel32's
   own (Windows XP): the address GetProcAddress gives lies inside ExKernel's
   image (its SizeOfImage, from the PE header the loader mapped). */
static BOOL AttachConsoleIsExWrappers(void)
{
    static const WCHAR kExKernel[] = { 'E','x','K','e','r','n','e','l','.','d','l','l', 0 };
    static const WCHAR kKernel32[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    const BYTE *exKernel = (const BYTE *)GetModuleHandleW(kExKernel);
    ULONG_PTR attach = (ULONG_PTR)GetProcAddress(GetModuleHandleW(kKernel32), "AttachConsole");
    DWORD headerOffset, imageSize;
    if (exKernel == NULL || attach == 0) return FALSE;
    headerOffset = *(const DWORD *)(exKernel + 0x3C);                 /* IMAGE_DOS_HEADER.e_lfanew */
    imageSize = *(const DWORD *)(exKernel + headerOffset + 0x18 + 0x38); /* OptionalHeader.SizeOfImage */
    return attach >= (ULONG_PTR)exKernel && attach < (ULONG_PTR)exKernel + imageSize;
}

/* The second child: started in a console whose slot 7 the parent closed, as
   cmd.exe leaves it after a command run with "> file 2>&1". */
static int FreedSlotChildMain(const WCHAR *arguments)
{
    DWORD parentWindow, written = 0, error, writeError = 0;
    BOOL result, wrote, exWrapper = AttachConsoleIsExWrappers();
    HANDLE input, output, errorOutput;
    WCHAR mark[64], *at;

    arguments = ReadDecimal(arguments, &parentWindow);
    g_childLog = CreateFileW(arguments, GENERIC_WRITE_, FILE_SHARE_READ_WRITE_, NULL, CREATE_ALWAYS_, 0, NULL);
    if (g_childLog == INVALID_HANDLE_VALUE)
        return 100;

    SetLastError(0);
    result = AttachConsole(ATTACH_PARENT_PROCESS_);
    error = GetLastError();
    ReportAttach("freed-slot-attach", TRUE, 0, result, error);
    if (!result) {
        Put(kChild); Put(" RESULT pass="); PutDecimal((DWORD)g_passed); Put(" fail="); PutDecimal((DWORD)g_failed);
        EndLine();
        CloseHandle(g_childLog);
        return g_failed;
    }
    Put(kChild); Put(" INFO console-handles"); PutConsoleHandles(); EndLine();

    input = GetStdHandle(STD_INPUT_HANDLE_);
    output = GetStdHandle(STD_OUTPUT_HANDLE_);
    errorOutput = GetStdHandle(STD_ERROR_HANDLE_);
    at = AppendText(mark, L"ATTACHC-FREED-SLOT-MARK-");
    at = AppendDecimal(at, GetCurrentProcessId());
    at = AppendText(at, L"\r\n");
    SetLastError(0);
    wrote = WriteConsoleW(output, mark, (DWORD)(at - mark), &written, NULL);
    if (!wrote) writeError = GetLastError();

    /* Windows XP names handle 7 in both cases; only ExWrapper's attach gives
       the process a handle 7 that is the console's screen buffer. */
    if (exWrapper)
        Report(kChild, output == (HANDLE)7 && wrote && written == (DWORD)(at - mark),
               "freed-slot-standard-output (ExWrapper: the console's screen buffer)");
    else
        Report(kChild, output == (HANDLE)7 && !wrote && writeError == ERROR_INVALID_HANDLE_,
               "freed-slot-standard-output (Windows XP: no handle 7)");
    Put(" input="); PutHex((DWORD)(ULONG_PTR)input); Put(" output="); PutHex((DWORD)(ULONG_PTR)output);
    Put(" error="); PutHex((DWORD)(ULONG_PTR)errorOutput); Put(" write="); PutDecimal((DWORD)wrote);
    if (!wrote) { Put(" write-error="); PutDecimal(writeError); }
    EndLine();

    FreeConsole();
    Put(kChild); Put(" RESULT pass="); PutDecimal((DWORD)g_passed); Put(" fail="); PutDecimal((DWORD)g_failed);
    EndLine();
    CloseHandle(g_childLog);
    return g_failed;
}

/*===========================================================================
  The parent: in its console, it starts the child and checks what it did.
===========================================================================*/
static BOOL ScreenBufferHolds(const WCHAR *text)
{
    static WCHAR row[1024];
    CONSOLE_SCREEN_BUFFER_INFO_ info;
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE_);
    CONSOLE_COORD start;
    DWORD read;
    SHORT line;

    if (!GetConsoleScreenBufferInfo(output, &info) || info.size.x <= 0 || info.size.x > 1024)
        return FALSE;
    for (line = 0; line < info.size.y; line++) {
        DWORD column;
        start.x = 0; start.y = line;
        if (!ReadConsoleOutputCharacterW(output, row, (DWORD)info.size.x, start, &read))
            continue;
        for (column = 0; column < read; column++) {
            DWORD k = 0;
            while (text[k] && column + k < read && row[column + k] == text[k]) k++;
            if (!text[k]) return TRUE;
        }
    }
    return FALSE;
}

/* Start this program as a console-less child ("/child" or "/child2"), wait
   for it, report how it ended and print its log. FALSE when it did not start. */
static BOOL RunChild(const WCHAR *mode, HWND window, const WCHAR *logPath, PROCESS_INFO *child,
                     const char *startedCheck, const char *endedCheck)
{
    static WCHAR program[520], commandLine[1200];
    static char logText[8192];
    STARTUP_INFO_W startup;
    DWORD exitCode = 0xFFFFFFFF, read = 0, byte, wait;
    WCHAR *at;
    HANDLE log;
    BOOL started;

    GetModuleFileNameW(NULL, program, 519);
    DeleteFileW(logPath);
    at = AppendText(commandLine, L"\"");
    at = AppendText(at, program);
    at = AppendText(at, L"\" ");
    at = AppendText(at, mode);
    at = AppendText(at, L" ");
    at = AppendDecimal(at, (DWORD)(ULONG_PTR)window);
    at = AppendText(at, L" ");
    AppendText(at, logPath);

    for (byte = 0; byte < sizeof(startup); byte++) ((BYTE *)&startup)[byte] = 0;
    startup.cb = sizeof(startup);
    started = CreateProcessW(program, commandLine, NULL, NULL, FALSE, DETACHED_PROCESS_ | CREATE_NEW_PROCESS_GROUP_,
                             NULL, NULL, &startup, child);
    Report("ATTACHC:", started, startedCheck);
    if (!started) { Put(" error="); PutDecimal(GetLastError()); }
    EndLine();
    if (!started) return FALSE;

    wait = WaitForSingleObject(child->process, CHILD_TIMEOUT_MS);
    if (wait != WAIT_OBJECT_0_) TerminateProcess(child->process, 0xDEAD);
    GetExitCodeProcess(child->process, &exitCode);
    Report("ATTACHC:", wait == WAIT_OBJECT_0_ && exitCode == 0, endedCheck);
    Put(" wait="); PutDecimal(wait); Put(" exit="); PutDecimal(exitCode); EndLine();

    /* The child's report, line by line. */
    log = CreateFileW(logPath, GENERIC_READ_, FILE_SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
    if (log != INVALID_HANDLE_VALUE) {
        ReadFile(log, logText, sizeof(logText) - 1, &read, NULL);
        CloseHandle(log);
    }
    for (byte = 0; byte < read; byte++) {
        if (logText[byte] == '\r') continue;
        if (logText[byte] == '\n') { Put("    "); EndLine(); continue; }
        if (g_lineLength < sizeof(g_line) - 8) g_line[g_lineLength++] = logText[byte];
    }
    if (g_lineLength) EndLine();
    return TRUE;
}

/* The console as cmd.exe leaves it after a command run with "> file 2>&1":
   slot 7 free. The parent keeps its output in another slot -- a duplicate
   takes the first free one -- and closes handle 7, then the second child
   attaches and writes its mark through its standard output. */
static void FreedSlotPhase(HWND window, const WCHAR *logPath)
{
    static const DWORD kStandardOutputs[2] = { STD_OUTPUT_HANDLE_, STD_ERROR_HANDLE_ };
    HANDLE kept = NULL;
    PROCESS_INFO child;
    DWORD mode, which;
    WCHAR mark[64], *at;

    for (which = 0; which < 2; which++) {
        if (GetStdHandle(kStandardOutputs[which]) != (HANDLE)7) continue;
        if (kept == NULL &&
            !DuplicateHandle(GetCurrentProcess(), (HANDLE)7, GetCurrentProcess(), &kept, 0, TRUE,
                             DUPLICATE_SAME_ACCESS_)) {
            Put("ATTACHC: INFO freed-slot-not-prepared error="); PutDecimal(GetLastError()); EndLine();
            return;
        }
        SetStdHandle(kStandardOutputs[which], kept);
    }
    if (GetConsoleMode((HANDLE)7, &mode)) CloseHandle((HANDLE)7);
    Put("ATTACHC: INFO freed-slot-parent-console-handles"); PutConsoleHandles(); EndLine();

    if (!RunChild(L"/child2", window, logPath, &child, "freed-slot-child-started",
                  "freed-slot-child-ended-without-failures"))
        return;
    at = AppendText(mark, L"ATTACHC-FREED-SLOT-MARK-");
    AppendDecimal(at, child.processId);
    if (AttachConsoleIsExWrappers())
        Report("ATTACHC:", ScreenBufferHolds(mark), "freed-slot-mark (ExWrapper: in the parent's console)");
    else
        Report("ATTACHC:", !ScreenBufferHolds(mark), "freed-slot-mark (Windows XP: not written)");
    EndLine();
    CloseHandle(child.process);
    CloseHandle(child.thread);
}

static int ParentMain(void)
{
    static WCHAR logPath[520];
    PROCESS_INFO child;
    HWND window = GetConsoleWindow();
    WCHAR mark[64], *at;

    Put("ATTACHC: parent pid "); PutDecimal(GetCurrentProcessId()); Put(" console window ");
    PutHex((DWORD)(ULONG_PTR)window); EndLine();
    Report("ATTACHC:", window != NULL, "parent-has-console"); EndLine();
    Put("ATTACHC: INFO parent-console-handles"); PutConsoleHandles(); EndLine();
    /* Windows XP's attach (SrvAttachConsole) gives the child the parent's
       inheritable console handles, slot for slot, and names 3, 7 and 11 its
       standard handles -- so 7 must be an output handle in the parent. A
       command prompt that ran a redirected command before this one keeps
       standard output elsewhere (cmd saves the handle as a duplicate, 15, and
       frees 7): Windows XP's child then finds no handle 7 either
       (WriteConsoleW: ERROR_INVALID_HANDLE, on XP SP3 as on Windows 2000).
       The parent puts its output back in slot 7 first -- a duplicate takes
       the console's first free slot -- so the checks see XP's attach, not
       the history of the command prompt. */
    {
        DWORD mode;
        HANDLE duplicate = NULL;
        if (!GetConsoleMode((HANDLE)7, &mode) &&
            DuplicateHandle(GetCurrentProcess(), GetStdHandle(STD_OUTPUT_HANDLE_), GetCurrentProcess(), &duplicate,
                            0, TRUE, DUPLICATE_SAME_ACCESS_)) {
            Put("ATTACHC: INFO parent-output-duplicated-to "); PutDecimal((DWORD)(ULONG_PTR)duplicate);
            PutConsoleHandles(); EndLine();
        }
    }

    GetTempPathW(400, logPath);
    at = logPath; while (*at) at++;
    AppendText(at, L"attachc.log");

    if (RunChild(L"/child", window, logPath, &child, "child-started", "child-ended-without-failures")) {
        at = AppendText(mark, L"ATTACHC-MARK-");
        AppendDecimal(at, child.processId);
        Report("ATTACHC:", ScreenBufferHolds(mark), "mark-in-parent-console"); EndLine();
        CloseHandle(child.process);
        CloseHandle(child.thread);
    }

    /* The console after "> file 2>&1" (its own log file). */
    at = logPath; while (*at) at++;
    while (at > logPath && at[-1] != '.') at--;
    if (at > logPath) AppendText(at - 1, L"2.log");
    FreedSlotPhase(window, logPath);
    Put("ATTACHC: RESULT pass="); PutDecimal((DWORD)g_passed); Put(" fail="); PutDecimal((DWORD)g_failed);
    EndLine();
    return g_failed;
}

void start(void)
{
    const WCHAR *arguments = SkipProgramName(GetCommandLineW());
    if (arguments[0] == '/' && arguments[1] == 'c' && arguments[2] == 'h' && arguments[3] == 'i' &&
        arguments[4] == 'l' && arguments[5] == 'd') {
        if (arguments[6] == ' ')
            ExitProcess((UINT)ChildMain(arguments + 7));
        if (arguments[6] == '2' && arguments[7] == ' ')
            ExitProcess((UINT)FreedSlotChildMain(arguments + 8));
    }
    ExitProcess((UINT)ParentMain());
}
