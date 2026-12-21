/*===========================================================================
  werrecoverytest.c -- WERTEST.EXE: on-target test of Windows Vista's
                       application recovery and restart on Windows 2000 +
                       ExWrapper (ExKernel's exkernel_apprecovery.c, ExNtos's
                       shared cookie, ExNtdll's system pointers, and the crash
                       handler ExWerFault.exe that the installer makes the
                       AeDebug debugger).

  It imports the functions from kernel32 by name, as a program built for
  Vista does. The checks:
    block         PEB offset 0x230 is free before the first registration;
                  after it, Vista's block (0x10C8 bytes, "PEB_SIGNATURE");
    restart       RegisterApplicationRestart / UnregisterApplicationRestart /
                  GetApplicationRestartSettings: Vista SP2's results, the
                  size and buffer rules, the 2047-character limit;
    recovery      RegisterApplicationRecoveryCallback / Unregister... /
                  GetApplicationRecoveryCallback / ApplicationRecoveryInProgress
                  / ApplicationRecoveryFinished outside a recovery;
    cookie        SharedUserData->Cookie set (ExNtos.sys), and the system
                  pointer encoding over it;
    crossprocess  another process's registration read and its callback
                  decoded (the machine-wide cookie);
    remote        a recovery started in another process at its
                  WerpInitiateRemoteRecovery, as the crash handler starts it:
                  the parameter, "alive", the cancel, "finished";
    crash         a registered program crashes: ExWerFault runs its callback
                  in it, hands the crash to the previous debugger (Dr. Watson,
                  told not to show its window for the test) and starts the
                  program again with its command line;
    report        the same with no previous debugger: Windows 2000's
                  "Application Error" message shown by ExWerFault (its title
                  and, on an English system, its text checked, then dismissed
                  by the test), the program ended and restarted.
  The two crash checks change, and put back, Dr. Watson's VisualNotification,
  the user's RestartRunTime (0: a program that ran a second is restarted)
  and, for "report", ExWrapper's record of the previous debugger.

  Usage: WERTEST.EXE [check ...] runs the checks named (block, restart,
  recovery, cookie, crossprocess, remote, crash, report), or all of them.

  The same program is the child of those checks:
    WERTEST.EXE /child <tag>          registers, then waits (crossprocess, remote)
    WERTEST.EXE /crashchild <folder>  registers, runs 2.5 s, crashes
    WERTEST.EXE /restarted <folder>   the restart: writes its command line
  One "WERTEST: PASS|FAIL <check> ..." line per check (console and COM1),
  "WERTEST: RESULT pass=<n> fail=<m>" at the end; the exit code is the number
  of failures.
===========================================================================*/
#include "excore.h"
#include "exwer.h"

typedef LONG HRESULT_;
typedef HANDLE HWND_;
typedef HANDLE HKEY_;
typedef DWORD (WINAPI *RECOVERY_CALLBACK_)(PVOID parameter);
typedef BOOL (CALLBACK *WNDENUMPROC_)(HWND_ window, LPARAM parameter);

typedef struct _STARTUPINFOW_ {
    DWORD  cb;
    LPWSTR lpReserved, lpDesktop, lpTitle;
    DWORD  dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars;
    DWORD  dwFillAttribute, dwFlags;
    WORD   wShowWindow, cbReserved2;
    BYTE  *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} STARTUPINFOW_;
typedef struct _PROCESS_INFORMATION_ { HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId; } PROCESS_INFORMATION_;

/* Windows Vista's functions, as a program built for Vista imports them. */
__declspec(dllimport) HRESULT_ WINAPI RegisterApplicationRecoveryCallback(RECOVERY_CALLBACK_, PVOID, DWORD, DWORD);
__declspec(dllimport) HRESULT_ WINAPI UnregisterApplicationRecoveryCallback(void);
__declspec(dllimport) HRESULT_ WINAPI GetApplicationRecoveryCallback(HANDLE, RECOVERY_CALLBACK_ *, PVOID *, DWORD *,
                                                                     DWORD *);
__declspec(dllimport) HRESULT_ WINAPI ApplicationRecoveryInProgress(BOOL *);
__declspec(dllimport) VOID     WINAPI ApplicationRecoveryFinished(BOOL);
__declspec(dllimport) HRESULT_ WINAPI RegisterApplicationRestart(LPCWSTR, DWORD);
__declspec(dllimport) HRESULT_ WINAPI UnregisterApplicationRestart(void);
__declspec(dllimport) HRESULT_ WINAPI GetApplicationRestartSettings(HANDLE, PWSTR, DWORD *, DWORD *);
/* ExKernel's interface to the crash handler (the remote check uses it as
   ExWerFault does). */
__declspec(dllimport) HRESULT_ WINAPI ExKernelWerpGetRecoveryRoutine(HANDLE, EXWER_RECOVERY_INFO *);
/* ExNtdll's, through the augmented ntdll. */
__declspec(dllimport) PVOID    WINAPI RtlEncodeSystemPointer(PVOID);
__declspec(dllimport) PVOID    WINAPI RtlDecodeSystemPointer(PVOID);

/* Windows 2000's own. */
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI CreateDirectoryW(LPCWSTR, PVOID);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR,
                                                    STARTUPINFOW_ *, PROCESS_INFORMATION_ *);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenEventW(DWORD, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateFileMappingW(HANDLE, PVOID, DWORD, DWORD, DWORD, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenFileMappingW(DWORD, BOOL, LPCWSTR);
__declspec(dllimport) PVOID   WINAPI MapViewOfFile(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
__declspec(dllimport) BOOL    WINAPI DuplicateHandle(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateRemoteThread(HANDLE, PVOID, SIZE_T, DWORD (WINAPI *)(PVOID), PVOID, DWORD,
                                                        PDWORD);
__declspec(dllimport) WORD    WINAPI GetUserDefaultUILanguage(void);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY_, LPCWSTR, DWORD, DWORD, HKEY_ *);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HKEY_, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HKEY_ *,
                                                     PDWORD);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY_, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HKEY_, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HKEY_, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY_);
__declspec(dllimport) BOOL    WINAPI EnumWindows(WNDENUMPROC_, LPARAM);
__declspec(dllimport) int     WINAPI GetWindowTextW(HWND_, LPWSTR, int);
__declspec(dllimport) UINT    WINAPI GetDlgItemTextW(HWND_, int, LPWSTR, int);
__declspec(dllimport) BOOL    WINAPI PostMessageW(HWND_, UINT, ULONG_PTR, LPARAM);
__declspec(dllimport) BOOL    WINAPI IsWindowVisible(HWND_);
__declspec(dllimport) HWND_   WINAPI GetDlgItem(HWND_, int);
__declspec(dllimport) BOOL    WINAPI IsWindow(HWND_);
__declspec(dllimport) DWORD   WINAPI GetWindowThreadProcessId(HWND_, PDWORD);
__declspec(dllimport) HWND_   WINAPI GetForegroundWindow(void);
__declspec(dllimport) LONG_PTR WINAPI SendMessageTimeoutW(HWND_, UINT, ULONG_PTR, LPARAM, UINT, UINT, ULONG_PTR *);

/* user32's GUITHREADINFO (Windows 2000 has GetGUIThreadInfo). */
typedef struct _GUITHREADINFO_ {
    DWORD cbSize, flags;
    HWND_ hwndActive, hwndFocus, hwndCapture, hwndMenuOwner, hwndMoveSize, hwndCaret;
    LONG  rcCaret[4];
} GUITHREADINFO_;
__declspec(dllimport) BOOL    WINAPI GetGUIThreadInfo(DWORD, GUITHREADINFO_ *);
__declspec(dllimport) BOOL    WINAPI EnumChildWindows(HWND_, WNDENUMPROC_, LPARAM);
__declspec(dllimport) int     WINAPI GetClassNameW(HWND_, LPWSTR, int);
__declspec(dllimport) int     WINAPI GetDlgCtrlID(HWND_);

#define HKCU_                   ((HKEY_)(ULONG_PTR)0x80000001UL)
#define HKLM_                   ((HKEY_)(ULONG_PTR)0x80000002UL)
#define KEY_ALL_ACCESS_         0x000F003FUL
#define REG_SZ_                 1UL
#define REG_DWORD_              4UL
#define GENERIC_READ_           0x80000000UL
#define GENERIC_WRITE_          0x40000000UL
#define CREATE_ALWAYS_          2UL
#define OPEN_EXISTING_          3UL
#define PAGE_READWRITE_         4UL
#define FILE_MAP_ALL_ACCESS_    0x000F001FUL
#define EVENT_ALL_ACCESS_       0x001F0003UL
#define DUPLICATE_SAME_ACCESS_  2UL
#define WAIT_OBJECT_0_          0UL
#define BM_CLICK_               0x00F5U
#define MESSAGE_BOX_TEXT_ID     0xFFFF  /* the static text of a message box */
#define WM_NULL_                0x0000U
#define SMTO_ABORTIFHUNG_       0x0002U
/* How long a dismissal is given to close the message box. */
#define DISMISS_WAIT_MS         3000

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY 240
static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed, g_checkFailures;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) { WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL); CloseHandle(port); }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Emit(text);
}

static void EmitDecimal(DWORD value)
{
    char text[12];
    int i = 11;
    text[i] = 0;
    do { text[--i] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + i);
}

static void EmitWide(const WCHAR *text)
{
    static const char digits[] = "0123456789ABCDEF";
    char unit[7];
    int i;
    for (i = 0; text[i] != 0 && i < 150; i++) {
        WCHAR c = text[i];
        if (c >= 0x20 && c < 0x7F) { unit[0] = (char)c; unit[1] = 0; }
        else if (c == '\r') { unit[0] = '\\'; unit[1] = 'r'; unit[2] = 0; }
        else if (c == '\n') { unit[0] = '\\'; unit[1] = 'n'; unit[2] = 0; }
        else {
            unit[0] = '\\'; unit[1] = 'u';
            unit[2] = digits[(c >> 12) & 0xF]; unit[3] = digits[(c >> 8) & 0xF];
            unit[4] = digits[(c >> 4) & 0xF];  unit[5] = digits[c & 0xF]; unit[6] = 0;
        }
        Emit(unit);
    }
}

static void Problem(const char *what, DWORD number)
{
    g_checkFailures++;
    if (g_checkFailures > 12) return;
    Emit("WERTEST: INFO   "); Emit(what); Emit(" "); EmitHex(number); Emit("\n");
}

static void Expect(BOOL condition, const char *what, DWORD number)
{
    if (!condition) Problem(what, number);
}

static void Verdict(const char *check, const char *detail)
{
    BOOL ok = g_checkFailures == 0;
    if (ok) g_passed++; else g_failed++;
    Emit(ok ? "WERTEST: PASS " : "WERTEST: FAIL ");
    Emit(check);
    if (detail != NULL) { Emit(" "); Emit(detail); }
    Emit("\n");
    g_checkFailures = 0;
}

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static DWORD TextLength(const WCHAR *text) { DWORD n = 0; while (text[n] != 0) n++; return n; }

static BOOL SameText(const WCHAR *a, const WCHAR *b)
{
    DWORD i;
    for (i = 0; a[i] == b[i]; i++) if (a[i] == 0) return TRUE;
    return FALSE;
}

static void Append(WCHAR *destination, const WCHAR *source)
{
    DWORD at = TextLength(destination), i = 0;
    while (source[i] != 0) { destination[at + i] = source[i]; i++; }
    destination[at + i] = 0;
}

static BOOL Contains(const WCHAR *text, const WCHAR *part)
{
    DWORD i, j;
    for (i = 0; text[i] != 0; i++) {
        for (j = 0; part[j] != 0 && text[i + j] == part[j]; j++) { }
        if (part[j] == 0) return TRUE;
    }
    return part[0] == 0;
}

static BYTE *CurrentPeb(void)
{
    BYTE *peb;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    return peb;
}

static const WCHAR *ArgumentAfter(const WCHAR *commandLine, const WCHAR *option)
{
    DWORD i, j;
    for (i = 0; commandLine[i] != 0; i++) {
        for (j = 0; option[j] != 0 && commandLine[i + j] == option[j]; j++) { }
        if (option[j] == 0) {
            const WCHAR *argument = commandLine + i + j;
            while (*argument == ' ') argument++;
            return argument;
        }
    }
    return NULL;
}

static WCHAR g_selfPath[MAX_PATH];
static WCHAR g_commandLine[1200];

static BOOL StartSelf(const WCHAR *arguments, PROCESS_INFORMATION_ *started)
{
    STARTUPINFOW_ startup;
    BYTE *clear = (BYTE *)&startup;
    DWORD i;
    for (i = 0; i < sizeof(startup); i++) clear[i] = 0;
    startup.cb = sizeof(startup);
    g_commandLine[0] = '"'; g_commandLine[1] = 0;
    Append(g_commandLine, g_selfPath);
    Append(g_commandLine, L"\" ");
    Append(g_commandLine, arguments);
    return CreateProcessW(g_selfPath, g_commandLine, NULL, NULL, FALSE, 0, NULL, NULL, &startup, started);
}

static BOOL WriteTextFile(const WCHAR *path, const WCHAR *text)
{
    HANDLE file = CreateFileW(path, GENERIC_WRITE_, 0, NULL, CREATE_ALWAYS_, 0, NULL);
    DWORD written = 0;
    BOOL ok;
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    ok = WriteFile(file, text, (TextLength(text) + 1) * sizeof(WCHAR), &written, NULL);
    CloseHandle(file);
    return ok;
}

static BOOL ReadTextFile(const WCHAR *path, WCHAR *text, DWORD capacity)
{
    HANDLE file = CreateFileW(path, GENERIC_READ_, 1, NULL, OPEN_EXISTING_, 0, NULL);
    DWORD read = 0;
    BOOL ok;
    text[0] = 0;
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    ok = ReadFile(file, text, (capacity - 1) * sizeof(WCHAR), &read, NULL);
    CloseHandle(file);
    text[read / sizeof(WCHAR)] = 0;
    return ok && read > 0;
}

static void HexText(DWORD value, WCHAR *text)
{
    static const WCHAR digits[] = L"0123456789ABCDEF";
    int i;
    for (i = 0; i < 8; i++) text[i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[8] = 0;
}

/* A REG_DWORD (saved: present + value) and putting it back. */
typedef struct { BOOL Present; DWORD Value; } SAVED_DWORD;

static void SaveAndSetDword(HKEY_ root, LPCWSTR subKey, LPCWSTR name, DWORD value, SAVED_DWORD *saved)
{
    HKEY_ key;
    DWORD type = 0, size = sizeof(DWORD), disposition;
    saved->Present = FALSE;
    if (RegCreateKeyExW(root, subKey, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &key, &disposition) != 0) return;
    saved->Present = RegQueryValueExW(key, name, NULL, &type, (BYTE *)&saved->Value, &size) == 0 && type == REG_DWORD_;
    RegSetValueExW(key, name, 0, REG_DWORD_, (const BYTE *)&value, sizeof(value));
    RegCloseKey(key);
}

static void RestoreDword(HKEY_ root, LPCWSTR subKey, LPCWSTR name, const SAVED_DWORD *saved)
{
    HKEY_ key;
    if (RegOpenKeyExW(root, subKey, 0, KEY_ALL_ACCESS_, &key) != 0) return;
    if (saved->Present) RegSetValueExW(key, name, 0, REG_DWORD_, (const BYTE *)&saved->Value, sizeof(DWORD));
    else RegDeleteValueW(key, name);
    RegCloseKey(key);
}

static BOOL ReadRegistryText(HKEY_ root, LPCWSTR subKey, LPCWSTR name, WCHAR *value, DWORD capacity)
{
    HKEY_ key;
    DWORD type = 0, size = (capacity - 1) * sizeof(WCHAR);
    LONG status;
    value[0] = 0;
    if (RegOpenKeyExW(root, subKey, 0, 0x00020019UL, &key) != 0) return FALSE;
    status = RegQueryValueExW(key, name, NULL, &type, (BYTE *)value, &size);
    RegCloseKey(key);
    if (status != 0 || type != REG_SZ_) { value[0] = 0; return FALSE; }
    value[size / sizeof(WCHAR)] = 0;
    return TRUE;
}

/*===========================================================================
  The children.
===========================================================================*/
/* What a /child reports to the parent through shared memory. */
typedef struct _CHILD_REPORT {
    volatile LONG CallbackRuns;
    volatile LONG Parameter;
    volatile LONG FirstProgressResult;
    volatile LONG FirstCancelled;
    volatile LONG SecondProgressResult;
    volatile LONG SecondCancelled;
} CHILD_REPORT;

#define CHILD_PARAMETER     0x5EC0DE01UL
#define CHILD_RESTART_TEXT  L"/restart-text-of-the-child"

static CHILD_REPORT *g_childReport;
static HANDLE g_childHold;

static DWORD WINAPI ChildRecoveryCallback(PVOID parameter)
{
    BOOL cancelled = FALSE;
    g_childReport->CallbackRuns++;
    g_childReport->Parameter = (LONG)(ULONG_PTR)parameter;
    g_childReport->FirstProgressResult = ApplicationRecoveryInProgress(&cancelled);
    g_childReport->FirstCancelled = cancelled;
    /* The parent cancels meanwhile. */
    WaitForSingleObject(g_childHold, 20000);
    cancelled = FALSE;
    g_childReport->SecondProgressResult = ApplicationRecoveryInProgress(&cancelled);
    g_childReport->SecondCancelled = cancelled;
    ApplicationRecoveryFinished(TRUE);
    return 0;
}

/* /child <tag>: register, report ready, wait to be told to quit. */
static void RunChild(const WCHAR *tag)
{
    static WCHAR name[96];
    HANDLE mapping, ready, quit;
    name[0] = 0; Append(name, L"WERTEST-map-"); Append(name, tag);
    mapping = OpenFileMappingW(FILE_MAP_ALL_ACCESS_, FALSE, name);
    g_childReport = mapping != NULL ? (CHILD_REPORT *)MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS_, 0, 0, 0) : NULL;
    name[0] = 0; Append(name, L"WERTEST-hold-"); Append(name, tag);
    g_childHold = OpenEventW(EVENT_ALL_ACCESS_, FALSE, name);
    if (g_childReport == NULL || g_childHold == NULL) ExitProcess(2);
    RegisterApplicationRecoveryCallback(ChildRecoveryCallback, (PVOID)(ULONG_PTR)CHILD_PARAMETER, 2000, 0);
    RegisterApplicationRestart(CHILD_RESTART_TEXT, EXWER_RESTART_NO_HANG);
    name[0] = 0; Append(name, L"WERTEST-ready-"); Append(name, tag);
    ready = OpenEventW(EVENT_ALL_ACCESS_, FALSE, name);
    name[0] = 0; Append(name, L"WERTEST-quit-"); Append(name, tag);
    quit = OpenEventW(EVENT_ALL_ACCESS_, FALSE, name);
    if (ready != NULL) SetEvent(ready);
    if (quit != NULL) WaitForSingleObject(quit, 120000);
    ExitProcess(0);
}

/* /crashchild <folder>: register, run a little, crash. */
static WCHAR g_markerFolder[MAX_PATH];

static DWORD WINAPI CrashChildRecoveryCallback(PVOID parameter)
{
    static WCHAR text[160], path[MAX_PATH + 16], number[9];
    BOOL cancelled = FALSE;
    HRESULT_ progress = ApplicationRecoveryInProgress(&cancelled);
    text[0] = 0;
    Append(text, L"recovered parameter=");
    HexText((DWORD)(ULONG_PTR)parameter, number); Append(text, number);
    Append(text, L" progress=");
    HexText((DWORD)progress, number); Append(text, number);
    Append(text, cancelled ? L" cancelled" : L" running");
    path[0] = 0; Append(path, g_markerFolder); Append(path, L"\\WERREC.TXT");
    WriteTextFile(path, text);
    ApplicationRecoveryFinished(TRUE);
    return 0;
}

static void RunCrashChild(const WCHAR *folder)
{
    static WCHAR restart[MAX_PATH + 32];
    volatile int *nowhere = (volatile int *)0;
    g_markerFolder[0] = 0; Append(g_markerFolder, folder);
    RegisterApplicationRecoveryCallback(CrashChildRecoveryCallback, (PVOID)(ULONG_PTR)CHILD_PARAMETER, 0, 0);
    restart[0] = 0; Append(restart, L"/restarted "); Append(restart, folder);
    RegisterApplicationRestart(restart, 0);
    Sleep(2500);                                /* longer than the RestartRunTime the test sets (0) */
    *nowhere = 1;                               /* the crash: an access violation writing at 0 */
    ExitProcess(3);
}

/* /restarted <folder>: the restart writes the command line it got. */
static void RunRestarted(const WCHAR *folder)
{
    static WCHAR path[MAX_PATH + 16];
    path[0] = 0; Append(path, folder); Append(path, L"\\WERRST.TXT");
    WriteTextFile(path, GetCommandLineW());
    ExitProcess(0);
}

/*===========================================================================
  The checks.
===========================================================================*/
static DWORD WINAPI UnusedCallback(PVOID parameter) { (void)parameter; return 0; }

static void CheckBlock(void)
{
    EXWER_PEB_HEADER_BLOCK *block = *(EXWER_PEB_HEADER_BLOCK **)(CurrentPeb() + EXWER_PEB_REGISTRATION_DATA);
    DWORD size = 0;
    Expect(block == NULL, "PEB+0x230 before any registration", (DWORD)(ULONG_PTR)block);
    Expect(GetApplicationRestartSettings(GetCurrentProcess(), NULL, &size, NULL) == EXWER_E_NOT_FOUND,
           "restart settings before a registration", 0);
    Expect(RegisterApplicationRestart(L"/first", 0) == EXWER_S_OK, "first registration", 0);
    block = *(EXWER_PEB_HEADER_BLOCK **)(CurrentPeb() + EXWER_PEB_REGISTRATION_DATA);
    Expect(block != NULL, "PEB+0x230 after a registration", 0);
    if (block != NULL) {
        Expect(block->Length == EXWER_PEB_HEADER_BLOCK_SIZE, "block length", block->Length);
        Expect(SameText(block->Signature, L"PEB_SIGNATURE"), "block signature", 0);
        Expect(block->RestartRegistered == 1 && SameText(block->RestartCommandLine, L"/first"), "block restart", 0);
    }
    Verdict("block", "(PEB offset 0x230 free before, Vista's block after: 0x10C8 bytes, PEB_SIGNATURE)");
}

static void CheckRestart(void)
{
    static WCHAR buffer[2100], longText[2100];
    DWORD size, flags, i;
    HRESULT_ result;

    Expect(RegisterApplicationRestart(L"/restarted now", EXWER_RESTART_NO_PATCH) == EXWER_S_OK, "register", 0);
    size = 0; flags = 0xFFFF;
    result = GetApplicationRestartSettings(GetCurrentProcess(), NULL, &size, &flags);
    Expect(result == EXWER_S_OK && size == 15 && flags == EXWER_RESTART_NO_PATCH, "size query", (DWORD)result);
    size = 5;
    result = GetApplicationRestartSettings(GetCurrentProcess(), buffer, &size, NULL);
    Expect(result == EXWER_E_INSUFFICIENT_BUFFER && size == 15 && buffer[0] == 0, "short buffer", (DWORD)result);
    size = 15;
    result = GetApplicationRestartSettings(GetCurrentProcess(), buffer, &size, &flags);
    Expect(result == EXWER_S_OK && size == 15 && SameText(buffer, L"/restarted now"), "read", (DWORD)result);
    size = 5;
    Expect(GetApplicationRestartSettings(GetCurrentProcess(), NULL, &size, NULL) == EXWER_E_INVALIDARG,
           "no buffer with a size", 0);
    Expect(GetApplicationRestartSettings(GetCurrentProcess(), buffer, NULL, NULL) == EXWER_E_INVALIDARG,
           "no size", 0);
    Expect(GetApplicationRestartSettings(NULL, buffer, &size, NULL) == EXWER_E_INVALIDARG, "no process", 0);
    /* NULL is an empty command line. */
    Expect(RegisterApplicationRestart(NULL, EXWER_RESTART_NO_CRASH) == EXWER_S_OK, "register NULL", 0);
    size = 10;
    result = GetApplicationRestartSettings(GetCurrentProcess(), buffer, &size, &flags);
    Expect(result == EXWER_S_OK && size == 1 && buffer[0] == 0 && flags == EXWER_RESTART_NO_CRASH, "empty",
           (DWORD)result);
    /* Vista SP2's limit: 2047 characters. */
    for (i = 0; i < 2048; i++) longText[i] = (WCHAR)('a' + i % 26);
    longText[2048] = 0;
    Expect(RegisterApplicationRestart(longText, 0) == EXWER_E_INVALIDARG, "2048 characters", 0);
    longText[2047] = 0;
    Expect(RegisterApplicationRestart(longText, 0) == EXWER_S_OK, "2047 characters", 0);
    size = 2100;
    Expect(GetApplicationRestartSettings(GetCurrentProcess(), buffer, &size, NULL) == EXWER_S_OK && size == 2048,
           "2047 read back", size);
    Expect(UnregisterApplicationRestart() == EXWER_S_OK, "unregister", 0);
    size = 7;
    result = GetApplicationRestartSettings(GetCurrentProcess(), buffer, &size, NULL);
    Expect(result == EXWER_E_NOT_FOUND && size == 0, "after unregister", (DWORD)result);
    Verdict("restart", "(Register/Unregister/GetApplicationRestartSettings: Vista SP2's results and limits)");
}

static void CheckRecovery(void)
{
    RECOVERY_CALLBACK_ callback = NULL;
    PVOID parameter = NULL;
    DWORD ping = 0, flags = 0;
    BOOL cancelled = 7;
    HRESULT_ result;

    Expect(RegisterApplicationRecoveryCallback(NULL, NULL, 0, 0) == EXWER_E_INVALIDARG, "NULL callback", 0);
    Expect(RegisterApplicationRecoveryCallback(UnusedCallback, NULL, 300001, 0) == EXWER_E_INVALIDARG,
           "ping over 5 minutes", 0);
    Expect(RegisterApplicationRecoveryCallback(UnusedCallback, (PVOID)0x1234, 0, 0) == EXWER_S_OK, "register", 0);
    result = GetApplicationRecoveryCallback(GetCurrentProcess(), &callback, &parameter, &ping, &flags);
    Expect(result == EXWER_S_OK && callback == UnusedCallback && parameter == (PVOID)0x1234 &&
           ping == EXWER_DEFAULT_PING_INTERVAL && flags == 0, "read back", (DWORD)result);
    Expect(RegisterApplicationRecoveryCallback(UnusedCallback, NULL, EXWER_MAX_PING_INTERVAL, 7) == EXWER_S_OK,
           "register again", 0);
    result = GetApplicationRecoveryCallback(GetCurrentProcess(), &callback, NULL, &ping, &flags);
    Expect(result == EXWER_S_OK && ping == EXWER_MAX_PING_INTERVAL && flags == 7, "ping and flags", ping);
    Expect(GetApplicationRecoveryCallback(NULL, &callback, NULL, NULL, NULL) == EXWER_E_INVALIDARG, "no process", 0);
    Expect(GetApplicationRecoveryCallback(GetCurrentProcess(), NULL, NULL, NULL, NULL) == EXWER_E_INVALIDARG,
           "no callback pointer", 0);
    /* Outside a recovery. */
    Expect(ApplicationRecoveryInProgress(&cancelled) == EXWER_E_FAIL && cancelled == FALSE, "in progress outside",
           (DWORD)cancelled);
    Expect(ApplicationRecoveryInProgress(NULL) == EXWER_E_INVALIDARG, "in progress NULL", 0);
    ApplicationRecoveryFinished(TRUE);                       /* nothing to finish: no effect */
    /* Unregistering stores an encoded NULL: read back as S_OK and NULL. */
    Expect(UnregisterApplicationRecoveryCallback() == EXWER_S_OK, "unregister", 0);
    callback = UnusedCallback;
    result = GetApplicationRecoveryCallback(GetCurrentProcess(), &callback, NULL, &ping, NULL);
    Expect(result == EXWER_S_OK && callback == NULL && ping == 0, "after unregister", (DWORD)result);
    Verdict("recovery", "(Register/Unregister/GetApplicationRecoveryCallback, InProgress/Finished outside a recovery)");
}

static void CheckCookie(void)
{
    DWORD cookie = *(const volatile DWORD *)0x7FFE0330;
    PVOID encoded = RtlEncodeSystemPointer((PVOID)0x12345678);
    DWORD rotate = cookie & 0x1F, expected = 0x12345678UL ^ cookie;
    if (rotate != 0) expected = (expected >> rotate) | (expected << (32 - rotate));
    Expect(cookie != 0, "SharedUserData->Cookie", cookie);
    Expect((DWORD)(ULONG_PTR)encoded == expected, "RtlEncodeSystemPointer over it", (DWORD)(ULONG_PTR)encoded);
    Expect(RtlDecodeSystemPointer(encoded) == (PVOID)0x12345678, "RtlDecodeSystemPointer", 0);
    Verdict("cookie", "(SharedUserData->Cookie from ExNtos.sys; Vista's system pointer encoding over it)");
}

/* The /child processes of crossprocess and remote. */
typedef struct _CHILD {
    PROCESS_INFORMATION_ Started;
    HANDLE Ready, Quit, Hold, Mapping;
    CHILD_REPORT *Report;
} CHILD;

static BOOL StartChild(CHILD *child, const WCHAR *tag)
{
    static WCHAR name[96], arguments[64];
    name[0] = 0; Append(name, L"WERTEST-map-"); Append(name, tag);
    child->Mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE_, 0, sizeof(CHILD_REPORT), name);
    child->Report = child->Mapping ? (CHILD_REPORT *)MapViewOfFile(child->Mapping, FILE_MAP_ALL_ACCESS_, 0, 0, 0) : NULL;
    name[0] = 0; Append(name, L"WERTEST-ready-"); Append(name, tag);
    child->Ready = CreateEventW(NULL, TRUE, FALSE, name);
    name[0] = 0; Append(name, L"WERTEST-quit-"); Append(name, tag);
    child->Quit = CreateEventW(NULL, TRUE, FALSE, name);
    name[0] = 0; Append(name, L"WERTEST-hold-"); Append(name, tag);
    child->Hold = CreateEventW(NULL, TRUE, FALSE, name);
    arguments[0] = 0; Append(arguments, L"/child "); Append(arguments, tag);
    if (child->Report == NULL || !StartSelf(arguments, &child->Started)) return FALSE;
    return WaitForSingleObject(child->Ready, 20000) == WAIT_OBJECT_0_;
}

static void EndChild(CHILD *child)
{
    SetEvent(child->Hold);
    SetEvent(child->Quit);
    if (WaitForSingleObject(child->Started.hProcess, 10000) != WAIT_OBJECT_0_)
        TerminateProcess(child->Started.hProcess, 9);
    CloseHandle(child->Started.hProcess);
    CloseHandle(child->Started.hThread);
    CloseHandle(child->Ready); CloseHandle(child->Quit); CloseHandle(child->Hold); CloseHandle(child->Mapping);
}

static void CheckCrossProcess(void)
{
    static CHILD child;
    static WCHAR buffer[64];
    RECOVERY_CALLBACK_ callback = NULL;
    PVOID parameter = NULL;
    DWORD ping = 0, flags = 0, size = 64;
    HRESULT_ result;

    if (!StartChild(&child, L"cross")) { Problem("child did not start", GetLastError()); Verdict("crossprocess", NULL); return; }
    result = GetApplicationRecoveryCallback(child.Started.hProcess, &callback, &parameter, &ping, &flags);
    /* The child is this program: its callback is at the same address here. */
    Expect(result == EXWER_S_OK && callback == ChildRecoveryCallback && parameter == (PVOID)CHILD_PARAMETER &&
           ping == 2000, "the child's callback decoded here", (DWORD)(ULONG_PTR)callback);
    result = GetApplicationRestartSettings(child.Started.hProcess, buffer, &size, &flags);
    Expect(result == EXWER_S_OK && SameText(buffer, CHILD_RESTART_TEXT) && flags == EXWER_RESTART_NO_HANG,
           "the child's restart", (DWORD)result);
    EndChild(&child);
    Verdict("crossprocess", "(another process's registration read, its callback decoded with the machine's cookie)");
}

static void CheckRemote(void)
{
    static CHILD child;
    EXWER_RECOVERY_INFO recovery;
    HANDLE alive = NULL, finished = NULL, cancel = NULL, thread;
    DWORD (WINAPI *entry)(PVOID);
    DWORD threadId;

    if (!StartChild(&child, L"remote")) { Problem("child did not start", GetLastError()); Verdict("remote", NULL); return; }
    Expect(ExKernelWerpGetRecoveryRoutine(child.Started.hProcess, &recovery) == EXWER_S_OK, "registration read", 0);
    DuplicateHandle(child.Started.hProcess, (HANDLE)(ULONG_PTR)recovery.AliveEvent, GetCurrentProcess(), &alive, 0,
                    FALSE, DUPLICATE_SAME_ACCESS_);
    DuplicateHandle(child.Started.hProcess, (HANDLE)(ULONG_PTR)recovery.FinishedEvent, GetCurrentProcess(), &finished,
                    0, FALSE, DUPLICATE_SAME_ACCESS_);
    DuplicateHandle(child.Started.hProcess, (HANDLE)(ULONG_PTR)recovery.CancelEvent, GetCurrentProcess(), &cancel, 0,
                    FALSE, DUPLICATE_SAME_ACCESS_);
    /* kernel32's WerpInitiateRemoteRecovery resolves to ExKernel's; the child
       is this program with the same DLLs at the same places. */
    entry = (DWORD (WINAPI *)(PVOID))GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerpInitiateRemoteRecovery");
    Expect(entry != NULL && alive != NULL && finished != NULL && cancel != NULL, "entry and events", 0);
    if (entry != NULL && alive != NULL && finished != NULL && cancel != NULL) {
        thread = CreateRemoteThread(child.Started.hProcess, NULL, 0, entry, NULL, 0, &threadId);
        Expect(thread != NULL, "remote thread", GetLastError());
        Expect(WaitForSingleObject(alive, 10000) == WAIT_OBJECT_0_, "alive", 0);
        SetEvent(cancel);                                    /* as the window's Cancel does */
        SetEvent(child.Hold);
        Expect(WaitForSingleObject(finished, 10000) == WAIT_OBJECT_0_, "finished", 0);
        if (thread != NULL) { WaitForSingleObject(thread, 10000); CloseHandle(thread); }
        Expect(child.Report->CallbackRuns == 1, "callback runs", (DWORD)child.Report->CallbackRuns);
        Expect((DWORD)child.Report->Parameter == CHILD_PARAMETER, "parameter", (DWORD)child.Report->Parameter);
        Expect(child.Report->FirstProgressResult == EXWER_S_OK && child.Report->FirstCancelled == FALSE,
               "first progress", (DWORD)child.Report->FirstProgressResult);
        Expect(child.Report->SecondProgressResult == EXWER_S_OK && child.Report->SecondCancelled == TRUE,
               "progress after the cancel", (DWORD)child.Report->SecondProgressResult);
        Expect(ExKernelWerpGetRecoveryRoutine(child.Started.hProcess, &recovery) == EXWER_S_OK &&
               recovery.InRecovery == 0 && recovery.RecoverySucceeded == TRUE, "state after", recovery.InRecovery);
    }
    if (alive) CloseHandle(alive);
    if (finished) CloseHandle(finished);
    if (cancel) CloseHandle(cancel);
    EndChild(&child);
    Verdict("remote", "(a recovery started at WerpInitiateRemoteRecovery: parameter, alive, cancel, finished)");
}

/*---------------------------------------------------------------------------
  The crash checks.
---------------------------------------------------------------------------*/
static const WCHAR kDrWatsonKey[] = L"SOFTWARE\\Microsoft\\DrWatson";
static const WCHAR kErrorReportingKey[] = L"Software\\Microsoft\\Windows\\Windows Error Reporting";
static const WCHAR kRecordKey[] = L"SOFTWARE\\ExWrapper\\AeDebug";
static const WCHAR kAeDebugKey[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug";

typedef struct _MESSAGE_BOX_SEARCH {
    const WCHAR *CaptionStart;           /* "<program file name> - " */
    HWND_ Found;
    WCHAR Caption[300];
} MESSAGE_BOX_SEARCH;

/* A visible window titled "<program file name> - <Application Error in this
   Windows' language>". */
static BOOL CALLBACK FindMessageBox(HWND_ window, LPARAM parameter)
{
    MESSAGE_BOX_SEARCH *search = (MESSAGE_BOX_SEARCH *)parameter;
    DWORD i;
    if (GetWindowTextW(window, search->Caption, 300) <= 0 || !IsWindowVisible(window)) return TRUE;
    for (i = 0; search->CaptionStart[i] != 0; i++)
        if (search->Caption[i] != search->CaptionStart[i]) return TRUE;
    search->Found = window;
    return FALSE;
}

/* Waits up to DISMISS_WAIT_MS for the message box to close. */
static BOOL MessageBoxClosed(HWND_ box)
{
    DWORD waited;
    for (waited = 0; waited < DISMISS_WAIT_MS; waited += 100) {
        if (!IsWindow(box)) return TRUE;
        Sleep(100);
    }
    return !IsWindow(box);
}

/* The state of the message box's thread, for the record: whether it is the
   active window and has the focus, whether it is the foreground window, and
   whether its thread answers a sent message. */
static void ReportMessageBoxThread(HWND_ box)
{
    GUITHREADINFO_ info;
    ULONG_PTR unused = 0;
    DWORD processId = 0, threadId = GetWindowThreadProcessId(box, &processId), i;
    BYTE *clear = (BYTE *)&info;
    for (i = 0; i < sizeof(info); i++) clear[i] = 0;
    info.cbSize = sizeof(info);
    if (GetGUIThreadInfo(threadId, &info)) {
        Emit("WERTEST: INFO   message box thread: active="); Emit(info.hwndActive == box ? "box" : "other");
        Emit(" focus="); EmitHex((DWORD)(ULONG_PTR)info.hwndFocus);
        Emit(" capture="); EmitHex((DWORD)(ULONG_PTR)info.hwndCapture);
        Emit(" flags="); EmitHex(info.flags); Emit("\n");
    } else {
        Emit("WERTEST: INFO   message box thread: no GUI information "); EmitHex(GetLastError()); Emit("\n");
    }
    Emit("WERTEST: INFO   foreground="); Emit(GetForegroundWindow() == box ? "box" : "other");
    Emit(" sent-message="); Emit(SendMessageTimeoutW(box, WM_NULL_, 0, 0, SMTO_ABORTIFHUNG_, 2000, &unused) != 0
                                 ? "answered" : "not answered");
    Emit("\n");
}

/* The message box's button: its only child of the "Button" class. (The
   button of an MB_OK message box is not control IDOK on Windows 2000 --
   user32 gives it the ID that makes Esc and the close box press it -- so it
   is found as the user sees it, not by an ID.) */
static BOOL CALLBACK FindButton(HWND_ child, LPARAM parameter)
{
    WCHAR className[16];
    int length = GetClassNameW(child, className, 16), i;
    static const WCHAR button[] = { 'b','u','t','t','o','n', 0 };
    if (length != 6) return TRUE;
    for (i = 0; i < 6; i++) if ((className[i] | 0x20) != button[i]) return TRUE;
    *(HWND_ *)parameter = child;
    return FALSE;
}

/* The OK button clicked as the user clicks it: the button's own click
   (BM_CLICK), posted to the thread that shows the message. TRUE when that
   closed the message box; otherwise the state of its thread is reported. */
static BOOL DismissMessageBox(HWND_ box)
{
    HWND_ okButton = NULL;

    EnumChildWindows(box, FindButton, (LPARAM)&okButton);
    if (okButton == NULL) {
        Emit("WERTEST: INFO   the message box has no button\n");
        ReportMessageBoxThread(box);
        return FALSE;
    }
    Emit("WERTEST: INFO   its button: control ID "); EmitHex((DWORD)GetDlgCtrlID(okButton)); Emit("\n");
    PostMessageW(okButton, BM_CLICK_, 0, 0);
    if (MessageBoxClosed(box)) return TRUE;
    Emit("WERTEST: INFO   the click did not close the message box\n");
    ReportMessageBoxThread(box);
    return FALSE;
}

/* One crash of a /crashchild. expectMessage: ExWerFault's "Application
   Error" message (no previous debugger) is to be found, checked, dismissed. */
static void RunCrash(BOOL expectMessage)
{
    static WCHAR folder[MAX_PATH], recoveredPath[MAX_PATH + 16], restartedPath[MAX_PATH + 16];
    static WCHAR arguments[MAX_PATH + 32], text[1100], caption[300], expectedRestart[MAX_PATH + 64];
    PROCESS_INFORMATION_ started;
    MESSAGE_BOX_SEARCH search;
    DWORD waited, exitCode = 0;
    BOOL messageSeen = FALSE;

    GetTempPathW(MAX_PATH, folder);
    Append(folder, L"WERTEST");
    CreateDirectoryW(folder, NULL);
    recoveredPath[0] = 0; Append(recoveredPath, folder); Append(recoveredPath, L"\\WERREC.TXT");
    restartedPath[0] = 0; Append(restartedPath, folder); Append(restartedPath, L"\\WERRST.TXT");
    DeleteFileW(recoveredPath);
    DeleteFileW(restartedPath);
    arguments[0] = 0; Append(arguments, L"/crashchild "); Append(arguments, folder);
    if (!StartSelf(arguments, &started)) { Problem("crash child did not start", GetLastError()); return; }

    /* The program's name as ExWerFault shows it: its file name. */
    {
        const WCHAR *name = g_selfPath, *position;
        for (position = g_selfPath; *position; position++) if (*position == '\\') name = position + 1;
        caption[0] = 0; Append(caption, name); Append(caption, L" - ");
    }
    search.CaptionStart = caption;
    for (waited = 0; waited < 90000; waited += 250) {
        if (expectMessage && !messageSeen) {
            search.Found = NULL;
            EnumWindows(FindMessageBox, (LPARAM)&search);
            if (search.Found != NULL) {
                messageSeen = TRUE;
                Emit("WERTEST: INFO message title \""); EmitWide(search.Caption); Emit("\"\n");
                GetDlgItemTextW(search.Found, MESSAGE_BOX_TEXT_ID, text, 1100);
                Emit("WERTEST: INFO message \""); EmitWide(text); Emit("\"\n");
                if (GetUserDefaultUILanguage() == 0x0409) {
                    Expect(Contains(search.Caption, L" - Application Error"), "message title", 0);
                    Expect(Contains(text, L"The instruction at \"0x") &&
                           Contains(text, L"referenced memory at \"0x00000000\". The memory could not be \"written\".") &&
                           Contains(text, L"\r\n\r\nClick on OK to terminate the program"), "message text", 0);
                }
                Sleep(500);
                Expect(DismissMessageBox(search.Found), "the OK button closed the message", 0);
            }
        }
        if (WaitForSingleObject(started.hProcess, 0) == WAIT_OBJECT_0_ &&
            ReadTextFile(restartedPath, text, 1100))
            break;
        Sleep(250);
    }
    if (expectMessage) Expect(messageSeen, "Application Error message", 0);
    Expect(WaitForSingleObject(started.hProcess, 0) == WAIT_OBJECT_0_, "the crashed program ended", 0);
    GetExitCodeProcess(started.hProcess, &exitCode);
    Expect(exitCode == 0xC0000005UL || expectMessage == FALSE, "exit code (the exception's)", exitCode);
    Emit("WERTEST: INFO exit code "); EmitHex(exitCode); Emit("\n");
    if (ReadTextFile(recoveredPath, text, 1100)) {
        Emit("WERTEST: INFO "); EmitWide(text); Emit("\n");
        Expect(Contains(text, L"parameter=5EC0DE01 progress=00000000 running"), "recovery report", 0);
    } else {
        Problem("the recovery callback did not run", 0);
    }
    if (ReadTextFile(restartedPath, text, 1100)) {
        expectedRestart[0] = 0;
        Append(expectedRestart, L"\""); Append(expectedRestart, g_selfPath); Append(expectedRestart, L"\" /restarted ");
        Append(expectedRestart, folder);
        Emit("WERTEST: INFO restarted with "); EmitWide(text); Emit("\n");
        Expect(SameText(text, expectedRestart), "restart command line", 0);
    } else {
        Problem("the program was not restarted", 0);
    }
    CloseHandle(started.hProcess);
    CloseHandle(started.hThread);
}

static void CheckCrash(void)
{
    static WCHAR debugger[600], previous[600];
    SAVED_DWORD visual, runTime;
    ReadRegistryText(HKLM_, kAeDebugKey, L"Debugger", debugger, 600);
    Emit("WERTEST: INFO AeDebug debugger \""); EmitWide(debugger); Emit("\"\n");
    ReadRegistryText(HKLM_, kRecordKey, L"PreviousDebugger", previous, 600);
    Emit("WERTEST: INFO previous debugger \""); EmitWide(previous); Emit("\"\n");
    SaveAndSetDword(HKLM_, kDrWatsonKey, L"VisualNotification", 0, &visual);
    SaveAndSetDword(HKCU_, kErrorReportingKey, L"RestartRunTime", 0, &runTime);
    RunCrash(FALSE);
    RestoreDword(HKCU_, kErrorReportingKey, L"RestartRunTime", &runTime);
    RestoreDword(HKLM_, kDrWatsonKey, L"VisualNotification", &visual);
    Verdict("crash", "(recovery in the crashed program, Dr. Watson as before, the restart with its command line)");
}

static void CheckReport(void)
{
    static WCHAR previous[600];
    SAVED_DWORD runTime;
    HKEY_ key;
    BOOL hadPrevious = ReadRegistryText(HKLM_, kRecordKey, L"PreviousDebugger", previous, 600);
    /* No previous debugger, for this run. */
    if (hadPrevious && RegOpenKeyExW(HKLM_, kRecordKey, 0, KEY_ALL_ACCESS_, &key) == 0) {
        RegDeleteValueW(key, L"PreviousDebugger");
        RegCloseKey(key);
    }
    SaveAndSetDword(HKCU_, kErrorReportingKey, L"RestartRunTime", 0, &runTime);
    RunCrash(TRUE);
    RestoreDword(HKCU_, kErrorReportingKey, L"RestartRunTime", &runTime);
    if (hadPrevious && RegOpenKeyExW(HKLM_, kRecordKey, 0, KEY_ALL_ACCESS_, &key) == 0) {
        RegSetValueExW(key, L"PreviousDebugger", 0, REG_SZ_, (const BYTE *)previous,
                       (TextLength(previous) + 1) * sizeof(WCHAR));
        RegCloseKey(key);
    }
    Verdict("report", "(no previous debugger: Windows 2000's Application Error message, the end, the restart)");
}

/*===========================================================================
  Entry.
===========================================================================*/
/* The checks named after the program name (WERTEST.EXE report crash), or
   all of them when none is named. */
static BOOL WantCheck(const WCHAR *commandLine, const WCHAR *checkName)
{
    const WCHAR *position = commandLine;
    BOOL anyNamed = FALSE;
    /* Past the program's own name, quoted or not. */
    while (*position == ' ') position++;
    if (*position == '"') { position++; while (*position && *position != '"') position++; if (*position) position++; }
    else while (*position && *position != ' ') position++;
    for (;;) {
        const WCHAR *word;
        DWORD length, i;
        while (*position == ' ') position++;
        if (*position == 0) break;
        word = position;
        while (*position && *position != ' ') position++;
        length = (DWORD)(position - word);
        anyNamed = TRUE;
        for (i = 0; i < length && checkName[i] != 0 && (word[i] | 0x20) == (checkName[i] | 0x20); i++) { }
        if (i == length && checkName[i] == 0) return TRUE;
    }
    return !anyNamed;
}

void start(void)
{
    const WCHAR *commandLine = GetCommandLineW(), *argument;
    GetModuleFileNameW(NULL, g_selfPath, MAX_PATH);
    if ((argument = ArgumentAfter(commandLine, L"/crashchild ")) != NULL) RunCrashChild(argument);
    if ((argument = ArgumentAfter(commandLine, L"/restarted ")) != NULL) RunRestarted(argument);
    if ((argument = ArgumentAfter(commandLine, L"/child ")) != NULL) RunChild(argument);

    Emit("WERTEST: START\n");
    if (WantCheck(commandLine, L"block"))        CheckBlock();
    if (WantCheck(commandLine, L"restart"))      CheckRestart();
    if (WantCheck(commandLine, L"recovery"))     CheckRecovery();
    if (WantCheck(commandLine, L"cookie"))       CheckCookie();
    if (WantCheck(commandLine, L"crossprocess")) CheckCrossProcess();
    if (WantCheck(commandLine, L"remote"))       CheckRemote();
    if (WantCheck(commandLine, L"crash"))        CheckCrash();
    if (WantCheck(commandLine, L"report"))       CheckReport();
    Emit("WERTEST: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
