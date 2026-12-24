/*===========================================================================
  knowndlltest.c -- KDLLTEST.EXE: Windows XP's rule that a process's
                    activation contexts come before the Known DLLs, as
                    ExNtos.sys gives it to Windows 2000's loader
                    (modules/exntos/exntos_knowndlls.c, include/exknowndlls.h).

  WHAT IS TESTED
  --------------
  A creating process names the Known DLLs its new process's activation
  contexts redirect (ExKernel does it inside CreateProcess); from then on a
  section opened in that process relative to the \KnownDlls directory -- the
  way Windows 2000's loader asks for a Known DLL -- under one of those names
  is "not found", so the loader takes the file the search path leads to.
  Everything else stays as it was. This program plays the creator with the
  device request itself (it imports no user32, so ExWrapper's own
  CreateProcess layer is not in it) and starts copies of itself suspended as
  the new processes; each copy reports what its opens give in its exit code.
  One report line per check, "KDLLTEST: ...":
    device              \Device\ExNtos opens (Windows 2000 + ExWrapper only:
                        on Windows XP the rule is the loader's own and the
                        remaining checks are INFO);
    named               the request naming comctl32.dll for a suspended child
                        succeeds;
    child-redirected    in that child, \KnownDlls-relative comctl32.dll is
                        STATUS_OBJECT_NAME_NOT_FOUND;
    child-case          ... COMCTL32.DLL too (the object manager's names have
                        no case);
    child-other         ... shell32.dll, not named, still opens;
    child-full-name     ... "\KnownDlls\comctl32.dll" by its full name, which
                        no loader uses, still opens;
    unnamed-child       a child nobody named opens comctl32.dll;
    renamed-to-none     the same request with no names, for a child that had
                        some, gives the child its section back;
    access              the request with a handle that cannot write to the
                        child's memory is STATUS_ACCESS_DENIED;
    too-many            nine names are STATUS_INVALID_PARAMETER;
    short-request       a request of another size is STATUS_INVALID_PARAMETER.
  Output: console + COM1 (the acceptance run reads the serial log).
  Exit code: the number of failed checks.
===========================================================================*/
#include "excore.h"
#include "exknowndlls.h"

#define REPORT_PREFIX                   "KDLLTEST: "
#define STATUS_SUCCESS_VALUE            0x00000000UL
#define STATUS_OBJECT_NAME_NOT_FOUND_VALUE 0xC0000034UL
#define STATUS_ACCESS_DENIED_VALUE      0xC0000022UL
#define STATUS_INVALID_PARAMETER_VALUE  0xC000000DUL
#define OBJ_CASE_INSENSITIVE_FLAG       0x00000040UL
#define DIRECTORY_QUERY_ACCESS          0x0001UL
#define SECTION_QUERY_ACCESS            0x0001UL
#define SYNCHRONIZE_ACCESS              0x00100000UL
#define FILE_SHARE_READ_WRITE_FLAGS     0x00000003UL
#define FILE_SYNCHRONOUS_IO_NONALERT_FLAG 0x00000020UL
#define CREATE_SUSPENDED_FLAG           0x00000004UL
#define PROCESS_QUERY_INFORMATION_ACCESS 0x0400UL
#define CHILD_TIMEOUT_MS                30000
#define GENERIC_WRITE_ACCESS            0x40000000UL
#define OPEN_EXISTING_DISPOSITION       3UL
#define SERIAL_LINE_CAPACITY            240
#define SERIAL_OPEN_ATTEMPTS            25
#define SERIAL_RETRY_DELAY_MS           4

/* The child's answers, one bit each in its exit code (bit set = the open
   succeeded), and the value of a child that could not ask at all. */
#define CHILD_OPENED_COMCTL32           0x01UL
#define CHILD_OPENED_COMCTL32_UPPER     0x02UL
#define CHILD_OPENED_SHELL32            0x04UL
#define CHILD_OPENED_FULL_NAME          0x08UL
#define CHILD_COULD_NOT_ASK             0x100UL

typedef struct TEST_UNICODE_STRING { USHORT Length, MaximumLength; WCHAR *Buffer; } TEST_UNICODE_STRING;
typedef struct TEST_OBJECT_ATTRIBUTES {
    ULONG Length; HANDLE RootDirectory; TEST_UNICODE_STRING *ObjectName; ULONG Attributes;
    PVOID SecurityDescriptor, SecurityQualityOfService;
} TEST_OBJECT_ATTRIBUTES;
typedef struct TEST_IO_STATUS_BLOCK { LONG Status; ULONG_PTR Information; } TEST_IO_STATUS_BLOCK;
typedef struct TEST_STARTUPINFOW {
    DWORD cb; WCHAR *lpReserved, *lpDesktop, *lpTitle; DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars,
    dwYCountChars, dwFillAttribute, dwFlags; WORD wShowWindow, cbReserved2; BYTE *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} TEST_STARTUPINFOW;
typedef struct TEST_PROCESS_INFORMATION { HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId; } TEST_PROCESS_INFORMATION;

typedef LONG (WINAPI *PFN_NtOpenDirectoryObject)(HANDLE *, ULONG, TEST_OBJECT_ATTRIBUTES *);
typedef LONG (WINAPI *PFN_NtOpenSection)(HANDLE *, ULONG, TEST_OBJECT_ATTRIBUTES *);
typedef LONG (WINAPI *PFN_NtOpenFile)(HANDLE *, ULONG, TEST_OBJECT_ATTRIBUTES *, TEST_IO_STATUS_BLOCK *, ULONG, ULONG);
typedef LONG (WINAPI *PFN_NtDeviceIoControlFile)(HANDLE, HANDLE, PVOID, PVOID, TEST_IO_STATUS_BLOCK *, ULONG, PVOID,
                                                 ULONG, PVOID, ULONG);
typedef LONG (WINAPI *PFN_NtClose)(HANDLE);

__declspec(dllimport) BOOL   WINAPI CreateProcessW(const WCHAR *, WCHAR *, PVOID, PVOID, BOOL, DWORD, PVOID,
                                                   const WCHAR *, TEST_STARTUPINFOW *, TEST_PROCESS_INFORMATION *);
__declspec(dllimport) DWORD  WINAPI ResumeThread(HANDLE);
__declspec(dllimport) DWORD  WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL   WINAPI GetExitCodeProcess(HANDLE, DWORD *);
__declspec(dllimport) BOOL   WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) BOOL   WINAPI DuplicateHandle(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD);
__declspec(dllimport) HANDLE WINAPI GetCurrentProcess(void);
__declspec(dllimport) WCHAR *WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD  WINAPI GetModuleFileNameW(HMODULE, WCHAR *, DWORD);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(const WCHAR *);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, const char *);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE WINAPI GetStdHandle(DWORD);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, PVOID);
__declspec(dllimport) void   WINAPI ExitProcess(UINT);
__declspec(dllimport) HANDLE WINAPI CreateFileW(const WCHAR *, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) void   WINAPI Sleep(DWORD);

static PFN_NtOpenDirectoryObject g_openDirectory;
static PFN_NtOpenSection         g_openSection;
static PFN_NtOpenFile            g_openFile;
static PFN_NtDeviceIoControlFile g_deviceIoControl;
static PFN_NtClose               g_close;
static ULONG g_passed, g_failed;

/* Output: each line goes to the console and, whole, to COM1 -- the serial
   log is how the acceptance run reads the report. COM1 is opened per line
   (other programs of the run write to it between our lines) and retried
   briefly while another writer holds it. */
static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_ACCESS, 0, NULL, OPEN_EXISTING_DISPOSITION, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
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
        if (text[index] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

/* Text helpers without the C runtime or user32 (this program must not load
   user32: see WHAT IS TESTED). */
static char *AppendText(char *to, const char *text)
{
    while (*text) *to++ = *text++;
    *to = 0;
    return to;
}

static char *AppendHex(char *to, ULONG value, int digits)
{
    static const char kHexDigits[] = "0123456789ABCDEF";
    int shift;
    to = AppendText(to, "0x");
    for (shift = (digits - 1) * 4; shift >= 0; shift -= 4) *to++ = kHexDigits[(value >> shift) & 0xF];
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

/* "KDLLTEST: <verdict> <check> <label>=<value in hex>" (no value when the label is NULL). */
static void Report(const char *verdict, const char *check, const char *label, ULONG value, int digits)
{
    char line[200], *end = line;
    end = AppendText(end, REPORT_PREFIX);
    end = AppendText(end, verdict);
    end = AppendText(end, " ");
    end = AppendText(end, check);
    if (label != NULL) {
        end = AppendText(end, " ");
        end = AppendText(end, label);
        end = AppendText(end, "=");
        end = AppendHex(end, value, digits);
    }
    AppendText(end, "\r\n");
    Print(line);
}

static void Check(BOOL passed, const char *check, const char *label, ULONG value, int digits)
{
    if (passed) g_passed++; else g_failed++;
    Report(passed ? "PASS" : "FAIL", check, label, value, digits);
}

static void PrintResult(void)
{
    char line[80], *end = line;
    end = AppendText(end, REPORT_PREFIX "RESULT pass=");
    end = AppendDecimal(end, g_passed);
    end = AppendText(end, " fail=");
    end = AppendDecimal(end, g_failed);
    AppendText(end, "\r\n");
    Print(line);
}

static void InitString(TEST_UNICODE_STRING *string, WCHAR *text)
{
    USHORT length = 0;
    while (text[length]) length++;
    string->Buffer = text;
    string->Length = (USHORT)(length * sizeof(WCHAR));
    string->MaximumLength = (USHORT)(string->Length + sizeof(WCHAR));
}

static void InitAttributes(TEST_OBJECT_ATTRIBUTES *attributes, HANDLE root, TEST_UNICODE_STRING *name)
{
    attributes->Length = sizeof(*attributes);
    attributes->RootDirectory = root;
    attributes->ObjectName = name;
    attributes->Attributes = OBJ_CASE_INSENSITIVE_FLAG;
    attributes->SecurityDescriptor = NULL;
    attributes->SecurityQualityOfService = NULL;
}

/* Does a section open, relative to `root` (or by its full name)? */
static BOOL SectionOpens(HANDLE root, WCHAR *name)
{
    TEST_UNICODE_STRING nameString;
    TEST_OBJECT_ATTRIBUTES attributes;
    HANDLE section = NULL;
    InitString(&nameString, name);
    InitAttributes(&attributes, root, &nameString);
    if (g_openSection(&section, SECTION_QUERY_ACCESS, &attributes) < 0) return FALSE;
    g_close(section);
    return TRUE;
}

/* The child: open \KnownDlls as the loader does and report every answer. */
static void RunAsChild(void)
{
    static WCHAR knownDlls[] = L"\\KnownDlls";
    static WCHAR comctl32[] = L"comctl32.dll", comctl32Upper[] = L"COMCTL32.DLL", shell32[] = L"shell32.dll";
    static WCHAR fullName[] = L"\\KnownDlls\\comctl32.dll";
    TEST_UNICODE_STRING directoryName;
    TEST_OBJECT_ATTRIBUTES attributes;
    HANDLE directory = NULL;
    ULONG answers = 0;
    InitString(&directoryName, knownDlls);
    InitAttributes(&attributes, NULL, &directoryName);
    if (g_openDirectory(&directory, DIRECTORY_QUERY_ACCESS, &attributes) < 0) ExitProcess(CHILD_COULD_NOT_ASK);
    if (SectionOpens(directory, comctl32)) answers |= CHILD_OPENED_COMCTL32;
    if (SectionOpens(directory, comctl32Upper)) answers |= CHILD_OPENED_COMCTL32_UPPER;
    if (SectionOpens(directory, shell32)) answers |= CHILD_OPENED_SHELL32;
    if (SectionOpens(NULL, fullName)) answers |= CHILD_OPENED_FULL_NAME;
    g_close(directory);
    ExitProcess(answers);
}

/* A suspended copy of this program in child mode. */
static BOOL StartChild(TEST_PROCESS_INFORMATION *child)
{
    static WCHAR commandLine[600];
    WCHAR modulePath[520];
    TEST_STARTUPINFOW startup;
    DWORD length = GetModuleFileNameW(NULL, modulePath, 520), i, o = 0;
    if (length == 0 || length >= 520) return FALSE;
    commandLine[o++] = '"';
    for (i = 0; i < length; i++) commandLine[o++] = modulePath[i];
    commandLine[o++] = '"';
    commandLine[o++] = ' ';
    commandLine[o++] = '/'; commandLine[o++] = 'c'; commandLine[o++] = 'h'; commandLine[o++] = 'i';
    commandLine[o++] = 'l'; commandLine[o++] = 'd';
    commandLine[o] = 0;
    for (i = 0; i < sizeof(startup); i++) ((BYTE *)&startup)[i] = 0;
    startup.cb = sizeof(startup);
    return CreateProcessW(modulePath, commandLine, NULL, NULL, FALSE, CREATE_SUSPENDED_FLAG, NULL, NULL,
                          &startup, child);
}

/* Let a suspended child run and take its answers. */
static ULONG FinishChild(TEST_PROCESS_INFORMATION *child)
{
    DWORD exitCode = CHILD_COULD_NOT_ASK;
    ResumeThread(child->hThread);
    if (WaitForSingleObject(child->hProcess, CHILD_TIMEOUT_MS) != 0) TerminateProcess(child->hProcess, CHILD_COULD_NOT_ASK);
    GetExitCodeProcess(child->hProcess, &exitCode);
    CloseHandle(child->hThread);
    CloseHandle(child->hProcess);
    return exitCode;
}

/* The device request, as ExKernel sends it; NtDeviceIoControlFile's status. */
static ULONG NameKnownDlls(HANDLE device, HANDLE process, ULONG nameCount, ULONG requestSize)
{
    static EXNTOS_KNOWN_DLL_REDIRECTION_REQUEST request;
    static const char name[] = "comctl32.dll";
    TEST_IO_STATUS_BLOCK ioStatus;
    ULONG slot, i;
    for (i = 0; i < sizeof(request); i++) ((BYTE *)&request)[i] = 0;
    request.ProcessHandle = process;
    request.NameCount = nameCount;
    for (slot = 0; slot < nameCount && slot < EXNTOS_REDIRECTED_KNOWN_DLLS_MAX; slot++)
        for (i = 0; name[i]; i++) request.Names[slot][i] = (unsigned short)name[i];
    return (ULONG)g_deviceIoControl(device, NULL, NULL, NULL, &ioStatus, IOCTL_EXNTOS_SET_KNOWN_DLL_REDIRECTIONS,
                                    &request, requestSize, NULL, 0);
}

void start(void)
{
    static WCHAR deviceName[] = L"\\Device\\ExNtos";
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const WCHAR *commandLine = GetCommandLineW();
    TEST_UNICODE_STRING deviceString;
    TEST_OBJECT_ATTRIBUTES attributes;
    TEST_IO_STATUS_BLOCK ioStatus;
    TEST_PROCESS_INFORMATION child;
    HANDLE device = NULL, limited = NULL;
    ULONG status, answers;
    SIZE_T i;

    g_openDirectory = (PFN_NtOpenDirectoryObject)GetProcAddress(ntdll, "NtOpenDirectoryObject");
    g_openSection = (PFN_NtOpenSection)GetProcAddress(ntdll, "NtOpenSection");
    g_openFile = (PFN_NtOpenFile)GetProcAddress(ntdll, "NtOpenFile");
    g_deviceIoControl = (PFN_NtDeviceIoControlFile)GetProcAddress(ntdll, "NtDeviceIoControlFile");
    g_close = (PFN_NtClose)GetProcAddress(ntdll, "NtClose");
    if (!g_openDirectory || !g_openSection || !g_openFile || !g_deviceIoControl || !g_close) ExitProcess(99);
    for (i = 0; commandLine[i]; i++)
        if (commandLine[i] == '/' && commandLine[i + 1] == 'c' && commandLine[i + 2] == 'h') RunAsChild();

    Print(REPORT_PREFIX "START\r\n");
    InitString(&deviceString, deviceName);
    InitAttributes(&attributes, NULL, &deviceString);
    if (g_openFile(&device, SYNCHRONIZE_ACCESS, &attributes, &ioStatus, FILE_SHARE_READ_WRITE_FLAGS,
                   FILE_SYNCHRONOUS_IO_NONALERT_FLAG) < 0) {
        /* Windows XP: the loader itself honours activation contexts first;
           there is no device and nothing to name. A child still opens its
           Known DLLs. */
        Print(REPORT_PREFIX "INFO device absent: the rule is the loader's own here\r\n");
        if (StartChild(&child)) {
            answers = FinishChild(&child);
            Report("INFO", "unnamed-child", "answers", answers, 2);
        }
        PrintResult();
        ExitProcess(g_failed);
    }
    Check(TRUE, "device", NULL, 0, 0);

    /* A child named with comctl32.dll. */
    if (!StartChild(&child)) { Check(FALSE, "named", NULL, 0, 0); PrintResult(); ExitProcess(g_failed); }
    status = NameKnownDlls(device, child.hProcess, 1, sizeof(EXNTOS_KNOWN_DLL_REDIRECTION_REQUEST));
    Check(status == STATUS_SUCCESS_VALUE, "named", "status", status, 8);
    answers = FinishChild(&child);
    Check(answers != CHILD_COULD_NOT_ASK && !(answers & CHILD_OPENED_COMCTL32), "child-redirected", "answers", answers, 2);
    Check(answers != CHILD_COULD_NOT_ASK && !(answers & CHILD_OPENED_COMCTL32_UPPER), "child-case", "answers", answers, 2);
    Check((answers & CHILD_OPENED_SHELL32) && answers != CHILD_COULD_NOT_ASK, "child-other", "answers", answers, 2);
    Check((answers & CHILD_OPENED_FULL_NAME) && answers != CHILD_COULD_NOT_ASK, "child-full-name", "answers", answers, 2);

    /* A child nobody named. */
    if (StartChild(&child)) {
        answers = FinishChild(&child);
        Check(answers == (CHILD_OPENED_COMCTL32 | CHILD_OPENED_COMCTL32_UPPER | CHILD_OPENED_SHELL32 |
                          CHILD_OPENED_FULL_NAME), "unnamed-child", "answers", answers, 2);
    } else Check(FALSE, "unnamed-child", NULL, 0, 0);

    /* Named, then given no names: its section is back. */
    if (StartChild(&child)) {
        NameKnownDlls(device, child.hProcess, 1, sizeof(EXNTOS_KNOWN_DLL_REDIRECTION_REQUEST));
        status = NameKnownDlls(device, child.hProcess, 0, sizeof(EXNTOS_KNOWN_DLL_REDIRECTION_REQUEST));
        answers = FinishChild(&child);
        Check(status == STATUS_SUCCESS_VALUE && (answers & CHILD_OPENED_COMCTL32) && answers != CHILD_COULD_NOT_ASK,
              "renamed-to-none", "answers", answers, 2);
    } else Check(FALSE, "renamed-to-none", NULL, 0, 0);

    /* Refusals: a handle without PROCESS_VM_WRITE, too many names, a short request. */
    if (StartChild(&child)) {
        if (DuplicateHandle(GetCurrentProcess(), child.hProcess, GetCurrentProcess(), &limited,
                            PROCESS_QUERY_INFORMATION_ACCESS, FALSE, 0)) {
            status = NameKnownDlls(device, limited, 1, sizeof(EXNTOS_KNOWN_DLL_REDIRECTION_REQUEST));
            Check(status == STATUS_ACCESS_DENIED_VALUE, "access", "status", status, 8);
            CloseHandle(limited);
        } else Check(FALSE, "access", NULL, 0, 0);
        status = NameKnownDlls(device, child.hProcess, EXNTOS_REDIRECTED_KNOWN_DLLS_MAX + 1,
                               sizeof(EXNTOS_KNOWN_DLL_REDIRECTION_REQUEST));
        Check(status == STATUS_INVALID_PARAMETER_VALUE, "too-many", "status", status, 8);
        status = NameKnownDlls(device, child.hProcess, 1, sizeof(EXNTOS_KNOWN_DLL_REDIRECTION_REQUEST) - 2);
        Check(status == STATUS_INVALID_PARAMETER_VALUE, "short-request", "status", status, 8);
        FinishChild(&child);
    } else Check(FALSE, "access", NULL, 0, 0);

    g_close(device);
    PrintResult();
    ExitProcess(g_failed);
}
