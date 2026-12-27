/*===========================================================================
  logonrecorder.c -- LOGONREC.EXE: what a start of Windows 2000 (or XP) waits
                     for, recorded on the machine that shows the delay.

  WHY
  ---
  A slow start or logon on somebody else's machine cannot be explained from
  outside: it depends on that machine's services, drivers and programs. This
  program records it there. It needs no debugger and no symbols, changes
  nothing but its own service entry, and takes that away again itself.

  HOW IT IS USED
  --------------
  Started by a user (an administrator) it installs itself as the service
  "ExLogonRecorder" and asks for a restart. During the next start the service
  records. Started again by the user, it removes the service, puts the report
  (LOGONREC.TXT) next to the program the user started -- or on the desktop
  when that folder cannot be written -- and opens it.

  WHAT IS RECORDED
  ----------------
  From the moment the service controller starts this service (it asks for the
  load order group of the event log, before nearly every other service) until
  the Start button has been there and the automatic services have been started
  for a while -- however long that takes: the wait for them is what the report
  must show whole -- or, should that never happen, for EXPLORER_LIMIT_SECONDS
  after Explorer's start or RECORDING_LIMIT_SECONDS in all:

    IDE channel     (Windows 2000) how long the driver of each IDE channel
                    looked for the channel's drives, before all of this;
    process + / -   every process that starts or ends, with the processor
                    time it used (SystemProcessInformation, ten times a
                    second);
    cpu             once a second, the processes that used the processors;
    service         every change of a service's state, and every time the
                    service controller took long to answer the question
                    (EnumServicesStatusW, on a thread of its own: the service
                    controller's database can be locked);
    waits           for winlogon, userinit, Explorer and the service
                    controller: every thread that has been in one and the same
                    wait for a second, with the return addresses on its
                    user-mode stack as module+offset. The same stack of the
                    same thread is written once; idle worker threads (waiting
                    for work from a queue or a port) are left out. A thread
                    inside a system call that cannot be asked is reported as
                    such;
    screen          what the user sees: the change from winlogon's desktop
                    ("Winlogon") to the user's ("Default"), the moments at
                    which Explorer's desktop, its taskbar and the Start button
                    become visible, and every icon that comes into the
                    notification area -- named by the class of the window that
                    owns it ("Connections Tray": the network connections), not
                    by its text, which may be private;
    network         when a network interface gets an address, and whether it is
                    one that Windows gave itself because no DHCP server
                    answered (the address is not written down); and whether
                    NetBIOS names are registered with a WINS server.

  Times are seconds since the system started. The stacks are read with
  GetThreadContext and ReadProcessMemory only; no thread is suspended. (The
  icons' toolbar can only answer into Explorer's own memory: for that, one page
  is borrowed there.) A
  thread that does not answer GetThreadContext would hold up whoever asks, so
  the asking is done by helper threads that can be left behind.

  LANGUAGE AND PATH INDEPENDENCE
  ------------------------------
  Every folder comes from the system (GetWindowsDirectoryW, the desktop from
  the registry's shell folders); service and process names are not translated
  in any language of Windows 2000.

  Built without the C runtime, like the other on-target programs.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Win32 and native functions (all exported by Windows 2000's own DLLs).
---------------------------------------------------------------------------*/
typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID parameter);
typedef VOID  (WINAPI *SERVICE_MAIN)(DWORD argumentCount, LPWSTR *arguments);
typedef VOID  (WINAPI *SERVICE_HANDLER)(DWORD control);

typedef struct { LPCWSTR name; SERVICE_MAIN routine; } SERVICE_TABLE_ENTRY_;
typedef struct {
    DWORD serviceType, currentState, controlsAccepted, win32ExitCode, serviceExitCode, checkPoint, waitHint;
} SERVICE_STATUS_;
typedef struct { LPWSTR serviceName, displayName; SERVICE_STATUS_ status; } ENUM_SERVICE_STATUS_;
typedef struct { DWORD isLocked; LPWSTR owner; DWORD seconds; } SERVICE_LOCK_STATUS_;

typedef struct { LONG low; LONG high; } LUID_;
typedef struct { DWORD count; LUID_ luid; DWORD attributes; } TOKEN_PRIVILEGE_;

/* CONTEXT for x86, of which only the control registers are read. */
#define CONTEXT_BYTES           0x2CC
#define CONTEXT_FLAGS_OFFSET    0x00
#define CONTEXT_EBP_OFFSET      0xB4
#define CONTEXT_EIP_OFFSET      0xB8
#define CONTEXT_ESP_OFFSET      0xC4
#define CONTEXT_CONTROL_X86     0x00010001UL

__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT code);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR name, DWORD characters);
__declspec(dllimport) UINT    WINAPI GetWindowsDirectoryW(LPWSTR buffer, UINT characters);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR from, LPCWSTR to, BOOL failIfExists);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR name, DWORD attributes);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI FlushFileBuffers(HANDLE file);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) PVOID   WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) PVOID   WINAPI VirtualAlloc(PVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) PVOID   WINAPI VirtualAllocEx(HANDLE process, PVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI VirtualFreeEx(HANDLE process, PVOID, SIZE_T, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stack, THREAD_ROUTINE routine, PVOID parameter,
                                                  DWORD flags, PDWORD threadId);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) BOOL    WINAPI SetThreadPriority(HANDLE thread, INT priority);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD access, BOOL inherit, DWORD processId);
__declspec(dllimport) HANDLE  WINAPI OpenThread(DWORD access, BOOL inherit, DWORD threadId);
__declspec(dllimport) BOOL    WINAPI GetThreadContext(HANDLE thread, PVOID context);
__declspec(dllimport) BOOL    WINAPI ReadProcessMemory(HANDLE process, LPCVOID address, PVOID buffer, SIZE_T bytes,
                                                       SIZE_T *read);
__declspec(dllimport) VOID    WINAPI GetSystemInfo(PVOID information);
__declspec(dllimport) VOID    WINAPI GlobalMemoryStatus(PVOID status);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR, PVOID,
                                                    PVOID);
__declspec(dllimport) INT     WINAPI MessageBoxW(HANDLE owner, LPCWSTR text, LPCWSTR caption, UINT type);
__declspec(dllimport) HANDLE  WINAPI OpenWindowStationW(LPCWSTR name, BOOL inherit, DWORD access);
__declspec(dllimport) BOOL    WINAPI SetProcessWindowStation(HANDLE windowStation);
__declspec(dllimport) HANDLE  WINAPI OpenDesktopW(LPCWSTR name, DWORD flags, BOOL inherit, DWORD access);
__declspec(dllimport) HANDLE  WINAPI OpenInputDesktop(DWORD flags, BOOL inherit, DWORD access);
__declspec(dllimport) BOOL    WINAPI SetThreadDesktop(HANDLE desktop);
__declspec(dllimport) BOOL    WINAPI CloseDesktop(HANDLE desktop);
__declspec(dllimport) BOOL    WINAPI GetUserObjectInformationW(HANDLE object, INT index, PVOID information, DWORD bytes,
                                                               PDWORD needed);
__declspec(dllimport) HANDLE  WINAPI FindWindowExW(HANDLE parent, HANDLE after, LPCWSTR className, LPCWSTR title);
__declspec(dllimport) BOOL    WINAPI IsWindowVisible(HANDLE window);
__declspec(dllimport) INT     WINAPI GetClassNameW(HANDLE window, LPWSTR name, INT characters);
__declspec(dllimport) DWORD   WINAPI GetWindowThreadProcessId(HANDLE window, PDWORD processId);
__declspec(dllimport) LONG    WINAPI SendMessageTimeoutW(HANDLE window, UINT message, ULONG_PTR wParam, LONG_PTR lParam,
                                                         UINT flags, UINT milliseconds, ULONG_PTR *result);

__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR machine, LPCWSTR database, DWORD access);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE manager, LPCWSTR name, DWORD access);
__declspec(dllimport) HANDLE  WINAPI CreateServiceW(HANDLE manager, LPCWSTR name, LPCWSTR displayName, DWORD access,
                                                    DWORD type, DWORD startType, DWORD errorControl, LPCWSTR path,
                                                    LPCWSTR group, PDWORD tag, LPCWSTR dependencies, LPCWSTR account,
                                                    LPCWSTR password);
__declspec(dllimport) BOOL    WINAPI DeleteService(HANDLE service);
__declspec(dllimport) BOOL    WINAPI ControlService(HANDLE service, DWORD control, SERVICE_STATUS_ *status);
__declspec(dllimport) BOOL    WINAPI QueryServiceStatus(HANDLE service, SERVICE_STATUS_ *status);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE handle);
__declspec(dllimport) BOOL    WINAPI EnumServicesStatusW(HANDLE manager, DWORD type, DWORD state,
                                                         ENUM_SERVICE_STATUS_ *services, DWORD bytes, PDWORD needed,
                                                         PDWORD returned, PDWORD resume);
__declspec(dllimport) BOOL    WINAPI QueryServiceLockStatusW(HANDLE manager, SERVICE_LOCK_STATUS_ *status, DWORD bytes,
                                                             PDWORD needed);
__declspec(dllimport) BOOL    WINAPI StartServiceCtrlDispatcherW(const SERVICE_TABLE_ENTRY_ *table);
__declspec(dllimport) HANDLE  WINAPI RegisterServiceCtrlHandlerW(LPCWSTR name, SERVICE_HANDLER handler);
__declspec(dllimport) BOOL    WINAPI SetServiceStatus(HANDLE handle, SERVICE_STATUS_ *status);
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE process, DWORD access, HANDLE *token);
__declspec(dllimport) BOOL    WINAPI LookupPrivilegeValueW(LPCWSTR system, LPCWSTR name, LUID_ *luid);
__declspec(dllimport) BOOL    WINAPI AdjustTokenPrivileges(HANDLE token, BOOL disableAll, TOKEN_PRIVILEGE_ *state,
                                                           DWORD length, PVOID previous, PDWORD returned);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options, DWORD access, HANDLE *result);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE key, LPCWSTR name, PDWORD reserved, PDWORD type, BYTE *data,
                                                      PDWORD bytes);
__declspec(dllimport) LONG    WINAPI RegEnumKeyExW(HANDLE key, DWORD index, LPWSTR name, PDWORD characters, PDWORD reserved,
                                                   LPWSTR className, PDWORD classCharacters, PVOID lastWriteTime);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE key);

__declspec(dllimport) LONG    WINAPI NtQuerySystemInformation(ULONG, PVOID, ULONG, PULONG);
__declspec(dllimport) LONG    WINAPI NtQueryInformationProcess(HANDLE process, ULONG informationClass, PVOID information,
                                                               ULONG bytes, PULONG returned);

#define GENERIC_WRITE_                  0x40000000UL
#define FILE_SHARE_READ_                0x00000001UL
#define CREATE_ALWAYS_                  2UL
#define FILE_ATTRIBUTE_NORMAL_          0x00000080UL
#define ERROR_FILE_NOT_FOUND_           2UL
#define INVALID_HANDLE_VALUE_           ((HANDLE)(LONG_PTR)-1)
#define MEM_COMMIT_RESERVE_             0x3000UL
#define PAGE_READWRITE_                 0x04UL
#define HKEY_CURRENT_USER_              ((HANDLE)(ULONG_PTR)0x80000001UL)
#define HKEY_LOCAL_MACHINE_             ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_READ_                       0x00020019UL
#define PROCESS_VM_OPERATION_           0x0008UL
#define PROCESS_VM_READ_                0x0010UL
#define MEM_RELEASE_                    0x8000UL
#define PROCESS_QUERY_INFORMATION_      0x0400UL
#define THREAD_GET_CONTEXT_             0x0008UL
#define THREAD_QUERY_INFORMATION_       0x0040UL
#define THREAD_PRIORITY_HIGHEST_        2
#define TOKEN_ADJUST_AND_QUERY          0x0028UL
#define SE_PRIVILEGE_ENABLED_           0x00000002UL
#define SC_MANAGER_ALL_ACCESS_          0x000F003FUL
#define SC_MANAGER_ENUMERATE_AND_LOCK_STATUS 0x00000015UL
#define SERVICE_ALL_ACCESS_             0x000F01FFUL
#define SERVICE_WIN32_OWN_PROCESS_      0x00000010UL
#define SERVICE_WIN32_                  0x00000030UL
#define SERVICE_STATE_ALL_              0x00000003UL
#define SERVICE_AUTO_START_             0x00000002UL
#define SERVICE_ERROR_IGNORE_           0x00000000UL
#define SERVICE_CONTROL_STOP_           0x00000001UL
#define SERVICE_CONTROL_SHUTDOWN_       0x00000005UL
#define SERVICE_ACCEPT_STOP_SHUTDOWN    0x00000005UL
#define SERVICE_STATE_STOPPED           1
#define SERVICE_STATE_RUNNING           4
#define MESSAGE_INFORMATION             0x00010040UL    /* MB_ICONINFORMATION | MB_SETFOREGROUND */
#define MESSAGE_ERROR                   0x00010010UL    /* MB_ICONERROR | MB_SETFOREGROUND       */
#define WAIT_OBJECT_0_                  0
#define WINSTA_ALL_ACCESS_              0x0000037FUL
#define DESKTOP_READOBJECTS_            0x00000001UL
#define DESKTOP_ENUMERATE_              0x00000040UL
#define UOI_NAME_                       2
#define SMTO_ABORTIFHUNG_               0x0002U
#define TB_GETBUTTON_                   0x0417U
#define TB_BUTTONCOUNT_                 0x0418U

/*---------------------------------------------------------------------------
  The recording's own numbers.
---------------------------------------------------------------------------*/
#define SNAPSHOT_INTERVAL_MS            100
#define RECORDING_LIMIT_SECONDS         900      /* since the recording began              */
#define EXPLORER_LIMIT_SECONDS          300      /* since Explorer started ...             */
#define START_SETTLED_MS                30000    /* ... or since its Start button is there and
                                                    the automatic services have been started  */
#define LONG_WAIT_MS                    1000     /* a wait this long is reported        */
#define SLOW_ANSWER_MS                  700      /* the service controller's            */
#define CPU_REPORT_INTERVAL_MS          1000
#define CPU_REPORT_MINIMUM_PERCENT      15
#define HELPER_TIMEOUT_MS               1500
#define REPORT_BYTES                    (1024 * 1024)
#define PROCESS_LIST_BYTES              (512 * 1024)
#define SERVICE_LIST_BYTES              (64 * 1024)
#define MAXIMUM_PROCESSES               256
#define MAXIMUM_THREADS                 512
#define MAXIMUM_SERVICES                400
#define MAXIMUM_MODULES                 160
#define MAXIMUM_NOTIFICATION_ICONS      64
#define MAXIMUM_ADDRESSES               32
#define TOOLBAR_ANSWER_MS               500
#define STACK_WORDS                     1024
#define STACK_FRAMES_REPORTED           30
#define STACKS_REMEMBERED               8        /* per thread: those already written    */
#define OWN_CONTEXT_SWITCHES            3        /* what being asked costs a thread      */
#define FILETIME_UNITS_PER_MILLISECOND  10000

static const WCHAR kServiceName[]    = L"ExLogonRecorder";
static const WCHAR kServiceDisplay[] = L"ExWrapper logon recorder (diagnosis)";
static const WCHAR kProgramFile[]    = L"\\LOGONREC.EXE";
static const WCHAR kReportFile[]     = L"\\LOGONREC.TXT";
static const WCHAR kCaption[]        = L"Logon recorder";

/*===========================================================================
  Section 1 -- text: the report grows in memory and is written out regularly.
===========================================================================*/
static char         *g_report;
static DWORD         g_reportLength, g_reportWritten;
static LONG volatile g_reportLock;
static HANDLE        g_reportHandle = INVALID_HANDLE_VALUE_;

static VOID LockReport(void)   { while (InterlockedExchange(&g_reportLock, 1) != 0) Sleep(1); }
static VOID UnlockReport(void) { InterlockedExchange(&g_reportLock, 0); }

/* A line is composed privately and added to the report whole, because several
   threads write to it. The routines that have one on their stack are never
   merged into one another, so that no frame outgrows a stack page. */
typedef struct { char text[2048]; DWORD length; } LINE;
#define WITH_A_LINE __attribute__((noinline))

static VOID Put(LINE *line, const char *text)
{
    while (*text != 0 && line->length < sizeof(line->text) - 3) line->text[line->length++] = *text++;
}

static VOID PutUnsigned(LINE *line, DWORD value)
{
    char digits[11];
    int position = 10;
    digits[position] = 0;
    do { digits[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Put(line, digits + position);
}

static VOID PutHexadecimal(LINE *line, DWORD value)
{
    static const char hexadecimalDigits[] = "0123456789abcdef";
    char digits[9];
    int position = 8;
    digits[position] = 0;
    do { digits[--position] = hexadecimalDigits[value & 15]; value >>= 4; } while (value != 0);
    Put(line, digits + position);
}

/* Seconds with two decimals. */
static VOID PutSeconds(LINE *line, DWORD milliseconds)
{
    DWORD hundredths = milliseconds / 10 % 100;
    PutUnsigned(line, milliseconds / 1000);
    Put(line, hundredths < 10 ? ".0" : ".");
    PutUnsigned(line, hundredths);
}

/* A name (process, module, service): ASCII as it is, anything else as '?'. */
static VOID PutName(LINE *line, const WCHAR *name, DWORD characters)
{
    char one[2] = { 0, 0 };
    DWORD index;
    for (index = 0; index < characters && name[index] != 0; index++) {
        one[0] = (name[index] >= 0x20 && name[index] < 0x7F) ? (char)name[index] : '?';
        Put(line, one);
    }
}

static VOID EndLine(LINE *line)
{
    DWORD index;
    line->text[line->length++] = '\r';
    line->text[line->length++] = '\n';
    LockReport();
    if (g_reportLength + line->length <= REPORT_BYTES)
        for (index = 0; index < line->length; index++) g_report[g_reportLength++] = line->text[index];
    UnlockReport();
    line->length = 0;
}

/* What has been added since the last time goes to the file, and to the disk:
   the machine may be switched off at any moment. */
static VOID WriteReportOut(void)
{
    DWORD end, written;
    LockReport();
    end = g_reportLength;
    UnlockReport();
    if (g_reportHandle == INVALID_HANDLE_VALUE_ || end == g_reportWritten) return;
    if (WriteFile(g_reportHandle, g_report + g_reportWritten, end - g_reportWritten, &written, NULL))
        g_reportWritten += written;
    FlushFileBuffers(g_reportHandle);
}

static DWORD TextLength(LPCWSTR text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}

static VOID Append(LPWSTR buffer, DWORD capacity, LPCWSTR text)
{
    DWORD length = TextLength(buffer);
    while (*text != 0 && length + 1 < capacity) buffer[length++] = *text++;
    buffer[length] = 0;
}

static BOOL SameNameIgnoringCase(const WCHAR *name, DWORD characters, const char *lowerCaseName)
{
    DWORD index;
    for (index = 0; index < characters; index++) {
        WCHAR character = name[index];
        if (character >= 'A' && character <= 'Z') character = (WCHAR)(character + ('a' - 'A'));
        if (lowerCaseName[index] == 0 || character != (WCHAR)(BYTE)lowerCaseName[index]) return FALSE;
    }
    return lowerCaseName[index] == 0;
}

static VOID Zero(PVOID memory, DWORD bytes)
{
    BYTE *byte = (BYTE *)memory;
    while (bytes-- != 0) *byte++ = 0;
}

/*===========================================================================
  Section 2 -- the kernel's records.
===========================================================================*/
/* SYSTEM_PROCESS_INFORMATION and the SYSTEM_THREAD_INFORMATION array behind it
   (x86; Windows 2000 and XP share the fields read here). Windows 2000's fixed
   part is 0xB8 bytes with its I/O counters, as XP's is. */
#define SPI_NEXT_ENTRY_OFFSET   0x00
#define SPI_THREAD_COUNT        0x04
#define SPI_CREATE_TIME         0x20
#define SPI_USER_TIME           0x28
#define SPI_KERNEL_TIME         0x30
#define SPI_IMAGE_NAME_LENGTH   0x38
#define SPI_IMAGE_NAME_BUFFER   0x3C
#define SPI_PROCESS_ID          0x44
#define SPI_PARENT_PROCESS_ID   0x48
#define SPI_THREADS             0xB8
#define STI_BYTES               0x40
#define STI_THREAD_ID           0x24
#define STI_CONTEXT_SWITCHES    0x30
#define STI_STATE               0x34
#define STI_WAIT_REASON         0x38
#define THREAD_STATE_WAITING    5

#define SYSTEM_TIME_OF_DAY_INFORMATION  3
#define SYSTEM_PROCESS_INFORMATION      5

static ULONGLONG g_bootTime;                    /* 100 ns units */

static DWORD   Dword(const BYTE *memory, DWORD offset)    { return *(const DWORD *)(memory + offset); }
static ULONGLONG Quad(const BYTE *memory, DWORD offset)   { return *(const ULONGLONG *)(memory + offset); }

/* 100 ns units to milliseconds with the processor's own 64-by-32-bit division
   (no C runtime helper); 49 days are more than any start takes. */
static DWORD Milliseconds(ULONGLONG hundredNanoseconds)
{
    DWORD high = (DWORD)(hundredNanoseconds >> 32), low = (DWORD)hundredNanoseconds, quotient, remainder;
    if (high >= FILETIME_UNITS_PER_MILLISECOND) return 0xFFFFFFFFUL;
    __asm__ ("divl %4" : "=a"(quotient), "=d"(remainder)
                       : "a"(low), "d"(high), "r"((DWORD)FILETIME_UNITS_PER_MILLISECOND));
    (void)remainder;
    return quotient;
}

/* Milliseconds since the system started: the clock of the whole report. The
   boot time moves with the system time when a service sets the clock during
   the start, so it is read together with it. */
static DWORD Now(void)
{
    ULONGLONG timeOfDay[6];                      /* BootTime, CurrentTime, ... */
    ULONG returned;
    if (NtQuerySystemInformation(SYSTEM_TIME_OF_DAY_INFORMATION, timeOfDay, sizeof(timeOfDay), &returned) < 0) return 0;
    g_bootTime = timeOfDay[0];
    return Milliseconds(timeOfDay[1] - timeOfDay[0]);
}

static VOID BeginTimedLine(LINE *line, DWORD milliseconds, const char *kind)
{
    line->length = 0;
    Put(line, "["); PutSeconds(line, milliseconds); Put(line, "] "); Put(line, kind);
}

/*===========================================================================
  Section 3 -- stacks: the return addresses of a waiting thread.
===========================================================================*/
typedef struct { DWORD base, size; WCHAR name[32]; } MODULE;

typedef struct {                                /* one question to a helper thread */
    LONG volatile taken;
    HANDLE  answered;                           /* event */
    DWORD   processId, threadId, waitReason, waitingMs, askedAt;
    WCHAR   processName[32];
    DWORD   knownStacks[STACKS_REMEMBERED];     /* the thread's stacks already written ... */
    DWORD   stack;                              /* ... and the one it has now (a checksum) */
} STACK_QUESTION;

static const char *WaitReasonName(DWORD reason)
{
    static const char *const names[] = {
        "Executive", "FreePage", "PageIn", "PoolAllocation", "Sleep", "Suspended", "UserRequest", "WrExecutive",
        "WrFreePage", "WrPageIn", "WrPoolAllocation", "WrDelayExecution", "WrSuspended", "WrUserRequest",
        "EventPair", "Queue", "LpcReceive", "LpcReply", "VirtualMemory", "PageOut" };
    return reason < sizeof(names) / sizeof(names[0]) ? names[reason] : "other";
}

static BOOL ReadRemote(HANDLE process, DWORD address, PVOID buffer, DWORD bytes)
{
    SIZE_T read = 0;
    return ReadProcessMemory(process, (LPCVOID)(ULONG_PTR)address, buffer, bytes, &read) && read == bytes;
}

/* The target's modules, from its own loader data: PEB (+0Ch) -> Ldr (+0Ch)
   InLoadOrderModuleList -> entries (DllBase +18h, SizeOfImage +20h, BaseDllName
   +2Ch). */
static DWORD ReadModules(HANDLE process, MODULE *modules)
{
    DWORD basicInformation[6], returned, peb, loaderData, head, link, count = 0;
    if (NtQueryInformationProcess(process, 0, basicInformation, sizeof(basicInformation), &returned) < 0) return 0;
    peb = basicInformation[1];
    if (!ReadRemote(process, peb + 0x0C, &loaderData, 4) || loaderData == 0) return 0;
    head = loaderData + 0x0C;
    if (!ReadRemote(process, head, &link, 4)) return 0;
    while (link != head && count < MAXIMUM_MODULES) {
        BYTE entry[0x34];
        DWORD nameBytes, nameAddress, index;
        if (!ReadRemote(process, link, entry, sizeof(entry))) break;
        modules[count].base = Dword(entry, 0x18);
        modules[count].size = Dword(entry, 0x20);
        nameBytes = *(const USHORT *)(entry + 0x2C);
        nameAddress = Dword(entry, 0x30);
        if (nameBytes > sizeof(modules[count].name) - sizeof(WCHAR)) nameBytes = sizeof(modules[count].name) - sizeof(WCHAR);
        for (index = 0; index < 32; index++) modules[count].name[index] = 0;
        ReadRemote(process, nameAddress, modules[count].name, nameBytes);
        if (modules[count].base != 0) count++;
        link = Dword(entry, 0);
    }
    return count;
}

/* TRUE when the bytes before a possible return address are a call. */
static BOOL FollowsACall(HANDLE process, DWORD address)
{
    BYTE before[7];
    if (!ReadRemote(process, address - 7, before, sizeof(before))) return FALSE;
    if (before[2] == 0xE8) return TRUE;                                       /* call relative           */
    if (before[1] == 0xFF && before[2] == 0x15) return TRUE;                  /* call [absolute]         */
    if (before[5] == 0xFF && (before[6] & 0x38) == 0x10) return TRUE;         /* call register, [reg]    */
    if (before[4] == 0xFF && (before[5] & 0x38) == 0x10) return TRUE;         /* call [reg + 8 bits]     */
    if (before[1] == 0xFF && (before[2] & 0x38) == 0x10) return TRUE;         /* call [reg + 32 bits]    */
    if (before[0] == 0xFF && (before[1] & 0x38) == 0x10) return TRUE;         /* call [index + 32 bits]  */
    return FALSE;
}

static VOID PutAddress(LINE *line, const MODULE *modules, DWORD moduleCount, DWORD address)
{
    DWORD index;
    for (index = 0; index < moduleCount; index++) {
        if (address >= modules[index].base && address - modules[index].base < modules[index].size) {
            PutName(line, modules[index].name, 32);
            Put(line, "+"); PutHexadecimal(line, address - modules[index].base);
            return;
        }
    }
    PutHexadecimal(line, address);
}

static BOOL InsideAModule(const MODULE *modules, DWORD moduleCount, DWORD address)
{
    DWORD index;
    for (index = 0; index < moduleCount; index++)
        if (address >= modules[index].base && address - modules[index].base < modules[index].size) return TRUE;
    return FALSE;
}

/* The wait reasons of a worker thread with nothing to do. */
#define WAIT_REASON_QUEUE        15
#define WAIT_REASON_LPC_RECEIVE  16

/* The helper thread: asks one waiting thread where it is and reports it,
   unless the same stack has been written for this thread before. */
static DWORD WINAPI StackHelper(PVOID parameter)
{
    STACK_QUESTION *question = (STACK_QUESTION *)parameter;
    MODULE *modules = (MODULE *)VirtualAlloc(NULL, MAXIMUM_MODULES * sizeof(MODULE) + STACK_WORDS * sizeof(DWORD),
                                             MEM_COMMIT_RESERVE_, PAGE_READWRITE_);
    DWORD *stack = (DWORD *)(modules + MAXIMUM_MODULES);
    for (;;) {
        HANDLE process, thread;
        BYTE context[CONTEXT_BYTES + 16];
        LINE line;
        DWORD moduleCount, words, index, frames = 0, stackChecksum = 1;
        BOOL alreadyWritten = FALSE;

        while (question->taken != 1) Sleep(10);                 /* 1: a question waits, 2: being answered */
        InterlockedExchange(&question->taken, 2);
        process = OpenProcess(PROCESS_VM_READ_ | PROCESS_QUERY_INFORMATION_, FALSE, question->processId);
        thread = OpenThread(THREAD_GET_CONTEXT_ | THREAD_QUERY_INFORMATION_, FALSE, question->threadId);
        Zero(context, sizeof(context));
        *(DWORD *)(context + CONTEXT_FLAGS_OFFSET) = CONTEXT_CONTROL_X86;
        BeginTimedLine(&line, question->askedAt, "waits   ");
        PutName(&line, question->processName, 32); Put(&line, " thread "); PutUnsigned(&line, question->threadId);
        Put(&line, " ("); Put(&line, WaitReasonName(question->waitReason)); Put(&line, ", for ");
        PutSeconds(&line, question->waitingMs); Put(&line, " s): ");
        if (modules != NULL && process != NULL && thread != NULL && GetThreadContext(thread, context)) {
            DWORD stackPointer = Dword(context, CONTEXT_ESP_OFFSET);
            moduleCount = ReadModules(process, modules);
            PutAddress(&line, modules, moduleCount, Dword(context, CONTEXT_EIP_OFFSET));
            for (words = STACK_WORDS; words >= 32 && !ReadRemote(process, stackPointer, stack, words * 4); words /= 2) { }
            for (index = 0; index < words && words >= 32 && frames < STACK_FRAMES_REPORTED; index++) {
                if (!InsideAModule(modules, moduleCount, stack[index]) || !FollowsACall(process, stack[index])) continue;
                Put(&line, " < "); PutAddress(&line, modules, moduleCount, stack[index]);
                stackChecksum = stackChecksum * 31 + stack[index];
                frames++;
            }
            for (index = 0; index < STACKS_REMEMBERED; index++)
                if (question->knownStacks[index] == stackChecksum) alreadyWritten = TRUE;
        } else {
            Put(&line, "(cannot be read, error "); PutUnsigned(&line, GetLastError()); Put(&line, ")");
        }
        if (thread != NULL) CloseHandle(thread);
        if (process != NULL) CloseHandle(process);
        if (!alreadyWritten) EndLine(&line);
        question->stack = stackChecksum;
        InterlockedExchange(&question->taken, 0);               /* before the answer: the next question may follow at once */
        SetEvent(question->answered);
    }
}

static STACK_QUESTION *g_question;               /* the helper in use */

/* Asks a helper thread; one that does not come back -- the thread it asked is
   inside a system call that lets nobody look -- is left behind, and the fact
   is reported. */
static WITH_A_LINE VOID ReportStack(const WCHAR *processName, DWORD processId, DWORD threadId, DWORD waitReason,
                                    DWORD waitingMs, DWORD *knownStacks)
{
    DWORD index;
    if (g_question == NULL) {
        g_question = (STACK_QUESTION *)VirtualAlloc(NULL, sizeof(STACK_QUESTION), MEM_COMMIT_RESERVE_, PAGE_READWRITE_);
        if (g_question == NULL) return;
        g_question->answered = CreateEventW(NULL, FALSE, FALSE, NULL);
        CloseHandle(CreateThread(NULL, 0, StackHelper, g_question, 0, &index));
    }
    g_question->processId = processId;
    g_question->threadId = threadId;
    g_question->waitReason = waitReason;
    g_question->waitingMs = waitingMs;
    g_question->askedAt = Now();
    for (index = 0; index < 31 && processName[index] != 0; index++) g_question->processName[index] = processName[index];
    g_question->processName[index] = 0;
    for (index = 0; index < STACKS_REMEMBERED; index++) g_question->knownStacks[index] = knownStacks[index];
    InterlockedExchange(&g_question->taken, 1);
    if (WaitForSingleObject(g_question->answered, HELPER_TIMEOUT_MS) != WAIT_OBJECT_0_) {
        LINE line;
        BeginTimedLine(&line, Now(), "waits   ");
        PutName(&line, processName, 32); Put(&line, " thread "); PutUnsigned(&line, threadId);
        Put(&line, " ("); Put(&line, WaitReasonName(waitReason));
        Put(&line, "): inside a system call that does not let anybody look");
        EndLine(&line);
        g_question = NULL;                       /* the next question goes to a new helper */
        return;
    }
    for (index = 0; index < STACKS_REMEMBERED; index++) if (knownStacks[index] == g_question->stack) return;
    for (index = STACKS_REMEMBERED - 1; index != 0; index--) knownStacks[index] = knownStacks[index - 1];
    knownStacks[0] = g_question->stack;
}

/*===========================================================================
  Section 4 -- processes, processor time and long waits, ten times a second.
===========================================================================*/
typedef struct {
    DWORD     processId;                         /* 0: a free entry */
    ULONGLONG createTime, processorTime, processorTimeAtReport;
    DWORD     seen;                              /* the snapshot that last had it */
    BOOL      watched;                           /* its waits are reported        */
    WCHAR     name[32];
} PROCESS_ENTRY;

typedef struct {
    DWORD threadId;                              /* 0: a free entry */
    DWORD processId, contextSwitches, waitingSince, seen;
    DWORD contextSwitchesWhenAsked;              /* 0: not asked yet            */
    DWORD knownStacks[STACKS_REMEMBERED];
} THREAD_ENTRY;

static DWORD volatile g_startButtonSeenAt;       /* by the thread that watches the screen; 0: not yet */
static PROCESS_ENTRY g_processes[MAXIMUM_PROCESSES];
static THREAD_ENTRY  g_threads[MAXIMUM_THREADS];
static DWORD         g_snapshot, g_explorerStartedAt;

/* The processes of the logon, and the service controller it depends on. */
static BOOL IsWatched(const WCHAR *name, DWORD characters)
{
    return SameNameIgnoringCase(name, characters, "winlogon.exe") || SameNameIgnoringCase(name, characters, "userinit.exe") ||
           SameNameIgnoringCase(name, characters, "explorer.exe") || SameNameIgnoringCase(name, characters, "services.exe");
}

static WITH_A_LINE VOID ReportProcess(const PROCESS_ENTRY *process, DWORD when, DWORD parentId, BOOL started)
{
    LINE line;
    BeginTimedLine(&line, when, started ? "process + " : "process - ");
    PutName(&line, process->name, 32); Put(&line, " (pid "); PutUnsigned(&line, process->processId);
    if (started) { Put(&line, ", started by "); PutUnsigned(&line, parentId); }
    else { Put(&line, ", used "); PutSeconds(&line, Milliseconds(process->processorTime)); Put(&line, " s of processor time"); }
    Put(&line, ")");
    EndLine(&line);
}

/* A thread in one and the same wait -- its context switch count stands still --
   for LONG_WAIT_MS is asked where it is; again only once it has run since for
   more than the asking itself. */
static WITH_A_LINE VOID LookAtThreads(const PROCESS_ENTRY *process, const BYTE *entry, DWORD now)
{
    DWORD count = Dword(entry, SPI_THREAD_COUNT), index, slot;
    for (index = 0; index < count; index++) {
        const BYTE *thread = entry + SPI_THREADS + index * STI_BYTES;
        DWORD threadId = Dword(thread, STI_THREAD_ID), switches = Dword(thread, STI_CONTEXT_SWITCHES);
        THREAD_ENTRY *known = NULL, *freeEntry = NULL;
        for (slot = 0; slot < MAXIMUM_THREADS; slot++) {
            if (g_threads[slot].threadId == threadId && g_threads[slot].processId == process->processId) {
                known = &g_threads[slot];
                break;
            }
            if (g_threads[slot].threadId == 0 && freeEntry == NULL) freeEntry = &g_threads[slot];
        }
        if (known == NULL) {
            if (freeEntry == NULL) continue;
            known = freeEntry;
            Zero(known, sizeof(*known));
            known->threadId = threadId;
            known->processId = process->processId;
            known->contextSwitches = switches;
            known->waitingSince = now;
        }
        known->seen = g_snapshot;
        if (known->contextSwitches != switches || Dword(thread, STI_STATE) != THREAD_STATE_WAITING) {
            known->contextSwitches = switches;
            known->waitingSince = now;
        } else if (now - known->waitingSince >= LONG_WAIT_MS) {
            DWORD reason = Dword(thread, STI_WAIT_REASON);
            BOOL ranSinceAsked = switches - known->contextSwitchesWhenAsked > OWN_CONTEXT_SWITCHES;
            if (reason == WAIT_REASON_QUEUE || reason == WAIT_REASON_LPC_RECEIVE) continue;
            if (known->contextSwitchesWhenAsked != 0 && !ranSinceAsked) continue;
            known->contextSwitchesWhenAsked = switches;
            ReportStack(process->name, process->processId, threadId, reason, now - known->waitingSince,
                        known->knownStacks);
        }
    }
}

static WITH_A_LINE VOID TakeSnapshot(BYTE *list, BOOL reportProcessorUse, DWORD sinceLastReportMs)
{
    DWORD now = Now(), index;
    ULONG returned;
    const BYTE *entry;
    LINE cpuLine;
    BOOL anyCpu = FALSE;

    if (NtQuerySystemInformation(SYSTEM_PROCESS_INFORMATION, list, PROCESS_LIST_BYTES, &returned) < 0) return;
    g_snapshot++;
    if (reportProcessorUse) BeginTimedLine(&cpuLine, now, "cpu     ");
    for (entry = list;; entry += Dword(entry, SPI_NEXT_ENTRY_OFFSET)) {
        DWORD processId = Dword(entry, SPI_PROCESS_ID);
        const WCHAR *name = (const WCHAR *)(ULONG_PTR)Dword(entry, SPI_IMAGE_NAME_BUFFER);
        DWORD characters = *(const USHORT *)(entry + SPI_IMAGE_NAME_LENGTH) / sizeof(WCHAR);
        ULONGLONG processorTime = Quad(entry, SPI_USER_TIME) + Quad(entry, SPI_KERNEL_TIME);
        PROCESS_ENTRY *known = NULL, *freeEntry = NULL;

        if (processId != 0 && name != NULL) {
            for (index = 0; index < MAXIMUM_PROCESSES; index++) {
                if (g_processes[index].processId == processId && g_processes[index].createTime == Quad(entry, SPI_CREATE_TIME)) {
                    known = &g_processes[index];
                    break;
                }
                if (g_processes[index].processId == 0 && freeEntry == NULL) freeEntry = &g_processes[index];
            }
            if (known == NULL && freeEntry != NULL) {
                ULONGLONG created = Quad(entry, SPI_CREATE_TIME);
                known = freeEntry;
                Zero(known, sizeof(*known));
                known->processId = processId;
                known->createTime = created;
                for (index = 0; index < characters && index < 31; index++) known->name[index] = name[index];
                known->watched = IsWatched(name, characters);
                /* What a process used before the recording began is not part of
                   the first report. */
                if (g_snapshot == 1) known->processorTimeAtReport = processorTime;
                ReportProcess(known, created > g_bootTime ? Milliseconds(created - g_bootTime) : 0,
                              Dword(entry, SPI_PARENT_PROCESS_ID), TRUE);
                if (g_explorerStartedAt == 0 && SameNameIgnoringCase(name, characters, "explorer.exe")) g_explorerStartedAt = now;
            }
            if (known != NULL) {
                known->seen = g_snapshot;
                known->processorTime = processorTime;
                if (reportProcessorUse && sinceLastReportMs != 0) {
                    DWORD percent = Milliseconds(processorTime - known->processorTimeAtReport) * 100 / sinceLastReportMs;
                    if (percent >= CPU_REPORT_MINIMUM_PERCENT) {
                        if (anyCpu) Put(&cpuLine, ", ");
                        PutName(&cpuLine, known->name, 32); Put(&cpuLine, " "); PutUnsigned(&cpuLine, percent); Put(&cpuLine, "%");
                        anyCpu = TRUE;
                    }
                    known->processorTimeAtReport = processorTime;
                }
                if (known->watched) LookAtThreads(known, entry, now);
            }
        }
        if (Dword(entry, SPI_NEXT_ENTRY_OFFSET) == 0) break;
    }
    if (anyCpu) EndLine(&cpuLine);
    for (index = 0; index < MAXIMUM_PROCESSES; index++) {
        if (g_processes[index].processId != 0 && g_processes[index].seen != g_snapshot) {
            ReportProcess(&g_processes[index], now, 0, FALSE);
            g_processes[index].processId = 0;
        }
    }
    for (index = 0; index < MAXIMUM_THREADS; index++)
        if (g_threads[index].threadId != 0 && g_threads[index].seen != g_snapshot) g_threads[index].threadId = 0;
}

/*===========================================================================
  Section 5 -- the services' states, on a thread of its own.
===========================================================================*/
typedef struct { WCHAR name[40]; DWORD state; } SERVICE_ENTRY;
static SERVICE_ENTRY g_services[MAXIMUM_SERVICES];
static HANDLE        g_stopEvent;
static DWORD volatile g_automaticServicesStartedAt;     /* 0: not yet */

static const char *ServiceStateName(DWORD state)
{
    static const char *const names[] = { "?", "stopped", "starting", "stopping", "running", "continuing", "pausing", "paused" };
    return state < sizeof(names) / sizeof(names[0]) ? names[state] : "?";
}

static BOOL SameText(const WCHAR *first, const WCHAR *second, DWORD limit)
{
    DWORD index;
    for (index = 0; index < limit; index++) {
        if (first[index] != second[index]) return FALSE;
        if (first[index] == 0) return TRUE;
    }
    return TRUE;
}

/* The service controller keeps its database locked from the first automatic
   service to the last, on Windows 2000 and on Windows XP. Until then every
   program that starts a service waits. */
static WITH_A_LINE VOID LookAtDatabaseLock(HANDLE manager)
{
    BYTE buffer[512];                           /* the status and, behind it, the owner's name */
    SERVICE_LOCK_STATUS_ *status = (SERVICE_LOCK_STATUS_ *)buffer;
    DWORD needed;
    LINE line;
    if (g_automaticServicesStartedAt != 0 || !QueryServiceLockStatusW(manager, status, sizeof(buffer), &needed) ||
        status->isLocked) return;
    g_automaticServicesStartedAt = Now();
    BeginTimedLine(&line, g_automaticServicesStartedAt, "service controller: every automatic service has been started");
    EndLine(&line);
}

static DWORD WINAPI WatchServices(PVOID parameter)
{
    ENUM_SERVICE_STATUS_ *list = (ENUM_SERVICE_STATUS_ *)VirtualAlloc(NULL, SERVICE_LIST_BYTES, MEM_COMMIT_RESERVE_,
                                                                      PAGE_READWRITE_);
    HANDLE manager = NULL;
    BOOL firstList = TRUE;
    (void)parameter;
    while (list != NULL && WaitForSingleObject(g_stopEvent, SNAPSHOT_INTERVAL_MS) != WAIT_OBJECT_0_) {
        DWORD resume = 0, needed, returned, index, slot, askedAt = Now(), answeredAt;
        BOOL more;
        if (manager == NULL) manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_AND_LOCK_STATUS);
        if (manager == NULL) continue;
        do {
            returned = 0;
            more = !EnumServicesStatusW(manager, SERVICE_WIN32_, SERVICE_STATE_ALL_, list, SERVICE_LIST_BYTES, &needed,
                                        &returned, &resume) && GetLastError() == 234 /* ERROR_MORE_DATA */;
            for (index = 0; index < returned; index++) {
                SERVICE_ENTRY *known = NULL;
                LINE line;
                for (slot = 0; slot < MAXIMUM_SERVICES && known == NULL; slot++) {
                    if (g_services[slot].name[0] == 0) {
                        DWORD position;
                        for (position = 0; position < 39 && list[index].serviceName[position] != 0; position++)
                            g_services[slot].name[position] = list[index].serviceName[position];
                        g_services[slot].state = SERVICE_STATE_STOPPED;
                        known = &g_services[slot];
                    } else if (SameText(g_services[slot].name, list[index].serviceName, 39)) {
                        known = &g_services[slot];
                    }
                }
                if (known == NULL || known->state == list[index].status.currentState) continue;
                known->state = list[index].status.currentState;
                BeginTimedLine(&line, Now(), "service "); PutName(&line, known->name, 40); Put(&line, ": ");
                Put(&line, ServiceStateName(known->state));
                if (firstList) Put(&line, " (when the recording began)");
                EndLine(&line);
            }
        } while (more && returned != 0);
        firstList = FALSE;
        answeredAt = Now();
        if (answeredAt - askedAt >= SLOW_ANSWER_MS) {
            LINE line;
            BeginTimedLine(&line, answeredAt, "service controller: answered after "); PutSeconds(&line, answeredAt - askedAt);
            Put(&line, " s"); EndLine(&line);
        }
        LookAtDatabaseLock(manager);
    }
    return 0;
}

/*===========================================================================
  Section 6 -- what the user sees, on a thread of its own.
===========================================================================*/
/* Explorer's windows, by their class names (the same in every language). */
static const struct { LPCWSTR className, childClassName; const char *description; } kShellWindows[] = {
    { L"Progman",       NULL,      "Explorer's desktop is visible" },
    { L"Shell_TrayWnd", NULL,      "the taskbar is visible" },
    { L"Shell_TrayWnd", L"Button", "the Start button is visible" }
};
#define SHELL_WINDOW_KINDS   (sizeof(kShellWindows) / sizeof(kShellWindows[0]))
#define START_BUTTON         (SHELL_WINDOW_KINDS - 1)

static BOOL ShellWindowIsVisible(DWORD kind)
{
    HANDLE window = FindWindowExW(NULL, NULL, kShellWindows[kind].className, NULL);
    if (window != NULL && kShellWindows[kind].childClassName != NULL)
        window = FindWindowExW(window, NULL, kShellWindows[kind].childClassName, NULL);
    return window != NULL && IsWindowVisible(window);
}

/* The notification area ("next to the clock") is a toolbar with a button for
   every icon. A button's data is Explorer's own record of the icon, which
   begins with the window that owns the icon and the number the owner gave it. */
typedef struct { INT bitmap, command; BYTE state, style, reserved[2]; DWORD data; INT text; } TOOLBAR_BUTTON;
typedef struct { HANDLE owner; DWORD number; } NOTIFICATION_ICON;

static HANDLE NotificationToolbar(void)
{
    HANDLE window = FindWindowExW(NULL, NULL, L"Shell_TrayWnd", NULL), pager;
    if (window != NULL) window = FindWindowExW(window, NULL, L"TrayNotifyWnd", NULL);
    if (window == NULL) return NULL;
    pager = FindWindowExW(window, NULL, L"SysPager", NULL);            /* only Windows XP has it */
    return FindWindowExW(pager != NULL ? pager : window, NULL, L"ToolbarWindow32", NULL);
}

static WITH_A_LINE VOID ReportNotificationIcon(const NOTIFICATION_ICON *icon)
{
    WCHAR className[64];
    LINE line;
    Zero(className, sizeof(className));
    GetClassNameW(icon->owner, className, sizeof(className) / sizeof(className[0]) - 1);
    BeginTimedLine(&line, Now(), "screen  the notification area has icon "); PutUnsigned(&line, icon->number);
    Put(&line, " of a window \""); PutName(&line, className, 64); Put(&line, "\"");
    EndLine(&line);
}

/* Reports the icons that have come since the last look. */
static VOID LookAtNotificationArea(void)
{
    static NOTIFICATION_ICON known[MAXIMUM_NOTIFICATION_ICONS];        /* of the only thread that looks */
    static DWORD knownCount, lastButtonCount;
    HANDLE toolbar = NotificationToolbar(), explorer;
    ULONG_PTR buttonCount, answer;
    DWORD explorerId = 0, index, position;
    BOOL answered = TRUE;
    PVOID page;
    if (toolbar == NULL || !SendMessageTimeoutW(toolbar, TB_BUTTONCOUNT_, 0, 0, SMTO_ABORTIFHUNG_, TOOLBAR_ANSWER_MS,
                                                &buttonCount) || buttonCount == lastButtonCount) return;
    GetWindowThreadProcessId(toolbar, &explorerId);
    explorer = OpenProcess(PROCESS_VM_OPERATION_ | PROCESS_VM_READ_ | PROCESS_QUERY_INFORMATION_, FALSE, explorerId);
    if (explorer == NULL) return;
    page = VirtualAllocEx(explorer, NULL, sizeof(TOOLBAR_BUTTON), MEM_COMMIT_RESERVE_, PAGE_READWRITE_);
    for (index = 0; page != NULL && index < buttonCount; index++) {
        TOOLBAR_BUTTON button;
        NOTIFICATION_ICON icon;
        answered = SendMessageTimeoutW(toolbar, TB_GETBUTTON_, index, (LONG_PTR)page, SMTO_ABORTIFHUNG_, TOOLBAR_ANSWER_MS,
                                       &answer) != 0;
        if (!answered) break;                            /* Explorer is busy: again in the next look */
        if (!answer || !ReadRemote(explorer, (DWORD)(ULONG_PTR)page, &button, sizeof(button)) ||
            !ReadRemote(explorer, button.data, &icon, sizeof(icon))) continue;
        for (position = 0; position < knownCount; position++)
            if (known[position].owner == icon.owner && known[position].number == icon.number) break;
        if (position < knownCount || knownCount == MAXIMUM_NOTIFICATION_ICONS) continue;
        known[knownCount++] = icon;
        ReportNotificationIcon(&icon);
    }
    /* An answer that has not come may still come: then the page stays Explorer's. */
    if (page != NULL && answered) VirtualFreeEx(explorer, page, 0, MEM_RELEASE_);
    CloseHandle(explorer);
    if (answered) lastButtonCount = (DWORD)buttonCount;
}

/* A service's process lives in a window station of its own; this one goes to
   the interactive one, and this thread to the user's desktop. winlogon creates
   both early, but a retry costs nothing. */
static DWORD WINAPI WatchScreen(PVOID parameter)
{
    static WCHAR shownDesktop[40];                             /* what has been reported ... */
    static BOOL  visible[SHELL_WINDOW_KINDS];                  /* ... of the only such thread */
    WCHAR desktopName[40];
    BOOL onUsersDesktop = FALSE;
    HANDLE desktop;
    DWORD index, needed;
    (void)parameter;
    while (WaitForSingleObject(g_stopEvent, SNAPSHOT_INTERVAL_MS) != WAIT_OBJECT_0_) {
        LINE line;
        if (!onUsersDesktop) {
            HANDLE windowStation = OpenWindowStationW(L"WinSta0", FALSE, WINSTA_ALL_ACCESS_);
            if (windowStation == NULL || !SetProcessWindowStation(windowStation)) continue;
            desktop = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_READOBJECTS_ | DESKTOP_ENUMERATE_);
            onUsersDesktop = desktop != NULL && SetThreadDesktop(desktop);
            if (!onUsersDesktop) continue;
        }
        desktop = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS_);
        if (desktop != NULL) {
            Zero(desktopName, sizeof(desktopName));
            if (GetUserObjectInformationW(desktop, UOI_NAME_, desktopName, sizeof(desktopName) - sizeof(WCHAR), &needed) &&
                !SameText(desktopName, shownDesktop, 40)) {
                for (index = 0; index < 40; index++) shownDesktop[index] = desktopName[index];
                BeginTimedLine(&line, Now(), "screen  the desktop \""); PutName(&line, desktopName, 40); Put(&line, "\" is shown");
                EndLine(&line);
            }
            CloseDesktop(desktop);
        }
        for (index = 0; index < SHELL_WINDOW_KINDS; index++) {
            if (visible[index] || !ShellWindowIsVisible(index)) continue;
            visible[index] = TRUE;
            BeginTimedLine(&line, Now(), "screen  "); Put(&line, kShellWindows[index].description); EndLine(&line);
            if (index == START_BUTTON) g_startButtonSeenAt = Now();
        }
        LookAtNotificationArea();
    }
    return 0;
}

/*===========================================================================
  Section 7 -- the network, on a thread of its own.
===========================================================================*/
typedef struct { BYTE address[4]; DWORD interfaceIndex, mask, broadcast, reassemblyLimit; WORD unused, kind; } ADDRESS_ROW;
typedef struct { DWORD count; ADDRESS_ROW rows[MAXIMUM_ADDRESSES]; } ADDRESS_TABLE;
typedef DWORD (WINAPI *GET_ADDRESS_TABLE)(PVOID table, PDWORD bytes, BOOL sorted);

static WITH_A_LINE VOID ReportAddress(const ADDRESS_ROW *row)
{
    LINE line;
    BeginTimedLine(&line, Now(), "network interface "); PutHexadecimal(&line, row->interfaceIndex);
    if (*(const DWORD *)row->address == 0)
        Put(&line, ": has lost its address");
    else if (row->address[0] == 169 && row->address[1] == 254)
        Put(&line, ": has an address that Windows gave it itself: no DHCP server answered");
    else
        Put(&line, ": has an address");
    EndLine(&line);
}

static DWORD WINAPI WatchNetwork(PVOID parameter)
{
    static ADDRESS_TABLE table;                                 /* of the only such thread */
    static ADDRESS_ROW   known[MAXIMUM_ADDRESSES];
    HMODULE library = LoadLibraryW(L"iphlpapi.dll");
    GET_ADDRESS_TABLE getAddressTable = library != NULL ? (GET_ADDRESS_TABLE)GetProcAddress(library, "GetIpAddrTable") : NULL;
    DWORD knownCount = 0, bytes, index, position;
    (void)parameter;
    while (getAddressTable != NULL && WaitForSingleObject(g_stopEvent, SNAPSHOT_INTERVAL_MS) != WAIT_OBJECT_0_) {
        bytes = sizeof(table);
        if (getAddressTable(&table, &bytes, FALSE) != 0) continue;
        for (index = 0; index < table.count && index < MAXIMUM_ADDRESSES; index++) {
            const ADDRESS_ROW *row = &table.rows[index];
            if (row->address[0] == 127) continue;
            for (position = 0; position < knownCount && known[position].interfaceIndex != row->interfaceIndex; position++) ;
            if (position == knownCount) {
                if (knownCount == MAXIMUM_ADDRESSES) continue;
                known[knownCount++].interfaceIndex = row->interfaceIndex;           /* without an address so far */
            }
            if (*(const DWORD *)known[position].address == *(const DWORD *)row->address) continue;
            known[position] = *row;
            ReportAddress(row);
        }
    }
    return 0;
}

/* A computer registers its NetBIOS names with the WINS server it has been
   given, and waits for the answer: seconds for every name when none comes. */
static BOOL HasFirstText(HANDLE key, LPCWSTR valueName)
{
    WCHAR text[128];
    DWORD bytes = sizeof(text), type;
    text[0] = 0;
    return RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)text, &bytes) == 0 && bytes > sizeof(WCHAR) && text[0] != 0;
}

static WITH_A_LINE VOID DescribeNameServers(void)
{
    HANDLE interfaces, key;
    DWORD index, characters;
    WCHAR name[128];
    LINE line;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces", 0, KEY_READ_,
                      &interfaces) != 0) return;
    for (index = 0; characters = sizeof(name) / sizeof(name[0]),
                    RegEnumKeyExW(interfaces, index, name, &characters, NULL, NULL, NULL, NULL) == 0; index++) {
        if (RegOpenKeyExW(interfaces, name, 0, KEY_READ_, &key) != 0) continue;
        if (HasFirstText(key, L"NameServerList") || HasFirstText(key, L"DhcpNameServerList")) {
            BeginTimedLine(&line, Now(), "network: a network card registers its NetBIOS names with a WINS server");
            EndLine(&line);
        }
        RegCloseKey(key);
    }
    RegCloseKey(interfaces);
}

/*===========================================================================
  Section 8 -- the service.
===========================================================================*/
static HANDLE          g_statusHandle;
static SERVICE_STATUS_ g_status;

static VOID TellServiceController(DWORD state)
{
    g_status.serviceType = SERVICE_WIN32_OWN_PROCESS_;
    g_status.currentState = state;
    g_status.controlsAccepted = state == SERVICE_STATE_RUNNING ? SERVICE_ACCEPT_STOP_SHUTDOWN : 0;
    SetServiceStatus(g_statusHandle, &g_status);
}

static VOID WINAPI ServiceHandler(DWORD control)
{
    if (control == SERVICE_CONTROL_STOP_ || control == SERVICE_CONTROL_SHUTDOWN_) SetEvent(g_stopEvent);
    else SetServiceStatus(g_statusHandle, &g_status);
}

/* Reading other processes' memory takes the debug privilege, which the local
   system account holds but does not have switched on. */
static VOID EnableDebugPrivilege(void)
{
    HANDLE token;
    TOKEN_PRIVILEGE_ privilege = { 1, { 0, 0 }, SE_PRIVILEGE_ENABLED_ };
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_AND_QUERY, &token)) return;
    if (LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &privilege.luid))
        AdjustTokenPrivileges(token, FALSE, &privilege, 0, NULL, NULL);
    CloseHandle(token);
}

/* The machine, in one line: processors, speed, memory. */
static WITH_A_LINE VOID DescribeMachine(void)
{
    BYTE systemInformation[36], memoryStatus[32];
    DWORD speed = 0, bytes = sizeof(speed), type;
    HANDLE key;
    LINE line;
    GetSystemInfo(systemInformation);
    *(DWORD *)memoryStatus = sizeof(memoryStatus);
    GlobalMemoryStatus(memoryStatus);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0, KEY_READ_, &key) == 0) {
        RegQueryValueExW(key, L"~MHz", NULL, &type, (BYTE *)&speed, &bytes);
        RegCloseKey(key);
    }
    line.length = 0;
    Put(&line, "Logon recorder. Processors: "); PutUnsigned(&line, Dword(systemInformation, 0x14));
    Put(&line, ", "); PutUnsigned(&line, speed); Put(&line, " MHz; memory: ");
    PutUnsigned(&line, Dword(memoryStatus, 0x08) >> 20); Put(&line, " MB. Times are seconds since the system started.");
    EndLine(&line);
}

/* How long the driver of every IDE channel looked for its drives before the
   first program started: Windows 2000's atapi.sys writes it down (Windows
   XP's does not). A drive that is not there is what it waits for. */
#define MOST_DISK_PORTS 16
static WITH_A_LINE VOID DescribeDriveSearches(void)
{
    static const WCHAR ports[] = L"HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port ";
    WCHAR path[sizeof(ports) / sizeof(ports[0]) + 2];
    DWORD port, position, milliseconds, bytes, type;
    HANDLE key;
    LINE line;
    for (port = 0; port < MOST_DISK_PORTS; port++) {
        for (position = 0; ports[position] != 0; position++) path[position] = ports[position];
        if (port >= 10) path[position++] = L'1';
        path[position++] = (WCHAR)(L'0' + port % 10);
        path[position] = 0;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, path, 0, KEY_READ_, &key) != 0) continue;
        bytes = sizeof(milliseconds);
        if (RegQueryValueExW(key, L"FirstBusScanTimeInMs", NULL, &type, (BYTE *)&milliseconds, &bytes) == 0) {
            line.length = 0;
            Put(&line, "IDE channel (Scsi Port "); PutUnsigned(&line, port); Put(&line, "): its drives were looked for in ");
            PutUnsigned(&line, milliseconds); Put(&line, " ms.");
            EndLine(&line);
        }
        RegCloseKey(key);
    }
}

static WITH_A_LINE VOID Record(void)
{
    BYTE *list = (BYTE *)VirtualAlloc(NULL, PROCESS_LIST_BYTES, MEM_COMMIT_RESERVE_, PAGE_READWRITE_);
    DWORD beganAt = Now(), lastCpuReport = beganAt, lastWrite = beganAt, now, settledAt, threadId;
    LINE line;

    if (list == NULL || g_report == NULL) return;
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST_);     /* a busy machine is what is being recorded */
    EnableDebugPrivilege();
    DescribeMachine();
    DescribeDriveSearches();
    BeginTimedLine(&line, Now(), "the recording begins"); EndLine(&line);
    CloseHandle(CreateThread(NULL, 0, WatchServices, NULL, 0, &threadId));
    CloseHandle(CreateThread(NULL, 0, WatchScreen, NULL, 0, &threadId));
    CloseHandle(CreateThread(NULL, 0, WatchNetwork, NULL, 0, &threadId));
    for (;;) {
        now = Now();
        if (now - lastCpuReport >= CPU_REPORT_INTERVAL_MS) {
            TakeSnapshot(list, TRUE, now - lastCpuReport);
            lastCpuReport = now;
        } else {
            TakeSnapshot(list, FALSE, 0);
        }
        if (now - lastWrite >= 3000) { WriteReportOut(); lastWrite = now; }
        if (now - beganAt > RECORDING_LIMIT_SECONDS * 1000 ||
            (g_explorerStartedAt != 0 && now - g_explorerStartedAt > EXPLORER_LIMIT_SECONDS * 1000)) break;
        if (g_startButtonSeenAt != 0 && g_automaticServicesStartedAt != 0) {
            settledAt = g_startButtonSeenAt > g_automaticServicesStartedAt ? g_startButtonSeenAt : g_automaticServicesStartedAt;
            if (now > settledAt && now - settledAt > START_SETTLED_MS) break;
        }
        if (WaitForSingleObject(g_stopEvent, SNAPSHOT_INTERVAL_MS) == WAIT_OBJECT_0_) break;
    }
    DescribeNameServers();
    BeginTimedLine(&line, Now(), "the recording ends"); EndLine(&line);
    WriteReportOut();
}

static VOID WINAPI ServiceMain(DWORD argumentCount, LPWSTR *arguments)
{
    WCHAR reportPath[MAX_PATH];
    (void)argumentCount;
    (void)arguments;
    g_stopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_statusHandle = RegisterServiceCtrlHandlerW(kServiceName, ServiceHandler);
    if (g_statusHandle == NULL) return;
    TellServiceController(SERVICE_STATE_RUNNING);
    g_report = (char *)VirtualAlloc(NULL, REPORT_BYTES, MEM_COMMIT_RESERVE_, PAGE_READWRITE_);
    reportPath[0] = 0;
    GetWindowsDirectoryW(reportPath, MAX_PATH);
    Append(reportPath, MAX_PATH, kReportFile);
    g_reportHandle = CreateFileW(reportPath, GENERIC_WRITE_, FILE_SHARE_READ_, NULL, CREATE_ALWAYS_, 0, NULL);
    Record();
    CloseHandle(g_reportHandle);
    SetEvent(g_stopEvent);
    TellServiceController(SERVICE_STATE_STOPPED);
}

/*===========================================================================
  Section 9 -- started by a user: install, or remove and show the report.
===========================================================================*/
static VOID Tell(LPCWSTR text, UINT type) { MessageBoxW(NULL, text, kCaption, type); }

/* Puts the recorder's own copy into the Windows folder, or takes it out again.

   CopyFileW gives a copy the attributes of the original, and every file on a
   CD is read-only; Windows neither deletes such a file nor writes over it. So
   the copy is made an ordinary file as soon as it is there -- and also before
   it is replaced or removed, for one that an earlier recorder has left. */
static BOOL CopyIntoWindowsFolder(LPCWSTR ownPath, LPCWSTR installedPath)
{
    SetFileAttributesW(installedPath, FILE_ATTRIBUTE_NORMAL_);
    if (!CopyFileW(ownPath, installedPath, FALSE)) return FALSE;
    SetFileAttributesW(installedPath, FILE_ATTRIBUTE_NORMAL_);
    return TRUE;
}

static VOID RemoveFromWindowsFolder(LPCWSTR installedPath)
{
    DWORD attempt;
    SetFileAttributesW(installedPath, FILE_ATTRIBUTE_NORMAL_);
    /* The service that ran from the copy may need a moment to end. */
    for (attempt = 0; attempt < 25 && !DeleteFileW(installedPath); attempt++) {
        if (GetLastError() == ERROR_FILE_NOT_FOUND_) return;
        Sleep(200);
    }
}

static VOID Install(HANDLE manager, LPCWSTR ownPath, LPCWSTR installedPath, LPCWSTR reportPath)
{
    WCHAR commandLine[MAX_PATH + 16];
    HANDLE service;
    /* The service runs from the Windows folder: the user's copy may be on a CD
       or in a folder of the host that is not there yet when Windows starts. */
    if (!CopyIntoWindowsFolder(ownPath, installedPath)) {
        Tell(L"The recorder could not be copied into the Windows folder.\nPlease start it as an administrator.", MESSAGE_ERROR);
        return;
    }
    DeleteFileW(reportPath);
    commandLine[0] = 0;
    Append(commandLine, MAX_PATH + 16, L"\"");
    Append(commandLine, MAX_PATH + 16, installedPath);
    Append(commandLine, MAX_PATH + 16, L"\" /service");
    service = CreateServiceW(manager, kServiceName, kServiceDisplay, SERVICE_ALL_ACCESS_, SERVICE_WIN32_OWN_PROCESS_,
                             SERVICE_AUTO_START_, SERVICE_ERROR_IGNORE_, commandLine, L"Event log", NULL, NULL, NULL, NULL);
    if (service == NULL) {
        RemoveFromWindowsFolder(installedPath);
        Tell(L"The recorder could not be installed.\nPlease start it as an administrator.", MESSAGE_ERROR);
        return;
    }
    CloseServiceHandle(service);
    Tell(L"The recorder is ready.\n\n1. Restart Windows and let it log on by itself.\n"
         L"2. Wait until the desktop has been there for two minutes.\n3. Start LOGONREC again: it shows the report "
         L"and removes itself.", MESSAGE_INFORMATION);
}

/* The desktop of the user, from the shell's own folder list. */
static BOOL DesktopFolder(LPWSTR folder, DWORD characters)
{
    HANDLE key;
    DWORD bytes = characters * sizeof(WCHAR), type;
    LONG result;
    folder[0] = 0;
    if (RegOpenKeyExW(HKEY_CURRENT_USER_, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders", 0,
                      KEY_READ_, &key) != 0)
        return FALSE;
    result = RegQueryValueExW(key, L"Desktop", NULL, &type, (BYTE *)folder, &bytes);
    RegCloseKey(key);
    return result == 0 && folder[0] != 0;
}

static VOID RemoveAndShow(HANDLE service, LPWSTR ownPath, LPCWSTR installedPath, LPCWSTR reportPath)
{
    SERVICE_STATUS_ status;
    WCHAR target[MAX_PATH], command[MAX_PATH + 32], text[MAX_PATH + 160];
    BYTE startupInformation[68], processInformation[16];
    DWORD length, attempt;

    ControlService(service, SERVICE_CONTROL_STOP_, &status);
    for (attempt = 0; attempt < 50 && QueryServiceStatus(service, &status) && status.currentState != SERVICE_STATE_STOPPED; attempt++)
        Sleep(200);
    DeleteService(service);
    /* The report goes next to the program the user started, else to the desktop. */
    for (length = TextLength(ownPath); length != 0 && ownPath[length] != '\\'; length--) { }
    ownPath[length] = 0;
    target[0] = 0;
    Append(target, MAX_PATH, ownPath);
    Append(target, MAX_PATH, kReportFile);
    if (!CopyFileW(reportPath, target, FALSE)) {
        if (!DesktopFolder(target, MAX_PATH)) target[0] = 0;
        Append(target, MAX_PATH, kReportFile);
        if (!CopyFileW(reportPath, target, FALSE)) {
            Tell(L"There is no report yet. Windows has to be restarted once while the recorder is installed.\n"
                 L"The recorder has been removed; start it again to install it.", MESSAGE_ERROR);
            RemoveFromWindowsFolder(installedPath);
            return;
        }
    }
    DeleteFileW(reportPath);
    RemoveFromWindowsFolder(installedPath);
    text[0] = 0;
    Append(text, MAX_PATH + 160, L"The recorder has been removed. The report is here:\n\n");
    Append(text, MAX_PATH + 160, target);
    Append(text, MAX_PATH + 160, L"\n\nPlease send this file.");
    Tell(text, MESSAGE_INFORMATION);
    command[0] = 0;
    Append(command, MAX_PATH + 32, L"notepad.exe \"");
    Append(command, MAX_PATH + 32, target);
    Append(command, MAX_PATH + 32, L"\"");
    Zero(startupInformation, sizeof(startupInformation));
    *(DWORD *)startupInformation = sizeof(startupInformation);
    if (CreateProcessW(NULL, command, NULL, NULL, FALSE, 0, NULL, NULL, startupInformation, processInformation)) {
        CloseHandle((HANDLE)(ULONG_PTR)Dword(processInformation, 0));
        CloseHandle((HANDLE)(ULONG_PTR)Dword(processInformation, 4));
    }
}

/* TRUE when the command line ends with /service: the service controller
   started this process. */
static BOOL StartedAsService(void)
{
    static const WCHAR serviceArgument[] = L"/service";
    LPCWSTR commandLine = GetCommandLineW();
    DWORD length = TextLength(commandLine), argumentLength = TextLength(serviceArgument);
    return length >= argumentLength && SameText(commandLine + length - argumentLength, serviceArgument, argumentLength);
}

void __stdcall start(void)
{
    WCHAR ownPath[MAX_PATH], installedPath[MAX_PATH], reportPath[MAX_PATH];
    HANDLE manager, service;

    if (StartedAsService()) {
        static const SERVICE_TABLE_ENTRY_ services[] = { { kServiceName, ServiceMain }, { NULL, NULL } };
        StartServiceCtrlDispatcherW(services);
        ExitProcess(0);
    }
    GetModuleFileNameW(NULL, ownPath, MAX_PATH);
    installedPath[0] = 0;
    GetWindowsDirectoryW(installedPath, MAX_PATH);
    reportPath[0] = 0;
    Append(reportPath, MAX_PATH, installedPath);
    Append(installedPath, MAX_PATH, kProgramFile);
    Append(reportPath, MAX_PATH, kReportFile);

    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    if (manager == NULL) {
        Tell(L"Please start the recorder as an administrator.", MESSAGE_ERROR);
        ExitProcess(1);
    }
    service = OpenServiceW(manager, kServiceName, SERVICE_ALL_ACCESS_);
    if (service == NULL) {
        Install(manager, ownPath, installedPath, reportPath);
    } else {
        RemoveAndShow(service, ownPath, installedPath, reportPath);
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    ExitProcess(0);
}
