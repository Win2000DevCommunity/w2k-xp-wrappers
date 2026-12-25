/*============================================================================
 * exkernel_console.c -- AttachConsole, Windows XP's: a process joins the
 * console of another process (ATTACH_PARENT_PROCESS: the one that created it).
 *
 * include/exconsole.h describes Windows XP's AttachConsole (kernel32 and the
 * console server), why Windows 2000's console server could not attach a
 * running process, and how ExWrapper does it: ExConsrv.dll extends the
 * console server inside csrss; this file is the client side.
 *
 * THE CLIENT SIDE
 * ---------------
 * Windows XP's AttachConsole is AllocConsole with another request: both fill
 * a CONSOLE_INFO, send their request, wait on the initialisation events the
 * server put in the CONSOLE_INFO, and then set up the process exactly alike
 * (the console handle into the PEB, the three standard handles unless
 * STARTF_USESTDHANDLES, the Ctrl handler list, the input wait handle that
 * WaitForSingleObject uses for console input, the thread's console
 * language). That set-up lives in Windows 2000's kernel32, in state only
 * kernel32 itself can reach -- so ExWrapper's AttachConsole lets Windows
 * 2000's own AllocConsole do it:
 *   1. a process that already has a console: ERROR_ACCESS_DENIED, as XP
 *      answers before it asks the server;
 *   2. the calling thread names its target to the console server (request
 *      0x252, EXCONSOLE_ATTACH_NAME_TARGET);
 *   3. Windows 2000's AllocConsole: the console server, seeing the thread's
 *      target, attaches the process to that console as XP's SrvAttachConsole
 *      does, and answers AllocConsole's request with the attached console --
 *      or with XP's status for every refusal (no such process, no access to
 *      it, no console there), which AllocConsole turns into the last error as
 *      XP's AttachConsole does (RtlNtStatusToDosError);
 *   4. the name is taken back whatever happened (EXCONSOLE_ATTACH_CANCEL_
 *      TARGET): when AllocConsole refused before asking the server -- another
 *      thread gave the process a console in between -- it would otherwise
 *      wait for the thread's next AllocConsole;
 *   5. a standard handle Windows XP's answer named that the attached process
 *      does not have gets the console's own (below, STANDARD HANDLES THAT
 *      WORK) -- ExWrapper's addition.
 * Names are kept per thread by the server, so threads attaching or
 * allocating at the same time cannot take each other's: the first to reach
 * kernel32's console lock wins and the others get ERROR_ACCESS_DENIED, as on
 * XP.
 *
 * STANDARD HANDLES THAT WORK -- WHERE EXWRAPPER GOES BEYOND WINDOWS XP
 * --------------------------------------------------------------------
 * Windows XP's SrvAttachConsole copies the target's inheritable console
 * handles into the attaching process slot for slot and names the console's
 * first three slots -- handles 3, 7 and 11 -- its standard input, output and
 * error, whatever those slots hold. They hold the console's input buffer and
 * screen buffer only while the target's own first three slots do. cmd.exe
 * (Windows 2000's 5.0 and Windows XP's 5.1 alike) leaves its slot 1 -- handle
 * 7 -- closed after a command run with "> file 2>&1": its standard output
 * comes back as handle 11 and its standard error as 15, and the next such
 * command gives 7 back. A process attached to that console -- a GUI program
 * started from the command prompt, directly or through a console launcher
 * such as ExSpoof -- is told that its standard output is a handle it does not
 * have. Windows XP leaves it so; a program that reopens stdout on it without
 * checking -- the Adobe CS4 installers do, with
 * _wfdopen(_open_osfhandle(GetStdHandle(STD_OUTPUT_HANDLE))) -- is ended by
 * its C runtime with STATUS_INVALID_PARAMETER (DEFERRED_LOWLEVEL.md B37).
 *
 * So, as a fifth step, each standard handle that Windows 2000's AllocConsole
 * installed from Windows XP's answer, and that is not a console handle of
 * its kind -- an input buffer for standard input, a screen buffer for
 * standard output and error --, is replaced with a new inheritable handle to
 * the console's input buffer ("CONIN$") or active screen buffer ("CONOUT$"),
 * opened the way any console program opens them. The console server gives a
 * new handle the first free slot, so in cmd.exe's case it is the very slot
 * Windows XP named (7). A standard handle Windows XP's answer already serves
 * stays exactly as XP gives it, and a process its creator started with
 * STARTF_USESTDHANDLES keeps its creator's handles: AllocConsole installs
 * none there. A handle counts as dead only when the console server answers
 * ERROR_INVALID_HANDLE for it -- a free slot, or a handle of the other kind;
 * any other refusal (ERROR_ACCESS_DENIED for a write-only screen buffer
 * handle) leaves it as it is.
 *
 * WITHOUT THE CONSOLE SERVER'S EXTENSION
 * --------------------------------------
 * Until csrss has loaded ExConsrv (the first boot after installing), Windows
 * 2000's console server does not know request 0x252 and answers
 * STATUS_ILLEGAL_FUNCTION: AttachConsole fails with ERROR_INVALID_FUNCTION
 * and never reaches AllocConsole, so no console is created in its place.
 *============================================================================*/
#include "excore.h"
#include "exconsole.h"

#define ERROR_ACCESS_DENIED_   5
#define ERROR_INVALID_HANDLE_  6

#define STD_INPUT_HANDLE_      ((DWORD)-10)
#define STD_OUTPUT_HANDLE_     ((DWORD)-11)
#define STD_ERROR_HANDLE_      ((DWORD)-12)
#define STARTF_USESTDHANDLES_  0x00000100UL
#define GENERIC_READ_          0x80000000UL
#define GENERIC_WRITE_         0x40000000UL
#define FILE_SHARE_READ_       0x00000001UL
#define FILE_SHARE_WRITE_      0x00000002UL
#define OPEN_EXISTING_         3UL

/* The console handle Windows XP's SrvAttachConsole names for each standard
   handle: slot n of the console handle table is the handle n * 4 + 3. */
#define ATTACHED_STD_INPUT_VALUE   ((HANDLE)(ULONG_PTR)3)
#define ATTACHED_STD_OUTPUT_VALUE  ((HANDLE)(ULONG_PTR)7)
#define ATTACHED_STD_ERROR_VALUE   ((HANDLE)(ULONG_PTR)11)

/* STARTUPINFOW (only dwFlags is read here). */
typedef struct _CONSOLE_STARTUP_INFO {
    DWORD  StructureSize;
    LPWSTR Reserved, Desktop, Title;
    DWORD  X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
    WORD   ShowWindow, Reserved2;
    BYTE  *Reserved3;
    HANDLE StandardInput, StandardOutput, StandardError;
} CONSOLE_STARTUP_INFO;

/* SECURITY_ATTRIBUTES, for an inheritable handle as the standard handles
   Windows XP's attach gives are. */
typedef struct _CONSOLE_HANDLE_SECURITY {
    DWORD StructureSize;
    PVOID SecurityDescriptor;
    BOOL  InheritHandle;
} CONSOLE_HANDLE_SECURITY;

/* CONSOLE_SCREEN_BUFFER_INFO: only asked to learn whether a handle is a
   screen buffer handle; its contents are not used. */
typedef struct _SCREEN_BUFFER_ANSWER {
    SHORT SizeX, SizeY, CursorX, CursorY;
    WORD  Attributes;
    SHORT WindowLeft, WindowTop, WindowRight, WindowBottom, MaximumX, MaximumY;
} SCREEN_BUFFER_ANSWER;

__declspec(dllimport) BOOL   WINAPI AllocConsole(void);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD errorCode);
__declspec(dllimport) VOID   WINAPI GetStartupInfoW(CONSOLE_STARTUP_INFO *startupInfo);
__declspec(dllimport) HANDLE WINAPI GetStdHandle(DWORD standardHandle);
__declspec(dllimport) BOOL   WINAPI SetStdHandle(DWORD standardHandle, HANDLE handle);
__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR fileName, DWORD access, DWORD shareMode,
                                                CONSOLE_HANDLE_SECURITY *security, DWORD creation,
                                                DWORD flags, HANDLE templateFile);
__declspec(dllimport) BOOL   WINAPI GetNumberOfConsoleInputEvents(HANDLE input, DWORD *eventCount);
__declspec(dllimport) BOOL   WINAPI GetConsoleScreenBufferInfo(HANDLE output, SCREEN_BUFFER_ANSWER *answer);

/* CsrClientCallServer(Message, CaptureBuffer, ApiNumber, ArgumentLength):
   ntdll's client call into csrss. The message is CSR_API_MSG: the LPC header
   and CSR's fields (0x28 bytes), then the request's data. */
typedef NTSTATUS (WINAPI *PFN_CsrClientCallServer)(PVOID message, PVOID captureBuffer, ULONG apiNumber,
                                                   ULONG argumentLength);

#define CSR_API_MSG_HEADER_BYTES 0x28u

typedef struct _ATTACH_TARGET_REQUEST {
    UCHAR Header[CSR_API_MSG_HEADER_BYTES];
    EXCONSOLE_ATTACH_TARGET_MSG Data;
    UCHAR Spare[0x40];                         /* CSR's reply never grows the message; room regardless */
} ATTACH_TARGET_REQUEST;

/* The console the process belongs to: PEB->ProcessParameters->ConsoleHandle. */
static HANDLE ProcessConsoleHandle(void)
{
    const UCHAR *processBlock;
    const UCHAR *processParameters;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(processBlock));
    processParameters = *(const UCHAR *const *)(processBlock + 0x10);
    return *(HANDLE const *)(processParameters + 0x10);
}

/* Request 0x252 to the console server: name the calling thread's target, or
   take the name back. */
static NTSTATUS SendAttachTargetRequest(ULONG operation, ULONG targetProcessId)
{
    static PFN_CsrClientCallServer csrClientCallServer;
    ATTACH_TARGET_REQUEST request;
    ULONG byte;

    if (csrClientCallServer == NULL)
        csrClientCallServer = (PFN_CsrClientCallServer)ExCoreGetNtRoutine("CsrClientCallServer");
    if (csrClientCallServer == NULL)
        return (NTSTATUS)0xC0000002L;          /* STATUS_NOT_IMPLEMENTED: no CSR client in this ntdll */
    for (byte = 0; byte < sizeof(request); byte++)
        ((UCHAR *)&request)[byte] = 0;
    request.Data.Operation = operation;
    request.Data.TargetProcessId = targetProcessId;
    return csrClientCallServer(&request, NULL, EXCONSOLE_MAKE_API_NUMBER(EXCONSOLE_API_ATTACH_TARGET),
                               sizeof(EXCONSOLE_ATTACH_TARGET_MSG));
}

/* TRUE unless the console server says handle is no console handle of its
   kind (ERROR_INVALID_HANDLE): an input buffer handle when wantInput, a
   screen buffer handle otherwise. Any other refusal counts as alive -- the
   handle is there, only this question about it was not allowed. */
static BOOL StandardConsoleHandleIsAlive(HANDLE handle, BOOL wantInput)
{
    DWORD pendingEvents;
    SCREEN_BUFFER_ANSWER screenBuffer;
    BOOL answered;
    SetLastError(0);
    answered = wantInput ? GetNumberOfConsoleInputEvents(handle, &pendingEvents)
                         : GetConsoleScreenBufferInfo(handle, &screenBuffer);
    return answered || GetLastError() != ERROR_INVALID_HANDLE_;
}

/* One standard handle after the attach (the fifth step, "STANDARD HANDLES
   THAT WORK" above): left alone unless it is the value Windows XP's answer
   installed and that value is dead; then a new inheritable handle to the
   console's input buffer or active screen buffer takes its place. A console
   that cannot be opened leaves Windows XP's answer as it was. */
static void GiveStandardHandleTheConsole(DWORD standardHandle, HANDLE valueWindowsXpNamed, BOOL wantInput)
{
    static const WCHAR kConsoleInput[]  = { 'C','O','N','I','N','$', 0 };
    static const WCHAR kConsoleOutput[] = { 'C','O','N','O','U','T','$', 0 };
    CONSOLE_HANDLE_SECURITY inheritable;
    HANDLE working;

    if (GetStdHandle(standardHandle) != valueWindowsXpNamed) return;
    if (StandardConsoleHandleIsAlive(valueWindowsXpNamed, wantInput)) return;
    inheritable.StructureSize = sizeof(inheritable);
    inheritable.SecurityDescriptor = NULL;
    inheritable.InheritHandle = TRUE;
    working = CreateFileW(wantInput ? kConsoleInput : kConsoleOutput, GENERIC_READ_ | GENERIC_WRITE_,
                          FILE_SHARE_READ_ | FILE_SHARE_WRITE_, &inheritable, OPEN_EXISTING_, 0, NULL);
    if (working != INVALID_HANDLE_VALUE)
        SetStdHandle(standardHandle, working);
}

/* The fifth step: every standard handle Windows 2000's AllocConsole installed
   from Windows XP's answer works afterwards -- in slot order, so that a slot
   left free is filled for the handle Windows XP named for it. */
static void GiveDeadStandardHandlesTheConsole(void)
{
    CONSOLE_STARTUP_INFO startupInfo;
    ULONG byte;
    for (byte = 0; byte < sizeof(startupInfo); byte++)
        ((UCHAR *)&startupInfo)[byte] = 0;
    startupInfo.StructureSize = sizeof(startupInfo);
    GetStartupInfoW(&startupInfo);
    if (startupInfo.Flags & STARTF_USESTDHANDLES_)
        return;                                  /* the creator's handles: AllocConsole installed none */
    GiveStandardHandleTheConsole(STD_INPUT_HANDLE_, ATTACHED_STD_INPUT_VALUE, TRUE);
    GiveStandardHandleTheConsole(STD_OUTPUT_HANDLE_, ATTACHED_STD_OUTPUT_VALUE, FALSE);
    GiveStandardHandleTheConsole(STD_ERROR_HANDLE_, ATTACHED_STD_ERROR_VALUE, FALSE);
}

BOOL WINAPI ExKernelAttachConsole(DWORD dwProcessId)
{
    NTSTATUS status;
    BOOL attached;
    DWORD lastError;

    /* 1. */
    if (ProcessConsoleHandle() != NULL) {
        SetLastError(ERROR_ACCESS_DENIED_);
        return FALSE;
    }
    /* 2. */
    status = SendAttachTargetRequest(EXCONSOLE_ATTACH_NAME_TARGET, dwProcessId);
    if (status < 0) {
        ExCoreSetLastErrorFromNtStatus(status);
        return FALSE;
    }
    /* 3. */
    attached = AllocConsole();
    lastError = GetLastError();
    /* 4. */
    SendAttachTargetRequest(EXCONSOLE_ATTACH_CANCEL_TARGET, 0);
    /* 5. */
    if (attached)
        GiveDeadStandardHandlesTheConsole();
    SetLastError(lastError);
    return attached;
}
