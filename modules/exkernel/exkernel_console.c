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
 *      wait for the thread's next AllocConsole.
 * Names are kept per thread by the server, so threads attaching or
 * allocating at the same time cannot take each other's: the first to reach
 * kernel32's console lock wins and the others get ERROR_ACCESS_DENIED, as on
 * XP.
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

__declspec(dllimport) BOOL  WINAPI AllocConsole(void);
__declspec(dllimport) DWORD WINAPI GetLastError(void);
__declspec(dllimport) VOID  WINAPI SetLastError(DWORD errorCode);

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
    SetLastError(lastError);
    return attached;
}
