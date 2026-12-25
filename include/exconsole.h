/*============================================================================
 * exconsole.h -- Windows XP's AttachConsole on Windows 2000: the contract
 *                between ExKernel (the client side, in every process) and
 *                ExConsrv (the console server's side, in csrss).
 *
 * WHAT WINDOWS XP DOES (kernel32 / winsrv 5.1.2600.5512, read with symbols)
 * ---------------------------------------------------------------------------
 * AttachConsole(dwProcessId), in kernel32, under the console DLL lock:
 *   - a process that already has a console (PEB ProcessParameters->
 *     ConsoleHandle set) fails with ERROR_ACCESS_DENIED;
 *   - otherwise it fills a CONSOLE_INFO from its STARTUPINFO, as AllocConsole
 *     does, and sends the console server request 0x20252 (ConsolepAttach:
 *     server DLL 2, API 0x252) with { dwProcessId, &ConsoleInfo, CtrlRoutine,
 *     PropRoutine };
 *   - on success it waits on the two initialisation events the server put in
 *     the CONSOLE_INFO, takes the CONSOLE_INFO the server filled in, and does
 *     what AllocConsole does after its own request: the console handle into
 *     the PEB and the three standard handles (SetUpHandles), the Ctrl
 *     handler list, the input wait handle, the thread's console language;
 *   - a failed request: the status as the last error (RtlNtStatusToDosError).
 * SrvAttachConsole, in the console server (csrss):
 *   - the caller's console data says it is a console application already:
 *     STATUS_ACCESS_DENIED;
 *   - ATTACH_PARENT_PROCESS ((DWORD)-1) names the process that created the
 *     caller;
 *   - the target is locked (CsrLockProcessByClientId; STATUS_UNSUCCESSFUL
 *     when there is no such process) and, impersonating the caller, opened
 *     for PROCESS_ALL_ACCESS -- a caller that may not open it may not join
 *     its console (the status of that open is the answer);
 *   - then exactly what the CSR server does when a process is created inside
 *     a console: the caller is marked a console process (CSR_PROCESS_
 *     CONSOLEAPP), the target's console data is copied over the caller's,
 *     and the console server's AddProcessRoutine inherits the target's
 *     console and its inheritable handles into the caller;
 *   - a target without a console leaves the caller without one:
 *     STATUS_INVALID_HANDLE;
 *   - the console's input wait event and initialisation events are
 *     duplicated into the caller, the caller's Ctrl and properties routines
 *     recorded with the console, and the standard handles answered are the
 *     console's first three handles (3, 7 and 11).
 *
 * WHY WINDOWS 2000 COULD NOT
 * --------------------------
 * Windows 2000's console server (winsrv 5.0.2195) has the same building
 * blocks -- the same CSR process structure, the same console data (0x58
 * bytes a process), the same AddProcessRoutine and ConnectRoutine, the same
 * CONSOLE_INFO and connection information -- but no request that runs them
 * for a process that is already running: its dispatch table ends at 0x251.
 *
 * HOW EXWRAPPER DOES IT
 * ---------------------
 * ExConsrv.dll extends Windows 2000's console server inside csrss. The
 * augmented winsrv.dll forwards ConServerDllInitialization to the augmented
 * ntdll (EXCONSOLE_NTDLL_INITIALIZATION_EXPORT), whose routine loads
 * ExConsrv.dll and calls its ConServerDllInitialization -- or, when
 * ExConsrv.dll cannot be loaded, winsrv's own one (kept at
 * EXCONSOLE_WINSRV_ORIGINAL_INIT_ORDINAL), so csrss always starts. ExConsrv
 * calls winsrv's initialisation, then gives the console server:
 *   - request 0x252 (EXCONSOLE_API_ATTACH_TARGET), XP's ConsolepAttach
 *     number: the process whose console the calling thread will join;
 *   - its own handler of request 0x224 (ConsolepAlloc, AllocConsole's): when
 *     the calling thread has named a target, the request attaches it to that
 *     console, as SrvAttachConsole does, and answers in AllocConsole's
 *     CONSOLE_INFO; otherwise Windows 2000's own SrvAllocConsole runs.
 * ExKernel's AttachConsole names the target and then calls Windows 2000's own
 * AllocConsole: kernel32 sends request 0x224, waits on the initialisation
 * events and does everything XP's AttachConsole does after its request -- in
 * Windows 2000's kernel32, whose console state (the Ctrl handler list, the
 * input wait handle) only kernel32 itself can set. Where a standard handle
 * XP's answer names (3, 7 or 11) is not one the attached process has --
 * cmd.exe leaves its handle 7 closed after "> file 2>&1" --, ExKernel then
 * gives it the console's own input buffer or screen buffer (CONIN$ /
 * CONOUT$, in that free slot): ExWrapper's addition to XP, which leaves such
 * a handle dead (exkernel_console.c, "STANDARD HANDLES THAT WORK").
 *============================================================================*/
#ifndef EXCONSOLE_H
#define EXCONSOLE_H

/* The console server is CSR server DLL 2; its requests are numbered from
   0x200. A request number is (server DLL << 16) | request. */
#define EXCONSOLE_CONSRV_SERVER_DLL_INDEX    2u
#define EXCONSOLE_CONSRV_API_NUMBER_BASE     0x200u
#define EXCONSOLE_MAKE_API_NUMBER(request)   ((EXCONSOLE_CONSRV_SERVER_DLL_INDEX << 16) | (request))

/* Windows 2000's console server: requests 0x200..0x251. */
#define EXCONSOLE_W2K_CONSRV_REQUEST_COUNT   0x52u

/* AllocConsole's request (both Windows 2000 and XP). */
#define EXCONSOLE_API_ALLOC                  0x224u

/* ExWrapper's attach request, at Windows XP's ConsolepAttach number. */
#define EXCONSOLE_API_ATTACH_TARGET          0x252u

/* Windows XP's ATTACH_PARENT_PROCESS. */
#define EXCONSOLE_ATTACH_PARENT_PROCESS      ((ULONG)-1)

/* The message data of request EXCONSOLE_API_ATTACH_TARGET (after the CSR
   message header). NAME_TARGET names the process whose console the calling
   thread's next AllocConsole request joins; CANCEL_TARGET takes back a name
   the thread gave (ExKernel does so after its AllocConsole whatever the
   outcome, so no name outlives the call: an AllocConsole that kernel32
   refuses before asking the server leaves the name unused). */
#define EXCONSOLE_ATTACH_NAME_TARGET         1u
#define EXCONSOLE_ATTACH_CANCEL_TARGET       2u

typedef struct _EXCONSOLE_ATTACH_TARGET_MSG {
    ULONG Operation;                /* EXCONSOLE_ATTACH_NAME_TARGET or _CANCEL_TARGET   */
    ULONG TargetProcessId;          /* a process id or ATTACH_PARENT_PROCESS (any value: */
                                    /* the server answers as XP's SrvAttachConsole)      */
} EXCONSOLE_ATTACH_TARGET_MSG;

/* How csrss reaches ExConsrv: winsrv's ConServerDllInitialization forwards
   to this export of the augmented ntdll (tools/sysdll_routines.py,
   CONSOLE_SERVER_INITIALIZATION), which loads EXCONSOLE_SERVER_MODULE and
   calls its EXCONSOLE_SERVER_INIT_EXPORT; winsrv's own initialisation stays
   reachable at the ordinal-only export EXCONSOLE_WINSRV_ORIGINAL_INIT_ORDINAL
   of the augmented winsrv (tools/augment_sysrepl_office.py, WINSRV_REDIRECTS). */
#define EXCONSOLE_NTDLL_INITIALIZATION_EXPORT  "ExConServerDllInitialization"
#define EXCONSOLE_SERVER_MODULE                L"ExConsrv.dll"
#define EXCONSOLE_SERVER_INIT_EXPORT           "ConServerDllInitialization"
#define EXCONSOLE_WINSRV_ORIGINAL_INIT_ORDINAL 1100u

#endif /* EXCONSOLE_H */
