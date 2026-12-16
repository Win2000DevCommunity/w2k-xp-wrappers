/*============================================================================
 * exconsrv.c -- ExConsrv.dll: Windows XP's AttachConsole in Windows 2000's
 *               console server, inside csrss.
 *
 * include/exconsole.h describes what Windows XP does, why Windows 2000 could
 * not, and how the pieces fit (ExKernel's AttachConsole on the client side,
 * this module on the server side, the augmented winsrv and ntdll that load
 * it). This file is the server side.
 *
 * WHERE IT RUNS
 * -------------
 * csrss loads the console server (winsrv.dll's ConServerDllInitialization,
 * CSR server DLL 2) at boot. The augmented winsrv forwards that export to the
 * augmented ntdll, whose routine loads this module and calls
 * ConServerDllInitialization below -- which runs winsrv's own initialisation
 * first (kept at an ordinal-only export of the augmented winsrv) and returns
 * its status unchanged, then extends the console server it initialised. A
 * console server that does not look exactly like Windows 2000's (its request
 * numbers, its per-process data, its routines) is left exactly as winsrv made
 * it: csrss is the process whose failure stops the machine, so this module
 * never fails the console server and never touches one it does not know.
 *
 * WHAT IT ADDS
 * ------------
 * Request 0x252 (EXCONSOLE_API_ATTACH_TARGET): the calling thread names the
 * process whose console it will join -- or takes a name back. The names are
 * kept per client thread (CSR process and thread id) in a small table; a
 * process that ends takes its names with it (the console server's
 * DisconnectRoutine is wrapped for that).
 *
 * Request 0x224 (ConsolepAlloc, AllocConsole's) gets a handler in front of
 * Windows 2000's SrvAllocConsole: a thread that has named a target is
 * attached to the target's console, step for step as Windows XP's
 * SrvAttachConsole attaches a process (see AttachCallerToConsole), and the
 * request is answered in AllocConsole's CONSOLE_INFO; any other thread gets
 * Windows 2000's SrvAllocConsole, untouched.
 *
 * WHAT IT RELIES ON
 * -----------------
 * Only the console server's public face -- what CSR itself calls -- and CSR's
 * own records:
 *   * the CSR_SERVER_DLL record csrsrv keeps for the console server: its
 *     request table, its per-process data length, its AddProcessRoutine,
 *     ConnectRoutine and DisconnectRoutine;
 *   * the CSR_PROCESS record of a client: its client id, process handle,
 *     flags and per-server data pointers (one layout for every Windows 2000
 *     build: csrsrv, basesrv and winsrv all compile against it);
 *   * the console server's messages -- AllocConsole's request and the
 *     connection information kernel32 gives at every process start -- whose
 *     layouts every Windows 2000 kernel32 and winsrv share.
 * The console's internals (its console records, handle tables and locks)
 * stay the console server's: the attach is made of the routines it runs when
 * a process is created inside a console and when that process connects.
 *
 * Layouts verified with Ghidra on Windows 2000 SP4 + Rollup 1 (winsrv
 * 5.0.2195.7029, csrsrv, kernel32 5.0.2195.6946) and on Windows XP SP3
 * (winsrv, csrsrv, kernel32 5.1.2600.5512 with their symbols), which use the
 * same layouts for everything named here.
 *============================================================================*/
#include "excore.h"
#include "exconsole.h"

/*----------------------------------------------------------------------------
 * Native types and services (this module imports ntdll and csrsrv only).
 *--------------------------------------------------------------------------*/
#define STATUS_SUCCESS_                 ((NTSTATUS)0x00000000L)
#define STATUS_UNSUCCESSFUL_            ((NTSTATUS)0xC0000001L)
#define STATUS_INVALID_HANDLE_          ((NTSTATUS)0xC0000008L)
#define STATUS_INVALID_PARAMETER_       ((NTSTATUS)0xC000000DL)
#define STATUS_NO_MEMORY_               ((NTSTATUS)0xC0000017L)
#define STATUS_ACCESS_DENIED_           ((NTSTATUS)0xC0000022L)
#define STATUS_BAD_IMPERSONATION_LEVEL_ ((NTSTATUS)0xC00000A5L)
#define STATUS_NOT_SUPPORTED_           ((NTSTATUS)0xC00000BBL)
#define NT_SUCCESS_(status)             ((NTSTATUS)(status) >= 0)

#define PROCESS_ALL_ACCESS_             0x001F0FFFUL
#define HEAP_ZERO_MEMORY_               0x00000008UL

typedef struct _EXC_CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} EXC_CLIENT_ID;

typedef struct _EXC_OBJECT_ATTRIBUTES {
    ULONG  Length;
    HANDLE RootDirectory;
    PVOID  ObjectName;
    ULONG  Attributes;
    PVOID  SecurityDescriptor;
    PVOID  SecurityQualityOfService;
} EXC_OBJECT_ATTRIBUTES;

/* RTL_CRITICAL_SECTION: 24 bytes on x86, opaque here. */
typedef struct _EXC_CRITICAL_SECTION {
    PVOID DebugInfo;
    LONG  LockCount;
    LONG  RecursionCount;
    HANDLE OwningThread;
    HANDLE LockSemaphore;
    ULONG_PTR SpinCount;
} EXC_CRITICAL_SECTION;

__declspec(dllimport) NTSTATUS WINAPI RtlInitializeCriticalSection(EXC_CRITICAL_SECTION *section);
__declspec(dllimport) NTSTATUS WINAPI RtlEnterCriticalSection(EXC_CRITICAL_SECTION *section);
__declspec(dllimport) NTSTATUS WINAPI RtlLeaveCriticalSection(EXC_CRITICAL_SECTION *section);
__declspec(dllimport) PVOID    WINAPI RtlAllocateHeap(PVOID heap, ULONG flags, SIZE_T bytes);
__declspec(dllimport) BOOLEAN  WINAPI RtlFreeHeap(PVOID heap, ULONG flags, PVOID block);
__declspec(dllimport) NTSTATUS WINAPI NtOpenProcess(HANDLE *process, ULONG desiredAccess,
                                                    EXC_OBJECT_ATTRIBUTES *attributes, EXC_CLIENT_ID *clientId);
__declspec(dllimport) NTSTATUS WINAPI NtClose(HANDLE handle);
__declspec(dllimport) NTSTATUS WINAPI NtQueryInformationProcess(HANDLE process, ULONG informationClass,
                                                                PVOID information, ULONG length, PULONG returned);
__declspec(dllimport) NTSTATUS WINAPI LdrGetProcedureAddress(HMODULE module, PVOID procedureName,
                                                             ULONG procedureNumber, PVOID *procedure);

/* csrsrv.dll, the CSR server's own services. */
__declspec(dllimport) NTSTATUS WINAPI CsrLockProcessByClientId(HANDLE processId, PVOID *csrProcess);
__declspec(dllimport) NTSTATUS WINAPI CsrUnlockProcess(PVOID csrProcess);
__declspec(dllimport) BOOLEAN  WINAPI CsrImpersonateClient(PVOID csrThread);
__declspec(dllimport) BOOLEAN  WINAPI CsrRevertToSelf(void);
__declspec(dllimport) BOOLEAN  WINAPI CsrValidateMessageBuffer(PVOID message, PVOID *buffer,
                                                               ULONG elementCount, ULONG elementSize);

/*----------------------------------------------------------------------------
 * CSR's records.
 *--------------------------------------------------------------------------*/
typedef ULONG    (WINAPI *EXCSR_API_ROUTINE)(PVOID message, PVOID replyStatus);
typedef NTSTATUS (WINAPI *EXCSR_CONNECT_ROUTINE)(PVOID csrProcess, PVOID connectionInformation,
                                                 PULONG connectionInformationLength);
typedef VOID     (WINAPI *EXCSR_DISCONNECT_ROUTINE)(PVOID csrProcess);
typedef NTSTATUS (WINAPI *EXCSR_ADD_PROCESS_ROUTINE)(PVOID parentCsrProcess, PVOID csrProcess);

/* csrsrv's record of a server DLL (CSR_SERVER_DLL): CsrLoadServerDll fills
   the first fields and the module handle before it calls the DLL's
   initialisation, which fills the rest. */
typedef struct _EXCSR_SERVER_DLL {
    ULONG   Length;                                   /* 0x00 */
    HANDLE  CsrInitializationEvent;                   /* 0x04 */
    USHORT  ModuleNameLength;                         /* 0x08 STRING ModuleName */
    USHORT  ModuleNameMaximumLength;                  /* 0x0A */
    CHAR   *ModuleNameBuffer;                         /* 0x0C */
    HMODULE ModuleHandle;                             /* 0x10 winsrv.dll */
    ULONG   ServerDllIndex;                           /* 0x14 2: the console server */
    ULONG   ServerDllConnectInfoLength;               /* 0x18 */
    ULONG   ApiNumberBase;                            /* 0x1C 0x200 */
    ULONG   MaxApiNumber;                             /* 0x20 one past the last request */
    EXCSR_API_ROUTINE *ApiDispatchTable;              /* 0x24 a routine per request */
    BOOLEAN *ApiServerValidTable;                     /* 0x28 which requests csrss itself may make */
    CHAR  **ApiNameTable;                             /* 0x2C (checked builds) */
    ULONG   PerProcessDataLength;                     /* 0x30 0x58 */
    EXCSR_CONNECT_ROUTINE ConnectRoutine;             /* 0x34 */
    EXCSR_DISCONNECT_ROUTINE DisconnectRoutine;       /* 0x38 */
    PVOID   HardErrorRoutine;                         /* 0x3C */
    PVOID   SharedStaticServerData;                   /* 0x40 */
    EXCSR_ADD_PROCESS_ROUTINE AddProcessRoutine;      /* 0x44 */
    PVOID   ShutdownProcessRoutine;                   /* 0x48 */
    PVOID   ApiDispatchRoutine;                       /* 0x4C */
} EXCSR_SERVER_DLL;

_Static_assert(__builtin_offsetof(EXCSR_SERVER_DLL, ModuleHandle) == 0x10, "CSR_SERVER_DLL.ModuleHandle");
_Static_assert(__builtin_offsetof(EXCSR_SERVER_DLL, ApiNumberBase) == 0x1C, "CSR_SERVER_DLL.ApiNumberBase");
_Static_assert(__builtin_offsetof(EXCSR_SERVER_DLL, ApiDispatchTable) == 0x24, "CSR_SERVER_DLL.ApiDispatchTable");
_Static_assert(__builtin_offsetof(EXCSR_SERVER_DLL, PerProcessDataLength) == 0x30, "CSR_SERVER_DLL.PerProcessData");
_Static_assert(__builtin_offsetof(EXCSR_SERVER_DLL, ConnectRoutine) == 0x34, "CSR_SERVER_DLL.ConnectRoutine");
_Static_assert(__builtin_offsetof(EXCSR_SERVER_DLL, AddProcessRoutine) == 0x44, "CSR_SERVER_DLL.AddProcessRoutine");

typedef NTSTATUS (WINAPI *EXCSR_SERVER_DLL_INITIALIZATION)(EXCSR_SERVER_DLL *serverDll);

/* CSR_PROCESS, csrsrv's record of a client process: the fields used here.
   The per-server data follows the record in the same allocation (csrsrv's
   CsrCreateProcess: the record is 0x7C bytes, the data starts 8-aligned). */
#define CSR_PROCESS_CLIENT_PROCESS_ID     0x00      /* CLIENT_ID.UniqueProcess */
#define CSR_PROCESS_PROCESS_HANDLE        0x30      /* csrss's handle of the process */
#define CSR_PROCESS_FLAGS                 0x38
#define CSR_PROCESS_SERVER_DATA           0x6C      /* PVOID ServerData[4] */
#define CSR_PROCESS_RECORD_BYTES          0x7C
#define CSR_PROCESS_SERVER_DATA_SPAN      0x400     /* the four servers' data, generously */
#define CSR_PROCESS_CONSOLEAPP            0x00000800UL   /* the process belongs to a console */

/* CSR_THREAD: the client thread csrss is serving (TEB->CsrClientThread). */
#define TEB_CSR_CLIENT_THREAD             0x3C
#define CSR_THREAD_PROCESS                0x20

/* CSR_API_MSG: the LPC header (its client id is the kernel's), CSR's
   fields, then the request's data. */
#define CSR_API_MSG_CLIENT_PROCESS_ID     0x08
#define CSR_API_MSG_CLIENT_THREAD_ID      0x0C
#define CSR_API_MSG_DATA                  0x28

/* The console server's per-process data (0x58 bytes on Windows 2000 and
   XP); its first field is the console the process belongs to. */
#define CONSOLE_PROCESS_DATA_BYTES        0x58u
#define CONSOLE_PROCESS_DATA_CONSOLE      0x00

/* AllocConsole's request (kernel32 AllocConsoleInternal, winsrv
   SrvAllocConsole: the same on Windows 2000 and XP). */
typedef struct _EXCONSOLE_ALLOC_MSG {
    PVOID ConsoleInfo;              /* 0x28 CONSOLE_INFO, CONSOLE_INFO_BYTES */
    ULONG TitleLength;              /* 0x2C */
    PWSTR Title;                    /* 0x30 */
    ULONG DesktopLength;            /* 0x34 */
    PWSTR Desktop;                  /* 0x38 */
    ULONG AppNameLength;            /* 0x3C */
    PWSTR AppName;                  /* 0x40 */
    ULONG CurrentDirectoryLength;   /* 0x44 */
    PWSTR CurrentDirectory;         /* 0x48 */
    PVOID CtrlRoutine;              /* 0x4C kernel32's Ctrl event routine */
    PVOID PropertiesRoutine;        /* 0x50 kernel32's properties routine */
} EXCONSOLE_ALLOC_MSG;

/* CONSOLE_INFO, the console's description kernel32 keeps (0xFC bytes): the
   fields the attach writes. */
#define CONSOLE_INFO_BYTES                0xFCu
#define CONSOLE_INFO_CONSOLE_HANDLE       0x00
#define CONSOLE_INFO_STD_INPUT            0x08
#define CONSOLE_INFO_STD_OUTPUT           0x0C
#define CONSOLE_INFO_STD_ERROR            0x10

/* Windows XP answers an attach with the console's first three handles:
   index 0, 1 and 2 of the inherited handle table, as console handles are
   numbered ((index << 2) | 3). */
#define ATTACHED_STD_INPUT_HANDLE         ((HANDLE)(ULONG_PTR)0x3)
#define ATTACHED_STD_OUTPUT_HANDLE        ((HANDLE)(ULONG_PTR)0x7)
#define ATTACHED_STD_ERROR_HANDLE         ((HANDLE)(ULONG_PTR)0xB)

/* The connection information kernel32 gives the console server when a
   process starts (CONSOLE_API_CONNECTINFO, 0x638 bytes; the console server's
   ConnectRoutine refuses any other length). */
#define CONNECT_TITLE_BYTES               0x20Au
#define CONNECT_APP_NAME_BYTES            0x100u
#define CONNECT_CURRENT_DIRECTORY_BYTES   0x20Au

typedef struct _EXCONSOLE_CONNECT_INFO {
    UCHAR   ConsoleInfo[CONSOLE_INFO_BYTES];          /* 0x000 */
    BOOLEAN ConsoleApp;                               /* 0x0FC */
    BOOLEAN WindowVisible;                            /* 0x0FD */
    USHORT  Padding0;                                 /* 0x0FE */
    PVOID   CtrlRoutine;                              /* 0x100 */
    PVOID   PropertiesRoutine;                        /* 0x104 */
    PVOID   InputMethodRoutine;                       /* 0x108 */
    ULONG   TitleLength;                              /* 0x10C */
    WCHAR   Title[CONNECT_TITLE_BYTES / 2];           /* 0x110 */
    USHORT  Padding1;                                 /* 0x31A */
    ULONG   DesktopLength;                            /* 0x31C */
    PWSTR   Desktop;                                  /* 0x320 the client's memory */
    ULONG   AppNameLength;                            /* 0x324 */
    WCHAR   AppName[CONNECT_APP_NAME_BYTES / 2];      /* 0x328 */
    ULONG   CurrentDirectoryLength;                   /* 0x428 */
    WCHAR   CurrentDirectory[CONNECT_CURRENT_DIRECTORY_BYTES / 2]; /* 0x42C */
    USHORT  Padding2;                                 /* 0x636 */
} EXCONSOLE_CONNECT_INFO;

_Static_assert(__builtin_offsetof(EXCONSOLE_CONNECT_INFO, ConsoleApp) == 0x0FC, "connect: ConsoleApp");
_Static_assert(__builtin_offsetof(EXCONSOLE_CONNECT_INFO, CtrlRoutine) == 0x100, "connect: CtrlRoutine");
_Static_assert(__builtin_offsetof(EXCONSOLE_CONNECT_INFO, TitleLength) == 0x10C, "connect: TitleLength");
_Static_assert(__builtin_offsetof(EXCONSOLE_CONNECT_INFO, DesktopLength) == 0x31C, "connect: DesktopLength");
_Static_assert(__builtin_offsetof(EXCONSOLE_CONNECT_INFO, AppNameLength) == 0x324, "connect: AppNameLength");
_Static_assert(__builtin_offsetof(EXCONSOLE_CONNECT_INFO, CurrentDirectoryLength) == 0x428, "connect: CurDir");
_Static_assert(sizeof(EXCONSOLE_CONNECT_INFO) == 0x638, "CONSOLE_API_CONNECTINFO is 0x638 bytes");

/*----------------------------------------------------------------------------
 * State. Written once, while csrss loads its server DLLs (no client is served
 * yet); the attach targets under their lock afterwards.
 *--------------------------------------------------------------------------*/
static EXCSR_SERVER_DLL *g_consoleServer;            /* NULL: the console server was left alone */
static EXCSR_API_ROUTINE g_windows2000AllocConsole;  /* SrvAllocConsole */
static EXCSR_DISCONNECT_ROUTINE g_windows2000Disconnect;

/* The console server's request table with the attach request appended. */
#define EXTENDED_REQUEST_COUNT (EXCONSOLE_W2K_CONSRV_REQUEST_COUNT + 1u)
static EXCSR_API_ROUTINE g_extendedDispatchTable[EXTENDED_REQUEST_COUNT];
static BOOLEAN g_extendedServerValidTable[EXTENDED_REQUEST_COUNT];

/* The targets named by client threads and not taken yet. Each lives from a
   thread's attach request to its next AllocConsole request (or its cancel,
   or its process's end): a handful at a time at most. */
#define ATTACH_TARGET_SLOTS 64u
typedef struct _ATTACH_TARGET {
    PVOID csrProcess;               /* NULL: a free slot */
    ULONG clientThreadId;
    ULONG targetProcessId;
} ATTACH_TARGET;
static ATTACH_TARGET g_attachTargets[ATTACH_TARGET_SLOTS];
static EXC_CRITICAL_SECTION g_attachTargetLock;

/*----------------------------------------------------------------------------
 * Small helpers.
 *--------------------------------------------------------------------------*/
static ULONG_PTR ReadThreadBlock(ULONG offset)
{
    ULONG_PTR value;
    __asm__ volatile ("movl %%fs:(%1), %0" : "=r"(value) : "r"(offset));
    return value;
}

/* The process heap (PEB->ProcessHeap). */
static PVOID ProcessHeap(void)
{
    const UCHAR *processBlock = (const UCHAR *)ReadThreadBlock(0x30);
    return *(PVOID const *)(processBlock + 0x18);
}

static void CopyBytes(void *destination, const void *source, ULONG bytes)
{
    UCHAR *to = (UCHAR *)destination;
    const UCHAR *from = (const UCHAR *)source;
    while (bytes--) *to++ = *from++;
}

/* The CSR_PROCESS of the client thread being served. */
static UCHAR *CurrentCsrProcess(void)
{
    const UCHAR *csrThread = (const UCHAR *)ReadThreadBlock(TEB_CSR_CLIENT_THREAD);
    return csrThread != NULL ? *(UCHAR *const *)(csrThread + CSR_THREAD_PROCESS) : NULL;
}

static ULONG *CsrProcessFlags(UCHAR *csrProcess)
{
    return (ULONG *)(csrProcess + CSR_PROCESS_FLAGS);
}

static UCHAR *ConsoleDataOf(UCHAR *csrProcess)
{
    return ((UCHAR **)(csrProcess + CSR_PROCESS_SERVER_DATA))[EXCONSOLE_CONSRV_SERVER_DLL_INDEX];
}

static HANDLE ConsoleOf(UCHAR *consoleData)
{
    return *(HANDLE *)(consoleData + CONSOLE_PROCESS_DATA_CONSOLE);
}

/* The CSR_PROCESS record of a request's client, checked against what the
   kernel says about the message: the record names the same process, and its
   console data lies where csrsrv puts per-server data. FALSE for anything
   else -- the attach is then refused, never attempted on a record this code
   cannot vouch for. */
static BOOL ClientRecordIsSound(UCHAR *csrProcess, const UCHAR *message)
{
    UCHAR *consoleData;
    if (csrProcess == NULL)
        return FALSE;
    if (*(HANDLE *)(csrProcess + CSR_PROCESS_CLIENT_PROCESS_ID) !=
        *(HANDLE const *)(message + CSR_API_MSG_CLIENT_PROCESS_ID))
        return FALSE;
    consoleData = ConsoleDataOf(csrProcess);
    return consoleData >= csrProcess + CSR_PROCESS_RECORD_BYTES &&
           consoleData + CONSOLE_PROCESS_DATA_BYTES <= csrProcess + CSR_PROCESS_RECORD_BYTES +
                                                       CSR_PROCESS_SERVER_DATA_SPAN;
}

/*----------------------------------------------------------------------------
 * The attach targets.
 *--------------------------------------------------------------------------*/
static NTSTATUS NameAttachTarget(PVOID csrProcess, ULONG clientThreadId, ULONG targetProcessId)
{
    NTSTATUS status = STATUS_NO_MEMORY_;
    ULONG slot, freeSlot = ATTACH_TARGET_SLOTS;

    RtlEnterCriticalSection(&g_attachTargetLock);
    for (slot = 0; slot < ATTACH_TARGET_SLOTS; slot++) {
        if (g_attachTargets[slot].csrProcess == csrProcess &&
            g_attachTargets[slot].clientThreadId == clientThreadId) {
            freeSlot = slot;                       /* a second name replaces the first */
            break;
        }
        if (g_attachTargets[slot].csrProcess == NULL && freeSlot == ATTACH_TARGET_SLOTS)
            freeSlot = slot;
    }
    if (freeSlot < ATTACH_TARGET_SLOTS) {
        g_attachTargets[freeSlot].csrProcess = csrProcess;
        g_attachTargets[freeSlot].clientThreadId = clientThreadId;
        g_attachTargets[freeSlot].targetProcessId = targetProcessId;
        status = STATUS_SUCCESS_;
    }
    RtlLeaveCriticalSection(&g_attachTargetLock);
    return status;
}

/* Takes the thread's target, if it named one: TRUE and the target. */
static BOOL TakeAttachTarget(PVOID csrProcess, ULONG clientThreadId, ULONG *targetProcessId)
{
    BOOL found = FALSE;
    ULONG slot;

    RtlEnterCriticalSection(&g_attachTargetLock);
    for (slot = 0; slot < ATTACH_TARGET_SLOTS; slot++) {
        if (g_attachTargets[slot].csrProcess == csrProcess &&
            g_attachTargets[slot].clientThreadId == clientThreadId) {
            *targetProcessId = g_attachTargets[slot].targetProcessId;
            g_attachTargets[slot].csrProcess = NULL;
            found = TRUE;
            break;
        }
    }
    RtlLeaveCriticalSection(&g_attachTargetLock);
    return found;
}

static void ForgetProcessTargets(PVOID csrProcess)
{
    ULONG slot;

    RtlEnterCriticalSection(&g_attachTargetLock);
    for (slot = 0; slot < ATTACH_TARGET_SLOTS; slot++)
        if (g_attachTargets[slot].csrProcess == csrProcess)
            g_attachTargets[slot].csrProcess = NULL;
    RtlLeaveCriticalSection(&g_attachTargetLock);
}

/*----------------------------------------------------------------------------
 * The attach, as Windows XP's SrvAttachConsole makes it.
 *--------------------------------------------------------------------------*/

/* ATTACH_PARENT_PROCESS: the process that created the caller. XP keeps that
   id in its console data when the process is created; the kernel keeps the
   same id for every process (InheritedFromUniqueProcessId). */
static NTSTATUS CreatorProcessId(UCHAR *csrProcess, ULONG *creatorProcessId)
{
    PROCESS_BASIC_INFORMATION basicInformation;
    NTSTATUS status = NtQueryInformationProcess(*(HANDLE *)(csrProcess + CSR_PROCESS_PROCESS_HANDLE),
                                                ProcessBasicInformation, &basicInformation,
                                                sizeof(basicInformation), NULL);
    if (NT_SUCCESS_(status))
        *creatorProcessId = (ULONG)basicInformation.InheritedFromUniqueProcessId;
    return status;
}

/* May the caller open the target for PROCESS_ALL_ACCESS? Asked as the
   caller (impersonating its thread), as XP asks: a process may join only a
   console whose owner it could take over anyway. */
static NTSTATUS CallerMayTakeOverProcess(ULONG targetProcessId)
{
    EXC_OBJECT_ATTRIBUTES attributes = { sizeof(EXC_OBJECT_ATTRIBUTES), NULL, NULL, 0, NULL, NULL };
    EXC_CLIENT_ID clientId;
    HANDLE process = NULL;
    NTSTATUS status;

    if (!CsrImpersonateClient(NULL))
        return STATUS_BAD_IMPERSONATION_LEVEL_;
    clientId.UniqueProcess = (HANDLE)(ULONG_PTR)targetProcessId;
    clientId.UniqueThread = NULL;
    status = NtOpenProcess(&process, PROCESS_ALL_ACCESS_, &attributes, &clientId);
    CsrRevertToSelf();
    if (NT_SUCCESS_(status))
        NtClose(process);
    return status;
}

/* Attaches the request's client to the target's console and answers in
   AllocConsole's CONSOLE_INFO. Windows XP's SrvAttachConsole, step for step:
     1. the request's buffers, as SrvAllocConsole checks them;
     2. a process already in a console: STATUS_ACCESS_DENIED;
     3. ATTACH_PARENT_PROCESS: the creator;
     4. the target locked (CsrLockProcessByClientId's status when it is not
        a CSR client) and, as the caller, opened for PROCESS_ALL_ACCESS;
     5. what csrsrv does when a process is created inside a console: the
        caller marked CSR_PROCESS_CONSOLEAPP, the target's console data copied
        over the caller's, the console server's AddProcessRoutine -- which
        inherits the target's console and inheritable handles and adds the
        caller to the console's processes;
     6. the target unlocked; a target without a console leaves the caller
        without one: STATUS_INVALID_HANDLE;
     7. the caller's connection to the console it now belongs to: the console
        server's ConnectRoutine with the caller's Ctrl and properties routines
        -- it duplicates the console's input wait event and initialisation
        events into the caller and records the routines with the console (XP
        does those two steps inline);
     8. the CONSOLE_INFO answered: the console, the events, and the console's
        first three handles as the standard handles.
   A failure leaves the caller as it was: the console server's own routines
   take the caller out of the console when they fail (AddProcessRoutine and
   ConnectRoutine both do), then the caller's CSR flags and console data --
   a process outside any console, so its own inline handle table and nothing
   that points elsewhere -- are put back. (XP leaves the copied data and the
   flag behind on a failure; nothing reads them in a process without a
   console.) */
static NTSTATUS AttachCallerToConsole(UCHAR *message, ULONG targetProcessId)
{
    EXCONSOLE_ALLOC_MSG *request = (EXCONSOLE_ALLOC_MSG *)(message + CSR_API_MSG_DATA);
    UCHAR *callerProcess = CurrentCsrProcess();
    UCHAR *callerConsoleData;
    UCHAR callerOriginalConsoleData[CONSOLE_PROCESS_DATA_BYTES];
    UCHAR *targetProcess = NULL;
    EXCONSOLE_CONNECT_INFO *connection;
    ULONG connectionLength = sizeof(EXCONSOLE_CONNECT_INFO);
    ULONG callerFlags;
    UCHAR *consoleInfo;
    NTSTATUS status;

    /* 1. */
    if (!CsrValidateMessageBuffer(message, (PVOID *)&request->Title, request->TitleLength, 1) ||
        !CsrValidateMessageBuffer(message, (PVOID *)&request->Desktop, request->DesktopLength, 1) ||
        !CsrValidateMessageBuffer(message, (PVOID *)&request->CurrentDirectory, request->CurrentDirectoryLength, 1) ||
        !CsrValidateMessageBuffer(message, (PVOID *)&request->AppName, request->AppNameLength, 1) ||
        !CsrValidateMessageBuffer(message, &request->ConsoleInfo, CONSOLE_INFO_BYTES, 1))
        return STATUS_INVALID_PARAMETER_;
    if (!ClientRecordIsSound(callerProcess, message))
        return STATUS_NOT_SUPPORTED_;
    callerConsoleData = ConsoleDataOf(callerProcess);

    /* 2. */
    if (ConsoleOf(callerConsoleData) != NULL)
        return STATUS_ACCESS_DENIED_;

    /* 3. */
    if (targetProcessId == EXCONSOLE_ATTACH_PARENT_PROCESS) {
        status = CreatorProcessId(callerProcess, &targetProcessId);
        if (!NT_SUCCESS_(status))
            return status;
    }

    /* The connection information is prepared before anything changes, so no
       failure can come between the console server's two routines. */
    connection = (EXCONSOLE_CONNECT_INFO *)RtlAllocateHeap(ProcessHeap(), HEAP_ZERO_MEMORY_,
                                                           sizeof(EXCONSOLE_CONNECT_INFO));
    if (connection == NULL)
        return STATUS_NO_MEMORY_;
    CopyBytes(connection->ConsoleInfo, request->ConsoleInfo, CONSOLE_INFO_BYTES);
    connection->ConsoleApp = TRUE;
    connection->WindowVisible = TRUE;
    connection->CtrlRoutine = request->CtrlRoutine;
    connection->PropertiesRoutine = request->PropertiesRoutine;
    connection->AppNameLength = request->AppNameLength < CONNECT_APP_NAME_BYTES ? request->AppNameLength
                                                                               : CONNECT_APP_NAME_BYTES;
    CopyBytes(connection->AppName, request->AppName, connection->AppNameLength);

    /* 4. */
    status = CsrLockProcessByClientId((HANDLE)(ULONG_PTR)targetProcessId, (PVOID *)&targetProcess);
    if (!NT_SUCCESS_(status)) {
        RtlFreeHeap(ProcessHeap(), 0, connection);
        return status;
    }
    callerFlags = *CsrProcessFlags(callerProcess);
    CopyBytes(callerOriginalConsoleData, callerConsoleData, CONSOLE_PROCESS_DATA_BYTES);
    status = CallerMayTakeOverProcess(targetProcessId);
    if (NT_SUCCESS_(status)) {
        /* 5. */
        *CsrProcessFlags(callerProcess) = callerFlags | CSR_PROCESS_CONSOLEAPP;
        CopyBytes(callerConsoleData, ConsoleDataOf(targetProcess), CONSOLE_PROCESS_DATA_BYTES);
        status = g_consoleServer->AddProcessRoutine(targetProcess, callerProcess);
    }
    /* 6. */
    CsrUnlockProcess(targetProcess);
    if (NT_SUCCESS_(status) && ConsoleOf(callerConsoleData) == NULL)
        status = STATUS_INVALID_HANDLE_;

    /* 7. */
    if (NT_SUCCESS_(status)) {
        *(HANDLE *)(connection->ConsoleInfo + CONSOLE_INFO_CONSOLE_HANDLE) = ConsoleOf(callerConsoleData);
        status = g_consoleServer->ConnectRoutine(callerProcess, connection, &connectionLength);
    }
    if (!NT_SUCCESS_(status)) {
        /* The console server's ConnectRoutine takes a process it fails out
           of the console itself, except for a refusal of the connection
           information at its door; its DisconnectRoutine -- what csrss runs
           when a process ends -- takes the caller out then. */
        if (ConsoleOf(callerConsoleData) != NULL)
            g_windows2000Disconnect(callerProcess);
        CopyBytes(callerConsoleData, callerOriginalConsoleData, CONSOLE_PROCESS_DATA_BYTES);
        *CsrProcessFlags(callerProcess) = callerFlags;
        RtlFreeHeap(ProcessHeap(), 0, connection);
        return status;
    }

    /* 8. */
    consoleInfo = (UCHAR *)request->ConsoleInfo;
    CopyBytes(consoleInfo, connection->ConsoleInfo, CONSOLE_INFO_BYTES);
    *(HANDLE *)(consoleInfo + CONSOLE_INFO_STD_INPUT) = ATTACHED_STD_INPUT_HANDLE;
    *(HANDLE *)(consoleInfo + CONSOLE_INFO_STD_OUTPUT) = ATTACHED_STD_OUTPUT_HANDLE;
    *(HANDLE *)(consoleInfo + CONSOLE_INFO_STD_ERROR) = ATTACHED_STD_ERROR_HANDLE;
    RtlFreeHeap(ProcessHeap(), 0, connection);
    return STATUS_SUCCESS_;
}

/*----------------------------------------------------------------------------
 * The requests and the disconnect.
 *--------------------------------------------------------------------------*/

/* Request 0x252: the calling thread names (or takes back) its target. */
static ULONG WINAPI ExConsoleAttachTargetRequest(PVOID message, PVOID replyStatus)
{
    const UCHAR *messageBytes = (const UCHAR *)message;
    const EXCONSOLE_ATTACH_TARGET_MSG *request =
        (const EXCONSOLE_ATTACH_TARGET_MSG *)(messageBytes + CSR_API_MSG_DATA);
    UCHAR *csrProcess = CurrentCsrProcess();
    ULONG clientThreadId = (ULONG)*(ULONG_PTR const *)(messageBytes + CSR_API_MSG_CLIENT_THREAD_ID);
    ULONG ignored;

    (void)replyStatus;
    if (!ClientRecordIsSound(csrProcess, messageBytes))
        return (ULONG)STATUS_NOT_SUPPORTED_;
    switch (request->Operation) {
    case EXCONSOLE_ATTACH_NAME_TARGET:
        return (ULONG)NameAttachTarget(csrProcess, clientThreadId, request->TargetProcessId);
    case EXCONSOLE_ATTACH_CANCEL_TARGET:
        TakeAttachTarget(csrProcess, clientThreadId, &ignored);
        return (ULONG)STATUS_SUCCESS_;
    default:
        return (ULONG)STATUS_INVALID_PARAMETER_;
    }
}

/* Request 0x224 (AllocConsole): an attach for a thread that named a target,
   Windows 2000's SrvAllocConsole for every other thread. */
static ULONG WINAPI ExConsoleAllocRequest(PVOID message, PVOID replyStatus)
{
    const UCHAR *messageBytes = (const UCHAR *)message;
    ULONG clientThreadId = (ULONG)*(ULONG_PTR const *)(messageBytes + CSR_API_MSG_CLIENT_THREAD_ID);
    ULONG targetProcessId;

    if (!TakeAttachTarget(CurrentCsrProcess(), clientThreadId, &targetProcessId))
        return g_windows2000AllocConsole(message, replyStatus);
    return (ULONG)AttachCallerToConsole((UCHAR *)message, targetProcessId);
}

/* A process ends: its targets go with it, then the console server's own
   disconnect. */
static VOID WINAPI ExConsoleDisconnect(PVOID csrProcess)
{
    ForgetProcessTargets(csrProcess);
    g_windows2000Disconnect(csrProcess);
}

/*----------------------------------------------------------------------------
 * Initialisation.
 *--------------------------------------------------------------------------*/

/* Is this the console server this module was written for? Windows 2000's:
   requests 0x200..0x251, 0x58 bytes of data a process, every routine the
   attach uses present. */
static BOOL IsWindows2000ConsoleServer(const EXCSR_SERVER_DLL *serverDll)
{
    return serverDll->ServerDllIndex == EXCONSOLE_CONSRV_SERVER_DLL_INDEX &&
           serverDll->ApiNumberBase == EXCONSOLE_CONSRV_API_NUMBER_BASE &&
           serverDll->MaxApiNumber == EXCONSOLE_CONSRV_API_NUMBER_BASE + EXCONSOLE_W2K_CONSRV_REQUEST_COUNT &&
           serverDll->PerProcessDataLength == CONSOLE_PROCESS_DATA_BYTES &&
           serverDll->ApiDispatchTable != NULL &&
           serverDll->ApiDispatchTable[EXCONSOLE_API_ALLOC - EXCONSOLE_CONSRV_API_NUMBER_BASE] != NULL &&
           serverDll->ConnectRoutine != NULL &&
           serverDll->DisconnectRoutine != NULL &&
           serverDll->AddProcessRoutine != NULL;
}

static void ExtendConsoleServer(EXCSR_SERVER_DLL *serverDll)
{
    ULONG request;

    if (!IsWindows2000ConsoleServer(serverDll))
        return;
    if (!NT_SUCCESS_(RtlInitializeCriticalSection(&g_attachTargetLock)))
        return;
    for (request = 0; request < EXCONSOLE_W2K_CONSRV_REQUEST_COUNT; request++) {
        g_extendedDispatchTable[request] = serverDll->ApiDispatchTable[request];
        g_extendedServerValidTable[request] =
            serverDll->ApiServerValidTable != NULL ? serverDll->ApiServerValidTable[request] : TRUE;
    }
    g_windows2000AllocConsole =
        serverDll->ApiDispatchTable[EXCONSOLE_API_ALLOC - EXCONSOLE_CONSRV_API_NUMBER_BASE];
    g_extendedDispatchTable[EXCONSOLE_API_ALLOC - EXCONSOLE_CONSRV_API_NUMBER_BASE] = ExConsoleAllocRequest;
    g_extendedDispatchTable[EXCONSOLE_API_ATTACH_TARGET - EXCONSOLE_CONSRV_API_NUMBER_BASE] =
        ExConsoleAttachTargetRequest;
    g_extendedServerValidTable[EXCONSOLE_API_ATTACH_TARGET - EXCONSOLE_CONSRV_API_NUMBER_BASE] = FALSE;
    g_windows2000Disconnect = serverDll->DisconnectRoutine;
    g_consoleServer = serverDll;

    /* No client is served while csrss loads its server DLLs: the record can
       be changed field by field. The request count goes last. */
    serverDll->ApiDispatchTable = g_extendedDispatchTable;
    if (serverDll->ApiServerValidTable != NULL)
        serverDll->ApiServerValidTable = g_extendedServerValidTable;
    serverDll->DisconnectRoutine = ExConsoleDisconnect;
    serverDll->MaxApiNumber = EXCONSOLE_CONSRV_API_NUMBER_BASE + EXTENDED_REQUEST_COUNT;
}

/* The console server's initialisation, as csrss calls it (through the
   augmented winsrv and ntdll): winsrv's own, then the extension. Its status
   is winsrv's. */
NTSTATUS WINAPI ExConsrvServerDllInitialization(EXCSR_SERVER_DLL *serverDll)
{
    EXCSR_SERVER_DLL_INITIALIZATION windows2000Initialization = NULL;
    NTSTATUS status;

    status = LdrGetProcedureAddress(serverDll->ModuleHandle, NULL, EXCONSOLE_WINSRV_ORIGINAL_INIT_ORDINAL,
                                    (PVOID *)&windows2000Initialization);
    if (!NT_SUCCESS_(status))
        return status;
    status = windows2000Initialization(serverDll);
    if (NT_SUCCESS_(status))
        ExtendConsoleServer(serverDll);
    return status;
}

/*----------------------------------------------------------------------------
 * DllEntry -- nothing to set up: csrss calls the initialisation above.
 *--------------------------------------------------------------------------*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}
