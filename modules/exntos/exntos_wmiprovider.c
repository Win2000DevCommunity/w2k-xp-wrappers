/*============================================================================
 * exntos_wmiprovider.c -- Windows XP's contract for a WMI provider that
 *                         registers a callback (WMIREG_FLAG_CALLBACK), for the
 *                         drivers built for Windows XP.
 *
 * WHY
 * ---
 * IoWMIRegistrationControl(DeviceObject, Action) with WMIREG_FLAG_CALLBACK
 * registers a provider that is not a device: WMI calls it instead of sending
 * it an IRP. Every driver built with software tracing (WPP) for Windows XP or
 * later registers this way -- Kaspersky Anti-Virus 2019's drivers among them
 * -- and the two kernels read the argument differently:
 *
 *   Windows XP (ntoskrnl 5.1.2600.5512, WmipForwardWmiIrp 004C633D): the
 *     "device object" is a pointer to the provider's block, whose first field
 *     is its WMIENTRY routine, called with six arguments --
 *         (*(WMIENTRY *)Block)(ActionCode, DataPath, BufferSize, Buffer,
 *                              Block, &Size)
 *     -- and the IRP's IoStatus gets the status and the Size it gives back;
 *   Windows 2000 (ntoskrnl 5.0.2195.6717, WmipForwardWmiIrp 00515CD4; Update
 *     Rollup 1's the same): the "device object" IS the routine, called with
 *     four --
 *         ((WMIENTRY)Block)(ActionCode, DataPath, BufferSize, Buffer)
 *     -- so a block of data is run as code. Kaspersky's klhk.sys registers its
 *     WPP block (IoWMIRegistrationControl(&WPP_MAIN_CB, 0x80010001): register,
 *     trace provider, callback; the block's first field is WppTraceCallback),
 *     and Windows 2000's first query of the provider jumped into the block:
 *     PAGE_FAULT_IN_NONPAGED_AREA (0x50), reading 0xFFFFFFFE, at the block's
 *     own address (Mini122326-01.dmp of the Kaspersky installation).
 *
 * The kernels also differ in taking such a provider down. Windows XP's
 * WmipDeregisterDevice (004EB2D6) marks the registration closed and then
 * waits until every call already made to the provider has returned
 * (WmipWaitForIrpCompletion) -- for a callback provider too -- so a driver
 * may unload once its deregistration returns. Windows 2000's (00516DB7)
 * waits only for device providers: a call still running in the driver when
 * it unloads would return into freed code.
 *
 * Everything else both kernels decode alike: the action code in the low bits
 * once WMIREG_FLAG_CALLBACK and, for a trace provider, its flag and trace
 * class are taken out; REGISTER, DEREGISTER, REREGISTER (deregister, then
 * register), UPDATE_GUIDS, BLOCK_IRPS -- and every action but REGISTER finds
 * the registration by the pointer alone, whatever flags come with it (WPP
 * deregisters with WMIREG_ACTION_DEREGISTER and no flag).
 *
 * HOW
 * ---
 * A driver built for Windows XP is bound, for IoWMIRegistrationControl, to
 * ExnIoWMIRegistrationControlXp: its import address table entry, which the
 * loader filled with Windows 2000's routine, is pointed at this file's
 * (exntos_imports.c tells which drivers and when). Registrations of device
 * objects go to
 * Windows 2000's routine as they are. A callback registration gets, for the
 * provider's block, a record whose first bytes are a small stub that Windows
 * 2000 can call the way it calls a callback, and that calls the block's
 * routine the way Windows XP calls it; Windows 2000's WMI keeps the stub as
 * the provider's identity, and every later action on the block -- with
 * WMIREG_FLAG_CALLBACK or without -- is passed on with the same stub.
 *
 * Windows XP's deregistration guarantee is kept by the record: from the
 * moment a deregistration (or a reregistration) begins, the record refuses
 * new calls -- STATUS_UNSUCCESSFUL, what Windows 2000's forwarder answers for
 * a provider being taken down -- and IoWMIRegistrationControl returns only
 * once the calls already in the driver have returned (counted around each
 * call; the wait is outside this file's lock, as Windows XP's is outside its
 * registration mutex).
 *
 * THE SIZE A PROVIDER GIVES BACK
 * ------------------------------
 * Windows 2000's forwarder has no place for it, and its callers -- the device
 * control routine of its WMI driver above all, WmipIoControl 004BE85D -- take
 * the size of an answer from the request's IoStatus.Information, where a
 * device's driver would have put it. So with a callback provider's first
 * registration this file goes in front of the WMI driver's device control
 * routine, in the driver object's table in memory, and notes the request each
 * thread is in; the size then goes into that request's IoStatus.Information,
 * as Windows XP's forwarder puts it there.
 *
 * With it Windows 2000's WMI service learns a WPP provider's trace control
 * GUIDs and EnableTrace enables them. The provider's WPP code then calls
 * Windows XP's WmiQueryTraceInformation and WmiTraceMessage, looked up with
 * MmGetSystemRoutineAddress and never checked for NULL -- so on a kernel where
 * exntos_trace.c could not provide them the size stays where it was before,
 * with nobody, and no session can enable the provider.
 *
 * THE EVENTS OF SUCH A PROVIDER
 * -----------------------------
 * A driver names itself in an event it writes with IoWMIWriteEvent:
 * WnodeHeader.ProviderId is the pointer it registered (on x86 both systems'
 * IoWMIDeviceObjectToProviderId is that pointer). Windows 2000's WMI knows a
 * callback provider by its stub, so IoWMIWriteEvent of a driver built for
 * Windows XP is bound to this file as well, and puts the stub in the block's
 * place.
 *
 * A record, once made, stays for the life of the system: Windows 2000's WMI
 * may still be about to call a stub when a deregistration returns (the
 * record then refuses the call), and a block registered again finds its
 * record again. Each is 36 bytes of nonpaged pool, executable on Windows
 * 2000.
 *============================================================================*/
#include "exntos.h"

/* IoWMIRegistrationControl's action word (wdm.h); Windows XP's and Windows
   2000's kernels decode it alike (IoWMIRegistrationControl 004CFEDB in XP,
   00515326 in Windows 2000 SP4). */
#define WMIREG_ACTION_REGISTER          1UL
#define WMIREG_ACTION_DEREGISTER        2UL
#define WMIREG_ACTION_REREGISTER        3UL
#define WMIREG_FLAG_CALLBACK            0x80000000UL
#define WMIREG_FLAG_TRACE_PROVIDER      0x00010000UL
/* What both kernels keep of a trace provider's action word once its flag and
   its trace class (WMIREG_NOTIFY_*, bits 20-23) are taken out. */
#define WMIREG_TRACE_PROVIDER_CODE_MASK 0xFF0EFFFFUL

#define WMI_PROVIDER_POOL_TAG           0x77507845UL    /* "ExPw" (shown reversed in pool dumps) */
/* How long a deregistration sleeps between two looks at the calls still in
   the driver (relative, in 100-nanosecond units: 10 ms). */
#define CALLS_IN_PROGRESS_POLL_INTERVAL (-100000LL)

/* Windows XP's WMIENTRY: the routine in the first field of a provider's block. */
typedef NTSTATUS (__stdcall *EXN_XP_WMIENTRY)(UCHAR actionCode, PVOID dataPath, ULONG bufferSize, PVOID buffer,
                                              PVOID context, ULONG *size);
typedef NTSTATUS (__stdcall *EXN_IO_WMI_REGISTRATION_CONTROL)(PVOID deviceObject, ULONG action);

/* One provider block's record. The stub comes first: its address is the one
   Windows 2000's WMI calls and keeps. */
typedef struct _EXN_WMI_XP_PROVIDER {
    UCHAR                         Stub[16];          /* mov eax, <this record>; jmp ExnWmiXpCallbackEntry */
    PVOID                         Block;             /* the driver's provider block (Windows XP's argument) */
    volatile LONG                 Registered;        /* Windows 2000's WMI has the stub as a provider */
    volatile LONG                 Closing;           /* calls are refused: not registered, or being taken down */
    volatile LONG                 CallsInProgress;   /* calls of the block's routine not yet returned */
    struct _EXN_WMI_XP_PROVIDER  *Next;
} EXN_WMI_XP_PROVIDER;

__declspec(dllimport) PVOID __stdcall MmGetSystemRoutineAddress(UNICODE_STRING *systemRoutineName);

/* A request a thread is in, inside Windows 2000's WMI driver. */
typedef struct _EXN_WMI_REQUEST {
    LIST_ENTRY Links;
    PVOID      Thread;
    UCHAR     *Irp;
} EXN_WMI_REQUEST;
typedef NTSTATUS (__stdcall *EXN_DISPATCH_ROUTINE)(PVOID deviceObject, PVOID irp);

static EXN_IO_WMI_REGISTRATION_CONTROL g_windowsRegistrationControl;   /* Windows 2000's routine */
static EXN_DISPATCH_ROUTINE            g_windowsWmiDeviceControl;      /* its WMI driver's, once taken */
static LIST_ENTRY                      g_wmiRequests;                  /* EXN_WMI_REQUEST, latest first */
static KSPIN_LOCK                      g_wmiRequestsLock;              /* zero: free */
static KMUTEX                          g_registrationMutex;            /* the records and their states */
static EXN_WMI_XP_PROVIDER            *g_providers;                    /* every record (never removed) */

/*----------------------------------------------------------------------------
 * The stubs' common entry (x86 assembly). Windows 2000's WMI has called a
 * stub with its four stdcall arguments (ActionCode, DataPath, BufferSize,
 * Buffer); the stub has loaded EAX with its record. The entry hands the
 * record and the four arguments to ExnWmiXpCallbackBridge (cdecl), then
 * returns as a four-argument stdcall routine returns.
 *--------------------------------------------------------------------------*/
NTSTATUS __cdecl ExnWmiXpCallbackBridge(EXN_WMI_XP_PROVIDER *provider, ULONG actionCode, PVOID dataPath,
                                        ULONG bufferSize, PVOID buffer) __attribute__((used));
void ExnWmiXpCallbackEntry(void);

__asm__(
    ".text\n"
    ".intel_syntax noprefix\n"
    ".p2align 4\n"
    ".globl _ExnWmiXpCallbackEntry\n"
    "_ExnWmiXpCallbackEntry:\n"
    "    push    dword ptr [esp + 16]\n"          /* Buffer     */
    "    push    dword ptr [esp + 16]\n"          /* BufferSize */
    "    push    dword ptr [esp + 16]\n"          /* DataPath   */
    "    push    dword ptr [esp + 16]\n"          /* ActionCode */
    "    push    eax\n"                           /* the stub's record */
    "    call    _ExnWmiXpCallbackBridge\n"
    "    add     esp, 20\n"
    "    ret     16\n"
    ".att_syntax prefix\n"
);

/*----------------------------------------------------------------------------
 * The size a provider gives back.
 *--------------------------------------------------------------------------*/

/* In front of Windows 2000's WMI driver's device control routine. The request
   is complete, and its memory maybe gone, when that routine returns; it is
   only looked at while the provider called from inside it answers. */
static NTSTATUS __stdcall WmiDeviceControl(PVOID deviceObject, PVOID irp)
{
    EXN_WMI_REQUEST request;
    NTSTATUS status;
    KIRQL irql;
    request.Thread = KeGetCurrentThread();
    request.Irp = (UCHAR *)irp;
    irql = KfAcquireSpinLock(&g_wmiRequestsLock);
    InsertHeadList(&g_wmiRequests, &request.Links);
    KfReleaseSpinLock(&g_wmiRequestsLock, irql);
    status = g_windowsWmiDeviceControl(deviceObject, irp);
    irql = KfAcquireSpinLock(&g_wmiRequestsLock);
    RemoveEntryList(&request.Links);
    KfReleaseSpinLock(&g_wmiRequestsLock, irql);
    return status;
}

/* With g_registrationMutex held: once, before the first callback provider is
   registered. */
static void TakeWmiDeviceControl(void)
{
    PVOID device = ExnWmiServiceDevice();
    UCHAR *driver;
    if (g_windowsWmiDeviceControl != NULL || device == NULL) return;
    driver = *(UCHAR **)((UCHAR *)device + DEVICE_OBJECT_DRIVER_OBJECT);
    if (driver == NULL) return;
    ExnKeepLoadedUntilRestart();
    g_windowsWmiDeviceControl =
        ((EXN_DISPATCH_ROUTINE *)(driver + DRIVER_OBJECT_MAJOR_FUNCTION))[IRP_MJ_DEVICE_CONTROL];
    InterlockedExchange((LONG volatile *)&((EXN_DISPATCH_ROUTINE *)(driver + DRIVER_OBJECT_MAJOR_FUNCTION))
                                              [IRP_MJ_DEVICE_CONTROL], (LONG)(ULONG_PTR)WmiDeviceControl);
}

/* What Windows XP's forwarder does with the size: the request this thread is
   in -- the innermost one -- gets it. */
static void GiveSizeBack(ULONG size)
{
    PVOID thread = KeGetCurrentThread();
    const LIST_ENTRY *link;
    KIRQL irql = KfAcquireSpinLock(&g_wmiRequestsLock);
    for (link = g_wmiRequests.Flink; link != &g_wmiRequests; link = link->Flink) {
        const EXN_WMI_REQUEST *request = CONTAINING_RECORD(link, EXN_WMI_REQUEST, Links);
        if (request->Thread != thread) continue;
        *(ULONG *)(request->Irp + IRP_IO_STATUS_INFORMATION) = size;
        break;
    }
    KfReleaseSpinLock(&g_wmiRequestsLock, irql);
}

/* Windows XP's call of the provider: the block's routine, the block as its
   context, and a size it may set. The call is counted while it runs; a record that is closing refuses
   it -- the count is raised before Closing is read, and a deregistration sets
   Closing before it reads the count, both with interlocked operations, so a
   call either is refused or is waited for. */
NTSTATUS __cdecl ExnWmiXpCallbackBridge(EXN_WMI_XP_PROVIDER *provider, ULONG actionCode, PVOID dataPath,
                                        ULONG bufferSize, PVOID buffer)
{
    EXN_XP_WMIENTRY routine;
    NTSTATUS status;
    ULONG size = 0;

    InterlockedIncrement(&provider->CallsInProgress);
    if (provider->Closing) {
        InterlockedDecrement(&provider->CallsInProgress);
        return STATUS_UNSUCCESSFUL;
    }
    routine = *(EXN_XP_WMIENTRY *)provider->Block;
    status = routine((UCHAR)actionCode, dataPath, bufferSize, buffer, provider->Block, &size);
    if (ExnTraceLoggerAvailable()) GiveSizeBack(size);
    InterlockedDecrement(&provider->CallsInProgress);
    return status;
}

/* Until every call already in the block's routine has returned (PASSIVE_LEVEL,
   as IoWMIRegistrationControl is called). */
static void WaitForCallsInProgress(EXN_WMI_XP_PROVIDER *provider)
{
    LONGLONG interval = CALLS_IN_PROGRESS_POLL_INTERVAL;
    while (provider->CallsInProgress != 0) KeDelayExecutionThread(KERNEL_MODE, FALSE, &interval);
}

/* The record of `block`, if it ever had one. */
static EXN_WMI_XP_PROVIDER *FindProvider(PVOID block)
{
    EXN_WMI_XP_PROVIDER *provider;
    for (provider = g_providers; provider != NULL; provider = provider->Next)
        if (provider->Block == block) return provider;
    return NULL;
}

/* A new record for `block`, closed and not registered, added to the list
   (g_registrationMutex held); NULL when no nonpaged pool is left for it. */
static EXN_WMI_XP_PROVIDER *NewProvider(PVOID block)
{
    EXN_WMI_XP_PROVIDER *made;
    ULONG entry, relative;

    made = (EXN_WMI_XP_PROVIDER *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*made), WMI_PROVIDER_POOL_TAG);
    if (made == NULL) return NULL;
    entry = (ULONG)(ULONG_PTR)ExnWmiXpCallbackEntry;
    relative = entry - ((ULONG)(ULONG_PTR)made->Stub + 10);
    made->Stub[0] = 0xB8;                                   /* mov eax, imm32 */
    *(ULONG *)&made->Stub[1] = (ULONG)(ULONG_PTR)made;
    made->Stub[5] = 0xE9;                                   /* jmp rel32      */
    *(ULONG *)&made->Stub[6] = relative;
    made->Stub[10] = made->Stub[11] = made->Stub[12] = 0xCC;
    made->Stub[13] = made->Stub[14] = made->Stub[15] = 0xCC;
    made->Block = block;
    made->Registered = 0;
    made->Closing = 1;
    made->CallsInProgress = 0;
    made->Next = g_providers;
    InterlockedExchange((LONG volatile *)&g_providers, (LONG)(ULONG_PTR)made);  /* whole before it is seen */
    return made;
}

/* The action code, as both kernels take it out of the action word. */
static ULONG ActionCodeOf(ULONG action)
{
    action &= ~WMIREG_FLAG_CALLBACK;
    if (action & WMIREG_FLAG_TRACE_PROVIDER) action &= WMIREG_TRACE_PROVIDER_CODE_MASK;
    return action;
}

/*----------------------------------------------------------------------------
 * IoWMIRegistrationControl as Windows XP's kernel reads its argument.
 *--------------------------------------------------------------------------*/
NTSTATUS __stdcall ExnIoWMIRegistrationControlXp(PVOID deviceObject, ULONG action)
{
    EXN_WMI_XP_PROVIDER *provider;
    NTSTATUS status;
    ULONG code = ActionCodeOf(action);
    BOOLEAN waitAfterwards = FALSE;

    if (deviceObject == NULL) return g_windowsRegistrationControl(deviceObject, action);

    KeWaitForSingleObject(&g_registrationMutex, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    provider = FindProvider(deviceObject);
    if (provider != NULL && provider->Registered && code == WMIREG_ACTION_DEREGISTER) {
        /* Closed first, so no new call reaches the driver; the calls already
           in it are waited for once the lock is let go. */
        InterlockedExchange(&provider->Closing, 1);
        status = g_windowsRegistrationControl(provider->Stub, action);
        if (NT_SUCCESS(status)) {
            provider->Registered = 0;
            waitAfterwards = TRUE;
        } else {
            InterlockedExchange(&provider->Closing, 0);
        }
    } else if (provider != NULL && provider->Registered && code == WMIREG_ACTION_REREGISTER) {
        /* Windows XP ends the registration -- its calls returned -- before it
           makes the new one. */
        InterlockedExchange(&provider->Closing, 1);
        KeReleaseMutex(&g_registrationMutex, FALSE);
        WaitForCallsInProgress(provider);
        KeWaitForSingleObject(&g_registrationMutex, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
        if (!provider->Registered) {
            /* deregistered meanwhile: Windows 2000 answers as Windows XP does
               for a pointer it does not know */
            status = g_windowsRegistrationControl(deviceObject, action);
        } else {
            status = g_windowsRegistrationControl(provider->Stub, action);
            if (NT_SUCCESS(status)) InterlockedExchange(&provider->Closing, 0);
            else provider->Registered = 0;                  /* stays closed */
        }
    } else if (provider != NULL && provider->Registered) {
        /* REGISTER once more (Windows 2000 answers 0x40000000, as Windows XP
           does), UPDATE_GUIDS, BLOCK_IRPS, or a code neither kernel knows */
        status = g_windowsRegistrationControl(provider->Stub, action);
    } else if (code == WMIREG_ACTION_REGISTER && (action & WMIREG_FLAG_CALLBACK) != 0) {
        TakeWmiDeviceControl();
        if (provider == NULL) provider = NewProvider(deviceObject);
        if (provider == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
        } else {
            InterlockedExchange(&provider->Closing, 0);
            status = g_windowsRegistrationControl(provider->Stub, action);
            if (NT_SUCCESS(status)) provider->Registered = 1;
            else InterlockedExchange(&provider->Closing, 1);
        }
    } else {
        /* a device object, or a pointer no callback registration holds */
        status = g_windowsRegistrationControl(deviceObject, action);
    }
    KeReleaseMutex(&g_registrationMutex, FALSE);

    if (waitAfterwards) WaitForCallsInProgress(provider);
    return status;
}

/*----------------------------------------------------------------------------
 * IoWMIWriteEvent for a driver built for Windows XP: a callback provider's
 * event names the provider's block, which Windows 2000's WMI knows as the
 * stub. At any level up to DISPATCH_LEVEL, as the kernel's own: the records
 * are only ever added in front of the list, so it is read without the mutex.
 *--------------------------------------------------------------------------*/
typedef struct _EXN_WNODE_HEADER {
    ULONG     BufferSize;
    ULONG     ProviderId;
    ULONGLONG HistoricalContext, TimeStamp;
    ULONG     Guid[4];
    ULONG     ClientContext;
    ULONG     Flags;
} EXN_WNODE_HEADER;
#define WNODE_FLAG_TRACED_GUID          0x00020000UL    /* for a trace session: no provider in it */
/* The two upper bits of BufferSize: an event of the kernel's own form
   (SYSTEM_TRACE_HEADER), which is no WNODE at all. */
#define WNODE_SYSTEM_EVENT_MASK         0xC0000000UL
#define WNODE_SYSTEM_EVENT              0x80000000UL

NTSTATUS __stdcall ExnIoWMIWriteEventXp(PVOID wnode)
{
    EXN_WNODE_HEADER *header = (EXN_WNODE_HEADER *)wnode;
    if ((header->BufferSize & WNODE_SYSTEM_EVENT_MASK) == WNODE_SYSTEM_EVENT) return IoWMIWriteEvent(wnode);
    if (header->Flags & WNODE_FLAG_TRACED_GUID) {
        /* An event of a trace session: with the process in its header, as
           Windows XP's kernel writes it (exntos_trace.c). */
        if (ExnTraceLoggerAvailable()) return ExnTraceDriverEvent(wnode);
    } else {
        EXN_WMI_XP_PROVIDER *provider = FindProvider((PVOID)(ULONG_PTR)header->ProviderId);
        if (provider != NULL) header->ProviderId = (ULONG)(ULONG_PTR)provider->Stub;
    }
    return IoWMIWriteEvent(wnode);
}

/*----------------------------------------------------------------------------
 * Binding the drivers built for Windows XP (exntos_imports.c, for every
 * driver image).
 *--------------------------------------------------------------------------*/
ULONG ExnBindXpWmiProvider(PVOID imageBase, ULONG imageSize)
{
    EXN_IMPORT_BINDING bindings[2];
    bindings[0].WindowsRoutine = (PVOID)g_windowsRegistrationControl;
    bindings[0].XpRoutine = (PVOID)ExnIoWMIRegistrationControlXp;
    bindings[1].WindowsRoutine = (PVOID)IoWMIWriteEvent;
    bindings[1].XpRoutine = (PVOID)ExnIoWMIWriteEventXp;
    return ExnReplaceImports(imageBase, imageSize, bindings, 2);
}

/* DriverEntry, once, before any driver is bound: Windows 2000's routine. */
void ExnStartXpWmiProviders(void)
{
    UNICODE_STRING routineName;

    KeInitializeMutex(&g_registrationMutex, 0);
    InitializeListHead(&g_wmiRequests);
    RtlInitUnicodeString(&routineName, L"IoWMIRegistrationControl");
    g_windowsRegistrationControl = (EXN_IO_WMI_REGISTRATION_CONTROL)MmGetSystemRoutineAddress(&routineName);
}
