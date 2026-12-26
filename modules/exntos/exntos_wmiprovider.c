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
 * A driver built for Windows XP -- its image's subsystem version 5.1 or
 * later; Windows 2000's own drivers say 5.0 -- is bound, for
 * IoWMIRegistrationControl, to ExnIoWMIRegistrationControlXp: its import
 * address table entry, which the loader filled with Windows 2000's routine,
 * is pointed at this file's (ExnRebindXpDriverImage, from the load-image
 * notification for every driver loaded after ExNtos.sys, and at the start for
 * the drivers loaded before it). Registrations of device objects go to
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
 * WHAT WINDOWS 2000 STILL DOES ITS OWN WAY
 * ----------------------------------------
 * The Size the provider gives back reaches nobody: Windows 2000's forwarder
 * keeps no place for it, and its WMI service, which asks a provider for its
 * registration information through a buffered device control, is answered
 * with the IRP's Information -- zero for a callback. So Windows 2000's WMI
 * does not learn such a provider's GUIDs, and no trace session can enable
 * it. That is also what keeps these drivers safe today: their WPP code calls
 * Windows XP's WmiTraceMessage and WmiQueryTraceInformation (looked up with
 * MmGetSystemRoutineAddress) without checking for NULL once a session enables
 * them, and those two are not provided yet (DEFERRED_LOWLEVEL.md A24, WPP
 * software tracing of drivers built for Windows XP -- open).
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

/* The PE layout this file reads in an image in memory (winnt.h). */
#define IMAGE_DOS_SIGNATURE_VALUE       0x5A4D          /* "MZ"   */
#define IMAGE_NT_SIGNATURE_VALUE        0x00004550UL    /* "PE\0\0" */
#define IMAGE_OPTIONAL_MAGIC_PE32       0x010B
#define DOS_HEADER_LFANEW               0x3C
#define NT_OPTIONAL_HEADER              0x18
#define OPTIONAL_MAGIC                  0x00
#define OPTIONAL_MAJOR_SUBSYSTEM        0x30
#define OPTIONAL_MINOR_SUBSYSTEM        0x32
#define OPTIONAL_NUMBER_OF_RVA_AND_SIZES 0x5C
#define OPTIONAL_DATA_DIRECTORY         0x60
#define DIRECTORY_IMPORT                1
#define DIRECTORY_IAT                   12              /* the import address table */
#define IMPORT_DESCRIPTOR_BYTES         20
#define IMPORT_DESCRIPTOR_NAME          0x0C
#define IMPORT_DESCRIPTOR_FIRST_THUNK   0x10
#define NT_FILE_NUMBER_OF_SECTIONS      0x06            /* from the NT headers  */
#define NT_FILE_SIZE_OF_OPTIONAL_HEADER 0x14
#define SECTION_HEADER_BYTES            40
#define SECTION_VIRTUAL_SIZE            0x08
#define SECTION_VIRTUAL_ADDRESS         0x0C
#define SECTION_CHARACTERISTICS         0x24
/* A discardable section (a driver's INIT, its relocations): the kernel frees
   its pages once the driver's DriverEntry has returned. */
#define SECTION_MEMORY_DISCARDABLE      0x02000000UL
/* The NT headers and the section table of every driver image lie in its
   first page, which stays mapped for the image's life. */
#define IMAGE_HEADERS_PAGE_BYTES        0x1000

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

static EXN_IO_WMI_REGISTRATION_CONTROL g_windowsRegistrationControl;   /* Windows 2000's routine */
static KMUTEX                          g_registrationMutex;            /* the records and their states */
static EXN_WMI_XP_PROVIDER            *g_providers;                    /* every record (never removed) */
static volatile LONG                   g_driversRebound;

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

/* Windows XP's call of the provider: the block's routine, the block as its
   context, and a size it may set (see WHAT WINDOWS 2000 STILL DOES ITS OWN
   WAY). The call is counted while it runs; a record that is closing refuses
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

/* The record of `block`, if it ever had one (g_registrationMutex held). */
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
    g_providers = made;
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
 * Binding the drivers built for Windows XP.
 *--------------------------------------------------------------------------*/
/* Whether the image at `base` says it was built for Windows XP or later
   (subsystem version 5.1 or more), with every header field it reads inside
   `imageSize`; *ntHeaders is its NT headers' offset. */
static BOOLEAN BuiltForWindowsXp(const UCHAR *base, ULONG imageSize, ULONG *ntHeaders)
{
    ULONG offset;
    USHORT major, minor;
    if (base == NULL || imageSize < 0x200 || *(const USHORT *)base != IMAGE_DOS_SIGNATURE_VALUE) return FALSE;
    offset = *(const ULONG *)(base + DOS_HEADER_LFANEW);
    if (offset > imageSize - NT_OPTIONAL_HEADER - OPTIONAL_DATA_DIRECTORY - 8 * (DIRECTORY_IMPORT + 1)) return FALSE;
    if (*(const ULONG *)(base + offset) != IMAGE_NT_SIGNATURE_VALUE ||
        *(const USHORT *)(base + offset + NT_OPTIONAL_HEADER + OPTIONAL_MAGIC) != IMAGE_OPTIONAL_MAGIC_PE32)
        return FALSE;
    major = *(const USHORT *)(base + offset + NT_OPTIONAL_HEADER + OPTIONAL_MAJOR_SUBSYSTEM);
    minor = *(const USHORT *)(base + offset + NT_OPTIONAL_HEADER + OPTIONAL_MINOR_SUBSYSTEM);
    *ntHeaders = offset;
    return major > 5 || (major == 5 && minor >= 1);
}

BOOLEAN ExnImageBuiltForWindowsXp(const UCHAR *imageBase, ULONG imageSize)
{
    ULONG ntHeaders;
    return BuiltForWindowsXp(imageBase, imageSize, &ntHeaders);
}

/* Whether `length` bytes at `rva` lie in one section of the image that the
   kernel keeps mapped: inside `imageSize`, and not discardable. A driver
   whose DriverEntry has run no longer has its discardable sections -- the
   kernel freed their pages (MmFreeDriverInitialization) -- and reading one
   is a page fault in nonpaged memory, a stop (0x50). Many drivers keep their
   import descriptors in INIT: ExNtos.sys started by Setup on a running
   VirtualBox machine read VBoxGuest.sys's that way and stopped Windows with
   PAGE_FAULT_IN_NONPAGED_AREA (DEFERRED_LOWLEVEL.md B42). At boot, ExNtos.sys
   starts before the drivers it would read have run, which is why the boot
   never showed it. */
static BOOLEAN ImageRangeIsResident(const UCHAR *base, ULONG imageSize, ULONG ntHeaders, ULONG rva, ULONG length)
{
    ULONG sectionCount, sections, index;
    if (rva >= imageSize || length > imageSize - rva) return FALSE;
    sectionCount = *(const USHORT *)(base + ntHeaders + NT_FILE_NUMBER_OF_SECTIONS);
    sections = ntHeaders + NT_OPTIONAL_HEADER + *(const USHORT *)(base + ntHeaders + NT_FILE_SIZE_OF_OPTIONAL_HEADER);
    if (sections > IMAGE_HEADERS_PAGE_BYTES || sectionCount > (IMAGE_HEADERS_PAGE_BYTES - sections) / SECTION_HEADER_BYTES)
        return FALSE;                                       /* a section table this file does not read */
    for (index = 0; index < sectionCount; index++) {
        const UCHAR *section = base + sections + index * SECTION_HEADER_BYTES;
        ULONG start = *(const ULONG *)(section + SECTION_VIRTUAL_ADDRESS);
        ULONG size = *(const ULONG *)(section + SECTION_VIRTUAL_SIZE);
        ULONG characteristics = *(const ULONG *)(section + SECTION_CHARACTERISTICS);
        if (rva < start || rva - start >= size || length > size - (rva - start)) continue;
        return (characteristics & SECTION_MEMORY_DISCARDABLE) == 0;
    }
    return FALSE;                                           /* in no section: the headers, or padding */
}

/* One import address table entry: Windows 2000's IoWMIRegistrationControl
   becomes Windows XP's. TRUE when it did. */
static BOOLEAN RebindSlot(volatile ULONG *slot)
{
    if (g_windowsRegistrationControl == NULL ||
        *slot != (ULONG)(ULONG_PTR)g_windowsRegistrationControl) return FALSE;
    ExnStoreIntoReadOnlyKernelWord(slot, (ULONG)(ULONG_PTR)ExnIoWMIRegistrationControlXp);
    return TRUE;
}

/* What one walk over an image's import address table does with each entry
   (see ForEachImportSlot). */
typedef enum _EXN_SLOT_ACTION {
    EXN_SLOT_FIND_START_IO_ATTRIBUTES,      /* does the driver import IoSetStartIoAttributes?    */
    EXN_SLOT_REBIND                         /* point Windows 2000's routines at Windows XP's      */
} EXN_SLOT_ACTION;

typedef struct _EXN_SLOT_WALK {
    EXN_SLOT_ACTION Action;
    PVOID           StartIoAttributes;      /* the address the loader bound that import to        */
    BOOLEAN         ImportsStartIoAttributes;
    BOOLEAN         RebindStartIo;          /* the driver gets Windows XP's StartIo routines      */
    ULONG           Rebound;                /* entries changed                                    */
} EXN_SLOT_WALK;

static void VisitSlot(volatile ULONG *slot, EXN_SLOT_WALK *walk)
{
    if (walk->Action == EXN_SLOT_FIND_START_IO_ATTRIBUTES) {
        if (walk->StartIoAttributes != NULL && *slot == (ULONG)(ULONG_PTR)walk->StartIoAttributes)
            walk->ImportsStartIoAttributes = TRUE;
        return;
    }
    if (RebindSlot(slot)) walk->Rebound++;
    else if (walk->RebindStartIo && ExnRebindStartIoImport(slot)) walk->Rebound++;
}

/* Every import address table entry of the image at `base`, visited by
   VisitSlot. Only memory the kernel keeps mapped is read: called both for a
   driver just loaded (the load-image notification: its DriverEntry has not
   run, every section is there) and, at the start, for drivers loaded before
   ExNtos.sys -- on a running machine, every driver Windows has started, whose
   discardable sections are gone.

   The import address table itself is the place to look: every call the
   driver makes through it reads it, so it never lies in a discardable
   section, and the IAT data directory gives its extent -- the entries of
   every imported module, one after another. Only an image without that
   directory is walked by its import descriptors, each read only where it is
   resident. */
static void ForEachImportSlot(const UCHAR *base, ULONG imageSize, ULONG ntHeaders, EXN_SLOT_WALK *walk)
{
    ULONG directoryCount, tableRva, tableSize, entry, descriptor;

    directoryCount = *(const ULONG *)(base + ntHeaders + NT_OPTIONAL_HEADER + OPTIONAL_NUMBER_OF_RVA_AND_SIZES);
    if (directoryCount <= DIRECTORY_IMPORT) return;

    tableRva = tableSize = 0;
    if (directoryCount > DIRECTORY_IAT &&
        ntHeaders + NT_OPTIONAL_HEADER + OPTIONAL_DATA_DIRECTORY + 8 * (DIRECTORY_IAT + 1) <= IMAGE_HEADERS_PAGE_BYTES) {
        tableRva = *(const ULONG *)(base + ntHeaders + NT_OPTIONAL_HEADER + OPTIONAL_DATA_DIRECTORY + 8 * DIRECTORY_IAT);
        tableSize = *(const ULONG *)(base + ntHeaders + NT_OPTIONAL_HEADER + OPTIONAL_DATA_DIRECTORY +
                                     8 * DIRECTORY_IAT + 4);
    }
    if (tableRva != 0 && tableSize >= sizeof(ULONG)) {
        if (!ImageRangeIsResident(base, imageSize, ntHeaders, tableRva, tableSize)) return;
        for (entry = 0; entry + sizeof(ULONG) <= tableSize; entry += sizeof(ULONG))
            VisitSlot((volatile ULONG *)(base + tableRva + entry), walk);
    } else {
        ULONG directoryRva = *(const ULONG *)(base + ntHeaders + NT_OPTIONAL_HEADER + OPTIONAL_DATA_DIRECTORY +
                                              8 * DIRECTORY_IMPORT);
        ULONG directorySize = *(const ULONG *)(base + ntHeaders + NT_OPTIONAL_HEADER + OPTIONAL_DATA_DIRECTORY +
                                               8 * DIRECTORY_IMPORT + 4);
        if (directoryRva == 0 || directorySize == 0) return;
        for (descriptor = directoryRva;
             ImageRangeIsResident(base, imageSize, ntHeaders, descriptor, IMPORT_DESCRIPTOR_BYTES);
             descriptor += IMPORT_DESCRIPTOR_BYTES) {
            ULONG name = *(const ULONG *)(base + descriptor + IMPORT_DESCRIPTOR_NAME);
            ULONG thunk = *(const ULONG *)(base + descriptor + IMPORT_DESCRIPTOR_FIRST_THUNK);
            if (name == 0 && thunk == 0) break;             /* the table's end */
            if (thunk == 0) continue;
            for (; ImageRangeIsResident(base, imageSize, ntHeaders, thunk, sizeof(ULONG)); thunk += sizeof(ULONG)) {
                volatile ULONG *slot = (volatile ULONG *)(base + thunk);
                if (*slot == 0) break;                      /* this descriptor's end */
                VisitSlot(slot, walk);
            }
        }
    }
}

/* Point the import address table entries of the image at `base` that hold
   Windows 2000's routines whose contract Windows XP changed at Windows XP's,
   when the image was built for Windows XP: IoWMIRegistrationControl always
   (this file), and -- for a driver that imports IoSetStartIoAttributes --
   IoStartPacket, IoStartNextPacket, IoStartNextPacketByKey and IoDeleteDevice
   (exntos_startio.c). */
void ExnRebindXpDriverImage(PVOID imageBase, ULONG imageSize)
{
    const UCHAR *base = (const UCHAR *)imageBase;
    ULONG ntHeaders;
    EXN_SLOT_WALK walk;

    walk.StartIoAttributes = ExnStartIoAttributesRoutine();
    if ((g_windowsRegistrationControl == NULL && walk.StartIoAttributes == NULL) ||
        !BuiltForWindowsXp(base, imageSize, &ntHeaders))
        return;
    walk.ImportsStartIoAttributes = FALSE;
    walk.Rebound = 0;
    if (walk.StartIoAttributes != NULL) {
        walk.Action = EXN_SLOT_FIND_START_IO_ATTRIBUTES;
        ForEachImportSlot(base, imageSize, ntHeaders, &walk);
    }
    walk.Action = EXN_SLOT_REBIND;
    walk.RebindStartIo = walk.ImportsStartIoAttributes;
    ForEachImportSlot(base, imageSize, ntHeaders, &walk);
    if (walk.Rebound != 0 && InterlockedExchange(&g_driversRebound, 1) == 0)
        ExnKeepLoadedUntilRestart();                        /* drivers now call into ExNtos.sys */
}

/* DriverEntry, once: Windows 2000's routine, and the drivers built for
   Windows XP that were loaded before ExNtos.sys (the boot drivers ahead of it
   in the OS loader's list). Later drivers are bound by the load-image
   notification (exntos_exports.c). */
void ExnStartXpWmiProviders(void)
{
    UNICODE_STRING routineName;
    EXN_SYSTEM_MODULES *list;
    ULONG index;

    KeInitializeMutex(&g_registrationMutex, 0);
    RtlInitUnicodeString(&routineName, L"IoWMIRegistrationControl");
    g_windowsRegistrationControl = (EXN_IO_WMI_REGISTRATION_CONTROL)MmGetSystemRoutineAddress(&routineName);
    if (g_windowsRegistrationControl == NULL) return;

    list = ExnTakeSystemModules(WMI_PROVIDER_POOL_TAG);
    if (list == NULL) return;
    for (index = 0; index < list->NumberOfModules; index++)
        ExnRebindXpDriverImage(list->Modules[index].ImageBase, list->Modules[index].ImageSize);
    ExFreePool(list);
}
