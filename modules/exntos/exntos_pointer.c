/*============================================================================
 * exntos_pointer.c -- the records of the machine's mice as the mouse class
 *                     driver reports them, for Windows XP's raw input
 *                     (include/expointer.h tells why the kernel takes part and
 *                     what ExUser asks for).
 *
 * HOW WINDOWS READS A MOUSE (Windows 2000 and Windows XP alike)
 * -------------------------------------------------------------
 * The mouse class driver (mouclass.sys) sits on the driver of each mouse -- the
 * PS/2 port, HID, a serial port -- and registers the device interface
 * GUID_DEVINTERFACE_MOUSE for it. win32k opens every such interface and keeps
 * one read pending on it; when the mouse sends something the class driver
 * completes the read with one MOUSE_INPUT_DATA per packet, and win32k reads
 * again. Windows XP's win32k makes the RAWMOUSE of raw input from these very
 * records.
 *
 * Two kinds of mice have no interface. Those of a driver from before Plug and
 * Play are \Device\PointerClassLegacy0 to 9; win32k tries all ten names. And with
 * ConnectMultiplePorts in the class driver's Parameters key (0 as Windows comes)
 * every mouse's packets arrive at the one device \Device\PointerClass0, and win32k
 * opens nothing else (OpenMultiplePortDevice, xxxRegisterForDeviceClassNotifications
 * of win32k 5.0.2195). This file opens what win32k opens.
 *
 * WHAT THIS FILE DOES
 * -------------------
 * It puts a filter device on top of each mouse's stack -- above the class
 * driver, where win32k's reads enter -- and copies the records of the reads
 * that pass back up, with the number of the mouse and the time, into a ring in
 * non-paged pool. Nothing is changed, delayed or held back: every request goes
 * on to the class driver as it came.
 *
 * ONLY WHEN A PROGRAM ASKS. The filters are attached when the first program
 * that registered the raw mouse asks for the records (IOCTL_EXPOINTER_START); a
 * machine without such a program keeps Windows 2000's mouse stacks as they are.
 * Once attached a filter stays until its mouse leaves (IRP_MN_REMOVE_DEVICE) or
 * the machine restarts: a read is always on its way through it, so it cannot be
 * taken off -- and the driver cannot be unloaded (ExnKeepLoadedUntilRestart).
 * Records are kept only while somebody listens: a file object of
 * \Device\ExNtos that asked for them and is not closed yet.
 *
 * THE READ THAT WAS ALREADY THERE. When a filter comes to a mouse win32k is
 * reading, the pending read did not pass the filter, so what completes it is
 * not seen; the next read is the first that is. The listener is told which mice
 * still have such a read (EXPOINTER_STATE.MiceNotSeenYet) and when it has ended
 * (EXPOINTER_INPUT_MISSED), and takes that one packet from the low-level hook.
 * It happens once for each mouse after a start of Windows; a mouse win32k opens
 * only after the filter came (the open passes the filter) misses nothing.
 *
 * THE DEVICE LEAVES. Every request takes the filter's remove lock while it is
 * inside. IRP_MN_REMOVE_DEVICE is passed on first -- the class driver ends what
 * is still pending while the filter's completion routine is there to hear of
 * it --, then the filter waits for the lock, detaches and deletes itself.
 *
 * WHO MAY LISTEN. Any program, as on Windows XP, where any program registers for
 * raw mouse input. The keyboard is deliberately not here: its records would let
 * a program read what is typed on the logon desktop, which Windows XP's raw
 * input does not; ExUser takes the keys from the low-level hook, which has every
 * field of RAWKEYBOARD.
 *============================================================================*/
#include "exntos.h"
#include "expointer.h"

/*----------------------------------------------------------------------------
 * The I/O manager's structures, at their x86 offsets (exntos.h has the rest).
 *--------------------------------------------------------------------------*/
#define IRP_MJ_READ                     0x03
#define IRP_MJ_POWER                    0x16
#define IRP_MJ_PNP                      0x1B
#define IRP_MN_REMOVE_DEVICE            0x02

#define IRP_PENDING_RETURNED            0x21    /* BOOLEAN                                  */
#define IRP_CURRENT_LOCATION            0x23    /* CHAR                                     */
#define STACK_MAJOR_FUNCTION            0x00    /* IO_STACK_LOCATION                        */
#define STACK_MINOR_FUNCTION            0x01
#define STACK_CONTROL                   0x03
#define STACK_COMPLETION_ROUTINE        0x1C
#define STACK_COMPLETION_CONTEXT        0x20
#define STACK_LOCATION_BYTES            0x24
#define STACK_CREATE_SECURITY_CONTEXT   0x04    /* Parameters.Create.SecurityContext        */
#define SECURITY_CONTEXT_DESIRED_ACCESS 0x08    /* IO_SECURITY_CONTEXT                      */
#define SL_PENDING_RETURNED             0x01
#define SL_INVOKE_ALWAYS                0xE0    /* on cancel, success and error             */

#define DEVICE_OBJECT_DRIVER_OBJECT     0x08    /* DEVICE_OBJECT                            */
#define DEVICE_OBJECT_FLAGS             0x1C
#define DEVICE_OBJECT_CHARACTERISTICS   0x20
#define DEVICE_OBJECT_EXTENSION         0x28
#define DEVICE_OBJECT_DEVICE_TYPE       0x2C
#define DO_DEVICE_INITIALIZING          0x00000080UL
#define DO_INHERITED_BY_A_FILTER        0x00006014UL    /* buffered or direct I/O, pageable or inrush power */
#define FILE_OBJECT_FS_CONTEXT2         0x10    /* FILE_OBJECT: the device's own            */

#define FILE_DEVICE_MOUSE               0x0000000FUL
#define FILE_READ_DATA                  0x00000001UL
#define FILE_READ_ATTRIBUTES            0x00000080UL
#define STATUS_OBJECT_NAME_NOT_FOUND    ((NTSTATUS)0xC0000034L)
#define STATUS_DELETE_PENDING           ((NTSTATUS)0xC0000056L)
#define STATUS_NO_SUCH_DEVICE           ((NTSTATUS)0xC000000EL)
#define STATUS_BUFFER_TOO_SMALL         ((NTSTATUS)0xC0000023L)

/* IO_REMOVE_LOCK, used only through the kernel's routines (24 bytes in the free
   build; the size goes with every call). */
typedef struct _EXN_REMOVE_LOCK { ULONG Opaque[6]; } EXN_REMOVE_LOCK;
typedef NTSTATUS (__stdcall *IO_COMPLETION_ROUTINE)(PVOID deviceObject, PVOID irp, PVOID context);
typedef struct _EXN_GUID { ULONG Data1; USHORT Data2, Data3; UCHAR Data4[8]; } EXN_GUID;

__declspec(dllimport) NTSTATUS  __stdcall IoGetDeviceInterfaces(const EXN_GUID *interfaceClassGuid,
                                                                PVOID physicalDeviceObject, ULONG flags,
                                                                WCHAR **symbolicLinkList);
__declspec(dllimport) PVOID     __stdcall IoGetRelatedDeviceObject(PVOID fileObject);
__declspec(dllimport) PVOID     __stdcall IoAttachDeviceToDeviceStack(PVOID sourceDevice, PVOID targetDevice);
__declspec(dllimport) void      __stdcall IoDetachDevice(PVOID targetDevice);
__declspec(dllimport) NTSTATUS  __fastcall IofCallDriver(PVOID deviceObject, PVOID irp);
__declspec(dllimport) NTSTATUS  __stdcall PoCallDriver(PVOID deviceObject, PVOID irp);
__declspec(dllimport) void      __stdcall PoStartNextPowerIrp(PVOID irp);
__declspec(dllimport) void      __stdcall IoInitializeRemoveLockEx(EXN_REMOVE_LOCK *lock, ULONG allocateTag,
                                                                   ULONG maximumLockedMinutes, ULONG highWatermark,
                                                                   ULONG lockSize);
__declspec(dllimport) NTSTATUS  __stdcall IoAcquireRemoveLockEx(EXN_REMOVE_LOCK *lock, PVOID tag, const char *file,
                                                                ULONG line, ULONG lockSize);
__declspec(dllimport) void      __stdcall IoReleaseRemoveLockEx(EXN_REMOVE_LOCK *lock, PVOID tag, ULONG lockSize);
__declspec(dllimport) void      __stdcall IoReleaseRemoveLockAndWaitEx(EXN_REMOVE_LOCK *lock, PVOID tag,
                                                                       ULONG lockSize);
__declspec(dllimport) BOOLEAN   __stdcall RtlEqualUnicodeString(const UNICODE_STRING *first,
                                                                const UNICODE_STRING *second,
                                                                BOOLEAN caseInsensitive);

/* The mice without an interface (see the top). */
static const WCHAR kMouseClassParameters[] =
    L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Mouclass\\Parameters";
static const WCHAR kConnectMultiplePorts[] = L"ConnectMultiplePorts";
static const WCHAR kAllMiceDevice[]        = L"\\Device\\PointerClass0";
static const WCHAR kLegacyMouseDevice[]    = L"\\Device\\PointerClassLegacy0";
#define LEGACY_MOUSE_DEVICES            10

/* GUID_DEVINTERFACE_MOUSE (ntddmou.h, GUID_CLASS_MOUSE). */
static const EXN_GUID kMouseInterface =
    { 0x378DE44CUL, 0x56EF, 0x11D1, { 0xBC, 0x8C, 0x00, 0xA0, 0xC9, 0x14, 0x05, 0xDD } };

/*----------------------------------------------------------------------------
 * The mice and the ring.
 *--------------------------------------------------------------------------*/
#define EXN_POINTER_POOL_TAG            0x50784545UL    /* 'EExP' */
#define MICE_REMEMBERED                 EXPOINTER_MICE
#define RING_RECORDS                    512             /* a power of two: several seconds of a fast mouse */
#define LISTENER_MARK                   ((PVOID)&g_listeners)

/* A filter device's extension. */
typedef struct _EXN_POINTER_FILTER {
    PVOID           FilterDevice;
    PVOID volatile  LowerDevice;        /* the top of the mouse's stack without this filter     */
    EXN_REMOVE_LOCK RemoveLock;
    USHORT          Mouse;              /* its number                                           */
    BOOLEAN         EverythingSeen;     /* no read is left that did not pass the filter (g_ringLock) */
} EXN_POINTER_FILTER;

typedef struct _EXN_MOUSE {
    UNICODE_STRING      Name;           /* its interface's symbolic link, or its device's (paged pool) */
    EXN_POINTER_FILTER *Filter;         /* NULL: not present, or not to be had                  */
} EXN_MOUSE;

static PVOID             g_pointerDriver;       /* this driver's object, for the filter devices      */
static KMUTEX            g_attachMutex;         /* START: one at a time                              */
static EXN_MOUSE         g_mice[MICE_REMEMBERED];       /* under g_attachMutex; Filter also g_ringLock */
static ULONG             g_miceKnown;
static ULONG             g_nextNumberAgain;     /* where to look for a number to give out again      */
static ULONG             g_connectMultiplePorts;        /* not 0: win32k reads one device for all mice */

static KSPIN_LOCK        g_ringLock;            /* everything below                                  */
static EXPOINTER_RECORD *g_ring;                /* RING_RECORDS of them; NULL until the first START  */
static ULONG             g_position;            /* the next record's; its place is g_position % RING_RECORDS */
static ULONG             g_recordsKept;         /* how many before it are there, RING_RECORDS at most */
static LONG              g_listeners;

/* GetTickCount's milliseconds, from KUSER_SHARED_DATA. */
static ULONG MillisecondsSinceStart(void)
{
    const volatile ULONG *sharedUserData = (const volatile ULONG *)0xFFDF0000UL;    /* TickCountLow, multiplier */
    ULONGLONG product = (ULONGLONG)sharedUserData[0] * sharedUserData[1];
    return (ULONG)(product >> 24);
}

/* One record for the listeners. The caller holds g_ringLock. */
static void KeepRecord(const EXN_POINTER_FILTER *filter, USHORT kind, const EXPOINTER_INPUT *input)
{
    EXPOINTER_RECORD *record;
    if (g_listeners == 0) return;                       /* the first one came after the ring */
    record = &g_ring[g_position & (RING_RECORDS - 1)];
    record->Time = MillisecondsSinceStart();
    record->Mouse = filter->Mouse;
    record->Kind = kind;
    if (input != NULL) memcpy(&record->Input, input, sizeof(record->Input));
    else memset(&record->Input, 0, sizeof(record->Input));
    g_position++;
    if (g_recordsKept < RING_RECORDS) g_recordsKept++;
}

/*----------------------------------------------------------------------------
 * The filter devices' requests.
 *--------------------------------------------------------------------------*/
static UCHAR *CurrentStackLocation(PVOID irp) { return *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION); }

/* IoSkipCurrentIrpStackLocation: the driver below gets this one's own. */
static void SkipCurrentStackLocation(PVOID irp)
{
    ++*((CHAR *)irp + IRP_CURRENT_LOCATION);
    *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION) += STACK_LOCATION_BYTES;
}

/* The filter is on its way out: the request ends here. */
static NTSTATUS RefuseRequest(PVOID irp)
{
    if (CurrentStackLocation(irp)[STACK_MAJOR_FUNCTION] == IRP_MJ_POWER) PoStartNextPowerIrp(irp);
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = STATUS_DELETE_PENDING;
    *(ULONG *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = 0;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_DELETE_PENDING;
}

/* A read comes back with the mouse's packets (at DISPATCH_LEVEL at most). */
static NTSTATUS __stdcall ReadCompleted(PVOID deviceObject, PVOID irp, PVOID context)
{
    EXN_POINTER_FILTER *filter = (EXN_POINTER_FILTER *)context;
    (void)deviceObject;
    if (*((UCHAR *)irp + IRP_PENDING_RETURNED)) CurrentStackLocation(irp)[STACK_CONTROL] |= SL_PENDING_RETURNED;
    if (NT_SUCCESS(*(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS))) {
        const EXPOINTER_INPUT *input = *(const EXPOINTER_INPUT *const *)((UCHAR *)irp + IRP_SYSTEM_BUFFER);
        ULONG packets = *(ULONG *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) / sizeof(*input);
        if (input != NULL && packets != 0) {
            KIRQL oldIrql = KfAcquireSpinLock(&g_ringLock);
            for (; packets != 0; packets--) KeepRecord(filter, EXPOINTER_INPUT_SEEN, input++);
            KfReleaseSpinLock(&g_ringLock, oldIrql);
        }
    }
    IoReleaseRemoveLockEx(&filter->RemoveLock, irp, sizeof(filter->RemoveLock));
    return STATUS_SUCCESS;                      /* the completion goes on up */
}

static NTSTATUS PassRead(EXN_POINTER_FILTER *filter, PVOID irp)
{
    UCHAR *current = CurrentStackLocation(irp), *next = current - STACK_LOCATION_BYTES;
    KIRQL oldIrql;

    if (!NT_SUCCESS(IoAcquireRemoveLockEx(&filter->RemoveLock, irp, "", 1, sizeof(filter->RemoveLock))))
        return RefuseRequest(irp);
    oldIrql = KfAcquireSpinLock(&g_ringLock);
    if (!filter->EverythingSeen) {
        /* win32k reads again: what completed its read before was not seen */
        filter->EverythingSeen = TRUE;
        KeepRecord(filter, EXPOINTER_INPUT_MISSED, NULL);
    }
    KfReleaseSpinLock(&g_ringLock, oldIrql);
    /* IoCopyCurrentIrpStackLocationToNext, IoSetCompletionRoutine */
    memcpy(next, current, STACK_COMPLETION_ROUTINE);
    *(IO_COMPLETION_ROUTINE *)(next + STACK_COMPLETION_ROUTINE) = ReadCompleted;
    *(PVOID *)(next + STACK_COMPLETION_CONTEXT) = filter;
    next[STACK_CONTROL] = SL_INVOKE_ALWAYS;
    return IofCallDriver(filter->LowerDevice, irp);
}

/* The mouse has left: the request first, then the filter's own end. */
static NTSTATUS PassRemoveDevice(EXN_POINTER_FILTER *filter, PVOID irp)
{
    PVOID lowerDevice = filter->LowerDevice, filterDevice = filter->FilterDevice;
    NTSTATUS status;
    KIRQL oldIrql;

    if (!NT_SUCCESS(IoAcquireRemoveLockEx(&filter->RemoveLock, irp, "", 1, sizeof(filter->RemoveLock))))
        return RefuseRequest(irp);
    oldIrql = KfAcquireSpinLock(&g_ringLock);
    if (g_mice[filter->Mouse].Filter == filter) g_mice[filter->Mouse].Filter = NULL;
    KfReleaseSpinLock(&g_ringLock, oldIrql);
    SkipCurrentStackLocation(irp);
    status = IofCallDriver(lowerDevice, irp);
    IoReleaseRemoveLockAndWaitEx(&filter->RemoveLock, irp, sizeof(filter->RemoveLock));
    IoDetachDevice(lowerDevice);
    IoDeleteDevice(filterDevice);                       /* the extension goes with it */
    return status;
}

/* An open to read a mouse: win32k's (the class driver lets nobody else read it). */
static BOOLEAN IsOpenToRead(const UCHAR *stack)
{
    const UCHAR *securityContext = *(const UCHAR *const *)(stack + STACK_CREATE_SECURITY_CONTEXT);
    return (*(const ULONG *)(securityContext + SECURITY_CONTEXT_DESIRED_ACCESS) & FILE_READ_DATA) != 0;
}

/* Every other request goes on untouched. */
static NTSTATUS PassRequest(EXN_POINTER_FILTER *filter, PVOID irp)
{
    const UCHAR *stack = CurrentStackLocation(irp);
    UCHAR majorFunction = stack[STACK_MAJOR_FUNCTION];
    NTSTATUS status;

    if (!NT_SUCCESS(IoAcquireRemoveLockEx(&filter->RemoveLock, irp, "", 1, sizeof(filter->RemoveLock))))
        return RefuseRequest(irp);
    if (majorFunction == IRP_MJ_CREATE && IsOpenToRead(stack)) {
        KIRQL oldIrql = KfAcquireSpinLock(&g_ringLock);
        filter->EverythingSeen = TRUE;                  /* all its reads will pass here, too */
        KfReleaseSpinLock(&g_ringLock, oldIrql);
    }
    if (majorFunction == IRP_MJ_POWER) {
        PoStartNextPowerIrp(irp);
        SkipCurrentStackLocation(irp);
        status = PoCallDriver(filter->LowerDevice, irp);
    } else {
        SkipCurrentStackLocation(irp);
        status = IofCallDriver(filter->LowerDevice, irp);
    }
    IoReleaseRemoveLockEx(&filter->RemoveLock, irp, sizeof(filter->RemoveLock));
    return status;
}

/* Any request to a device of this driver that is not \Device\ExNtos: a filter's
   (exntos_procinfo.c sends them here). */
NTSTATUS __stdcall ExnPointerFilterRequest(PVOID filterDevice, PVOID irp)
{
    EXN_POINTER_FILTER *filter = *(EXN_POINTER_FILTER **)((UCHAR *)filterDevice + DEVICE_OBJECT_EXTENSION);
    const UCHAR *stack = CurrentStackLocation(irp);
    if (stack[STACK_MAJOR_FUNCTION] == IRP_MJ_READ) return PassRead(filter, irp);
    if (stack[STACK_MAJOR_FUNCTION] == IRP_MJ_PNP && stack[STACK_MINOR_FUNCTION] == IRP_MN_REMOVE_DEVICE)
        return PassRemoveDevice(filter, irp);
    return PassRequest(filter, irp);
}

/*----------------------------------------------------------------------------
 * Attaching to the mice.
 *--------------------------------------------------------------------------*/
/* The mouse of this name, NULL when it has not been seen yet. The caller holds
   g_attachMutex, here and below. */
static EXN_MOUSE *FindMouse(const UNICODE_STRING *name)
{
    ULONG index;
    for (index = 0; index < g_miceKnown; index++)
        if (RtlEqualUnicodeString(&g_mice[index].Name, name, TRUE)) return &g_mice[index];
    return NULL;
}

/* A mouse seen for the first time gets a number of its own and, when all have
   been given out -- a USB mouse has another name in another socket --, the
   number of a mouse that has left; NULL when there is none. */
static EXN_MOUSE *NumberMouse(const UNICODE_STRING *name)
{
    EXN_MOUSE *mouse = NULL;
    WCHAR *text;
    ULONG index;
    if (g_miceKnown < MICE_REMEMBERED) {
        mouse = &g_mice[g_miceKnown];
    } else {
        for (index = 0; index < MICE_REMEMBERED && mouse == NULL; index++, g_nextNumberAgain++)
            if (g_mice[g_nextNumberAgain % MICE_REMEMBERED].Filter == NULL)
                mouse = &g_mice[g_nextNumberAgain % MICE_REMEMBERED];
        if (mouse == NULL) return NULL;
    }
    text = (WCHAR *)ExAllocatePoolWithTag(PAGED_POOL, name->Length + sizeof(WCHAR), EXN_POINTER_POOL_TAG);
    if (text == NULL) return NULL;
    memcpy(text, name->Buffer, name->Length);
    text[name->Length / sizeof(WCHAR)] = 0;
    if (mouse->Name.Buffer != NULL) ExFreePool(mouse->Name.Buffer);
    mouse->Name.Buffer = text;
    mouse->Name.Length = name->Length;
    mouse->Name.MaximumLength = (USHORT)(name->Length + sizeof(WCHAR));
    mouse->Filter = NULL;
    if (g_miceKnown < MICE_REMEMBERED) g_miceKnown++;
    return mouse;
}

/* IoGetDeviceObjectPointer for a mouse. The kernel's own routine opens a device
   without sharing it; the class driver hands the open of a HID mouse on to
   hidclass.sys, which refuses that (STATUS_SHARING_VIOLATION) because win32k
   has the mouse open already. */
static NTSTATUS OpenMouse(UNICODE_STRING *name, PVOID *fileObject, PVOID *topDevice)
{
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK ioStatus;
    HANDLE file;
    NTSTATUS status;

    ExnInitializeAttributes(&attributes, name, NULL);
    status = ZwCreateFile(&file, FILE_READ_ATTRIBUTES, &attributes, &ioStatus, NULL, 0,
                          FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, NULL, 0);
    if (!NT_SUCCESS(status)) return status;
    status = ObReferenceObjectByHandle(file, 0, IoFileObjectType, KERNEL_MODE, fileObject, NULL);
    if (NT_SUCCESS(status)) *topDevice = IoGetRelatedDeviceObject(*fileObject);
    ZwClose(file);
    return status;
}

/* Puts a filter on top of a mouse's stack. The caller's open file object keeps
   the stack from leaving meanwhile. */
static NTSTATUS AttachToMouse(EXN_MOUSE *mouse, PVOID topDevice)
{
    PVOID filterDevice, lowerDevice;
    EXN_POINTER_FILTER *filter;
    NTSTATUS status;
    KIRQL oldIrql;

    if (*(ULONG *)((UCHAR *)topDevice + DEVICE_OBJECT_DEVICE_TYPE) != FILE_DEVICE_MOUSE ||
        *(PVOID *)((UCHAR *)topDevice + DEVICE_OBJECT_DRIVER_OBJECT) == g_pointerDriver)      /* this mouse has a filter */
        return STATUS_NO_SUCH_DEVICE;
    status = IoCreateDevice(g_pointerDriver, sizeof(*filter), NULL, FILE_DEVICE_MOUSE,
                            *(ULONG *)((UCHAR *)topDevice + DEVICE_OBJECT_CHARACTERISTICS), FALSE, &filterDevice);
    if (!NT_SUCCESS(status)) return status;
    filter = *(EXN_POINTER_FILTER **)((UCHAR *)filterDevice + DEVICE_OBJECT_EXTENSION);     /* zeroed */
    filter->FilterDevice = filterDevice;
    filter->Mouse = (USHORT)(mouse - g_mice);
    IoInitializeRemoveLockEx(&filter->RemoveLock, EXN_POINTER_POOL_TAG, 0, 0, sizeof(filter->RemoveLock));
    /* Requests may come as soon as the filter is attached, before the kernel
       has said what it is attached to: until then they go to the device that
       is on top now. */
    filter->LowerDevice = topDevice;
    *(ULONG *)((UCHAR *)filterDevice + DEVICE_OBJECT_FLAGS) |=
        *(ULONG *)((UCHAR *)topDevice + DEVICE_OBJECT_FLAGS) & DO_INHERITED_BY_A_FILTER;
    ExnKeepLoadedUntilRestart();
    /* Noted before it is attached: once it is, the mouse may leave at any time,
       and PassRemoveDevice takes the note back. */
    oldIrql = KfAcquireSpinLock(&g_ringLock);
    mouse->Filter = filter;
    KfReleaseSpinLock(&g_ringLock, oldIrql);
    lowerDevice = IoAttachDeviceToDeviceStack(filterDevice, topDevice);
    if (lowerDevice == NULL) {                          /* the mouse is just leaving */
        oldIrql = KfAcquireSpinLock(&g_ringLock);
        mouse->Filter = NULL;
        KfReleaseSpinLock(&g_ringLock, oldIrql);
        IoDeleteDevice(filterDevice);
        return STATUS_NO_SUCH_DEVICE;
    }
    filter->LowerDevice = lowerDevice;
    *(ULONG *)((UCHAR *)filterDevice + DEVICE_OBJECT_FLAGS) &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}

/* The mouse win32k opens by this name gets its filter, if there is one of the
   name and it has none yet; `state` counts it. */
static void WatchMouse(const WCHAR *deviceName, EXPOINTER_STATE *state)
{
    UNICODE_STRING name;
    EXN_MOUSE *mouse;
    PVOID fileObject, topDevice;
    NTSTATUS status;

    RtlInitUnicodeString(&name, deviceName);
    mouse = FindMouse(&name);
    if (mouse != NULL && mouse->Filter != NULL) {
        state->MiceWatched++;
        return;
    }
    status = OpenMouse(&name, &fileObject, &topDevice);
    if (status == STATUS_OBJECT_NAME_NOT_FOUND) return;
    if (NT_SUCCESS(status)) {
        if (mouse == NULL) mouse = NumberMouse(&name);
        status = mouse != NULL ? AttachToMouse(mouse, topDevice) : STATUS_INSUFFICIENT_RESOURCES;
        ObfDereferenceObject(fileObject);
    }
    if (NT_SUCCESS(status)) state->MiceWatched++;
    else state->MiceUnwatched++;
}

/* Every mouse win32k reads. */
static void WatchAllMice(EXPOINTER_STATE *state)
{
    WCHAR legacyName[sizeof(kLegacyMouseDevice) / sizeof(WCHAR)], *names, *at;
    ULONG number;

    if (g_connectMultiplePorts != 0) {
        WatchMouse(kAllMiceDevice, state);
        return;
    }
    memcpy(legacyName, kLegacyMouseDevice, sizeof(legacyName));
    for (number = 0; number < LEGACY_MOUSE_DEVICES; number++) {
        legacyName[sizeof(legacyName) / sizeof(WCHAR) - 2] = (WCHAR)('0' + number);     /* the last digit */
        WatchMouse(legacyName, state);
    }
    if (!NT_SUCCESS(IoGetDeviceInterfaces(&kMouseInterface, NULL, 0, &names))) return;
    for (at = names; *at != 0; at += ExnWideLength(at) + 1) WatchMouse(at, state);
    ExFreePool(names);
}

/*----------------------------------------------------------------------------
 * The requests of ExUser (from exntos_procinfo.c, at PASSIVE_LEVEL in the
 * caller's context; `buffer` is the system buffer of both directions). Each
 * returns its status and the number of bytes it put into the buffer.
 *--------------------------------------------------------------------------*/
static NTSTATUS StartListening(PVOID fileObject, EXPOINTER_STATE *state)
{
    PVOID *mark = (PVOID *)((UCHAR *)fileObject + FILE_OBJECT_FS_CONTEXT2);
    NTSTATUS status = STATUS_SUCCESS;
    ULONG number;
    KIRQL oldIrql;

    KeWaitForSingleObject(&g_attachMutex, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    if (g_ring == NULL) {
        EXPOINTER_RECORD *ring = (EXPOINTER_RECORD *)ExAllocatePoolWithTag(
            NONPAGED_POOL, RING_RECORDS * sizeof(EXPOINTER_RECORD), EXN_POINTER_POOL_TAG);
        if (ring == NULL) status = STATUS_INSUFFICIENT_RESOURCES;
        oldIrql = KfAcquireSpinLock(&g_ringLock);
        g_ring = ring;
        KfReleaseSpinLock(&g_ringLock, oldIrql);
    }
    if (NT_SUCCESS(status)) {
        oldIrql = KfAcquireSpinLock(&g_ringLock);
        if (*mark != LISTENER_MARK) {
            *mark = LISTENER_MARK;
            g_listeners++;
        }
        KfReleaseSpinLock(&g_ringLock, oldIrql);
        WatchAllMice(state);
        /* The position and the mice still to be missed once, as they are at one
           and the same moment: every EXPOINTER_INPUT_MISSED from this position
           on is of one of these mice. */
        oldIrql = KfAcquireSpinLock(&g_ringLock);
        state->Position = g_position;
        for (number = 0; number < g_miceKnown; number++) {
            const EXN_POINTER_FILTER *filter = g_mice[number].Filter;
            if (filter != NULL && !filter->EverythingSeen) state->MiceNotSeenYet |= 1UL << number;
        }
        KfReleaseSpinLock(&g_ringLock, oldIrql);
    }
    KeReleaseMutex(&g_attachMutex, FALSE);
    return status;
}

/* The last handle of a listener's file object is closed (IRP_MJ_CLEANUP). */
void ExnPointerFileClosed(PVOID fileObject)
{
    PVOID *mark = (PVOID *)((UCHAR *)fileObject + FILE_OBJECT_FS_CONTEXT2);
    KIRQL oldIrql = KfAcquireSpinLock(&g_ringLock);
    if (*mark == LISTENER_MARK) {
        *mark = NULL;
        g_listeners--;
    }
    KfReleaseSpinLock(&g_ringLock, oldIrql);
}

/* The records from position `since` on, as many as fit. A position whose record
   has been overwritten, or one that never had one, stands for the oldest. */
static ULONG ReadRecords(ULONG since, EXPOINTER_ANSWER *answer, ULONG capacity)
{
    KIRQL oldIrql = KfAcquireSpinLock(&g_ringLock);
    ULONG waiting = g_position - since, index;
    if (waiting > g_recordsKept) waiting = g_recordsKept;
    since = g_position - waiting;
    answer->Count = waiting < capacity ? waiting : capacity;
    for (index = 0; index < answer->Count; index++, since++)
        memcpy(&answer->Records[index], &g_ring[since & (RING_RECORDS - 1)], sizeof(EXPOINTER_RECORD));
    answer->Position = since;
    KfReleaseSpinLock(&g_ringLock, oldIrql);
    return EXPOINTER_ANSWER_BYTES(answer->Count);
}

static NTSTATUS NameOfMouse(ULONG number, WCHAR *output, ULONG outputLength, ULONG *returned)
{
    NTSTATUS status = STATUS_NO_SUCH_DEVICE;
    KeWaitForSingleObject(&g_attachMutex, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    if (number < g_miceKnown) {
        *returned = g_mice[number].Name.MaximumLength;  /* with its end */
        status = *returned <= outputLength ? STATUS_SUCCESS : STATUS_BUFFER_TOO_SMALL;
        if (NT_SUCCESS(status)) memcpy(output, g_mice[number].Name.Buffer, *returned);
        else *returned = 0;
    }
    KeReleaseMutex(&g_attachMutex, FALSE);
    return status;
}

NTSTATUS ExnPointerDeviceControl(ULONG ioControlCode, PVOID buffer, ULONG inputLength, ULONG outputLength,
                                 PVOID fileObject, ULONG *returned)
{
    *returned = 0;
    switch (ioControlCode) {
    case IOCTL_EXPOINTER_START: {
        EXPOINTER_STATE state = { 0, 0, 0, 0 };
        NTSTATUS status;
        if (inputLength != 0 || outputLength < sizeof(state)) return STATUS_INVALID_PARAMETER;
        status = StartListening(fileObject, &state);
        if (!NT_SUCCESS(status)) return status;
        memcpy(buffer, &state, sizeof(state));
        *returned = sizeof(state);
        return STATUS_SUCCESS;
    }
    case IOCTL_EXPOINTER_READ: {
        ULONG since;
        if (inputLength != sizeof(EXPOINTER_READ_REQUEST) || outputLength < EXPOINTER_ANSWER_BYTES(1))
            return STATUS_INVALID_PARAMETER;
        since = ((const EXPOINTER_READ_REQUEST *)buffer)->Since;
        *returned = ReadRecords(since, (EXPOINTER_ANSWER *)buffer,
                                (outputLength - EXPOINTER_ANSWER_BYTES(0)) / sizeof(EXPOINTER_RECORD));
        return STATUS_SUCCESS;
    }
    case IOCTL_EXPOINTER_NAME:
        if (inputLength != sizeof(ULONG) || outputLength < sizeof(WCHAR)) return STATUS_INVALID_PARAMETER;
        return NameOfMouse(*(const ULONG *)buffer, (WCHAR *)buffer, outputLength, returned);
    default:
        return STATUS_INVALID_DEVICE_REQUEST;
    }
}

/* From DriverEntry, before \Device\ExNtos can be opened. ConnectMultiplePorts is
   read at the start of Windows, as the class driver and win32k read it: a change
   takes effect for all three with the next one. */
void ExnStartPointerInput(PVOID driverObject)
{
    HANDLE parameters;
    g_pointerDriver = driverObject;
    KeInitializeMutex(&g_attachMutex, 0);
    if (!NT_SUCCESS(ExnOpenKey(&parameters, kMouseClassParameters, KEY_QUERY_VALUE_ACCESS))) return;
    if (!ExnReadDword(parameters, kConnectMultiplePorts, &g_connectMultiplePorts)) g_connectMultiplePorts = 0;
    ZwClose(parameters);
}
