/*===========================================================================
  exntos_usbtransfer_hostdriver.c -- ExNtos.sys's USB transfers of any length
  (modules/exntos/exntos_usbtransfer.c) run on the build host, the kernel, a host
  controller's driver, a device and its driver played by this file. Built for
  32-bit x86 (the driver's x86 layouts hold) with AddressSanitizer;
  test/host/exntos_usbtransfer_hosttest.py builds and runs it.

  WHAT IS PLAYED HERE
  -------------------
    * the I/O manager: requests with stack locations, IofCallDriver,
      IofCompleteRequest and IoCancelIrp, written after their documented rules;
    * usbhub.sys: it passes a request on as it is, or with a completion routine of
      its own, and calls the module's IofCallDriver (taken from the import the
      module replaces);
    * the host controller's driver: a queue for each pipe, a limit of 64 KB, a
      cancel routine for what it holds, URB_FUNCTION_ABORT_PIPE. A piece completes
      at once or later, whole, short, or with an error;
    * the device: an OUT pipe that keeps every byte it gets in the order it gets
      them, and an IN pipe that sends numbered bytes in packets of any size;
    * a second processor: wherever the module holds no lock, anything may happen
      -- a piece completes, a request is sent, cancelled, or a pipe aborted
      (Meanwhile).

  WHAT MUST HOLD
  --------------
  Every request completes exactly once, its URB as the caller filled it but for
  the status and the bytes moved; the bytes are those of the device, in the order
  of the requests; no piece is longer than 64 KB, and none but a transfer's last
  one ends within a packet; a cancelled request, and after an abort every request of
  the pipe, completes without the device's help; no memory, and no mapping of a
  piece, is left over.

  Usage: exntos_usbtransfer_hostdriver <first seed> <seeds> <steps>
  Output: "PASS <name>" or "FAIL <name> <detail>", then
  "RESULT checks=<n> failures=<m>".
===========================================================================*/
#include "exntos.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*---------------------------------------------------------------------------
  Checks and chance.
---------------------------------------------------------------------------*/
static int  g_checks, g_failures;
static unsigned g_seed;
static unsigned long long g_random;

static void Fail(const char *name, long detail)
{
    printf("FAIL %s %ld (seed %u)\n", name, detail, g_seed);
    if (++g_failures > 20) exit(1);
}
#define MUST(condition, name, detail) do { g_checks++; if (!(condition)) Fail(name, (long)(detail)); } while (0)

static unsigned Chance(unsigned limit)                  /* 0 .. limit - 1 */
{
    g_random = g_random * 6364136223846793005ULL + 1442695040888963407ULL;
    return (unsigned)(g_random >> 33) % limit;
}
static int OneIn(unsigned count) { return Chance(count) == 0; }

/*---------------------------------------------------------------------------
  Memory: counted, and failing at times.
---------------------------------------------------------------------------*/
static long g_allocations, g_mappings;
static int  g_memoryFails;

PVOID __stdcall ExAllocatePoolWithTag(int poolType, ULONG bytes, ULONG tag)
{
    (void)tag;
    MUST(poolType == NONPAGED_POOL, "pool is not pageable", poolType);
    if (g_memoryFails && OneIn(8)) return NULL;
    g_allocations++;
    return malloc(bytes);
}
void __stdcall ExFreePool(PVOID pool) { g_allocations--; free(pool); }

/* MDL: the header's 28 bytes; the pages behind it are not played. */
typedef struct _FAKE_MDL {
    struct _FAKE_MDL *Next;
    USHORT Size;
    USHORT Flags;
    PVOID  Process;
    PVOID  MappedSystemAddress;
    PVOID  StartAddress;
    ULONG  ByteCount;
    ULONG  ByteOffset;
    ULONG  MostPages;                                   /* how many it has room for */
} FAKE_MDL;
#define FAKE_MDL_PARTIAL                0x0010
#define FAKE_MDL_PARTIAL_HAS_BEEN_MAPPED 0x0020
static ULONG PagesOf(ULONG address, ULONG bytes) { return ((address & 0xFFF) + bytes + 0xFFF) >> 12; }

PVOID __stdcall IoAllocateMdl(PVOID address, ULONG length, BOOLEAN isSecondary, BOOLEAN chargeQuota, PVOID irp)
{
    FAKE_MDL *mdl;
    (void)isSecondary; (void)chargeQuota; (void)irp;
    if (g_memoryFails && OneIn(8)) return NULL;
    mdl = (FAKE_MDL *)calloc(1, sizeof(*mdl));
    g_allocations++;
    mdl->StartAddress = (PVOID)((ULONG)address & ~0xFFFUL);
    mdl->ByteOffset = (ULONG)address & 0xFFF;
    mdl->ByteCount = length;
    mdl->MostPages = PagesOf((ULONG)address, length);
    return mdl;
}
void __stdcall MmBuildMdlForNonPagedPool(PVOID mdl) { ((FAKE_MDL *)mdl)->Flags |= 0x0004; }
void __stdcall MmUnmapLockedPages(PVOID address, PVOID mdl)
{
    FAKE_MDL *piece = (FAKE_MDL *)mdl;
    MUST((piece->Flags & FAKE_MDL_PARTIAL_HAS_BEEN_MAPPED) != 0 && piece->MappedSystemAddress == address, "unmapping what is mapped", piece->Flags);
    piece->Flags &= (USHORT)~FAKE_MDL_PARTIAL_HAS_BEEN_MAPPED;
    g_mappings--;
}
void __stdcall IoFreeMdl(PVOID mdl)
{
    MUST((((FAKE_MDL *)mdl)->Flags & FAKE_MDL_PARTIAL_HAS_BEEN_MAPPED) == 0, "a freed piece is not mapped", 0);
    g_allocations--;
    free(mdl);
}
void __stdcall IoBuildPartialMdl(PVOID sourceMdl, PVOID targetMdl, PVOID address, ULONG length)
{
    const FAKE_MDL *source = (const FAKE_MDL *)sourceMdl;
    FAKE_MDL *target = (FAKE_MDL *)targetMdl;
    ULONG start = (ULONG)source->StartAddress + source->ByteOffset;
    MUST((ULONG)address >= start && (ULONG)address + length <= start + source->ByteCount, "a piece lies in the buffer", length);
    MUST(length != 0 && PagesOf((ULONG)address, length) <= target->MostPages, "a piece has room for its pages", length);
    MUST((target->Flags & FAKE_MDL_PARTIAL_HAS_BEEN_MAPPED) == 0, "a piece is unmapped before it is built again", 0);
    target->StartAddress = (PVOID)((ULONG)address & ~0xFFFUL);
    target->ByteOffset = (ULONG)address & 0xFFF;
    target->ByteCount = length;
    target->Flags = FAKE_MDL_PARTIAL;
}
static UCHAR *AddressOf(const FAKE_MDL *mdl) { return (UCHAR *)mdl->StartAddress + mdl->ByteOffset; }

/*---------------------------------------------------------------------------
  The module's environment.
---------------------------------------------------------------------------*/
static void Meanwhile(void);
static int g_lockIsHeld;

KIRQL __fastcall KfAcquireSpinLock(KSPIN_LOCK *lock)
{
    (void)lock;
    MUST(!g_lockIsHeld, "the lock is not taken twice", 0);
    Meanwhile();
    g_lockIsHeld = 1;
    return 0;
}
void __fastcall KfReleaseSpinLock(KSPIN_LOCK *lock, KIRQL irql)
{
    (void)lock; (void)irql;
    g_lockIsHeld = 0;
    Meanwhile();
}

void __stdcall RtlInitUnicodeString(UNICODE_STRING *string, const WCHAR *text) { memset(string, 0, sizeof(*string)); string->Buffer = (WCHAR *)text; }
PVOID __stdcall MmGetSystemRoutineAddress(UNICODE_STRING *name) { (void)name; return (PVOID)0x1234; }
BOOLEAN ExnImageBuiltForWindowsXp(const UCHAR *imageBase, ULONG imageSize) { (void)imageBase; (void)imageSize; return FALSE; }
BOOLEAN ExnImageImports(PVOID imageBase, ULONG imageSize, PVOID routine) { (void)imageBase; (void)imageSize; return routine == (PVOID)0x1234; }
void ExnKeepLoadedUntilRestart(void) { }
typedef NTSTATUS (__fastcall *CALL_DRIVER)(PVOID deviceObject, PVOID irp);
static CALL_DRIVER g_callOfUsbd, g_callOfUsbhub;        /* the module's two IofCallDrivers */
static CALL_DRIVER *g_bound;
ULONG ExnReplaceImports(PVOID imageBase, ULONG imageSize, const EXN_IMPORT_BINDING *bindings, ULONG count)
{
    (void)imageBase; (void)imageSize; (void)count;
    *g_bound = (CALL_DRIVER)bindings->XpRoutine;
    return 1;
}

/*---------------------------------------------------------------------------
  Requests and the I/O manager.
---------------------------------------------------------------------------*/
typedef struct _LOCATION {                              /* IO_STACK_LOCATION */
    UCHAR Major, Minor, Flags, Control;
    PVOID Argument1, Argument2;
    ULONG ControlCode;
    PVOID Argument4, DeviceObject, FileObject;
    IO_COMPLETION_ROUTINE Routine;
    PVOID Context;
} LOCATION;
typedef char AssertLocationSize[sizeof(LOCATION) == IO_STACK_LOCATION_BYTES ? 1 : -1];
#define LOCATIONS 4
typedef struct _IRP {
    UCHAR    Bytes[0x70];
    LOCATION Locations[LOCATIONS];
} IRP;
#define FIELD(irp, offset, type) (*(type *)((UCHAR *)(irp) + (offset)))
#define CURRENT(irp)            FIELD(irp, IRP_CURRENT_STACK_LOCATION, LOCATION *)
#define STATUS_CANCELLED_       ((NTSTATUS)0xC0000120L)
#define STATUS_DATA_ERROR_      ((NTSTATUS)0xC000009CL)

typedef struct _URB {
    USHORT Length, Function;
    ULONG  Status;
    PVOID  DeviceHandle;
    ULONG  DriverFlags;
    PVOID  Pipe;
    ULONG  TransferFlags, TransferLength;
    PVOID  Buffer, Mdl, NextUrb;
    ULONG  Area[8];
} URB;

#define URB_FUNCTION_OPEN_ENDPOINT 0x3000               /* with the mark of usbd.sys */

static NTSTATUS HostControllerDispatch(IRP *irp);
#define HOST_CONTROLLER         ((PVOID)0x5550)

NTSTATUS __fastcall IofCallDriver(PVOID deviceObject, PVOID irp)
{
    MUST(!g_lockIsHeld, "no driver is called under the lock", 0);
    MUST(deviceObject == HOST_CONTROLLER, "the request goes to the host controller", 0);
    FIELD(irp, IRP_CURRENT_LOCATION, CHAR)--;
    CURRENT(irp)--;
    MUST(FIELD(irp, IRP_CURRENT_LOCATION, CHAR) > 0, "a stack location is left", FIELD(irp, IRP_CURRENT_LOCATION, CHAR));
    CURRENT(irp)->DeviceObject = deviceObject;
    return HostControllerDispatch((IRP *)irp);
}

static void RequestIsDone(IRP *irp);                    /* past its last stack location */

void __fastcall IofCompleteRequest(PVOID irp, CHAR boost)
{
    (void)boost;
    MUST(!g_lockIsHeld, "no request is completed under the lock", 0);
    MUST(FIELD(irp, IRP_CANCEL_ROUTINE, PVOID) == NULL, "a complete request has no cancel routine", 0);
    while (FIELD(irp, IRP_CURRENT_LOCATION, CHAR) <= FIELD(irp, IRP_STACK_COUNT, CHAR)) {
        LOCATION *location = CURRENT(irp);
        UCHAR control = location->Control;
        IO_COMPLETION_ROUTINE routine = location->Routine;
        PVOID context = location->Context;
        int hasLocation;
        FIELD(irp, IRP_PENDING_RETURNED, BOOLEAN) = (control & SL_PENDING_RETURNED) != 0;
        FIELD(irp, IRP_CURRENT_LOCATION, CHAR)++;
        CURRENT(irp)++;
        location->Minor = location->Flags = location->Control = 0;
        location->Argument1 = location->Argument2 = location->Argument4 = location->FileObject = NULL;
        location->ControlCode = 0;
        hasLocation = FIELD(irp, IRP_CURRENT_LOCATION, CHAR) <= FIELD(irp, IRP_STACK_COUNT, CHAR);
        if (routine != NULL && (control & ((FIELD(irp, IRP_IO_STATUS_STATUS, NTSTATUS) >= 0 ? SL_INVOKE_ON_SUCCESS : SL_INVOKE_ON_ERROR) |
                                           (FIELD(irp, IRP_CANCEL, BOOLEAN) ? SL_INVOKE_ON_CANCEL : 0))) != 0) {
            if (routine(hasLocation ? CURRENT(irp)->DeviceObject : NULL, irp, context) == STATUS_MORE_PROCESSING_REQUIRED) return;
        } else if (FIELD(irp, IRP_PENDING_RETURNED, BOOLEAN) && hasLocation) {
            CURRENT(irp)->Control |= SL_PENDING_RETURNED;
        }
    }
    RequestIsDone((IRP *)irp);
}

typedef void (__stdcall *CANCEL_ROUTINE)(PVOID deviceObject, PVOID irp);
static int g_cancelLockIsHeld;
void __stdcall IoReleaseCancelSpinLock(KIRQL irql) { MUST(irql == 7, "the cancel lock's IRQL comes back", irql); g_cancelLockIsHeld = 0; }
BOOLEAN __stdcall IoCancelIrp(PVOID irp)
{
    CANCEL_ROUTINE routine;
    MUST(!g_lockIsHeld, "nothing is cancelled under the lock", 0);
    FIELD(irp, IRP_CANCEL, BOOLEAN) = TRUE;
    routine = FIELD(irp, IRP_CANCEL_ROUTINE, CANCEL_ROUTINE);
    FIELD(irp, IRP_CANCEL_ROUTINE, PVOID) = NULL;
    if (routine == NULL) return FALSE;
    FIELD(irp, IRP_CANCEL_IRQL, KIRQL) = 7;
    g_cancelLockIsHeld = 1;
    routine(HOST_CONTROLLER, irp);
    MUST(!g_cancelLockIsHeld, "the cancel routine releases the cancel lock", 0);
    return TRUE;
}

/*---------------------------------------------------------------------------
  The device: two pipes.
---------------------------------------------------------------------------*/
#define PIPES                   3
#define MOST_HELD               64
typedef struct _PIPE {
    ULONG    Signature;                                 /* "PIPE", as usbd.sys's */
    UCHAR    Descriptor[8];
    int      IsIn;
    ULONG    PacketSize;
    unsigned long long NextByte;                        /* of the IN stream                 */
    unsigned LastTransfer;                              /* OUT: whose bytes came last, ...  */
    ULONG    LastOffset;                                /* ... and how far that one is      */
    IRP     *Held[MOST_HELD];                           /* the host controller's queue      */
    int      HeldCount;
    int      IsSending, IsAborting;                     /* the device's driver is at it     */
} PIPE;
static PIPE g_pipes[PIPES];

typedef struct _CLIENT_REQUEST {
    IRP       Irp;
    URB       Urb, Filled;
    PIPE     *Pipe;
    UCHAR    *Memory, *Buffer;
    FAKE_MDL *Mdl;
    unsigned  Number;                                   /* of the pipe's requests, in order */
    unsigned long long FirstByte;                       /* IN: of the stream, at its start  */
    ULONG     Length, Moved;                            /* what the device saw of it        */
    int       IsDone, IsCancelled, HubHasRoutine, HubRoutineRan, HasBegun, HasFailed;
    int       IsSent;                                   /* the call that sent it has returned      */
    int       IsAborted;                                /* its pipe was aborted after that         */
    int       MayBeAborted;                             /* ... or while it was being sent          */
    struct _CLIENT_REQUEST *Next;
} CLIENT_REQUEST;
static CLIENT_REQUEST *g_requests;                      /* not yet done, newest first */
static unsigned g_numbers[PIPES];
static unsigned long g_sent, g_longSent, g_pieces, g_shorts, g_errors, g_cancels, g_aborts;

static UCHAR OutByte(unsigned number, ULONG offset) { return (UCHAR)(number * 37 + offset + (offset >> 8) * 3); }
static UCHAR InByte(unsigned long long at)          { return (UCHAR)(at + (at >> 8) * 5); }

static CLIENT_REQUEST *RequestOf(IRP *irp) { return (CLIENT_REQUEST *)irp; }

static void RemoveHeld(PIPE *pipe, int index)
{
    memmove(&pipe->Held[index], &pipe->Held[index + 1], (size_t)(pipe->HeldCount - index - 1) * sizeof(pipe->Held[0]));
    pipe->HeldCount--;
}

static void __stdcall CancelHeld(PVOID deviceObject, PVOID irp)
{
    int p, i;
    (void)deviceObject;
    IoReleaseCancelSpinLock(FIELD(irp, IRP_CANCEL_IRQL, KIRQL));
    for (p = 0; p < PIPES; p++)
        for (i = 0; i < g_pipes[p].HeldCount; i++)
            if (g_pipes[p].Held[i] == irp) {
                URB *urb = (URB *)CURRENT(irp)->Argument1;
                RemoveHeld(&g_pipes[p], i);
                urb->Status = 0x00010000;
                urb->TransferLength = 0;
                FIELD(irp, IRP_IO_STATUS_STATUS, NTSTATUS) = STATUS_CANCELLED_;
                IofCompleteRequest(irp, 0);
                return;
            }
    Fail("the host controller has the request it cancels", 0);
}

/* The piece at the head of a pipe's queue is carried out. */
static void CompletePiece(PIPE *pipe)
{
    IRP *irp = pipe->Held[0];
    URB *urb = (URB *)CURRENT(irp)->Argument1;
    CLIENT_REQUEST *request = RequestOf(irp);
    ULONG length = urb->TransferLength, moved = length, k;
    FAKE_MDL *mdl = (FAKE_MDL *)urb->Mdl;
    UCHAR *buffer = mdl != NULL ? AddressOf(mdl) : (UCHAR *)urb->Buffer;
    int hasFailed = OneIn(40);

    if (FIELD(irp, IRP_CANCEL_ROUTINE, PVOID) == NULL) return;      /* it is being cancelled */
    FIELD(irp, IRP_CANCEL_ROUTINE, PVOID) = NULL;
    RemoveHeld(pipe, 0);
    if (mdl != NULL) MUST(mdl->ByteCount == length || mdl == request->Mdl, "the piece's MDL has its length", length);
    if (mdl != NULL && (mdl->Flags & FAKE_MDL_PARTIAL) != 0 && OneIn(3) && (mdl->Flags & FAKE_MDL_PARTIAL_HAS_BEEN_MAPPED) == 0) {
        mdl->Flags |= FAKE_MDL_PARTIAL_HAS_BEEN_MAPPED;             /* as uhcd.sys does for a packet across two pages */
        mdl->MappedSystemAddress = buffer;
        g_mappings++;
    }
    if ((pipe->IsIn ? OneIn(6) : hasFailed) && !OneIn(3)) moved = Chance(length + 1);     /* an error may also come with the last byte */
    if (!request->HasBegun) { request->HasBegun = 1; request->FirstByte = pipe->NextByte; }
    if (pipe->IsIn) {
        for (k = 0; k < moved; k++) buffer[k] = InByte(pipe->NextByte + k);
        pipe->NextByte += moved;
    } else {
        /* The bytes say whose they are and where they belong. */
        if (moved != 0 && request->Number != pipe->LastTransfer) {
            MUST(request->Number > pipe->LastTransfer, "OUT transfers keep their order", request->Number);
            pipe->LastTransfer = request->Number;
            pipe->LastOffset = 0;
        }
        for (k = 0; k < moved; k++)
            if (buffer[k] != OutByte(request->Number, pipe->LastOffset + k)) { Fail("OUT bytes arrive in order", (long)k); break; }
        pipe->LastOffset += moved;
    }
    request->Moved += moved;
    if (moved < length) g_shorts++;
    if (hasFailed) { g_errors++; request->HasFailed = 1; }
    urb->Status = hasFailed ? 0xC0000004UL : 0;
    urb->TransferLength = moved;
    FIELD(irp, IRP_IO_STATUS_STATUS, NTSTATUS) = hasFailed ? STATUS_DATA_ERROR_ : STATUS_SUCCESS;
    IofCompleteRequest(irp, 0);
}

static NTSTATUS HostControllerDispatch(IRP *irp)
{
    LOCATION *location = CURRENT(irp);
    URB *urb = (URB *)location->Argument1;
    PIPE *pipe = (PIPE *)urb->Pipe;
    CLIENT_REQUEST *request = RequestOf(irp);

    if (urb->Function == URB_FUNCTION_OPEN_ENDPOINT) return STATUS_SUCCESS;     /* CheckOpenEndpoint looks at it */
    Meanwhile();                                        /* the request is on its way */
    if (urb->Function == 2) {                           /* URB_FUNCTION_ABORT_PIPE: everything held, in order */
        while (pipe->HeldCount != 0) {
            IRP *held = pipe->Held[0];
            URB *heldUrb = (URB *)CURRENT(held)->Argument1;
            RemoveHeld(pipe, 0);
            FIELD(held, IRP_CANCEL_ROUTINE, PVOID) = NULL;
            heldUrb->Status = 0x00010000;
            heldUrb->TransferLength = 0;
            FIELD(held, IRP_IO_STATUS_STATUS, NTSTATUS) = STATUS_CANCELLED_;
            IofCompleteRequest(held, 0);
        }
        urb->Status = 0;
        FIELD(irp, IRP_IO_STATUS_STATUS, NTSTATUS) = STATUS_SUCCESS;
        IofCompleteRequest(irp, 0);
        return STATUS_SUCCESS;
    }
    g_pieces++;
    MUST(location->Major == 0x0F && location->ControlCode == 0x00220003, "the stack location is the caller's", location->Major);
    MUST(urb->Length == sizeof(URB) && urb->Function == 9 && urb->DeviceHandle == request->Filled.DeviceHandle &&
         urb->TransferFlags == request->Filled.TransferFlags && urb->DriverFlags == 0 && urb->Area[0] == 0, "the URB is the caller's", urb->Function);
    urb->DriverFlags = 2;                               /* the drivers leave their traces in it */
    urb->Area[0] = 0xDEAD;
    MUST(urb->TransferLength <= 0x10000, "no piece is longer than 64 KB", urb->TransferLength);
    if (request->Moved + urb->TransferLength < request->Length)
        MUST(urb->TransferLength % pipe->PacketSize == 0, "a piece in the middle has whole packets", urb->TransferLength);
    location->Control |= SL_PENDING_RETURNED;
    if (FIELD(irp, IRP_CANCEL, BOOLEAN)) {
        urb->Status = 0x00010000;
        urb->TransferLength = 0;
        FIELD(irp, IRP_IO_STATUS_STATUS, NTSTATUS) = STATUS_CANCELLED_;
        IofCompleteRequest(irp, 0);
        return STATUS_PENDING;
    }
    MUST(pipe->HeldCount < MOST_HELD, "the host controller's queue is long enough", pipe->HeldCount);
    pipe->Held[pipe->HeldCount++] = irp;
    FIELD(irp, IRP_CANCEL_ROUTINE, PVOID) = (PVOID)CancelHeld;
    if (pipe->HeldCount == 1 && OneIn(5)) CompletePiece(pipe);      /* before IofCallDriver returns */
    Meanwhile();
    return STATUS_PENDING;
}

/*---------------------------------------------------------------------------
  The device's driver, and usbhub.sys below it.
---------------------------------------------------------------------------*/
static NTSTATUS __stdcall HubRoutine(PVOID deviceObject, PVOID irp, PVOID context)
{
    (void)deviceObject;
    MUST(context == irp, "usbhub.sys's completion routine has its context", 0);
    RequestOf((IRP *)irp)->HubRoutineRan++;
    if (FIELD(irp, IRP_PENDING_RETURNED, BOOLEAN)) CURRENT(irp)->Control |= SL_PENDING_RETURNED;
    return STATUS_SUCCESS;
}

static void FreeRequest(CLIENT_REQUEST *request)
{
    CLIENT_REQUEST **link = &g_requests;
    while (*link != request) link = &(*link)->Next;
    *link = request->Next;
    free(request->Mdl);
    free(request->Memory);
    free(request);
}

static NTSTATUS __stdcall ClientRoutine(PVOID deviceObject, PVOID irp, PVOID context)
{
    CLIENT_REQUEST *request = (CLIENT_REQUEST *)context;
    const URB *urb = &request->Urb, *filled = &request->Filled;
    NTSTATUS status = FIELD(irp, IRP_IO_STATUS_STATUS, NTSTATUS);
    ULONG k;

    MUST(deviceObject == NULL && (PVOID)request == irp, "the driver's completion routine is called as the I/O manager calls it", 0);
    MUST(!request->IsDone, "a request completes once", request->Number);
    request->IsDone = 1;
    MUST(FIELD(irp, IRP_PENDING_RETURNED, BOOLEAN), "a request that was answered STATUS_PENDING says so", 0);
    MUST(!request->HubHasRoutine || request->HubRoutineRan == 1, "usbhub.sys's completion routine ran once", request->HubRoutineRan);
    MUST(urb->Buffer == filled->Buffer && urb->Mdl == filled->Mdl && urb->Pipe == filled->Pipe && urb->Length == filled->Length &&
         urb->Function == filled->Function && urb->TransferFlags == filled->TransferFlags, "the URB comes back as it was filled", 0);
    MUST(urb->TransferLength == request->Moved, "the URB says what was moved", urb->TransferLength);
    MUST((status == STATUS_DATA_ERROR_) == request->HasFailed, "an error ends the transfer, and its caller is told", status);
    if (status == STATUS_SUCCESS) {
        MUST(urb->Status == 0, "a successful request's URB says so", urb->Status);
        if (!request->Pipe->IsIn) MUST(request->Moved == request->Length, "an OUT transfer is carried out whole", request->Moved);
    } else if (status == STATUS_CANCELLED_) {
        MUST(urb->Status == 0x00010000, "a cancelled request's URB says so", urb->Status);
        MUST(request->IsCancelled || request->IsAborted || request->MayBeAborted, "nothing is cancelled unasked", 0);
    } else {
        MUST(urb->Status != 0, "a failed request's URB says so", status);
    }
    if (request->Pipe->IsIn)
        for (k = 0; k < request->Moved; k++)
            if (request->Buffer[k] != InByte(request->FirstByte + k)) { Fail("IN bytes are the device's, in order", (long)k); break; }
    FreeRequest(request);
    return STATUS_MORE_PROCESSING_REQUIRED;             /* the driver's own request */
}

static void RequestIsDone(IRP *irp) { (void)irp; Fail("the driver's completion routine keeps its request", 0); }

static LOCATION *PrepareIrp(IRP *irp, CHAR count)
{
    LOCATION *next;
    FIELD(irp, IRP_STACK_COUNT, CHAR) = count;
    FIELD(irp, IRP_CURRENT_LOCATION, CHAR) = (CHAR)(count + 1);
    CURRENT(irp) = irp->Locations + count;
    next = CURRENT(irp) - 1;
    next->Major = 0x0F;
    next->ControlCode = 0x00220003;
    return next;
}

/* usbhub.sys: the device object of the device's driver. */
static NTSTATUS CallHub(IRP *irp, int withRoutine)
{
    FIELD(irp, IRP_CURRENT_LOCATION, CHAR)--;
    CURRENT(irp)--;
    if (withRoutine) {                                  /* IoCopyCurrentIrpStackLocationToNext */
        LOCATION *next = CURRENT(irp) - 1;
        *next = *CURRENT(irp);
        next->Routine = HubRoutine;
        next->Context = irp;
        next->Control = SL_INVOKE_ALWAYS;
    } else {                                            /* IoSkipCurrentIrpStackLocation */
        FIELD(irp, IRP_CURRENT_LOCATION, CHAR)++;
        CURRENT(irp)++;
    }
    return g_callOfUsbhub(HOST_CONTROLLER, irp);
}

static void SendTransfer(PIPE *pipe)
{
    CLIENT_REQUEST *request = (CLIENT_REQUEST *)calloc(1, sizeof(*request));
    ULONG length = OneIn(2) ? Chance(0x10001) : OneIn(3) ? Chance(300) : 0x10000 * (1 + Chance(4)) + (OneIn(2) ? Chance(70000) : 0), offset = Chance(4096), k;
    LOCATION *next;

    request->Pipe = pipe;
    request->Number = ++g_numbers[pipe - g_pipes];
    request->Length = length;
    request->Memory = (UCHAR *)malloc(length + 2 * 4096 + 1);
    request->Buffer = (UCHAR *)(((ULONG)request->Memory + 4095) & ~4095UL) + offset;
    if (!pipe->IsIn) for (k = 0; k < length; k++) request->Buffer[k] = OutByte(request->Number, k);
    request->Urb.Length = sizeof(URB);
    request->Urb.Function = 9;
    request->Urb.DeviceHandle = (PVOID)0x7777;
    request->Urb.Pipe = pipe;
    request->Urb.TransferFlags = (ULONG)(pipe->IsIn ? 3 : 0);
    request->Urb.TransferLength = length;
    if (OneIn(2)) {
        request->Urb.Buffer = request->Buffer;
    } else {
        request->Mdl = (FAKE_MDL *)calloc(1, sizeof(FAKE_MDL));
        request->Mdl->StartAddress = (PVOID)((ULONG)request->Buffer & ~0xFFFUL);
        request->Mdl->ByteOffset = offset;
        request->Mdl->ByteCount = length;
        request->Urb.Mdl = request->Mdl;
    }
    request->Filled = request->Urb;
    request->Next = g_requests;
    g_requests = request;
    request->HubHasRoutine = OneIn(2);
    next = PrepareIrp(&request->Irp, request->HubHasRoutine ? 2 : 1);
    next->Argument1 = &request->Urb;
    next->Routine = ClientRoutine;
    next->Context = request;
    next->Control = SL_INVOKE_ALWAYS;
    request->MayBeAborted = pipe->IsAborting != 0;
    g_sent++;
    if (length > 0x10000) g_longSent++;
    {
        unsigned number = request->Number;
        NTSTATUS status;
        pipe->IsSending = 1;                            /* a driver sends a pipe's transfers one after another */
        status = CallHub(&request->Irp, request->HubHasRoutine);
        pipe->IsSending = 0;
        MUST(status == STATUS_PENDING, "a transfer is answered STATUS_PENDING", status);
        for (request = g_requests; request != NULL; request = request->Next)
            if (request->Pipe == pipe && request->Number == number) request->IsSent = 1;
    }
}

static NTSTATUS __stdcall AbortRoutine(PVOID deviceObject, PVOID irp, PVOID context)
{
    (void)deviceObject; (void)irp;
    *(int *)context = 1;
    return STATUS_MORE_PROCESSING_REQUIRED;
}
static void AbortPipe(PIPE *pipe)
{
    CLIENT_REQUEST *request;
    IRP irp;
    URB urb;
    LOCATION *next;
    int isDone = 0;
    memset(&irp, 0, sizeof(irp));
    memset(&urb, 0, sizeof(urb));
    for (request = g_requests; request != NULL; request = request->Next) {
        if (request->Pipe != pipe) continue;
        if (request->IsSent) request->IsAborted = 1; else request->MayBeAborted = 1;
    }
    urb.Length = 0x18;
    urb.Function = 2;
    urb.Pipe = pipe;
    next = PrepareIrp(&irp, 2);
    next->Argument1 = &urb;
    next->Routine = AbortRoutine;
    next->Context = &isDone;
    next->Control = SL_INVOKE_ALWAYS;
    g_aborts++;
    pipe->IsAborting++;
    CallHub(&irp, 0);
    pipe->IsAborting--;
    MUST(isDone && urb.Status == 0, "the abort itself goes to the host controller", 0);
}

static void CancelTransfer(void)
{
    CLIENT_REQUEST *request = g_requests;
    unsigned steps = Chance(6);
    while (request != NULL && request->Next != NULL && steps-- != 0) request = request->Next;
    if (request == NULL || request->IsDone || request->IsCancelled) return;
    request->IsCancelled = 1;
    g_cancels++;
    IoCancelIrp(&request->Irp);                         /* the request may be gone now */
}

static int Outstanding(const PIPE *pipe)
{
    const CLIENT_REQUEST *request;
    int count = 0;
    for (request = g_requests; request != NULL; request = request->Next) if (request->Pipe == pipe) count++;
    return count;
}

/*---------------------------------------------------------------------------
  The other processor, and the run.
---------------------------------------------------------------------------*/
static int g_depth;

static void DoSomething(void)
{
    PIPE *pipe = &g_pipes[Chance(PIPES)];
    unsigned what = Chance(100);
    if (what < 45) { if (pipe->HeldCount != 0) CompletePiece(pipe); }
    else if (what < 85) { if (Outstanding(pipe) < 12 && !pipe->IsSending) SendTransfer(pipe); }
    else if (what < 95) CancelTransfer();
    else AbortPipe(pipe);
}

static void Meanwhile(void)
{
    if (g_lockIsHeld || g_cancelLockIsHeld || g_depth >= 3 || !OneIn(12)) return;
    g_depth++;
    DoSomething();
    g_depth--;
}

/* Nothing runs any more: what was cancelled or aborted must be over, without the device. */
static void CheckQuiet(void)
{
    const CLIENT_REQUEST *request;
    for (request = g_requests; request != NULL; request = request->Next) {
        MUST(!request->IsCancelled, "a cancelled request is over", request->Number);
        MUST(!request->IsAborted, "a request of an aborted pipe is over", request->Number);
    }
}

static void Run(unsigned steps)
{
    unsigned step, p;
    unsigned long long guard = 0;
    for (p = 0; p < PIPES; p++) {
        static const USHORT packetSizes[] = { 64, 8, 16, 32, 64, 10 };
        PIPE *pipe = &g_pipes[p];
        memset(pipe, 0, sizeof(*pipe));
        pipe->Signature = 0x45504950;
        pipe->IsIn = p != 0;
        pipe->PacketSize = packetSizes[Chance(6)];
        pipe->Descriptor[0] = 7;
        pipe->Descriptor[1] = 5;
        pipe->Descriptor[2] = (UCHAR)(pipe->IsIn ? 0x81 + p : 0x01);
        pipe->Descriptor[3] = (UCHAR)(p == 2 ? 3 : 2);
        pipe->Descriptor[4] = (UCHAR)pipe->PacketSize;
        g_numbers[p] = 0;
    }
    g_memoryFails = OneIn(4);
    for (step = 0; step < steps; step++) { DoSomething(); CheckQuiet(); }
    g_depth = 3;                                        /* nobody sends any more */
    while (g_requests != NULL && guard++ < 1000000) {
        PIPE *pipe = &g_pipes[Chance(PIPES)];
        if (pipe->HeldCount != 0) CompletePiece(pipe);
    }
    g_depth = 0;
    MUST(g_requests == NULL, "every request completes", 0);
    MUST(g_allocations == 0, "no memory is left over", g_allocations);
    MUST(g_mappings == 0, "no mapping is left over", g_mappings);
}

/* The limits of the pipes that are opened. */
static void CheckOpenEndpoint(void)
{
    static const struct { UCHAR Type; USHORT Packet; ULONG Asked, Expected; const char *Name; } kCases[] = {
        { 2, 64, 4096, 0x10000, "a bulk pipe is opened with 64 KB" },
        { 3, 8, 4096, 0x10000, "an interrupt pipe is opened with 64 KB" },
        { 2, 64, 0x400000, 0x10000, "also one whose driver asked for more" },
        { 0, 64, 4096, 4096, "a control pipe keeps its limit" },
        { 1, 1023, 4096, 255 * 1023, "an isochronous pipe takes 255 packets" },
        { 1, 100, 0x100000, 0x100000, "or what its driver asked for" },
    };
    unsigned i;
    for (i = 0; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
        struct { USHORT Length, Function; ULONG Status; PVOID Device; ULONG Flags; USHORT Address, EndpointFlags; const UCHAR *Descriptor; ULONG Limit; PVOID Endpoint; ULONG Offset; } urb;
        UCHAR descriptor[8] = { 7, 5, 0x81, kCases[i].Type, (UCHAR)kCases[i].Packet, (UCHAR)(kCases[i].Packet >> 8), 1, 0 };
        IRP irp;
        LOCATION *next;
        memset(&irp, 0, sizeof(irp));
        memset(&urb, 0, sizeof(urb));
        urb.Length = 36;
        urb.Function = URB_FUNCTION_OPEN_ENDPOINT;
        urb.Descriptor = descriptor;
        urb.Limit = kCases[i].Asked;
        next = PrepareIrp(&irp, 1);
        next->Argument1 = &urb;
        next->Major = 0x0F;
        g_callOfUsbd(HOST_CONTROLLER, &irp);
        MUST(urb.Limit == kCases[i].Expected, kCases[i].Name, urb.Limit);
    }
}

int main(int count, char **arguments)
{
    unsigned first = count > 1 ? (unsigned)atoi(arguments[1]) : 1, seeds = count > 2 ? (unsigned)atoi(arguments[2]) : 200,
             steps = count > 3 ? (unsigned)atoi(arguments[3]) : 300, seed;
    int before;
    g_bound = &g_callOfUsbd;
    ExnBindUsbDriver(NULL, 0);
    g_bound = &g_callOfUsbhub;
    ExnBindUsbHubDriver(NULL, 0);
    MUST(g_callOfUsbd != NULL && g_callOfUsbhub != NULL, "both drivers are bound", 0);
    CheckOpenEndpoint();
    if (g_failures == 0) printf("PASS the limits of the pipes that are opened\n");
    for (seed = first; seed < first + seeds; seed++) {
        g_seed = seed;
        g_random = seed * 0x9E3779B97F4A7C15ULL + 12345;
        Chance(2);
        before = g_failures;
        Run(steps);
        if (g_failures != before) break;
    }
    if (g_failures == 0) printf("PASS %lu transfers, %lu of them long, in %lu pieces: %lu short, %lu errors, %lu cancelled, %lu aborts\n",
                                g_sent, g_longSent, g_pieces, g_shorts, g_errors, g_cancels, g_aborts);
    printf("RESULT checks=%d failures=%d\n", g_checks, g_failures);
    return g_failures > 255 ? 255 : g_failures;
}
