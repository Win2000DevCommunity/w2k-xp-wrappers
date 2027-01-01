/*============================================================================
 * exntos_usbtransfer.c -- Windows XP's USB transfers: a pipe takes a transfer of
 *                         any length, whatever its driver once said it would
 *                         send.
 *
 * WHY
 * ---
 * A USB driver describes each pipe it wants to Windows, with a field
 * MaximumTransferSize. On Windows 2000 that is a limit: a longer transfer is
 * refused with USBD_STATUS_INVALID_PARAMETER. Its default, which Microsoft's
 * helper routines fill in, is one page, 4096 bytes. Windows XP does not look at
 * the field any more: its USB port driver cuts a long transfer into pieces of 64
 * KB. Drivers written since then leave the default alone and send what they like,
 * and on Windows 2000 the first transfer of more than 4096 bytes fails.
 * Microsoft's Kernel-Mode Driver Framework does so and, over it, WinUSB (up to
 * 256 KB at once), and with WinUSB every USB driver made with the User-Mode
 * Driver Framework.
 *
 * WHY THE LIMIT CANNOT SIMPLY BE LIFTED
 * -------------------------------------
 * Windows 2000's USB 1.1 drivers, uhcd.sys and openhci.sys, learn of each pipe
 * from usbd.sys: a request "open endpoint" with the limit in it. openhci.sys
 * measures by it how many transfer descriptors it keeps ready, but never makes
 * more than 64 at a time (000106D6): with a limit of a megabyte a transfer of
 * that length finds the list empty, and Windows stops with a blue screen (seen
 * with four megabytes). uhcd.sys counts the packets of a transfer in 16 bits.
 * Windows 2000's own disk driver asks for 64 KB, which both are good at.
 *
 * WHAT THIS FILE DOES
 * -------------------
 * What Windows XP does, in front of Windows 2000's drivers, which stay as they
 * are on the disk and in memory but for the address of IofCallDriver in the
 * import address tables of two of them:
 *
 *   usbd.sys    An "open endpoint" request for a bulk or interrupt pipe goes on
 *               with a limit of 64 KB (OpenEndpoint). An isochronous pipe gets
 *               what the longest isochronous transfer can have, 255 packets.
 *               Control pipes keep their limit, which Windows XP has too. The
 *               pipe's description, which the driver gets back, still says 4096,
 *               as on Windows XP.
 *   usbhub.sys  Every transfer of a USB device's driver passes through it on its
 *               way to the host controller's driver. One of more than 64 KB is
 *               carried out in pieces, one after another (CallHostController).
 *
 * (A USB 2.0 controller has usbport.sys, which Service Pack 4 took from Windows
 * XP, with Windows XP's rule. It does not come here.)
 *
 * HOW A LONG TRANSFER IS CARRIED OUT
 * ----------------------------------
 * The caller's own request goes to the host controller's driver again and again,
 * each time with the next 64 KB of the buffer, described by a partial MDL. Its
 * completion routine, in the stack location the caller has filled, is replaced
 * meanwhile (PieceIsComplete); after the last piece it is called as the I/O
 * manager would call it. The caller sees one transfer, with the sum of the bytes.
 *
 *   - A piece that comes back with fewer bytes than asked for ends the transfer:
 *     the device has sent a short packet. So the next piece may only be sent when
 *     the one before is complete. An error ends the transfer too, with the bytes
 *     up to there.
 *   - Transfers of a pipe are carried out in the order they come. While a long
 *     one is under way, later ones of the same pipe, long or short, wait behind it
 *     (g_transfers). A waiting request can be cancelled (CancelWaiting); the one
 *     under way is with the host controller's driver, which cancels its piece.
 *   - URB_FUNCTION_ABORT_PIPE ends the transfers of a pipe. The host controller's
 *     driver knows only the piece it has. So the transfers here are marked first
 *     (AbortTransfers); a marked one sends no piece any more, and if one was on its
 *     way at that moment it is cancelled (SendPiece).
 *
 * At most one processor works on a transfer at any time: the one that sends a
 * piece, or the one on which a piece completes after that. Where the two meet, the
 * flags under g_transfersLock decide.
 *============================================================================*/
#include "exntos.h"

#define IOCTL_INTERNAL_USB_SUBMIT_URB   0x00220003UL    /* usbioctl.h: a request to a USB driver */

/* usb.h. Pointers are as long as a ULONG here. */
#define URB_FUNCTION_ABORT_PIPE         0x0002
#define URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER 0x0009
#define USBD_STATUS_SUCCESS             0x00000000UL
#define USBD_STATUS_CANCELED            0x00010000UL
#define USBD_STATUS_NO_MEMORY           0x80000100UL

typedef struct _EXN_URB_TRANSFER {                      /* _URB_BULK_OR_INTERRUPT_TRANSFER             */
    USHORT Length;
    USHORT Function;
    ULONG  Status;
    PVOID  DeviceHandle;
    ULONG  DriverFlags;
    PVOID  Pipe;                                        /* in every request for a pipe                 */
    ULONG  TransferFlags;
    ULONG  TransferLength;                              /* before: the buffer's; after: what has moved */
    PVOID  Buffer;
    PVOID  Mdl;                                         /* the buffer, when it is not NULL             */
    PVOID  NextUrb;
    ULONG  HostControllerArea[8];
} EXN_URB_TRANSFER;
typedef char AssertTransferSize[sizeof(EXN_URB_TRANSFER) == 0x48 ? 1 : -1];

/* The URB by which Windows 2000's usbd.sys has the host controller's driver open a pipe's
   endpoint (usbd.sys 5.0.2195.6658, 00013186; uhcd.sys 0001153C and openhci.sys 00010B6E
   read it at the same offsets). */
#define URB_FUNCTION_HCD_OPEN_ENDPOINT  0x1000
#define URB_FUNCTION_FROM_USBD          0x2000          /* usbd.sys marks its own requests with this bit */
typedef struct _EXN_URB_OPEN_ENDPOINT {
    USHORT       Length;
    USHORT       Function;
    ULONG        Status;
    PVOID        DeviceHandle;
    ULONG        Flags;
    USHORT       DeviceAddress;
    USHORT       EndpointFlags;
    const UCHAR *EndpointDescriptor;                    /* as the device sent it          */
    ULONG        MaximumTransferSize;
    PVOID        Endpoint;                              /* the answer ...                 */
    ULONG        ScheduleOffset;                        /* ... of the controller's driver */
} EXN_URB_OPEN_ENDPOINT;
typedef char AssertOpenEndpointSize[sizeof(EXN_URB_OPEN_ENDPOINT) == 36 ? 1 : -1];

/* The endpoint descriptor (USB 1.1 specification, 9.6.4). */
#define ENDPOINT_DESCRIPTOR_BYTES       7
#define ENDPOINT_DESCRIPTOR_TYPE        5
#define DESCRIPTOR_LENGTH               0
#define DESCRIPTOR_TYPE                 1
#define DESCRIPTOR_ATTRIBUTES           3
#define ENDPOINT_TYPE_MASK              0x03
#define ENDPOINT_TYPE_CONTROL           0x00
#define ENDPOINT_TYPE_ISOCHRONOUS       0x01
#define DESCRIPTOR_PACKET_SIZE          4               /* USHORT, not aligned */
#define PACKET_SIZE_MASK                0x07FF

/* What a USBD_PIPE_HANDLE of Windows 2000's usbd.sys points at: the word "PIPE", then the
   endpoint's descriptor (00013186). */
#define PIPE_SIGNATURE                  0x45504950UL
typedef struct _EXN_USBD_PIPE {
    ULONG Signature;
    UCHAR EndpointDescriptor[ENDPOINT_DESCRIPTOR_BYTES + 1];
} EXN_USBD_PIPE;

/* The longest piece: that of Windows XP's port driver for USB 1.1 controllers. */
#define LONGEST_PIECE_BYTES             0x10000UL
/* The longest isochronous transfer at full speed (Windows XP, _USBPORT_IsochTransfer). */
#define ISOCHRONOUS_PACKETS             255

/* MDL (x86). */
#define MDL_FLAGS                       0x06            /* USHORT */
#define MDL_PARTIAL_HAS_BEEN_MAPPED     0x0020
#define MDL_MAPPED_SYSTEM_ADDRESS       0x0C
#define MDL_START_ADDRESS               0x10
#define MDL_BYTE_OFFSET                 0x18
#define PAGE_BYTES                      0x1000UL

#define STACK_DEVICE_OBJECT             0x14            /* IO_STACK_LOCATION.DeviceObject */
#define STATUS_CANCELLED                ((NTSTATUS)0xC0000120L)
#define USB_TRANSFER_POOL_TAG           0x62557845UL    /* "ExUb" (shown reversed in pool dumps) */

__declspec(dllimport) NTSTATUS __fastcall IofCallDriver(PVOID deviceObject, PVOID irp);
__declspec(dllimport) BOOLEAN  __stdcall IoCancelIrp(PVOID irp);
__declspec(dllimport) void     __stdcall IoReleaseCancelSpinLock(KIRQL irql);
__declspec(dllimport) PVOID    __stdcall IoAllocateMdl(PVOID address, ULONG length, BOOLEAN isSecondary, BOOLEAN chargeQuota, PVOID irp);
__declspec(dllimport) void     __stdcall IoBuildPartialMdl(PVOID sourceMdl, PVOID targetMdl, PVOID address, ULONG length);
__declspec(dllimport) void     __stdcall IoFreeMdl(PVOID mdl);
__declspec(dllimport) void     __stdcall MmBuildMdlForNonPagedPool(PVOID mdl);
__declspec(dllimport) void     __stdcall MmUnmapLockedPages(PVOID baseAddress, PVOID mdl);

/* A transfer carried out here: a long one, or one that came while a long one of its pipe was
   under way. */
typedef struct _EXN_TRANSFER {
    LIST_ENTRY        Link;                             /* in g_transfers                              */
    PVOID             Pipe;
    PVOID             HostController;                   /* the device object the request is for        */
    PVOID             Irp;
    EXN_URB_TRANSFER *Urb;                              /* the caller's, filled anew for each piece    */
    EXN_URB_TRANSFER  CallersUrb;                       /* ... as the caller filled it                 */
    UCHAR             CallersLocation[IO_STACK_LOCATION_BYTES];     /* the request's stack location    */
    PVOID             WholeMdl;                         /* of a long transfer: the caller's buffer ... */
    PVOID             PieceMdl;                         /* ... and the part of it under way            */
    BOOLEAN           OwnsWholeMdl;
    ULONG             LongestPiece;                     /* a whole number of packets                   */
    ULONG             PieceLength;                      /* of the piece under way                      */
    ULONG             Transferred;                      /* by the pieces before it                     */
    /* under g_transfersLock */
    BOOLEAN           IsWaiting;                        /* behind another transfer of its pipe         */
    BOOLEAN           IsAborted;                        /* its pipe has been aborted                   */
    BOOLEAN           IsBeingSent;                      /* SendPiece has not done with the piece yet   */
    BOOLEAN           IsBack;                           /* the piece is complete                       */
} EXN_TRANSFER;

static KSPIN_LOCK    g_transfersLock;
static LIST_ENTRY    g_transfers = { &g_transfers, &g_transfers };  /* of all pipes, in the order they came */
static volatile LONG g_transferCount;                   /* in the list: most of the time 0 */
static BOOLEAN       g_longTransfersAreCut;             /* usbhub.sys calls CallHostController */

/*----------------------------------------------------------------------------
 * Requests (IRP, IO_STACK_LOCATION).
 *--------------------------------------------------------------------------*/
static UCHAR *CurrentLocationOf(PVOID irp) { return *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION); }
static UCHAR *NextLocationOf(PVOID irp)    { return CurrentLocationOf(irp) - IO_STACK_LOCATION_BYTES; }
static NTSTATUS StatusOf(PVOID irp)        { return *(const NTSTATUS *)((const UCHAR *)irp + IRP_IO_STATUS_STATUS); }
static BOOLEAN IsCancelled(PVOID irp)      { return *(const volatile BOOLEAN *)((const UCHAR *)irp + IRP_CANCEL); }

static void SetStatus(PVOID irp, NTSTATUS status)
{
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = status;
    *(ULONG *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = 0;
}

/* IoSetCancelRoutine: the routine there was. Whoever takes the routine away has the request. */
static PVOID ExchangeCancelRoutine(PVOID irp, PVOID routine)
{
    return (PVOID)(ULONG_PTR)InterlockedExchange((volatile LONG *)((UCHAR *)irp + IRP_CANCEL_ROUTINE), (LONG)(ULONG_PTR)routine);
}

/* The request is complete for its caller, who was answered STATUS_PENDING: what the I/O
   manager does when it comes to the stack location the caller has filled. */
static void CompleteForCaller(PVOID irp, const UCHAR *callersLocation)
{
    IO_COMPLETION_ROUTINE routine = *(IO_COMPLETION_ROUTINE const *)(callersLocation + STACK_COMPLETION_ROUTINE);
    BOOLEAN hasLocation = *(const CHAR *)((const UCHAR *)irp + IRP_CURRENT_LOCATION) <= *(const CHAR *)((const UCHAR *)irp + IRP_STACK_COUNT);
    UCHAR control = callersLocation[STACK_CONTROL];

    *((UCHAR *)irp + IRP_PENDING_RETURNED) = TRUE;
    if (routine != NULL && ((control & (NT_SUCCESS(StatusOf(irp)) ? SL_INVOKE_ON_SUCCESS : SL_INVOKE_ON_ERROR)) != 0 ||
                            ((control & SL_INVOKE_ON_CANCEL) != 0 && IsCancelled(irp)))) {
        PVOID device = hasLocation ? *(PVOID *)(CurrentLocationOf(irp) + STACK_DEVICE_OBJECT) : NULL;
        if (routine(device, irp, *(PVOID const *)(callersLocation + STACK_COMPLETION_CONTEXT)) == STATUS_MORE_PROCESSING_REQUIRED) return;
    } else if (hasLocation) {
        CurrentLocationOf(irp)[STACK_CONTROL] |= SL_PENDING_RETURNED;
    }
    IofCompleteRequest(irp, IO_NO_INCREMENT);
}

/*----------------------------------------------------------------------------
 * A transfer's memory.
 *--------------------------------------------------------------------------*/
static void UnmapPiece(PVOID mdl)                       /* MmPrepareMdlForReuse */
{
    if ((*(const USHORT *)((const UCHAR *)mdl + MDL_FLAGS) & MDL_PARTIAL_HAS_BEEN_MAPPED) != 0)
        MmUnmapLockedPages(*(PVOID *)((UCHAR *)mdl + MDL_MAPPED_SYSTEM_ADDRESS), mdl);
}

static void FreeTransfer(EXN_TRANSFER *transfer)
{
    if (transfer->PieceMdl != NULL) {
        UnmapPiece(transfer->PieceMdl);
        IoFreeMdl(transfer->PieceMdl);
    }
    if (transfer->OwnsWholeMdl) IoFreeMdl(transfer->WholeMdl);
    ExFreePool(transfer);
}

static EXN_TRANSFER *MakeTransfer(PVOID hostController, PVOID irp, EXN_URB_TRANSFER *urb)
{
    const EXN_USBD_PIPE *pipe = (const EXN_USBD_PIPE *)urb->Pipe;
    ULONG packetSize = *(const USHORT *)(pipe->EndpointDescriptor + DESCRIPTOR_PACKET_SIZE) & PACKET_SIZE_MASK;
    EXN_TRANSFER *transfer = (EXN_TRANSFER *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*transfer), USB_TRANSFER_POOL_TAG);

    if (transfer == NULL) return NULL;
    memset(transfer, 0, sizeof(*transfer));
    transfer->Pipe = urb->Pipe;
    transfer->HostController = hostController;
    transfer->Irp = irp;
    transfer->Urb = urb;
    transfer->CallersUrb = *urb;
    memcpy(transfer->CallersLocation, NextLocationOf(irp), IO_STACK_LOCATION_BYTES);
    transfer->LongestPiece = LONGEST_PIECE_BYTES / packetSize * packetSize;
    if (urb->TransferLength <= transfer->LongestPiece) return transfer;     /* sent as it is */

    transfer->WholeMdl = urb->Mdl;
    if (transfer->WholeMdl == NULL) {
        transfer->WholeMdl = IoAllocateMdl(urb->Buffer, urb->TransferLength, FALSE, FALSE, NULL);
        transfer->OwnsWholeMdl = transfer->WholeMdl != NULL;
        if (transfer->OwnsWholeMdl) MmBuildMdlForNonPagedPool(transfer->WholeMdl);
    }
    /* A piece that begins at the last byte of a page touches the most pages. */
    transfer->PieceMdl = IoAllocateMdl((PVOID)(ULONG_PTR)(PAGE_BYTES - 1), LONGEST_PIECE_BYTES, FALSE, FALSE, NULL);
    if (transfer->WholeMdl == NULL || transfer->PieceMdl == NULL) {
        FreeTransfer(transfer);
        return NULL;
    }
    return transfer;
}

/*----------------------------------------------------------------------------
 * Carrying a transfer out.
 *--------------------------------------------------------------------------*/
static NTSTATUS __stdcall PieceIsComplete(PVOID deviceObject, PVOID irp, PVOID context);

/* The caller's request and URB, filled for the next piece. */
static void FillPiece(EXN_TRANSFER *transfer)
{
    EXN_URB_TRANSFER *urb = transfer->Urb;
    UCHAR *location = NextLocationOf(transfer->Irp);
    ULONG remaining = transfer->CallersUrb.TransferLength - transfer->Transferred;

    *urb = transfer->CallersUrb;
    transfer->PieceLength = remaining < transfer->LongestPiece ? remaining : transfer->LongestPiece;
    if (transfer->PieceMdl != NULL) {
        const UCHAR *whole = (const UCHAR *)transfer->WholeMdl;
        UnmapPiece(transfer->PieceMdl);
        IoBuildPartialMdl(transfer->WholeMdl, transfer->PieceMdl,
                          *(UCHAR *const *)(whole + MDL_START_ADDRESS) + *(const ULONG *)(whole + MDL_BYTE_OFFSET) + transfer->Transferred,
                          transfer->PieceLength);
        urb->TransferLength = transfer->PieceLength;
        urb->Buffer = NULL;
        urb->Mdl = transfer->PieceMdl;
    }
    memcpy(location, transfer->CallersLocation, IO_STACK_LOCATION_BYTES);
    *(PVOID *)(location + STACK_COMPLETION_ROUTINE) = (PVOID)PieceIsComplete;
    *(PVOID *)(location + STACK_COMPLETION_CONTEXT) = transfer;
    location[STACK_CONTROL] = SL_INVOKE_ALWAYS;
    SetStatus(transfer->Irp, STATUS_SUCCESS);
    *((UCHAR *)transfer->Irp + IRP_PENDING_RETURNED) = FALSE;
}

/* Sends the next piece. TRUE: it is complete already, or the transfer ends without it, and
   the caller goes on. FALSE: PieceIsComplete goes on, and the transfer is no longer the
   caller's. */
static BOOLEAN SendPiece(EXN_TRANSFER *transfer)
{
    BOOLEAN isBack;
    KIRQL irql;

    FillPiece(transfer);
    irql = KfAcquireSpinLock(&g_transfersLock);
    isBack = transfer->IsAborted || IsCancelled(transfer->Irp);
    transfer->IsBack = FALSE;
    transfer->IsBeingSent = !isBack;
    KfReleaseSpinLock(&g_transfersLock, irql);
    if (isBack) {
        SetStatus(transfer->Irp, STATUS_CANCELLED);
        transfer->Urb->Status = USBD_STATUS_CANCELED;
        transfer->Urb->TransferLength = 0;
        return TRUE;
    }

    IofCallDriver(transfer->HostController, transfer->Irp);

    irql = KfAcquireSpinLock(&g_transfersLock);
    if (transfer->IsAborted && !transfer->IsBack) {
        /* The pipe was aborted while the piece was on its way, which may have been too late for
           the host controller's driver to see it. The request stays valid: as long as the
           piece is being sent, PieceIsComplete leaves it here. */
        KfReleaseSpinLock(&g_transfersLock, irql);
        IoCancelIrp(transfer->Irp);
        irql = KfAcquireSpinLock(&g_transfersLock);
    }
    isBack = transfer->IsBack;
    transfer->IsBeingSent = FALSE;
    KfReleaseSpinLock(&g_transfersLock, irql);
    return isBack;
}

/* The piece is complete: what it has moved is counted; whether another one follows. */
static BOOLEAN HasMore(EXN_TRANSFER *transfer)
{
    const EXN_URB_TRANSFER *urb = transfer->Urb;
    ULONG moved = urb->TransferLength < transfer->PieceLength ? urb->TransferLength : transfer->PieceLength;
    transfer->Transferred += moved;
    return NT_SUCCESS(StatusOf(transfer->Irp)) && urb->Status == USBD_STATUS_SUCCESS && moved == transfer->PieceLength &&
           transfer->Transferred < transfer->CallersUrb.TransferLength;
}

/* A transfer leaves the list (g_transfersLock is held). Returns the one whose turn it is now,
   which the caller carries out: when none of the pipe is under way, the one that has waited
   longest. A waiting one without its cancel routine is being cancelled: CancelWaiting takes it
   out, and then comes here too. */
static EXN_TRANSFER *TakeOut(EXN_TRANSFER *transfer)
{
    EXN_TRANSFER *next = NULL;
    LIST_ENTRY *link;
    transfer->Link.Blink->Flink = transfer->Link.Flink;
    transfer->Link.Flink->Blink = transfer->Link.Blink;
    InterlockedDecrement(&g_transferCount);
    for (link = g_transfers.Flink; link != &g_transfers; link = link->Flink)
        if (((EXN_TRANSFER *)link)->Pipe == transfer->Pipe && !((EXN_TRANSFER *)link)->IsWaiting) return NULL;
    for (link = g_transfers.Flink; link != &g_transfers && next == NULL; link = link->Flink)
        if (((EXN_TRANSFER *)link)->Pipe == transfer->Pipe && ExchangeCancelRoutine(((EXN_TRANSFER *)link)->Irp, NULL) != NULL)
            next = (EXN_TRANSFER *)link;
    if (next != NULL) next->IsWaiting = FALSE;
    return next;
}

/* The caller has its URB back with what was transferred, and then its request. */
static void CompleteTransfer(EXN_TRANSFER *transfer, ULONG usbStatus)
{
    UCHAR callersLocation[IO_STACK_LOCATION_BYTES];
    PVOID irp = transfer->Irp;
    *transfer->Urb = transfer->CallersUrb;
    transfer->Urb->Status = usbStatus;
    transfer->Urb->TransferLength = transfer->Transferred;
    memcpy(callersLocation, transfer->CallersLocation, IO_STACK_LOCATION_BYTES);
    FreeTransfer(transfer);                             /* the caller may free its buffer now */
    CompleteForCaller(irp, callersLocation);
}

/* Carries the transfer out as far as it goes without waiting, and then those that wait
   behind it. `pieceIsBack`: a piece of it has just completed. */
static void CarryOut(EXN_TRANSFER *transfer, BOOLEAN pieceIsBack)
{
    while (transfer != NULL) {
        if (pieceIsBack && !HasMore(transfer)) {
            EXN_TRANSFER *next;
            KIRQL irql = KfAcquireSpinLock(&g_transfersLock);
            next = TakeOut(transfer);                   /* before the caller can send another one */
            KfReleaseSpinLock(&g_transfersLock, irql);
            CompleteTransfer(transfer, transfer->Urb->Status);
            transfer = next;
            pieceIsBack = FALSE;
            continue;
        }
        pieceIsBack = SendPiece(transfer);
        if (!pieceIsBack) return;
    }
}

/* The completion routine of a piece. */
static NTSTATUS __stdcall PieceIsComplete(PVOID deviceObject, PVOID irp, PVOID context)
{
    EXN_TRANSFER *transfer = (EXN_TRANSFER *)context;
    BOOLEAN isBeingSent;
    KIRQL irql = KfAcquireSpinLock(&g_transfersLock);
    (void)deviceObject;
    (void)irp;
    transfer->IsBack = TRUE;
    isBeingSent = transfer->IsBeingSent;
    KfReleaseSpinLock(&g_transfersLock, irql);
    if (!isBeingSent) CarryOut(transfer, TRUE);
    return STATUS_MORE_PROCESSING_REQUIRED;             /* CompleteForCaller ends the request */
}

/*----------------------------------------------------------------------------
 * Transfers that wait.
 *--------------------------------------------------------------------------*/
/* The cancel routine of a waiting request. */
static void __stdcall CancelWaiting(PVOID deviceObject, PVOID irp)
{
    EXN_TRANSFER *cancelled = NULL, *next = NULL;
    LIST_ENTRY *link;
    KIRQL irql;

    (void)deviceObject;
    IoReleaseCancelSpinLock(*(const KIRQL *)((const UCHAR *)irp + IRP_CANCEL_IRQL));
    irql = KfAcquireSpinLock(&g_transfersLock);
    for (link = g_transfers.Flink; link != &g_transfers && cancelled == NULL; link = link->Flink)
        if (((EXN_TRANSFER *)link)->Irp == irp) cancelled = (EXN_TRANSFER *)link;
    if (cancelled != NULL) next = TakeOut(cancelled);
    KfReleaseSpinLock(&g_transfersLock, irql);
    if (cancelled == NULL) return;
    SetStatus(irp, STATUS_CANCELLED);
    CompleteTransfer(cancelled, USBD_STATUS_CANCELED);
    CarryOut(next, FALSE);
}

static BOOLEAN PipeIsBusy(PVOID pipe)                   /* g_transfersLock is held */
{
    LIST_ENTRY *link;
    for (link = g_transfers.Flink; link != &g_transfers; link = link->Flink)
        if (((EXN_TRANSFER *)link)->Pipe == pipe) return TRUE;
    return FALSE;
}

/* URB_FUNCTION_ABORT_PIPE, before the host controller's driver gets it. */
static void AbortTransfers(PVOID pipe)
{
    LIST_ENTRY *link;
    KIRQL irql;
    if (g_transferCount == 0) return;
    irql = KfAcquireSpinLock(&g_transfersLock);
    for (link = g_transfers.Flink; link != &g_transfers; link = link->Flink)
        if (((EXN_TRANSFER *)link)->Pipe == pipe) ((EXN_TRANSFER *)link)->IsAborted = TRUE;
    KfReleaseSpinLock(&g_transfersLock, irql);
}

static BOOLEAN IsPipe(const EXN_USBD_PIPE *pipe)
{
    return pipe != NULL && pipe->Signature == PIPE_SIGNATURE &&
           pipe->EndpointDescriptor[DESCRIPTOR_LENGTH] >= ENDPOINT_DESCRIPTOR_BYTES &&
           pipe->EndpointDescriptor[DESCRIPTOR_TYPE] == ENDPOINT_DESCRIPTOR_TYPE &&
           (*(const USHORT *)(pipe->EndpointDescriptor + DESCRIPTOR_PACKET_SIZE) & PACKET_SIZE_MASK) != 0;
}

/* A bulk or interrupt transfer on its way to the host controller's driver. FALSE: it goes
   there as it is. TRUE: it is carried out here, and its caller is answered STATUS_PENDING. */
static BOOLEAN TakeTransfer(PVOID hostController, PVOID irp, EXN_URB_TRANSFER *urb)
{
    BOOLEAN isLong = urb->TransferLength > LONGEST_PIECE_BYTES, isBusy, isCancelled = FALSE;
    EXN_TRANSFER *transfer, *next = NULL;
    KIRQL irql;

    if ((!isLong && g_transferCount == 0) || urb->Length != sizeof(*urb) || !IsPipe((const EXN_USBD_PIPE *)urb->Pipe)) return FALSE;
    if (!isLong) {
        irql = KfAcquireSpinLock(&g_transfersLock);
        isBusy = PipeIsBusy(urb->Pipe);
        KfReleaseSpinLock(&g_transfersLock, irql);
        if (!isBusy) return FALSE;
    }
    transfer = MakeTransfer(hostController, irp, urb);
    if (transfer == NULL) {
        urb->Status = USBD_STATUS_NO_MEMORY;
        urb->TransferLength = 0;
        SetStatus(irp, STATUS_INSUFFICIENT_RESOURCES);
        {
            UCHAR callersLocation[IO_STACK_LOCATION_BYTES];
            memcpy(callersLocation, NextLocationOf(irp), IO_STACK_LOCATION_BYTES);
            CompleteForCaller(irp, callersLocation);
        }
        return TRUE;
    }

    irql = KfAcquireSpinLock(&g_transfersLock);
    isBusy = PipeIsBusy(urb->Pipe);
    transfer->Link.Flink = &g_transfers;
    transfer->Link.Blink = g_transfers.Blink;
    g_transfers.Blink->Flink = &transfer->Link;
    g_transfers.Blink = &transfer->Link;
    InterlockedIncrement(&g_transferCount);
    if (isBusy) {
        transfer->IsWaiting = TRUE;
        ExchangeCancelRoutine(irp, (PVOID)CancelWaiting);
        /* Cancelled before it had the routine: then nobody else has seen the routine. */
        isCancelled = IsCancelled(irp) && ExchangeCancelRoutine(irp, NULL) != NULL;
        if (isCancelled) next = TakeOut(transfer);
    }
    KfReleaseSpinLock(&g_transfersLock, irql);
    if (isCancelled) {
        SetStatus(irp, STATUS_CANCELLED);
        CompleteTransfer(transfer, USBD_STATUS_CANCELED);
        CarryOut(next, FALSE);
    } else if (!isBusy) {
        CarryOut(transfer, FALSE);
    }
    return TRUE;
}

/*----------------------------------------------------------------------------
 * The two drivers' IofCallDriver.
 *--------------------------------------------------------------------------*/
/* The URB of a request that is about to be sent, or NULL when it has none. */
static PVOID UrbOf(PVOID irp)
{
    const UCHAR *location = NextLocationOf(irp);
    if (location[STACK_MAJOR_FUNCTION] != IRP_MJ_INTERNAL_DEVICE_CONTROL ||
        *(const ULONG *)(location + STACK_IO_CONTROL_CODE) != IOCTL_INTERNAL_USB_SUBMIT_URB) return NULL;
    return *(PVOID const *)(location + STACK_OUTPUT_BUFFER_LENGTH);     /* Parameters.Others.Argument1 */
}

/* IofCallDriver for usbhub.sys. */
static NTSTATUS __fastcall CallHostController(PVOID deviceObject, PVOID irp)
{
    EXN_URB_TRANSFER *urb = (EXN_URB_TRANSFER *)UrbOf(irp);
    if (urb != NULL) {
        if (urb->Function == URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER) {
            if (TakeTransfer(deviceObject, irp, urb)) return STATUS_PENDING;
        } else if (urb->Function == URB_FUNCTION_ABORT_PIPE) {
            AbortTransfers(urb->Pipe);
        }
    }
    return IofCallDriver(deviceObject, irp);
}

/* The limit of a pipe that is being opened. */
static void OpenEndpoint(EXN_URB_OPEN_ENDPOINT *openRequest)
{
    const UCHAR *descriptor = openRequest->EndpointDescriptor;
    UCHAR type;

    if (descriptor == NULL) return;
    type = descriptor[DESCRIPTOR_ATTRIBUTES] & ENDPOINT_TYPE_MASK;
    if (type == ENDPOINT_TYPE_ISOCHRONOUS) {
        ULONG longest = ISOCHRONOUS_PACKETS * (*(const USHORT *)(descriptor + DESCRIPTOR_PACKET_SIZE) & PACKET_SIZE_MASK);
        if (openRequest->MaximumTransferSize < longest) openRequest->MaximumTransferSize = longest;
    } else if (type != ENDPOINT_TYPE_CONTROL && g_longTransfersAreCut) {
        openRequest->MaximumTransferSize = LONGEST_PIECE_BYTES;     /* also where a driver asked for more */
    }
}

/* IofCallDriver for usbd.sys. */
static NTSTATUS __fastcall CallHostControllerFromUsbd(PVOID deviceObject, PVOID irp)
{
    EXN_URB_OPEN_ENDPOINT *urb = (EXN_URB_OPEN_ENDPOINT *)UrbOf(irp);
    if (urb != NULL && urb->Function == (URB_FUNCTION_HCD_OPEN_ENDPOINT | URB_FUNCTION_FROM_USBD) && urb->Length == sizeof(*urb))
        OpenEndpoint(urb);
    return IofCallDriver(deviceObject, irp);
}

/*----------------------------------------------------------------------------
 * The drivers.
 *--------------------------------------------------------------------------*/
static BOOLEAN ReplaceCallDriver(PVOID imageBase, ULONG imageSize, PVOID replacement)
{
    EXN_IMPORT_BINDING binding;
    UNICODE_STRING name;

    if (ExnImageBuiltForWindowsXp((const UCHAR *)imageBase, imageSize)) return FALSE;
    RtlInitUnicodeString(&name, L"IofCallDriver");
    binding.WindowsRoutine = MmGetSystemRoutineAddress(&name);
    binding.XpRoutine = replacement;
    if (!ExnImageImports(imageBase, imageSize, binding.WindowsRoutine)) return FALSE;
    ExnKeepLoadedUntilRestart();                        /* the driver calls into ExNtos.sys from now on */
    return ExnReplaceImports(imageBase, imageSize, &binding, 1) != 0;
}

/* Windows 2000's usbd.sys has been loaded (exntos_imports.c), with the driver of a host
   controller; usbhub.sys follows before the first device is opened. When Setup starts this
   driver on a running machine, the devices plugged in from then on have Windows XP's rule. */
void ExnBindUsbDriver(PVOID imageBase, ULONG imageSize)
{
    ReplaceCallDriver(imageBase, imageSize, (PVOID)CallHostControllerFromUsbd);
}

void ExnBindUsbHubDriver(PVOID imageBase, ULONG imageSize)
{
    if (ReplaceCallDriver(imageBase, imageSize, (PVOID)CallHostController)) g_longTransfersAreCut = TRUE;
}
