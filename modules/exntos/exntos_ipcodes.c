/*============================================================================
 * exntos_ipcodes.c -- two control codes Windows XP's IP driver (tcpip.sys,
 *                     \Device\Ip) answers and Windows 2000's does not:
 *                       IOCTL_IP_CANCEL_CHANGE_NOTIFY
 *                       IOCTL_IP_UNIDIRECTIONAL_ADAPTER_ADDRESS
 *
 * WHO CALLS THEM
 * --------------
 * iphlpapi's CancelIPChangeNotify, with which a program withdraws one
 * NotifyAddrChange or NotifyRouteChange (Chromium and what is built on it), and
 * its GetUniDirectionalAdapterInfo.
 *
 * WHAT WINDOWS XP DOES (tcpip.sys 5.1.2600.5512, read with its public symbols)
 * --------------------------------------------------------------------------
 * A request for the next change of the address table or of the routes stays
 * with the driver until there is one. IOCTL_IP_CANCEL_CHANGE_NOTIFY names a
 * request by its OVERLAPPED structure: the one that was made through the same
 * open file with this structure ends with STATUS_CANCELLED. The driver looks
 * among the requests for routes first, then among those for some routes only,
 * then among those for addresses. When there is none: STATUS_INVALID_PARAMETER.
 *
 * The adapters that only receive (satellite links) are listed by their
 * addresses; without one the answer is a count of 0 and one empty address.
 *
 * ON WINDOWS 2000
 * ---------------
 * The driver keeps such requests as well, and gives one up when it is cancelled
 * the way every driver's requests are; but nobody can say which one, and its
 * lists are its own. So a record is made of each of them on its way to the
 * driver (ExnGateIpRequest), and taken away when the driver completes it: the
 * request's own stack location gets a completion routine, and what the caller
 * had there is done by it.
 *   A request can complete in the very moment somebody cancels it. Its memory
 * would be gone while IoCancelIrp and the driver's cancel routine still work on
 * it; so a request that is being cancelled is held when it completes, and
 * completed for good once IoCancelIrp has returned.
 *   Adapters that only receive are something Windows 2000's IP does not have
 * (its own GetUniDirectionalAdapterInfo says "not supported"): there are none.
 *============================================================================*/
#include "exntos.h"
#include "exntos_ctlcodes.h"

__declspec(dllimport) BOOLEAN  __stdcall IoCancelIrp(PVOID irp);
__declspec(dllimport) BOOLEAN  __stdcall RtlEqualUnicodeString(const UNICODE_STRING *left, const UNICODE_STRING *right,
                                                               BOOLEAN caseInsensitive);

#define NOTIFICATION_POOL_TAG                       0x4E495845UL    /* "EXIN" */

#define IOCTL_IP_RTCHANGE_NOTIFY_REQUEST            0x00120034UL    /* on both systems */
#define IOCTL_IP_RTCHANGE_NOTIFY_REQUEST_EX         0x0012007CUL
#define IOCTL_IP_ADDCHANGE_NOTIFY_REQUEST           0x00120038UL
#define IOCTL_IP_UNIDIRECTIONAL_ADAPTER_ADDRESS     0x00120090UL    /* Windows XP's    */
#define IOCTL_IP_CANCEL_CHANGE_NOTIFY               0x001200A4UL

#define STATUS_INVALID_BUFFER_SIZE                  ((NTSTATUS)0xC0000206L)

/*----------------------------------------------------------------------------
 * The records.
 *--------------------------------------------------------------------------*/
/* The kinds of notifications in the order Windows XP looks through them. */
static const ULONG g_notificationCodes[] = {
    IOCTL_IP_RTCHANGE_NOTIFY_REQUEST, IOCTL_IP_RTCHANGE_NOTIFY_REQUEST_EX, IOCTL_IP_ADDCHANGE_NOTIFY_REQUEST,
};
#define NOTIFICATION_KINDS      (sizeof(g_notificationCodes) / sizeof(g_notificationCodes[0]))

typedef struct _CHANGE_NOTIFICATION {
    LIST_ENTRY            Link;
    ULONG                 IoControlCode;
    PVOID                 Irp, FileObject, Overlapped;
    IO_COMPLETION_ROUTINE CallersRoutine;       /* what the stack location had, and when to call it: */
    PVOID                 CallersContext;       /* a driver's request may come this way too          */
    UCHAR                 CallersControl;
    BOOLEAN               IsBeingCancelled;
    BOOLEAN               IsHeld;               /* completed meanwhile                               */
    PVOID                 DeviceAtCompletion;
} CHANGE_NOTIFICATION;

static LIST_ENTRY g_notifications = { &g_notifications, &g_notifications };    /* the oldest first */
static KSPIN_LOCK g_notificationsLock;

static UCHAR *StackLocationOf(PVOID irp) { return *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION); }

/* The last step of a notification's completion, once its record is off the
   list: what the I/O manager does with the caller's own stack location. */
static NTSTATUS PassCompletionOn(CHANGE_NOTIFICATION *notification)
{
    CHANGE_NOTIFICATION done = *notification;
    UCHAR *irp = (UCHAR *)done.Irp;
    UCHAR condition = NT_SUCCESS(*(NTSTATUS *)(irp + IRP_IO_STATUS_STATUS)) ? SL_INVOKE_ON_SUCCESS : SL_INVOKE_ON_ERROR;

    ExFreePool(notification);
    if (irp[IRP_CANCEL]) condition |= SL_INVOKE_ON_CANCEL;
    if (done.CallersRoutine != NULL && (done.CallersControl & condition) != 0)
        return done.CallersRoutine(done.DeviceAtCompletion, irp, done.CallersContext);
    if (irp[IRP_PENDING_RETURNED] && *(CHAR *)(irp + IRP_CURRENT_LOCATION) <= *(CHAR *)(irp + IRP_STACK_COUNT))
        StackLocationOf(irp)[STACK_CONTROL] |= SL_PENDING_RETURNED;
    return STATUS_SUCCESS;
}

/* The driver has completed a notification. Up to DISPATCH_LEVEL. */
static NTSTATUS __stdcall NotificationCompleted(PVOID deviceObject, PVOID irp, PVOID context)
{
    CHANGE_NOTIFICATION *notification = (CHANGE_NOTIFICATION *)context;
    KIRQL oldIrql = KfAcquireSpinLock(&g_notificationsLock);
    (void)irp;
    notification->DeviceAtCompletion = deviceObject;
    if (notification->IsBeingCancelled) {
        notification->IsHeld = TRUE;                        /* CancelChangeNotification goes on */
        KfReleaseSpinLock(&g_notificationsLock, oldIrql);
        return STATUS_MORE_PROCESSING_REQUIRED;
    }
    RemoveEntryList(&notification->Link);
    KfReleaseSpinLock(&g_notificationsLock, oldIrql);
    return PassCompletionOn(notification);
}

/* The gate in front of tcpip.sys: a notification gets its record. Without
   memory for one it goes on without: it can end, but not be withdrawn. */
NTSTATUS ExnGateIpRequest(PVOID deviceObject, PVOID irp, const UCHAR *stack)
{
    ULONG ioControlCode = *(const ULONG *)(stack + STACK_IO_CONTROL_CODE), kind = 0;
    UCHAR *location = (UCHAR *)stack;
    CHANGE_NOTIFICATION *notification;
    KIRQL oldIrql;
    (void)deviceObject;

    while (kind < NOTIFICATION_KINDS && g_notificationCodes[kind] != ioControlCode) kind++;
    if (kind == NOTIFICATION_KINDS) return STATUS_SUCCESS;
    notification = (CHANGE_NOTIFICATION *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*notification), NOTIFICATION_POOL_TAG);
    if (notification == NULL) return STATUS_SUCCESS;
    memset(notification, 0, sizeof(*notification));
    notification->IoControlCode = ioControlCode;
    notification->Irp = irp;
    notification->FileObject = *(PVOID const *)(stack + STACK_FILE_OBJECT);
    notification->Overlapped = *(PVOID *)((UCHAR *)irp + IRP_USER_APC_CONTEXT);
    notification->CallersRoutine = *(IO_COMPLETION_ROUTINE *)(location + STACK_COMPLETION_ROUTINE);
    notification->CallersContext = *(PVOID *)(location + STACK_COMPLETION_CONTEXT);
    notification->CallersControl = location[STACK_CONTROL] & SL_INVOKE_ALWAYS;
    if (notification->CallersControl == 0) notification->CallersRoutine = NULL;     /* what stands there means nothing */

    oldIrql = KfAcquireSpinLock(&g_notificationsLock);
    InsertTailList(&g_notifications, &notification->Link);
    KfReleaseSpinLock(&g_notificationsLock, oldIrql);
    *(IO_COMPLETION_ROUTINE *)(location + STACK_COMPLETION_ROUTINE) = NotificationCompleted;
    *(PVOID *)(location + STACK_COMPLETION_CONTEXT) = notification;
    location[STACK_CONTROL] |= SL_INVOKE_ALWAYS;
    return STATUS_SUCCESS;
}

/*----------------------------------------------------------------------------
 * The codes.
 *--------------------------------------------------------------------------*/
/* tcpip.sys has more devices than \Device\Ip; they do not know these codes. */
static BOOLEAN IsIpDevice(PVOID deviceObject)
{
    union { OBJECT_NAME_INFORMATION Information; WCHAR Room[32]; } device;
    UNICODE_STRING ipDevice;
    ULONG returned;
    if (!NT_SUCCESS(ObQueryNameString(deviceObject, &device.Information, sizeof(device), &returned))) return FALSE;
    RtlInitUnicodeString(&ipDevice, L"\\Device\\Ip");
    return RtlEqualUnicodeString(&device.Information.Name, &ipDevice, TRUE);
}

/* The oldest notification of the first kind that has one from this file and
   structure, marked as being cancelled; NULL without one. */
static CHANGE_NOTIFICATION *ClaimNotification(PVOID fileObject, PVOID overlapped)
{
    CHANGE_NOTIFICATION *notification = NULL;
    KIRQL oldIrql = KfAcquireSpinLock(&g_notificationsLock);
    ULONG kind;
    LIST_ENTRY *link;
    for (kind = 0; kind < NOTIFICATION_KINDS && notification == NULL; kind++) {
        for (link = g_notifications.Flink; link != &g_notifications; link = link->Flink) {
            CHANGE_NOTIFICATION *candidate = (CHANGE_NOTIFICATION *)link;
            if (candidate->IoControlCode != g_notificationCodes[kind] || candidate->FileObject != fileObject ||
                candidate->Overlapped != overlapped || candidate->IsBeingCancelled)
                continue;
            notification = candidate;
            notification->IsBeingCancelled = TRUE;
            break;
        }
    }
    KfReleaseSpinLock(&g_notificationsLock, oldIrql);
    return notification;
}

static NTSTATUS CancelChangeNotification(EXN_CONTROL_REQUEST *request)
{
    CHANGE_NOTIFICATION *notification;
    PVOID irp;
    BOOLEAN isCancelled, isHeld;
    KIRQL oldIrql;

    if (!IsIpDevice(request->DeviceObject)) return EXN_LEFT_TO_THE_DRIVER;
    if (request->InputLength != sizeof(PVOID)) return STATUS_INVALID_BUFFER_SIZE;
    notification = ClaimNotification(request->FileObject, *(PVOID *)request->Buffer);
    if (notification == NULL) return STATUS_INVALID_PARAMETER;
    irp = notification->Irp;
    isCancelled = IoCancelIrp(irp);                     /* FALSE: it is completing by itself */

    oldIrql = KfAcquireSpinLock(&g_notificationsLock);
    isHeld = notification->IsHeld;
    if (isHeld) RemoveEntryList(&notification->Link);
    else notification->IsBeingCancelled = FALSE;        /* from here on it may complete and go */
    KfReleaseSpinLock(&g_notificationsLock, oldIrql);
    if (isHeld && PassCompletionOn(notification) != STATUS_MORE_PROCESSING_REQUIRED) IofCompleteRequest(irp, IO_NO_INCREMENT);
    return isCancelled ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

static NTSTATUS ListUnidirectionalAdapters(EXN_CONTROL_REQUEST *request)
{
    ULONG *answer = (ULONG *)request->Buffer;           /* IP_UNIDIRECTIONAL_ADAPTER_ADDRESS */
    if (!IsIpDevice(request->DeviceObject)) return EXN_LEFT_TO_THE_DRIVER;
    if (request->OutputLength < 2 * sizeof(ULONG)) return STATUS_BUFFER_OVERFLOW;   /* and nothing else  */
    answer[0] = 0;                                      /* how many there are */
    answer[1] = 0;
    request->Returned = 2 * sizeof(ULONG);
    return STATUS_SUCCESS;
}

const EXN_CONTROL_CODE g_exnIpControlCodes[] = {
    { IOCTL_IP_CANCEL_CHANGE_NOTIFY,           CancelChangeNotification },
    { IOCTL_IP_UNIDIRECTIONAL_ADAPTER_ADDRESS, ListUnidirectionalAdapters },
    { 0, NULL },
};
