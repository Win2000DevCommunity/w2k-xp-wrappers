/*============================================================================
 * exwmibridge.h -- Windows XP's kernel-mode WMI consumer routines
 *                  (IoWMIOpenBlock, IoWMIQueryAllData,
 *                  IoWMISetNotificationCallback) on Windows 2000: the protocol
 *                  between ExNtos.sys, which exports them to drivers, and the
 *                  ExSvcHost service, which asks Windows 2000's WMI for them.
 *
 * WHY A SERVICE TAKES PART
 * ------------------------
 * Windows XP's kernel keeps WMI's registration database itself -- which
 * driver provides which data block, its instance names -- so its
 * IoWMIQueryAllData finds the providers of a block and sends each its
 * IRP_MN_QUERY_ALL_DATA, and an event a provider fires (IoWMIWriteEvent)
 * reaches the kernel-mode consumers that asked for it with
 * IoWMISetNotificationCallback. Windows 2000's kernel forwards WMI requests
 * to providers but keeps no such database: its registration authority is the
 * WMI service (wmicore.dll in services.exe), which learns every provider's
 * blocks, adds static instance names, routes each query to the providers of
 * a block and is the one reader of the kernel's event queue -- Windows 2000's
 * WmiQueryAllData and WmiNotificationRegistration (advapi32) ask that
 * service. So the answers Windows XP's kernel computes are, on Windows 2000,
 * the WMI service's: ExNtos.sys hands each query and each event subscription
 * of a kernel-mode consumer to the ExSvcHost service (LocalSystem, running
 * for the life of the system), which asks the WMI service through advapi32
 * exactly as any Windows 2000 consumer does, and returns the answer -- and
 * every event of a subscribed block -- to ExNtos.sys. The data block objects
 * themselves, their callbacks, and the calls into the drivers' callbacks
 * stay in the kernel, as on Windows XP.
 *
 * THE PROTOCOL
 * ------------
 * Requests to \Device\ExNtos (METHOD_BUFFERED), each refused with
 * STATUS_PRIVILEGE_NOT_HELD unless the caller holds SeTcbPrivilege (the
 * service runs as LocalSystem):
 *   IOCTL_EXWMIBRIDGE_NEXT    out: EXWMIBRIDGE_REQUEST. Pends until ExNtos.sys
 *                             has a request for the service. The file object
 *                             the first NEXT comes through is the bridge; when
 *                             its last handle closes (IRP_MJ_CLEANUP) the
 *                             bridge is gone, and every query still waiting
 *                             for it fails. When a bridge connects, ExNtos.sys
 *                             asks it to subscribe to every block a
 *                             consumer's callback waits for.
 *   IOCTL_EXWMIBRIDGE_INPUT   in: the RequestId of a request just received
 *                             whose InputSize is not 0; out: InputSize bytes,
 *                             an EXWMIBRIDGE_OPERATION with the instance's
 *                             name and the data behind it.
 *   IOCTL_EXWMIBRIDGE_ANSWER  in: EXWMIBRIDGE_ANSWER and its data. The answer
 *                             to every request but the two about
 *                             subscriptions, which need none.
 *   IOCTL_EXWMIBRIDGE_EVENT   in: EXWMIBRIDGE_EVENT and the event's WNODE, as
 *                             the WMI service delivered it.
 *
 * Every structure is made of 32-bit fields, the same in the kernel and in
 * user mode.
 *============================================================================*/
#ifndef EXWMIBRIDGE_H
#define EXWMIBRIDGE_H

/* CTL_CODE(FILE_DEVICE_UNKNOWN, 0x810..0x813, METHOD_BUFFERED, FILE_ANY_ACCESS). */
#define IOCTL_EXWMIBRIDGE_NEXT      0x00222040UL
#define IOCTL_EXWMIBRIDGE_ANSWER    0x00222044UL
#define IOCTL_EXWMIBRIDGE_EVENT     0x00222048UL
#define IOCTL_EXWMIBRIDGE_INPUT     0x0022204CUL

/* A data block's GUID, as WMI keeps it. */
typedef struct _EXWMIBRIDGE_GUID {
    unsigned long  Data1;
    unsigned short Data2;
    unsigned short Data3;
    unsigned char  Data4[8];
} EXWMIBRIDGE_GUID;

/* What a request asks of the service. */
#define EXWMIBRIDGE_QUERY_ALL_DATA  1   /* WmiQueryAllData of the block, BufferSize bytes at most */
#define EXWMIBRIDGE_SUBSCRIBE       2   /* WmiNotificationRegistration(TRUE) for the block        */
#define EXWMIBRIDGE_UNSUBSCRIBE     3   /* WmiNotificationRegistration(FALSE) for the block       */
#define EXWMIBRIDGE_CHECK_BLOCK     4   /* is the block registered? (WmiQueryGuidInformation) --
                                           Windows XP's IoWMIOpenBlock refuses a block nobody
                                           registered unless it is opened for its events */
/* The operations on one instance; the request has an EXWMIBRIDGE_OPERATION. */
#define EXWMIBRIDGE_QUERY_SINGLE_INSTANCE 5     /* WmiQuerySingleInstance: a WNODE_SINGLE_INSTANCE */
#define EXWMIBRIDGE_SET_SINGLE_INSTANCE   6     /* WmiSetSingleInstance                            */
#define EXWMIBRIDGE_SET_SINGLE_ITEM       7     /* WmiSetSingleItem                                */
#define EXWMIBRIDGE_EXECUTE_METHOD        8     /* WmiExecuteMethod: the method's output           */

typedef struct _EXWMIBRIDGE_REQUEST {
    unsigned long    RequestId;     /* echoed in the answer (queries)                 */
    unsigned long    Kind;          /* EXWMIBRIDGE_QUERY_ALL_DATA, ...                */
    EXWMIBRIDGE_GUID Guid;
    unsigned long    BufferSize;    /* queries: the most data the consumer can take   */
    unsigned long    InputSize;     /* bytes IOCTL_EXWMIBRIDGE_INPUT has for it, or 0 */
} EXWMIBRIDGE_REQUEST;

/* What an operation on one instance is about. The instance's name follows,
   InstanceNameSize bytes with its NUL, then DataSize bytes of data. */
typedef struct _EXWMIBRIDGE_OPERATION {
    unsigned long Version;          /* the data block's version (the two that set)    */
    unsigned long ItemOrMethod;     /* the data item's or the method's number         */
    unsigned long InstanceNameSize;
    unsigned long DataSize;
} EXWMIBRIDGE_OPERATION;

/* The answer to a query: Status is an NTSTATUS --
     0 (STATUS_SUCCESS)               what was asked for follows, DataSize bytes;
     0xC0000023 (STATUS_BUFFER_TOO_SMALL)  RequiredSize is what the data needs;
     0xC0000295 (STATUS_WMI_GUID_NOT_FOUND), 0xC0000296 (STATUS_WMI_INSTANCE_NOT_FOUND),
     0xC0000022 (STATUS_ACCESS_DENIED), 0xC000009A (STATUS_INSUFFICIENT_RESOURCES),
     0xC0000001 (STATUS_UNSUCCESSFUL)  as the WMI service answered. */
typedef struct _EXWMIBRIDGE_ANSWER {
    unsigned long RequestId;
    long          Status;
    unsigned long RequiredSize;
    unsigned long DataSize;
    /* DataSize bytes of data follow. */
} EXWMIBRIDGE_ANSWER;

/* An event of a subscribed block: WnodeSize bytes of the WNODE follow. */
typedef struct _EXWMIBRIDGE_EVENT {
    EXWMIBRIDGE_GUID Guid;
    unsigned long    WnodeSize;
    /* WnodeSize bytes of WNODE follow. */
} EXWMIBRIDGE_EVENT;

/* The most data one answer or event may carry. */
#define EXWMIBRIDGE_MAXIMUM_DATA    (16UL * 1024 * 1024)

#endif /* EXWMIBRIDGE_H */
