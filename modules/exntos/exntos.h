/*============================================================================
 * exntos.h -- the kernel-mode types and kernel exports ExNtos.sys uses, and
 *             what its parts share.
 *
 * ExWrapper builds without the Driver Development Kit: this header declares
 * exactly what the driver needs, with the layouts of Windows 2000's (and
 * Windows XP's) x86 kernel. Nothing here is user-mode code: excore.h is not
 * included.
 *
 * The driver's parts:
 *   exntos.c          DriverEntry, the unload routine, the processor
 *                     features (Windows XP's SSE2 entry in the shared user
 *                     data)
 *   exntos_procinfo.c the device \Device\ExNtos, through which ntdll's
 *                     NtQuerySystemInformation routine asks for Windows XP's
 *                     answers, and the process information ones: class 5
 *                     (SystemProcessInformation) as XP gives it, and class
 *                     57 (SystemExtendedProcessInformation)
 *   exntos_imagename.c Windows XP's process image names (the whole file
 *                     name) for both process classes, and the image file
 *                     name of NtQueryInformationProcess class 27
 *   exntos_handleinfo.c Windows XP's SystemExtendedHandleInformation
 *                     (class 64), served through the same device, and the
 *                     lookup of one handle in a process's table
 *   exntos_fastcall.c Windows XP's fast system calls: the SYSENTER entry on
 *                     every processor, its single-step, virtual-8086 and
 *                     sleep-state cases, and SharedUserData's SystemCall and
 *                     SystemCallReturn from the machine's ntdll
 *   exntos_cookie.c   SharedUserData's Cookie, the machine-wide cookie of
 *                     ntdll's RtlEncodeSystemPointer (Windows XP SP2, Vista)
 *   exntos_exports.c  Windows XP's kernel exports for drivers built for
 *                     Windows XP, published in the kernel's and the HAL's
 *                     export tables; their code in exntos_pushlock.c,
 *                     exntos_queuedlock.c, exntos_xpkernel.c, exntos_wmi.c
 *                     (with the kernel's end of the WMI bridge to the
 *                     ExSvcHost service), modules/exntdll/exntdll_iptext.c
 *                     and the files named with their prototypes below; the
 *                     driver libraries' names in exntos_ndis.c,
 *                     exntos_videoprt.c and exntos_hidclass.c
 *   exntos_dualview.c Windows XP's DualView in videoprt.sys, the names of
 *                     which are among exntos_videoprt.c's, and the display
 *                     miniports built for Windows XP
 *   exntos_displaychange.c the steps Windows XP's win32k.sys adds to a
 *                     change of the desktop's displays for DualView
 *   exntos_helpers.c  UTF-16 text and registry routines the parts share
 *   exntos_codecheck.c Windows 2000's structures and internal routines, read
 *                     from and checked against a loaded module's own code
 *   exntos_imports.c  the drivers built for Windows XP bound, in memory, to
 *                     Windows XP's routine where Windows 2000's routine of
 *                     the same name does something else
 *   exntos_idesearch.c Windows XP's quick search for the drives of an IDE
 *                     channel, for Windows 2000's atapi.sys: a start without
 *                     seconds of waiting for drives that are not there
 *   exntos_trace.c    Windows XP's tracing exports -- the message events of
 *                     WPP software tracing above all -- over Windows 2000's
 *                     trace sessions
 *   exntos_ctlcodes.c the device control codes Windows XP's drivers answer and
 *                     Windows 2000's do not: how a request reaches the code
 *                     that answers it (exntos_ctlcodes.h); the codes
 *                     themselves in exntos_diskcodes.c
 *   exntos_deviceio.c requests of this driver's own to other drivers' devices
 *   exntos_diskwmi.c, exntos_ndiswmi.c, exntos_machinewmi.c, exntos_keyboardwmi.c,
 *   exntos_usbwmi.c   what Windows XP's drivers and its kernel tell WMI and
 *                     Windows 2000's do not: about disks, network adapters, the
 *                     machine itself, keyboards, USB devices (exntos_wmilib.h:
 *                     their common part)
 *============================================================================*/
#ifndef EXNTOS_H
#define EXNTOS_H

typedef unsigned char       UCHAR;
typedef unsigned char       BOOLEAN;
typedef char                CHAR;
typedef unsigned short      USHORT;
typedef unsigned short      WCHAR;
typedef unsigned long       ULONG;
typedef long                LONG;
typedef long long           LONGLONG;
typedef unsigned long long  ULONGLONG;
typedef unsigned long       ULONG_PTR;
typedef long                NTSTATUS;
typedef void               *PVOID;
typedef void               *HANDLE;
typedef ULONG               KAFFINITY;

#define TRUE                1
#define FALSE               0
#define NULL                ((void *)0)

#define STATUS_SUCCESS                  ((NTSTATUS)0x00000000L)
#define STATUS_UNSUCCESSFUL             ((NTSTATUS)0xC0000001L)
#define STATUS_INVALID_INFO_CLASS       ((NTSTATUS)0xC0000003L)
#define STATUS_INFO_LENGTH_MISMATCH     ((NTSTATUS)0xC0000004L)
#define STATUS_INVALID_PARAMETER        ((NTSTATUS)0xC000000DL)
#define STATUS_INVALID_DEVICE_REQUEST   ((NTSTATUS)0xC0000010L)
#define STATUS_INSUFFICIENT_RESOURCES   ((NTSTATUS)0xC000009AL)
#define STATUS_ACCESS_VIOLATION         ((NTSTATUS)0xC0000005L)
#define STATUS_DATATYPE_MISALIGNMENT    ((NTSTATUS)0x80000002L)
#define STATUS_ACCESS_DENIED            ((NTSTATUS)0xC0000022L)
#define STATUS_INVALID_IMAGE_FORMAT     ((NTSTATUS)0xC000007BL)
#define STATUS_TIMEOUT                  ((NTSTATUS)0x00000102L)     /* a wait has ended with its time    */
#define STATUS_PENDING                  ((NTSTATUS)0x00000103L)
#define STATUS_MORE_PROCESSING_REQUIRED ((NTSTATUS)0xC0000016L)     /* a completion routine keeps the request */
#define STATUS_BUFFER_TOO_SMALL         ((NTSTATUS)0xC0000023L)
#define STATUS_NOT_SUPPORTED            ((NTSTATUS)0xC00000BBL)
#define STATUS_INVALID_HANDLE           ((NTSTATUS)0xC0000008L)
#define STATUS_BUFFER_OVERFLOW          ((NTSTATUS)0x80000005L)
#define STATUS_OBJECT_NAME_NOT_FOUND    ((NTSTATUS)0xC0000034L)
#define STATUS_IO_DEVICE_ERROR          ((NTSTATUS)0xC0000185L)
#define STATUS_NO_MEDIA_IN_DEVICE       ((NTSTATUS)0xC0000013L)
#define STATUS_MEDIA_WRITE_PROTECTED    ((NTSTATUS)0xC00000A2L)
#define STATUS_IO_TIMEOUT               ((NTSTATUS)0xC00000B5L)
#define NT_SUCCESS(status)              ((NTSTATUS)(status) >= 0)

/* A counted UTF-16 string (ntdef.h). */
typedef struct _UNICODE_STRING {
    USHORT  Length;                 /* bytes, without a terminating NUL */
    USHORT  MaximumLength;          /* bytes of Buffer                  */
    WCHAR  *Buffer;
} UNICODE_STRING;

typedef struct _EXN_GUID { ULONG Data1; USHORT Data2, Data3; UCHAR Data4[8]; } EXN_GUID;
static __inline BOOLEAN ExnIsSameGuid(const EXN_GUID *one, const EXN_GUID *other)
{
    const ULONG *left = (const ULONG *)one, *right = (const ULONG *)other;
    return left[0] == right[0] && left[1] == right[1] && left[2] == right[2] && left[3] == right[3];
}

/* What ObQueryNameString fills: the name, its characters right after it. */
typedef struct _OBJECT_NAME_INFORMATION {
    UNICODE_STRING Name;
} OBJECT_NAME_INFORMATION;

/*----------------------------------------------------------------------------
 * I/O manager objects, at their x86 offsets (identical on Windows 2000 and
 * Windows XP). Only the fields the driver touches are named.
 *--------------------------------------------------------------------------*/
#define DEVICE_OBJECT_DRIVER_OBJECT     0x08    /* PDRIVER_OBJECT                   */
#define DRIVER_OBJECT_FLAGS             0x08    /* ULONG, DRVO_xxx                  */
#define DRIVER_OBJECT_DRIVER_EXTENSION  0x18    /* PDRIVER_EXTENSION                */
#define DRIVER_OBJECT_DRIVER_NAME       0x1C    /* UNICODE_STRING "\Driver\<name>" */
#define DRIVER_OBJECT_FAST_IO_DISPATCH  0x28    /* PFAST_IO_DISPATCH                */
#define DRIVER_OBJECT_DRIVER_UNLOAD     0x34    /* PDRIVER_UNLOAD                   */
#define DRIVER_OBJECT_MAJOR_FUNCTION    0x38    /* PDRIVER_DISPATCH[IRP_MJ_MAXIMUM] */
#define DRIVER_EXTENSION_COUNT          0x08    /* ULONG: reinitialization calls so far */
#define DRVO_BOOTREINIT_REGISTERED      0x20    /* IoRegisterBootDriverReinitialization */

#define IRP_MJ_CREATE                   0x00
#define IRP_MJ_CLOSE                    0x02
#define IRP_MJ_READ                     0x03
#define IRP_MJ_WRITE                    0x04
#define IRP_MJ_CLEANUP                  0x12
#define IRP_MJ_DEVICE_CONTROL           0x0E
#define IRP_MJ_INTERNAL_DEVICE_CONTROL  0x0F
#define IRP_MJ_POWER                    0x16
#define IRP_MJ_PNP                      0x1B
#define IRP_MJ_MAXIMUM_FUNCTION         IRP_MJ_PNP
#define IRP_MN_REMOVE_DEVICE            0x02    /* of IRP_MJ_PNP                    */
#define IRP_MN_QUERY_DEVICE_RELATIONS   0x07

#define IRP_MDL_ADDRESS                 0x04    /* PMDL MdlAddress                  */
#define IRP_SYSTEM_BUFFER               0x0C    /* AssociatedIrp.SystemBuffer       */
#define IRP_IO_STATUS_STATUS            0x18    /* IoStatus.Status                  */
#define IRP_IO_STATUS_INFORMATION       0x1C    /* IoStatus.Information             */
#define IRP_REQUESTOR_MODE              0x20    /* KPROCESSOR_MODE (CHAR)           */
#define IRP_PENDING_RETURNED            0x21    /* BOOLEAN PendingReturned          */
#define IRP_STACK_COUNT                 0x22    /* CHAR StackCount                  */
#define IRP_CURRENT_LOCATION            0x23    /* CHAR CurrentLocation             */
#define IRP_CANCEL                      0x24    /* BOOLEAN Cancel                   */
#define IRP_CANCEL_IRQL                 0x25    /* KIRQL CancelIrql                 */
#define IRP_USER_APC_CONTEXT            0x34    /* Overlay.AsynchronousParameters: a program's
                                                   OVERLAPPED structure             */
#define IRP_CANCEL_ROUTINE              0x38    /* PDRIVER_CANCEL CancelRoutine     */
#define IRP_CURRENT_STACK_LOCATION      0x60    /* Tail.Overlay.CurrentStackLocation */

#define IO_STACK_LOCATION_BYTES         0x24
#define STACK_MAJOR_FUNCTION            0x00
#define STACK_MINOR_FUNCTION            0x01
#define STACK_FLAGS                     0x02    /* SL_xxx                           */
#define STACK_CONTROL                   0x03    /* SL_xxx of the I/O manager's:     */
#define SL_PENDING_RETURNED             0x01
#define SL_INVOKE_ON_CANCEL             0x20    /* ... when to call the completion routine */
#define SL_INVOKE_ON_SUCCESS            0x40
#define SL_INVOKE_ON_ERROR              0x80
#define SL_INVOKE_ALWAYS                0xE0
#define STACK_OUTPUT_BUFFER_LENGTH      0x04    /* Parameters.DeviceIoControl.OutputBufferLength */
#define STACK_INPUT_BUFFER_LENGTH       0x08    /* Parameters.DeviceIoControl.InputBufferLength */
#define STACK_IO_CONTROL_CODE           0x0C    /* Parameters.DeviceIoControl.IoControlCode     */
#define STACK_TYPE3_INPUT_BUFFER        0x10    /* Parameters.DeviceIoControl.Type3InputBuffer: the
                                                   caller's own address (METHOD_NEITHER)        */
#define STACK_DEVICE_OBJECT             0x14    /* DeviceObject: the device the request goes to  */
#define STACK_FILE_OBJECT               0x18    /* FileObject: the caller's open device          */
#define STACK_COMPLETION_ROUTINE        0x1C    /* CompletionRoutine: of the driver above ...    */
#define STACK_COMPLETION_CONTEXT        0x20    /* ... and its Context                           */

#define KERNEL_MODE                     0       /* KPROCESSOR_MODE                  */
#define USER_MODE                       1
#define IO_NO_INCREMENT                 0
#define FILE_DEVICE_UNKNOWN             0x00000022UL
#define NONPAGED_POOL                   0       /* POOL_TYPE NonPagedPool           */
#define PAGED_POOL                      1       /* POOL_TYPE PagedPool              */

/* Opening a file or a named object (exntos_fastcall.c reads ntdll's header
   and opens the power-state callback). */
typedef struct _OBJECT_ATTRIBUTES {
    ULONG           Length;
    HANDLE          RootDirectory;
    UNICODE_STRING *ObjectName;
    ULONG           Attributes;
    PVOID           SecurityDescriptor;
    PVOID           SecurityQualityOfService;
} OBJECT_ATTRIBUTES;

typedef struct _IO_STATUS_BLOCK {
    NTSTATUS  Status;
    ULONG_PTR Information;
} IO_STATUS_BLOCK;

#define OBJ_CASE_INSENSITIVE            0x00000040UL
#define OBJ_KERNEL_HANDLE               0x00000200UL
#define GENERIC_READ                    0x80000000UL
#define SYNCHRONIZE                     0x00100000UL
#define FILE_SHARE_READ                 0x00000001UL
#define FILE_SHARE_WRITE                0x00000002UL
#define FILE_SHARE_DELETE               0x00000004UL
#define FILE_OPEN                       0x00000001UL
#define FILE_SYNCHRONOUS_IO_NONALERT    0x00000020UL
#define FILE_NON_DIRECTORY_FILE         0x00000040UL

/*----------------------------------------------------------------------------
 * The object manager's header in front of every object's body (x86,
 * identical on Windows 2000 and Windows XP).
 *--------------------------------------------------------------------------*/
#define OBJECT_HEADER_TYPE              0x08    /* POBJECT_TYPE                     */
#define OBJECT_HEADER_BODY              0x18    /* where the body begins            */
#define OBJECT_TYPE_NAME                0x40    /* OBJECT_TYPE.Name, UNICODE_STRING */
#define OBJECT_TYPE_INDEX               0x4C    /* OBJECT_TYPE.Index                */

/* The object type of an object, from its header. */
static __inline PVOID ExnObjectTypeOf(const void *body)
{
    return *(PVOID const *)((const UCHAR *)body - OBJECT_HEADER_BODY + OBJECT_HEADER_TYPE);
}

typedef NTSTATUS (__stdcall *DRIVER_DISPATCH)(PVOID deviceObject, PVOID irp);
typedef NTSTATUS (__stdcall *IO_COMPLETION_ROUTINE)(PVOID deviceObject, PVOID irp, PVOID context);

/*----------------------------------------------------------------------------
 * ntoskrnl.exe exports (build/ntoskrnl.def). Each is called at PASSIVE_LEVEL,
 * where DriverEntry, the unload routine and the dispatch routines of a
 * top-level device run.
 *--------------------------------------------------------------------------*/
__declspec(dllimport) KAFFINITY __stdcall KeQueryActiveProcessors(void);
__declspec(dllimport) void      __stdcall KeSetSystemAffinityThread(KAFFINITY affinity);
__declspec(dllimport) void      __stdcall KeRevertToUserAffinityThread(void);
__declspec(dllimport) PVOID     __stdcall KeGetCurrentThread(void);
__declspec(dllimport) PVOID     __stdcall IoGetCurrentProcess(void);
__declspec(dllimport) HANDLE    __stdcall PsGetCurrentProcessId(void);
__declspec(dllimport) HANDLE    __stdcall PsGetCurrentThreadId(void);
__declspec(dllimport) BOOLEAN   __stdcall PsGetVersion(ULONG *majorVersion, ULONG *minorVersion,
                                                       ULONG *buildNumber, UNICODE_STRING *csdVersion);
__declspec(dllimport) NTSTATUS  __stdcall PsLookupProcessByProcessId(HANDLE processId, PVOID *process);
__declspec(dllimport) NTSTATUS  __stdcall PsLookupThreadByThreadId(HANDLE threadId, PVOID *thread);
__declspec(dllimport) LONG      __fastcall ObfReferenceObject(PVOID object);
__declspec(dllimport) NTSTATUS  __stdcall ObReferenceObjectByHandle(HANDLE handle, ULONG desiredAccess, PVOID objectType,
                                                                    CHAR accessMode, PVOID *object,
                                                                    PVOID handleInformation);
__declspec(dllimport) void      __fastcall ObfDereferenceObject(PVOID object);
__declspec(dllimport) NTSTATUS  __stdcall ObQueryNameString(PVOID object, OBJECT_NAME_INFORMATION *objectNameInfo,
                                                            ULONG length, ULONG *returnLength);
__declspec(dllimport) NTSTATUS  __stdcall ZwQuerySystemInformation(ULONG informationClass, PVOID information,
                                                                   ULONG informationLength, ULONG *returnLength);
__declspec(dllimport) PVOID     __stdcall ExAllocatePoolWithTag(int poolType, ULONG numberOfBytes, ULONG tag);
__declspec(dllimport) void      __stdcall ExFreePool(PVOID pool);
__declspec(dllimport) void      __stdcall ProbeForWrite(PVOID address, ULONG length, ULONG alignment);
__declspec(dllimport) PVOID     __stdcall ExAllocatePoolWithQuotaTag(int poolType, ULONG numberOfBytes, ULONG tag);
__declspec(dllimport) void      __stdcall KeQuerySystemTime(LONGLONG *currentTime);
__declspec(dllimport) NTSTATUS  __stdcall IoWMIWriteEvent(PVOID wnodeEventItem);
__declspec(dllimport) NTSTATUS  __stdcall IoCreateDevice(PVOID driverObject, ULONG deviceExtensionSize,
                                                         UNICODE_STRING *deviceName, ULONG deviceType,
                                                         ULONG deviceCharacteristics, BOOLEAN exclusive,
                                                         PVOID *deviceObject);
__declspec(dllimport) void      __stdcall IoDeleteDevice(PVOID deviceObject);
__declspec(dllimport) void      __fastcall IofCompleteRequest(PVOID irp, CHAR priorityBoost);
/* Handle tables (exntos_handleinfo.c). The enumeration callback runs with the
   table's and the entry's locks held; it returns TRUE to stop. */
typedef BOOLEAN (__stdcall *EX_ENUMERATE_HANDLE_ROUTINE)(PVOID handleTableEntry, HANDLE handle, PVOID parameter);
__declspec(dllimport) BOOLEAN   __stdcall ExEnumHandleTable(PVOID handleTable, EX_ENUMERATE_HANDLE_ROUTINE routine,
                                                            PVOID parameter, HANDLE *handle);
__declspec(dllimport) BOOLEAN   __stdcall ObFindHandleForObject(PVOID process, PVOID object, PVOID objectType,
                                                                PVOID handleInformation, HANDLE *handle);
__declspec(dllimport) NTSTATUS  __stdcall ObOpenObjectByPointer(PVOID object, ULONG handleAttributes,
                                                                PVOID passedAccessState, ULONG desiredAccess,
                                                                PVOID objectType, CHAR accessMode, HANDLE *handle);
__declspec(dllimport) NTSTATUS  __stdcall ZwClose(HANDLE handle);
__declspec(dllimport) NTSTATUS  __stdcall KeWaitForSingleObject(PVOID object, int waitReason, CHAR waitMode,
                                                                BOOLEAN alertable, LONGLONG *timeout);
__declspec(dllimport) LONG      __stdcall KeReleaseMutant(PVOID mutant, LONG increment, BOOLEAN abandoned,
                                                          BOOLEAN wait);
__declspec(dllimport) void      __stdcall KeEnterCriticalRegion(void);
__declspec(dllimport) void      __stdcall KeLeaveCriticalRegion(void);
/* A kernel mutex (KMUTEX: 32 bytes on x86, used only through these routines;
   owning one keeps normal kernel APCs off). */
typedef struct _KMUTEX { ULONG Opaque[8]; } KMUTEX;
__declspec(dllimport) void      __stdcall KeInitializeMutex(KMUTEX *mutex, ULONG level);
__declspec(dllimport) LONG      __stdcall KeReleaseMutex(KMUTEX *mutex, BOOLEAN wait);
/* Files, callbacks and delays (exntos_fastcall.c). */
__declspec(dllimport) void      __stdcall RtlInitUnicodeString(UNICODE_STRING *destination, const WCHAR *source);
__declspec(dllimport) NTSTATUS  __stdcall ZwCreateFile(HANDLE *fileHandle, ULONG desiredAccess,
                                                       OBJECT_ATTRIBUTES *objectAttributes, IO_STATUS_BLOCK *ioStatus,
                                                       LONGLONG *allocationSize, ULONG fileAttributes,
                                                       ULONG shareAccess, ULONG createDisposition,
                                                       ULONG createOptions, PVOID eaBuffer, ULONG eaLength);
__declspec(dllimport) NTSTATUS  __stdcall ZwReadFile(HANDLE fileHandle, HANDLE event, PVOID apcRoutine,
                                                     PVOID apcContext, IO_STATUS_BLOCK *ioStatus, PVOID buffer,
                                                     ULONG length, LONGLONG *byteOffset, ULONG *key);
typedef void (__stdcall *CALLBACK_FUNCTION)(PVOID callbackContext, PVOID argument1, PVOID argument2);
__declspec(dllimport) NTSTATUS  __stdcall ExCreateCallback(PVOID *callbackObject, OBJECT_ATTRIBUTES *objectAttributes,
                                                           BOOLEAN create, BOOLEAN allowMultipleCallbacks);
__declspec(dllimport) PVOID     __stdcall ExRegisterCallback(PVOID callbackObject, CALLBACK_FUNCTION callbackFunction,
                                                             PVOID callbackContext);
__declspec(dllimport) void      __stdcall ExUnregisterCallback(PVOID callbackRegistration);
__declspec(dllimport) NTSTATUS  __stdcall KeDelayExecutionThread(CHAR waitMode, BOOLEAN alertable, LONGLONG *interval);
typedef void (__stdcall *CREATE_PROCESS_NOTIFY_ROUTINE)(HANDLE parentId, HANDLE processId, BOOLEAN create);
__declspec(dllimport) NTSTATUS  __stdcall PsSetCreateProcessNotifyRoutine(CREATE_PROCESS_NOTIFY_ROUTINE routine,
                                                                          BOOLEAN remove);
/* The kernel's variables POBJECT_TYPE PsProcessType, MmSectionObjectType and
   IoFileObjectType themselves (dllimport data: the name is the variable, its
   value the object type -- the DDK's "*PsProcessType" goes through the import
   slot instead). */
__declspec(dllimport) extern PVOID PsProcessType;
__declspec(dllimport) extern PVOID MmSectionObjectType;
__declspec(dllimport) extern PVOID IoFileObjectType;
/* The highest user-mode address plus one page: a user-mode caller's
   buffers lie below it (MM_USER_PROBE_ADDRESS). */
__declspec(dllimport) extern PVOID MmUserProbeAddress;
/* The System process (EPROCESS), the kernel's variable itself. */
__declspec(dllimport) extern PVOID PsInitialSystemProcess;
__declspec(dllimport) CHAR      __stdcall ExGetPreviousMode(void);
/* The address of a routine the kernel or the HAL exports, by name. */
__declspec(dllimport) PVOID     __stdcall MmGetSystemRoutineAddress(UNICODE_STRING *systemRoutineName);
/* The processor's fourth control register, and the bits of it the driver looks
   at. */
#define CR4_PAE                         0x00000020UL    /* page table entries of 64 bits: the PAE kernel */
#define CR4_OSFXSR                      0x00000200UL    /* FXSAVE and FXRSTOR, enabled by the kernel     */
static __inline ULONG ExnReadCr4(void)
{
    ULONG value;
    __asm__ __volatile__("movl %%cr4, %0" : "=r"(value));
    return value;
}
/* The C runtime routines ntoskrnl.exe exports for drivers (cdecl). */
void *memcpy(void *destination, const void *source, unsigned int count);
void *memmove(void *destination, const void *source, unsigned int count);
void *memset(void *destination, int value, unsigned int count);

/*----------------------------------------------------------------------------
 * Kernel types and routines of Windows XP's exports (exntos_exports.c and
 * the files whose code it publishes).
 *--------------------------------------------------------------------------*/
typedef UCHAR KIRQL;
typedef ULONG_PTR KSPIN_LOCK;
#define DISPATCH_LEVEL                  2

typedef struct _LIST_ENTRY {
    struct _LIST_ENTRY *Flink;
    struct _LIST_ENTRY *Blink;
} LIST_ENTRY;

/* A kernel event (KEVENT: its 16-byte dispatcher header, used only through
   the kernel's routines). */
typedef struct _KEVENT { ULONG Opaque[4]; } KEVENT;
#define NOTIFICATION_EVENT              0       /* EVENT_TYPE NotificationEvent      */
#define SYNCHRONIZATION_EVENT           1       /* EVENT_TYPE SynchronizationEvent   */
#define NotificationEvent               NOTIFICATION_EVENT
#define SynchronizationEvent            SYNCHRONIZATION_EVENT
#define EXECUTIVE_WAIT_REASON           0       /* KWAIT_REASON Executive            */

/* A push lock: one pointer-sized word (exntos_pushlock.c tells its layout). */
typedef struct _EX_PUSH_LOCK { volatile ULONG_PTR Value; } EX_PUSH_LOCK;

/* An in-stack queued spin lock's handle (exntos_queuedlock.c). */
typedef struct _KSPIN_LOCK_QUEUE {
    struct _KSPIN_LOCK_QUEUE *volatile Next;
    volatile ULONG_PTR                 Lock;   /* the spin lock, and WAIT / OWNER in bits 0, 1 */
} KSPIN_LOCK_QUEUE;
typedef struct _KLOCK_QUEUE_HANDLE {
    KSPIN_LOCK_QUEUE LockQueue;
    KIRQL            OldIrql;
} KLOCK_QUEUE_HANDLE;

/* A system work item (WORK_QUEUE_ITEM, what ExInitializeWorkItem fills). */
typedef void (__stdcall *WORKER_THREAD_ROUTINE)(PVOID parameter);
typedef struct _WORK_QUEUE_ITEM {
    LIST_ENTRY             List;
    WORKER_THREAD_ROUTINE  WorkerRoutine;
    PVOID                  Parameter;
} WORK_QUEUE_ITEM;
#define DELAYED_WORK_QUEUE              1       /* WORK_QUEUE_TYPE DelayedWorkQueue (CriticalWorkQueue is 0) */

/* An object type's description for ObCreateObjectType (Windows 2000's
   OBJECT_TYPE_INITIALIZER, 0x4C bytes -- as Windows 2000's WMI fills it for
   its WmiGuid type). */
typedef struct _GENERIC_MAPPING {
    ULONG GenericRead;
    ULONG GenericWrite;
    ULONG GenericExecute;
    ULONG GenericAll;
} GENERIC_MAPPING;
typedef struct _OBJECT_TYPE_INITIALIZER {
    USHORT          Length;
    BOOLEAN         UseDefaultObject;
    BOOLEAN         CaseInsensitive;
    ULONG           InvalidAttributes;
    GENERIC_MAPPING GenericMapping;
    ULONG           ValidAccessMask;
    BOOLEAN         SecurityRequired;
    BOOLEAN         MaintainHandleCount;
    BOOLEAN         MaintainTypeList;
    int             PoolType;
    ULONG           DefaultPagedPoolCharge;
    ULONG           DefaultNonPagedPoolCharge;
    PVOID           DumpProcedure;
    PVOID           OpenProcedure;
    PVOID           CloseProcedure;
    PVOID           DeleteProcedure;
    PVOID           ParseProcedure;
    PVOID           SecurityProcedure;
    PVOID           QueryNameProcedure;
    PVOID           OkayToCloseProcedure;
} OBJECT_TYPE_INITIALIZER;
#define OBJ_OPENLINK                    0x00000100UL
/* WMI's access rights and Windows 2000's mapping of them (WmipGenericMapping,
   the WmiGuid type's valid access mask). */
#define WMI_GENERIC_READ_MAPPING        0x00020001UL
#define WMI_GENERIC_WRITE_MAPPING       0x00020002UL
#define WMI_GENERIC_EXECUTE_MAPPING     0x00020010UL
#define WMI_GENERIC_ALL_MAPPING         0x000207FFUL
#define WMI_VALID_ACCESS_MASK           0x001F07FFUL

/* A privilege's LUID, passed by value as SeSinglePrivilegeCheck takes it. */
typedef struct _EXN_PRIVILEGE_LUID { ULONG LowPart; LONG HighPart; } EXN_PRIVILEGE_LUID;
__declspec(dllimport) BOOLEAN   __stdcall SeSinglePrivilegeCheck(EXN_PRIVILEGE_LUID privilegeValue, CHAR previousMode);

__declspec(dllimport) void      __stdcall KeInitializeEvent(KEVENT *event, int type, BOOLEAN state);
__declspec(dllimport) LONG      __stdcall KeSetEvent(KEVENT *event, LONG increment, BOOLEAN wait);
__declspec(dllimport) void      __stdcall KeSetEventBoostPriority(KEVENT *event, PVOID *thread);
__declspec(dllimport) LONG      __stdcall KeSetPriorityThread(PVOID thread, LONG priority);
__declspec(dllimport) void      __stdcall PsChargePoolQuota(PVOID process, int poolType, ULONG_PTR amount);
__declspec(dllimport) NTSTATUS  __stdcall ObCreateObjectType(UNICODE_STRING *typeName,
                                                             OBJECT_TYPE_INITIALIZER *initializer,
                                                             PVOID securityDescriptor, PVOID *objectType);
__declspec(dllimport) NTSTATUS  __stdcall ObCreateObject(CHAR probeMode, PVOID objectType,
                                                         OBJECT_ATTRIBUTES *objectAttributes, CHAR ownershipMode,
                                                         PVOID parseContext, ULONG objectBodySize,
                                                         ULONG pagedPoolCharge, ULONG nonPagedPoolCharge,
                                                         PVOID *object);
__declspec(dllimport) NTSTATUS  __stdcall ObInsertObject(PVOID object, PVOID passedAccessState, ULONG desiredAccess,
                                                         ULONG objectPointerBias, PVOID *newObject, HANDLE *handle);
__declspec(dllimport) void      __stdcall ExQueueWorkItem(WORK_QUEUE_ITEM *workItem, int queueType);
__declspec(dllimport) void      __stdcall IoReleaseCancelSpinLock(KIRQL irql);
__declspec(dllimport) void      __fastcall KefAcquireSpinLockAtDpcLevel(KSPIN_LOCK *spinLock);
__declspec(dllimport) void      __fastcall KefReleaseSpinLockFromDpcLevel(KSPIN_LOCK *spinLock);
/* hal.dll (build/hal.def). */
/* The registry, read as the kernel reads it at boot (the debug filter, the
   memory-condition thresholds). */
#define KEY_QUERY_VALUE_ACCESS              0x0001UL
#define KEY_VALUE_PARTIAL_INFORMATION_CLASS 2      /* index, type, data length, data */
#define REG_SZ_TYPE                         1UL
#define REG_DWORD_TYPE                      4UL
#define KEY_SET_VALUE_ACCESS                0x0002UL
#define REG_MULTI_SZ_TYPE                   7UL
__declspec(dllimport) NTSTATUS  __stdcall ZwOpenKey(HANDLE *key, ULONG desiredAccess, OBJECT_ATTRIBUTES *attributes);
__declspec(dllimport) NTSTATUS  __stdcall ZwCreateKey(HANDLE *key, ULONG desiredAccess, OBJECT_ATTRIBUTES *attributes,
                                                      ULONG titleIndex, UNICODE_STRING *className,
                                                      ULONG createOptions, ULONG *disposition);
__declspec(dllimport) NTSTATUS  __stdcall ZwDeleteKey(HANDLE key);
__declspec(dllimport) NTSTATUS  __stdcall ZwLoadDriver(UNICODE_STRING *driverServiceName);
__declspec(dllimport) NTSTATUS  __stdcall ZwEnumerateKey(HANDLE key, ULONG index, ULONG informationClass,
                                                         PVOID keyInformation, ULONG length, ULONG *resultLength);
/* A driver's reinitialization routine (DRIVER_REINITIALIZE): the kernel
   calls the routines IoRegisterDriverReinitialization registers once the
   system-start drivers are in (or at once after a driver started later),
   those IoRegisterBootDriverReinitialization registers after the boot
   drivers. */
typedef void (__stdcall *DRIVER_REINITIALIZE_ROUTINE)(PVOID driverObject, PVOID context, ULONG count);
__declspec(dllimport) void      __stdcall IoRegisterDriverReinitialization(PVOID driverObject,
                                                                         DRIVER_REINITIALIZE_ROUTINE routine,
                                                                         PVOID context);
__declspec(dllimport) void      __stdcall IoRegisterBootDriverReinitialization(PVOID driverObject,
                                                                             DRIVER_REINITIALIZE_ROUTINE routine,
                                                                             PVOID context);
/* RtlQueryRegistryValues and what it is asked (ntddk.h); the values of one
   key are read by its queries, one after the other, up to an empty one. */
typedef NTSTATUS (__stdcall *REGISTRY_QUERY_ROUTINE)(WCHAR *valueName, ULONG valueType, PVOID valueData,
                                                     ULONG valueLength, PVOID context, PVOID entryContext);
typedef struct _RTL_QUERY_REGISTRY_TABLE {
    REGISTRY_QUERY_ROUTINE QueryRoutine;
    ULONG                  Flags;
    const WCHAR           *Name;
    PVOID                  EntryContext;
    ULONG                  DefaultType;
    PVOID                  DefaultData;
    ULONG                  DefaultLength;
} RTL_QUERY_REGISTRY_TABLE;
#define REGISTRY_ABSOLUTE                   0       /* RTL_REGISTRY_ABSOLUTE                        */
#define REGISTRY_CONTROL                    2       /* RTL_REGISTRY_CONTROL: CurrentControlSet\Control */
#define REGISTRY_DEVICEMAP                  4       /* RTL_REGISTRY_DEVICEMAP                       */
#define REGISTRY_HANDLE                     0x40000000UL    /* RTL_REGISTRY_HANDLE: the path is a key's handle */
#define REGISTRY_QUERY_REQUIRED             0x00000004UL    /* RTL_QUERY_REGISTRY_REQUIRED          */
__declspec(dllimport) NTSTATUS  __stdcall RtlQueryRegistryValues(ULONG relativeTo, const WCHAR *path,
                                                                 RTL_QUERY_REGISTRY_TABLE *queryTable, PVOID context,
                                                                 PVOID environment);
__declspec(dllimport) NTSTATUS  __stdcall RtlWriteRegistryValue(ULONG relativeTo, const WCHAR *path,
                                                                const WCHAR *valueName, ULONG valueType,
                                                                const void *valueData, ULONG valueLength);
#define KEY_VALUE_FULL_INFORMATION_CLASS    1       /* KEY_VALUE_FULL_INFORMATION                   */
typedef struct _KEY_VALUE_FULL_INFORMATION {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataOffset;                       /* from the structure's start                          */
    ULONG DataLength;
    ULONG NameLength;                       /* bytes                                               */
    WCHAR Name[1];
} KEY_VALUE_FULL_INFORMATION;

/* A kernel APC (KAPC, 48 bytes on x86), used only through these routines. */
typedef struct _KAPC { ULONG Opaque[12]; } KAPC;
typedef void (__stdcall *KKERNEL_ROUTINE)(KAPC *apc, PVOID *normalRoutine, PVOID *normalContext,
                                          PVOID *systemArgument1, PVOID *systemArgument2);
#define ORIGINAL_APC_ENVIRONMENT            0
__declspec(dllimport) void      __stdcall KeInitializeApc(KAPC *apc, PVOID thread, int environment,
                                                          KKERNEL_ROUTINE kernelRoutine, PVOID rundownRoutine,
                                                          PVOID normalRoutine, CHAR processorMode, PVOID normalContext);
__declspec(dllimport) BOOLEAN   __stdcall KeInsertQueueApc(KAPC *apc, PVOID systemArgument1, PVOID systemArgument2,
                                                           LONG increment);

/* The kernel's interlocked list routines (the reinitialization queues are
   kept with them). */
__declspec(dllimport) LIST_ENTRY *__fastcall ExfInterlockedRemoveHeadList(LIST_ENTRY *listHead, KSPIN_LOCK *spinLock);
__declspec(dllimport) LIST_ENTRY *__fastcall ExfInterlockedInsertTailList(LIST_ENTRY *listHead, LIST_ENTRY *listEntry,
                                                                         KSPIN_LOCK *spinLock);

/* A load-image notification (PsSetLoadImageNotifyRoutine): the image's
   name, the process it is mapped into (0 for a kernel-mode image the kernel
   loads), and IMAGE_INFO. */
typedef struct _EXN_IMAGE_INFO {
    ULONG Properties;                   /* bits 0-7 ImageAddressingMode, bit 8 SystemModeImage */
    PVOID ImageBase;
    ULONG ImageSelector;
    ULONG ImageSize;
    ULONG ImageSectionNumber;
} EXN_IMAGE_INFO;
#define IMAGE_INFO_SYSTEM_MODE_IMAGE    0x00000100UL
typedef void (__stdcall *LOAD_IMAGE_NOTIFY_ROUTINE)(UNICODE_STRING *fullImageName, HANDLE processId,
                                                    EXN_IMAGE_INFO *imageInfo);
__declspec(dllimport) NTSTATUS  __stdcall PsSetLoadImageNotifyRoutine(LOAD_IMAGE_NOTIFY_ROUTINE notifyRoutine);
__declspec(dllimport) NTSTATUS  __stdcall ZwSetValueKey(HANDLE key, UNICODE_STRING *valueName, ULONG titleIndex,
                                                        ULONG type, PVOID data, ULONG dataSize);
__declspec(dllimport) NTSTATUS  __stdcall ZwDeleteValueKey(HANDLE key, UNICODE_STRING *valueName);
__declspec(dllimport) NTSTATUS  __stdcall ZwQueryValueKey(HANDLE key, UNICODE_STRING *valueName, ULONG informationClass,
                                                          PVOID information, ULONG length, ULONG *resultLength);

__declspec(dllimport) KIRQL     __stdcall KeGetCurrentIrql(void);
#define PASSIVE_IRQL                    0
__declspec(dllimport) KIRQL     __fastcall KfRaiseIrql(KIRQL newIrql);
__declspec(dllimport) void      __fastcall KfLowerIrql(KIRQL newIrql);
__declspec(dllimport) KIRQL     __fastcall KfAcquireSpinLock(KSPIN_LOCK *spinLock);
__declspec(dllimport) void      __fastcall KfReleaseSpinLock(KSPIN_LOCK *spinLock, KIRQL newIrql);

/* The interlocked operations, inline (LOCK-prefixed instructions; each is a
   full barrier on x86). */
static __inline LONG InterlockedExchange(volatile LONG *target, LONG value)
{
    return __atomic_exchange_n(target, value, __ATOMIC_SEQ_CST);
}
static __inline LONG InterlockedCompareExchange(volatile LONG *target, LONG exchange, LONG comperand)
{
    return __sync_val_compare_and_swap(target, comperand, exchange);
}
static __inline LONG InterlockedExchangeAdd(volatile LONG *target, LONG value)
{
    return __sync_fetch_and_add(target, value);
}
static __inline LONG InterlockedIncrement(volatile LONG *target) { return __sync_add_and_fetch(target, 1); }
static __inline LONG InterlockedDecrement(volatile LONG *target) { return __sync_sub_and_fetch(target, 1); }

/* Doubly linked lists (ntddk.h's inline routines), under the caller's lock. */
static __inline void InitializeListHead(LIST_ENTRY *head) { head->Flink = head->Blink = head; }
static __inline BOOLEAN IsListEmpty(const LIST_ENTRY *head) { return head->Flink == head; }
/* The entry is then a list of its own: removing it again does nothing. */
static __inline void RemoveEntryList(LIST_ENTRY *entry)
{
    entry->Blink->Flink = entry->Flink;
    entry->Flink->Blink = entry->Blink;
    entry->Flink = entry->Blink = entry;
}
static __inline void InsertHeadList(LIST_ENTRY *head, LIST_ENTRY *entry)
{
    entry->Flink = head->Flink;
    entry->Blink = head;
    head->Flink->Blink = entry;
    head->Flink = entry;
}

static __inline void InsertTailList(LIST_ENTRY *head, LIST_ENTRY *entry)
{
    entry->Flink = head;
    entry->Blink = head->Blink;
    head->Blink->Flink = entry;
    head->Blink = entry;
}
/* The record a list entry (`link`) is the member `field` of. */
#define CONTAINING_RECORD(link, type, field) ((type *)((UCHAR *)(link) - (ULONG_PTR)&((type *)0)->field))

/*----------------------------------------------------------------------------
 * What the parts share.
 *--------------------------------------------------------------------------*/
/* A request to \Device\ExNtos (IOCTL_EXNTOS_QUERY_SYSTEM_INFORMATION): the
   caller's four arguments of NtQuerySystemInformation, in their order -- the
   ntdll routine hands over its own argument block. */
typedef struct _EXNTOS_QUERY_REQUEST {
    ULONG   SystemInformationClass;     /* 5, 55, 57, 60 or 64      */
    PVOID   SystemInformation;
    ULONG   SystemInformationLength;
    ULONG  *ReturnLength;               /* optional                 */
} EXNTOS_QUERY_REQUEST;

/* A request to \Device\ExNtos (IOCTL_EXNTOS_QUERY_INFORMATION_PROCESS): the
   caller's five arguments of NtQueryInformationProcess, in their order. */
typedef struct _EXNTOS_PROCESS_QUERY_REQUEST {
    HANDLE  ProcessHandle;
    ULONG   ProcessInformationClass;    /* 27                       */
    PVOID   ProcessInformation;
    ULONG   ProcessInformationLength;
    ULONG  *ReturnLength;               /* optional                 */
} EXNTOS_PROCESS_QUERY_REQUEST;

/* Who asks, for the answers: the caller's mode and process, and the file
   object of the handle the ntdll routine opened to the device for this very
   query -- a handle a caller on Windows XP never has, so no answer counts
   it (class 5's and 57's HandleCount of the caller, class 64's list). */
typedef struct _EXNTOS_CALLER {
    CHAR    RequestorMode;              /* KERNEL_MODE or USER_MODE  */
    ULONG   ProcessId;
    PVOID   DeviceFileObject;
} EXNTOS_CALLER;

/* EXNTOS_CALLER.ProcessId of a caller that reached the answers through the
   kernel's service table, not through the device: no process holds a handle
   to the device for it (no process id is ever odd). */
#define EXNTOS_CALLER_WITHOUT_DEVICE_HANDLE 0xFFFFFFFFUL

/* exntos_procinfo.c: Windows XP's answers this driver gives -- for
   NtQuerySystemInformation classes 5, 57 (exntos_procinfo.c), 55, 60
   (exntos_numa.c) and 64 (exntos_handleinfo.c), for NtQueryInformationProcess
   class 27 -- or EXNTOS_NOT_SERVED_HERE (STATUS_INVALID_INFO_CLASS) when
   Windows 2000's own service answers. */
NTSTATUS ExnAnswerSystemInformation(const EXNTOS_QUERY_REQUEST *request, const EXNTOS_CALLER *caller);
NTSTATUS ExnAnswerProcessInformation(const EXNTOS_PROCESS_QUERY_REQUEST *request, const EXNTOS_CALLER *caller);

/* exntos_procinfo.c: is the running kernel Windows 2000 (5.0.2195) with the
   thread and process layout exntos_layout.h describes? Checked against the
   calling thread and process (call it from DriverEntry or a system thread). */
BOOLEAN ExnKernelLayoutVerified(void);

/* exntos_procinfo.c: create / delete \Device\ExNtos. Starting it fails
   quietly -- when the device cannot be created every class keeps Windows
   2000's answer; on a kernel whose structures it cannot verify the device
   serves the NUMA classes and leaves the process and handle classes to
   Windows 2000. */
void ExnStartInformationDevice(PVOID driverObject);
void ExnStopInformationDevice(void);

/* exntos_procinfo.c: Windows 2000's own SystemProcessInformation, the whole
   of it, in paged pool (the caller frees it; NULL when it cannot be had), and
   whether every entry of it lies within it. */
UCHAR  *ExnTakeProcessSnapshot(ULONG *snapshotBytes);
BOOLEAN ExnProcessSnapshotReadable(const UCHAR *snapshot, ULONG snapshotBytes);

/* exntos_procinfo.c: the number of the page a process's page directory lies in,
   as Windows XP's memory manager gives it (`process`: a referenced EPROCESS). */
ULONG ExnPageDirectoryFrame(const UCHAR *process);

/* exntos_handleinfo.c: find and check what class 64 needs (at start), and
   answer it -- STATUS_INVALID_INFO_CLASS, Windows 2000's own answer, when the
   start found the kernel's structures not as it knows them. */
void     ExnStartHandleInformation(void);
BOOLEAN  ExnHandleInformationAvailable(void);
NTSTATUS ExnQueryExtendedHandleInformation(const EXNTOS_QUERY_REQUEST *request, const EXNTOS_CALLER *caller);

/* exntos_numa.c: Windows XP's NUMA classes -- SystemNumaProcessorMap (55) and
   SystemNumaAvailableMemory (60) -- for the one node of a Windows 2000
   machine, as Windows XP's kernel answers them. */
#define SYSTEM_NUMA_PROCESSOR_MAP_CLASS     55
#define SYSTEM_NUMA_AVAILABLE_MEMORY_CLASS  60
NTSTATUS ExnQueryNumaInformation(const EXNTOS_QUERY_REQUEST *request, const EXNTOS_CALLER *caller);

/* exntos_handleinfo.c: the object one handle of `process` (a referenced
   EPROCESS) refers to, referenced for the caller -- NULL when the process has
   no such handle (any more), its object is not of `objectType`, or handle
   tables cannot be walked on this kernel. And whether an object type has the
   name `name` (a NUL-terminated wide string). */
PVOID    ExnReferenceProcessHandleObject(PVOID process, HANDLE handle, PVOID objectType);
BOOLEAN  ExnObjectTypeNamed(const UCHAR *objectType, const WCHAR *name);

/* exntos_imagename.c: Windows XP's image name of every process of one
   SystemProcessInformation snapshot, in the snapshot's order. An entry whose
   Length is 0 keeps the name Windows 2000 gave it (XP's own fallback: the
   idle process, System, a process that has ended). */
typedef struct _EXNTOS_IMAGE_NAME {
    USHORT  Length;                     /* bytes, without a NUL; 0: none     */
    WCHAR  *Buffer;                     /* the characters, held for the list */
    PVOID   Holder;                     /* what keeps them (exntos_imagename.c) */
} EXNTOS_IMAGE_NAME;

typedef struct _EXNTOS_IMAGE_NAMES {
    ULONG             Count;            /* the snapshot's processes          */
    EXNTOS_IMAGE_NAME Names[1];         /* Count of them                     */
} EXNTOS_IMAGE_NAMES;

/* exntos_imagename.c: the whole image file name of one process (a
   referenced EPROCESS) as Windows XP's SeLocateProcessImageName gives it
   ("\Device\HarddiskVolume1\WINNT\explorer.exe"), held in `fileName` until
   ExnReleaseImageName -- or the status XP answers when it has none
   (STATUS_UNSUCCESSFUL for a process without an image section, the file
   system's status when it cannot name the file). STATUS_INVALID_INFO_CLASS
   when the names cannot be had on this kernel. */
NTSTATUS            ExnHoldProcessImageFileName(PVOID process, EXNTOS_IMAGE_NAME *fileName);
void                ExnReleaseImageName(EXNTOS_IMAGE_NAME *name);

/* Checked at start (after ExnStartHandleInformation); the names kept
   between queries let go at unload. The list is NULL when the names cannot
   be had at all -- every entry then keeps Windows 2000's. */
void                ExnStartImageNames(void);
void                ExnStopImageNames(void);
EXNTOS_IMAGE_NAMES *ExnLocateImageNames(const UCHAR *snapshot);
void                ExnFreeImageNames(EXNTOS_IMAGE_NAMES *names);

/* exntos_fastcall.c: Windows XP's fast system calls -- started last in
   DriverEntry (the setup itself may wait for the first process creation),
   stopped first at unload. The start keeps Windows 2000's way whenever
   anything it needs is not there. */
void     ExnStartFastSystemCalls(void);
void     ExnStopFastSystemCalls(void);

/* exntos.c: from now on the driver cannot be stopped -- until the restart,
   which unloads nothing (exntos_fastcall.c calls it once Windows XP's fast
   system calls are in service; see STOPPING there). */
void     ExnKeepLoadedUntilRestart(void);

/* exntos_cookie.c: SharedUserData->Cookie, set once at load as Windows XP SP2's
   and Vista's kernels set it (kept when the driver stops). */
void     ExnInitializeSystemCookie(void);

/* Windows XP's debug-print filter (exntos_debugfilter.c). */
void     ExnLoadDebugFilter(void);
NTSTATUS ExnQueryDebugFilterState(ULONG componentId, ULONG level, ULONG *answer);
NTSTATUS ExnSetDebugFilterState(ULONG componentId, ULONG level, ULONG state, CHAR requestorMode);

/*----------------------------------------------------------------------------
 * Windows XP's kernel exports for drivers built for Windows XP
 * (exntos_exports.c publishes them in the kernel's and the HAL's export
 * tables; the routines are in the files named).
 *--------------------------------------------------------------------------*/
void  ExnPublishKernelExports(void);            /* DriverEntry, once (ks.sys's names as  */
                                                /* the kernel loads it)                  */
ULONG ExnKernelExportsPublished(void);          /* how many names it added               */

/* exntos_pushlock.c */
void __fastcall ExnAcquirePushLockExclusive(EX_PUSH_LOCK *pushLock);
void __fastcall ExnAcquirePushLockShared(EX_PUSH_LOCK *pushLock);
void __fastcall ExnReleasePushLock(EX_PUSH_LOCK *pushLock);

/* exntos_rundown.c: Windows XP's run-down protection. The caller's word is
   ntddk.h's EX_RUNDOWN_REF (one pointer-sized word); the routines are the
   exports of that name (exntos_xpexports.h) and serve this driver too
   (exntos_regcallback.c). */
typedef struct _EX_RUNDOWN_REF {
    volatile ULONG_PTR Count;
} EX_RUNDOWN_REF;
void    __fastcall ExnInitializeRundownProtection(EX_RUNDOWN_REF *runRef);
void    __fastcall ExnReInitializeRundownProtection(EX_RUNDOWN_REF *runRef);
void    __fastcall ExnRundownCompleted(EX_RUNDOWN_REF *runRef);
BOOLEAN __fastcall ExnAcquireRundownProtection(EX_RUNDOWN_REF *runRef);
BOOLEAN __fastcall ExnAcquireRundownProtectionEx(EX_RUNDOWN_REF *runRef, ULONG count);
void    __fastcall ExnReleaseRundownProtection(EX_RUNDOWN_REF *runRef);
void    __fastcall ExnReleaseRundownProtectionEx(EX_RUNDOWN_REF *runRef, ULONG count);
void    __fastcall ExnWaitForRundownProtectionRelease(EX_RUNDOWN_REF *runRef);

/* exntos_queuedlock.c */
void            ExnLearnSpinLockFlavours(void);         /* DriverEntry, once */
void __fastcall ExnAcquireInStackQueuedSpinLock(KSPIN_LOCK *spinLock, KLOCK_QUEUE_HANDLE *lockHandle);
void __fastcall ExnReleaseInStackQueuedSpinLock(KLOCK_QUEUE_HANDLE *lockHandle);
void __fastcall ExnAcquireInStackQueuedSpinLockAtDpcLevel(KSPIN_LOCK *spinLock, KLOCK_QUEUE_HANDLE *lockHandle);
void __fastcall ExnReleaseInStackQueuedSpinLockFromDpcLevel(KLOCK_QUEUE_HANDLE *lockHandle);

/* exntos_xpkernel.c (the last three are assembly with Windows XP's register
   conventions; only their addresses are taken here). */
void      __stdcall ExnFlushQueuedDpcs(void);
void                ExnLearnLargestCacheLine(void);     /* DriverEntry, once */
ULONG     __stdcall ExnGetRecommendedSharedDataAlignment(void);
NTSTATUS  __stdcall ExnChargeProcessPoolQuota(PVOID process, int poolType, ULONG_PTR amount);
LONGLONG  __fastcall ExnInterlockedCompareExchange64(volatile LONGLONG *destination, LONGLONG *exchange,
                                                     LONGLONG *comperand);
PVOID     __fastcall ExnInterlockedPushEntrySList(PVOID listHead, PVOID listEntry);
void                ExnUnsignedDivideWithRemainder64(void);

/* exntos_trace.c: Windows XP's tracing exports over Windows 2000's trace
   sessions (the message event's arguments: pairs of an address and a length,
   ended by NULL). */
void                ExnLearnTraceLogger(void);          /* DriverEntry, once: the logger, read from
                                                           the kernel's code                       */
BOOLEAN             ExnTraceLoggerAvailable(void);
PVOID               ExnWmiServiceDevice(void);          /* Windows 2000's, or NULL                 */
ULONG               ExnAcquireSessionOfGuid(const void *guid);  /* a running session's id, held; 0: none */
void                ExnReleaseSession(ULONG loggerId);
NTSTATUS __cdecl    ExnWmiTraceMessage(ULONGLONG loggerHandle, ULONG messageFlags, const void *messageGuid,
                                       ULONG messageNumber, ...);
NTSTATUS __stdcall  ExnWmiTraceMessageVa(ULONGLONG loggerHandle, ULONG messageFlags, const void *messageGuid,
                                         USHORT messageNumber, __builtin_va_list arguments);
NTSTATUS __stdcall  ExnWmiQueryTraceInformation(ULONG informationClass, PVOID information, ULONG length,
                                                ULONG *returnLength, PVOID buffer);
NTSTATUS __stdcall  ExnWmiStartTrace(PVOID loggerInformation);
NTSTATUS __stdcall  ExnWmiStopTrace(PVOID loggerInformation);
NTSTATUS __stdcall  ExnWmiQueryTrace(PVOID loggerInformation);
NTSTATUS __stdcall  ExnWmiUpdateTrace(PVOID loggerInformation);
NTSTATUS __stdcall  ExnWmiFlushTrace(PVOID loggerInformation);
LONGLONG __fastcall ExnWmiGetClock(int clockType, PVOID context);
NTSTATUS __stdcall  ExnNtTraceEvent(HANDLE traceHandle, ULONG flags, ULONG fieldSize, PVOID fields);
/* \Device\ExNtos's two trace requests (include/extrace.h). */
NTSTATUS            ExnTraceProgramEvent(ULONG ioControlCode, const void *input, ULONG inputLength);
NTSTATUS            ExnTraceDriverEvent(void *node);

/* exntos_eventlogger.c: Windows XP's event logger, the kernel's process, thread
   and image events for a session of WMI's (DriverEntry, once; and for every
   image, from the driver's load-image routine). */
void                ExnStartEventLogger(void);
void                ExnEventLoggerImageLoaded(const UNICODE_STRING *fileName, HANDLE processId,
                                              const EXN_IMAGE_INFO *image);
NTSTATUS            ExnFlushUserTrace(const void *input, ULONG inputLength);

/* exntos_wmi.c: the WMI consumer routines and the bridge's end in the
   kernel (include/exwmibridge.h). */
void      ExnStartWmiConsumer(void);                    /* DriverEntry, once */
/* Windows XP's \KernelObjects\LowMemoryCondition / HighMemoryCondition
   (exntos_memevents.c). */
void      ExnStartMemoryConditionEvents(void);          /* DriverEntry, once */
NTSTATUS  __stdcall ExnWmiOpenBlock(const void *guid, ULONG desiredAccess, PVOID *dataBlockObject);
NTSTATUS  __stdcall ExnWmiQueryAllData(PVOID dataBlockObject, ULONG *inOutBufferSize, PVOID outBuffer);
NTSTATUS  __stdcall ExnWmiSetNotificationCallback(PVOID object, PVOID callback, PVOID context);
NTSTATUS  ExnWmiBridgeDeviceControl(PVOID irp, ULONG ioControlCode, PVOID systemBuffer, ULONG inputLength,
                                    ULONG outputLength, PVOID fileObject, CHAR requestorMode);
void      ExnWmiBridgeFileClosed(PVOID fileObject);

/* A question to Windows 2000's WMI service about a data block object, or one
   instance of it (EXWMIBRIDGE_QUERY_ALL_DATA, ..._EXECUTE_METHOD), and its
   answer. The answer's data is pool the caller frees; with
   STATUS_BUFFER_TOO_SMALL RequiredSize is what it needs. */
typedef struct _EXN_WMI_QUESTION {
    ULONG                 Kind;
    PVOID                 DataBlockObject;
    const UNICODE_STRING *InstanceName;         /* NULL: the whole block             */
    ULONG                 Version;
    ULONG                 ItemOrMethod;
    const void           *Data;
    ULONG                 DataSize;
    ULONG                 AnswerSize;           /* the most the asker can take       */
} EXN_WMI_QUESTION;
typedef struct _EXN_WMI_REPLY {
    UCHAR *Data;
    ULONG  DataSize;
    ULONG  RequiredSize;
} EXN_WMI_REPLY;
NTSTATUS  ExnAskWmiService(const EXN_WMI_QUESTION *question, EXN_WMI_REPLY *reply);

/* exntos_wmiquery.c: Windows XP's routines for one instance and for several
   blocks. */
NTSTATUS  __stdcall ExnWmiQuerySingleInstance(PVOID dataBlockObject, const UNICODE_STRING *instanceName,
                                              ULONG *inOutBufferSize, PVOID outBuffer);
NTSTATUS  __stdcall ExnWmiSetSingleInstance(PVOID dataBlockObject, const UNICODE_STRING *instanceName, ULONG version,
                                            ULONG valueBufferSize, PVOID valueBuffer);
NTSTATUS  __stdcall ExnWmiSetSingleItem(PVOID dataBlockObject, const UNICODE_STRING *instanceName, ULONG dataItemId,
                                        ULONG version, ULONG valueBufferSize, PVOID valueBuffer);
NTSTATUS  __stdcall ExnWmiExecuteMethod(PVOID dataBlockObject, const UNICODE_STRING *instanceName, ULONG methodId,
                                        ULONG inBufferSize, ULONG *outBufferSize, PVOID inOutBuffer);
NTSTATUS  __stdcall ExnWmiQueryAllDataMultiple(PVOID *dataBlockObjectList, ULONG objectCount, ULONG *inOutBufferSize,
                                               PVOID outBuffer);
NTSTATUS  __stdcall ExnWmiQuerySingleInstanceMultiple(PVOID *dataBlockObjectList, const UNICODE_STRING *instanceNames,
                                                      ULONG objectCount, ULONG *inOutBufferSize, PVOID outBuffer);
NTSTATUS  __stdcall ExnWmiDeviceObjectToInstanceName(PVOID dataBlockObject, PVOID deviceObject,
                                                     UNICODE_STRING *instanceName);
NTSTATUS  __stdcall ExnWmiHandleToInstanceName(PVOID dataBlockObject, HANDLE fileHandle, UNICODE_STRING *instanceName);

/* The records of the machine's mice for Windows XP's raw input
   (exntos_pointer.c, include/expointer.h): what every request to one of this
   driver's filter devices, the requests of \Device\ExNtos and the end of a
   file object there go to. */
void      ExnStartPointerInput(PVOID driverObject);
NTSTATUS __stdcall ExnPointerFilterRequest(PVOID filterDevice, PVOID irp);
NTSTATUS  ExnPointerDeviceControl(ULONG ioControlCode, PVOID buffer, ULONG inputLength, ULONG outputLength,
                                  PVOID fileObject, ULONG *returned);
void      ExnPointerFileClosed(PVOID fileObject);

/* The start-up of the parts whose routines exntos_exports.c publishes, and
   whether each routine can be given on the running kernel (the routines
   themselves are declared for the export table in exntos_xpexports.h). */
/* OSVERSIONINFOEXW (winnt.h), x86. */
typedef struct _EXN_OSVERSIONINFOEXW {
    ULONG  dwOSVersionInfoSize;
    ULONG  dwMajorVersion;
    ULONG  dwMinorVersion;
    ULONG  dwBuildNumber;
    ULONG  dwPlatformId;
    WCHAR  szCSDVersion[128];
    USHORT wServicePackMajor;
    USHORT wServicePackMinor;
    USHORT wSuiteMask;
    UCHAR  wProductType;
    UCHAR  wReserved;
} EXN_OSVERSIONINFOEXW;
void    ExnLearnServicePackVersion(void);               /* exntos_xprtl.c, DriverEntry      */
NTSTATUS __stdcall ExnRtlGetVersion(EXN_OSVERSIONINFOEXW *versionInformation);
void    ExnExtendSeExports(void);                       /* exntos_seexports.c, DriverEntry  */
void    ExnStartProcessAccessors(void);                 /* exntos_psaccess.c, DriverEntry   */
void    ExnStartSystemServices(void);                   /* exntos_services.c, DriverEntry   */
BOOLEAN ExnEnsureSystemServicesKnown(void);             /* exntos_services.c, on first need */
void    ExnStartThreadContexts(void);                   /* exntos_threadctx.c, DriverEntry  */
PVOID   ExnCurrentTrapFrame(void);                      /* the running thread's system call; NULL: not known */
BOOLEAN ExnEnsureThreadContextRoutines(void);           /* exntos_threadctx.c, on first need */
BOOLEAN ExnLearnKernelStreamingLayout(const UCHAR *ksGetPinFromIrp);   /* exntos_ks.c        */

/* The driver libraries' parts (exntos_exports.c publishes their names): each
   reads the layout of the library's structures from the library's own code --
   the library in memory, and this lookup of its exports (NULL: not exported)
   -- before the names are published. */
typedef PVOID (*EXN_LIBRARY_EXPORT_LOOKUP)(const char *name);
struct _EXN_CODE_IMAGE;
void    ExnLearnNdisLayout(const struct _EXN_CODE_IMAGE *library, EXN_LIBRARY_EXPORT_LOOKUP exportOf);
                                                        /* exntos_ndis.c                    */
void    ExnBindNetworkWmi(const struct _EXN_CODE_IMAGE *library);        /* exntos_ndiswmi.c */
/* Windows XP's WMI blocks about the machine (exntos_machinewmi.c): once the drivers
   that start with the machine are in; and those about a keyboard, when Windows
   2000's driver for the keyboard controller has been loaded (exntos_keyboardwmi.c).
   All at PASSIVE_LEVEL. */
void    ExnStartMachineWmi(PVOID driverObject);
void    ExnStopMachineWmi(void);
#define EXN_KEYBOARD_DRIVER     "i8042prt.sys"
void    ExnBindKeyboardDriver(PVOID imageBase, ULONG imageSize);
BOOLEAN ExnNdisSetTimerExAvailable(void);
BOOLEAN ExnNdisPacketSizeAvailable(void);
BOOLEAN ExnNdisDmaAlignmentAvailable(void);
BOOLEAN ExnNdisPendingIoCountAvailable(void);
BOOLEAN ExnNdisTdiDeregisterAvailable(void);
void    ExnLearnVideoPortLayout(const struct _EXN_CODE_IMAGE *library, EXN_LIBRARY_EXPORT_LOOKUP exportOf);
                                                        /* exntos_videoprt.c                */
BOOLEAN ExnVideoPortLayoutKnown(void);
UCHAR  *ExnVideoPortAdapterDataOf(PVOID hwDeviceExtension);     /* videoprt.sys's data about the adapter */
struct _VP_DMA_ADAPTER;
ULONG __stdcall ExnVideoPortCompleteDma(PVOID hwDeviceExtension, struct _VP_DMA_ADAPTER *vpDmaAdapter,
                                        PVOID scatterGatherList, BOOLEAN writeToDevice);    /* for ExnBindXpVideoMiniport */
void    ExnLearnDualViewLayout(const struct _EXN_CODE_IMAGE *library, EXN_LIBRARY_EXPORT_LOOKUP exportOf);
                                                        /* exntos_dualview.c, with the former   */
BOOLEAN ExnDualViewAvailable(void);
const WCHAR *ExnVideoPortRegistryPathOf(PVOID hwDeviceExtension);       /* the display's own key */
void    ExnLearnHidClassLayout(const struct _EXN_CODE_IMAGE *library, EXN_LIBRARY_EXPORT_LOOKUP exportOf);
                                                        /* exntos_hidclass.c                */
BOOLEAN ExnHidPresenceAvailable(void);
void    ExnWithdrawHidClassExports(void);               /* exntos_exports.c: hidclass.sys goes */
BOOLEAN ExnKernelStreamingLayoutKnown(void);
void    ExnStartXpBootDrivers(void);                    /* exntos_bootdrivers.c, reinitialization */
BOOLEAN ExnIsPublishedKernelExport(const char *name);  /* exntos_exports.c                 */
PVOID   ExnFindPublishedRoutine(const char *libraryFileName, const char *name);
BOOLEAN ExnImageImportsPublishedName(PVOID imageBase, ULONG imageSize, const char *libraryFileName);
BOOLEAN ExnProcessAccessorsAvailable(void);
BOOLEAN ExnLoadImageNotifyRemovalAvailable(void);
BOOLEAN ExnCreateThreadNotifyRemovalAvailable(void);
BOOLEAN ExnTokenObjectTypeAvailable(void);
BOOLEAN ExnQueryInformationThreadAvailable(void);
BOOLEAN ExnThreadContextAvailable(void);
BOOLEAN ExnRegistryCallbacksAvailable(void);          /* exntos_regcallback.c             */
void    ExnStartRegistryCallbacks(void);                /* exntos_regcallback.c, DriverEntry */
extern PVOID ExnSeTokenObjectType;                      /* SeTokenObjectType's variable      */

/* The registry services Windows XP calls the registry callbacks from
   (exntos_regcallback.c), in the order exntos_services.c learns their
   numbers from ntdll's stubs. */
typedef enum _EXN_REGISTRY_SERVICE {
    EXN_REGISTRY_DELETE_KEY,                    /* NtDeleteKey               */
    EXN_REGISTRY_SET_VALUE_KEY,                 /* NtSetValueKey             */
    EXN_REGISTRY_DELETE_VALUE_KEY,              /* NtDeleteValueKey          */
    EXN_REGISTRY_SET_INFORMATION_KEY,           /* NtSetInformationKey       */
    EXN_REGISTRY_ENUMERATE_KEY,                 /* NtEnumerateKey            */
    EXN_REGISTRY_ENUMERATE_VALUE_KEY,           /* NtEnumerateValueKey       */
    EXN_REGISTRY_QUERY_KEY,                     /* NtQueryKey                */
    EXN_REGISTRY_QUERY_VALUE_KEY,               /* NtQueryValueKey           */
    EXN_REGISTRY_QUERY_MULTIPLE_VALUE_KEY,      /* NtQueryMultipleValueKey   */
    EXN_REGISTRY_SERVICE_COUNT
} EXN_REGISTRY_SERVICE;
#define EXN_SERVICE_NUMBER_UNKNOWN      0xFFFFFFFFUL

/* The system services behind Windows XP's Nt and Zw exports of job
   objects, threads, tokens and file attributes (exntos_xpservices.c), in the
   order exntos_services.c learns their numbers from ntdll's stubs, with the
   bytes of arguments each takes (checked against the kernel's table). */
typedef enum _EXN_XP_SERVICE {
    EXN_XP_SERVICE_CREATE_JOB_OBJECT,           /* NtCreateJobObject             12 */
    EXN_XP_SERVICE_OPEN_JOB_OBJECT,             /* NtOpenJobObject               12 */
    EXN_XP_SERVICE_ASSIGN_PROCESS_TO_JOB,       /* NtAssignProcessToJobObject     8 */
    EXN_XP_SERVICE_QUERY_INFORMATION_JOB,       /* NtQueryInformationJobObject   20 */
    EXN_XP_SERVICE_SET_INFORMATION_JOB,         /* NtSetInformationJobObject     16 */
    EXN_XP_SERVICE_TERMINATE_JOB_OBJECT,        /* NtTerminateJobObject           8 */
    EXN_XP_SERVICE_QUERY_FULL_ATTRIBUTES_FILE,  /* NtQueryFullAttributesFile      8 */
    EXN_XP_SERVICE_OPEN_THREAD,                 /* NtOpenThread                  16 */
    EXN_XP_SERVICE_OPEN_THREAD_TOKEN,           /* NtOpenThreadToken             16 */
    EXN_XP_SERVICE_FILTER_TOKEN,                /* NtFilterToken                 24 */
    EXN_XP_SERVICE_QUERY_OPEN_SUB_KEYS,         /* NtQueryOpenSubKeys             8: this one and the next two
                                                   are for exntos_unloadkey.c                     */
    EXN_XP_SERVICE_LOAD_KEY2,                   /* NtLoadKey2                    12 */
    EXN_XP_SERVICE_RESTORE_KEY,                 /* NtRestoreKey                  12 */
    EXN_XP_SERVICE_PLUG_PLAY_CONTROL,           /* NtPlugPlayControl             12: not an export, but
                                                   exntos_devicerestart.c's */
    EXN_XP_SERVICE_COUNT
} EXN_XP_SERVICE;

/* exntos_services.c: such a service's number on the running kernel, read
   from ntdll on first need (PASSIVE_LEVEL), EXN_SERVICE_NUMBER_UNKNOWN when
   it cannot be read or does not take the expected arguments; the kernel's
   entry for it (NULL likewise); and entering it from kernel mode as a Zw
   stub does (previous mode KernelMode). */
ULONG    ExnXpServiceNumber(EXN_XP_SERVICE service);
PVOID    ExnXpServiceRoutine(EXN_XP_SERVICE service);
NTSTATUS __cdecl ExnInvokeSystemService(ULONG serviceNumber, ...);
BOOLEAN  ExnXpServicesAvailable(void);

/* The parts of Windows XP's kernel exports added for the drivers
   BlackWingCat's extended kernel serves (each with Windows XP's code):
   DriverEntry starts them before the exports are published; each answers
   whether its names can be given on the running kernel. */
void    ExnStartXpIoRoutines(void);                     /* exntos_xpio.c           */
BOOLEAN ExnFreeErrorLogEntryAvailable(void);
void    ExnStartXpStartIo(void);                        /* exntos_startio.c        */
BOOLEAN ExnStartIoAttributesAvailable(void);
BOOLEAN ExnPartitionRoutinesAvailable(void);            /* exntos_partition.c      */
void    ExnStartBugCheckReasonCallbacks(void);          /* exntos_bugcheckreason.c */
void    ExnStopBugCheckReasonCallbacks(void);
BOOLEAN ExnBugCheckReasonCallbacksAvailable(void);
void    ExnStartCacheMdlAbort(void);                    /* exntos_cachemdl.c       */
BOOLEAN ExnCacheMdlAbortAvailable(void);
void    ExnStartProcessorCounts(void);                  /* exntos_xpkernel.c       */
BOOLEAN ExnProcessorCountsAvailable(void);

/* Kernel and HAL exports those parts use (build/ntoskrnl.def, hal.def). */
__declspec(dllimport) BOOLEAN   __stdcall MmIsAddressValid(PVOID virtualAddress);
/* KAPC_STATE (x86, 0x18 bytes), filled by KeStackAttachProcess. */
typedef struct _KAPC_STATE { ULONG Opaque[6]; } KAPC_STATE;
__declspec(dllimport) void      __stdcall KeStackAttachProcess(PVOID process, KAPC_STATE *apcState);
__declspec(dllimport) void      __stdcall KeUnstackDetachProcess(KAPC_STATE *apcState);
__declspec(dllimport) extern PVOID PsThreadType;

/* exntos_services.c: a registry service's number on the running kernel
   (EXN_SERVICE_NUMBER_UNKNOWN when ntdll's stub did not give it), and the
   kernel's own service table (KeServiceDescriptorTable[0]): its entries,
   how many, and each service's argument bytes. */
ULONG   ExnRegistryServiceNumber(EXN_REGISTRY_SERVICE service);
/* exntos_services.c: the number of the service an exported Zw stub of the
   kernel enters, checked against the service table (and against the Nt
   routine when that is exported too); EXN_SERVICE_NUMBER_UNKNOWN otherwise. */
ULONG   ExnKernelServiceNumberOf(const WCHAR *zwRoutineName, const WCHAR *ntRoutineName, ULONG argumentBytes);
PVOID  *ExnKernelServiceTable(ULONG *numberOfServices, const UCHAR **argumentBytes);

/* exntos_peimage.c: a PE image file read from disk -- its headers kept, any
   bytes at an RVA read where a section's raw data holds them. */
typedef struct _EXN_FILE_IMAGE {
    HANDLE       File;
    UCHAR       *Header;                    /* the file's first 4 KB: DOS, NT headers, sections */
    ULONG        NtHeaders;                 /* offset of the NT headers in Header               */
    ULONG        SectionCount;
    const UCHAR *Sections;                  /* the section table, in Header                     */
} EXN_FILE_IMAGE;
NTSTATUS ExnOpenFileImage(const WCHAR *ntPath, EXN_FILE_IMAGE *image);
void     ExnCloseFileImage(EXN_FILE_IMAGE *image);
ULONG    ExnFileImageOffsetOf(const EXN_FILE_IMAGE *image, ULONG rva, ULONG length);
BOOLEAN  ExnReadFileImageBytes(EXN_FILE_IMAGE *image, ULONG rva, PVOID buffer, ULONG length);
BOOLEAN  ExnFileImageDirectory(const EXN_FILE_IMAGE *image, ULONG index, ULONG *rva, ULONG *size);
#define IMAGE_DIRECTORY_ENTRY_EXPORT_INDEX  0
#define IMAGE_DIRECTORY_ENTRY_IMPORT_INDEX  1

/* exntos_exports.c: writing into kernel memory that may be mapped read-only
   (an image's header, its tables, one of its sections) and is never paged out,
   with interrupts off on this processor and CR0.WP lifted for the store alone:
   one aligned 32-bit word, or a piece of any length (not at once: nobody else
   may be reading it yet). */
void    ExnStoreIntoReadOnlyKernelWord(volatile ULONG *word, ULONG value);
void    ExnCopyIntoReadOnlyKernelMemory(PVOID destination, const void *source, ULONG bytes);

/* The loaded modules (ZwQuerySystemInformation class 11,
   SystemModuleInformation): the kernel first, the HAL second -- the order in
   which the OS loader loads them, on Windows 2000 as on Windows XP. */
#define SYSTEM_MODULE_INFORMATION_CLASS     11

typedef struct _EXN_SYSTEM_MODULE {
    HANDLE  Section;
    PVOID   MappedBase;
    PVOID   ImageBase;
    ULONG   ImageSize;
    ULONG   Flags;
    USHORT  LoadOrderIndex;
    USHORT  InitOrderIndex;
    USHORT  LoadCount;
    USHORT  OffsetToFileName;
    UCHAR   FullPathName[256];
} EXN_SYSTEM_MODULE;

typedef struct _EXN_SYSTEM_MODULES {
    ULONG             NumberOfModules;
    EXN_SYSTEM_MODULE Modules[1];
} EXN_SYSTEM_MODULES;

/* The list in paged pool tagged `poolTag` (ExFreePool it), or NULL
   (exntos_exports.c). */
EXN_SYSTEM_MODULES *ExnTakeSystemModules(ULONG poolTag);
/* Whether a module's file has the name `fileName` (in lower case). */
BOOLEAN ExnIsModuleNamed(const EXN_SYSTEM_MODULE *module, const char *fileName);
/* The address of a loaded driver's export `name`; NULL when the driver is not
   loaded, has no such export or forwards it (exntos_exports.c). */
PVOID   ExnFindLoadedExport(const char *moduleFileName, const char *name);

/* Reading a loaded module's own code (exntos_codecheck.c, PASSIVE_LEVEL). */
typedef struct _EXN_CODE_IMAGE {            /* the module in memory                          */
    const UCHAR *Base;
    ULONG        Size;
} EXN_CODE_IMAGE;
#define EXN_ANY_BYTE            0x100       /* in a sequence: whatever byte is there         */
#define EXN_SEQUENCE_NOT_FOUND  (-1)
#define EXN_SEQUENCE(bytes)     (bytes), sizeof(bytes) / sizeof((bytes)[0])
typedef BOOLEAN (*EXN_ROUTINE_TEST)(const EXN_CODE_IMAGE *image, const UCHAR *routine);
/* Whether `length` bytes at `rva` lie in one section of the loaded image
   that the kernel keeps mapped (not discardable). */
BOOLEAN      ExnImageRangeIsResident(const UCHAR *base, ULONG imageSize, ULONG rva, ULONG length);
/* The offset of an instruction sequence in the `length` bytes at `code`, or
   EXN_SEQUENCE_NOT_FOUND; only the image's own resident bytes are read. */
LONG         ExnFindSequence(const EXN_CODE_IMAGE *image, const UCHAR *code, ULONG length, const USHORT *sequence,
                             ULONG sequenceLength);
/* Whether it is there; `code` may be NULL. */
BOOLEAN      ExnHasSequence(const EXN_CODE_IMAGE *image, const UCHAR *code, ULONG length, const USHORT *sequence,
                            ULONG sequenceLength);
/* The one place in the image where a sequence stands; NULL when there is none
   or more than one. */
const UCHAR *ExnFindOnlyInImage(const EXN_CODE_IMAGE *image, const USHORT *sequence, ULONG sequenceLength);
/* The address an instruction of the sequence has, `offset` bytes into it;
   NULL when the sequence is not there or the address is not in the image. */
UCHAR       *ExnAddressInSequence(const EXN_CODE_IMAGE *image, const UCHAR *code, ULONG length, const USHORT *sequence,
                                  ULONG sequenceLength, ULONG offset);
/* The routine the relative call instruction at `call` calls, or NULL when
   there is none or it leads out of the image. */
const UCHAR *ExnCallTarget(const EXN_CODE_IMAGE *image, const UCHAR *call);
/* The first routine called from the `length` bytes at `code` that `isWanted`
   recognizes, or NULL. */
const UCHAR *ExnFindCalledRoutine(const EXN_CODE_IMAGE *image, const UCHAR *code, ULONG length,
                                  EXN_ROUTINE_TEST isWanted);
/* The instructions of the routine at `entry` in the order in which they run
   (up to 512), through every jump: in paged pool, NULL without memory;
   ExFreePool it. A sequence looked for there must have no jump inside: what
   lies behind one differs between two builds of the same code. */
typedef struct _EXN_CODE_PATH EXN_CODE_PATH;
EXN_CODE_PATH *ExnFollowCode(const EXN_CODE_IMAGE *image, const UCHAR *entry);
const UCHAR   *ExnFindInPath(const EXN_CODE_PATH *path, const USHORT *sequence, ULONG sequenceLength);
const UCHAR   *ExnFindCalledInPath(const EXN_CODE_PATH *path, EXN_ROUTINE_TEST isWanted);

/* Text in fixed buffers and registry keys by name (exntos_helpers.c).
   Lengths are in characters, without the NUL. */
ULONG    ExnWideLength(const WCHAR *text);
BOOLEAN  ExnWideEqualCaseless(const WCHAR *first, ULONG firstLength, const WCHAR *second, ULONG secondLength);
LONG     ExnWideFindCaseless(const WCHAR *text, ULONG textLength, const WCHAR *part);   /* its offset, -1: not there */
/* Appends to `buffer`, which holds `*used` characters of `capacity`, and
   ends it with a NUL; FALSE, with nothing appended, when it does not fit. */
BOOLEAN  ExnAppendText(WCHAR *buffer, ULONG capacity, ULONG *used, const WCHAR *text, ULONG length);
BOOLEAN  ExnAppendDecimal(WCHAR *buffer, ULONG capacity, ULONG *used, ULONG number);
void     ExnInitializeAttributes(OBJECT_ATTRIBUTES *attributes, UNICODE_STRING *name, HANDLE root);
NTSTATUS ExnOpenKey(HANDLE *key, const WCHAR *path, ULONG desiredAccess);
BOOLEAN  ExnReadDword(HANDLE key, const WCHAR *valueName, ULONG *value);

/* Binding the drivers built for Windows XP to Windows XP's routines where a
   routine of the same name does something else on Windows 2000
   (exntos_imports.c). */
typedef struct _EXN_IMPORT_BINDING {
    PVOID WindowsRoutine;                   /* what the loader bound the import to (NULL: none) */
    PVOID XpRoutine;                        /* what the driver is to call instead            */
} EXN_IMPORT_BINDING;
/* Whether the image in memory at `imageBase` was built for Windows XP or
   later (subsystem version 5.1 or more; Windows 2000's own drivers say 5.0),
   every header field read inside `imageSize`. */
BOOLEAN ExnImageBuiltForWindowsXp(const UCHAR *imageBase, ULONG imageSize);
/* Whether one of the image's imports is bound to `routine`. */
BOOLEAN ExnImageImports(PVOID imageBase, ULONG imageSize, PVOID routine);
/* Every import bound to a binding's WindowsRoutine leads to its XpRoutine
   from now on; the number of imports changed. */
ULONG   ExnReplaceImports(PVOID imageBase, ULONG imageSize, const EXN_IMPORT_BINDING *bindings, ULONG count);
/* One driver image the kernel has just loaded (the load-image notification),
   and at the start every driver already loaded. */
void    ExnBindXpDriverImage(PVOID imageBase, ULONG imageSize);
void    ExnBindLoadedXpDrivers(void);
/* The parts' own bindings, each for the drivers it serves; the number of
   imports changed. */
ULONG   ExnBindXpWmiProvider(PVOID imageBase, ULONG imageSize);         /* exntos_wmiprovider.c */
ULONG   ExnBindXpStartIo(PVOID imageBase, ULONG imageSize);             /* exntos_startio.c     */
ULONG   ExnBindXpHidMinidriver(PVOID imageBase, ULONG imageSize);       /* exntos_hidclass.c    */
ULONG   ExnBindXpVersionCheck(PVOID imageBase, ULONG imageSize);        /* exntos_xpversion.c   */
ULONG   ExnBindXpVideoMiniport(PVOID imageBase, ULONG imageSize);       /* exntos_dualview.c    */

/* Windows XP's quick search for the drives of an IDE channel, given to
   Windows 2000's port driver (exntos_idesearch.c): called when that driver is
   loaded, before it runs. */
#define EXN_IDE_CHANNEL_DRIVER  "atapi.sys"
void    ExnBindIdeChannelDriver(PVOID imageBase, ULONG imageSize);
/* Windows XP's ATA pass-through for the same driver (exntos_atacodes.c), at the
   same time. */
void    ExnBindAtaPassThrough(PVOID imageBase, ULONG imageSize);

/* Windows XP's rule for a device whose driver has reported a failure: it can be
   started again (exntos_devicerestart.c). Called once the system's files can be read. */
void    ExnStartDeviceRestartRule(void);

/* Windows XP's FileShortNameInformation: another 8.3 name for a file (exntos_shortname.c).
   DriverEntry, once. */
void    ExnStartShortNameRule(void);

/* Windows XP's NtUnloadKeyEx: a hive in use goes when its last key is closed
   (exntos_unloadkey.c). Prepared by DriverEntry, asked for by ntdll
   (IOCTL_EXNTOS_UNLOAD_KEY, include/exunloadkey.h). */
#include "exunloadkey.h"
void     ExnPrepareLateUnload(void);
NTSTATUS ExnUnloadKeyEx(const EXNTOS_UNLOAD_KEY_REQUEST *request, CHAR previousMode);
/* The registry's delete routine for key objects tells it about every key that is closed
   (exntos_regcallback.c): which hive it is in, before it goes, and then that it has gone. */
const void *ExnHiveOfClosingKey(const void *keyBody);
void     ExnKeyOfHiveClosed(const void *hive);
/* From now on that routine does so; FALSE: it cannot be reached. */
BOOLEAN  ExnWatchClosedKeys(void);

/* Windows XP's transfers of any length on a USB pipe, for Windows 2000's USB 1.1
   drivers (exntos_usbtransfer.c): called when usbd.sys and usbhub.sys are loaded. */
#define EXN_USB_DRIVER          "usbd.sys"
#define EXN_USB_HUB_DRIVER      "usbhub.sys"
void    ExnBindUsbDriver(PVOID imageBase, ULONG imageSize);
void    ExnBindUsbHubDriver(PVOID imageBase, ULONG imageSize);
/* Windows XP's reset of a USB device that has no configuration yet, for the same
   usbhub.sys (exntos_usbmsdescriptors.c), at the same time. */
void    ExnBindUsbDeviceReset(PVOID imageBase, ULONG imageSize);

/* Windows XP's device control codes for Windows 2000's drivers, and its answers to
   some of the Plug and Play manager's questions (exntos_ctlcodes.c): what DriverEntry
   prepares; the drivers that have started; and a driver whose file the kernel has just
   loaded, which may be one of them. */
void    ExnPrepareServedDrivers(void);
void    ExnServeControlCodes(void);
void    ExnServedDriverLoaded(const UNICODE_STRING *fullImageName, PVOID imageBase, ULONG imageSize);

/* Requests to another driver's device that wait for the answer
   (exntos_deviceio.c; PASSIVE_LEVEL). `returnedLength` may be NULL. */
NTSTATUS ExnSendDeviceControl(PVOID deviceObject, ULONG ioControlCode, const void *input, ULONG inputLength, PVOID output,
                              ULONG outputLength, ULONG *returnedLength);
/* The same with flags and a Type3InputBuffer in the device's stack location. */
NTSTATUS ExnSendDeviceControlAs(PVOID deviceObject, ULONG ioControlCode, const void *input, ULONG inputLength, PVOID output,
                                ULONG outputLength, UCHAR stackFlags, const void *type3InputBuffer, ULONG *returnedLength);
NTSTATUS ExnTransferSectors(PVOID deviceObject, ULONG majorFunction, LONGLONG byteOffset, PVOID buffer, ULONG length);
/* Two requests drivers send each other: with two arguments, and one that returns something. */
NTSTATUS ExnSendInternalControl(PVOID deviceObject, ULONG ioControlCode, PVOID firstArgument, PVOID secondArgument);
NTSTATUS ExnSendInternalQuery(PVOID deviceObject, ULONG ioControlCode, PVOID output, ULONG outputLength, ULONG *returnedLength);
/* A driver's block of data for WMI, with all its instances (WNODE_ALL_DATA) in nonpaged
   memory; STATUS_BUFFER_TOO_SMALL and the size needed when it does not fit. */
NTSTATUS ExnQueryWmiBlock(PVOID deviceObject, const EXN_GUID *block, UCHAR *answer, ULONG answerBytes, ULONG *neededBytes);
/* The physical device object under a device object, referenced for the caller. */
NTSTATUS ExnPhysicalDeviceOf(PVOID deviceObject, PVOID *physicalDevice);
/* Every device object of a driver, each referenced, in a list from the pool: the caller
   dereferences the devices and frees the list (ExFreePool). NULL, and no device, when
   there is no memory. */
PVOID   *ExnReferenceDevicesOf(PVOID driverObject, ULONG *count);
typedef struct _EXN_DEVICE_CAPABILITIES {               /* DEVICE_CAPABILITIES           */
    USHORT Size, Version;
    ULONG  Flags;
    ULONG  Address, UINumber;
    ULONG  DeviceState[7], SystemWake, DeviceWake, WakeLatency[3];
} EXN_DEVICE_CAPABILITIES;
typedef char AssertDeviceCapabilitiesSize[sizeof(EXN_DEVICE_CAPABILITIES) == 0x40 ? 1 : -1];
#define DEVICE_CAN_BE_EJECTED           0x08UL
#define DEVICE_CAN_BE_REMOVED           0x10UL
NTSTATUS ExnQueryCapabilities(PVOID deviceObject, EXN_DEVICE_CAPABILITIES *capabilities);
NTSTATUS ExnQueryInterface(PVOID deviceObject, const EXN_GUID *interfaceType, USHORT size, USHORT version, PVOID interface);

/* A change of the desktop's displays with DualView: win32k.sys's side of it
   (exntos_displaychange.c; everything at PASSIVE_LEVEL) ... */
void    ExnBindWindowManager(PVOID imageBase, ULONG imageSize);         /* win32k.sys has just been loaded */
void    ExnWindowManagerIsLoaded(void);                 /* it was loaded before this driver was started */
BOOLEAN ExnIsChangingDisplays(void);                    /* the current thread is making such a change  */
/* `graphicsDevice` is win32k.sys's record of a display
   (IOCTL_VIDEO_INIT_WIN32K_CALLBACKS). Both only inside a change. */
void    ExnReadDisplayModesAgain(PVOID graphicsDevice); /* its list of modes                           */
void    ExnTurnDisplayOff(PVOID graphicsDevice);
/* ... and the adapters' (exntos_dualview.c). `displayKey` is the path of a
   display's registry key. */
BOOLEAN ExnDualViewHasAdapters(void);
void    ExnDualViewChangeBegins(BOOLEAN isFirst);       /* isFirst: Windows starts, nothing is shown   */
void    ExnDualViewDisplayAsked(const WCHAR *displayKey, ULONG *isAttached);
void    ExnDualViewChangeFailed(void);                  /* the former desktop comes back               */
ULONG   ExnDualViewDisplaySetUp(const WCHAR *displayKey);       /* the number of its adapter's division */

/* Windows XP's WMI callback contract for the drivers built for Windows XP
   (exntos_wmiprovider.c): DriverEntry, once. */
void    ExnStartXpWmiProviders(void);

/* Windows XP's rule for a Plug and Play driver built for Windows XP started
   before any device uses it: it stays loaded (exntos_driverload.c).
   DriverEntry, once. */
void    ExnStartXpDriverLoadRule(void);
/* Windows XP's rule for stopping such a driver: NtUnloadDriver refuses a
   Plug and Play driver built for Windows XP (exntos_driverload.c).
   DriverEntry, once. */
void    ExnStartXpDriverUnloadRule(void);

/* Windows XP's information classes for every caller of the kernel's
   services -- drivers built for Windows XP enter them with Zw calls --
   (exntos_queryservices.c). DriverEntry, after the information device. */
void    ExnStartXpQueryServices(void);

/* Windows XP's rule that a process's activation contexts come before the
   Known DLLs (exntos_knowndlls.c): NtOpenSection's service entry pointed at
   the rule (DriverEntry, once, after the information device), and the names
   a creating process hands over for its new process
   (IOCTL_EXNTOS_SET_KNOWN_DLL_REDIRECTIONS, include/exknowndlls.h). */
#include "exknowndlls.h"
void     ExnStartKnownDllRule(void);
NTSTATUS ExnSetKnownDllRedirections(const EXNTOS_KNOWN_DLL_REDIRECTION_REQUEST *request, CHAR requestorMode);

/* The settings a vendor's driver built for Windows XP offers for Windows
   2000 (Kaspersky's klif: SkipOsVersionChecks, SysPatch), written into its
   service's Parameters key before its DriverEntry runs
   (exntos_drivercompat.c). Called by the load-image notification for every
   kernel-mode image. */
void    ExnApplyDriverSettings(const UNICODE_STRING *fullImageName, PVOID imageBase, ULONG imageSize);

/* modules/exntdll/exntdll_iptext.c, built into this driver too: Windows XP's
   sixteen IPv4 / IPv6 text routines, one code for ntdll and the kernel as on
   Windows XP. */
NTSTATUS  __stdcall ExNtdllRtlIpv4StringToAddressA(const char *text, BOOLEAN strict, const char **terminator, PVOID address);
NTSTATUS  __stdcall ExNtdllRtlIpv4StringToAddressW(const WCHAR *text, BOOLEAN strict, const WCHAR **terminator, PVOID address);
NTSTATUS  __stdcall ExNtdllRtlIpv4StringToAddressExA(const char *text, BOOLEAN strict, PVOID address, USHORT *port);
NTSTATUS  __stdcall ExNtdllRtlIpv4StringToAddressExW(const WCHAR *text, BOOLEAN strict, PVOID address, USHORT *port);
NTSTATUS  __stdcall ExNtdllRtlIpv6StringToAddressA(const char *text, const char **terminator, PVOID address);
NTSTATUS  __stdcall ExNtdllRtlIpv6StringToAddressW(const WCHAR *text, const WCHAR **terminator, PVOID address);
NTSTATUS  __stdcall ExNtdllRtlIpv6StringToAddressExA(const char *text, PVOID address, ULONG *scopeId, USHORT *port);
NTSTATUS  __stdcall ExNtdllRtlIpv6StringToAddressExW(const WCHAR *text, PVOID address, ULONG *scopeId, USHORT *port);
char     *__stdcall ExNtdllRtlIpv4AddressToStringA(const void *address, char *text);
WCHAR    *__stdcall ExNtdllRtlIpv4AddressToStringW(const void *address, WCHAR *text);
NTSTATUS  __stdcall ExNtdllRtlIpv4AddressToStringExA(const void *address, USHORT port, char *text, ULONG *size);
NTSTATUS  __stdcall ExNtdllRtlIpv4AddressToStringExW(const void *address, USHORT port, WCHAR *text, ULONG *size);
char     *__stdcall ExNtdllRtlIpv6AddressToStringA(const void *address, char *text);
WCHAR    *__stdcall ExNtdllRtlIpv6AddressToStringW(const void *address, WCHAR *text);
NTSTATUS  __stdcall ExNtdllRtlIpv6AddressToStringExA(const void *address, ULONG scopeId, USHORT port, char *text,
                                                     ULONG *size);
NTSTATUS  __stdcall ExNtdllRtlIpv6AddressToStringExW(const void *address, ULONG scopeId, USHORT port, WCHAR *text,
                                                     ULONG *size);

#endif /* EXNTOS_H */
