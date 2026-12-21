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
#define NT_SUCCESS(status)              ((NTSTATUS)(status) >= 0)

/* A counted UTF-16 string (ntdef.h). */
typedef struct _UNICODE_STRING {
    USHORT  Length;                 /* bytes, without a terminating NUL */
    USHORT  MaximumLength;          /* bytes of Buffer                  */
    WCHAR  *Buffer;
} UNICODE_STRING;

/* What ObQueryNameString fills: the name, its characters right after it. */
typedef struct _OBJECT_NAME_INFORMATION {
    UNICODE_STRING Name;
} OBJECT_NAME_INFORMATION;

/*----------------------------------------------------------------------------
 * I/O manager objects, at their x86 offsets (identical on Windows 2000 and
 * Windows XP). Only the fields the driver touches are named.
 *--------------------------------------------------------------------------*/
#define DRIVER_OBJECT_DRIVER_UNLOAD     0x34    /* PDRIVER_UNLOAD                   */
#define DRIVER_OBJECT_MAJOR_FUNCTION    0x38    /* PDRIVER_DISPATCH[IRP_MJ_MAXIMUM] */

#define IRP_MJ_CREATE                   0x00
#define IRP_MJ_CLOSE                    0x02
#define IRP_MJ_DEVICE_CONTROL           0x0E

#define IRP_SYSTEM_BUFFER               0x0C    /* AssociatedIrp.SystemBuffer       */
#define IRP_IO_STATUS_STATUS            0x18    /* IoStatus.Status                  */
#define IRP_IO_STATUS_INFORMATION       0x1C    /* IoStatus.Information             */
#define IRP_REQUESTOR_MODE              0x20    /* KPROCESSOR_MODE (CHAR)           */
#define IRP_CURRENT_STACK_LOCATION      0x60    /* Tail.Overlay.CurrentStackLocation */

#define STACK_OUTPUT_BUFFER_LENGTH      0x04    /* Parameters.DeviceIoControl.OutputBufferLength */
#define STACK_INPUT_BUFFER_LENGTH       0x08    /* Parameters.DeviceIoControl.InputBufferLength */
#define STACK_IO_CONTROL_CODE           0x0C    /* Parameters.DeviceIoControl.IoControlCode     */
#define STACK_FILE_OBJECT               0x18    /* FileObject: the caller's open device          */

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
/* The C runtime routines ntoskrnl.exe exports for drivers (cdecl). */
void *memcpy(void *destination, const void *source, unsigned int count);
void *memset(void *destination, int value, unsigned int count);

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

#endif /* EXNTOS_H */
