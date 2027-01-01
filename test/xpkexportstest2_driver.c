/*===========================================================================
  xpkexportstest2_driver.c -- XPKTST2.SYS: the kernel half of the test of the
                    Windows XP names BlackWingCat's extended kernel adds to
                    Windows 2000, as ExNtos.sys gives them with Windows XP's
                    own code (modules/exntos/: exntos_partition.c,
                    exntos_xpio.c, exntos_startio.c, exntos_bugcheckreason.c,
                    exntos_cachemdl.c, exntos_xpservices.c, exntos_xpkernel.c,
                    exntos_xprtl.c, exntos_psaccess.c, exntos_ndis.c,
                    exntos_videoprt.c, and the libraries' tables in
                    exntos_exports.c).

  test/xpkexportstest.c (XPKTEST.EXE) installs and starts this driver after
  XPKTEST.SYS, runs its checks through \\.\XpKernelTest2 and prints the
  report. The driver imports every routine it tests BY NAME -- from
  ntoskrnl.exe, HAL.dll, NDIS.SYS, SCSIPORT.SYS and VIDEOPRT.SYS -- and is
  linked as a driver built for Windows XP (subsystem 5.01), as the drivers
  that need these names are: on Windows 2000 it loads only when ExNtos.sys
  published them (scsiport.sys, which nothing may have loaded yet, is loaded
  with this driver and gets its names then), on Windows XP SP3 it binds to
  XP's own modules. Every check must give Windows XP's answer on both.

  What is checked (one "PASS|FAIL|INFO <check> <value>" line each):
    partition-*     IoReadPartitionTable reads the first disk's layout (read
                    only); HalExamineMBR finds no disk manager there; the
                    routines that write a layout or assign drive letters are
                    only bound, never called
    completion-ex-* IoSetCompletionRoutineEx: the routine runs once, with its
                    context, for an IRP this driver sends itself
    errorlog-*      IoFreeErrorLogEntry gives each entry back: 200 entries
                    allocated and freed one after another all succeed (the
                    allocation limit is one page)
    dosname-*       IoQueryFileDosDeviceName of the kernel's file, opened
                    synchronous and asynchronous: "<letter>:\...\system32\
                    ntoskrnl.exe", whatever the drive and Windows folder
    startio-*       IoSetStartIoAttributes(deferred): three packets, the
                    second and third queued while the first runs; Windows
                    XP's deferred IoStartNextPacket starts a packet from a
                    StartIo it started itself only after that StartIo
                    returned, so StartIo runs at most two deep (the one
                    IoStartPacket called, and one IoStartNextPacket called)
                    where Windows 2000's own would nest all three
    reason-*        KeRegisterBugCheckReasonCallback / Deregister: once each,
                    a second time refused, the record's state
    cpu-*           ExGetCurrentProcessorCpuUsage / Counts
    alldvrm-*, alloca-probe
                    the compiler helpers, against precomputed answers
    secerr-*        RtlMapSecurityErrorToNtStatus
    secport-*       PsGetProcessSecurityPort / PsSetProcessSecurityPort
    job-*           the Zw job-object routines on a named job of this driver
                    (no process is ever assigned)
    nt-*            the Nt routines called with this driver's buffers from a
                    caller in user mode: the status Windows XP's probes give
    fullattr-*      ZwQueryFullAttributesFile of the kernel's file
    token-*         Zw[Open]ProcessTokenEx, ZwOpenThreadTokenEx, SeFilterToken
    obsec-*         ObSetSecurityObjectByPointer on an event of this driver
    ndis-*          NdisSetTimerEx's context reaches the timer function;
                    NdisPacketSize is the stride of NDIS's own packet pool
    videoport-*     the video port's pool, spin locks, events, buffers,
                    counters and time (the routines that need a video
                    miniport's device are only bound)
    scsiport-*      ScsiPortQuerySystemTime; PortNotification is
                    ScsiPortNotification
    version-check-* VerSetConditionMask's bits; RtlVerifyVersionInfo about
                    Windows XP SP3, which a driver built for Windows XP that
                    imports it is told on Windows 2000 too: as new as that, not
                    newer, and what it answers to a question without a type
    se-exports-*    SeExports: members Windows 2000 has as well, and Windows XP's
                    after them (Local Service, Network Service, three
                    privileges)
    forwarder-*     the libraries' forwarded exports (VideoPortMoveMemory,
                    NdisEqualString, ScsiPortReadPortUchar) still bound to the
                    kernel's and the HAL's routines they forward to
===========================================================================*/
#include "exntos.h"
#include "xpkexportstest_report.h"

#define IOCTL_XPKTEST_RUN               0x00222000UL    /* as XPKTEST.SYS's */
#define FILE_DEVICE_UNKNOWN_            0x00000022UL
#define IRP_MJ_FLUSH_BUFFERS_           0x09
#define TEST_POOL_TAG                   0x3254504BUL    /* "KPT2" */
#define STATUS_MORE_PROCESSING_REQUIRED_ ((NTSTATUS)0xC0000016L)
#define STATUS_ACCESS_VIOLATION_        ((NTSTATUS)0xC0000005L)
#define STATUS_INVALID_HANDLE_          ((NTSTATUS)0xC0000008L)
#define STATUS_NO_TOKEN_                ((NTSTATUS)0xC000007CL)
#define STATUS_INSUFFICIENT_RESOURCES_  ((NTSTATUS)0xC000009AL)
#define STATUS_LOGON_FAILURE_           ((NTSTATUS)0xC000006DL)
#define DRIVER_OBJECT_START_IO          0x30
#define IRP_STACK_COUNT                 0x22
#define IRP_CURRENT_LOCATION            0x23
#define IO_STACK_LOCATION_BYTES         0x24
#define STACK_MAJOR_FUNCTION            0x00
#define STACK_CONTROL                   0x03
#define STACK_DEVICE_OBJECT             0x14
#define STACK_COMPLETION_ROUTINE        0x1C
#define STACK_CONTEXT                   0x20
#define SL_INVOKE_ON_ALL                0xE0
#define FILE_READ_ATTRIBUTES_           0x0080UL
#define SYNCHRONIZE_                    0x00100000UL
#define FILE_SHARE_ALL                  0x07UL
#define FILE_OPEN_                      0x01UL
#define FILE_SYNCHRONOUS_IO_NONALERT_   0x20UL
#define FILE_NON_DIRECTORY_FILE_        0x40UL
#define FILE_ATTRIBUTE_DIRECTORY_       0x10UL
#define JOB_OBJECT_ALL_ACCESS_          0x001F001FUL
#define JOB_OBJECT_QUERY_               0x0004UL
#define TOKEN_QUERY_                    0x0008UL
#define EVENT_ALL_ACCESS_               0x001F0003UL
#define DACL_SECURITY_INFORMATION_      0x00000004UL
#define DISABLE_MAX_PRIVILEGE_          0x1UL

typedef NTSTATUS (__stdcall *IO_COMPLETION_ROUTINE)(PVOID deviceObject, PVOID irp, PVOID context);
typedef void (__stdcall *DRIVER_START_IO)(PVOID deviceObject, PVOID irp);

/*---------------------------------------------------------------------------
  The routines under test, imported by name.
---------------------------------------------------------------------------*/
/* ntoskrnl.exe */
__declspec(dllimport) void     __fastcall HalExamineMBR(PVOID deviceObject, ULONG sectorSize, ULONG mbrTypeIdentifier,
                                                        PVOID *buffer);
__declspec(dllimport) NTSTATUS __fastcall IoReadPartitionTable(PVOID deviceObject, ULONG sectorSize,
                                                               BOOLEAN returnRecognizedPartitions, PVOID *layout);
__declspec(dllimport) NTSTATUS __fastcall IoSetPartitionInformation(PVOID deviceObject, ULONG sectorSize,
                                                                    ULONG partitionNumber, ULONG partitionType);
__declspec(dllimport) NTSTATUS __fastcall IoWritePartitionTable(PVOID deviceObject, ULONG sectorSize,
                                                                ULONG sectorsPerTrack, ULONG numberOfHeads,
                                                                PVOID layout);
__declspec(dllimport) void     __fastcall IoAssignDriveLetters(PVOID loaderBlock, PVOID ntDeviceName,
                                                               PVOID ntSystemPath, PVOID ntSystemPathString);
__declspec(dllimport) NTSTATUS __stdcall IoSetCompletionRoutineEx(PVOID deviceObject, PVOID irp,
                                                                  IO_COMPLETION_ROUTINE routine, PVOID context,
                                                                  BOOLEAN onSuccess, BOOLEAN onError, BOOLEAN onCancel);
__declspec(dllimport) PVOID    __stdcall IoAllocateErrorLogEntry(PVOID ioObject, UCHAR entrySize);
__declspec(dllimport) void     __stdcall IoFreeErrorLogEntry(PVOID entry);
__declspec(dllimport) NTSTATUS __stdcall IoQueryFileDosDeviceName(PVOID fileObject, UNICODE_STRING **nameInformation);
__declspec(dllimport) void     __stdcall IoSetStartIoAttributes(PVOID deviceObject, BOOLEAN deferredStartIo,
                                                                BOOLEAN nonCancelable);
__declspec(dllimport) void     __stdcall IoStartPacket(PVOID deviceObject, PVOID irp, ULONG *key, PVOID cancel);
__declspec(dllimport) void     __stdcall IoStartNextPacket(PVOID deviceObject, BOOLEAN cancelable);
__declspec(dllimport) PVOID    __stdcall IoAllocateIrp(CHAR stackSize, BOOLEAN chargeQuota);
__declspec(dllimport) void     __stdcall IoFreeIrp(PVOID irp);
__declspec(dllimport) NTSTATUS __fastcall IofCallDriver(PVOID deviceObject, PVOID irp);
__declspec(dllimport) void     __stdcall CcMdlWriteAbort(PVOID fileObject, PVOID mdlChain);
__declspec(dllimport) BOOLEAN  __stdcall KeRegisterBugCheckReasonCallback(PVOID record, PVOID routine, int reason,
                                                                          const char *component);
__declspec(dllimport) BOOLEAN  __stdcall KeDeregisterBugCheckReasonCallback(PVOID record);
__declspec(dllimport) void     __stdcall ExGetCurrentProcessorCpuUsage(ULONG *cpuUsage);
__declspec(dllimport) void     __stdcall ExGetCurrentProcessorCounts(ULONG *idleCount, ULONG *kernelAndUser,
                                                                     ULONG *index);
__declspec(dllimport) NTSTATUS __stdcall RtlMapSecurityErrorToNtStatus(ULONG error);
__declspec(dllimport) PVOID    __stdcall RtlEnumerateGenericTableLikeADirectory(PVOID table, PVOID match, PVOID data,
                                                                                ULONG nextFlag, PVOID *restartKey,
                                                                                ULONG *deleteCount, PVOID buffer);
__declspec(dllimport) PVOID    __stdcall PsGetProcessSecurityPort(PVOID process);
__declspec(dllimport) NTSTATUS __stdcall PsSetProcessSecurityPort(PVOID process, PVOID port);
__declspec(dllimport) PVOID    __stdcall IoGetCurrentProcess(void);
__declspec(dllimport) NTSTATUS __stdcall ZwCreateJobObject(HANDLE *job, ULONG access, OBJECT_ATTRIBUTES *attributes);
__declspec(dllimport) NTSTATUS __stdcall ZwOpenJobObject(HANDLE *job, ULONG access, OBJECT_ATTRIBUTES *attributes);
__declspec(dllimport) NTSTATUS __stdcall ZwAssignProcessToJobObject(HANDLE job, HANDLE process);
__declspec(dllimport) NTSTATUS __stdcall ZwQueryInformationJobObject(HANDLE job, ULONG infoClass, PVOID info,
                                                                     ULONG length, ULONG *returned);
__declspec(dllimport) NTSTATUS __stdcall ZwSetInformationJobObject(HANDLE job, ULONG infoClass, PVOID info, ULONG length);
__declspec(dllimport) NTSTATUS __stdcall ZwTerminateJobObject(HANDLE job, NTSTATUS exitStatus);
__declspec(dllimport) NTSTATUS __stdcall ZwQueryFullAttributesFile(OBJECT_ATTRIBUTES *attributes, PVOID information);
/* Seven Nt names BlackWingCat adds that Windows XP's kernel does not export
   (Windows XP exports only their Zw names): a driver built for Windows XP
   cannot import them, so this one looks them up -- on Windows XP they are
   absent, on Windows 2000 ExNtos.sys publishes them. */
typedef NTSTATUS (__stdcall *NT_CREATE_JOB)(HANDLE *job, ULONG access, OBJECT_ATTRIBUTES *attributes);
typedef NTSTATUS (__stdcall *NT_ASSIGN_JOB)(HANDLE job, HANDLE process);
typedef NTSTATUS (__stdcall *NT_QUERY_JOB)(HANDLE job, ULONG infoClass, PVOID info, ULONG length, ULONG *returned);
typedef NTSTATUS (__stdcall *NT_SET_JOB)(HANDLE job, ULONG infoClass, PVOID info, ULONG length);
typedef NTSTATUS (__stdcall *NT_TERMINATE_JOB)(HANDLE job, NTSTATUS exitStatus);
typedef NTSTATUS (__stdcall *NT_FULL_ATTRIBUTES)(OBJECT_ATTRIBUTES *attributes, PVOID information);
__declspec(dllimport) NTSTATUS __stdcall NtOpenThread(HANDLE *thread, ULONG access, OBJECT_ATTRIBUTES *attributes,
                                                      PVOID clientId);
__declspec(dllimport) NTSTATUS __stdcall NtOpenThreadToken(HANDLE thread, ULONG access, BOOLEAN openAsSelf, HANDLE *token);
__declspec(dllimport) NTSTATUS __stdcall NtQueryInformationThread(HANDLE thread, ULONG infoClass, PVOID info,
                                                                  ULONG length, ULONG *returned);
__declspec(dllimport) NTSTATUS __stdcall NtOpenProcessTokenEx(HANDLE process, ULONG access, ULONG attributes,
                                                              HANDLE *token);
__declspec(dllimport) NTSTATUS __stdcall ZwOpenProcessTokenEx(HANDLE process, ULONG access, ULONG attributes,
                                                              HANDLE *token);
__declspec(dllimport) NTSTATUS __stdcall NtOpenThreadTokenEx(HANDLE thread, ULONG access, BOOLEAN openAsSelf,
                                                             ULONG attributes, HANDLE *token);
__declspec(dllimport) NTSTATUS __stdcall ZwOpenThreadTokenEx(HANDLE thread, ULONG access, BOOLEAN openAsSelf,
                                                             ULONG attributes, HANDLE *token);
__declspec(dllimport) NTSTATUS __stdcall SeFilterToken(PVOID token, ULONG flags, PVOID sidsToDisable,
                                                       PVOID privilegesToDelete, PVOID restrictedSids, PVOID *filtered);
__declspec(dllimport) PVOID    __stdcall PsReferencePrimaryToken(PVOID process);
__declspec(dllimport) NTSTATUS __stdcall ObSetSecurityObjectByPointer(PVOID object, ULONG information, PVOID descriptor);
__declspec(dllimport) NTSTATUS __stdcall ZwCreateEvent(HANDLE *event, ULONG access, OBJECT_ATTRIBUTES *attributes,
                                                       int type, BOOLEAN state);
__declspec(dllimport) NTSTATUS __stdcall RtlCreateSecurityDescriptor(PVOID descriptor, ULONG revision);
__declspec(dllimport) NTSTATUS __stdcall RtlSetDaclSecurityDescriptor(PVOID descriptor, BOOLEAN present, PVOID dacl,
                                                                      BOOLEAN defaulted);
__declspec(dllimport) NTSTATUS __stdcall IoGetDeviceObjectPointer(UNICODE_STRING *name, ULONG access,
                                                                  PVOID *fileObject, PVOID *deviceObject);
__declspec(dllimport) NTSTATUS __stdcall IoCreateSymbolicLink(UNICODE_STRING *link, UNICODE_STRING *target);
__declspec(dllimport) NTSTATUS __stdcall IoDeleteSymbolicLink(UNICODE_STRING *link);

/* NDIS.SYS */
__declspec(dllimport) void     __stdcall NdisInitializeTimer(PVOID timer, PVOID timerFunction, PVOID context);
__declspec(dllimport) void     __stdcall NdisSetTimerEx(PVOID timer, ULONG milliseconds, PVOID context);
__declspec(dllimport) ULONG    __stdcall NdisPacketSize(ULONG protocolReservedSize);
__declspec(dllimport) void     __stdcall NdisAllocatePacketPool(NTSTATUS *status, PVOID *pool, ULONG descriptors,
                                                                ULONG protocolReservedLength);
__declspec(dllimport) void     __stdcall NdisAllocatePacket(NTSTATUS *status, PVOID *packet, PVOID pool);
__declspec(dllimport) void     __stdcall NdisFreePacket(PVOID packet);
__declspec(dllimport) void     __stdcall NdisFreePacketPool(PVOID pool);
__declspec(dllimport) ULONG    __stdcall NdisMGetDmaAlignment(PVOID miniportAdapterHandle);
__declspec(dllimport) NTSTATUS __stdcall NdisQueryPendingIOCount(PVOID bindingHandle, ULONG *ioCount);
__declspec(dllimport) void     __stdcall NdisDeregisterTdiCallBack(void);

/* Forwarded exports Windows 2000's and Windows XP's libraries share, and the
   routines they forward to: an import of the first must be bound to the
   second -- also after ExNtos.sys rebuilt the library's export table. */
__declspec(dllimport) void     __stdcall VideoPortMoveMemory(PVOID destination, PVOID source, ULONG length);
__declspec(dllimport) BOOLEAN  __stdcall NdisEqualString(UNICODE_STRING *first, UNICODE_STRING *second,
                                                         BOOLEAN caseInsensitive);
__declspec(dllimport) UCHAR    __stdcall ScsiPortReadPortUchar(UCHAR *port);
__declspec(dllimport) void     __stdcall RtlMoveMemory(PVOID destination, const void *source, ULONG length);
__declspec(dllimport) BOOLEAN  __stdcall RtlEqualUnicodeString(const UNICODE_STRING *first,
                                                               const UNICODE_STRING *second, BOOLEAN caseInsensitive);
__declspec(dllimport) UCHAR    __stdcall READ_PORT_UCHAR(UCHAR *port);

/* SCSIPORT.SYS */
__declspec(dllimport) void     __stdcall ScsiPortQuerySystemTime(LONGLONG *currentTime);
__declspec(dllimport) void     __cdecl   ScsiPortNotification(int notificationType, PVOID hwDeviceExtension, ...);
__declspec(dllimport) void     __cdecl   PortNotification(int notificationType, PVOID hwDeviceExtension, ...);

/* VIDEOPRT.SYS */
__declspec(dllimport) PVOID    __stdcall VideoPortAllocatePool(PVOID hw, int poolType, ULONG bytes, ULONG tag);
__declspec(dllimport) void     __stdcall VideoPortFreePool(PVOID hw, PVOID pointer);
__declspec(dllimport) ULONG    __stdcall VideoPortCreateSpinLock(PVOID hw, PVOID *lock);
__declspec(dllimport) ULONG    __stdcall VideoPortDeleteSpinLock(PVOID hw, PVOID lock);
__declspec(dllimport) void     __stdcall VideoPortAcquireSpinLock(PVOID hw, PVOID lock, UCHAR *oldIrql);
__declspec(dllimport) void     __stdcall VideoPortAcquireSpinLockAtDpcLevel(PVOID hw, PVOID lock);
__declspec(dllimport) void     __stdcall VideoPortReleaseSpinLock(PVOID hw, PVOID lock, UCHAR newIrql);
__declspec(dllimport) void     __stdcall VideoPortReleaseSpinLockFromDpcLevel(PVOID hw, PVOID lock);
__declspec(dllimport) ULONG    __stdcall VideoPortCreateEvent(PVOID hw, ULONG eventFlag, PVOID unused, PVOID *event);
__declspec(dllimport) ULONG    __stdcall VideoPortDeleteEvent(PVOID hw, PVOID event);
__declspec(dllimport) LONG     __stdcall VideoPortSetEvent(PVOID hw, PVOID event);
__declspec(dllimport) void     __stdcall VideoPortClearEvent(PVOID hw, PVOID event);
__declspec(dllimport) LONG     __stdcall VideoPortReadStateEvent(PVOID hw, PVOID event);
__declspec(dllimport) ULONG    __stdcall VideoPortWaitForSingleObject(PVOID hw, PVOID event, LONGLONG *timeout);
__declspec(dllimport) LONGLONG __stdcall VideoPortQueryPerformanceCounter(PVOID hw, LONGLONG *frequency);
__declspec(dllimport) void     __stdcall VideoPortQuerySystemTime(LONGLONG *currentTime);
__declspec(dllimport) PVOID    __stdcall VideoPortLockBuffer(PVOID hw, PVOID address, ULONG length, int operation);
__declspec(dllimport) void     __stdcall VideoPortUnlockBuffer(PVOID hw, PVOID mdl);
__declspec(dllimport) PVOID    __stdcall VideoPortAllocateCommonBuffer(PVOID hw, PVOID adapter, ULONG length,
                                                                       LONGLONG *logical, BOOLEAN cache, ULONG *reserved);
__declspec(dllimport) void     __stdcall VideoPortReleaseCommonBuffer(PVOID hw, PVOID adapter, ULONG length,
                                                                      LONGLONG logical, PVOID virtualAddress,
                                                                      BOOLEAN cache);
__declspec(dllimport) PVOID    __stdcall VideoPortGetDmaAdapter(PVOID hw, PVOID description);
__declspec(dllimport) void     __stdcall VideoPortPutDmaAdapter(PVOID hw, PVOID adapter);
__declspec(dllimport) ULONG    __stdcall VideoPortFlushRegistry(PVOID hw);
__declspec(dllimport) BOOLEAN  __stdcall VideoPortCheckForDeviceExistence(PVOID hw, USHORT vendor, USHORT device,
                                                                          UCHAR revision, USHORT subVendor,
                                                                          USHORT subSystem, ULONG flags);
__declspec(dllimport) BOOLEAN  __stdcall VideoPortCheckForDeviceExistance(PVOID hw, USHORT vendor, USHORT device,
                                                                          UCHAR revision, USHORT subVendor,
                                                                          USHORT subSystem, ULONG flags);
__declspec(dllimport) NTSTATUS __stdcall VideoPortRegisterBugcheckCallback(PVOID hw, ULONG code, PVOID callback,
                                                                           ULONG size);

static PVOID  g_device;
static const WCHAR g_deviceName[] = L"\\Device\\XpKernelTest2";
static const WCHAR g_linkName[] = L"\\DosDevices\\XpKernelTest2";
static void Bound(const char *check, const void *routine) { Check(routine != NULL, check, (ULONG)(ULONG_PTR)routine); }

static void InitAttributes(OBJECT_ATTRIBUTES *attributes, UNICODE_STRING *name, ULONG flags)
{
    attributes->Length = sizeof(*attributes);
    attributes->RootDirectory = NULL;
    attributes->ObjectName = name;
    attributes->Attributes = flags;
    attributes->SecurityDescriptor = NULL;
    attributes->SecurityQualityOfService = NULL;
}

/*---------------------------------------------------------------------------
  The partition routines: read only.
---------------------------------------------------------------------------*/
static void TestPartitionTable(void)
{
    UNICODE_STRING name;
    PVOID fileObject = NULL, disk = NULL, layout = NULL, mbr = NULL;
    NTSTATUS status;
    RtlInitUnicodeString(&name, L"\\Device\\Harddisk0\\Partition0");
    status = IoGetDeviceObjectPointer(&name, FILE_READ_ATTRIBUTES_, &fileObject, &disk);
    Info("partition-disk0-open", (ULONG)status);
    if (NT_SUCCESS(status)) {
        status = IoReadPartitionTable(disk, 512, FALSE, &layout);
        Check(NT_SUCCESS(status) && layout != NULL, "partition-read-table", (ULONG)status);
        if (NT_SUCCESS(status) && layout != NULL) {
            ULONG count = *(ULONG *)layout;     /* DRIVE_LAYOUT_INFORMATION.PartitionCount */
            Check(count >= 4 && count % 4 == 0, "partition-count", count);
            ExFreePool(layout);
        }
        HalExamineMBR(disk, 512, 0x55, &mbr);   /* 0x55: EZ-Drive */
        Check(mbr == NULL, "partition-examine-mbr-ezdrive", (ULONG)(ULONG_PTR)mbr);
        if (mbr != NULL) ExFreePool(mbr);
        ObfDereferenceObject(fileObject);
    }
    Bound("partition-set-information-bound", (const void *)IoSetPartitionInformation);
    Bound("partition-write-table-bound", (const void *)IoWritePartitionTable);
    Bound("partition-assign-letters-bound", (const void *)IoAssignDriveLetters);
}

/*---------------------------------------------------------------------------
  IoSetCompletionRoutineEx on an IRP this driver sends itself.
---------------------------------------------------------------------------*/
static ULONG g_completionCalls;
static PVOID g_completionContext;

static NTSTATUS __stdcall CompletionEx(PVOID deviceObject, PVOID irp, PVOID context)
{
    (void)deviceObject; (void)irp;
    g_completionCalls++;
    g_completionContext = context;
    return STATUS_MORE_PROCESSING_REQUIRED_;
}

static NTSTATUS __stdcall DispatchFlush(PVOID deviceObject, PVOID irp)
{
    (void)deviceObject;
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = STATUS_SUCCESS;
    *(ULONG *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = 0;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static void TestCompletionRoutineEx(void)
{
    PVOID irp = IoAllocateIrp(1, FALSE);
    UCHAR *next;
    NTSTATUS status;
    if (irp == NULL) { Check(FALSE, "completion-ex-irp", 0); return; }
    next = *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION) - IO_STACK_LOCATION_BYTES;
    next[STACK_MAJOR_FUNCTION] = IRP_MJ_FLUSH_BUFFERS_;
    g_completionCalls = 0;
    g_completionContext = NULL;
    status = IoSetCompletionRoutineEx(g_device, irp, CompletionEx, (PVOID)0x5850544BUL, TRUE, TRUE, TRUE);
    Check(status == STATUS_SUCCESS, "completion-ex-set", (ULONG)status);
    if (status != STATUS_SUCCESS) { IoFreeIrp(irp); return; }
    status = IofCallDriver(g_device, irp);
    Check(status == STATUS_SUCCESS, "completion-ex-call", (ULONG)status);
    Check(g_completionCalls == 1, "completion-ex-calls", g_completionCalls);
    Check(g_completionContext == (PVOID)0x5850544BUL, "completion-ex-context", (ULONG)(ULONG_PTR)g_completionContext);
    IoFreeIrp(irp);
}

/*---------------------------------------------------------------------------
  Error log entries given back.
---------------------------------------------------------------------------*/
static void TestErrorLogEntries(void)
{
    ULONG round, allocated = 0;
    for (round = 0; round < 200; round++) {
        PVOID entry = IoAllocateErrorLogEntry(g_device, 0x80);
        if (entry == NULL) break;
        allocated++;
        IoFreeErrorLogEntry(entry);
    }
    Check(allocated == 200, "errorlog-allocate-free-200", allocated);
}

/*---------------------------------------------------------------------------
  IoQueryFileDosDeviceName of the kernel's own file.
---------------------------------------------------------------------------*/
static BOOLEAN EndsWithNoCase(const UNICODE_STRING *text, const char *tail)
{
    ULONG tailLength = 0, characters = text->Length / sizeof(WCHAR), index;
    while (tail[tailLength] != 0) tailLength++;
    if (characters < tailLength) return FALSE;
    for (index = 0; index < tailLength; index++) {
        WCHAR left = text->Buffer[characters - tailLength + index], right = (WCHAR)(UCHAR)tail[index];
        if (left >= 'A' && left <= 'Z') left = (WCHAR)(left - 'A' + 'a');
        if (left != right) return FALSE;
    }
    return TRUE;
}

static void QueryDosName(BOOLEAN synchronous, const char *check)
{
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK ioStatus;
    HANDLE file;
    PVOID fileObject;
    UNICODE_STRING *dosName = NULL;
    NTSTATUS status;
    RtlInitUnicodeString(&path, L"\\SystemRoot\\System32\\ntoskrnl.exe");
    InitAttributes(&attributes, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE);
    status = ZwCreateFile(&file, FILE_READ_ATTRIBUTES_ | SYNCHRONIZE_, &attributes, &ioStatus, NULL, 0, FILE_SHARE_ALL,
                          FILE_OPEN_, FILE_NON_DIRECTORY_FILE_ | (synchronous ? FILE_SYNCHRONOUS_IO_NONALERT_ : 0),
                          NULL, 0);
    if (!NT_SUCCESS(status)) { Check(FALSE, check, (ULONG)status); return; }
    status = ObReferenceObjectByHandle(file, 0, IoFileObjectType, KERNEL_MODE, &fileObject, NULL);
    if (NT_SUCCESS(status)) {
        status = IoQueryFileDosDeviceName(fileObject, &dosName);
        Check(NT_SUCCESS(status) && dosName != NULL && dosName->Length >= 3 * sizeof(WCHAR) &&
              dosName->Buffer[1] == ':' && dosName->Buffer[2] == '\\' &&
              EndsWithNoCase(dosName, "\\system32\\ntoskrnl.exe"), check, (ULONG)status);
        if (dosName != NULL) ExFreePool(dosName);
        ObfDereferenceObject(fileObject);
    } else {
        Check(FALSE, check, (ULONG)status);
    }
    ZwClose(file);
}

static void TestDosDeviceName(void)
{
    QueryDosName(TRUE, "dosname-synchronous");
    QueryDosName(FALSE, "dosname-asynchronous");
}

/*---------------------------------------------------------------------------
  Deferred StartIo: never one StartIo inside another.
---------------------------------------------------------------------------*/
static PVOID g_startIoIrps[3];
static ULONG g_startIoDepth, g_startIoMaximumDepth, g_startIoOrder[3], g_startIoCount, g_startIoCompleted;

static NTSTATUS __stdcall StartIoCompletion(PVOID deviceObject, PVOID irp, PVOID context)
{
    (void)deviceObject; (void)irp; (void)context;
    g_startIoCompleted++;
    return STATUS_MORE_PROCESSING_REQUIRED_;     /* the test frees the IRP */
}

static void __stdcall TestStartIo(PVOID deviceObject, PVOID irp)
{
    ULONG index;
    g_startIoDepth++;
    if (g_startIoDepth > g_startIoMaximumDepth) g_startIoMaximumDepth = g_startIoDepth;
    for (index = 0; index < 3; index++) if (g_startIoIrps[index] == irp && g_startIoCount < 3) g_startIoOrder[g_startIoCount++] = index;
    if (irp == g_startIoIrps[0]) {                 /* the device is busy: these two wait in its queue */
        IoStartPacket(deviceObject, g_startIoIrps[1], NULL, NULL);
        IoStartPacket(deviceObject, g_startIoIrps[2], NULL, NULL);
    }
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = STATUS_SUCCESS;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    IoStartNextPacket(deviceObject, FALSE);
    g_startIoDepth--;
}

static PVOID StartIoIrp(void)
{
    PVOID irp = IoAllocateIrp(2, FALSE);
    UCHAR *next;
    if (irp == NULL) return NULL;
    next = *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION) - IO_STACK_LOCATION_BYTES;
    next[STACK_MAJOR_FUNCTION] = IRP_MJ_DEVICE_CONTROL;
    next[STACK_CONTROL] = SL_INVOKE_ON_ALL;
    *(PVOID *)(next + STACK_COMPLETION_ROUTINE) = (PVOID)StartIoCompletion;
    *(PVOID *)(next + STACK_CONTEXT) = NULL;
    *(PVOID *)(next + STACK_DEVICE_OBJECT) = g_device;
    /* IoSetNextIrpStackLocation: the location is this device's own now. */
    *((CHAR *)irp + IRP_CURRENT_LOCATION) -= 1;
    *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION) = next;
    return irp;
}

static void TestStartIoAttributes(void)
{
    ULONG index;
    for (index = 0; index < 3; index++) g_startIoIrps[index] = StartIoIrp();
    if (g_startIoIrps[0] == NULL || g_startIoIrps[1] == NULL || g_startIoIrps[2] == NULL) {
        Check(FALSE, "startio-irps", 0);
    } else {
        g_startIoDepth = g_startIoMaximumDepth = g_startIoCount = g_startIoCompleted = 0;
        IoSetStartIoAttributes(g_device, TRUE, FALSE);
        IoStartPacket(g_device, g_startIoIrps[0], NULL, NULL);
        Check(g_startIoCount == 3 && g_startIoOrder[0] == 0 && g_startIoOrder[1] == 1 && g_startIoOrder[2] == 2,
              "startio-all-started-in-order", g_startIoCount);
        Check(g_startIoCompleted == 3, "startio-all-completed", g_startIoCompleted);
        Check(g_startIoMaximumDepth == 2, "startio-deferred-two-deep-at-most", g_startIoMaximumDepth);
    }
    for (index = 0; index < 3; index++) if (g_startIoIrps[index] != NULL) IoFreeIrp(g_startIoIrps[index]);
}

/*---------------------------------------------------------------------------
  Bug check reason callbacks: registered and deregistered once each.
---------------------------------------------------------------------------*/
static void __stdcall ReasonCallback(int reason, PVOID record, PVOID data, ULONG length)
{
    (void)reason; (void)record; (void)data; (void)length;
}

static void TestBugCheckReasonCallbacks(void)
{
    static UCHAR record[0x1C];                      /* KBUGCHECK_REASON_CALLBACK_RECORD */
    memset(record, 0, sizeof(record));
    Check(KeRegisterBugCheckReasonCallback(record, (PVOID)ReasonCallback, 2, "XpkTst2"), "reason-register", 0);
    Check(record[0x18] == 1, "reason-state-registered", record[0x18]);           /* BufferInserted, as on XP */
    Check(!KeRegisterBugCheckReasonCallback(record, (PVOID)ReasonCallback, 2, "XpkTst2"), "reason-register-twice", 0);
    Check(KeDeregisterBugCheckReasonCallback(record), "reason-deregister", 0);
    Check(record[0x18] == 0, "reason-state-deregistered", record[0x18]);         /* BufferEmpty */
    Check(!KeDeregisterBugCheckReasonCallback(record), "reason-deregister-twice", 0);
}

/*---------------------------------------------------------------------------
  The processor's counts.
---------------------------------------------------------------------------*/
static void TestProcessorCounts(void)
{
    ULONG usage = 0xFFFFFFFF, idle = 0, kernelAndUser = 0, number = 0xFFFFFFFF;
    ExGetCurrentProcessorCpuUsage(&usage);
    Check(usage <= 100, "cpu-usage-percent", usage);
    ExGetCurrentProcessorCounts(&idle, &kernelAndUser, &number);
    Check(idle <= kernelAndUser && kernelAndUser != 0, "cpu-counts-idle-within-total", idle);
    Check(number < 32, "cpu-counts-processor-number", number);
}

/*---------------------------------------------------------------------------
  The compiler helpers.
---------------------------------------------------------------------------*/
/* _alldvrm(dividend, divisor), the arguments on the stack as for _alldiv
   (the routine pops them): quotient in EDX:EAX, remainder in EBX:ECX; ESI,
   EDI and EBP are kept. The arguments are pushed from memory through EDI,
   never from operands addressed relative to ESP, which every push moves. */
static void SignedDivideWithRemainder(LONGLONG dividend, LONGLONG divisor, LONGLONG *quotient, LONGLONG *remainder)
{
    ULONG quotientLow, quotientHigh, remainderLow, remainderHigh;
    ULONG arguments[4];
    arguments[0] = (ULONG)dividend;
    arguments[1] = (ULONG)((ULONGLONG)dividend >> 32);
    arguments[2] = (ULONG)divisor;
    arguments[3] = (ULONG)((ULONGLONG)divisor >> 32);
    __asm__ __volatile__(
        "pushl %%ebx\n\t"
        "pushl 12(%%edi)\n\t"
        "pushl 8(%%edi)\n\t"
        "pushl 4(%%edi)\n\t"
        "pushl (%%edi)\n\t"
        "calll *__imp___alldvrm\n\t"
        "movl %%ebx, %%esi\n\t"
        "popl %%ebx\n\t"
        : "=a"(quotientLow), "=d"(quotientHigh), "=c"(remainderLow), "=S"(remainderHigh)
        : "D"(arguments)
        : "memory", "cc");
    *quotient = (LONGLONG)(((ULONGLONG)quotientHigh << 32) | quotientLow);
    *remainder = (LONGLONG)(((ULONGLONG)remainderHigh << 32) | remainderLow);
}

static void TestCompilerHelpers(void)
{
    static const ULONGLONG kCases[][4] = {     /* dividend, divisor, quotient, remainder (C's truncation) */
        { 0xFFFFFFFFFFFFFFF9ULL, 0x0000000000000002ULL, 0xFFFFFFFFFFFFFFFDULL, 0xFFFFFFFFFFFFFFFFULL },
        { 0x0000000000000007ULL, 0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFDULL, 0x0000000000000001ULL },
        { 0x7FFFFFFFFFFFFFFFULL, 0x0000000100000000ULL, 0x000000007FFFFFFFULL, 0x00000000FFFFFFFFULL },
        { 0xEDCBA98765432110ULL, 0x0000000000012345ULL, 0xFFFFEFFFFA4FFDFBULL, 0xFFFFFFFFFFFF5B69ULL },
        { 0x0FEDCBA987654321ULL, 0xFFFFFFFF789ABCDFULL, 0xFFFFFFFFE1E1E1E2ULL, 0x000000000FCB8743ULL },
        { 0x8FFFFFFFFFFFFFFFULL, 0x9000000000000000ULL, 0x0000000000000001ULL, 0xFFFFFFFFFFFFFFFFULL },
    };
    ULONG index, wrong = 0, before, after;
    for (index = 0; index < sizeof(kCases) / sizeof(kCases[0]); index++) {
        LONGLONG quotient, remainder;
        SignedDivideWithRemainder((LONGLONG)kCases[index][0], (LONGLONG)kCases[index][1], &quotient, &remainder);
        if ((ULONGLONG)quotient != kCases[index][2] || (ULONGLONG)remainder != kCases[index][3]) wrong |= 1UL << index;
    }
    Check(wrong == 0, "alldvrm-cases", wrong);
    /* _alloca_probe: EAX bytes taken from the stack, every page touched. */
    __asm__ __volatile__(
        "movl %%esp, %[before]\n\t"
        "movl $0x1000, %%eax\n\t"
        "calll *__imp___alloca_probe\n\t"
        "movl %%esp, %[after]\n\t"
        "addl $0x1000, %%esp\n\t"
        : [before] "=&r"(before), [after] "=&r"(after) : : "eax", "memory", "cc");
    Check(before - after == 0x1000, "alloca-probe-bytes", before - after);
}

/*---------------------------------------------------------------------------
  Security errors, the security port.
---------------------------------------------------------------------------*/
static void TestSecurityRoutines(void)
{
    PVOID process = IoGetCurrentProcess(), port;
    NTSTATUS status;
    Check(RtlMapSecurityErrorToNtStatus(0x80090300UL) == STATUS_INSUFFICIENT_RESOURCES_, "secerr-insufficient-memory",
          (ULONG)RtlMapSecurityErrorToNtStatus(0x80090300UL));
    Check(RtlMapSecurityErrorToNtStatus(0x8009030CUL) == STATUS_LOGON_FAILURE_, "secerr-logon-denied",
          (ULONG)RtlMapSecurityErrorToNtStatus(0x8009030CUL));
    Check(RtlMapSecurityErrorToNtStatus(0x00012345UL) == (NTSTATUS)0x00012345L, "secerr-passthrough",
          (ULONG)RtlMapSecurityErrorToNtStatus(0x00012345UL));
    port = PsGetProcessSecurityPort(process);
    Info("secport-current", (ULONG)(ULONG_PTR)port);
    status = PsSetProcessSecurityPort(process, port);     /* the same value: nothing changes */
    Check(status == STATUS_SUCCESS && PsGetProcessSecurityPort(process) == port, "secport-set-same", (ULONG)status);
    Bound("rtl-enumerate-like-directory-bound", (const void *)RtlEnumerateGenericTableLikeADirectory);
    Bound("cc-mdl-write-abort-bound", (const void *)CcMdlWriteAbort);
}

/*---------------------------------------------------------------------------
  Job objects (Zw), the Nt routines' probes, full attributes.
---------------------------------------------------------------------------*/
static PVOID KernelRoutine(const WCHAR *name)
{
    UNICODE_STRING routineName;
    RtlInitUnicodeString(&routineName, name);
    return MmGetSystemRoutineAddress(&routineName);
}

static void TestBlackWingCatNtRoutines(OBJECT_ATTRIBUTES *attributes, UCHAR *information, UCHAR *limit)
{
    NT_CREATE_JOB createJob = (NT_CREATE_JOB)KernelRoutine(L"NtCreateJobObject");
    NT_CREATE_JOB openJob = (NT_CREATE_JOB)KernelRoutine(L"NtOpenJobObject");
    NT_QUERY_JOB queryJob = (NT_QUERY_JOB)KernelRoutine(L"NtQueryInformationJobObject");
    NT_SET_JOB setJob = (NT_SET_JOB)KernelRoutine(L"NtSetInformationJobObject");
    NT_TERMINATE_JOB terminateJob = (NT_TERMINATE_JOB)KernelRoutine(L"NtTerminateJobObject");
    NT_ASSIGN_JOB assignJob = (NT_ASSIGN_JOB)KernelRoutine(L"NtAssignProcessToJobObject");
    NT_FULL_ATTRIBUTES fullAttributes = (NT_FULL_ATTRIBUTES)KernelRoutine(L"NtQueryFullAttributesFile");
    ULONG major = 0, minor = 0, returned = 0;
    HANDLE handle = NULL;

    PsGetVersion(&major, &minor, NULL, NULL);
    if (major == 5 && minor >= 1) {                 /* Windows XP: its kernel has none of them */
        Info("nt-job-names-absent-on-xp",
             (createJob == NULL) | (openJob == NULL) << 1 | (queryJob == NULL) << 2 | (setJob == NULL) << 3 |
             (terminateJob == NULL) << 4 | (assignJob == NULL) << 5 | (fullAttributes == NULL) << 6);
        return;
    }
    Check(createJob && openJob && queryJob && setJob && terminateJob && assignJob && fullAttributes,
          "nt-job-names-published", 0);
    if (!(createJob && openJob && queryJob && setJob && terminateJob && assignJob && fullAttributes)) return;
    Check(createJob(&handle, JOB_OBJECT_ALL_ACCESS_, attributes) == STATUS_ACCESS_VIOLATION_, "nt-create-job-probe", 0);
    Check(openJob(&handle, JOB_OBJECT_QUERY_, attributes) == STATUS_ACCESS_VIOLATION_, "nt-open-job-probe", 0);
    Check(queryJob(NULL, 1, information, 0x30, &returned) == STATUS_ACCESS_VIOLATION_, "nt-query-job-probe", 0);
    Check(setJob(NULL, 2, limit, 0x30) == STATUS_ACCESS_VIOLATION_, "nt-set-job-probe", 0);
    Check(terminateJob(NULL, 0) == STATUS_INVALID_HANDLE_, "nt-terminate-job-no-handle", 0);
    Check(assignJob(NULL, NULL) == STATUS_INVALID_HANDLE_, "nt-assign-job-no-handle", 0);
    Check(fullAttributes(attributes, information) == STATUS_ACCESS_VIOLATION_, "nt-full-attributes-probe", 0);
}

static void TestJobsAndServices(void)
{
    UNICODE_STRING name, kernelPath;
    OBJECT_ATTRIBUTES attributes, fileAttributes;
    HANDLE job = NULL, opened = NULL, handle = NULL;
    UCHAR information[0x40], limit[0x30];
    ULONG returned = 0;
    NTSTATUS status;

    RtlInitUnicodeString(&name, L"\\BaseNamedObjects\\XpKernelTest2Job");
    InitAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE);
    status = ZwCreateJobObject(&job, JOB_OBJECT_ALL_ACCESS_, &attributes);
    Check(NT_SUCCESS(status), "job-create", (ULONG)status);
    if (NT_SUCCESS(status)) {
        status = ZwOpenJobObject(&opened, JOB_OBJECT_QUERY_, &attributes);
        Check(NT_SUCCESS(status), "job-open", (ULONG)status);
        memset(information, 0xCC, sizeof(information));
        status = ZwQueryInformationJobObject(job, 1 /* JobObjectBasicAccountingInformation */, information, 0x30,
                                             &returned);
        Check(NT_SUCCESS(status) && returned == 0x30 && *(ULONG *)(information + 0x28) == 0, "job-query-accounting",
              (ULONG)status);
        memset(limit, 0, sizeof(limit));
        *(ULONG *)(limit + 0x10) = 0x8;             /* LimitFlags: JOB_OBJECT_LIMIT_ACTIVE_PROCESS */
        *(ULONG *)(limit + 0x1C) = 1;               /* ActiveProcessLimit */
        status = ZwSetInformationJobObject(job, 2 /* JobObjectBasicLimitInformation */, limit, sizeof(limit));
        Check(NT_SUCCESS(status), "job-set-limit", (ULONG)status);
        status = ZwAssignProcessToJobObject(job, NULL);
        Check(status == STATUS_INVALID_HANDLE_, "job-assign-no-process", (ULONG)status);
        status = ZwTerminateJobObject(job, 0);
        Check(NT_SUCCESS(status), "job-terminate", (ULONG)status);
        if (opened != NULL) ZwClose(opened);
        ZwClose(job);
    }

    /* From a caller in user mode the Nt routines probe what they are given:
       this driver's buffers are not the caller's. */
    TestBlackWingCatNtRoutines(&attributes, information, limit);
    Check(NtOpenThread(&handle, 0x0040, &attributes, information) == STATUS_ACCESS_VIOLATION_, "nt-open-thread-probe", 0);
    Check(NtOpenThreadToken((HANDLE)-2, TOKEN_QUERY_, TRUE, &handle) == STATUS_ACCESS_VIOLATION_,
          "nt-open-thread-token-probe", 0);
    Check(NtQueryInformationThread((HANDLE)-2, 0, information, 0x1C, &returned) == STATUS_ACCESS_VIOLATION_,
          "nt-query-thread-probe", 0);
    Check(NtOpenProcessTokenEx((HANDLE)-1, TOKEN_QUERY_, 0, &handle) == STATUS_ACCESS_VIOLATION_,
          "nt-open-process-token-ex-probe", 0);
    Check(NtOpenThreadTokenEx((HANDLE)-2, TOKEN_QUERY_, TRUE, 0, &handle) == STATUS_ACCESS_VIOLATION_,
          "nt-open-thread-token-ex-probe", 0);

    RtlInitUnicodeString(&kernelPath, L"\\SystemRoot\\System32\\ntoskrnl.exe");
    InitAttributes(&fileAttributes, &kernelPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE);
    memset(information, 0, sizeof(information));
    status = ZwQueryFullAttributesFile(&fileAttributes, information);   /* FILE_NETWORK_OPEN_INFORMATION */
    Check(NT_SUCCESS(status) && *(ULONG *)(information + 0x28) > 0x100000 &&
          (*(ULONG *)(information + 0x30) & FILE_ATTRIBUTE_DIRECTORY_) == 0, "fullattr-kernel-file", (ULONG)status);
}

/*---------------------------------------------------------------------------
  Tokens and object security.
---------------------------------------------------------------------------*/
static void TestTokensAndSecurity(void)
{
    HANDLE token = NULL, event = NULL;
    PVOID primary, filtered = NULL, eventObject = NULL;
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING eventName;
    UCHAR descriptor[0x14];                         /* SECURITY_DESCRIPTOR, absolute */
    NTSTATUS status;

    status = ZwOpenProcessTokenEx((HANDLE)-1, TOKEN_QUERY_, OBJ_KERNEL_HANDLE, &token);
    Check(NT_SUCCESS(status) && token != NULL, "token-open-process-ex", (ULONG)status);
    if (NT_SUCCESS(status)) ZwClose(token);
    status = ZwOpenProcessTokenEx((HANDLE)-1, TOKEN_QUERY_, OBJ_CASE_INSENSITIVE, &token);
    Check(status == STATUS_INVALID_PARAMETER, "token-open-process-ex-other-attributes", (ULONG)status);  /* XP's answer */
    if (NT_SUCCESS(status)) ZwClose(token);
    status = ZwOpenThreadTokenEx((HANDLE)-2, TOKEN_QUERY_, TRUE, OBJ_KERNEL_HANDLE, &token);
    Check(status == STATUS_NO_TOKEN_, "token-open-thread-ex-not-impersonating", (ULONG)status);
    if (NT_SUCCESS(status)) ZwClose(token);

    primary = PsReferencePrimaryToken(IoGetCurrentProcess());
    status = SeFilterToken(primary, DISABLE_MAX_PRIVILEGE_, NULL, NULL, NULL, &filtered);
    Check(NT_SUCCESS(status) && filtered != NULL && filtered != primary, "token-filter-max-privilege", (ULONG)status);
    if (NT_SUCCESS(status) && filtered != NULL) ObfDereferenceObject(filtered);
    ObfDereferenceObject(primary);

    /* A named event: it has a security descriptor to change (an unnamed
       one has none). */
    RtlInitUnicodeString(&eventName, L"\\BaseNamedObjects\\XpKernelTest2Event");
    InitAttributes(&attributes, &eventName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE);
    status = ZwCreateEvent(&event, EVENT_ALL_ACCESS_, &attributes, NotificationEvent, FALSE);
    if (NT_SUCCESS(status)) status = ObReferenceObjectByHandle(event, 0, NULL, KERNEL_MODE, &eventObject, NULL);
    if (NT_SUCCESS(status)) {
        RtlCreateSecurityDescriptor(descriptor, 1);
        RtlSetDaclSecurityDescriptor(descriptor, TRUE, NULL, FALSE);
        status = ObSetSecurityObjectByPointer(eventObject, DACL_SECURITY_INFORMATION_, descriptor);
        Check(NT_SUCCESS(status), "obsec-set-dacl", (ULONG)status);
        ObfDereferenceObject(eventObject);
    } else {
        Check(FALSE, "obsec-event", (ULONG)status);
    }
    if (event != NULL) ZwClose(event);
}

/*--------------------------------------------------------------------------
  "Is this Windows new enough?" (exntos_xpversion.c), and the kernel's table of
  well-known SIDs and privileges (exntos_seexports.c).
---------------------------------------------------------------------------*/
__declspec(dllimport) ULONGLONG __stdcall VerSetConditionMask(ULONGLONG conditionMask, ULONG typeMask, UCHAR condition);
__declspec(dllimport) NTSTATUS  __stdcall RtlVerifyVersionInfo(const EXN_OSVERSIONINFOEXW *requested, ULONG typeMask,
                                                               ULONGLONG conditionMask);
#define VER_MINORVERSION_               0x01UL
#define VER_MAJORVERSION_               0x02UL
#define VER_BUILDNUMBER_                0x04UL
#define VER_SERVICEPACKMAJOR_           0x20UL
#define VER_EQUAL_                      1
#define VER_GREATER_EQUAL_              3
#define VER_LESS_                       4
#define STATUS_REVISION_MISMATCH_       ((NTSTATUS)0xC0000059L)

/* The answer about one version and service pack, all four members compared by `condition`. */
static NTSTATUS AskVersion(ULONG major, ULONG minor, ULONG build, USHORT servicePack, UCHAR condition)
{
    static const ULONG types[] = { VER_MAJORVERSION_, VER_MINORVERSION_, VER_BUILDNUMBER_, VER_SERVICEPACKMAJOR_ };
    EXN_OSVERSIONINFOEXW requested;
    ULONGLONG conditions = 0;
    ULONG typeMask = 0, index;
    memset(&requested, 0, sizeof(requested));
    requested.dwOSVersionInfoSize = sizeof(requested);
    requested.dwMajorVersion = major;
    requested.dwMinorVersion = minor;
    requested.dwBuildNumber = build;
    requested.wServicePackMajor = servicePack;
    for (index = 0; index < sizeof(types) / sizeof(types[0]); index++) {
        conditions = VerSetConditionMask(conditions, types[index], condition);
        typeMask |= types[index];
    }
    return RtlVerifyVersionInfo(&requested, typeMask, conditions);
}

static void TestVersionCheck(void)
{
    ULONGLONG mask = VerSetConditionMask(0, VER_MAJORVERSION_, VER_GREATER_EQUAL_);
    NTSTATUS status;
    Check(mask == 0x8000000000000018ULL, "version-check-mask", (ULONG)mask);
    mask = VerSetConditionMask(mask, VER_SERVICEPACKMAJOR_, VER_LESS_);
    Check(mask == 0x8000000000020018ULL, "version-check-mask-of-two", (ULONG)mask);
    Check(VerSetConditionMask(mask, 0, VER_EQUAL_) == 0, "version-check-mask-without-type", 0);

    status = AskVersion(5, 1, 2600, 3, VER_EQUAL_);
    Check(status == STATUS_SUCCESS, "version-check-is-xp-sp3", (ULONG)status);
    status = AskVersion(5, 1, 2600, 2, VER_GREATER_EQUAL_);
    Check(status == STATUS_SUCCESS, "version-check-xp-sp2-or-later", (ULONG)status);
    status = AskVersion(5, 0, 2195, 4, VER_GREATER_EQUAL_);
    Check(status == STATUS_SUCCESS, "version-check-2000-sp4-or-later", (ULONG)status);
    status = AskVersion(6, 0, 6000, 0, VER_LESS_);
    Check(status == STATUS_SUCCESS, "version-check-before-vista", (ULONG)status);
    status = AskVersion(6, 0, 6000, 0, VER_GREATER_EQUAL_);
    Check(status == STATUS_REVISION_MISMATCH_, "version-check-not-vista", (ULONG)status);
    status = AskVersion(5, 1, 2600, 4, VER_GREATER_EQUAL_);
    Check(status == STATUS_REVISION_MISMATCH_, "version-check-no-later-pack", (ULONG)status);
    {
        EXN_OSVERSIONINFOEXW requested;
        memset(&requested, 0, sizeof(requested));
        requested.dwOSVersionInfoSize = sizeof(requested);
        status = RtlVerifyVersionInfo(&requested, 0, 0);
        Check(status == STATUS_INVALID_PARAMETER, "version-check-without-type", (ULONG)status);
    }
}

/* SE_EXPORTS (ntifs.h): 23 privileges, then the SIDs; Windows XP's members are at its end. */
__declspec(dllimport) extern UCHAR *SeExports;
#define SE_CREATE_TOKEN_PRIVILEGE_      0x000
#define SE_TCB_PRIVILEGE_               0x028
#define SE_WORLD_SID_                   0x0BC
#define SE_LOCAL_SERVICE_SID_           0x128
#define SE_NETWORK_SERVICE_SID_         0x12C
#define SE_MANAGE_VOLUME_PRIVILEGE_     0x130
#define SE_IMPERSONATE_PRIVILEGE_       0x138
#define SE_CREATE_GLOBAL_PRIVILEGE_     0x140

static BOOLEAN PrivilegeIs(ULONG offset, ULONG value)
{
    const ULONG *luid = (const ULONG *)(SeExports + offset);
    return luid[0] == value && luid[1] == 0;
}
/* A SID with one sub-authority. */
static BOOLEAN SidIs(ULONG offset, UCHAR authority, ULONG subAuthority)
{
    const UCHAR *sid = *(const UCHAR *const *)(SeExports + offset);
    return MmIsAddressValid((PVOID)sid) && sid[0] == 1 && sid[1] == 1 && sid[2] == 0 && sid[6] == 0 && sid[7] == authority &&
           *(const ULONG *)(sid + 8) == subAuthority;
}
static void TestSecurityExports(void)
{
    Check(PrivilegeIs(SE_CREATE_TOKEN_PRIVILEGE_, 2) && PrivilegeIs(SE_TCB_PRIVILEGE_, 7), "se-exports-privileges", 0);
    Check(SidIs(SE_WORLD_SID_, 1, 0), "se-exports-everyone", 0);
    Check(SidIs(SE_LOCAL_SERVICE_SID_, 5, 19), "se-exports-local-service", 0);
    Check(SidIs(SE_NETWORK_SERVICE_SID_, 5, 20), "se-exports-network-service", 0);
    Check(PrivilegeIs(SE_MANAGE_VOLUME_PRIVILEGE_, 28), "se-exports-manage-volume", 0);
    Check(PrivilegeIs(SE_IMPERSONATE_PRIVILEGE_, 29), "se-exports-impersonate", 0);
    Check(PrivilegeIs(SE_CREATE_GLOBAL_PRIVILEGE_, 30), "se-exports-create-global", 0);
}

/*---------------------------------------------------------------------------
  NDIS.
---------------------------------------------------------------------------*/
static KEVENT g_timerFired;
static PVOID  g_timerContext;

static void __stdcall NdisTimerFunction(PVOID systemSpecific1, PVOID functionContext, PVOID systemSpecific2,
                                        PVOID systemSpecific3)
{
    (void)systemSpecific1; (void)systemSpecific2; (void)systemSpecific3;
    g_timerContext = functionContext;
    KeSetEvent(&g_timerFired, 0, FALSE);
}

static void TestNdis(void)
{
    static UCHAR timer[0x48];                       /* NDIS_TIMER: KTIMER, KDPC */
    LONGLONG timeout = -20000000LL;                 /* 2 s */
    NTSTATUS status, poolStatus;
    PVOID pool = NULL, packets[4] = { NULL, NULL, NULL, NULL };
    ULONG index, other, stride = 0xFFFFFFFF, size;

    KeInitializeEvent(&g_timerFired, NotificationEvent, FALSE);
    g_timerContext = NULL;
    NdisInitializeTimer(timer, (PVOID)NdisTimerFunction, (PVOID)0x11111111UL);
    NdisSetTimerEx(timer, 10, (PVOID)0x22222222UL);
    status = KeWaitForSingleObject(&g_timerFired, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, &timeout);
    Check(status == STATUS_SUCCESS && g_timerContext == (PVOID)0x22222222UL, "ndis-set-timer-ex-context",
          (ULONG)(ULONG_PTR)g_timerContext);

    size = NdisPacketSize(16);
    Info("ndis-packet-size-16", size);
    NdisAllocatePacketPool(&poolStatus, &pool, 4, 16);
    if (poolStatus == STATUS_SUCCESS) {
        for (index = 0; index < 4; index++) NdisAllocatePacket(&poolStatus, &packets[index], pool);
        for (index = 0; index < 4; index++)
            for (other = 0; other < 4; other++) {
                ULONG distance;
                if (index == other || packets[index] == NULL || packets[other] == NULL) continue;
                distance = (ULONG)((UCHAR *)packets[index] > (UCHAR *)packets[other]
                                   ? (UCHAR *)packets[index] - (UCHAR *)packets[other]
                                   : (UCHAR *)packets[other] - (UCHAR *)packets[index]);
                if (distance < stride) stride = distance;
            }
        Check(stride == size, "ndis-packet-size-is-pool-stride", stride);
        for (index = 0; index < 4; index++) if (packets[index] != NULL) NdisFreePacket(packets[index]);
        NdisFreePacketPool(pool);
    } else {
        Check(FALSE, "ndis-packet-pool", (ULONG)poolStatus);
    }
    /* These need a miniport's or a binding's handle, and the last one would
       forget TCP/IP's own registration: bound only. */
    Bound("ndis-dma-alignment-bound", (const void *)NdisMGetDmaAlignment);
    Bound("ndis-pending-io-count-bound", (const void *)NdisQueryPendingIOCount);
    Bound("ndis-deregister-tdi-bound", (const void *)NdisDeregisterTdiCallBack);
}

/*---------------------------------------------------------------------------
  The video port (its services that need no video miniport's device).
---------------------------------------------------------------------------*/
static void TestVideoPort(void)
{
    PVOID pool, lock = NULL, event = NULL, mdl;
    UCHAR oldIrql = 0;
    LONGLONG frequency = 0, zero = 0, videoTime = 0, kernelTime = 0, logical = 0;
    ULONG status, reserved = 0xFFFFFFFF;

    pool = VideoPortAllocatePool(NULL, 0 /* VpNonPagedPool */, 0x2000, TEST_POOL_TAG);
    Check(pool != NULL, "videoport-allocate-pool", 0);
    status = VideoPortCreateSpinLock(NULL, &lock);
    Check(status == 0 && lock != NULL, "videoport-create-spin-lock", status);
    if (status == 0 && lock != NULL) {
        KIRQL dispatch;
        VideoPortAcquireSpinLock(NULL, lock, &oldIrql);
        Check(KeGetCurrentIrql() == DISPATCH_LEVEL, "videoport-acquire-raises", KeGetCurrentIrql());
        VideoPortReleaseSpinLock(NULL, lock, oldIrql);
        dispatch = KfRaiseIrql(DISPATCH_LEVEL);
        VideoPortAcquireSpinLockAtDpcLevel(NULL, lock);
        VideoPortReleaseSpinLockFromDpcLevel(NULL, lock);
        KfLowerIrql(dispatch);
        Check(VideoPortDeleteSpinLock(NULL, lock) == 0, "videoport-delete-spin-lock", 0);
    }

    status = VideoPortCreateEvent(NULL, 0x3 /* NOTIFICATION_EVENT | INITIAL_EVENT_SIGNALED */, NULL, &event);
    Check(status == 0 && event != NULL, "videoport-create-event", status);
    if (status == 0 && event != NULL) {
        Check(VideoPortReadStateEvent(NULL, event) == 2, "videoport-initial-state-is-flag",
              (ULONG)VideoPortReadStateEvent(NULL, event));
        VideoPortClearEvent(NULL, event);
        Check(VideoPortReadStateEvent(NULL, event) == 0, "videoport-clear-event", 0);
        Check(VideoPortSetEvent(NULL, event) == 0 && VideoPortReadStateEvent(NULL, event) == 1, "videoport-set-event", 0);
        Check(VideoPortWaitForSingleObject(NULL, event, &zero) == 0, "videoport-wait-signaled", 0);
        Check(VideoPortDeleteEvent(NULL, event) == 0, "videoport-delete-event", 0);
    }
    event = NULL;
    status = VideoPortCreateEvent(NULL, 0 /* synchronization, not signaled */, NULL, &event);
    if (status == 0 && event != NULL) {
        Check(VideoPortWaitForSingleObject(NULL, event, &zero) == 0x102, "videoport-wait-timeout", 0);
        VideoPortDeleteEvent(NULL, event);
    }
    Check(VideoPortDeleteEvent(NULL, NULL) == 87, "videoport-delete-null-event", 0);

    VideoPortQueryPerformanceCounter(NULL, &frequency);
    Check(frequency > 0, "videoport-performance-frequency", (ULONG)frequency);
    VideoPortQuerySystemTime(&videoTime);
    KeQuerySystemTime(&kernelTime);
    Check(kernelTime - videoTime >= 0 && kernelTime - videoTime < 10000000LL, "videoport-system-time", 0);
    if (pool != NULL) {
        mdl = VideoPortLockBuffer(NULL, pool, 0x2000, 1 /* IoWriteAccess */);
        Check(mdl != NULL, "videoport-lock-buffer", 0);
        VideoPortUnlockBuffer(NULL, mdl);
        VideoPortFreePool(NULL, pool);
    }
    Check(VideoPortAllocateCommonBuffer(NULL, NULL, 0x1000, &logical, FALSE, &reserved) == NULL,
          "videoport-common-buffer-no-adapter", 0);
    VideoPortReleaseCommonBuffer(NULL, NULL, 0x1000, logical, NULL, FALSE);
    Bound("videoport-get-dma-adapter-bound", (const void *)VideoPortGetDmaAdapter);
    Bound("videoport-put-dma-adapter-bound", (const void *)VideoPortPutDmaAdapter);
    Bound("videoport-flush-registry-bound", (const void *)VideoPortFlushRegistry);
    Bound("videoport-device-existence-bound", (const void *)VideoPortCheckForDeviceExistence);
    Bound("videoport-device-existance-bound", (const void *)VideoPortCheckForDeviceExistance);
    Bound("videoport-bugcheck-callback-bound", (const void *)VideoPortRegisterBugcheckCallback);
}

/*---------------------------------------------------------------------------
  The SCSI port.
---------------------------------------------------------------------------*/
static void TestScsiPort(void)
{
    LONGLONG scsiTime = 0, kernelTime = 0;
    PVOID volatile portNotification, scsiPortNotification;
    ScsiPortQuerySystemTime(&scsiTime);
    KeQuerySystemTime(&kernelTime);
    Check(kernelTime - scsiTime >= 0 && kernelTime - scsiTime < 10000000LL, "scsiport-system-time", 0);
    /* Read through volatile copies: a compiler may take two different
       imported names for two different routines. */
    portNotification = (PVOID)PortNotification;
    scsiPortNotification = (PVOID)ScsiPortNotification;
    Check(portNotification == scsiPortNotification, "scsiport-port-notification-same-routine",
          (ULONG)(ULONG_PTR)portNotification);
}

/*---------------------------------------------------------------------------
  The libraries' forwarded exports, bound to the routines they name: each
  library's table was rebuilt by ExNtos.sys on Windows 2000, and a forwarder
  left behind would be bound to its own "MODULE.Name" text. Compared, never
  called (volatile copies: two imported names are not assumed different).
---------------------------------------------------------------------------*/
static void TestForwarders(void)
{
    PVOID volatile forwarded, target;
    forwarded = (PVOID)VideoPortMoveMemory; target = (PVOID)RtlMoveMemory;
    Check(forwarded == target, "forwarder-videoport-move-memory", (ULONG)(ULONG_PTR)forwarded);
    forwarded = (PVOID)NdisEqualString; target = (PVOID)RtlEqualUnicodeString;
    Check(forwarded == target, "forwarder-ndis-equal-string", (ULONG)(ULONG_PTR)forwarded);
    forwarded = (PVOID)ScsiPortReadPortUchar; target = (PVOID)READ_PORT_UCHAR;
    Check(forwarded == target, "forwarder-scsiport-read-port-uchar", (ULONG)(ULONG_PTR)forwarded);
}

/*---------------------------------------------------------------------------
  The device.
---------------------------------------------------------------------------*/
static NTSTATUS __stdcall DispatchCreateClose(PVOID deviceObject, PVOID irp)
{
    (void)deviceObject;
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = STATUS_SUCCESS;
    *(ULONG *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = 0;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS __stdcall DispatchDeviceControl(PVOID deviceObject, PVOID irp)
{
    UCHAR *stack = *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    (void)deviceObject;
    BeginReport(NULL, 0);
    if (*(ULONG *)(stack + STACK_IO_CONTROL_CODE) == IOCTL_XPKTEST_RUN &&
        *(ULONG *)(stack + STACK_OUTPUT_BUFFER_LENGTH) >= 4096) {
        BeginReport(*(char **)((UCHAR *)irp + IRP_SYSTEM_BUFFER), *(ULONG *)(stack + STACK_OUTPUT_BUFFER_LENGTH));
        g_report[0] = 0;
        TestPartitionTable();
        TestCompletionRoutineEx();
        TestErrorLogEntries();
        TestDosDeviceName();
        TestStartIoAttributes();
        TestBugCheckReasonCallbacks();
        TestProcessorCounts();
        TestCompilerHelpers();
        TestSecurityRoutines();
        TestJobsAndServices();
        TestTokensAndSecurity();
        TestVersionCheck();
        TestSecurityExports();
        TestNdis();
        TestVideoPort();
        TestScsiPort();
        TestForwarders();
        status = STATUS_SUCCESS;
    }
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = status;
    *(ULONG *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = NT_SUCCESS(status) ? g_reportLength + 1 : 0;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static void __stdcall DriverUnload(PVOID driverObject)
{
    UNICODE_STRING link;
    (void)driverObject;
    RtlInitUnicodeString(&link, g_linkName);
    IoDeleteSymbolicLink(&link);
    IoDeleteDevice(g_device);
}

NTSTATUS __stdcall DriverEntry(PVOID driverObject, UNICODE_STRING *registryPath)
{
    DRIVER_DISPATCH *majorFunctions = (DRIVER_DISPATCH *)((UCHAR *)driverObject + DRIVER_OBJECT_MAJOR_FUNCTION);
    UNICODE_STRING name, link;
    NTSTATUS status;
    (void)registryPath;

    RtlInitUnicodeString(&name, g_deviceName);
    status = IoCreateDevice(driverObject, 0, &name, FILE_DEVICE_UNKNOWN_, 0, FALSE, &g_device);
    if (!NT_SUCCESS(status)) return status;
    RtlInitUnicodeString(&link, g_linkName);
    status = IoCreateSymbolicLink(&link, &name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_device);
        return status;
    }
    majorFunctions[IRP_MJ_CREATE] = DispatchCreateClose;
    majorFunctions[IRP_MJ_CLOSE] = DispatchCreateClose;
    majorFunctions[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;
    majorFunctions[IRP_MJ_FLUSH_BUFFERS_] = DispatchFlush;
    *(PVOID *)((UCHAR *)driverObject + DRIVER_OBJECT_START_IO) = (PVOID)TestStartIo;
    *(PVOID *)((UCHAR *)driverObject + DRIVER_OBJECT_DRIVER_UNLOAD) = (PVOID)DriverUnload;
    return STATUS_SUCCESS;
}
