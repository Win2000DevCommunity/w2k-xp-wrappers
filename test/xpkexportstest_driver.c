/*===========================================================================
  xpkexportstest_driver.c -- XPKTEST.SYS: the kernel half of the test of
                    Windows XP's kernel exports on Windows 2000
                    (modules/exntos/exntos_exports.c and the files whose code
                    it publishes). test/xpkexportstest.c (XPKTEST.EXE)
                    installs and starts this driver, runs its checks through
                    its device and prints the report.

  The driver imports every routine it tests BY NAME, from ntoskrnl.exe and
  HAL.dll, as any driver built for Windows XP does: on Windows 2000 it loads
  only when ExNtos.sys published the names (the loader binds them through the
  augmented export tables), on Windows XP SP3 it binds to XP's own kernel --
  both must give Windows XP's answers.

  The checks (one report line each, "PASS|FAIL|INFO <check> <value>"):
    pushlock-*        an uncontended exclusive and shared lock through the
                      routines; then two exclusive and two shared threads
                      taking one lock thousands of times through the DDK's
                      inline fast paths -- the word's layout is the contract
                      -- counting non-atomically under the exclusive hold
                      (no lost count, no overlap of an exclusive holder with
                      anyone, the word back to 0);
    queuedlock-*      the HAL's pair raises to DISPATCH_LEVEL -- and, on a
                      multiprocessor HAL, links the handle into the lock word
                      (a uniprocessor HAL, Windows XP's as Windows 2000's,
                      leaves the word alone) -- and gives it all back; the
                      kernel's pair at DISPATCH_LEVEL likewise for the
                      kernel's kind; two threads counting under one lock;
    flushdpcs         a DPC queued on another processor (or this one), which
                      lasts 5 ms, has run when KeFlushQueuedDpcs returns;
    alignment         KeGetRecommendedSharedDataAlignment (INFO, and a power
                      of two of at least 32);
    quota-*           PsChargeProcessPoolQuota: a small charge to the calling
                      process (returned again), a 2 GB charge (charged or
                      refused with STATUS_QUOTA_EXCEEDED by the machine's own
                      quota limits -- Windows XP's default has none -- never
                      raised), any charge to the System process (none made,
                      success);
    cmpxchg64-*       ExfInterlockedCompareExchange64, matching and not;
    slist-*           InterlockedPushEntrySList / InterlockedPopEntrySList,
                      and a list shared with ExInterlockedPopEntrySList;
    aulldvrm-*        _aulldvrm's quotient and remainder for 32- and 64-bit
                      divisors;
    current-*         PsGetCurrentProcess / PsGetCurrentThread against
                      IoGetCurrentProcess / KeGetCurrentThread;
    iptext-*          the IPv4 / IPv6 text routines, both ways, Ex forms too;
    memcond-*         \\KernelObjects\\LowMemoryCondition and HighMemoryCondition
                      opened from kernel mode, as Windows XP's http.sys opens
                      the first in its DriverEntry;
    wmi-*             this driver is also a WMI provider (a data block with
                      one instance, an event-only block): IoWMIOpenBlock,
                      IoWMIQueryAllData too small and then whole (its one
                      instance, its data, the instance name WMI gives it),
                      a block nobody provides (refused for its data with
                      STATUS_WMI_GUID_NOT_FOUND, opened for its events),
                      IoWMISetNotificationCallback and the provider's event
                      fired (IoWMIWriteEvent) and delivered to the callback.
                      (Whether the provider is asked to enable its events is
                      shown, not judged: Windows XP's kernel does not ask for
                      a kernel consumer, Windows 2000's WMI service does for
                      the WMI bridge's subscription.)
    cm-*              registry callbacks: CmRegisterCallback; a volatile key
                      created, opened again and deleted, a value set, refused
                      by the routine (its status is the operation's, nothing
                      written), queried, enumerated and deleted, the key
                      queried and enumerated -- each operation notified once,
                      with its key object and arguments; the post-create and
                      post-open notifications carry the address of the
                      caller's object variable, as Windows XP passes it; the
                      routine's own registry call is not notified to it
                      again; RegNtKeyHandleClose when a key object goes;
                      CmUnRegisterCallback, a second time refused, and
                      nothing notified afterwards.
    mm-prefetch-*     MmPrefetchPages for the first pages of ntdll.dll, read
                      once through the cache so that its data section exists
                      (Windows XP's precondition): STATUS_SUCCESS.
    ks-*              ks.sys's KsGetObjectFromFileObject on an AVStream pin's
                      chain (FsContext -> object header -> object) gives the
                      public object KsGetPinFromIrp gives for an IRP on the
                      same file object -- each library with its own layout
                      (the chain is built to suit both).
    cmuser-*          the same from user mode (IOCTL_XPKTEST_REGISTRY_BEGIN /
                      END around XPKTEST.EXE's own advapi32 calls): the
                      routine sees a user-mode caller's operations, and its
                      refusal reaches the program (ERROR_ACCESS_DENIED).
    exporttable-*     the kernel's and the HAL's export tables, read by hand
                      as a driver does that looks up by itself what not
                      every Windows has: the directory, its three tables and
                      every name inside the image -- VirtualBox's guest
                      drivers believe no other table --, and an exported
                      routine found through them that is the one the loader
                      bound this driver to and MmGetSystemRoutineAddress
                      gives (between ExWrapper's setup and the restart the
                      tables lie in pool, and these checks fail: ExNtos.sys
                      has to run from the start for a place in the image);
    dbgprint-*        the debug print with a component and a level:
                      DbgQueryDebugFilterState's answers (level 0 on for
                      every component through Kd_WIN2000_Mask, level 3 off
                      for DPFLTR_IHVDRIVER_ID, STATUS_INVALID_PARAMETER_1 for
                      an id past the table); DbgSetDebugFilterState from a
                      system thread turning level 3 on and off again, seen by
                      the query; DbgPrintEx, vDbgPrintEx and
                      vDbgPrintExWithPrefix printing -- the answer is the
                      kernel debug service's, the same DbgPrint itself gets
                      on the machine (with no kernel debugger attached the
                      service's own number, 1, is left as the answer, on
                      Windows XP as on Windows 2000) -- and filtered out
                      (STATUS_SUCCESS at once), a text longer than the
                      512-byte buffer, and a format the routine cannot read
                      (the exception's code, STATUS_ACCESS_VIOLATION).
===========================================================================*/
#include "exntos.h"
#include "xpkexportstest_report.h"

/*---------------------------------------------------------------------------
  The routines under test, by Windows XP's names (build/xpktest_ntoskrnl.def,
  build/xpktest_hal.def).
---------------------------------------------------------------------------*/
__declspec(dllimport) void      __fastcall ExfAcquirePushLockExclusive(EX_PUSH_LOCK *pushLock);
__declspec(dllimport) void      __fastcall ExfAcquirePushLockShared(EX_PUSH_LOCK *pushLock);
__declspec(dllimport) void      __fastcall ExfReleasePushLock(EX_PUSH_LOCK *pushLock);
__declspec(dllimport) void      __fastcall KeAcquireInStackQueuedSpinLock(KSPIN_LOCK *lock, KLOCK_QUEUE_HANDLE *handle);
__declspec(dllimport) void      __fastcall KeReleaseInStackQueuedSpinLock(KLOCK_QUEUE_HANDLE *handle);
__declspec(dllimport) void      __fastcall KeAcquireInStackQueuedSpinLockAtDpcLevel(KSPIN_LOCK *lock, KLOCK_QUEUE_HANDLE *handle);
__declspec(dllimport) void      __fastcall KeReleaseInStackQueuedSpinLockFromDpcLevel(KLOCK_QUEUE_HANDLE *handle);
__declspec(dllimport) void      __stdcall  KeFlushQueuedDpcs(void);
__declspec(dllimport) ULONG     __stdcall  KeGetRecommendedSharedDataAlignment(void);
__declspec(dllimport) NTSTATUS  __stdcall  PsChargeProcessPoolQuota(PVOID process, int poolType, ULONG_PTR amount);
__declspec(dllimport) LONGLONG  __fastcall ExfInterlockedCompareExchange64(volatile LONGLONG *destination,
                                                                           LONGLONG *exchange, LONGLONG *comperand);
__declspec(dllimport) PVOID     __fastcall InterlockedPushEntrySList(PVOID listHead, PVOID listEntry);
__declspec(dllimport) PVOID     __fastcall InterlockedPopEntrySList(PVOID listHead);
__declspec(dllimport) PVOID     __stdcall  PsGetCurrentProcess(void);
__declspec(dllimport) PVOID     __stdcall  PsGetCurrentThread(void);
__declspec(dllimport) NTSTATUS  __stdcall  IoWMIOpenBlock(const void *guid, ULONG desiredAccess, PVOID *object);
__declspec(dllimport) NTSTATUS  __stdcall  IoWMIQueryAllData(PVOID object, ULONG *bufferSize, PVOID buffer);
__declspec(dllimport) NTSTATUS  __stdcall  IoWMISetNotificationCallback(PVOID object, PVOID callback, PVOID context);
__declspec(dllimport) char     *__stdcall  RtlIpv4AddressToStringA(const void *address, char *text);
__declspec(dllimport) WCHAR    *__stdcall  RtlIpv6AddressToStringW(const void *address, WCHAR *text);
__declspec(dllimport) NTSTATUS  __stdcall  RtlIpv4StringToAddressA(const char *text, BOOLEAN strict,
                                                                   const char **terminator, PVOID address);
__declspec(dllimport) NTSTATUS  __stdcall  RtlIpv6StringToAddressA(const char *text, const char **terminator,
                                                                   PVOID address);
__declspec(dllimport) NTSTATUS  __stdcall  RtlIpv4AddressToStringExA(const void *address, USHORT port, char *text,
                                                                     ULONG *size);
__declspec(dllimport) NTSTATUS  __stdcall  RtlIpv6StringToAddressExW(const WCHAR *text, PVOID address,
                                                                     ULONG *scopeId, USHORT *port);
__declspec(dllimport) ULONG     __cdecl    DbgPrintEx(ULONG componentId, ULONG level, const char *format, ...);
__declspec(dllimport) ULONG     __stdcall  vDbgPrintEx(ULONG componentId, ULONG level, const char *format,
                                                       char *arguments);
__declspec(dllimport) ULONG     __stdcall  vDbgPrintExWithPrefix(const char *prefix, ULONG componentId, ULONG level,
                                                                 const char *format, char *arguments);
__declspec(dllimport) NTSTATUS  __stdcall  DbgQueryDebugFilterState(ULONG componentId, ULONG level);
__declspec(dllimport) NTSTATUS  __stdcall  DbgSetDebugFilterState(ULONG componentId, ULONG level, BOOLEAN state);
/* Windows 2000 and XP alike. */
__declspec(dllimport) ULONG     __cdecl    DbgPrint(const char *format, ...);
__declspec(dllimport) PVOID     __fastcall ExInterlockedPopEntrySList(PVOID listHead, KSPIN_LOCK *lock);
__declspec(dllimport) void      __stdcall  PsReturnPoolQuota(PVOID process, int poolType, ULONG_PTR amount);
__declspec(dllimport) NTSTATUS  __stdcall  PsCreateSystemThread(HANDLE *thread, ULONG access, OBJECT_ATTRIBUTES *attributes,
                                                                HANDLE process, PVOID clientId,
                                                                WORKER_THREAD_ROUTINE routine, PVOID context);
__declspec(dllimport) NTSTATUS  __stdcall  PsTerminateSystemThread(NTSTATUS exitStatus);
__declspec(dllimport) NTSTATUS  __stdcall  IoCreateSymbolicLink(UNICODE_STRING *link, UNICODE_STRING *target);
__declspec(dllimport) NTSTATUS  __stdcall  ZwOpenEvent(HANDLE *event, ULONG access, OBJECT_ATTRIBUTES *attributes);
__declspec(dllimport) NTSTATUS  __stdcall  IoDeleteSymbolicLink(UNICODE_STRING *link);
__declspec(dllimport) NTSTATUS  __stdcall  IoWMIRegistrationControl(PVOID deviceObject, ULONG action);
__declspec(dllimport) NTSTATUS  __stdcall  IoWMIWriteEvent(PVOID wnode);
__declspec(dllimport) extern PVOID PsInitialSystemProcess;
/* A DPC (KDPC: 32 bytes on x86, used only through these routines). */
typedef struct _KDPC { ULONG Opaque[8]; } KDPC;
typedef void (__stdcall *KDEFERRED_ROUTINE)(KDPC *dpc, PVOID context, PVOID argument1, PVOID argument2);
__declspec(dllimport) void      __stdcall  KeInitializeDpc(KDPC *dpc, KDEFERRED_ROUTINE routine, PVOID context);
__declspec(dllimport) BOOLEAN   __stdcall  KeInsertQueueDpc(KDPC *dpc, PVOID argument1, PVOID argument2);
__declspec(dllimport) void      __stdcall  KeSetTargetProcessorDpc(KDPC *dpc, CHAR number);
__declspec(dllimport) KIRQL     __stdcall  KeGetCurrentIrql(void);
__declspec(dllimport) void      __fastcall KefAcquireSpinLockAtDpcLevel(KSPIN_LOCK *spinLock);
__declspec(dllimport) void      __fastcall KefReleaseSpinLockFromDpcLevel(KSPIN_LOCK *spinLock);
__declspec(dllimport) void      __stdcall  KeStallExecutionProcessor(ULONG microseconds);
/* File pages read ahead (Windows XP). */
typedef struct _TEST_READ_LIST {
    PVOID     FileObject;
    ULONG     NumberOfEntries;
    LONG      IsImage;
    ULONGLONG List[16];
} TEST_READ_LIST;
__declspec(dllimport) NTSTATUS  __stdcall  MmPrefetchPages(ULONG numberOfLists, TEST_READ_LIST **readLists);
/* The kernel-streaming library (build/xpktest_ks.def). */
__declspec(dllimport) PVOID     __stdcall  KsGetObjectFromFileObject(PVOID fileObject);
__declspec(dllimport) PVOID     __stdcall  KsGetPinFromIrp(PVOID irp);
/* Registry callbacks (Windows XP) and the registry services they watch. */
typedef NTSTATUS (__stdcall *EX_CALLBACK_FUNCTION)(PVOID callbackContext, PVOID argument1, PVOID argument2);
__declspec(dllimport) NTSTATUS  __stdcall  CmRegisterCallback(EX_CALLBACK_FUNCTION function, PVOID context,
                                                              LONGLONG *cookie);
__declspec(dllimport) NTSTATUS  __stdcall  CmUnRegisterCallback(LONGLONG cookie);
__declspec(dllimport) NTSTATUS  __stdcall  ZwEnumerateKey(HANDLE key, ULONG index, ULONG informationClass,
                                                          PVOID information, ULONG length, ULONG *resultLength);
__declspec(dllimport) NTSTATUS  __stdcall  ZwEnumerateValueKey(HANDLE key, ULONG index, ULONG informationClass,
                                                               PVOID information, ULONG length, ULONG *resultLength);
__declspec(dllimport) NTSTATUS  __stdcall  ZwQueryKey(HANDLE key, ULONG informationClass, PVOID information,
                                                      ULONG length, ULONG *resultLength);

#define THREAD_ALL_ACCESS               0x001F03FFUL
#define SYNCHRONIZE_ACCESS              0x00100000UL
#define PASSIVE_LEVEL                   0
#define STATUS_PENDING_                 ((NTSTATUS)0x00000103L)
#define STATUS_BUFFER_TOO_SMALL_        ((NTSTATUS)0xC0000023L)
#define STATUS_QUOTA_EXCEEDED_          ((NTSTATUS)0xC0000044L)
#define STATUS_WMI_GUID_NOT_FOUND_      ((NTSTATUS)0xC0000295L)
#define STATUS_TIMEOUT_                 ((NTSTATUS)0x00000102L)
#define IRP_MJ_SYSTEM_CONTROL_          0x17
#define IRP_MN_QUERY_ALL_DATA_          0x00
#define IRP_MN_ENABLE_EVENTS_           0x06
#define IRP_MN_DISABLE_EVENTS_          0x07
#define IRP_MN_REGINFO_                 0x08
#define STACK_MINOR_FUNCTION            0x01
#define STACK_WMI_PROVIDER_ID           0x04
#define STACK_WMI_DATA_PATH             0x08
#define STACK_WMI_BUFFER_SIZE           0x0C
#define STACK_WMI_BUFFER                0x10
#define WMIREG_ACTION_REGISTER          1
#define WMIREG_ACTION_DEREGISTER        2
#define WMIREG_FLAG_INSTANCE_BASENAME   0x00000008UL
#define WMIREG_FLAG_EVENT_ONLY_GUID     0x00000040UL
#define WMIGUID_QUERY_                  0x0001UL
#define WMIGUID_NOTIFICATION_           0x0004UL
#define WNODE_FLAG_ALL_DATA_            0x00000001UL
#define WNODE_FLAG_SINGLE_INSTANCE_     0x00000002UL
#define WNODE_FLAG_EVENT_ITEM_          0x00000008UL
#define WNODE_FLAG_FIXED_INSTANCE_SIZE_ 0x00000010UL
#define WNODE_FLAG_TOO_SMALL_           0x00000020UL
#define WNODE_FLAG_STATIC_INSTANCE_NAMES_ 0x00000080UL
#define PAGED_POOL_TYPE                 1
#define TEST_POOL_TAG                   0x744B5058UL    /* "XPKt" */
#define IOCTL_XPKTEST_RUN               0x00222000UL    /* CTL_CODE(0x22, 0x800, METHOD_BUFFERED, ANY) */
#define IOCTL_XPKTEST_REGISTRY_BEGIN    0x00222004UL    /* CTL_CODE(0x22, 0x801, ...): the user-mode part starts */
#define IOCTL_XPKTEST_REGISTRY_END      0x00222008UL    /* CTL_CODE(0x22, 0x802, ...): ... and is reported      */
#define FILE_DEVICE_UNKNOWN_            0x00000022UL

/* The test's WMI blocks. */
typedef struct _TEST_GUID { ULONG Data1; USHORT Data2, Data3; UCHAR Data4[8]; } TEST_GUID;
static const TEST_GUID g_dataGuid    = { 0x5A8C3D2E, 0x7B41, 0x4F6A, { 0x9E, 0x23, 0xC1, 0xD4, 0xB5, 0xA6, 0xE7, 0xF8 } };
static const TEST_GUID g_eventGuid   = { 0x5A8C3D2F, 0x7B41, 0x4F6A, { 0x9E, 0x23, 0xC1, 0xD4, 0xB5, 0xA6, 0xE7, 0xF8 } };
static const TEST_GUID g_nobodysGuid = { 0x5A8C3D30, 0x7B41, 0x4F6A, { 0x9E, 0x23, 0xC1, 0xD4, 0xB5, 0xA6, 0xE7, 0xF8 } };
#define TEST_DATA_VALUE                 0x12345678UL
#define TEST_EVENT_VALUE                0x5850544BUL    /* "KTPX" */

/*---------------------------------------------------------------------------
  Comparing.
---------------------------------------------------------------------------*/
static BOOLEAN BytesEqual(const void *left, const void *right, ULONG bytes)
{
    const UCHAR *a = (const UCHAR *)left, *b = (const UCHAR *)right;
    while (bytes-- != 0) if (*a++ != *b++) return FALSE;
    return TRUE;
}

static BOOLEAN TextEqual(const char *left, const char *right)
{
    while (*left != 0 && *left == *right) { left++; right++; }
    return *left == *right;
}

static BOOLEAN WideTextEqual(const WCHAR *left, const char *right)
{
    while (*left != 0 && *left == (WCHAR)(UCHAR)*right) { left++; right++; }
    return *left == (WCHAR)(UCHAR)*right;
}

/*---------------------------------------------------------------------------
  Threads.
---------------------------------------------------------------------------*/
static PVOID StartThread(WORKER_THREAD_ROUTINE routine, PVOID context)
{
    HANDLE handle;
    PVOID thread = NULL;
    OBJECT_ATTRIBUTES attributes;
    memset(&attributes, 0, sizeof(attributes));
    attributes.Length = sizeof(attributes);
    attributes.Attributes = OBJ_KERNEL_HANDLE;
    if (!NT_SUCCESS(PsCreateSystemThread(&handle, THREAD_ALL_ACCESS, &attributes, NULL, NULL, routine, context)))
        return NULL;
    ObReferenceObjectByHandle(handle, SYNCHRONIZE_ACCESS, NULL, KERNEL_MODE, &thread, NULL);
    ZwClose(handle);
    return thread;
}

static void JoinThread(PVOID thread)
{
    if (thread == NULL) return;
    KeWaitForSingleObject(thread, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    ObfDereferenceObject(thread);
}

/*---------------------------------------------------------------------------
  Push locks.
---------------------------------------------------------------------------*/
#define PUSHLOCK_ROUNDS     20000
#define HOLD_SPIN           40

static EX_PUSH_LOCK   g_pushLock;
static volatile LONG  g_exclusiveCount;        /* changed non-atomically, under the exclusive hold */
static volatile LONG  g_exclusiveHolders;
static volatile LONG  g_sharedHolders;
static volatile LONG  g_overlaps;

/* The DDK's inline forms (Windows XP's ExAcquirePushLockExclusive & co.). */
static void AcquireExclusive(EX_PUSH_LOCK *lock)
{
    if (InterlockedCompareExchange((volatile LONG *)&lock->Value, 2, 0) != 0) ExfAcquirePushLockExclusive(lock);
}
static void ReleaseExclusive(EX_PUSH_LOCK *lock)
{
    if (InterlockedCompareExchange((volatile LONG *)&lock->Value, 0, 2) != 2) ExfReleasePushLock(lock);
}
static void AcquireShared(EX_PUSH_LOCK *lock)
{
    LONG old = (LONG)(lock->Value & ~3UL);
    if (InterlockedCompareExchange((volatile LONG *)&lock->Value, old + 4, old) != old) ExfAcquirePushLockShared(lock);
}
static void ReleaseShared(EX_PUSH_LOCK *lock)
{
    LONG old = (LONG)(lock->Value & ~1UL);
    if (InterlockedCompareExchange((volatile LONG *)&lock->Value, old - 4, old) != old) ExfReleasePushLock(lock);
}

static void __stdcall ExclusiveWorker(PVOID context)
{
    int round, spin;
    (void)context;
    for (round = 0; round < PUSHLOCK_ROUNDS; round++) {
        LONG seen;
        KeEnterCriticalRegion();
        AcquireExclusive(&g_pushLock);
        if (InterlockedIncrement(&g_exclusiveHolders) != 1 || g_sharedHolders != 0) InterlockedIncrement(&g_overlaps);
        seen = g_exclusiveCount;
        for (spin = 0; spin < HOLD_SPIN; spin++) __asm__ __volatile__("" ::: "memory");
        g_exclusiveCount = seen + 1;
        InterlockedDecrement(&g_exclusiveHolders);
        ReleaseExclusive(&g_pushLock);
        KeLeaveCriticalRegion();
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static void __stdcall SharedWorker(PVOID context)
{
    int round, spin;
    (void)context;
    for (round = 0; round < PUSHLOCK_ROUNDS; round++) {
        KeEnterCriticalRegion();
        AcquireShared(&g_pushLock);
        InterlockedIncrement(&g_sharedHolders);
        if (g_exclusiveHolders != 0) InterlockedIncrement(&g_overlaps);
        for (spin = 0; spin < HOLD_SPIN; spin++) __asm__ __volatile__("" ::: "memory");
        InterlockedDecrement(&g_sharedHolders);
        ReleaseShared(&g_pushLock);
        KeLeaveCriticalRegion();
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static void TestPushLocks(void)
{
    EX_PUSH_LOCK lock;
    PVOID threads[4];
    int index;

    lock.Value = 0;
    KeEnterCriticalRegion();
    ExfAcquirePushLockExclusive(&lock);
    Check(lock.Value == 2, "pushlock-exclusive-held", lock.Value);
    ExfReleasePushLock(&lock);
    Check(lock.Value == 0, "pushlock-exclusive-released", lock.Value);
    ExfAcquirePushLockShared(&lock);
    ExfAcquirePushLockShared(&lock);
    Check(lock.Value == 8, "pushlock-shared-two-owners", lock.Value);
    ExfReleasePushLock(&lock);
    Check(lock.Value == 4, "pushlock-shared-one-left", lock.Value);
    ExfReleasePushLock(&lock);
    Check(lock.Value == 0, "pushlock-shared-released", lock.Value);
    KeLeaveCriticalRegion();

    g_pushLock.Value = 0;
    g_exclusiveCount = g_exclusiveHolders = g_sharedHolders = g_overlaps = 0;
    threads[0] = StartThread(ExclusiveWorker, NULL);
    threads[1] = StartThread(SharedWorker, NULL);
    threads[2] = StartThread(ExclusiveWorker, NULL);
    threads[3] = StartThread(SharedWorker, NULL);
    for (index = 0; index < 4; index++) JoinThread(threads[index]);
    Check(threads[0] != NULL && threads[1] != NULL && threads[2] != NULL && threads[3] != NULL,
          "pushlock-threads-started", 4);
    Check(g_exclusiveCount == 2 * PUSHLOCK_ROUNDS, "pushlock-contended-count", (ULONG)g_exclusiveCount);
    Check(g_overlaps == 0, "pushlock-contended-no-overlap", (ULONG)g_overlaps);
    Check(g_pushLock.Value == 0, "pushlock-contended-free", g_pushLock.Value);
}

/*---------------------------------------------------------------------------
  In-stack queued spin locks.
---------------------------------------------------------------------------*/
#define QUEUEDLOCK_ROUNDS   50000

static KSPIN_LOCK    g_queuedLock;
static volatile LONG g_queuedCount;

static void __stdcall QueuedLockWorker(PVOID context)
{
    int round;
    (void)context;
    for (round = 0; round < QUEUEDLOCK_ROUNDS; round++) {
        KLOCK_QUEUE_HANDLE handle;
        LONG seen;
        KeAcquireInStackQueuedSpinLock(&g_queuedLock, &handle);
        seen = g_queuedCount;
        g_queuedCount = seen + 1;
        KeReleaseInStackQueuedSpinLock(&handle);
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

/* A uniprocessor HAL / kernel takes a spin lock by raising the IRQL alone
   and leaves the lock word as it is; a multiprocessor one writes it -- told
   from the system's own spin lock routines. Windows XP's in-stack queued
   spin locks follow the same kind: the lock word points at the holder's
   queue entry only on a multiprocessor HAL (kernel). */
static BOOLEAN HalWritesLockWords(void)
{
    KSPIN_LOCK probe = 0;
    KIRQL oldIrql = KfAcquireSpinLock(&probe);
    BOOLEAN written = probe != 0;
    KfReleaseSpinLock(&probe, oldIrql);
    return written;
}

static BOOLEAN KernelWritesLockWords(void)
{
    KSPIN_LOCK probe = 0;
    KIRQL oldIrql = KfRaiseIrql(DISPATCH_LEVEL);
    BOOLEAN written;
    KefAcquireSpinLockAtDpcLevel(&probe);
    written = probe != 0;
    KefReleaseSpinLockFromDpcLevel(&probe);
    KfLowerIrql(oldIrql);
    return written;
}

static void TestQueuedSpinLocks(void)
{
    KSPIN_LOCK lock = 0;
    KLOCK_QUEUE_HANDLE handle;
    KIRQL irqlHeld, irqlAfter, oldIrql;
    PVOID threads[2];
    BOOLEAN multiprocessorHal = HalWritesLockWords(), multiprocessorKernel = KernelWritesLockWords();

    Info("queuedlock-multiprocessor-hal", multiprocessorHal);
    Info("queuedlock-multiprocessor-kernel", multiprocessorKernel);
    KeAcquireInStackQueuedSpinLock(&lock, &handle);
    irqlHeld = KeGetCurrentIrql();
    Check(irqlHeld == DISPATCH_LEVEL, "queuedlock-raises-irql", irqlHeld);
    Check(lock == (multiprocessorHal ? (KSPIN_LOCK)&handle.LockQueue : 0), "queuedlock-lock-word-held",
          (ULONG)(lock == (KSPIN_LOCK)&handle.LockQueue));
    Check(handle.OldIrql == PASSIVE_LEVEL, "queuedlock-old-irql-kept", handle.OldIrql);
    KeReleaseInStackQueuedSpinLock(&handle);
    irqlAfter = KeGetCurrentIrql();
    Check(irqlAfter == PASSIVE_LEVEL && lock == 0, "queuedlock-released", (ULONG)lock | ((ULONG)irqlAfter << 24));

    oldIrql = KfRaiseIrql(DISPATCH_LEVEL);
    KeAcquireInStackQueuedSpinLockAtDpcLevel(&lock, &handle);
    Check(lock == (multiprocessorKernel ? (KSPIN_LOCK)&handle.LockQueue : 0) && KeGetCurrentIrql() == DISPATCH_LEVEL,
          "queuedlock-dpc-level-held", (ULONG)(lock == (KSPIN_LOCK)&handle.LockQueue));
    KeReleaseInStackQueuedSpinLockFromDpcLevel(&handle);
    Check(lock == 0 && KeGetCurrentIrql() == DISPATCH_LEVEL, "queuedlock-dpc-level-released", (ULONG)lock);
    KfLowerIrql(oldIrql);

    g_queuedLock = 0;
    g_queuedCount = 0;
    threads[0] = StartThread(QueuedLockWorker, NULL);
    threads[1] = StartThread(QueuedLockWorker, NULL);
    JoinThread(threads[0]);
    JoinThread(threads[1]);
    Check(g_queuedCount == 2 * QUEUEDLOCK_ROUNDS, "queuedlock-contended-count", (ULONG)g_queuedCount);
    Check(g_queuedLock == 0, "queuedlock-contended-free", (ULONG)g_queuedLock);
}

/*---------------------------------------------------------------------------
  KeFlushQueuedDpcs, alignment, quotas, 64-bit exchange, SLists, _aulldvrm,
  the current process and thread.
---------------------------------------------------------------------------*/
static volatile LONG g_dpcDone;

static void __stdcall SlowDpc(KDPC *dpc, PVOID context, PVOID argument1, PVOID argument2)
{
    (void)dpc; (void)context; (void)argument1; (void)argument2;
    KeStallExecutionProcessor(5000);
    g_dpcDone = 1;
}

static ULONG ThisProcessorNumber(void)
{
    UCHAR number;
    __asm__ __volatile__("movb %%fs:0x51, %0" : "=q"(number));
    return number;
}

static void TestFlushQueuedDpcs(void)
{
    KDPC dpc;
    KAFFINITY active = KeQueryActiveProcessors();
    ULONG target = ThisProcessorNumber(), number;
    for (number = 0; number < 32; number++)
        if ((active & ((KAFFINITY)1 << number)) && number != ThisProcessorNumber()) { target = number; break; }
    Info("flushdpcs-target-processor", target);
    g_dpcDone = 0;
    KeInitializeDpc(&dpc, SlowDpc, NULL);
    KeSetTargetProcessorDpc(&dpc, (CHAR)target);
    KeInsertQueueDpc(&dpc, NULL, NULL);
    KeFlushQueuedDpcs();
    Check(g_dpcDone == 1, "flushdpcs-dpc-ran", (ULONG)g_dpcDone);
}

static void TestAlignment(void)
{
    ULONG alignment = KeGetRecommendedSharedDataAlignment();
    Info("alignment", alignment);
    Check(alignment >= 32 && (alignment & (alignment - 1)) == 0, "alignment-power-of-two", alignment);
}

static void TestQuota(void)
{
    PVOID process = PsGetCurrentProcess();
    NTSTATUS status = PsChargeProcessPoolQuota(process, PAGED_POOL_TYPE, 4096);
    Check(status == STATUS_SUCCESS, "quota-small-charge", (ULONG)status);
    if (NT_SUCCESS(status)) PsReturnPoolQuota(process, PAGED_POOL_TYPE, 4096);
    /* Charged or refused by the machine's quota limits (Windows XP's default
       paged pool quota has none) -- and refused with Windows XP's status, not
       an exception. */
    status = PsChargeProcessPoolQuota(process, PAGED_POOL_TYPE, 0x7FFFFFFFUL);
    Info("quota-large-charge-status", (ULONG)status);
    Check(status == STATUS_SUCCESS || status == STATUS_QUOTA_EXCEEDED_, "quota-large-charge", (ULONG)status);
    if (NT_SUCCESS(status)) PsReturnPoolQuota(process, PAGED_POOL_TYPE, 0x7FFFFFFFUL);
    status = PsChargeProcessPoolQuota(PsInitialSystemProcess, PAGED_POOL_TYPE, 0x7FFFFFFFUL);
    Check(status == STATUS_SUCCESS, "quota-system-process", (ULONG)status);
}

static void TestCompareExchange64(void)
{
    static volatile LONGLONG target __attribute__((aligned(8)));
    LONGLONG exchange = 0x3333333344444444LL, comperand = 0x1111111122222222LL, old;
    target = 0x1111111122222222LL;
    old = ExfInterlockedCompareExchange64(&target, &exchange, &comperand);
    Check(old == 0x1111111122222222LL && target == 0x3333333344444444LL, "cmpxchg64-match", (ULONG)(target >> 32));
    comperand = 0x5555555566666666LL;
    exchange = 0x7777777788888888LL;
    old = ExfInterlockedCompareExchange64(&target, &exchange, &comperand);
    Check(old == 0x3333333344444444LL && target == 0x3333333344444444LL, "cmpxchg64-mismatch", (ULONG)old);
}

typedef struct _TEST_SLIST_ENTRY { struct _TEST_SLIST_ENTRY *Next; ULONG Value; } TEST_SLIST_ENTRY;

static void TestSList(void)
{
    static ULONGLONG header __attribute__((aligned(8)));
    static TEST_SLIST_ENTRY first, second, third;
    PVOID result;
    header = 0;
    first.Value = 1; second.Value = 2; third.Value = 3;
    result = InterlockedPushEntrySList(&header, &first);
    Check(result == NULL, "slist-push-first", (ULONG)(ULONG_PTR)result);
    result = InterlockedPushEntrySList(&header, &second);
    Check(result == &first, "slist-push-returns-old-first", (ULONG)(result == &first));
    Check((USHORT)(header >> 32) == 2, "slist-depth", (ULONG)(USHORT)(header >> 32));
    result = InterlockedPopEntrySList(&header);
    Check(result == &second, "slist-pop-newest", (ULONG)(result == &second));
    InterlockedPushEntrySList(&header, &third);
    result = ExInterlockedPopEntrySList(&header, NULL);          /* the same list through Ex */
    Check(result == &third, "slist-shared-with-ex-pop", (ULONG)(result == &third));
    result = InterlockedPopEntrySList(&header);
    Check(result == &first, "slist-pop-oldest", (ULONG)(result == &first));
    result = InterlockedPopEntrySList(&header);
    Check(result == NULL && (USHORT)(header >> 32) == 0, "slist-empty", (ULONG)(ULONG_PTR)result);
}

/* _aulldvrm: EDX:EAX the quotient, EBX:ECX the remainder, the callee pops
   the four argument words. */
static void DivideWithRemainder(ULONGLONG dividend, ULONGLONG divisor, ULONGLONG *quotient, ULONGLONG *remainder)
{
    ULONG quotientLow, quotientHigh, remainderLow, remainderHigh;
    ULONG dividendLow = (ULONG)dividend, dividendHigh = (ULONG)(dividend >> 32);
    ULONG divisorLow = (ULONG)divisor, divisorHigh = (ULONG)(divisor >> 32);
    __asm__ __volatile__("pushl %7\n\t"
                         "pushl %6\n\t"
                         "pushl %5\n\t"
                         "pushl %4\n\t"
                         "call *__imp___aulldvrm\n\t"
                         : "=a"(quotientLow), "=d"(quotientHigh), "=c"(remainderLow), "=b"(remainderHigh)
                         : "r"(dividendLow), "r"(dividendHigh), "r"(divisorLow), "r"(divisorHigh)
                         : "memory", "cc");
    *quotient = ((ULONGLONG)quotientHigh << 32) | quotientLow;
    *remainder = ((ULONGLONG)remainderHigh << 32) | remainderLow;
}

static void TestDivideWithRemainder(void)
{
    static const struct { ULONGLONG Dividend, Divisor, Quotient, Remainder; const char *Name; } cases[] = {
        { 1000000000000000007ULL, 3ULL, 333333333333333335ULL, 2ULL, "aulldvrm-small-divisor" },
        { 0xFFFFFFFFFFFFFFFFULL, 0x100000001ULL, 0xFFFFFFFFULL, 0ULL, "aulldvrm-large-divisor" },
        { 12345678901234ULL, 98765ULL, 125000545ULL, 74309ULL, "aulldvrm-decimal" },
        { 5ULL, 0x123456789ULL, 0ULL, 5ULL, "aulldvrm-divisor-larger" },
        { 0x8000000000000000ULL, 0xFFFFFFFFFULL, 0x8000000ULL, 0x8000000ULL, "aulldvrm-high-bits" },
    };
    ULONG index;
    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
        ULONGLONG quotient, remainder;
        DivideWithRemainder(cases[index].Dividend, cases[index].Divisor, &quotient, &remainder);
        Check(quotient == cases[index].Quotient && remainder == cases[index].Remainder &&
              quotient * cases[index].Divisor + remainder == cases[index].Dividend,
              cases[index].Name, (ULONG)quotient);
    }
}

static void TestCurrent(void)
{
    Check(PsGetCurrentProcess() == IoGetCurrentProcess(), "current-process", (ULONG)(ULONG_PTR)PsGetCurrentProcess());
    Check(PsGetCurrentThread() == KeGetCurrentThread(), "current-thread", (ULONG)(ULONG_PTR)PsGetCurrentThread());
}

/*---------------------------------------------------------------------------
  The IPv4 / IPv6 text routines.
---------------------------------------------------------------------------*/
static void TestIpText(void)
{
    static const UCHAR ipv4[4] = { 192, 168, 1, 20 };
    static const UCHAR ipv6[16] = { 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0x08, 0x08, 0x00, 0x20, 0x0C, 0x41, 0x7A };
    static const WCHAR bracketed[] = { '[','2','0','0','1',':','d','b','8',':',':','1','%','3',']',':','4','4','3',0 };
    char text[64], *end;
    WCHAR wideText[64], *wideEnd;
    UCHAR address[16];
    const char *terminator;
    ULONG size, scopeId = 0;
    USHORT port = 0;
    NTSTATUS status;

    end = RtlIpv4AddressToStringA(ipv4, text);
    Check(TextEqual(text, "192.168.1.20") && end == text + 12, "iptext-ipv4-to-text", (ULONG)(end - text));
    status = RtlIpv4StringToAddressA("10.20.30.40", TRUE, &terminator, address);
    Check(status == STATUS_SUCCESS && address[0] == 10 && address[3] == 40 && *terminator == 0,
          "iptext-ipv4-from-text", (ULONG)status);
    status = RtlIpv4StringToAddressA("1.2.3", TRUE, &terminator, address);
    Check(status == STATUS_INVALID_PARAMETER, "iptext-ipv4-strict-refuses-three-parts", (ULONG)status);
    wideEnd = RtlIpv6AddressToStringW(ipv6, wideText);
    Check(WideTextEqual(wideText, "2001:db8::8:800:200c:417a") && wideEnd == wideText + 25, "iptext-ipv6-to-text",
          (ULONG)(wideEnd - wideText));
    status = RtlIpv6StringToAddressA("::ffff:10.1.2.3", &terminator, address);
    Check(status == STATUS_SUCCESS && address[10] == 0xFF && address[11] == 0xFF && address[12] == 10 &&
          address[15] == 3, "iptext-ipv6-from-text-mapped", (ULONG)status);
    size = sizeof(text);
    status = RtlIpv4AddressToStringExA(ipv4, 0x901F /* 8080, network order */, text, &size);
    Check(status == STATUS_SUCCESS && TextEqual(text, "192.168.1.20:8080") && size == 18, "iptext-ipv4-ex-port", size);
    status = RtlIpv6StringToAddressExW(bracketed, address, &scopeId, &port);
    Check(status == STATUS_SUCCESS && scopeId == 3 && port == 0xBB01 /* 443 */ && address[15] == 1,
          "iptext-ipv6-ex-scope-port", (ULONG)status);
}

/*---------------------------------------------------------------------------
  The WMI provider half: one data block (one instance, base name), one event
  block.
---------------------------------------------------------------------------*/
static PVOID          g_device;
static UNICODE_STRING g_registryPath;
static WCHAR          g_registryPathBuffer[260];
static KEVENT         g_registered, g_eventsEnabled, g_eventsDisabled, g_eventDelivered;
static volatile LONG  g_queryAllDataCalls;
static volatile ULONG g_deliveredValue, g_deliveredFlags;
static volatile LONG  g_deliveredGuidMatches;

static const WCHAR g_baseName[] = { 'X','p','K','e','r','n','e','l','T','e','s','t', 0 };

#define WMIREGINFO_HEADER_BYTES   20      /* BufferSize, NextWmiRegInfo, RegistryPath, MofResourceName, GuidCount */
#define WMIREGGUID_BYTES          28      /* Guid, Flags, InstanceCount, BaseNameOffset */

static ULONG CountedStringBytes(ULONG characters) { return sizeof(USHORT) + characters * sizeof(WCHAR); }

static void PutCountedString(UCHAR *at, const WCHAR *text, ULONG characters)
{
    *(USHORT *)at = (USHORT)(characters * sizeof(WCHAR));
    memcpy(at + sizeof(USHORT), text, characters * sizeof(WCHAR));
}

static NTSTATUS AnswerRegInfo(UCHAR *buffer, ULONG bufferSize, ULONG *information)
{
    ULONG baseCharacters = sizeof(g_baseName) / sizeof(WCHAR) - 1;
    ULONG pathCharacters = g_registryPath.Length / sizeof(WCHAR);
    ULONG registryPathOffset = WMIREGINFO_HEADER_BYTES + 2 * WMIREGGUID_BYTES;
    ULONG baseNameOffset = registryPathOffset + CountedStringBytes(pathCharacters);
    ULONG needed = baseNameOffset + CountedStringBytes(baseCharacters);
    UCHAR *guid;

    if (bufferSize < needed) {
        if (bufferSize < sizeof(ULONG)) return STATUS_BUFFER_TOO_SMALL_;
        *(ULONG *)buffer = needed;
        *information = sizeof(ULONG);
        return STATUS_BUFFER_TOO_SMALL_;
    }
    memset(buffer, 0, needed);
    ((ULONG *)buffer)[0] = needed;                  /* BufferSize      */
    ((ULONG *)buffer)[2] = registryPathOffset;      /* RegistryPath    */
    ((ULONG *)buffer)[4] = 2;                       /* GuidCount       */
    guid = buffer + WMIREGINFO_HEADER_BYTES;
    memcpy(guid, &g_dataGuid, sizeof(TEST_GUID));
    *(ULONG *)(guid + 16) = WMIREG_FLAG_INSTANCE_BASENAME;
    *(ULONG *)(guid + 20) = 1;
    *(ULONG *)(guid + 24) = baseNameOffset;
    guid += WMIREGGUID_BYTES;
    memcpy(guid, &g_eventGuid, sizeof(TEST_GUID));
    *(ULONG *)(guid + 16) = WMIREG_FLAG_INSTANCE_BASENAME | WMIREG_FLAG_EVENT_ONLY_GUID;
    *(ULONG *)(guid + 20) = 1;
    *(ULONG *)(guid + 24) = baseNameOffset;
    PutCountedString(buffer + registryPathOffset, g_registryPath.Buffer, pathCharacters);
    PutCountedString(buffer + baseNameOffset, g_baseName, baseCharacters);
    *information = needed;
    KeSetEvent(&g_registered, 0, FALSE);
    return STATUS_SUCCESS;
}

/* WNODE_ALL_DATA with one fixed-size instance (static names: WMI adds them). */
static NTSTATUS AnswerQueryAllData(UCHAR *wnode, ULONG bufferSize, ULONG *information)
{
    const ULONG dataOffset = 0x40, needed = dataOffset + sizeof(ULONG);
    InterlockedIncrement(&g_queryAllDataCalls);
    if (bufferSize < needed) {
        if (bufferSize < 0x34) return STATUS_BUFFER_TOO_SMALL_;
        *(ULONG *)(wnode + 0x00) = 0x34;                            /* sizeof(WNODE_TOO_SMALL) */
        *(ULONG *)(wnode + 0x2C) = WNODE_FLAG_TOO_SMALL_;
        *(ULONG *)(wnode + 0x30) = needed;                          /* SizeNeeded */
        *information = 0x34;
        return STATUS_SUCCESS;
    }
    *(ULONG *)(wnode + 0x00) = needed;
    *(ULONG *)(wnode + 0x2C) |= WNODE_FLAG_FIXED_INSTANCE_SIZE_ | WNODE_FLAG_STATIC_INSTANCE_NAMES_;
    *(ULONG *)(wnode + 0x30) = dataOffset;                          /* DataBlockOffset           */
    *(ULONG *)(wnode + 0x34) = 1;                                   /* InstanceCount             */
    *(ULONG *)(wnode + 0x38) = 0;                                   /* OffsetInstanceNameOffsets */
    *(ULONG *)(wnode + 0x3C) = sizeof(ULONG);                       /* FixedInstanceSize         */
    *(ULONG *)(wnode + dataOffset) = TEST_DATA_VALUE;
    *information = needed;
    return STATUS_SUCCESS;
}

static NTSTATUS __stdcall DispatchSystemControl(PVOID deviceObject, PVOID irp)
{
    UCHAR *stack = *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION);
    ULONG information = 0;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    PVOID dataPath = *(PVOID *)(stack + STACK_WMI_DATA_PATH);
    UCHAR *buffer = *(UCHAR **)(stack + STACK_WMI_BUFFER);
    ULONG bufferSize = *(ULONG *)(stack + STACK_WMI_BUFFER_SIZE);

    if (*(PVOID *)(stack + STACK_WMI_PROVIDER_ID) == deviceObject) {
        switch (stack[STACK_MINOR_FUNCTION]) {
        case IRP_MN_REGINFO_:
            status = AnswerRegInfo(buffer, bufferSize, &information);
            break;
        case IRP_MN_QUERY_ALL_DATA_:
            status = BytesEqual(dataPath, &g_dataGuid, sizeof(TEST_GUID))
                   ? AnswerQueryAllData(buffer, bufferSize, &information) : STATUS_WMI_GUID_NOT_FOUND_;
            break;
        case IRP_MN_ENABLE_EVENTS_:
            if (BytesEqual(dataPath, &g_eventGuid, sizeof(TEST_GUID))) KeSetEvent(&g_eventsEnabled, 0, FALSE);
            status = STATUS_SUCCESS;
            break;
        case IRP_MN_DISABLE_EVENTS_:
            if (BytesEqual(dataPath, &g_eventGuid, sizeof(TEST_GUID))) KeSetEvent(&g_eventsDisabled, 0, FALSE);
            status = STATUS_SUCCESS;
            break;
        default:
            break;
        }
    }
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = status;
    *(ULONG *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = information;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

/* The consumer's callback. */
static void __stdcall EventCallback(PVOID wnode, PVOID context)
{
    UCHAR *header = (UCHAR *)wnode;
    ULONG flags = *(ULONG *)(header + 0x2C);
    (void)context;
    g_deliveredFlags = flags;
    g_deliveredGuidMatches = BytesEqual(header + 0x18, &g_eventGuid, sizeof(TEST_GUID));
    if (flags & WNODE_FLAG_SINGLE_INSTANCE_) {
        ULONG dataOffset = *(ULONG *)(header + 0x38), dataSize = *(ULONG *)(header + 0x3C);
        if (dataSize >= sizeof(ULONG) && dataOffset + sizeof(ULONG) <= *(ULONG *)header)
            g_deliveredValue = *(ULONG *)(header + dataOffset);
    }
    KeSetEvent(&g_eventDelivered, 0, FALSE);
}

static NTSTATUS WaitSeconds(KEVENT *event, LONG seconds)
{
    LONGLONG timeout = -(LONGLONG)seconds * 10 * 1000 * 1000;
    return KeWaitForSingleObject(event, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, &timeout);
}

static BOOLEAN FireTestEvent(void)
{
    const ULONG size = 0x44;
    UCHAR *wnode = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL, size, TEST_POOL_TAG);
    if (wnode == NULL) return FALSE;
    memset(wnode, 0, size);
    *(ULONG *)(wnode + 0x00) = size;                                /* BufferSize      */
    *(ULONG *)(wnode + 0x04) = (ULONG)(ULONG_PTR)g_device;          /* ProviderId      */
    KeQuerySystemTime((LONGLONG *)(wnode + 0x10));                  /* TimeStamp       */
    memcpy(wnode + 0x18, &g_eventGuid, sizeof(TEST_GUID));
    *(ULONG *)(wnode + 0x2C) = WNODE_FLAG_SINGLE_INSTANCE_ | WNODE_FLAG_EVENT_ITEM_ | WNODE_FLAG_STATIC_INSTANCE_NAMES_;
    *(ULONG *)(wnode + 0x30) = 0;                                   /* OffsetInstanceName */
    *(ULONG *)(wnode + 0x34) = 0;                                   /* InstanceIndex   */
    *(ULONG *)(wnode + 0x38) = 0x40;                                /* DataBlockOffset */
    *(ULONG *)(wnode + 0x3C) = sizeof(ULONG);                       /* SizeDataBlock   */
    *(ULONG *)(wnode + 0x40) = TEST_EVENT_VALUE;
    if (!NT_SUCCESS(IoWMIWriteEvent(wnode))) {
        ExFreePool(wnode);                                          /* WMI keeps it only on success */
        return FALSE;
    }
    return TRUE;
}

static void TestWmi(void)
{
    PVOID dataBlock = NULL, nobodys = NULL, events = NULL;
    UCHAR *buffer;
    ULONG size;
    NTSTATUS status;

    status = WaitSeconds(&g_registered, 20);
    Check(status == STATUS_SUCCESS, "wmi-provider-registered", (ULONG)status);

    status = IoWMIOpenBlock(&g_dataGuid, WMIGUID_QUERY_, &dataBlock);
    Check(status == STATUS_SUCCESS && dataBlock != NULL, "wmi-open-block", (ULONG)status);
    if (NT_SUCCESS(status)) {
        size = 0;
        status = IoWMIQueryAllData(dataBlock, &size, NULL);
        Check(status == STATUS_BUFFER_TOO_SMALL_ && size > 0x40, "wmi-query-size", size);
        buffer = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL, size + 64, TEST_POOL_TAG);
        if (buffer != NULL) {
            ULONG bufferSize = size + 64, instanceCount, flags, dataOffset, nameOffsets;
            status = IoWMIQueryAllData(dataBlock, &bufferSize, buffer);
            instanceCount = *(ULONG *)(buffer + 0x34);
            flags = *(ULONG *)(buffer + 0x2C);
            dataOffset = *(ULONG *)(buffer + 0x30);
            nameOffsets = *(ULONG *)(buffer + 0x38);
            Check(status == STATUS_SUCCESS && bufferSize == size, "wmi-query-all-data", (ULONG)status);
            Check(status == STATUS_SUCCESS && instanceCount == 1 && BytesEqual(buffer + 0x18, &g_dataGuid, 16),
                  "wmi-query-one-instance", instanceCount);
            Check(status == STATUS_SUCCESS && dataOffset + 4 <= bufferSize &&
                  *(ULONG *)(buffer + dataOffset) == TEST_DATA_VALUE, "wmi-query-data", *(ULONG *)(buffer + dataOffset));
            Info("wmi-query-flags", flags);
            /* The instance name WMI gives a base-name instance: the base name
               and the instance's index. */
            if (status == STATUS_SUCCESS && nameOffsets != 0 && nameOffsets + 4 <= bufferSize) {
                ULONG nameAt = *(ULONG *)(buffer + nameOffsets);
                USHORT nameBytes = nameAt + 2 <= bufferSize ? *(USHORT *)(buffer + nameAt) : 0;
                /* Windows XP counts the name's terminating NUL in its length
                   ("XpKernelTest0" comes as 28 bytes): the characters before
                   any trailing NULs are compared. */
                static const char baseName[] = "XpKernelTest";
                BOOLEAN named = nameAt + 2 + nameBytes <= bufferSize;
                char narrow[64];
                ULONG index, characters = named ? nameBytes / sizeof(WCHAR) : 0;
                while (characters != 0 && *(WCHAR *)(buffer + nameAt + 2 + (characters - 1) * 2) == 0) characters--;
                if (characters != sizeof(baseName)) named = FALSE;   /* the base name and one index digit */
                for (index = 0; named && index < sizeof(baseName) - 1; index++)
                    if (*(WCHAR *)(buffer + nameAt + 2 + index * 2) != (WCHAR)baseName[index]) named = FALSE;
                if (named && *(WCHAR *)(buffer + nameAt + 2 + (characters - 1) * 2) != '0') named = FALSE;
                for (index = 0; index < characters && index + 1 < sizeof(narrow) && nameAt + 2 + index * 2 < bufferSize; index++)
                    narrow[index] = (char)*(WCHAR *)(buffer + nameAt + 2 + index * 2);
                narrow[index] = 0;
                Text("INFO wmi-query-instance-name-text "); Text(narrow); Text("\n");
                Check(named, "wmi-query-instance-name", nameBytes);
            } else {
                Check(FALSE, "wmi-query-instance-name", nameOffsets);
            }
            ExFreePool(buffer);
        }
        ObfDereferenceObject(dataBlock);
    }

    /* A block nobody registered: refused for its data, opened for its
       events (they come once a provider registers it). */
    status = IoWMIOpenBlock(&g_nobodysGuid, WMIGUID_QUERY_, &nobodys);
    Check(status == STATUS_WMI_GUID_NOT_FOUND_, "wmi-open-unprovided-block", (ULONG)status);
    if (NT_SUCCESS(status)) ObfDereferenceObject(nobodys);
    nobodys = NULL;
    status = IoWMIOpenBlock(&g_nobodysGuid, WMIGUID_NOTIFICATION_, &nobodys);
    Check(status == STATUS_SUCCESS && nobodys != NULL, "wmi-open-unprovided-block-for-events", (ULONG)status);
    if (NT_SUCCESS(status)) ObfDereferenceObject(nobodys);

    KeInitializeEvent(&g_eventDelivered, NotificationEvent, FALSE);
    status = IoWMIOpenBlock(&g_eventGuid, WMIGUID_NOTIFICATION_, &events);
    Check(status == STATUS_SUCCESS && events != NULL, "wmi-open-event-block", (ULONG)status);
    if (NT_SUCCESS(status)) {
        status = IoWMISetNotificationCallback(events, (PVOID)EventCallback, (PVOID)0x1234);
        Check(status == STATUS_SUCCESS, "wmi-set-callback", (ULONG)status);
        /* Windows XP's kernel asks no provider to enable its events for a
           kernel consumer; Windows 2000's WMI service does for the bridge's
           subscription -- and the event must come after that, or the service
           has no consumer for it yet. */
        status = WaitSeconds(&g_eventsEnabled, 10);
        Info("wmi-events-enabled-wait", (ULONG)status);
        Check(FireTestEvent(), "wmi-event-fired", 0);
        status = WaitSeconds(&g_eventDelivered, 20);
        Check(status == STATUS_SUCCESS && g_deliveredGuidMatches && g_deliveredValue == TEST_EVENT_VALUE,
              "wmi-event-delivered", g_deliveredValue);
        Info("wmi-event-flags", g_deliveredFlags);
        IoWMISetNotificationCallback(events, NULL, NULL);
        ObfDereferenceObject(events);
        status = WaitSeconds(&g_eventsDisabled, 10);
        Info("wmi-events-disabled-wait", (ULONG)status);
    }
}

/*===========================================================================
  The exports Kaspersky Anti-Virus's drivers built for Windows XP import
  (modules/exntos/exntos_psaccess.c, exntos_rundown.c, exntos_xprtl.c,
  exntos_obhandles.c, exntos_services.c, exntos_xpmemory.c, exntos_csq.c and
  the rtl code shared with ntdll). The program passes what it knows of
  itself (XPKTEST_CALLER), so the accessors are checked against the very
  process and thread they are asked about.
===========================================================================*/
__declspec(dllimport) void      __stdcall  RtlInitializeGenericTableAvl(PVOID table, PVOID compare, PVOID allocate,
                                                                         PVOID freeRoutine, PVOID context);
__declspec(dllimport) PVOID     __stdcall  RtlInsertElementGenericTableAvl(PVOID table, PVOID buffer, ULONG size,
                                                                            BOOLEAN *newElement);
__declspec(dllimport) BOOLEAN   __stdcall  RtlDeleteElementGenericTableAvl(PVOID table, PVOID buffer);
__declspec(dllimport) PVOID     __stdcall  RtlLookupElementGenericTableAvl(PVOID table, PVOID buffer);
__declspec(dllimport) PVOID     __stdcall  RtlEnumerateGenericTableAvl(PVOID table, BOOLEAN restart);
__declspec(dllimport) PVOID     __stdcall  RtlEnumerateGenericTableWithoutSplayingAvl(PVOID table, PVOID *restartKey);
__declspec(dllimport) PVOID     __stdcall  RtlGetElementGenericTableAvl(PVOID table, ULONG index);
__declspec(dllimport) ULONG     __stdcall  RtlNumberGenericTableElementsAvl(PVOID table);
__declspec(dllimport) BOOLEAN   __stdcall  RtlIsGenericTableEmptyAvl(PVOID table);
__declspec(dllimport) void      __fastcall ExInitializeRundownProtection(PVOID runRef);
__declspec(dllimport) void      __fastcall ExReInitializeRundownProtection(PVOID runRef);
__declspec(dllimport) BOOLEAN   __fastcall ExAcquireRundownProtection(PVOID runRef);
__declspec(dllimport) void      __fastcall ExReleaseRundownProtection(PVOID runRef);
__declspec(dllimport) void      __fastcall ExWaitForRundownProtectionRelease(PVOID runRef);
__declspec(dllimport) void      __fastcall ExRundownCompleted(PVOID runRef);
__declspec(dllimport) ULONG     __stdcall  RtlRandomEx(ULONG *seed);
__declspec(dllimport) NTSTATUS  __stdcall  RtlHashUnicodeString(UNICODE_STRING *string, BOOLEAN caseInSensitive,
                                                                ULONG algorithm, ULONG *hash);
__declspec(dllimport) int       __cdecl    _vsnwprintf(WCHAR *buffer, unsigned int count, const WCHAR *format,
                                                       char *arguments);
__declspec(dllimport) NTSTATUS  __stdcall  RtlGetVersion(PVOID versionInformation);
__declspec(dllimport) void      __stdcall  RtlSetBit(PVOID bitmap, ULONG bit);
__declspec(dllimport) void      __stdcall  RtlClearBit(PVOID bitmap, ULONG bit);
__declspec(dllimport) BOOLEAN   __stdcall  RtlTestBit(PVOID bitmap, ULONG bit);
__declspec(dllimport) PVOID     __stdcall  PsGetProcessPeb(PVOID process);
__declspec(dllimport) PVOID     __stdcall  PsGetProcessSectionBaseAddress(PVOID process);
__declspec(dllimport) PVOID     __stdcall  PsGetProcessWin32Process(PVOID process);
__declspec(dllimport) LONGLONG  __stdcall  PsGetProcessCreateTimeQuadPart(PVOID process);
__declspec(dllimport) HANDLE    __stdcall  PsGetProcessInheritedFromUniqueProcessId(PVOID process);
__declspec(dllimport) NTSTATUS  __stdcall  PsGetProcessExitStatus(PVOID process);
__declspec(dllimport) ULONG     __stdcall  PsGetProcessSessionId(PVOID process);
__declspec(dllimport) ULONG     __stdcall  PsGetCurrentProcessSessionId(void);
__declspec(dllimport) HANDLE    __stdcall  PsGetThreadId(PVOID thread);
__declspec(dllimport) HANDLE    __stdcall  PsGetThreadProcessId(PVOID thread);
__declspec(dllimport) PVOID     __stdcall  PsGetThreadTeb(PVOID thread);
__declspec(dllimport) PVOID     __stdcall  PsGetThreadWin32Thread(PVOID thread);
__declspec(dllimport) PVOID     __stdcall  PsGetThreadProcess(PVOID thread);
__declspec(dllimport) BOOLEAN   __stdcall  PsIsSystemThread(PVOID thread);
__declspec(dllimport) PVOID     __stdcall  PsGetCurrentThreadStackBase(void);
__declspec(dllimport) PVOID     __stdcall  PsGetCurrentThreadStackLimit(void);
__declspec(dllimport) BOOLEAN   __stdcall  KeIsAttachedProcess(void);
__declspec(dllimport) BOOLEAN   __stdcall  KeAreApcsDisabled(void);
__declspec(dllimport) PVOID     __stdcall  PsReferencePrimaryToken(PVOID process);
__declspec(dllimport) void      __stdcall  PsDereferencePrimaryToken(PVOID token);
__declspec(dllimport) void      __stdcall  PsDereferenceImpersonationToken(PVOID token);
/* PsSetLoadImageNotifyRoutine: exntos.h. */
__declspec(dllimport) NTSTATUS  __stdcall  PsRemoveLoadImageNotifyRoutine(PVOID routine);
__declspec(dllimport) NTSTATUS  __stdcall  PsSetCreateThreadNotifyRoutine(PVOID routine);
__declspec(dllimport) NTSTATUS  __stdcall  PsRemoveCreateThreadNotifyRoutine(PVOID routine);
/* The kernel's variable itself (dllimport data: the name is the variable,
   its value the object type -- the DDK's "*SeTokenObjectType" reads the
   same through the import slot). */
__declspec(dllimport) extern PVOID SeTokenObjectType;
__declspec(dllimport) NTSTATUS  __stdcall  ObCloseHandle(HANDLE handle, CHAR previousMode);
__declspec(dllimport) NTSTATUS  __stdcall  ObSetHandleAttributes(HANDLE handle, PVOID flags, CHAR previousMode);
__declspec(dllimport) NTSTATUS  __stdcall  ZwQueryObject(HANDLE handle, ULONG infoClass, PVOID info, ULONG length,
                                                         ULONG *returned);
__declspec(dllimport) NTSTATUS  __stdcall  ZwQueryInformationThread(HANDLE thread, ULONG infoClass, PVOID info,
                                                                    ULONG length, ULONG *returned);
__declspec(dllimport) NTSTATUS  __stdcall  PsGetContextThread(PVOID thread, PVOID context, CHAR previousMode);
__declspec(dllimport) NTSTATUS  __stdcall  PsSetContextThread(PVOID thread, PVOID context, CHAR previousMode);
__declspec(dllimport) NTSTATUS  __stdcall  MmProtectMdlSystemAddress(PVOID mdl, ULONG newProtect);
__declspec(dllimport) NTSTATUS  __stdcall  MmAdvanceMdl(PVOID mdl, ULONG numberOfBytes);
__declspec(dllimport) NTSTATUS  __stdcall  IoCsqInitialize(PVOID csq, PVOID insert, PVOID remove, PVOID peek,
                                                           PVOID acquire, PVOID release, PVOID complete);
__declspec(dllimport) void      __stdcall  IoCsqInsertIrp(PVOID csq, PVOID irp, PVOID context);
__declspec(dllimport) PVOID     __stdcall  IoCsqRemoveIrp(PVOID csq, PVOID context);
__declspec(dllimport) PVOID     __stdcall  IoCsqRemoveNextIrp(PVOID csq, PVOID peekContext);
/* Windows 2000 and XP alike. */
__declspec(dllimport) PVOID     __stdcall  IoAllocateMdl(PVOID va, ULONG length, BOOLEAN secondary, BOOLEAN charge,
                                                         PVOID irp);
__declspec(dllimport) void      __stdcall  IoFreeMdl(PVOID mdl);
__declspec(dllimport) void      __stdcall  MmProbeAndLockPages(PVOID mdl, CHAR accessMode, int operation);
__declspec(dllimport) void      __stdcall  MmUnlockPages(PVOID mdl);
__declspec(dllimport) PVOID     __stdcall  MmMapLockedPagesSpecifyCache(PVOID mdl, CHAR accessMode, int cacheType,
                                                                        PVOID baseAddress, ULONG bugCheck,
                                                                        int priority);
__declspec(dllimport) void      __stdcall  MmUnmapLockedPages(PVOID baseAddress, PVOID mdl);
__declspec(dllimport) PVOID     __stdcall  IoAllocateIrp(CHAR stackSize, BOOLEAN chargeQuota);
__declspec(dllimport) void      __stdcall  IoFreeIrp(PVOID irp);
__declspec(dllimport) BOOLEAN   __stdcall  IoCancelIrp(PVOID irp);
/* KeStackAttachProcess / KeUnstackDetachProcess and KAPC_STATE: exntos.h. */

/* What the program tells of itself (test/xpkexportstest.c fills it). */
typedef struct _XPKTEST_CALLER {
    PVOID     Peb;
    PVOID     Teb;
    PVOID     ImageBase;
    ULONG     ProcessId;
    ULONG     ThreadId;
    ULONG     ParentProcessId;
    ULONG     SessionId;
    LONGLONG  CreateTime;
    ULONG     ServicePack;          /* (major << 8) | minor, as GetVersionEx gives it */
    ULONG     MajorVersion, MinorVersion, BuildNumber;
    ULONG     WaitingThreadId;      /* a thread of the program waiting in the kernel */
} XPKTEST_CALLER;
static XPKTEST_CALLER g_caller;
static BOOLEAN g_callerKnown;

#define STATUS_PROCEDURE_NOT_FOUND_     ((NTSTATUS)0xC000007AL)
#define STATUS_INVALID_HANDLE_          ((NTSTATUS)0xC0000008L)
#define STATUS_ACCESS_DENIED_           ((NTSTATUS)0xC0000022L)
#define STATUS_HANDLE_NOT_CLOSABLE_     ((NTSTATUS)0xC0000235L)
#define STATUS_INVALID_PAGE_PROTECTION_ ((NTSTATUS)0xC0000045L)
#define STATUS_NOT_MAPPED_VIEW_         ((NTSTATUS)0xC0000019L)
#define STATUS_INVALID_PARAMETER_2_     ((NTSTATUS)0xC00000F0L)
#define STATUS_CANCELLED_               ((NTSTATUS)0xC0000120L)
#define NON_PAGED_POOL_TYPE             0

/*--------------------------------------------------------------------------
  AVL generic tables: 300 keys in a scrambled order, a third deleted, the
  rest found, enumerated in order three ways, counted, indexed.
--------------------------------------------------------------------------*/
static int __stdcall AvlCompareKeys(PVOID table, PVOID first, PVOID second)
{
    ULONG a = *(ULONG *)first, b = *(ULONG *)second;
    (void)table;
    return a < b ? 0 /* GenericLessThan */ : a > b ? 1 /* GenericGreaterThan */ : 2 /* GenericEqual */;
}
static PVOID __stdcall AvlAllocate(PVOID table, ULONG bytes) { (void)table; return ExAllocatePoolWithTag(PAGED_POOL_TYPE, bytes, TEST_POOL_TAG); }
static void  __stdcall AvlFree(PVOID table, PVOID buffer) { (void)table; ExFreePool(buffer); }

#define AVL_KEYS 300
static void TestAvlTables(void)
{
    ULONG table[0x38 / 4], key, index, count = 0, expected, previous;
    BOOLEAN newElement = FALSE, inOrder = TRUE, allFound = TRUE, noneFound = TRUE, indexed = TRUE;
    PVOID restartKey = NULL, element;

    RtlInitializeGenericTableAvl(table, (PVOID)AvlCompareKeys, (PVOID)AvlAllocate, (PVOID)AvlFree, NULL);
    Check(RtlIsGenericTableEmptyAvl(table) && RtlNumberGenericTableElementsAvl(table) == 0, "avl-empty", 0);
    for (index = 0; index < AVL_KEYS; index++) {
        key = (index * 7919) % AVL_KEYS;                       /* every key once, scrambled */
        if (RtlInsertElementGenericTableAvl(table, &key, sizeof(key), &newElement) == NULL || !newElement) count++;
    }
    key = 5;
    element = RtlInsertElementGenericTableAvl(table, &key, sizeof(key), &newElement);
    Check(count == 0 && element != NULL && !newElement && *(ULONG *)element == 5, "avl-insert", count);
    Check(RtlNumberGenericTableElementsAvl(table) == AVL_KEYS, "avl-count", RtlNumberGenericTableElementsAvl(table));
    Info("avl-depth", table[0x1C / 4]);
    Check(table[0x1C / 4] >= 9 && table[0x1C / 4] <= 12, "avl-depth-balanced", table[0x1C / 4]);
    for (key = 0; key < AVL_KEYS; key += 3) RtlDeleteElementGenericTableAvl(table, &key);
    Check(RtlNumberGenericTableElementsAvl(table) == AVL_KEYS - AVL_KEYS / 3, "avl-delete", RtlNumberGenericTableElementsAvl(table));
    for (key = 0; key < AVL_KEYS; key++) {
        element = RtlLookupElementGenericTableAvl(table, &key);
        if (key % 3 == 0) { if (element != NULL) noneFound = FALSE; }
        else if (element == NULL || *(ULONG *)element != key) allFound = FALSE;
    }
    Check(allFound && noneFound, "avl-lookup", (ULONG)allFound | ((ULONG)noneFound << 1));
    previous = 0xFFFFFFFFUL; count = 0;
    for (element = RtlEnumerateGenericTableAvl(table, TRUE); element != NULL; element = RtlEnumerateGenericTableAvl(table, FALSE)) {
        if (previous != 0xFFFFFFFFUL && *(ULONG *)element <= previous) inOrder = FALSE;
        previous = *(ULONG *)element; count++;
    }
    Check(inOrder && count == AVL_KEYS - AVL_KEYS / 3, "avl-enumerate", count);
    count = 0; inOrder = TRUE; previous = 0xFFFFFFFFUL;
    for (element = RtlEnumerateGenericTableWithoutSplayingAvl(table, &restartKey); element != NULL;
         element = RtlEnumerateGenericTableWithoutSplayingAvl(table, &restartKey)) {
        if (previous != 0xFFFFFFFFUL && *(ULONG *)element <= previous) inOrder = FALSE;
        previous = *(ULONG *)element; count++;
    }
    Check(inOrder && count == AVL_KEYS - AVL_KEYS / 3, "avl-enumerate-without-splaying", count);
    for (index = 0, expected = 1; index < AVL_KEYS - AVL_KEYS / 3; index++, expected += (expected % 3 == 2) ? 2 : 1) {
        element = RtlGetElementGenericTableAvl(table, index);
        if (element == NULL || *(ULONG *)element != expected) indexed = FALSE;
    }
    element = RtlGetElementGenericTableAvl(table, 17);          /* backwards, from the last found */
    Check(indexed && element != NULL && *(ULONG *)element == 26 &&
          RtlGetElementGenericTableAvl(table, AVL_KEYS) == NULL, "avl-get-element", element ? *(ULONG *)element : 0);
    for (key = 0; key < AVL_KEYS; key++) RtlDeleteElementGenericTableAvl(table, &key);
    Check(RtlIsGenericTableEmptyAvl(table) && table[0x1C / 4] == 0, "avl-emptied", table[0x1C / 4]);
}

/*--------------------------------------------------------------------------
  Run-down protection: references, the wait with a holder on another
  thread, refusal afterwards, re-initialization.
--------------------------------------------------------------------------*/
static ULONG_PTR g_runRef;
static KEVENT    g_holderStarted;
static volatile LONG g_holderReleased;

static void __stdcall RundownHolder(PVOID context)
{
    LONGLONG delay = -50 * 10000LL;                             /* 50 ms */
    (void)context;
    ExAcquireRundownProtection(&g_runRef);
    KeSetEvent(&g_holderStarted, 0, FALSE);
    KeDelayExecutionThread(KERNEL_MODE, FALSE, &delay);
    InterlockedExchange(&g_holderReleased, 1);
    ExReleaseRundownProtection(&g_runRef);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static void TestRundown(void)
{
    HANDLE thread;
    BOOLEAN first, second;
    NTSTATUS status;

    ExInitializeRundownProtection(&g_runRef);
    first = ExAcquireRundownProtection(&g_runRef);
    second = ExAcquireRundownProtection(&g_runRef);
    Check(first && second && g_runRef == 4, "rundown-acquire", g_runRef);
    ExReleaseRundownProtection(&g_runRef);
    ExReleaseRundownProtection(&g_runRef);
    Check(g_runRef == 0, "rundown-release", g_runRef);

    KeInitializeEvent(&g_holderStarted, NotificationEvent, FALSE);
    g_holderReleased = 0;
    status = PsCreateSystemThread(&thread, THREAD_ALL_ACCESS, NULL, NULL, NULL, RundownHolder, NULL);
    if (NT_SUCCESS(status)) {
        KeWaitForSingleObject(&g_holderStarted, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
        ExWaitForRundownProtectionRelease(&g_runRef);
        Check(g_holderReleased == 1, "rundown-wait-for-holder", g_holderReleased);
        Check(!ExAcquireRundownProtection(&g_runRef), "rundown-refused-after", g_runRef);
        ExRundownCompleted(&g_runRef);
        Check(g_runRef == 1, "rundown-completed", g_runRef);
        ExWaitForRundownProtectionRelease(&g_runRef);       /* again: at once */
        ExReInitializeRundownProtection(&g_runRef);
        Check(ExAcquireRundownProtection(&g_runRef) && g_runRef == 2, "rundown-reinitialized", g_runRef);
        ExReleaseRundownProtection(&g_runRef);
        ZwClose(thread);
    } else {
        Check(FALSE, "rundown-thread", (ULONG)status);
    }
}

/*--------------------------------------------------------------------------
  The rtl routines.
--------------------------------------------------------------------------*/
static int CallVsnwprintf(WCHAR *buffer, unsigned int count, const WCHAR *format, ...)
{
    __builtin_va_list arguments;
    int result;
    __builtin_va_start(arguments, format);
    result = _vsnwprintf(buffer, count, format, (char *)arguments);
    __builtin_va_end(arguments);
    return result;
}

static BOOLEAN WideEqual(const WCHAR *a, const WCHAR *b)
{
    while (*a != 0 && *a == *b) { a++; b++; }
    return *a == *b;
}

static void TestRtl(void)
{
    static const WCHAR helloUpper[] = L"HELLO", helloMixed[] = L"Hello";
    UNICODE_STRING upper, mixed, counted;
    ULONG hashUpper = 0, hashMixed = 0, hashInsensitive = 0, seed = 12345, expectedSeed, randomValue;
    ULONG bits[2] = { 0, 0 };
    struct { ULONG Size; ULONG *Buffer; } bitmap;
    WCHAR text[64];
    int length;
    NTSTATUS status;
    struct {
        ULONG Size, Major, Minor, Build, Platform; WCHAR Csd[128];
        USHORT SpMajor, SpMinor, Suite; UCHAR ProductType, Reserved;
    } version;

    RtlInitUnicodeString(&upper, helloUpper);
    RtlInitUnicodeString(&mixed, helloMixed);
    RtlHashUnicodeString(&upper, FALSE, 1, &hashUpper);
    RtlHashUnicodeString(&mixed, FALSE, 0, &hashMixed);
    RtlHashUnicodeString(&mixed, TRUE, 1, &hashInsensitive);
    /* "HELLO" with X65599: computed by hand, the same on every Windows. */
    Check(hashUpper == 0xCA89A912UL && hashInsensitive == hashUpper && hashMixed != hashUpper, "rtl-hash", hashUpper);
    status = RtlHashUnicodeString(&upper, FALSE, 2, &hashUpper);
    Check(status == STATUS_INVALID_PARAMETER && hashUpper == 0, "rtl-hash-invalid-algorithm", (ULONG)status);

    /* Windows XP's step: 32-bit multiply and add (wrapping), then the
       remainder by 0x7FFFFFFF. */
    expectedSeed = (seed * 0x7FFFFFEDUL + 0x7FFFFFC3UL) % 0x7FFFFFFFUL;
    randomValue = RtlRandomEx(&seed);
    Check(seed == expectedSeed && randomValue < 0x80000000UL, "rtl-random-ex", seed);

    bitmap.Size = 64; bitmap.Buffer = bits;
    RtlSetBit(&bitmap, 0); RtlSetBit(&bitmap, 37); RtlSetBit(&bitmap, 63); RtlClearBit(&bitmap, 0);
    Check(bits[0] == 0 && bits[1] == 0x80000020UL && RtlTestBit(&bitmap, 37) && !RtlTestBit(&bitmap, 36),
          "rtl-bits", bits[1]);

    counted.Buffer = (WCHAR *)L"name"; counted.Length = 8; counted.MaximumLength = 10;
    length = CallVsnwprintf(text, 64, L"%d-%s-%wZ-%08X-%c|%5S|", -42, L"wide", &counted, 0xBEEFUL, 'z', "nar");
    Check(length == 31 && WideEqual(text, L"-42-wide-name-0000BEEF-z|  nar|"), "rtl-vsnwprintf", (ULONG)length);
    length = CallVsnwprintf(text, 4, L"%s", L"toolong");
    Check(length == -1 && text[3] == 'l', "rtl-vsnwprintf-truncated", (ULONG)length);

    memset(&version, 0, sizeof(version));
    version.Size = sizeof(version);
    status = RtlGetVersion(&version);
    Check(NT_SUCCESS(status) && version.Platform == 2 && version.Size == 0x11C, "rtl-get-version", version.Build);
    Info("rtl-get-version-number", (version.Major << 24) | (version.Minor << 16) | version.Build);
    Info("rtl-get-version-service-pack", ((ULONG)version.SpMajor << 8) | version.SpMinor);
    if (g_callerKnown)
        Check(version.Major == g_caller.MajorVersion && version.Minor == g_caller.MinorVersion &&
              version.Build == g_caller.BuildNumber &&
              (((ULONG)version.SpMajor << 8) | version.SpMinor) == g_caller.ServicePack,
              "rtl-get-version-matches-system", ((ULONG)version.SpMajor << 8) | version.SpMinor);
}

/*--------------------------------------------------------------------------
  The process and thread accessors, about the calling program.
--------------------------------------------------------------------------*/
static volatile LONG g_imageNotifications, g_threadNotifications;
static void __stdcall CountImageNotification(UNICODE_STRING *name, HANDLE processId, EXN_IMAGE_INFO *info)
{
    (void)name; (void)processId; (void)info;
    InterlockedIncrement(&g_imageNotifications);
}
static void __stdcall CountThreadNotification(HANDLE processId, HANDLE threadId, BOOLEAN create)
{
    (void)processId; (void)threadId; (void)create;
    InterlockedIncrement(&g_threadNotifications);
}
static void __stdcall EndAtOnce(PVOID context) { (void)context; PsTerminateSystemThread(STATUS_SUCCESS); }

/*---------------------------------------------------------------------------
  The debug print with a component and a level (exntos_dbgprint.c, over
  Windows XP's debug-print filter in exntos_debugfilter.c).
---------------------------------------------------------------------------*/
#define DPFLTR_IHVDRIVER_ID_        77UL            /* Windows XP's dpfilter.h          */
#define DPFLTR_ERROR_LEVEL_         0UL
#define DPFLTR_INFO_LEVEL_          3UL
#define DPFLTR_UNFILTERED_ID_       0xFFFFFFFFUL    /* -1: DbgPrint's own, never filtered */
#define DPFLTR_ID_PAST_THE_TABLE    200UL           /* XP's table has 95 components      */
#define STATUS_INVALID_PARAMETER_1_ ((NTSTATUS)0xC00000EFL)
#define STATUS_ACCESS_VIOLATION_    ((NTSTATUS)0xC0000005L)

/* vDbgPrintEx and vDbgPrintExWithPrefix with this function's own arguments
   as their argument block, as a driver's own printing helper passes them. */
static ULONG PrintThroughVDbgPrintEx(ULONG componentId, ULONG level, const char *format, ...)
{
    __builtin_va_list arguments;
    ULONG status;
    __builtin_va_start(arguments, format);
    status = vDbgPrintEx(componentId, level, format, (char *)arguments);
    __builtin_va_end(arguments);
    return status;
}

static ULONG PrintThroughVDbgPrintExWithPrefix(const char *prefix, ULONG componentId, ULONG level,
                                               const char *format, ...)
{
    __builtin_va_list arguments;
    ULONG status;
    __builtin_va_start(arguments, format);
    status = vDbgPrintExWithPrefix(prefix, componentId, level, format, (char *)arguments);
    __builtin_va_end(arguments);
    return status;
}

/* DbgSetDebugFilterState checks SeDebugPrivilege for the thread's previous
   mode: a system thread (previous mode KernelMode) passes, as a driver's own
   worker thread does on Windows XP. */
typedef struct _FILTER_SETTING_RESULT {
    NTSTATUS TurnedOn;          /* DbgSetDebugFilterState(..., TRUE)          */
    NTSTATUS SeenOn;            /* DbgQueryDebugFilterState after it           */
    NTSTATUS TurnedOff;         /* DbgSetDebugFilterState(..., FALSE)         */
    NTSTATUS SeenOff;           /* DbgQueryDebugFilterState after that         */
} FILTER_SETTING_RESULT;

static void __stdcall FilterSettingWorker(PVOID context)
{
    FILTER_SETTING_RESULT *result = (FILTER_SETTING_RESULT *)context;
    result->TurnedOn  = DbgSetDebugFilterState(DPFLTR_IHVDRIVER_ID_, DPFLTR_INFO_LEVEL_, TRUE);
    result->SeenOn    = DbgQueryDebugFilterState(DPFLTR_IHVDRIVER_ID_, DPFLTR_INFO_LEVEL_);
    result->TurnedOff = DbgSetDebugFilterState(DPFLTR_IHVDRIVER_ID_, DPFLTR_INFO_LEVEL_, FALSE);
    result->SeenOff   = DbgQueryDebugFilterState(DPFLTR_IHVDRIVER_ID_, DPFLTR_INFO_LEVEL_);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static void TestDebugPrint(void)
{
    FILTER_SETTING_RESULT setting;
    PVOID worker;
    NTSTATUS status;
    ULONG printed, reference;

    /* The filter as every machine starts it: Kd_WIN2000_Mask 1 (level 0 for
       everyone), the components' own masks 0. */
    status = DbgQueryDebugFilterState(DPFLTR_IHVDRIVER_ID_, DPFLTR_ERROR_LEVEL_);
    Check(status == TRUE, "dbgprint-filter-error-level-on", (ULONG)status);
    status = DbgQueryDebugFilterState(DPFLTR_IHVDRIVER_ID_, DPFLTR_INFO_LEVEL_);
    Check(status == FALSE, "dbgprint-filter-info-level-off", (ULONG)status);
    status = DbgQueryDebugFilterState(DPFLTR_ID_PAST_THE_TABLE, DPFLTR_ERROR_LEVEL_);
    Check(status == STATUS_INVALID_PARAMETER_1_, "dbgprint-filter-unknown-component", (ULONG)status);

    /* Turned on and off again by a system thread. */
    memset(&setting, 0xFF, sizeof(setting));
    worker = StartThread(FilterSettingWorker, &setting);
    if (worker != NULL) JoinThread(worker);
    Check(worker != NULL && setting.TurnedOn == STATUS_SUCCESS && setting.SeenOn == TRUE,
          "dbgprint-filter-set-on", (ULONG)setting.SeenOn);
    Check(worker != NULL && setting.TurnedOff == STATUS_SUCCESS && setting.SeenOff == FALSE,
          "dbgprint-filter-set-off", (ULONG)setting.SeenOff);

    /* Printed (level 0 passes everywhere, -1 is never filtered): the answer
       is the kernel debug service's, the very one DbgPrint gets for its own
       text on this machine -- STATUS_SUCCESS from an attached kernel
       debugger; with none, the service's number (BREAKPOINT_PRINT, 1) left
       in the register, on Windows XP as on Windows 2000. */
    reference = DbgPrint("XPKTEST: DbgPrint %s\n", "reference");
    printed = DbgPrintEx(DPFLTR_IHVDRIVER_ID_, DPFLTR_ERROR_LEVEL_, "XPKTEST: DbgPrintEx %s %d\n", "printed", 1);
    Check(printed == reference, "dbgprint-printex-printed", printed);
    printed = PrintThroughVDbgPrintEx(DPFLTR_UNFILTERED_ID_, DPFLTR_INFO_LEVEL_, "XPKTEST: vDbgPrintEx %s\n",
                                      "printed");
    Check(printed == reference, "dbgprint-vprintex", printed);
    printed = PrintThroughVDbgPrintExWithPrefix("XPKTEST: ", DPFLTR_IHVDRIVER_ID_, DPFLTR_ERROR_LEVEL_,
                                                "vDbgPrintExWithPrefix %u\n", 0x1234U);
    Check(printed == reference, "dbgprint-vprintex-prefix", printed);

    /* Filtered out (level 3 of a component whose mask is 0): STATUS_SUCCESS
       at once, nothing handed to the debug service. */
    printed = DbgPrintEx(DPFLTR_IHVDRIVER_ID_, DPFLTR_INFO_LEVEL_, "XPKTEST: DbgPrintEx %s %d\n", "filtered", 3);
    Check(printed == STATUS_SUCCESS, "dbgprint-printex-filtered", printed);

    /* A text longer than the 512-byte buffer: cut, ended with a new-line,
       printed as any other. */
    printed = DbgPrintEx(DPFLTR_UNFILTERED_ID_, DPFLTR_ERROR_LEVEL_, "XPKTEST: %600s\n", "long");
    Check(printed == reference, "dbgprint-printex-too-long", printed);

    /* A format the routine cannot read: the exception's code comes back,
       nothing is printed (Windows XP's __try / __except around the
       formatting). Address 1 is never mapped. */
    printed = DbgPrintEx(DPFLTR_UNFILTERED_ID_, DPFLTR_ERROR_LEVEL_, (const char *)1);
    Check(printed == (ULONG)STATUS_ACCESS_VIOLATION_, "dbgprint-printex-unreadable-format", printed);
}

static void TestProcessAccessors(void)
{
    PVOID process = IoGetCurrentProcess(), thread = KeGetCurrentThread(), token;
    ULONG local = 0;
    KAPC_STATE apcState[1];                         /* an array: passed as the pointer it decays to */
    BOOLEAN attached, apcsInside, apcsOutside;
    HANDLE helper;
    NTSTATUS status;

    if (!g_callerKnown) { Check(FALSE, "ps-caller-known", 0); return; }
    Check(PsGetProcessPeb(process) == g_caller.Peb, "ps-process-peb", (ULONG)(ULONG_PTR)PsGetProcessPeb(process));
    Check(PsGetProcessSectionBaseAddress(process) == g_caller.ImageBase, "ps-process-section-base",
          (ULONG)(ULONG_PTR)PsGetProcessSectionBaseAddress(process));
    Check(PsGetProcessWin32Process(process) != NULL, "ps-process-win32-process", 0);
    Check(PsGetProcessCreateTimeQuadPart(process) == g_caller.CreateTime, "ps-process-create-time",
          (ULONG)PsGetProcessCreateTimeQuadPart(process));
    Check((ULONG)(ULONG_PTR)PsGetProcessInheritedFromUniqueProcessId(process) == g_caller.ParentProcessId,
          "ps-process-parent", (ULONG)(ULONG_PTR)PsGetProcessInheritedFromUniqueProcessId(process));
    Check(PsGetProcessExitStatus(process) == STATUS_PENDING_, "ps-process-exit-status", (ULONG)PsGetProcessExitStatus(process));
    Check(PsGetProcessSessionId(process) == g_caller.SessionId && PsGetCurrentProcessSessionId() == g_caller.SessionId,
          "ps-process-session", PsGetProcessSessionId(process));
    Check((ULONG)(ULONG_PTR)PsGetThreadId(thread) == g_caller.ThreadId &&
          (ULONG)(ULONG_PTR)PsGetThreadProcessId(thread) == g_caller.ProcessId, "ps-thread-ids",
          (ULONG)(ULONG_PTR)PsGetThreadId(thread));
    Check(PsGetThreadTeb(thread) == g_caller.Teb, "ps-thread-teb", (ULONG)(ULONG_PTR)PsGetThreadTeb(thread));
    Check(PsGetThreadWin32Thread(thread) != NULL, "ps-thread-win32-thread", 0);
    Check(PsGetThreadProcess(thread) == process && !PsIsSystemThread(thread), "ps-thread-process", 0);
    Check(PsGetCurrentThreadStackBase() > (PVOID)&local && PsGetCurrentThreadStackLimit() < (PVOID)&local,
          "ps-thread-stack-bounds", (ULONG)(ULONG_PTR)PsGetCurrentThreadStackBase());
    apcsOutside = KeAreApcsDisabled();
    KeEnterCriticalRegion();
    apcsInside = KeAreApcsDisabled();
    KeLeaveCriticalRegion();
    Check(!apcsOutside && apcsInside, "ke-apcs-disabled", (ULONG)apcsOutside | ((ULONG)apcsInside << 1));
    Check(!KeIsAttachedProcess(), "ke-not-attached", 0);
    KeStackAttachProcess(PsInitialSystemProcess, apcState);
    attached = KeIsAttachedProcess();
    KeUnstackDetachProcess(apcState);
    Check(attached && !KeIsAttachedProcess(), "ke-attached", attached);

    token = PsReferencePrimaryToken(process);
    Check(token != NULL && SeTokenObjectType != NULL && ExnObjectTypeOf(token) == SeTokenObjectType,
          "se-token-object-type", (ULONG)(ULONG_PTR)SeTokenObjectType);
    if (token != NULL) PsDereferencePrimaryToken(token);
    PsDereferenceImpersonationToken(NULL);

    /* Notify routines: registered, called, removed, not called. */
    g_threadNotifications = 0;
    status = PsSetCreateThreadNotifyRoutine((PVOID)CountThreadNotification);
    if (NT_SUCCESS(status)) {
        if (NT_SUCCESS(PsCreateSystemThread(&helper, THREAD_ALL_ACCESS, NULL, NULL, NULL, EndAtOnce, NULL))) {
            PVOID helperThread = NULL;
            if (NT_SUCCESS(ObReferenceObjectByHandle(helper, SYNCHRONIZE_ACCESS, NULL, KERNEL_MODE, &helperThread, NULL))) {
                KeWaitForSingleObject(helperThread, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
                ObfDereferenceObject(helperThread);
            }
            ZwClose(helper);
        }
        Check(g_threadNotifications > 0, "ps-thread-notify-called", g_threadNotifications);
        status = PsRemoveCreateThreadNotifyRoutine((PVOID)CountThreadNotification);
        Check(NT_SUCCESS(status), "ps-thread-notify-removed", (ULONG)status);
        status = PsRemoveCreateThreadNotifyRoutine((PVOID)CountThreadNotification);
        Check(status == STATUS_PROCEDURE_NOT_FOUND_, "ps-thread-notify-removed-twice", (ULONG)status);
    } else {
        Check(FALSE, "ps-thread-notify-set", (ULONG)status);
    }
    status = PsSetLoadImageNotifyRoutine(CountImageNotification);
    Check(NT_SUCCESS(status), "ps-image-notify-set", (ULONG)status);
    if (NT_SUCCESS(status)) {
        status = PsRemoveLoadImageNotifyRoutine((PVOID)CountImageNotification);
        Check(NT_SUCCESS(status), "ps-image-notify-removed", (ULONG)status);
        status = PsRemoveLoadImageNotifyRoutine((PVOID)CountImageNotification);
        Check(status == STATUS_PROCEDURE_NOT_FOUND_, "ps-image-notify-removed-twice", (ULONG)status);
    }
}

/*--------------------------------------------------------------------------
  Handles and services from kernel mode.
--------------------------------------------------------------------------*/
static void TestHandlesAndServices(void)
{
    HANDLE kernelHandle = NULL;
    NTSTATUS status;
    struct { BOOLEAN Inherit, ProtectFromClose; } flags, queried;
    struct { NTSTATUS ExitStatus; PVOID Teb; ULONG ProcessId, ThreadId; ULONG Affinity; LONG Priority, BasePriority; } basic;
    ULONG returned = 0;
    static ULONG context[0x2CC / 4];

    status = ObOpenObjectByPointer(IoGetCurrentProcess(), OBJ_KERNEL_HANDLE, NULL, 0x0400 /* QUERY */, PsProcessType,
                                   KERNEL_MODE, &kernelHandle);
    if (NT_SUCCESS(status)) {
        Check(ObCloseHandle(kernelHandle, USER_MODE) == STATUS_INVALID_HANDLE_, "ob-close-kernel-handle-user-mode", 0);
        flags.Inherit = FALSE; flags.ProtectFromClose = TRUE;
        Check(ObSetHandleAttributes(kernelHandle, &flags, USER_MODE) == STATUS_ACCESS_DENIED_,
              "ob-set-attributes-user-mode", 0);
        /* Protected from close (a kernel-mode close of it would stop the
           system with INVALID_KERNEL_HANDLE, on Windows XP as here), read
           back, and released again. */
        status = ObSetHandleAttributes(kernelHandle, &flags, KERNEL_MODE);
        queried.Inherit = queried.ProtectFromClose = 0;
        ZwQueryObject(kernelHandle, 4 /* ObjectHandleFlagInformation */, &queried, sizeof(queried), &returned);
        Check(NT_SUCCESS(status) && queried.ProtectFromClose && !queried.Inherit, "ob-set-attributes-protect",
              (ULONG)status);
        flags.ProtectFromClose = FALSE;
        status = ObSetHandleAttributes(kernelHandle, &flags, KERNEL_MODE);
        ZwQueryObject(kernelHandle, 4, &queried, sizeof(queried), &returned);
        Check(NT_SUCCESS(status) && !queried.ProtectFromClose, "ob-set-attributes-unprotect", (ULONG)status);
        status = ObCloseHandle(kernelHandle, KERNEL_MODE);
        Check(NT_SUCCESS(status), "ob-close-handle", (ULONG)status);
    } else {
        Check(FALSE, "ob-open", (ULONG)status);
    }

    memset(&basic, 0, sizeof(basic));
    status = ZwQueryInformationThread((HANDLE)(LONG)-2, 0 /* ThreadBasicInformation */, &basic, sizeof(basic), &returned);
    Check(NT_SUCCESS(status) && basic.ThreadId == (ULONG)(ULONG_PTR)PsGetCurrentThreadId() && basic.Teb == g_caller.Teb,
          "zw-query-information-thread", (ULONG)status);

    memset(context, 0, sizeof(context));
    context[0] = 0x00010007UL;                      /* CONTEXT_FULL: control, integer, segments */
    status = PsGetContextThread(KeGetCurrentThread(), context, KERNEL_MODE);
    /* The program's own user-mode context: its user code segment, its
       stack in user space. */
    Check(NT_SUCCESS(status) && (context[0xBC / 4] & 0xFFFF) == 0x1B && context[0xC4 / 4] < 0x80000000UL &&
          context[0xC4 / 4] != 0, "ps-get-context-thread", NT_SUCCESS(status) ? context[0xBC / 4] : (ULONG)status);

    /* Another thread of the program, waiting in the kernel: its context
       comes through a special kernel APC run in it. Its EDI is changed and
       read back, then given back as it was. */
    if (g_callerKnown && g_caller.WaitingThreadId != 0) {
        PVOID waitingThread = NULL;
        status = PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)g_caller.WaitingThreadId, &waitingThread);
        if (NT_SUCCESS(status)) {
            ULONG original[0x2CC / 4], changed[0x2CC / 4];
            memset(context, 0, sizeof(context));
            context[0] = 0x00010007UL;              /* CONTEXT_FULL */
            status = PsGetContextThread(waitingThread, context, KERNEL_MODE);
            Check(NT_SUCCESS(status) && (context[0xBC / 4] & 0xFFFF) == 0x1B && context[0xB8 / 4] < 0x80000000UL &&
                  context[0xC4 / 4] < 0x80000000UL && context[0xC4 / 4] != 0, "ps-get-context-other-thread",
                  NT_SUCCESS(status) ? context[0xBC / 4] : (ULONG)status);
            memset(original, 0, sizeof(original));
            original[0] = 0x00010002UL;             /* CONTEXT_INTEGER */
            status = PsGetContextThread(waitingThread, original, KERNEL_MODE);
            if (NT_SUCCESS(status)) {
                memcpy(changed, original, sizeof(changed));
                changed[0x9C / 4] = TEST_EVENT_VALUE;   /* Edi */
                status = PsSetContextThread(waitingThread, changed, KERNEL_MODE);
                memset(changed, 0, sizeof(changed));
                changed[0] = 0x00010002UL;
                if (NT_SUCCESS(status)) status = PsGetContextThread(waitingThread, changed, KERNEL_MODE);
                Check(NT_SUCCESS(status) && changed[0x9C / 4] == TEST_EVENT_VALUE, "ps-set-context-other-thread",
                      NT_SUCCESS(status) ? changed[0x9C / 4] : (ULONG)status);
                status = PsSetContextThread(waitingThread, original, KERNEL_MODE);
                memset(changed, 0, sizeof(changed));
                changed[0] = 0x00010002UL;
                if (NT_SUCCESS(status)) status = PsGetContextThread(waitingThread, changed, KERNEL_MODE);
                Check(NT_SUCCESS(status) && changed[0x9C / 4] == original[0x9C / 4], "ps-set-context-restored",
                      NT_SUCCESS(status) ? changed[0x9C / 4] : (ULONG)status);
            } else {
                Check(FALSE, "ps-get-context-integer", (ULONG)status);
            }
            ObfDereferenceObject(waitingThread);
        } else {
            Check(FALSE, "ps-lookup-waiting-thread", (ULONG)status);
        }
    }
}

/*--------------------------------------------------------------------------
  MDLs: a two-page buffer, locked and mapped; its protection changed and
  restored; advanced past its first page and a half.
--------------------------------------------------------------------------*/
static void TestMdls(void)
{
    UCHAR *buffer = (UCHAR *)ExAllocatePoolWithTag(NON_PAGED_POOL_TYPE, 3 * 0x1000, TEST_POOL_TAG);
    UCHAR *mapped;
    PVOID mdl;
    NTSTATUS status;
    ULONG firstFrameAfter, frames[3];

    if (buffer == NULL) { Check(FALSE, "mm-buffer", 0); return; }
    buffer[0] = 0x11; buffer[0x1800] = 0x22;
    mdl = IoAllocateMdl(buffer, 2 * 0x1000, FALSE, FALSE, NULL);
    if (mdl == NULL) { ExFreePool(buffer); Check(FALSE, "mm-mdl", 0); return; }
    MmProbeAndLockPages(mdl, KERNEL_MODE, 1 /* IoWriteAccess */);
    status = MmProtectMdlSystemAddress(mdl, 0x02);
    Check(status == STATUS_NOT_MAPPED_VIEW_, "mm-protect-unmapped", (ULONG)status);
    mapped = (UCHAR *)MmMapLockedPagesSpecifyCache(mdl, KERNEL_MODE, 1 /* MmCached */, NULL, FALSE, 16);
    if (mapped != NULL) {
        Check(MmProtectMdlSystemAddress(mdl, 0x08 /* PAGE_WRITECOPY */) == STATUS_INVALID_PAGE_PROTECTION_,
              "mm-protect-invalid", 0);
        status = MmProtectMdlSystemAddress(mdl, 0x02 /* PAGE_READONLY */);
        Check(NT_SUCCESS(status) && mapped[0] == 0x11, "mm-protect-readonly", (ULONG)status);
        status = MmProtectMdlSystemAddress(mdl, 0x01 /* PAGE_NOACCESS */);
        Check(NT_SUCCESS(status), "mm-protect-noaccess", (ULONG)status);
        status = MmProtectMdlSystemAddress(mdl, 0x04 /* PAGE_READWRITE */);
        mapped[1] = 0x33;
        Check(NT_SUCCESS(status) && mapped[0] == 0x11 && buffer[1] == 0x33, "mm-protect-readwrite", (ULONG)status);
        MmUnmapLockedPages(mapped, mdl);
    } else {
        Check(FALSE, "mm-map", 0);
    }
    /* Advance: 0x1800 bytes -- past the first page and half the second. */
    memcpy(frames, (UCHAR *)mdl + 0x1C, sizeof(frames));
    status = MmAdvanceMdl(mdl, 0x2000);
    Check(status == STATUS_INVALID_PARAMETER_2_, "mm-advance-too-far", (ULONG)status);
    status = MmAdvanceMdl(mdl, 0x1800);
    firstFrameAfter = *(ULONG *)((UCHAR *)mdl + 0x1C);
    Check(NT_SUCCESS(status) && *(ULONG *)((UCHAR *)mdl + 0x14) == 0x800 && *(ULONG *)((UCHAR *)mdl + 0x18) == 0x800 &&
          firstFrameAfter == frames[1], "mm-advance", *(ULONG *)((UCHAR *)mdl + 0x18));
    mapped = (UCHAR *)MmMapLockedPagesSpecifyCache(mdl, KERNEL_MODE, 1, NULL, FALSE, 16);
    Check(mapped != NULL && mapped[0] == 0x22, "mm-advance-maps-rest", mapped != NULL ? mapped[0] : 0);
    if (mapped != NULL) MmUnmapLockedPages(mapped, mdl);
    MmUnlockPages(mdl);
    IoFreeMdl(mdl);
    ExFreePool(buffer);
}

/*--------------------------------------------------------------------------
  Cancel-safe queues: a queue of IRPs in a list under a spin lock.
--------------------------------------------------------------------------*/
typedef struct _TEST_CSQ { ULONG Csq[8]; LIST_ENTRY Queue; KSPIN_LOCK Lock; LONG Completed; } TEST_CSQ;
#define IRP_LIST_ENTRY 0x58                       /* Tail.Overlay.ListEntry */
static void __stdcall CsqInsert(PVOID csq, PVOID irp)
{
    TEST_CSQ *queue = (TEST_CSQ *)csq;
    LIST_ENTRY *entry = (LIST_ENTRY *)((UCHAR *)irp + IRP_LIST_ENTRY);
    entry->Flink = &queue->Queue; entry->Blink = queue->Queue.Blink;
    queue->Queue.Blink->Flink = entry; queue->Queue.Blink = entry;
}
static void __stdcall CsqRemove(PVOID csq, PVOID irp)
{
    LIST_ENTRY *entry = (LIST_ENTRY *)((UCHAR *)irp + IRP_LIST_ENTRY);
    (void)csq;
    entry->Blink->Flink = entry->Flink; entry->Flink->Blink = entry->Blink;
}
static PVOID __stdcall CsqPeek(PVOID csq, PVOID irp, PVOID peekContext)
{
    TEST_CSQ *queue = (TEST_CSQ *)csq;
    LIST_ENTRY *next = irp == NULL ? queue->Queue.Flink : ((LIST_ENTRY *)((UCHAR *)irp + IRP_LIST_ENTRY))->Flink;
    (void)peekContext;
    return next == &queue->Queue ? NULL : (UCHAR *)next - IRP_LIST_ENTRY;
}
static void __stdcall CsqAcquire(PVOID csq, KIRQL *irql) { *irql = KfAcquireSpinLock(&((TEST_CSQ *)csq)->Lock); }
static void __stdcall CsqRelease(PVOID csq, KIRQL irql) { KfReleaseSpinLock(&((TEST_CSQ *)csq)->Lock, irql); }
static void __stdcall CsqComplete(PVOID csq, PVOID irp) { (void)irp; InterlockedIncrement(&((TEST_CSQ *)csq)->Completed); }

#define IRP_CURRENT_LOCATION_BYTE      0x23
#define IO_STACK_LOCATION_BYTES        0x24
static void PrepareOwnIrp(PVOID irp)
{
    *((CHAR *)irp + IRP_CURRENT_LOCATION_BYTE) -= 1;
    *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION) -= IO_STACK_LOCATION_BYTES;
}

static void TestCancelSafeQueues(void)
{
    TEST_CSQ queue;
    ULONG context[3];
    PVOID first = IoAllocateIrp(1, FALSE), second = IoAllocateIrp(1, FALSE), third = IoAllocateIrp(1, FALSE);
    NTSTATUS status;
    PVOID taken;

    if (first == NULL || second == NULL || third == NULL) { Check(FALSE, "csq-irps", 0); goto done; }
    memset(&queue, 0, sizeof(queue));
    queue.Queue.Flink = queue.Queue.Blink = &queue.Queue;
    /* A driver's own IRP: its first stack location made current
       (IoSetNextIrpStackLocation), as a driver does before queueing it. */
    PrepareOwnIrp(first); PrepareOwnIrp(second); PrepareOwnIrp(third);
    status = IoCsqInitialize(&queue, (PVOID)CsqInsert, (PVOID)CsqRemove, (PVOID)CsqPeek, (PVOID)CsqAcquire,
                             (PVOID)CsqRelease, (PVOID)CsqComplete);
    Check(NT_SUCCESS(status) && queue.Csq[0] == 2, "csq-initialize", queue.Csq[0]);
    /* IRPs of their own (no thread, no file): stack location 1 current. */
    IoCsqInsertIrp(&queue, first, NULL);
    IoCsqInsertIrp(&queue, second, context);
    IoCsqInsertIrp(&queue, third, NULL);
    Check(context[0] == 1 && context[1] == (ULONG)(ULONG_PTR)second, "csq-insert-context", context[0]);
    taken = IoCsqRemoveIrp(&queue, context);
    Check(taken == second && context[1] == 0 && IoCsqRemoveIrp(&queue, context) == NULL, "csq-remove-irp",
          (ULONG)(ULONG_PTR)taken);
    IoCancelIrp(first);
    Check(queue.Completed == 1, "csq-cancel-completes", queue.Completed);
    taken = IoCsqRemoveNextIrp(&queue, NULL);
    Check(taken == third && IoCsqRemoveNextIrp(&queue, NULL) == NULL, "csq-remove-next", (ULONG)(ULONG_PTR)taken);
done:
    if (first != NULL) IoFreeIrp(first);
    if (second != NULL) IoFreeIrp(second);
    if (third != NULL) IoFreeIrp(third);
}

/*---------------------------------------------------------------------------
  The device.
---------------------------------------------------------------------------*/
static const WCHAR g_deviceName[] = { '\\','D','e','v','i','c','e','\\','X','p','K','e','r','n','e','l','T','e','s','t', 0 };
static const WCHAR g_linkName[] = { '\\','D','o','s','D','e','v','i','c','e','s','\\','X','p','K','e','r','n','e','l','T','e','s','t', 0 };

static NTSTATUS __stdcall DispatchCreateClose(PVOID deviceObject, PVOID irp)
{
    (void)deviceObject;
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = STATUS_SUCCESS;
    *(ULONG *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = 0;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

/*---------------------------------------------------------------------------
  Windows XP's memory-resource condition events, opened from kernel mode as
  Windows XP's http.sys opens LowMemoryCondition in its DriverEntry
  (SYNCHRONIZE, a kernel handle, the exact name).
---------------------------------------------------------------------------*/
static void TestMemoryConditionEvents(void)
{
    static const WCHAR lowName[] = L"\\KernelObjects\\LowMemoryCondition";
    static const WCHAR highName[] = L"\\KernelObjects\\HighMemoryCondition";
    const WCHAR *names[2];
    static const char *checks[2] = { "memcond-kernel-open-low", "memcond-kernel-open-high" };
    int which;

    names[0] = lowName;
    names[1] = highName;
    for (which = 0; which < 2; which++) {
        UNICODE_STRING name;
        OBJECT_ATTRIBUTES attributes;
        HANDLE event = NULL;
        NTSTATUS status;
        RtlInitUnicodeString(&name, names[which]);
        memset(&attributes, 0, sizeof(attributes));
        attributes.Length = sizeof(attributes);
        attributes.ObjectName = &name;
        attributes.Attributes = OBJ_KERNEL_HANDLE;
        status = ZwOpenEvent(&event, SYNCHRONIZE_ACCESS, &attributes);
        Check(NT_SUCCESS(status), checks[which], (ULONG)status);
        if (NT_SUCCESS(status)) ZwClose(event);
    }
}

/*---------------------------------------------------------------------------
  Registry callbacks.

  The routine below sees every registry operation of the whole system while
  it is registered; it counts only those on the test's own keys: a create or
  open whose complete name ends with the test key's name, and any operation
  on a key object such a create or open produced (the "watched" objects).
---------------------------------------------------------------------------*/
#define REG_NOTIFY_CLASSES              15      /* RegNtPreDeleteKey .. RegNtKeyHandleClose */
#define RegNtPreDeleteKey_              0
#define RegNtPreSetValueKey_            1
#define RegNtPreDeleteValueKey_         2
#define RegNtPreEnumerateKey_           5
#define RegNtPreEnumerateValueKey_      6
#define RegNtPreQueryKey_               7
#define RegNtPreQueryValueKey_          8
#define RegNtPreCreateKey_              10
#define RegNtPostCreateKey_             11
#define RegNtPreOpenKey_                12
#define RegNtPostOpenKey_               13
#define RegNtKeyHandleClose_            14
#define WATCHED_OBJECTS                 8
#define KEY_ALL_ACCESS_                 0x000F003FUL
#define KEY_READ_                       0x00020019UL
#define REG_OPTION_VOLATILE_            0x00000001UL
#define REG_DWORD_                      4
#define KEY_VALUE_BASIC_INFORMATION_    0
#define KEY_VALUE_PARTIAL_INFORMATION_  2
#define KEY_BASIC_INFORMATION_          0
#define KEY_FULL_INFORMATION_           2
#define STATUS_ACCESS_DENIED_VALUE      ((NTSTATUS)0xC0000022L)
#define STATUS_OBJECT_NAME_NOT_FOUND_   ((NTSTATUS)0xC0000034L)
#define STATUS_NO_MORE_ENTRIES_         ((NTSTATUS)0x8000001AL)
#define STATUS_INVALID_PARAMETER_VALUE  ((NTSTATUS)0xC000000DL)

/* What each notification's second argument points at (Windows XP's DDK). */
typedef struct _TEST_REG_OBJECT_INFORMATION {
    PVOID Object;
} TEST_REG_OBJECT_INFORMATION;
typedef struct _TEST_REG_VALUE_NAME_INFORMATION {   /* set, delete and query value: Object, ValueName first */
    PVOID           Object;
    UNICODE_STRING *ValueName;
    ULONG           Third;                          /* set: TitleIndex; query: the information class */
    ULONG           Fourth;                         /* set: Type */
    PVOID           Fifth;                          /* set: Data */
    ULONG           Sixth;                          /* set: DataSize */
} TEST_REG_VALUE_NAME_INFORMATION;
typedef struct _TEST_REG_ENUMERATE_INFORMATION {
    PVOID Object;
    ULONG Index;
    ULONG InformationClass;
} TEST_REG_ENUMERATE_INFORMATION;
typedef struct _TEST_REG_QUERY_KEY_INFORMATION {
    PVOID Object;
    ULONG InformationClass;
} TEST_REG_QUERY_KEY_INFORMATION;
typedef struct _TEST_REG_CREATE_INFORMATION {      /* pre (CompleteName only) and post */
    UNICODE_STRING *CompleteName;
    PVOID           Object;                         /* post: the caller's object variable */
    NTSTATUS        Status;
} TEST_REG_CREATE_INFORMATION;

typedef struct _REGISTRY_TEST {
    const WCHAR    *KeyName;                        /* the last component of the test key's name */
    KSPIN_LOCK      Lock;                           /* the watched objects */
    PVOID           Watched[WATCHED_OBJECTS];
    volatile LONG   Count[REG_NOTIFY_CLASSES];
    /* What the last notification of each kind carried. */
    WCHAR           LastSetName[16];
    ULONG           LastSetType, LastSetSize;
    WCHAR           LastDeleteName[16];
    ULONG           LastQueryValueClass, LastEnumerateValueIndex, LastQueryKeyClass;
    PVOID           LastPostObjectValue;            /* *(PVOID *)post.Object */
    NTSTATUS        LastPostStatus;
    PVOID           LastClosedObject;
    /* The routine's own registry call (kernel part only). */
    HANDLE          RecursionKey;
    PVOID           RecursionThread;
    volatile LONG   InsideOwnCall;
    BOOLEAN         Reentered;
    NTSTATUS        OwnCallStatus;
} REGISTRY_TEST;

static REGISTRY_TEST g_registryTest;
static LONGLONG      g_userRegistryCookie;
static BOOLEAN       g_userRegistryRegistered;

static const WCHAR kKernelTestKeyPath[] = L"\\Registry\\Machine\\SOFTWARE\\ExWrapperXpkKernel";
static const WCHAR kKernelTestKeyName[] = L"ExWrapperXpkKernel";
static const WCHAR kUserTestKeyName[]   = L"ExWrapperXpkUser";

static WCHAR UpcaseAscii(WCHAR c) { return (c >= 'a' && c <= 'z') ? (WCHAR)(c - 'a' + 'A') : c; }

/* Whether `name` ends with `tail` (ASCII case ignored); `name` is kernel
   memory (the parse routine's complete name). */
static BOOLEAN NameEndsWith(const UNICODE_STRING *name, const WCHAR *tail)
{
    ULONG tailLength = 0, nameLength, index;
    while (tail[tailLength] != 0) tailLength++;
    if (name == NULL || name->Buffer == NULL) return FALSE;
    nameLength = name->Length / sizeof(WCHAR);
    if (nameLength < tailLength) return FALSE;
    for (index = 0; index < tailLength; index++)
        if (UpcaseAscii(name->Buffer[nameLength - tailLength + index]) != UpcaseAscii(tail[index])) return FALSE;
    return TRUE;
}

/* A value name copied out (it may be a user-mode caller's memory, as
   Windows XP passes it for queries and deletions). */
static void CopyValueName(WCHAR *copy, ULONG capacity, const UNICODE_STRING *name)
{
    ULONG index = 0;
    __try {
        ULONG characters = name->Length / sizeof(WCHAR);
        for (; index < characters && index + 1 < capacity; index++) copy[index] = name->Buffer[index];
    } __except (1) {
        index = 0;
    }
    copy[index] = 0;
}

static BOOLEAN SameText(const WCHAR *left, const WCHAR *right)
{
    while (*left != 0 && *left == *right) { left++; right++; }
    return *left == *right;
}

static BOOLEAN IsWatched(REGISTRY_TEST *test, PVOID object)
{
    KIRQL previousIrql;
    BOOLEAN watched = FALSE;
    ULONG slot;
    if (object == NULL) return FALSE;
    previousIrql = KfAcquireSpinLock(&test->Lock);
    for (slot = 0; slot < WATCHED_OBJECTS; slot++) if (test->Watched[slot] == object) watched = TRUE;
    KfReleaseSpinLock(&test->Lock, previousIrql);
    return watched;
}

static void Watch(REGISTRY_TEST *test, PVOID object, BOOLEAN watch)
{
    KIRQL previousIrql = KfAcquireSpinLock(&test->Lock);
    ULONG slot;
    for (slot = 0; slot < WATCHED_OBJECTS; slot++) {
        if (watch && test->Watched[slot] == NULL) { test->Watched[slot] = object; break; }
        if (!watch && test->Watched[slot] == object) { test->Watched[slot] = NULL; break; }
    }
    KfReleaseSpinLock(&test->Lock, previousIrql);
}

static NTSTATUS __stdcall RegistryTestCallback(PVOID context, PVOID argument1, PVOID argument2)
{
    REGISTRY_TEST *test = (REGISTRY_TEST *)context;
    ULONG notifyClass = (ULONG)(ULONG_PTR)argument1;
    NTSTATUS answer = STATUS_SUCCESS;

    if (test->InsideOwnCall && test->RecursionThread == KeGetCurrentThread()) {
        test->Reentered = TRUE;                     /* Windows XP never sends the routine's own call back */
        return STATUS_SUCCESS;
    }
    switch (notifyClass) {
    case RegNtPreCreateKey_:
    case RegNtPreOpenKey_: {
        TEST_REG_CREATE_INFORMATION *information = (TEST_REG_CREATE_INFORMATION *)argument2;
        if (NameEndsWith(information->CompleteName, test->KeyName)) InterlockedIncrement(&test->Count[notifyClass]);
        break;
    }
    case RegNtPostCreateKey_:
    case RegNtPostOpenKey_: {
        TEST_REG_CREATE_INFORMATION *information = (TEST_REG_CREATE_INFORMATION *)argument2;
        if (NameEndsWith(information->CompleteName, test->KeyName)) {
            InterlockedIncrement(&test->Count[notifyClass]);
            test->LastPostStatus = information->Status;
            test->LastPostObjectValue = NULL;
            if (NT_SUCCESS(information->Status) && information->Object != NULL) {
                test->LastPostObjectValue = *(PVOID *)information->Object;
                Watch(test, test->LastPostObjectValue, TRUE);
            }
        }
        break;
    }
    case RegNtKeyHandleClose_: {
        TEST_REG_OBJECT_INFORMATION *information = (TEST_REG_OBJECT_INFORMATION *)argument2;
        if (IsWatched(test, information->Object)) {
            InterlockedIncrement(&test->Count[notifyClass]);
            test->LastClosedObject = information->Object;
            Watch(test, information->Object, FALSE);
        }
        break;
    }
    default: {
        TEST_REG_OBJECT_INFORMATION *information = (TEST_REG_OBJECT_INFORMATION *)argument2;
        if (notifyClass >= REG_NOTIFY_CLASSES || !IsWatched(test, information->Object)) break;
        InterlockedIncrement(&test->Count[notifyClass]);
        if (notifyClass == RegNtPreSetValueKey_) {
            TEST_REG_VALUE_NAME_INFORMATION *setValue = (TEST_REG_VALUE_NAME_INFORMATION *)argument2;
            CopyValueName(test->LastSetName, 16, setValue->ValueName);
            test->LastSetType = setValue->Fourth;
            test->LastSetSize = setValue->Sixth;
            if (SameText(test->LastSetName, L"Blocked")) answer = STATUS_ACCESS_DENIED_VALUE;
        } else if (notifyClass == RegNtPreDeleteValueKey_) {
            CopyValueName(test->LastDeleteName, 16, ((TEST_REG_VALUE_NAME_INFORMATION *)argument2)->ValueName);
        } else if (notifyClass == RegNtPreQueryValueKey_) {
            TEST_REG_VALUE_NAME_INFORMATION *queryValue = (TEST_REG_VALUE_NAME_INFORMATION *)argument2;
            WCHAR name[16];
            test->LastQueryValueClass = queryValue->Third;
            CopyValueName(name, 16, queryValue->ValueName);
            if (SameText(name, L"Recurse") && test->RecursionKey != NULL) {
                /* The routine's own registry call, on the same key: Windows
                   XP does not send it back into the routine. */
                UNICODE_STRING valueName;
                UCHAR buffer[64];
                ULONG resultLength = 0;
                RtlInitUnicodeString(&valueName, L"Value1");
                test->RecursionThread = KeGetCurrentThread();
                InterlockedExchange(&test->InsideOwnCall, 1);
                test->OwnCallStatus = ZwQueryValueKey(test->RecursionKey, &valueName, KEY_VALUE_PARTIAL_INFORMATION_,
                                                      buffer, sizeof(buffer), &resultLength);
                InterlockedExchange(&test->InsideOwnCall, 0);
            }
        } else if (notifyClass == RegNtPreEnumerateValueKey_) {
            test->LastEnumerateValueIndex = ((TEST_REG_ENUMERATE_INFORMATION *)argument2)->Index;
        } else if (notifyClass == RegNtPreQueryKey_) {
            test->LastQueryKeyClass = ((TEST_REG_QUERY_KEY_INFORMATION *)argument2)->InformationClass;
        }
        break;
    }
    }
    return answer;
}

/*---------------------------------------------------------------------------
  The kernel-streaming library: an AVStream pin's chain, built by hand --
  the IRP's current stack location names the file object, whose FsContext
  points at the object header pointer, whose object (header + 38h, the same
  in Windows 2000's and Windows XP's ks.sys) is a pin: its type field reads 3
  at Windows 2000's place (+0Ch) and at Windows XP's (+18h) alike, so each
  library's KsGetPinFromIrp accepts it and returns the public part where its
  own layout keeps it; KsGetObjectFromFileObject must return the same.
---------------------------------------------------------------------------*/
#define KS_HEADER_OBJECT            0x38
#define KS_TYPE_PIN                 3
#define KS_W2K_TYPE_FIELD           0x0C
#define KS_XP_TYPE_FIELD            0x18
#define IRP_TAIL_STACK_LOCATION     0x60
#define STACK_FILE_OBJECT           0x18
#define FILE_OBJECT_FS_CONTEXT_     0x0C

static void TestKernelStreaming(void)
{
    ULONG irp[0x70 / 4], stackLocation[0x24 / 4], fileObject[0x70 / 4], header[0x40 / 4], object[0x80 / 4];
    PVOID headerPointer = header, fromFile, fromIrp;

    memset(irp, 0, sizeof(irp));
    memset(stackLocation, 0, sizeof(stackLocation));
    memset(fileObject, 0, sizeof(fileObject));
    memset(header, 0, sizeof(header));
    memset(object, 0, sizeof(object));
    irp[IRP_TAIL_STACK_LOCATION / 4] = (ULONG)(ULONG_PTR)stackLocation;
    stackLocation[STACK_FILE_OBJECT / 4] = (ULONG)(ULONG_PTR)fileObject;
    fileObject[FILE_OBJECT_FS_CONTEXT_ / 4] = (ULONG)(ULONG_PTR)&headerPointer;
    header[KS_HEADER_OBJECT / 4] = (ULONG)(ULONG_PTR)object;
    object[KS_W2K_TYPE_FIELD / 4] = KS_TYPE_PIN;
    object[KS_XP_TYPE_FIELD / 4] = KS_TYPE_PIN;

    fromIrp = KsGetPinFromIrp(irp);
    fromFile = KsGetObjectFromFileObject(fileObject);
    Check(fromIrp != NULL && fromFile == fromIrp && (UCHAR *)fromFile > (UCHAR *)object &&
          (UCHAR *)fromFile < (UCHAR *)object + sizeof(object), "ks-object-from-file-object",
          (ULONG)((UCHAR *)fromFile - (UCHAR *)object));
}

/*---------------------------------------------------------------------------
  MmPrefetchPages: the first sixteen pages of ntdll.dll, after one cached
  read made sure the file has its data section.
---------------------------------------------------------------------------*/
/*--------------------------------------------------------------------------
  Windows XP's information classes asked from kernel mode, as Kaspersky's
  klflt and klif ask them (ExNtos.sys answers them from the kernel's own
  service entries -- modules/exntos/exntos_queryservices.c): the extended
  process list (57) sized by ReturnLength and holding this program with its
  threads' kernel stacks, this process's image file name (27), and the NUMA
  processor map (55).
--------------------------------------------------------------------------*/
__declspec(dllimport) NTSTATUS __stdcall ZwQuerySystemInformation(ULONG informationClass, PVOID information,
                                                                 ULONG informationLength, ULONG *returnLength);
__declspec(dllimport) NTSTATUS __stdcall ZwQueryInformationProcess(HANDLE process, ULONG informationClass,
                                                                  PVOID information, ULONG informationLength,
                                                                  ULONG *returnLength);
#define SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS   57
#define SYSTEM_NUMA_PROCESSOR_MAP_CLASS_            55
#define PROCESS_IMAGE_FILE_NAME_CLASS_              27
#define PROCESS_ENTRY_NEXT_OFFSET                   0x00
#define PROCESS_ENTRY_THREAD_COUNT                  0x04
#define PROCESS_ENTRY_UNIQUE_PROCESS_ID             0x44
#define PROCESS_ENTRY_BYTES                         0xB8
#define EXTENDED_THREAD_ENTRY_STACK_BASE            0x40
#define EXTENDED_THREAD_ENTRY_STACK_LIMIT           0x44
#define KERNEL_QUERY_SLACK_BYTES                    0x4000
#define KERNEL_QUERY_POOL_TAG                       0x714B7458UL     /* "XtKq" */
#define STATUS_INFO_LENGTH_MISMATCH_                ((NTSTATUS)0xC0000004L)

static void TestKernelQueries(void)
{
    ULONG needed = 0, used = 0, offset = 0, currentProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    ULONG stackBase = 0, stackLimit = 0;
    BOOLEAN found = FALSE;
    UCHAR *buffer;
    NTSTATUS status;
    static UCHAR imageName[0x220];
    static UCHAR numaMap[0x100];

    status = ZwQuerySystemInformation(SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS, NULL, 0, &needed);
    Check(status == STATUS_INFO_LENGTH_MISMATCH_ && needed > PROCESS_ENTRY_BYTES, "zw-qsi-57-length", needed);
    buffer = (UCHAR *)ExAllocatePoolWithTag(0 /* NonPagedPool */, needed + KERNEL_QUERY_SLACK_BYTES,
                                            KERNEL_QUERY_POOL_TAG);
    if (buffer == NULL) {
        Check(FALSE, "zw-qsi-57", 0);
    } else {
        status = ZwQuerySystemInformation(SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS, buffer,
                                          needed + KERNEL_QUERY_SLACK_BYTES, &used);
        if (NT_SUCCESS(status)) {
            for (;;) {
                const UCHAR *entry = buffer + offset;
                if (*(const ULONG *)(entry + PROCESS_ENTRY_UNIQUE_PROCESS_ID) == currentProcessId &&
                    *(const ULONG *)(entry + PROCESS_ENTRY_THREAD_COUNT) != 0) {
                    stackBase = *(const ULONG *)(entry + PROCESS_ENTRY_BYTES + EXTENDED_THREAD_ENTRY_STACK_BASE);
                    stackLimit = *(const ULONG *)(entry + PROCESS_ENTRY_BYTES + EXTENDED_THREAD_ENTRY_STACK_LIMIT);
                    found = TRUE;
                    break;
                }
                if (*(const ULONG *)(entry + PROCESS_ENTRY_NEXT_OFFSET) == 0) break;
                offset += *(const ULONG *)(entry + PROCESS_ENTRY_NEXT_OFFSET);
                if (offset >= used) break;
            }
        }
        /* This program's first thread: a kernel stack in system space, its
           base above its limit. */
        Check(NT_SUCCESS(status) && found && stackBase >= 0x80000000UL && stackLimit >= 0x80000000UL &&
              stackBase > stackLimit, "zw-qsi-57", NT_SUCCESS(status) ? stackBase : (ULONG)status);
        ExFreePool(buffer);
    }

    memset(imageName, 0, sizeof(imageName));
    status = ZwQueryInformationProcess((HANDLE)(LONG)-1, PROCESS_IMAGE_FILE_NAME_CLASS_, imageName,
                                       sizeof(imageName), &used);
    {
        /* "\Device\HarddiskVolumeN\...\XPKTEST.EXE": the UNICODE_STRING, its
           characters right after it. */
        const UNICODE_STRING *name = (const UNICODE_STRING *)imageName;
        static const char kProgram[] = "\\XPKTEST.EXE";
        ULONG characters = NT_SUCCESS(status) ? name->Length / sizeof(WCHAR) : 0, index, programLength = 12;
        BOOLEAN endsWithProgram = characters > programLength;
        for (index = 0; endsWithProgram && index < programLength; index++) {
            WCHAR character = name->Buffer[characters - programLength + index];
            if (character >= 'a' && character <= 'z') character = (WCHAR)(character - 'a' + 'A');
            if (character != (WCHAR)kProgram[index]) endsWithProgram = FALSE;
        }
        Check(NT_SUCCESS(status) && endsWithProgram && name->Buffer == (WCHAR *)(imageName + sizeof(UNICODE_STRING)),
              "zw-qip-27", NT_SUCCESS(status) ? characters : (ULONG)status);
    }

    memset(numaMap, 0, sizeof(numaMap));
    status = ZwQuerySystemInformation(SYSTEM_NUMA_PROCESSOR_MAP_CLASS_, numaMap, sizeof(numaMap), &used);
    /* SYSTEM_NUMA_INFORMATION: HighestNodeNumber, then each node's processor
       mask (ULONGLONG, from +8): one node, every processor in it. */
    Check(NT_SUCCESS(status) && *(ULONG *)numaMap == 0 && *(ULONG *)(numaMap + 8) != 0, "zw-qsi-55",
          NT_SUCCESS(status) ? *(ULONG *)(numaMap + 8) : (ULONG)status);
}

/*---------------------------------------------------------------------------
  The export tables of the running kernel and HAL, as a driver sees them that
  trusts nothing it has not checked. The numbers are the x86 PE header's
  (winnt.h).
---------------------------------------------------------------------------*/
#define MODULE_LIST_POOL_TAG        0x6D4B7458UL    /* "XtKm" */
#define MODULE_LIST_BYTES           0x10000         /* some two hundred modules */
#define PE_HEADER_OFFSET            0x3C
#define PE_NUMBER_OF_SECTIONS       0x06
#define PE_SIZE_OF_OPTIONAL_HEADER  0x14
#define PE_OPTIONAL_HEADER          0x18
#define PE_SIZE_OF_IMAGE            0x50
#define PE_EXPORT_DIRECTORY         0x78
#define PE_SECTION_HEADER_BYTES     0x28
#define EXPORT_DIRECTORY_BYTES      0x28
#define EXPORT_FUNCTION_COUNT       0x14            /* in ULONGs from here: the counts of functions and */
#define EXPORT_FIELDS               5               /* names, the RVAs of functions, names, ordinals    */

/* A table is inside the image when all of it is behind the headers and in
   front of the image's end, counted in words of 32 bits. */
static BOOLEAN IsTableInside(ULONG rva, ULONG count, ULONG endOfHeaders, ULONG imageSize)
{
    return rva >= endOfHeaders && rva < imageSize && count <= (imageSize - rva) / sizeof(ULONG);
}

/* The routine `name` in the module's export table, or NULL -- also when a part
   of the table is outside the image; *complaint then says which: 1 the image's
   size, 2 the directory, 3 to 5 the functions, names and ordinals, 6 a name. */
static PVOID FindByHand(const UCHAR *base, ULONG listedSize, const char *name, ULONG *complaint)
{
    const UCHAR *headers = base + *(const ULONG *)(base + PE_HEADER_OFFSET);
    const ULONG imageSize = *(const ULONG *)(headers + PE_SIZE_OF_IMAGE);
    const ULONG endOfHeaders = (ULONG)(headers - base) + PE_OPTIONAL_HEADER +
                               *(const USHORT *)(headers + PE_SIZE_OF_OPTIONAL_HEADER) +
                               *(const USHORT *)(headers + PE_NUMBER_OF_SECTIONS) * PE_SECTION_HEADER_BYTES;
    const ULONG directory = *(const ULONG *)(headers + PE_EXPORT_DIRECTORY);
    const ULONG extent = *(const ULONG *)(headers + PE_EXPORT_DIRECTORY + sizeof(ULONG));
    ULONG fields[EXPORT_FIELDS], index;
    PVOID found = NULL;

    *complaint = 0;
    if (imageSize > listedSize) *complaint = 1;
    else if (extent < EXPORT_DIRECTORY_BYTES || directory < endOfHeaders || directory >= imageSize ||
             extent > imageSize - directory) *complaint = 2;
    if (*complaint != 0) return NULL;
    memcpy(fields, base + directory + EXPORT_FUNCTION_COUNT, sizeof(fields));
    if (!IsTableInside(fields[2], fields[0], endOfHeaders, imageSize)) *complaint = 3;
    else if (!IsTableInside(fields[3], fields[1], endOfHeaders, imageSize)) *complaint = 4;
    else if (!IsTableInside(fields[4], fields[1], endOfHeaders, imageSize)) *complaint = 5;
    if (*complaint != 0) return NULL;
    for (index = 0; index < fields[1]; index++) {
        ULONG nameRva = ((const ULONG *)(base + fields[3]))[index];
        if (nameRva < endOfHeaders || nameRva >= imageSize) {
            *complaint = 6;
            return NULL;
        }
        if (TextEqual((const char *)base + nameRva, name))
            found = (PVOID)((ULONG_PTR)base +
                            ((const ULONG *)(base + fields[2]))[((const USHORT *)(base + fields[4]))[index]]);
    }
    return found;
}

static void TestExportTables(void)
{
    static const WCHAR kKernelRoutine[] = L"KeFlushQueuedDpcs", kHalRoutine[] = L"KeAcquireInStackQueuedSpinLock";
    EXN_SYSTEM_MODULES *modules = (EXN_SYSTEM_MODULES *)ExAllocatePoolWithTag(0 /* NonPagedPool */, MODULE_LIST_BYTES,
                                                                              MODULE_LIST_POOL_TAG);
    UNICODE_STRING name;
    ULONG complaint, used = 0;
    PVOID routine;

    if (modules == NULL ||
        !NT_SUCCESS(ZwQuerySystemInformation(SYSTEM_MODULE_INFORMATION_CLASS, modules, MODULE_LIST_BYTES, &used)) ||
        modules->NumberOfModules < 2) {
        Check(FALSE, "exporttable-modules", used);
        if (modules != NULL) ExFreePool(modules);
        return;
    }
    routine = FindByHand((const UCHAR *)modules->Modules[0].ImageBase, modules->Modules[0].ImageSize,
                         "KeFlushQueuedDpcs", &complaint);
    Check(complaint == 0, "exporttable-kernel-inside", complaint);
    Check(routine == (PVOID)KeFlushQueuedDpcs, "exporttable-kernel-routine", (ULONG)(ULONG_PTR)routine);
    RtlInitUnicodeString(&name, kKernelRoutine);
    Check(MmGetSystemRoutineAddress(&name) == (PVOID)KeFlushQueuedDpcs, "exporttable-kernel-lookup",
          (ULONG)(ULONG_PTR)KeFlushQueuedDpcs);

    routine = FindByHand((const UCHAR *)modules->Modules[1].ImageBase, modules->Modules[1].ImageSize,
                         "KeAcquireInStackQueuedSpinLock", &complaint);
    Check(complaint == 0, "exporttable-hal-inside", complaint);
    Check(routine == (PVOID)KeAcquireInStackQueuedSpinLock, "exporttable-hal-routine", (ULONG)(ULONG_PTR)routine);
    RtlInitUnicodeString(&name, kHalRoutine);
    Check(MmGetSystemRoutineAddress(&name) == (PVOID)KeAcquireInStackQueuedSpinLock, "exporttable-hal-lookup",
          (ULONG)(ULONG_PTR)KeAcquireInStackQueuedSpinLock);
    ExFreePool(modules);
}

#define PREFETCH_TEST_PAGES         16
#define FILE_OBJECT_SECTION_POINTERS 0x14

static void TestPrefetch(void)
{
    static const WCHAR kNtdllPath[] = L"\\SystemRoot\\System32\\ntdll.dll";
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK ioStatus;
    HANDLE file;
    PVOID fileObject = NULL;
    UCHAR firstPage[512];
    LONGLONG offset = 0;
    TEST_READ_LIST readList, *readLists[1];
    NTSTATUS status;
    ULONG page;

    RtlInitUnicodeString(&path, kNtdllPath);
    memset(&attributes, 0, sizeof(attributes));
    attributes.Length = sizeof(attributes);
    attributes.ObjectName = &path;
    attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    status = ZwCreateFile(&file, GENERIC_READ | SYNCHRONIZE, &attributes, &ioStatus, NULL, 0,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
                          FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0);
    if (!NT_SUCCESS(status)) {
        Check(FALSE, "mm-prefetch-open", (ULONG)status);
        return;
    }
    status = ZwReadFile(file, NULL, NULL, NULL, &ioStatus, firstPage, sizeof(firstPage), &offset, NULL);
    if (NT_SUCCESS(status)) status = ObReferenceObjectByHandle(file, 0, IoFileObjectType, KERNEL_MODE, &fileObject, NULL);
    if (NT_SUCCESS(status)) {
        PVOID *sectionPointers = *(PVOID **)((UCHAR *)fileObject + FILE_OBJECT_SECTION_POINTERS);
        if (sectionPointers != NULL && sectionPointers[0] != NULL) {
            memset(&readList, 0, sizeof(readList));
            readList.FileObject = fileObject;
            readList.NumberOfEntries = PREFETCH_TEST_PAGES;
            readList.IsImage = FALSE;
            for (page = 0; page < PREFETCH_TEST_PAGES; page++) readList.List[page] = (ULONGLONG)page * 0x1000;
            readLists[0] = &readList;
            status = MmPrefetchPages(1, readLists);
            Check(status == STATUS_SUCCESS, "mm-prefetch-pages", (ULONG)status);
        } else {
            Info("mm-prefetch-no-data-section", 0);
        }
        ObfDereferenceObject(fileObject);
    } else {
        Check(FALSE, "mm-prefetch-read", (ULONG)status);
    }
    ZwClose(file);
}

static void ResetRegistryTest(const WCHAR *keyName)
{
    memset(&g_registryTest, 0, sizeof(g_registryTest));
    g_registryTest.KeyName = keyName;
}

/* The body of the key behind a handle (referenced only for the compare). */
static PVOID KeyBodyOf(HANDLE key)
{
    PVOID body = NULL;
    if (NT_SUCCESS(ObReferenceObjectByHandle(key, 0, NULL, KERNEL_MODE, &body, NULL))) ObfDereferenceObject(body);
    return body;
}

static void TestRegistryCallbacks(void)
{
    UNICODE_STRING path, valueName;
    OBJECT_ATTRIBUTES attributes;
    HANDLE key = NULL, second = NULL;
    LONGLONG cookie = 0;
    ULONG disposition = 0, resultLength = 0, data = TEST_DATA_VALUE;
    UCHAR buffer[256];
    PVOID keyBody, secondBody;
    LONG before;
    NTSTATUS status;

    ResetRegistryTest(kKernelTestKeyName);
    status = CmRegisterCallback(RegistryTestCallback, &g_registryTest, &cookie);
    Check(NT_SUCCESS(status) && cookie != 0, "cm-register-callback", (ULONG)status);
    if (!NT_SUCCESS(status)) return;

    RtlInitUnicodeString(&path, kKernelTestKeyPath);
    memset(&attributes, 0, sizeof(attributes));
    attributes.Length = sizeof(attributes);
    attributes.ObjectName = &path;
    attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    status = ZwCreateKey(&key, KEY_ALL_ACCESS_, &attributes, 0, NULL, REG_OPTION_VOLATILE_, &disposition);
    keyBody = NT_SUCCESS(status) ? KeyBodyOf(key) : NULL;
    Check(NT_SUCCESS(status) && g_registryTest.Count[RegNtPreCreateKey_] == 1 &&
          g_registryTest.Count[RegNtPostCreateKey_] == 1 && NT_SUCCESS(g_registryTest.LastPostStatus),
          "cm-create-key-notified", (ULONG)status);
    /* Windows XP's post-notification carries the address of the caller's
       object variable: the key object is what it points at. */
    Check(keyBody != NULL && g_registryTest.LastPostObjectValue == keyBody, "cm-post-create-object",
          (ULONG)(ULONG_PTR)g_registryTest.LastPostObjectValue);
    if (!NT_SUCCESS(status)) goto unregister;
    g_registryTest.RecursionKey = key;

    RtlInitUnicodeString(&valueName, L"Value1");
    status = ZwSetValueKey(key, &valueName, 0, REG_DWORD_, &data, sizeof(data));
    Check(NT_SUCCESS(status) && g_registryTest.Count[RegNtPreSetValueKey_] == 1 &&
          SameText(g_registryTest.LastSetName, L"Value1") && g_registryTest.LastSetType == REG_DWORD_ &&
          g_registryTest.LastSetSize == sizeof(data), "cm-set-value-notified", (ULONG)status);

    RtlInitUnicodeString(&valueName, L"Blocked");
    status = ZwSetValueKey(key, &valueName, 0, REG_DWORD_, &data, sizeof(data));
    Check(status == STATUS_ACCESS_DENIED_VALUE && g_registryTest.Count[RegNtPreSetValueKey_] == 2,
          "cm-set-value-refused", (ULONG)status);
    status = ZwQueryValueKey(key, &valueName, KEY_VALUE_PARTIAL_INFORMATION_, buffer, sizeof(buffer), &resultLength);
    Check(status == STATUS_OBJECT_NAME_NOT_FOUND_, "cm-refused-value-absent", (ULONG)status);

    before = g_registryTest.Count[RegNtPreQueryValueKey_];
    RtlInitUnicodeString(&valueName, L"Value1");
    status = ZwQueryValueKey(key, &valueName, KEY_VALUE_PARTIAL_INFORMATION_, buffer, sizeof(buffer), &resultLength);
    Check(NT_SUCCESS(status) && g_registryTest.Count[RegNtPreQueryValueKey_] == before + 1 &&
          g_registryTest.LastQueryValueClass == KEY_VALUE_PARTIAL_INFORMATION_, "cm-query-value-notified",
          (ULONG)status);

    before = g_registryTest.Count[RegNtPreQueryValueKey_];
    RtlInitUnicodeString(&valueName, L"Recurse");
    status = ZwQueryValueKey(key, &valueName, KEY_VALUE_PARTIAL_INFORMATION_, buffer, sizeof(buffer), &resultLength);
    Check(status == STATUS_OBJECT_NAME_NOT_FOUND_ && NT_SUCCESS(g_registryTest.OwnCallStatus) &&
          !g_registryTest.Reentered && g_registryTest.Count[RegNtPreQueryValueKey_] == before + 1,
          "cm-own-call-not-renotified", (ULONG)g_registryTest.OwnCallStatus);

    status = ZwEnumerateValueKey(key, 0, KEY_VALUE_BASIC_INFORMATION_, buffer, sizeof(buffer), &resultLength);
    Check(NT_SUCCESS(status) && g_registryTest.Count[RegNtPreEnumerateValueKey_] == 1 &&
          g_registryTest.LastEnumerateValueIndex == 0, "cm-enumerate-value-notified", (ULONG)status);

    status = ZwQueryKey(key, KEY_FULL_INFORMATION_, buffer, sizeof(buffer), &resultLength);
    Check(NT_SUCCESS(status) && g_registryTest.Count[RegNtPreQueryKey_] == 1 &&
          g_registryTest.LastQueryKeyClass == KEY_FULL_INFORMATION_, "cm-query-key-notified", (ULONG)status);

    status = ZwEnumerateKey(key, 0, KEY_BASIC_INFORMATION_, buffer, sizeof(buffer), &resultLength);
    Check(status == STATUS_NO_MORE_ENTRIES_ && g_registryTest.Count[RegNtPreEnumerateKey_] == 1,
          "cm-enumerate-key-notified", (ULONG)status);

    RtlInitUnicodeString(&valueName, L"Value1");
    status = ZwDeleteValueKey(key, &valueName);
    Check(NT_SUCCESS(status) && g_registryTest.Count[RegNtPreDeleteValueKey_] == 1 &&
          SameText(g_registryTest.LastDeleteName, L"Value1"), "cm-delete-value-notified", (ULONG)status);

    /* A second open: its own key object, which goes with its handle. */
    status = ZwOpenKey(&second, KEY_READ_, &attributes);
    secondBody = g_registryTest.LastPostObjectValue;
    Check(NT_SUCCESS(status) && g_registryTest.Count[RegNtPreOpenKey_] == 1 &&
          g_registryTest.Count[RegNtPostOpenKey_] == 1 && secondBody != NULL && secondBody != keyBody,
          "cm-open-key-notified", (ULONG)status);
    if (NT_SUCCESS(status)) {
        before = g_registryTest.Count[RegNtKeyHandleClose_];
        ZwClose(second);
        Check(g_registryTest.Count[RegNtKeyHandleClose_] == before + 1 && g_registryTest.LastClosedObject == secondBody,
              "cm-key-close-notified", (ULONG)g_registryTest.Count[RegNtKeyHandleClose_]);
    }

    status = ZwDeleteKey(key);
    Check(NT_SUCCESS(status) && g_registryTest.Count[RegNtPreDeleteKey_] == 1, "cm-delete-key-notified",
          (ULONG)status);
    g_registryTest.RecursionKey = NULL;
    ZwClose(key);
    Check(g_registryTest.LastClosedObject == keyBody, "cm-deleted-key-close-notified",
          (ULONG)g_registryTest.Count[RegNtKeyHandleClose_]);

unregister:
    status = CmUnRegisterCallback(cookie);
    Check(NT_SUCCESS(status), "cm-unregister-callback", (ULONG)status);
    status = CmUnRegisterCallback(cookie);
    Check(status == STATUS_INVALID_PARAMETER_VALUE, "cm-unregister-twice", (ULONG)status);

    /* Nothing is notified any more. */
    before = g_registryTest.Count[RegNtPreCreateKey_];
    status = ZwCreateKey(&key, KEY_ALL_ACCESS_, &attributes, 0, NULL, REG_OPTION_VOLATILE_, &disposition);
    if (NT_SUCCESS(status)) {
        ZwDeleteKey(key);
        ZwClose(key);
    }
    Check(NT_SUCCESS(status) && g_registryTest.Count[RegNtPreCreateKey_] == before, "cm-silent-after-unregister",
          (ULONG)status);
}

/* IOCTL_XPKTEST_REGISTRY_BEGIN: the routine registered for the user-mode
   part (the program's key, HKLM\SOFTWARE\ExWrapperXpkUser). */
static NTSTATUS BeginUserRegistryTest(void)
{
    NTSTATUS status;
    if (g_userRegistryRegistered) return STATUS_SUCCESS;
    ResetRegistryTest(kUserTestKeyName);
    status = CmRegisterCallback(RegistryTestCallback, &g_registryTest, &g_userRegistryCookie);
    g_userRegistryRegistered = NT_SUCCESS(status);
    return status;
}

/* IOCTL_XPKTEST_REGISTRY_END: unregistered, and what the routine saw
   reported. The program created the key, set "Value1" and "Blocked" (the
   second refused), queried and enumerated, deleted the value, the key and
   closed it. */
static void EndUserRegistryTest(void)
{
    NTSTATUS status;
    if (!g_userRegistryRegistered) {
        Check(FALSE, "cmuser-registered", 0);
        return;
    }
    status = CmUnRegisterCallback(g_userRegistryCookie);
    g_userRegistryRegistered = FALSE;
    Check(NT_SUCCESS(status), "cmuser-unregister", (ULONG)status);
    Check(g_registryTest.Count[RegNtPreCreateKey_] >= 1 && g_registryTest.Count[RegNtPostCreateKey_] >= 1,
          "cmuser-create-notified", (ULONG)g_registryTest.Count[RegNtPostCreateKey_]);
    Check(g_registryTest.Count[RegNtPreSetValueKey_] >= 2, "cmuser-set-value-notified",
          (ULONG)g_registryTest.Count[RegNtPreSetValueKey_]);
    Check(g_registryTest.Count[RegNtPreQueryValueKey_] >= 1, "cmuser-query-value-notified",
          (ULONG)g_registryTest.Count[RegNtPreQueryValueKey_]);
    Check(g_registryTest.Count[RegNtPreEnumerateValueKey_] >= 1, "cmuser-enumerate-value-notified",
          (ULONG)g_registryTest.Count[RegNtPreEnumerateValueKey_]);
    Check(g_registryTest.Count[RegNtPreQueryKey_] >= 1, "cmuser-query-key-notified",
          (ULONG)g_registryTest.Count[RegNtPreQueryKey_]);
    Check(g_registryTest.Count[RegNtPreDeleteValueKey_] >= 1 && SameText(g_registryTest.LastDeleteName, L"Value1"),
          "cmuser-delete-value-notified", (ULONG)g_registryTest.Count[RegNtPreDeleteValueKey_]);
    Check(g_registryTest.Count[RegNtPreDeleteKey_] >= 1, "cmuser-delete-key-notified",
          (ULONG)g_registryTest.Count[RegNtPreDeleteKey_]);
    Check(g_registryTest.Count[RegNtKeyHandleClose_] >= 1, "cmuser-key-close-notified",
          (ULONG)g_registryTest.Count[RegNtKeyHandleClose_]);
}

static NTSTATUS __stdcall DispatchDeviceControl(PVOID deviceObject, PVOID irp)
{
    UCHAR *stack = *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    BOOLEAN reported = FALSE;                       /* a report goes back in the output buffer */
    (void)deviceObject;
    BeginReport(NULL, 0);
    if (*(ULONG *)(stack + STACK_IO_CONTROL_CODE) == IOCTL_XPKTEST_RUN &&
        *(ULONG *)(stack + STACK_OUTPUT_BUFFER_LENGTH) >= 4096) {
        BeginReport(*(char **)((UCHAR *)irp + IRP_SYSTEM_BUFFER), *(ULONG *)(stack + STACK_OUTPUT_BUFFER_LENGTH));
        /* What the program told of itself, in the input (the same buffer). */
        g_callerKnown = *(ULONG *)(stack + STACK_INPUT_BUFFER_LENGTH) >= sizeof(XPKTEST_CALLER);
        if (g_callerKnown) memcpy(&g_caller, g_report, sizeof(g_caller));
        g_report[0] = 0;
        TestPushLocks();
        TestQueuedSpinLocks();
        TestFlushQueuedDpcs();
        TestAlignment();
        TestQuota();
        TestCompareExchange64();
        TestSList();
        TestDivideWithRemainder();
        TestCurrent();
        TestIpText();
        TestWmi();
        TestMemoryConditionEvents();
        TestAvlTables();
        TestRundown();
        TestRtl();
        TestDebugPrint();
        TestProcessAccessors();
        TestHandlesAndServices();
        TestMdls();
        TestCancelSafeQueues();
        TestKernelStreaming();
        TestPrefetch();
        TestKernelQueries();
        TestExportTables();
        TestRegistryCallbacks();
        status = STATUS_SUCCESS;
        reported = TRUE;
    } else if (*(ULONG *)(stack + STACK_IO_CONTROL_CODE) == IOCTL_XPKTEST_REGISTRY_BEGIN) {
        status = BeginUserRegistryTest();
    } else if (*(ULONG *)(stack + STACK_IO_CONTROL_CODE) == IOCTL_XPKTEST_REGISTRY_END &&
               *(ULONG *)(stack + STACK_OUTPUT_BUFFER_LENGTH) >= 4096) {
        BeginReport(*(char **)((UCHAR *)irp + IRP_SYSTEM_BUFFER), *(ULONG *)(stack + STACK_OUTPUT_BUFFER_LENGTH));
        g_report[0] = 0;
        EndUserRegistryTest();
        status = STATUS_SUCCESS;
        reported = TRUE;
    }
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = status;
    *(ULONG *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = (NT_SUCCESS(status) && reported) ? g_reportLength + 1 : 0;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static void __stdcall DriverUnload(PVOID driverObject)
{
    UNICODE_STRING link;
    (void)driverObject;
    if (g_userRegistryRegistered) {                 /* a program that stopped between BEGIN and END */
        CmUnRegisterCallback(g_userRegistryCookie);
        g_userRegistryRegistered = FALSE;
    }
    IoWMIRegistrationControl(g_device, WMIREG_ACTION_DEREGISTER);
    RtlInitUnicodeString(&link, g_linkName);
    IoDeleteSymbolicLink(&link);
    IoDeleteDevice(g_device);
}

NTSTATUS __stdcall DriverEntry(PVOID driverObject, UNICODE_STRING *registryPath)
{
    DRIVER_DISPATCH *majorFunctions = (DRIVER_DISPATCH *)((UCHAR *)driverObject + DRIVER_OBJECT_MAJOR_FUNCTION);
    UNICODE_STRING name, link;
    NTSTATUS status;
    ULONG copy = registryPath->Length < sizeof(g_registryPathBuffer) - sizeof(WCHAR)
               ? registryPath->Length : sizeof(g_registryPathBuffer) - sizeof(WCHAR);

    memcpy(g_registryPathBuffer, registryPath->Buffer, copy);
    g_registryPath.Buffer = g_registryPathBuffer;
    g_registryPath.Length = (USHORT)copy;
    g_registryPath.MaximumLength = sizeof(g_registryPathBuffer);
    KeInitializeEvent(&g_registered, NotificationEvent, FALSE);
    KeInitializeEvent(&g_eventsEnabled, NotificationEvent, FALSE);
    KeInitializeEvent(&g_eventsDisabled, NotificationEvent, FALSE);
    KeInitializeEvent(&g_eventDelivered, NotificationEvent, FALSE);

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
    majorFunctions[IRP_MJ_SYSTEM_CONTROL_] = DispatchSystemControl;
    *(PVOID *)((UCHAR *)driverObject + DRIVER_OBJECT_DRIVER_UNLOAD) = (PVOID)DriverUnload;
    IoWMIRegistrationControl(g_device, WMIREG_ACTION_REGISTER);
    return STATUS_SUCCESS;
}
