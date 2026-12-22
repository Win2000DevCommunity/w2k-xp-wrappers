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
===========================================================================*/
#include "exntos.h"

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
/* Windows 2000 and XP alike. */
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
__declspec(dllimport) void      __stdcall  KeQuerySystemTime(LONGLONG *currentTime);
__declspec(dllimport) void      __stdcall  KeStallExecutionProcessor(ULONG microseconds);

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
#define FILE_DEVICE_UNKNOWN_            0x00000022UL

/* The test's WMI blocks. */
typedef struct _TEST_GUID { ULONG Data1; USHORT Data2, Data3; UCHAR Data4[8]; } TEST_GUID;
static const TEST_GUID g_dataGuid    = { 0x5A8C3D2E, 0x7B41, 0x4F6A, { 0x9E, 0x23, 0xC1, 0xD4, 0xB5, 0xA6, 0xE7, 0xF8 } };
static const TEST_GUID g_eventGuid   = { 0x5A8C3D2F, 0x7B41, 0x4F6A, { 0x9E, 0x23, 0xC1, 0xD4, 0xB5, 0xA6, 0xE7, 0xF8 } };
static const TEST_GUID g_nobodysGuid = { 0x5A8C3D30, 0x7B41, 0x4F6A, { 0x9E, 0x23, 0xC1, 0xD4, 0xB5, 0xA6, 0xE7, 0xF8 } };
#define TEST_DATA_VALUE                 0x12345678UL
#define TEST_EVENT_VALUE                0x5850544BUL    /* "KTPX" */

/*---------------------------------------------------------------------------
  The report: text lines in the IOCTL's output buffer.
---------------------------------------------------------------------------*/
static char  *g_report;
static ULONG  g_reportLength, g_reportCapacity;

static void Text(const char *text)
{
    while (*text != 0 && g_reportLength + 1 < g_reportCapacity) g_report[g_reportLength++] = *text++;
    if (g_reportCapacity != 0) g_report[g_reportLength] = 0;
}

static void Hex(ULONG value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int index;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (index = 9; index >= 2; index--) { text[index] = digits[value & 15]; value >>= 4; }
    Text(text);
}

static void Line(const char *verdict, const char *check, ULONG value)
{
    Text(verdict); Text(" "); Text(check); Text(" "); Hex(value); Text("\n");
}

static void Check(BOOLEAN passed, const char *check, ULONG value) { Line(passed ? "PASS" : "FAIL", check, value); }
static void Info(const char *check, ULONG value) { Line("INFO", check, value); }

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

static NTSTATUS __stdcall DispatchDeviceControl(PVOID deviceObject, PVOID irp)
{
    UCHAR *stack = *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    (void)deviceObject;
    g_reportLength = 0;
    if (*(ULONG *)(stack + STACK_IO_CONTROL_CODE) == IOCTL_XPKTEST_RUN &&
        *(ULONG *)(stack + STACK_OUTPUT_BUFFER_LENGTH) >= 4096) {
        g_report = *(char **)((UCHAR *)irp + IRP_SYSTEM_BUFFER);
        g_reportCapacity = *(ULONG *)(stack + STACK_OUTPUT_BUFFER_LENGTH);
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
