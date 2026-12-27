/*============================================================================
 * exntos_idesearch.c -- Windows XP's quick search for the drives of an IDE
 *                       channel: Windows 2000 no longer waits five seconds
 *                       per channel for a second drive that is not there.
 *
 * WHY
 * ---
 * An IDE channel takes two drives, a master and a slave. Every time Windows
 * starts -- and after a sleep state, and when somebody looks for new hardware
 * -- the port driver atapi.sys asks both for their IDENTIFY data. A drive
 * that is not there does not answer, and nothing on the bus says so: the
 * driver can only wait. Most channels have one drive, so nearly every
 * machine pays for this wait, once per channel, before the first program
 * starts. Measured on a machine with a disk on one channel and a CD-ROM drive
 * on the other: Windows 2000 stands still for 9.6 of its first 10 seconds.
 *
 * WHERE THE FIVE SECONDS GO (atapi.sys 5.0.2195.6699, compared with Windows
 * XP SP3's 5.1.2600.5512 and its public symbols)
 * ---------------------------------------------------------------------------
 * The port driver counts time in the once-a-second routine it gives
 * IoInitializeTimer (IdePortTickHandler): a request's time limit is a number
 * of these seconds. A search (IdePortScanBus) with no slave takes five:
 *
 *   1. "Is the channel empty?" (IdePortChannelEmptyQuick), the search's
 *      first command, looks at the status of a drive and comes back later
 *      when the drive is busy. Windows 2000's comes back later for every
 *      drive, busy or not: one second. Windows XP's goes on at once when the
 *      drive is ready.
 *   2. The slave's IDENTIFY (AtapiDetectDevice) has three seconds on both
 *      systems. When they pass without an answer, Windows XP writes
 *      SlaveDeviceDetectionTimeout = 1 into the channel's registry key, and
 *      from then on waits one second. An administrator may set the value,
 *      and MasterDeviceDetectionTimeout, too. Windows 2000 knows neither.
 *   3. After a time limit the driver holds the channel back for one more
 *      second, which is right after a reset. An IDENTIFY that finds no drive
 *      resets nothing, on both systems (TestForEnumProbing), so Windows XP
 *      does not hold the channel then; Windows 2000 does.
 *
 * WHAT THIS FILE DOES
 * -------------------
 * It leaves atapi.sys as it is, on the disk and in memory, but for the
 * addresses of seven system routines in the driver's import address table,
 * which lead here (ExnBindIdeChannelDriver). They act only on the thread that
 * runs a search:
 *
 *   IoInitializeTimer   tells a channel's once-a-second routine;
 *   IoQueueWorkItem     tells when a search begins: the driver runs it, and
 *                       nothing else, on a worker thread of the system, with
 *                       the channel's device object;
 *   IofCallDriver       shows each command of the search -- the driver sends
 *                       it to the drive's device object as a request -- and
 *                       its end;
 *   KeWaitForSingleObject  is where the search waits for the command. Where
 *                       Windows XP would not wait any longer, the driver's
 *                       own once-a-second routine is called: a second passes
 *                       for the driver, and it does what it always does then;
 *   KeStallExecutionProcessor  is what the driver calls between two looks at
 *                       a busy drive: a channel with such a drive keeps all
 *                       of Windows 2000's patience;
 *   RtlQueryRegistryValues, RtlWriteRegistryValue
 *                       show the channel's registry key, where Windows XP's
 *                       two values are read and kept.
 *
 * Nothing here knows how atapi.sys keeps its data: every step goes by the
 * documented structures (IRP, SCSI_REQUEST_BLOCK, DEVICE_OBJECT) and by the
 * routines' contracts, so any build of Windows 2000's driver is served. What
 * is not recognized is left to the driver, at Windows 2000's pace.
 *
 * WHERE IT IS MORE CAREFUL THAN WINDOWS XP
 * ----------------------------------------
 *   - The driver's "one second" ends with the next tick of its clock, so that
 *     Windows XP's short limit is anything between nothing and a second. Here
 *     a drive always has the whole second (WaitForProbe).
 *   - Windows XP keeps the short limit for good. Here it holds only as long
 *     as nothing is there: a slave that answers, or one that is still busy
 *     when its time is up, has the three seconds again the next time.
 *
 * SAFE MODE
 * ---------
 * Windows XP gives every drive its full time in Safe Mode, whatever the
 * registry says (InitSafeBootMode 1; not with networking). Here nothing at
 * all is replaced then: Safe Mode starts with Windows 2000's own search.
 *============================================================================*/
#include "exntos.h"

#define DRIVES_PER_CHANNEL              2       /* the master, 0, and the slave, 1             */
#define SLAVE_DRIVE                     1
#define NOT_A_DRIVE                     (-1)
#define LEARNED_SECONDS                 1       /* Windows XP's limit for a slave that was not there */
#define MOST_SECONDS                    60      /* no registry value may keep Windows from starting */
#define SAFE_BOOT_MINIMAL               1       /* InitSafeBootMode: Safe Mode, no networking  */
#define SYSTEM_TIME_UNITS_PER_SECOND    10000000LL

/* DEVICE_OBJECT, IRP and IO_STACK_LOCATION (x86, Windows 2000 and XP). */
#define DEVICE_OBJECT_DRIVER_OBJECT     0x08
#define DEVICE_OBJECT_CURRENT_IRP       0x14    /* the request the driver is working on        */
#define IO_STACK_LOCATION_BYTES         0x24
#define STACK_MAJOR_FUNCTION            0x00
#define STACK_SCSI_REQUEST_BLOCK        0x04    /* Parameters.Scsi.Srb                         */
#define STACK_COMPLETION_ROUTINE        0x1C
#define STACK_COMPLETION_CONTEXT        0x20
#define IRP_MJ_SCSI                     0x0F    /* IRP_MJ_INTERNAL_DEVICE_CONTROL              */

/* SCSI_REQUEST_BLOCK (srb.h). */
#define REQUEST_FUNCTION                0x02    /* UCHAR                                       */
#define REQUEST_TARGET_ID               0x06    /* UCHAR: the drive                            */
#define REQUEST_DATA_TRANSFER_LENGTH    0x10
#define REQUEST_TIME_OUT_VALUE          0x14    /* the time limit in seconds                   */
#define REQUEST_DATA_BUFFER             0x18
/* Two functions of the port driver's own, a command for a drive's registers:
   the first also for a drive that sleeps, the second in the queue's order. */
#define FUNCTION_ATA_POWER_COMMAND      0xC7
#define FUNCTION_ATA_COMMAND            0xC8

/* What the data buffer of such a request begins with: the registers to write
   to the drive and, once the command is over, those read from it. */
typedef struct _DRIVE_REGISTERS {
    UCHAR Features;                     /* read: the error register                            */
    UCHAR SectorCount;
    UCHAR SectorNumber;
    UCHAR CylinderLow;
    UCHAR CylinderHigh;
    UCHAR DriveAndHead;
    UCHAR CommandOrStatus;              /* written: the command; read: the status              */
    UCHAR Flags;                        /* for the port driver: what kind of command it is     */
} DRIVE_REGISTERS;
#define COMMAND_TESTS_EMPTY_CHANNEL     0x04    /* no command: "is the channel empty?"         */
#define COMMAND_PROBES_DRIVE            0x10    /* the drive may not be there                  */
#define COMMAND_READS_REGISTERS         0x20    /* no command: the registers as they are       */
#define ATA_IDENTIFY_DEVICE             0xEC
#define ATA_IDENTIFY_PACKET_DEVICE      0xA1    /* for a CD-ROM drive and its like             */
#define ATA_STATUS_BUSY                 0x80

#define STATUS_TIMEOUT                  ((NTSTATUS)0x00000102L)     /* a wait's                */
#define STATUS_IO_TIMEOUT               ((NTSTATUS)0xC00000B5L)     /* a request's             */

typedef void     (__stdcall *IO_TIMER_ROUTINE)(PVOID deviceObject, PVOID context);
typedef void     (__stdcall *IO_WORKITEM_ROUTINE)(PVOID deviceObject, PVOID context);
typedef NTSTATUS (__stdcall *IO_COMPLETION_ROUTINE)(PVOID deviceObject, PVOID irp, PVOID context);

/* Windows 2000's kernel and HAL exports this file uses beyond exntos.h's. */
__declspec(dllimport) extern ULONG InitSafeBootMode;
__declspec(dllimport) NTSTATUS __fastcall IofCallDriver(PVOID deviceObject, PVOID irp);
__declspec(dllimport) NTSTATUS __stdcall IoInitializeTimer(PVOID deviceObject, IO_TIMER_ROUTINE routine, PVOID context);
__declspec(dllimport) void     __stdcall IoQueueWorkItem(PVOID workItem, IO_WORKITEM_ROUTINE routine, int queueType,
                                                         PVOID context);
__declspec(dllimport) void     __stdcall KeStallExecutionProcessor(ULONG microseconds);
__declspec(dllimport) NTSTATUS __stdcall RtlDeleteRegistryValue(ULONG relativeTo, const WCHAR *path,
                                                                const WCHAR *valueName);

/* A channel's registry values, by drive: Windows 2000's own, which the driver
   reads before it looks for the drive and writes afterwards, and Windows
   XP's, the drive's time limit in seconds. */
static const WCHAR *const g_deviceTypeValues[DRIVES_PER_CHANNEL] = { L"MasterDeviceType", L"SlaveDeviceType" };
static const WCHAR *const g_timeLimitValues[DRIVES_PER_CHANNEL] =
    { L"MasterDeviceDetectionTimeout", L"SlaveDeviceDetectionTimeout" };

/*----------------------------------------------------------------------------
 * The channels' once-a-second routines.
 *--------------------------------------------------------------------------*/
typedef struct _CHANNEL_CLOCK {
    PVOID            ChannelDevice;     /* the channel's device object; NULL: a free entry */
    IO_TIMER_ROUTINE SecondRoutine;
    PVOID            Context;
} CHANNEL_CLOCK;

/* Two to eight channels are usual. When there are more than the table holds,
   the oldest entry goes, and its channel is searched at Windows 2000's
   pace. */
#define KNOWN_CHANNELS                  32
static CHANNEL_CLOCK g_channelClocks[KNOWN_CHANNELS];
static ULONG         g_nextChannelClock;
static KSPIN_LOCK    g_channelClocksLock;

/* IoInitializeTimer for the driver, which sets up a channel. A device object
   at an address that was in use before takes the former one's entry. */
static NTSTATUS __stdcall InitializeChannelTimer(PVOID deviceObject, IO_TIMER_ROUTINE routine, PVOID context)
{
    NTSTATUS status = IoInitializeTimer(deviceObject, routine, context);
    CHANNEL_CLOCK *clock = NULL;
    ULONG index;
    KIRQL oldIrql;

    if (!NT_SUCCESS(status)) return status;
    oldIrql = KfAcquireSpinLock(&g_channelClocksLock);
    for (index = 0; index < KNOWN_CHANNELS && clock == NULL; index++)
        if (g_channelClocks[index].ChannelDevice == deviceObject) clock = &g_channelClocks[index];
    if (clock == NULL) {
        clock = &g_channelClocks[g_nextChannelClock];
        g_nextChannelClock = (g_nextChannelClock + 1) % KNOWN_CHANNELS;
    }
    clock->ChannelDevice = deviceObject;
    clock->SecondRoutine = routine;
    clock->Context = context;
    KfReleaseSpinLock(&g_channelClocksLock, oldIrql);
    return status;
}

/* A copy of the channel's entry; FALSE when the channel was set up before
   this driver was started, which happens once: when Setup installs it. */
static BOOLEAN FindChannelClock(PVOID channelDevice, CHANNEL_CLOCK *clock)
{
    BOOLEAN found = FALSE;
    ULONG index;
    KIRQL oldIrql = KfAcquireSpinLock(&g_channelClocksLock);
    for (index = 0; index < KNOWN_CHANNELS && !found; index++) {
        if (g_channelClocks[index].ChannelDevice != channelDevice) continue;
        *clock = g_channelClocks[index];
        found = TRUE;
    }
    KfReleaseSpinLock(&g_channelClocksLock, oldIrql);
    return found;
}

/*----------------------------------------------------------------------------
 * The searches in progress. A search belongs to the thread that runs it: only
 * this thread, and the end of the one command it waits for, use its record.
 *--------------------------------------------------------------------------*/
typedef enum _SEARCH_COMMAND {
    COMMAND_OF_NO_INTEREST = 0,         /* Windows XP waits for it as Windows 2000 does */
    COMMAND_EMPTY_CHANNEL_TEST,
    COMMAND_PROBE                       /* IDENTIFY for a drive that may not be there   */
} SEARCH_COMMAND;

typedef enum _TIME_LIMIT_CHANGE {       /* what the search says about the slave's limit */
    LIMIT_STAYS = 0,
    LIMIT_LEARNED,                      /* there is no slave: short from now on         */
    LIMIT_TAKEN_BACK                    /* there is one after all                       */
} TIME_LIMIT_CHANGE;

typedef struct _CHANNEL_SEARCH {
    volatile LONG          InUse;
    PVOID volatile         Thread;              /* set as long as the search runs          */
    IO_WORKITEM_ROUTINE    DriverRoutine;       /* the driver's search ...                 */
    PVOID                  DriverContext;       /* ... and what it is to be called with    */
    CHANNEL_CLOCK          Clock;
    ULONG                  RegistrySeconds[DRIVES_PER_CHANNEL]; /* Windows XP's values; 0: none */
    TIME_LIMIT_CHANGE      SlaveLimitChange;

    /* The command the search has sent and waits for next. */
    SEARCH_COMMAND         Command;
    PVOID                  CommandIrp;          /* only compared: it may be gone            */
    ULONG                  Drive;
    ULONG                  DriverSeconds;       /* its time limit, in the driver's seconds  */
    const DRIVE_REGISTERS *Registers;           /* the driver's; there until the wait is over */
    BOOLEAN volatile       IsStarting;          /* IofCallDriver has not returned yet       */
    volatile LONG          StallsAtStart;       /* the driver waited for a busy drive then  */
    IO_COMPLETION_ROUTINE  DriverCompletion;
    PVOID                  DriverCompletionContext;
    NTSTATUS volatile      CommandStatus;
    volatile LONG          CommandIsOver;
} CHANNEL_SEARCH;

/* Windows searches its channels one after the other; somebody looking for new
   hardware may start a second search meanwhile. A search for which no record
   is free runs at Windows 2000's pace. */
#define SIMULTANEOUS_SEARCHES           8
static CHANNEL_SEARCH g_searches[SIMULTANEOUS_SEARCHES];
static volatile LONG  g_searchesRunning;

static CHANNEL_SEARCH *TakeSearchRecord(void)
{
    ULONG index;
    for (index = 0; index < SIMULTANEOUS_SEARCHES; index++)
        if (InterlockedExchange(&g_searches[index].InUse, TRUE) == FALSE) return &g_searches[index];
    return NULL;
}

/* The search that the current thread runs, or NULL. At any IRQL, without a
   lock: a record names this thread only if this thread has written it. */
static CHANNEL_SEARCH *SearchOfThisThread(void)
{
    PVOID thread;
    ULONG index;
    if (g_searchesRunning == 0) return NULL;
    thread = KeGetCurrentThread();
    for (index = 0; index < SIMULTANEOUS_SEARCHES; index++)
        if (g_searches[index].Thread == thread) return &g_searches[index];
    return NULL;
}

/* The worker thread's routine, in place of the driver's, which it calls. */
static void __stdcall RunSearch(PVOID channelDevice, PVOID context)
{
    CHANNEL_SEARCH *search = (CHANNEL_SEARCH *)context;
    ULONG drive;

    if (FindChannelClock(channelDevice, &search->Clock)) {
        for (drive = 0; drive < DRIVES_PER_CHANNEL; drive++) search->RegistrySeconds[drive] = 0;
        search->SlaveLimitChange = LIMIT_STAYS;
        search->Command = COMMAND_OF_NO_INTEREST;
        search->IsStarting = FALSE;
        InterlockedIncrement(&g_searchesRunning);
        search->Thread = KeGetCurrentThread();
        search->DriverRoutine(channelDevice, search->DriverContext);
        /* The search has delivered its result, so the channel's device may be
           gone by now: from here on only the record is touched. */
        search->Thread = NULL;
        InterlockedDecrement(&g_searchesRunning);
    } else {
        search->DriverRoutine(channelDevice, search->DriverContext);
    }
    InterlockedExchange(&search->InUse, FALSE);
}

/* IoQueueWorkItem for the driver. */
static void __stdcall QueueSearch(PVOID workItem, IO_WORKITEM_ROUTINE routine, int queueType, PVOID context)
{
    CHANNEL_SEARCH *search = TakeSearchRecord();
    if (search == NULL) {
        IoQueueWorkItem(workItem, routine, queueType, context);
        return;
    }
    search->DriverRoutine = routine;
    search->DriverContext = context;
    IoQueueWorkItem(workItem, RunSearch, queueType, search);
}

/*----------------------------------------------------------------------------
 * The commands of a search.
 *--------------------------------------------------------------------------*/
static PVOID DriverOfDevice(PVOID deviceObject)
{
    return *(PVOID const *)((const UCHAR *)deviceObject + DEVICE_OBJECT_DRIVER_OBJECT);
}

static BOOLEAN IsSystemAddress(const void *address)
{
    return (ULONG_PTR)address >= (ULONG_PTR)MmUserProbeAddress;
}

/* The command is over: what the search will ask is noted before the driver's
   own completion routine wakes it. In any thread, up to DISPATCH_LEVEL. */
static NTSTATUS __stdcall CommandCompleted(PVOID deviceObject, PVOID irp, PVOID context)
{
    CHANNEL_SEARCH *search = (CHANNEL_SEARCH *)context;
    IO_COMPLETION_ROUTINE driverCompletion = search->DriverCompletion;
    PVOID driverContext = search->DriverCompletionContext;
    search->CommandStatus = *(const NTSTATUS *)((const UCHAR *)irp + IRP_IO_STATUS_STATUS);
    InterlockedExchange(&search->CommandIsOver, TRUE);
    return driverCompletion(deviceObject, irp, driverContext);
}

/* What the driver is about to send. Of interest are two of its commands for
   one of its own drives; the search also passes requests on to the bus below
   the channel. */
static void NoteCommand(CHANNEL_SEARCH *search, PVOID deviceObject, PVOID irp)
{
    UCHAR *stack = *(UCHAR *const *)((const UCHAR *)irp + IRP_CURRENT_STACK_LOCATION) - IO_STACK_LOCATION_BYTES;
    UCHAR *request = *(UCHAR *const *)(stack + STACK_SCSI_REQUEST_BLOCK);
    IO_COMPLETION_ROUTINE *completionRoutine = (IO_COMPLETION_ROUTINE *)(stack + STACK_COMPLETION_ROUTINE);
    PVOID *completionContext = (PVOID *)(stack + STACK_COMPLETION_CONTEXT);
    const DRIVE_REGISTERS *registers;
    ULONG *timeLimit;

    search->Command = COMMAND_OF_NO_INTEREST;
    if (stack[STACK_MAJOR_FUNCTION] != IRP_MJ_SCSI ||
        DriverOfDevice(deviceObject) != DriverOfDevice(search->Clock.ChannelDevice) || !IsSystemAddress(request) ||
        (request[REQUEST_FUNCTION] != FUNCTION_ATA_COMMAND && request[REQUEST_FUNCTION] != FUNCTION_ATA_POWER_COMMAND) ||
        *(const ULONG *)(request + REQUEST_DATA_TRANSFER_LENGTH) < sizeof(DRIVE_REGISTERS) || *completionRoutine == NULL)
        return;
    registers = *(const DRIVE_REGISTERS *const *)(request + REQUEST_DATA_BUFFER);
    if (!IsSystemAddress(registers)) return;

    if (registers->Flags & COMMAND_TESTS_EMPTY_CHANNEL) {
        search->Command = COMMAND_EMPTY_CHANNEL_TEST;
    } else if ((registers->Flags & (COMMAND_PROBES_DRIVE | COMMAND_READS_REGISTERS)) == COMMAND_PROBES_DRIVE &&
               (registers->CommandOrStatus == ATA_IDENTIFY_DEVICE ||
                registers->CommandOrStatus == ATA_IDENTIFY_PACKET_DEVICE) &&
               request[REQUEST_TARGET_ID] < DRIVES_PER_CHANNEL) {
        search->Command = COMMAND_PROBE;
        search->Drive = request[REQUEST_TARGET_ID];
        /* A longer limit than the driver's own is the request's to give; a
           shorter one is WaitForProbe's. */
        timeLimit = (ULONG *)(request + REQUEST_TIME_OUT_VALUE);
        if (search->RegistrySeconds[search->Drive] > *timeLimit) *timeLimit = search->RegistrySeconds[search->Drive];
        search->DriverSeconds = *timeLimit;
        search->Registers = registers;
    } else {
        return;
    }
    search->CommandIrp = irp;
    search->StallsAtStart = 0;
    search->CommandIsOver = FALSE;
    search->DriverCompletion = *completionRoutine;
    search->DriverCompletionContext = *completionContext;
    *completionRoutine = CommandCompleted;
    *completionContext = search;
}

/* IofCallDriver for the driver. The request may be gone when it returns. The
   search runs at PASSIVE_LEVEL: what the driver sends at a higher one comes
   from a DPC that has interrupted the thread. */
static NTSTATUS __fastcall CallDriverInSearch(PVOID deviceObject, PVOID irp)
{
    CHANNEL_SEARCH *search = SearchOfThisThread();
    NTSTATUS status;
    if (search == NULL || KeGetCurrentIrql() != PASSIVE_IRQL) return IofCallDriver(deviceObject, irp);
    NoteCommand(search, deviceObject, irp);
    search->IsStarting = TRUE;
    status = IofCallDriver(deviceObject, irp);
    search->IsStarting = FALSE;
    return status;
}

/* KeStallExecutionProcessor for the driver, at any IRQL. */
static void __stdcall StallInSearch(ULONG microseconds)
{
    CHANNEL_SEARCH *search = SearchOfThisThread();
    if (search != NULL && search->IsStarting) search->StallsAtStart++;
    KeStallExecutionProcessor(microseconds);
}

/*----------------------------------------------------------------------------
 * The waits.
 *--------------------------------------------------------------------------*/
/* Whether the driver is working on the search's command now, not on another
   drive's request with this one behind it. */
static BOOLEAN DriverWorksOnCommand(const CHANNEL_SEARCH *search)
{
    return *(PVOID const volatile *)((const UCHAR *)search->Clock.ChannelDevice + DEVICE_OBJECT_CURRENT_IRP) ==
           search->CommandIrp;
}

/* A second passes for the driver: its routine is called as the I/O manager
   calls it, at DISPATCH_LEVEL. It takes the channel's own lock, so the I/O
   manager's call may come at the same time on another processor. What it
   leaves to its DPC -- the end of a command -- has run when this returns. */
static void LetSecondPass(const CHANNEL_SEARCH *search)
{
    KIRQL oldIrql = KfRaiseIrql(DISPATCH_LEVEL);
    search->Clock.SecondRoutine(search->Clock.ChannelDevice, search->Clock.Context);
    KfLowerIrql(oldIrql);
}

static NTSTATUS WaitForEnd(PVOID object, int waitReason, LONGLONG *timeout)
{
    return KeWaitForSingleObject(object, waitReason, KERNEL_MODE, FALSE, timeout);
}

/* "Is the channel empty?" is not answered yet. When no drive was busy (the
   driver would have looked again and again, with a pause each time), the
   answer only waits for the driver's next second. */
static NTSTATUS WaitForEmptyChannelTest(const CHANNEL_SEARCH *search, PVOID object, int waitReason)
{
    if (!search->CommandIsOver && search->StallsAtStart == 0 && DriverWorksOnCommand(search)) LetSecondPass(search);
    return WaitForEnd(object, waitReason, NULL);
}

/* What the end of a probe says about the slave's time limit. */
static TIME_LIMIT_CHANGE SlaveLimitAfterProbe(const CHANNEL_SEARCH *search)
{
    BOOLEAN isLearned = search->RegistrySeconds[SLAVE_DRIVE] == LEARNED_SECONDS;
    if (NT_SUCCESS(search->CommandStatus)) return isLearned ? LIMIT_TAKEN_BACK : LIMIT_STAYS;
    if (search->CommandStatus != STATUS_IO_TIMEOUT) return search->SlaveLimitChange;    /* the wrong kind of IDENTIFY */
    /* A drive that is there but slow is busy with the command. */
    if (search->Registers->CommandOrStatus & ATA_STATUS_BUSY) return isLearned ? LIMIT_TAKEN_BACK : LIMIT_STAYS;
    return search->RegistrySeconds[SLAVE_DRIVE] == 0 ? LIMIT_LEARNED : LIMIT_STAYS;
}

/* The IDENTIFY for a drive that may not be there, with the time limit of
   Windows XP's registry value when that is shorter than the driver's. */
static NTSTATUS WaitForProbe(CHANNEL_SEARCH *search, PVOID object, int waitReason)
{
    ULONG allowedSeconds = search->RegistrySeconds[search->Drive], second;
    NTSTATUS status = STATUS_TIMEOUT;

    if (allowedSeconds != 0 && allowedSeconds < search->DriverSeconds) {
        LONGLONG allowedTime = -(LONGLONG)allowedSeconds * SYSTEM_TIME_UNITS_PER_SECOND;    /* from now */
        BOOLEAN driveHadItsTime;
        /* The drive's time begins when the driver gives it the command, which
           may come after another drive's requests. */
        do {
            driveHadItsTime = DriverWorksOnCommand(search);
            status = WaitForEnd(object, waitReason, &allowedTime);
        } while (status == STATUS_TIMEOUT && !driveHadItsTime);
        /* No answer: the rest of the driver's own limit passes at once, and
           the driver ends the command. */
        for (second = 0; status == STATUS_TIMEOUT && second < search->DriverSeconds; second++) {
            if (search->CommandIsOver || !DriverWorksOnCommand(search)) break;
            LetSecondPass(search);
        }
    }
    if (status == STATUS_TIMEOUT) status = WaitForEnd(object, waitReason, NULL);

    if (search->Drive == SLAVE_DRIVE) search->SlaveLimitChange = SlaveLimitAfterProbe(search);
    if (search->CommandStatus == STATUS_IO_TIMEOUT) LetSecondPass(search);      /* nothing was reset: no hold */
    return status;
}

/* KeWaitForSingleObject for the driver. */
static NTSTATUS __stdcall WaitInSearch(PVOID object, int waitReason, CHAR waitMode, BOOLEAN alertable, LONGLONG *timeout)
{
    CHANNEL_SEARCH *search = SearchOfThisThread();
    if (search != NULL && timeout == NULL && waitMode == KERNEL_MODE && !alertable) {
        SEARCH_COMMAND command = search->Command;
        search->Command = COMMAND_OF_NO_INTEREST;
        if (command == COMMAND_EMPTY_CHANNEL_TEST) return WaitForEmptyChannelTest(search, object, waitReason);
        if (command == COMMAND_PROBE) return WaitForProbe(search, object, waitReason);
    }
    return KeWaitForSingleObject(object, waitReason, waitMode, alertable, timeout);
}

/*----------------------------------------------------------------------------
 * The channel's registry key. The driver opens it for one value at a time, by
 * handle: to read a drive's type before it looks for the drive, and to write
 * it afterwards.
 *--------------------------------------------------------------------------*/
/* The drive whose type the value holds, or NOT_A_DRIVE. */
static LONG DriveOfTypeValue(ULONG relativeTo, const WCHAR *valueName)
{
    LONG drive;
    if (relativeTo != REGISTRY_HANDLE || valueName == NULL) return NOT_A_DRIVE;
    for (drive = 0; drive < DRIVES_PER_CHANNEL; drive++)
        if (ExnWideEqualCaseless(valueName, ExnWideLength(valueName), g_deviceTypeValues[drive],
                                 ExnWideLength(g_deviceTypeValues[drive]))) return drive;
    return NOT_A_DRIVE;
}

/* Windows XP's time limit for a drive, 0 when the key has none. */
static ULONG ReadTimeLimit(HANDLE channelKey, LONG drive)
{
    ULONG seconds;
    if (!ExnReadDword(channelKey, g_timeLimitValues[drive], &seconds)) return 0;
    return seconds < MOST_SECONDS ? seconds : MOST_SECONDS;
}

/* RtlQueryRegistryValues for the driver. */
static NTSTATUS __stdcall QueryValuesInSearch(ULONG relativeTo, const WCHAR *path, RTL_QUERY_REGISTRY_TABLE *queryTable,
                                              PVOID context, PVOID environment)
{
    NTSTATUS status = RtlQueryRegistryValues(relativeTo, path, queryTable, context, environment);
    CHANNEL_SEARCH *search = SearchOfThisThread();
    LONG drive;
    if (search == NULL) return status;
    drive = DriveOfTypeValue(relativeTo, queryTable->Name);
    if (drive != NOT_A_DRIVE) search->RegistrySeconds[drive] = ReadTimeLimit((HANDLE)path, drive);
    return status;
}

/* RtlWriteRegistryValue for the driver: what the search has found out about
   the slave goes into the registry with the slave's type. */
static NTSTATUS __stdcall WriteValueInSearch(ULONG relativeTo, const WCHAR *path, const WCHAR *valueName, ULONG valueType,
                                             const void *valueData, ULONG valueLength)
{
    static const ULONG learnedSeconds = LEARNED_SECONDS;
    NTSTATUS status = RtlWriteRegistryValue(relativeTo, path, valueName, valueType, valueData, valueLength);
    CHANNEL_SEARCH *search = SearchOfThisThread();
    if (search == NULL || search->SlaveLimitChange == LIMIT_STAYS ||
        DriveOfTypeValue(relativeTo, valueName) != SLAVE_DRIVE) return status;
    if (search->SlaveLimitChange == LIMIT_LEARNED)
        RtlWriteRegistryValue(relativeTo, path, g_timeLimitValues[SLAVE_DRIVE], REG_DWORD_TYPE, &learnedSeconds,
                              sizeof(learnedSeconds));
    else
        RtlDeleteRegistryValue(relativeTo, path, g_timeLimitValues[SLAVE_DRIVE]);
    search->SlaveLimitChange = LIMIT_STAYS;
    return status;
}

/*----------------------------------------------------------------------------
 * The driver.
 *--------------------------------------------------------------------------*/
/* The driver's imports that lead here. */
static const struct {
    const WCHAR *RoutineName;           /* the kernel's or the HAL's */
    PVOID        Replacement;
} g_redirections[] = {
    { L"IoInitializeTimer",         (PVOID)InitializeChannelTimer },
    { L"IoQueueWorkItem",           (PVOID)QueueSearch            },
    { L"IofCallDriver",             (PVOID)CallDriverInSearch     },
    { L"KeWaitForSingleObject",     (PVOID)WaitInSearch           },
    { L"KeStallExecutionProcessor", (PVOID)StallInSearch          },
    { L"RtlQueryRegistryValues",    (PVOID)QueryValuesInSearch    },
    { L"RtlWriteRegistryValue",     (PVOID)WriteValueInSearch     }
};
#define REDIRECTION_COUNT               (sizeof(g_redirections) / sizeof(g_redirections[0]))

/* Windows 2000's atapi.sys has been loaded (exntos_imports.c), by the OS
   loader before this driver was started or by the kernel, and has not run
   yet -- or, when Setup starts this driver, runs already: then the channels
   are unknown until Windows is started again. All of the imports lead here or
   none. A driver built for Windows XP has Windows XP's search itself. */
void ExnBindIdeChannelDriver(PVOID imageBase, ULONG imageSize)
{
    EXN_IMPORT_BINDING bindings[REDIRECTION_COUNT];
    UNICODE_STRING name;
    ULONG index;

    if (InitSafeBootMode == SAFE_BOOT_MINIMAL || ExnImageBuiltForWindowsXp((const UCHAR *)imageBase, imageSize)) return;
    for (index = 0; index < REDIRECTION_COUNT; index++) {
        RtlInitUnicodeString(&name, g_redirections[index].RoutineName);
        bindings[index].WindowsRoutine = MmGetSystemRoutineAddress(&name);
        bindings[index].XpRoutine = g_redirections[index].Replacement;
        if (!ExnImageImports(imageBase, imageSize, bindings[index].WindowsRoutine)) return;
    }
    ExnKeepLoadedUntilRestart();                            /* the driver calls into ExNtos.sys from now on */
    ExnReplaceImports(imageBase, imageSize, bindings, REDIRECTION_COUNT);
}
