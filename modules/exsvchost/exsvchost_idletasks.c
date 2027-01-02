/*============================================================================
 * exsvchost_idletasks.c -- Windows XP's idle tasks, kept by the ExSvcHost
 *                          service (include/exidletasks.h has the rules, and how
 *                          programs ask).
 *
 * THREADS
 * -------
 * The pipe thread registers and unregisters tasks. The idle thread looks at the
 * computer and lets the tasks run. Both share the list of tasks under a lock;
 * nobody waits for anything while holding it. When a program ends, the system's
 * thread pool says so (RegisterWaitForSingleObject), and its task goes.
 *
 * THE IDLE THREAD sleeps without a task. With one, it goes through rounds
 * (RunRound), as the timer routine of Windows XP's Task Scheduler does
 * (schedsvc.dll 5.1.2600.5512, ItSpIdleDetectionCallbackRoutine): a look at the
 * computer, five more to confirm it, then the tasks. While a program is in
 * ProcessIdleTasks it does not look at anything. Such a program waits for its
 * answer; the pipe's instance is kept until the last task has gone.
 *
 * WHAT IT LOOKS AT, all with Windows 2000's own means:
 *   input        GetLastInputInfo: the console's keyboard and mouse. (Windows XP
 *                sees the input of every session; on a Windows 2000 Server with
 *                Terminal Services, that of its remote sessions is not seen.)
 *   processors   the idle process's time (NtQuerySystemInformation)
 *   disks        the idle time of each physical disk, from the disk performance
 *                driver (WMI's DiskPerfGuid). Where that driver is switched off
 *                (diskperf -n), the disks do not count, as on Windows XP
 *   power        GetSystemPowerStatus; the system's time until it goes to sleep and
 *                what programs need to stay on (NtPowerInformation)
 *   screen saver SystemParametersInfo
 * What cannot be found out does not count, but for the input: without that the
 * computer is never idle. user32.dll is loaded with the first task.
 *============================================================================*/
#include "exsvchost_pipe.h"
#include "exidletasks.h"

/*---------------------------------------------------------------------------
  Windows definitions (winnt.h, winbase.h, winerror.h, winuser.h, wmium.h,
  ntddk.h, ntpoapi.h, ntdddisk.h).
---------------------------------------------------------------------------*/
typedef struct _EXS_CRITICAL_SECTION { DWORD opaque[6]; } EXS_CRITICAL_SECTION;

typedef struct _EXS_GUID { ULONG Data1; USHORT Data2, Data3; UCHAR Data4[8]; } EXS_GUID;

typedef struct _EXS_LAST_INPUT_INFO { UINT cbSize; DWORD dwTime; } EXS_LAST_INPUT_INFO;

typedef struct _EXS_SYSTEM_POWER_STATUS {
    BYTE  ACLineStatus;                     /* 0: on battery; 1: on mains; 255: unknown                 */
    BYTE  BatteryFlag;
    BYTE  BatteryLifePercent;
    BYTE  Reserved1;
    DWORD BatteryLifeTime;
    DWORD BatteryFullLifeTime;
} EXS_SYSTEM_POWER_STATUS;

typedef struct _EXS_SYSTEM_POWER_INFORMATION {
    ULONG MaxIdlenessAllowed;
    ULONG Idleness;
    ULONG TimeRemaining;                    /* seconds until the system goes to sleep                   */
    UCHAR CoolingMode;
} EXS_SYSTEM_POWER_INFORMATION;

typedef struct _EXS_SYSTEM_BASIC_INFORMATION {
    ULONG     Reserved, TimerResolution, PageSize, PhysicalPages, LowestPage, HighestPage, AllocationGranularity;
    ULONG_PTR MinimumUserModeAddress, MaximumUserModeAddress, ActiveProcessorsAffinityMask;
    CHAR      NumberOfProcessors;
} EXS_SYSTEM_BASIC_INFORMATION;

/* One provider's answer in what WmiQueryAllDataW returns (WNODE_ALL_DATA up to InstanceCount). */
typedef struct _EXS_WMI_ALL_DATA {
    ULONG    BufferSize;
    ULONG    ProviderId;
    ULONG    Version;
    ULONG    Linkage;                       /* to the next provider's; 0: the last                      */
    LONGLONG TimeStamp;
    EXS_GUID Guid;
    ULONG    ClientContext;
    ULONG    Flags;
    ULONG    DataBlockOffset;
    ULONG    InstanceCount;
} EXS_WMI_ALL_DATA;

typedef struct _EXS_DISK_PERFORMANCE {
    LONGLONG BytesRead, BytesWritten, ReadTime, WriteTime;
    LONGLONG IdleTime;                      /* in 100 ns                                                */
    ULONG    ReadCount, WriteCount, QueueDepth, SplitCount;
    LONGLONG QueryTime;
    ULONG    StorageDeviceNumber;
    WCHAR    StorageManagerName[8];         /* "PhysDisk" (Windows XP: "Partmgr "), "LogiDisk", ...     */
} EXS_DISK_PERFORMANCE;

#define EXS_ERROR_SUCCESS              0u
#define EXS_ERROR_INVALID_FUNCTION     1u
#define EXS_ERROR_TOO_MANY_OPEN_FILES  4u
#define EXS_ERROR_NOT_ENOUGH_MEMORY    8u
#define EXS_ERROR_BAD_FORMAT           11u
#define EXS_ERROR_INVALID_DATA         13u
#define EXS_ERROR_NOT_READY            21u
#define EXS_ERROR_INSUFFICIENT_BUFFER  122u

#define EXS_WAIT_OBJECT_0              0u
#define EXS_WAIT_TIMEOUT               258u
#define EXS_INFINITE                   0xFFFFFFFFu
#define EXS_STOP_WAIT_MILLISECONDS     5000u
#define EXS_SYNCHRONIZE                0x00100000u
#define EXS_PROCESS_DUP_HANDLE         0x0040u
#define EXS_EVENT_ALL_ACCESS           0x001F0003u
#define EXS_WT_EXECUTEONLYONCE         0x00000008u
#define EXS_GENERIC_READ               0x80000000u

#define EXS_SPI_GETSCREENSAVERRUNNING  0x0072u
#define EXS_ES_DISPLAY_REQUIRED        0x00000002u
#define EXS_SYSTEM_BASIC_INFORMATION_CLASS       0
#define EXS_SYSTEM_PERFORMANCE_INFORMATION_CLASS 2
#define EXS_SYSTEM_PERFORMANCE_INFORMATION_BYTES 0x138      /* begins with the idle process's time      */
#define EXS_POWER_SYSTEM_POWER_INFORMATION       12
#define EXS_POWER_SYSTEM_EXECUTION_STATE         16

typedef BOOL (WINAPI *PFN_GetLastInputInfo)(EXS_LAST_INPUT_INFO *lastInput);
typedef BOOL (WINAPI *PFN_SystemParametersInfoW)(UINT action, UINT parameter, PVOID value, UINT flags);
typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(ULONG informationClass, PVOID information, ULONG length, ULONG *returned);
typedef NTSTATUS (WINAPI *PFN_NtPowerInformation)(ULONG informationLevel, PVOID input, ULONG inputLength, PVOID output,
                                                  ULONG outputLength);
typedef VOID (WINAPI *EXS_WAIT_ROUTINE)(PVOID context, BOOLEAN isTimeout);

__declspec(dllimport) HANDLE  WINAPI CreateEventW(void *sa, BOOL manualReset, BOOL initial, const WCHAR *name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL waitAll, DWORD milliseconds);
__declspec(dllimport) HANDLE  WINAPI CreateThread(void *sa, SIZE_T stack, void *start, void *parameter, DWORD flags,
                                                  DWORD *threadId);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL    WINAPI DuplicateHandle(HANDLE sourceProcess, HANDLE source, HANDLE targetProcess, HANDLE *target,
                                                     DWORD access, BOOL inherit, DWORD options);
__declspec(dllimport) BOOL    WINAPI RegisterWaitForSingleObject(HANDLE *wait, HANDLE object, EXS_WAIT_ROUTINE routine,
                                                                 PVOID context, ULONG milliseconds, ULONG flags);
__declspec(dllimport) BOOL    WINAPI UnregisterWait(HANDLE wait);
__declspec(dllimport) VOID    WINAPI InitializeCriticalSection(EXS_CRITICAL_SECTION *section);
__declspec(dllimport) VOID    WINAPI EnterCriticalSection(EXS_CRITICAL_SECTION *section);
__declspec(dllimport) VOID    WINAPI LeaveCriticalSection(EXS_CRITICAL_SECTION *section);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(const WCHAR *name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, const char *name);
__declspec(dllimport) BOOL    WINAPI GetSystemPowerStatus(EXS_SYSTEM_POWER_STATUS *status);
__declspec(dllimport) ULONG   WINAPI WmiOpenBlock(const EXS_GUID *block, ULONG desiredAccess, HANDLE *handle);
__declspec(dllimport) ULONG   WINAPI WmiCloseBlock(HANDLE handle);
__declspec(dllimport) ULONG   WINAPI WmiQueryAllDataW(HANDLE handle, ULONG *bufferBytes, PVOID buffer);

/*---------------------------------------------------------------------------
  When it looks, and what "idle" is: Windows XP's numbers (ItSrvInitialize).
  A lab build can shorten the times.
---------------------------------------------------------------------------*/
#ifndef EXIDLETASKS_ROUND_MILLISECONDS
#define EXIDLETASKS_ROUND_MILLISECONDS 720000u  /* from one look to the next                            */
#endif
#ifndef EXIDLETASKS_CONFIRM_MILLISECONDS
#define EXIDLETASKS_CONFIRM_MILLISECONDS 30000u /* from one confirming look to the next                 */
#endif
#define CONFIRMING_LOOKS               5
#define ROUND_AFTER_IDLE_MILLISECONDS  60000u   /* a new task right after the last ones went while the
                                                   computer was idle                                    */
#define AFTER_INPUT_MILLISECONDS       65000u   /* a round after input: so much later than a whole
                                                   round after that input                               */
#define INPUT_CHECK_MILLISECONDS       250u
#define IDLE_PERCENT                   90u
#define UNITS_PER_MILLISECOND          10000u   /* idle times are in 100 ns                             */
#define SLEEP_SOON_SECONDS             60u
#define MOST_TASKS                     512u
#define MOST_DISKS                     64u
#define DISK_DATA_MOST_BYTES           (1024u * 1024u)

/* What a disk's answer has to have at least: everything up to the name. */
#define DISK_PERFORMANCE_BYTES         ((ULONG)(ULONG_PTR)&((EXS_DISK_PERFORMANCE *)0)->StorageManagerName[8])

typedef struct _IDLE_TASK {
    struct _IDLE_TASK *Next;
    DWORD  Registration;                    /* what the program knows it by                             */
    DWORD  ProcessId;
    HANDLE Process;                         /* SYNCHRONIZE                                              */
    HANDLE ProcessWait;                     /* the thread pool's, for the process's end                 */
    HANDLE StartEvent;
    HANDLE StopEvent;
    BOOL   IsRunning;
} IDLE_TASK;

/* A program in ProcessIdleTasks. */
typedef struct _WAITING_CLIENT {
    struct _WAITING_CLIENT *Next;
    HANDLE Pipe;
} WAITING_CLIENT;

static EXS_CRITICAL_SECTION g_listLock;     /* the next five                                            */
static IDLE_TASK           *g_firstTask;
static DWORD                g_taskCount;
static DWORD                g_lastRegistration;
static WAITING_CLIENT      *g_waitingClients;
static BOOL                 g_isStopping;

static HANDLE g_serviceStop;                /* the service's                                            */
static HANDLE g_tasksThere;                 /* manual reset: the list is not empty                      */
static HANDLE g_noTasks;                    /* manual reset: the list is empty                          */
static HANDLE g_hurry;                      /* manual reset: a program is in ProcessIdleTasks           */
static HANDLE g_runningTaskDone;            /* manual reset: the task that was running has gone         */
static HANDLE g_pipeThread;
static HANDLE g_idleThread;
static BOOL   g_isRunningTasks;             /* idle thread: the computer is idle; it is the tasks' time */

static PFN_GetLastInputInfo         g_getLastInputInfo;
static PFN_SystemParametersInfoW    g_systemParametersInfo;
static PFN_NtQuerySystemInformation g_ntQuerySystemInformation;
static PFN_NtPowerInformation       g_ntPowerInformation;

/*---------------------------------------------------------------------------
  The list of tasks.
---------------------------------------------------------------------------*/

static void FreeTask(IDLE_TASK *task)
{
    if (task->ProcessWait != NULL) UnregisterWait(task->ProcessWait);
    if (task->Process != NULL)     CloseHandle(task->Process);
    if (task->StartEvent != NULL)  CloseHandle(task->StartEvent);
    if (task->StopEvent != NULL)   CloseHandle(task->StopEvent);
    HeapFree(GetProcessHeap(), 0, task);
}

/* With the lock. */
static IDLE_TASK *FindTask(DWORD registration)
{
    IDLE_TASK *task = g_firstTask;
    while (task != NULL && task->Registration != registration) task = task->Next;
    return task;
}

/* With the lock. */
static void TakeOutOfList(IDLE_TASK *task)
{
    IDLE_TASK **link = &g_firstTask;
    while (*link != task) link = &(*link)->Next;
    *link = task->Next;
}

/* With the lock. */
static void PutAtEnd(IDLE_TASK *task)
{
    IDLE_TASK **link = &g_firstTask;
    while (*link != NULL) link = &(*link)->Next;
    task->Next = NULL;
    *link = task;
}

/* Everybody who is in ProcessIdleTasks gets an answer. Without the lock: an answer may take a
   moment. */
static void AnswerWaitingClients(WAITING_CLIENT *client)
{
    EXIDLETASKS_ANSWER answer;
    answer.Version = EXIDLETASKS_PROTOCOL_VERSION;
    answer.Error = EXS_ERROR_SUCCESS;
    answer.Registration = 0;
    while (client != NULL) {
        WAITING_CLIENT *next = client->Next;
        ExsSendLateAnswer(client->Pipe, &answer, sizeof(answer));
        HeapFree(GetProcessHeap(), 0, client);
        client = next;
    }
}

/* With the lock: those who wait, as nothing is left to wait for. */
static WAITING_CLIENT *EndHurry(void)
{
    WAITING_CLIENT *clients = g_waitingClients;
    g_waitingClients = NULL;
    ResetEvent(g_hurry);
    return clients;
}

/* A task goes: unregistered, or its program has ended. */
static void RemoveTask(DWORD registration)
{
    WAITING_CLIENT *clients = NULL;
    IDLE_TASK *task;

    EnterCriticalSection(&g_listLock);
    task = FindTask(registration);
    if (task != NULL) {
        TakeOutOfList(task);
        g_taskCount--;
        ResetEvent(task->StopEvent);
        SetEvent(task->StartEvent);                     /* whoever still waits for its turn goes on */
        if (task->IsRunning) SetEvent(g_runningTaskDone);
        if (g_firstTask == NULL) {
            ResetEvent(g_tasksThere);
            SetEvent(g_noTasks);
            clients = EndHurry();
        }
    }
    LeaveCriticalSection(&g_listLock);
    if (task != NULL) FreeTask(task);
    AnswerWaitingClients(clients);
}

static VOID WINAPI TasksProcessEnded(PVOID registration, BOOLEAN isTimeout)
{
    (void)isTimeout;
    RemoveTask((DWORD)(ULONG_PTR)registration);
}

static DWORD TakeEvent(HANDLE process, unsigned long eventInProcess, HANDLE *event)
{
    if (DuplicateHandle(process, (HANDLE)(ULONG_PTR)eventInProcess, GetCurrentProcess(), event, EXS_EVENT_ALL_ACCESS, FALSE, 0))
        return EXS_ERROR_SUCCESS;
    *event = NULL;
    return GetLastError();
}

/* The next free number, never 0. With the lock. */
static DWORD NewRegistration(void)
{
    do g_lastRegistration++; while (g_lastRegistration == 0 || FindTask(g_lastRegistration) != NULL);
    return g_lastRegistration;
}

static DWORD RegisterTask(HANDLE pipe, const EXIDLETASKS_REQUEST *request, unsigned long *registration)
{
    IDLE_TASK *task;
    DWORD error, number = 0;

    if (request->TaskNumber >= EXIDLETASKS_TASK_NUMBERS) return EXS_ERROR_BAD_FORMAT;
    task = (IDLE_TASK *)HeapAlloc(GetProcessHeap(), 0, sizeof(*task));
    if (task == NULL) return EXS_ERROR_NOT_ENOUGH_MEMORY;
    task->ProcessId = request->ProcessId;
    task->ProcessWait = task->StartEvent = task->StopEvent = NULL;
    task->IsRunning = FALSE;
    task->Process = ExsOpenClientsProcess(pipe, request->ProcessId, EXS_PROCESS_DUP_HANDLE | EXS_SYNCHRONIZE, &error);
    if (task->Process != NULL) error = TakeEvent(task->Process, request->StartEvent, &task->StartEvent);
    if (error == EXS_ERROR_SUCCESS) error = TakeEvent(task->Process, request->StopEvent, &task->StopEvent);
    if (error == EXS_ERROR_SUCCESS && (!ResetEvent(task->StartEvent) || !SetEvent(task->StopEvent))) error = GetLastError();
    if (error == EXS_ERROR_SUCCESS) {
        EnterCriticalSection(&g_listLock);
        if (g_isStopping) {
            error = EXS_ERROR_NOT_READY;
        } else if (g_taskCount == MOST_TASKS) {
            error = EXS_ERROR_TOO_MANY_OPEN_FILES;
        } else {
            number = task->Registration = NewRegistration();
            /* Asked for with the lock: the process may have ended already, and then the thread pool's
               thread has to find the task in the list. */
            if (RegisterWaitForSingleObject(&task->ProcessWait, task->Process, TasksProcessEnded, (PVOID)(ULONG_PTR)number,
                                            EXS_INFINITE, EXS_WT_EXECUTEONLYONCE)) {
                PutAtEnd(task);
                g_taskCount++;
                ResetEvent(g_noTasks);
                SetEvent(g_tasksThere);
            } else {
                task->ProcessWait = NULL;
                error = GetLastError();
            }
        }
        LeaveCriticalSection(&g_listLock);
    }
    if (error != EXS_ERROR_SUCCESS) FreeTask(task);
    else *registration = number;
    return error;
}

/* Who may open the task's program may unregister the task, as on Windows XP. */
static void UnregisterTask(HANDLE pipe, DWORD registration)
{
    HANDLE process;
    DWORD processId = 0, error;
    IDLE_TASK *task;

    EnterCriticalSection(&g_listLock);
    task = FindTask(registration);
    if (task != NULL) processId = task->ProcessId;
    LeaveCriticalSection(&g_listLock);
    if (task == NULL) return;
    process = ExsOpenClientsProcess(pipe, processId, EXS_PROCESS_DUP_HANDLE | EXS_SYNCHRONIZE, &error);
    if (process == NULL) return;
    CloseHandle(process);
    RemoveTask(registration);
}

/* ProcessIdleTasks: TRUE when there is nothing to wait for. */
static BOOL HurryForClient(HANDLE pipe, unsigned long *error)
{
    WAITING_CLIENT *client;
    BOOL isNothingLeft;

    client = (WAITING_CLIENT *)HeapAlloc(GetProcessHeap(), 0, sizeof(*client));
    if (client == NULL) { *error = EXS_ERROR_NOT_ENOUGH_MEMORY; return TRUE; }
    client->Pipe = pipe;
    EnterCriticalSection(&g_listLock);
    if (g_isStopping) *error = EXS_ERROR_NOT_READY;
    isNothingLeft = g_isStopping || g_firstTask == NULL;
    if (!isNothingLeft) {
        client->Next = g_waitingClients;
        g_waitingClients = client;
        SetEvent(g_hurry);
    }
    LeaveCriticalSection(&g_listLock);
    if (isNothingLeft) HeapFree(GetProcessHeap(), 0, client);
    return isNothingLeft;
}

static BOOL AnswerIdleTasksRequest(HANDLE pipe, const void *requestMessage, void *answerMessage)
{
    const EXIDLETASKS_REQUEST *request = (const EXIDLETASKS_REQUEST *)requestMessage;
    EXIDLETASKS_ANSWER *answer = (EXIDLETASKS_ANSWER *)answerMessage;

    answer->Version = EXIDLETASKS_PROTOCOL_VERSION;
    answer->Error = EXS_ERROR_SUCCESS;
    answer->Registration = 0;
    if (request->Version != EXIDLETASKS_PROTOCOL_VERSION) {
        answer->Error = EXS_ERROR_INVALID_DATA;
        return TRUE;
    }
    switch (request->Operation) {
    case EXIDLETASKS_REGISTER:   answer->Error = RegisterTask(pipe, request, &answer->Registration); return TRUE;
    case EXIDLETASKS_UNREGISTER: UnregisterTask(pipe, request->Registration);                        return TRUE;
    case EXIDLETASKS_PROCESS:    return HurryForClient(pipe, &answer->Error);
    default:                     answer->Error = EXS_ERROR_INVALID_FUNCTION;                         return TRUE;
    }
}

static DWORD WINAPI IdleTasksPipeThread(void *unused)
{
    static const EXS_SERVED_PIPE kIdleTasksPipe = { EXIDLETASKS_PIPE_NAME, TRUE, sizeof(EXIDLETASKS_REQUEST),
                                                    sizeof(EXIDLETASKS_ANSWER), 2000, AnswerIdleTasksRequest };
    (void)unused;
    return ExsServePipe(&kIdleTasksPipe, g_serviceStop);
}

/*---------------------------------------------------------------------------
  A look at the computer.
---------------------------------------------------------------------------*/
typedef struct _COMPUTER_LOOK {
    DWORD    TickCount;
    BOOL     IsInputKnown;
    DWORD    LastInput;                     /* its tick count                                           */
    BOOL     IsProcessorTimeKnown;
    LONGLONG ProcessorIdleTime;             /* of all processors, in 100 ns                             */
    BOOL     AreDisksKnown;
    DWORD    DiskCount;
    LONGLONG DiskIdleTime[MOST_DISKS];      /* in 100 ns                                                */
    BOOL     IsScreenSaverOn;
    BOOL     IsDisplayRequired;             /* a program has asked to keep it on: a film is shown       */
    BOOL     IsOnBattery;
    BOOL     IsAboutToSleep;
} COMPUTER_LOOK;

static HANDLE g_diskBlock;                  /* DiskPerfGuid, opened with the first look                 */
static DWORD  g_processorCount;

static BOOL IsInputKnown(DWORD *lastInput)
{
    EXS_LAST_INPUT_INFO info;
    info.cbSize = sizeof(info);
    if (g_getLastInputInfo == NULL || !g_getLastInputInfo(&info)) return FALSE;
    *lastInput = info.dwTime;
    return TRUE;
}

static BOOL IsOnBattery(void)
{
    EXS_SYSTEM_POWER_STATUS status;
    return GetSystemPowerStatus(&status) && status.ACLineStatus == 0;
}

static BOOL IsAboutToSleep(void)
{
    EXS_SYSTEM_POWER_INFORMATION information;
    return g_ntPowerInformation != NULL &&
           g_ntPowerInformation(EXS_POWER_SYSTEM_POWER_INFORMATION, NULL, 0, &information, sizeof(information)) >= 0 &&
           information.TimeRemaining < SLEEP_SOON_SECONDS;
}

static BOOL IsPhysicalDisk(const EXS_DISK_PERFORMANCE *disk)
{
    static const WCHAR kPhysicalDisk[8] = { 'P','h','y','s','D','i','s','k' };
    DWORD index;
    for (index = 0; index < 8; index++) if (disk->StorageManagerName[index] != kPhysicalDisk[index]) return FALSE;
    return TRUE;
}

/* The idle time of every physical disk, in the order the driver names them. */
static BOOL ReadDisks(COMPUTER_LOOK *look)
{
    static const EXS_GUID kDiskPerformance =        /* DiskPerfGuid (wmiguid.h) */
        { 0xBDD865D1, 0xD7C1, 0x11D0, { 0xA5, 0x01, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10 } };
    ULONG bytes = 4096, needed = 0, error = EXS_ERROR_INSUFFICIENT_BUFFER, offset = 0;
    BYTE *data = NULL;
    BOOL isRead = FALSE;

    look->DiskCount = 0;
    if (g_diskBlock == NULL && WmiOpenBlock(&kDiskPerformance, EXS_GENERIC_READ, &g_diskBlock) != EXS_ERROR_SUCCESS)
        g_diskBlock = NULL;
    while (g_diskBlock != NULL && error == EXS_ERROR_INSUFFICIENT_BUFFER && bytes <= DISK_DATA_MOST_BYTES) {
        if (data != NULL) HeapFree(GetProcessHeap(), 0, data);
        data = (BYTE *)HeapAlloc(GetProcessHeap(), 0, bytes);
        if (data == NULL) return FALSE;
        needed = bytes;
        error = WmiQueryAllDataW(g_diskBlock, &needed, data);
        bytes = needed > bytes ? needed + 1024 : bytes * 2;     /* a disk may come meanwhile */
    }
    if (error == EXS_ERROR_SUCCESS && data != NULL) {
        isRead = TRUE;
        for (;;) {
            const EXS_WMI_ALL_DATA *answer = (const EXS_WMI_ALL_DATA *)(data + offset);
            if (needed - offset < sizeof(*answer) || answer->BufferSize > needed - offset) break;
            if (answer->InstanceCount != 0 && answer->DataBlockOffset + DISK_PERFORMANCE_BYTES <= answer->BufferSize) {
                const EXS_DISK_PERFORMANCE *disk =
                    (const EXS_DISK_PERFORMANCE *)((const BYTE *)answer + answer->DataBlockOffset);
                if (IsPhysicalDisk(disk) && look->DiskCount < MOST_DISKS)
                    look->DiskIdleTime[look->DiskCount++] = disk->IdleTime;
            }
            if (answer->Linkage == 0 || answer->Linkage >= needed - offset) break;
            offset += answer->Linkage;
        }
    }
    if (data != NULL) HeapFree(GetProcessHeap(), 0, data);
    return isRead && look->DiskCount != 0;
}

static void LookAtComputer(COMPUTER_LOOK *look)
{
    LONGLONG performance[EXS_SYSTEM_PERFORMANCE_INFORMATION_BYTES / sizeof(LONGLONG)];
    EXS_SYSTEM_BASIC_INFORMATION basic;
    ULONG executionState;
    BOOL isScreenSaverOn;

    if (g_processorCount == 0 &&
        g_ntQuerySystemInformation(EXS_SYSTEM_BASIC_INFORMATION_CLASS, &basic, sizeof(basic), NULL) >= 0)
        g_processorCount = (BYTE)basic.NumberOfProcessors;
    look->AreDisksKnown = ReadDisks(look);
    look->IsProcessorTimeKnown =
        g_processorCount != 0 &&
        g_ntQuerySystemInformation(EXS_SYSTEM_PERFORMANCE_INFORMATION_CLASS, performance, sizeof(performance), NULL) >= 0;
    look->ProcessorIdleTime = look->IsProcessorTimeKnown ? performance[0] : 0;
    look->IsInputKnown = IsInputKnown(&look->LastInput);
    look->IsOnBattery = IsOnBattery();
    look->IsAboutToSleep = IsAboutToSleep();
    look->IsDisplayRequired =
        g_ntPowerInformation != NULL &&
        g_ntPowerInformation(EXS_POWER_SYSTEM_EXECUTION_STATE, NULL, 0, &executionState, sizeof(executionState)) >= 0 &&
        (executionState & EXS_ES_DISPLAY_REQUIRED) != 0;
    look->IsScreenSaverOn = g_systemParametersInfo != NULL &&
                            g_systemParametersInfo(EXS_SPI_GETSCREENSAVERRUNNING, 0, &isScreenSaverOn, 0) && isScreenSaverOn;
    look->TickCount = GetTickCount();
}

/* Whether a processor or a disk, or `count` of them together, had nothing to do for most of the time. */
static BOOL WasMostlyIdle(LONGLONG idleTime, DWORD elapsedMilliseconds, DWORD count)
{
    return idleTime >= (LONGLONG)elapsedMilliseconds * (UNITS_PER_MILLISECOND / 100 * IDLE_PERCENT) * count;
}

/* Whether nobody has used the computer between two looks. */
static BOOL WasIdle(const COMPUTER_LOOK *former, const COMPUTER_LOOK *now)
{
    DWORD elapsed = now->TickCount - former->TickCount, disk;

    if (elapsed == 0 || !former->IsInputKnown || !now->IsInputKnown || now->LastInput != former->LastInput ||
        now->IsOnBattery || now->IsAboutToSleep)
        return FALSE;
    if (now->IsScreenSaverOn) return TRUE;              /* it may well keep a processor busy itself */
    if (now->IsDisplayRequired || !former->IsProcessorTimeKnown || !now->IsProcessorTimeKnown ||
        !WasMostlyIdle(now->ProcessorIdleTime - former->ProcessorIdleTime, elapsed, g_processorCount))
        return FALSE;
    if (former->AreDisksKnown && now->AreDisksKnown) {
        if (former->DiskCount != now->DiskCount) return FALSE;
        for (disk = 0; disk < now->DiskCount; disk++)
            if (!WasMostlyIdle(now->DiskIdleTime[disk] - former->DiskIdleTime[disk], elapsed, 1)) return FALSE;
    }
    return TRUE;
}

/*---------------------------------------------------------------------------
  The idle thread.
---------------------------------------------------------------------------*/

static BOOL IsSet(HANDLE event) { return WaitForSingleObject(event, 0) == EXS_WAIT_OBJECT_0; }

typedef enum _REST_END { RestIsOver, SomebodyHurries, NothingLeftToDo } REST_END;

/* Some time without a look: until a program calls ProcessIdleTasks, the last task goes, or the
   service stops. */
static REST_END Rest(DWORD milliseconds)
{
    HANDLE ends[3];
    ends[0] = g_serviceStop;
    ends[1] = g_noTasks;
    ends[2] = g_hurry;
    switch (WaitForMultipleObjects(3, ends, FALSE, milliseconds)) {
    case EXS_WAIT_TIMEOUT:      return RestIsOver;
    case EXS_WAIT_OBJECT_0 + 2: return SomebodyHurries;
    default:                    return NothingLeftToDo;
    }
}

/* The first task of the list gets its turn: its number, or 0 when there is none. */
static DWORD StartFirstTask(void)
{
    DWORD registration = 0;

    EnterCriticalSection(&g_listLock);
    if (g_firstTask != NULL && !g_isStopping) {
        registration = g_firstTask->Registration;
        g_firstTask->IsRunning = TRUE;
        ResetEvent(g_runningTaskDone);
        ResetEvent(g_firstTask->StopEvent);
        SetEvent(g_firstTask->StartEvent);
    }
    LeaveCriticalSection(&g_listLock);
    return registration;
}

/* Somebody needs the computer: the task has to stop, and the others are next. */
static void InterruptTask(DWORD registration)
{
    IDLE_TASK *task;

    EnterCriticalSection(&g_listLock);
    task = FindTask(registration);
    if (task != NULL && task->IsRunning) {
        ResetEvent(task->StartEvent);
        SetEvent(task->StopEvent);
        task->IsRunning = FALSE;
        TakeOutOfList(task);
        PutAtEnd(task);
    }
    LeaveCriticalSection(&g_listLock);
}

/* While a task runs: TRUE when it is done, FALSE when it was interrupted. `lastInput` is the
   input before it started. */
static BOOL LetTaskFinish(DWORD registration, DWORD lastInput)
{
    HANDLE ends[2];
    ends[0] = g_runningTaskDone;
    ends[1] = g_serviceStop;
    for (;;) {
        DWORD input;
        if (!IsSet(g_hurry) && (!IsInputKnown(&input) || input != lastInput)) break;
        switch (WaitForMultipleObjects(2, ends, FALSE, INPUT_CHECK_MILLISECONDS)) {
        case EXS_WAIT_OBJECT_0: return TRUE;
        case EXS_WAIT_TIMEOUT:
            if (IsSet(g_hurry) || (!IsOnBattery() && !IsAboutToSleep())) continue;
            break;
        default: break;
        }
        break;
    }
    InterruptTask(registration);
    return FALSE;
}

/* The idle thread's last look at the computer: one of the two, and the next goes into the other. */
static COMPUTER_LOOK  g_looks[2];
static COMPUTER_LOOK *g_lastLook = &g_looks[0];

/* A new look: TRUE when nobody has used the computer since the last one. */
static BOOL LookAgain(void)
{
    COMPUTER_LOOK *former = g_lastLook;

    g_lastLook = former == &g_looks[0] ? &g_looks[1] : &g_looks[0];
    LookAtComputer(g_lastLook);
    return WasIdle(former, g_lastLook);
}

static BOOL IsStillIdle(void)
{
    switch (Rest(EXIDLETASKS_CONFIRM_MILLISECONDS)) {
    case SomebodyHurries: return TRUE;
    case NothingLeftToDo: return FALSE;
    default:              return LookAgain();
    }
}

/* One round; how long until the next, in milliseconds. */
static DWORD RunRound(void)
{
    BOOL hadInput = FALSE, isIdle = TRUE;
    DWORD registration, lastInput, sinceInput, untilNext = EXIDLETASKS_ROUND_MILLISECONDS;
    int look;

    if (!IsSet(g_hurry)) {
        BOOL wasInputKnown = g_lastLook->IsInputKnown;
        DWORD formerInput = g_lastLook->LastInput;
        isIdle = LookAgain();
        hadInput = wasInputKnown && g_lastLook->IsInputKnown && g_lastLook->LastInput != formerInput;
        for (look = 0; isIdle && look < CONFIRMING_LOOKS && !IsSet(g_hurry); look++) isIdle = IsStillIdle();
    }
    while (isIdle && (registration = StartFirstTask()) != 0) {
        g_isRunningTasks = TRUE;
        if (!LetTaskFinish(registration, g_lastLook->LastInput)) break;
        if (!IsSet(g_hurry)) {
            LookAtComputer(g_lastLook);         /* the task's own work does not count */
            isIdle = IsStillIdle();
        }
    }
    /* The tasks' time is over, unless it has ended with the last of them. */
    if (!IsSet(g_noTasks)) g_isRunningTasks = FALSE;
    /* Somebody has used the computer since the last round: twelve minutes after that, and a
       little more, it may have been idle. */
    if (hadInput && IsInputKnown(&lastInput)) {
        sinceInput = GetTickCount() - lastInput;
        if (sinceInput >= EXIDLETASKS_ROUND_MILLISECONDS)
            untilNext = AFTER_INPUT_MILLISECONDS;
        else if (sinceInput > AFTER_INPUT_MILLISECONDS)
            untilNext = EXIDLETASKS_ROUND_MILLISECONDS - sinceInput + AFTER_INPUT_MILLISECONDS;
    }
    return untilNext;
}

static void LoadWindowFunctions(void)
{
    static const WCHAR kUser32[] = { 'u','s','e','r','3','2','.','d','l','l', 0 };
    HMODULE user32 = g_getLastInputInfo == NULL ? LoadLibraryW(kUser32) : NULL;
    if (user32 == NULL) return;
    g_systemParametersInfo = (PFN_SystemParametersInfoW)GetProcAddress(user32, "SystemParametersInfoW");
    g_getLastInputInfo = (PFN_GetLastInputInfo)GetProcAddress(user32, "GetLastInputInfo");
}

static DWORD WINAPI IdleThread(void *unused)
{
    HANDLE begins[2];
    (void)unused;

    begins[0] = g_serviceStop;
    begins[1] = g_tasksThere;
    while (WaitForMultipleObjects(2, begins, FALSE, EXS_INFINITE) == EXS_WAIT_OBJECT_0 + 1) {
        DWORD untilNext = g_isRunningTasks ? ROUND_AFTER_IDLE_MILLISECONDS : EXIDLETASKS_ROUND_MILLISECONDS;
        if (g_lastLook->TickCount == 0) {
            LoadWindowFunctions();
            LookAtComputer(g_lastLook);
        }
        g_isRunningTasks = FALSE;
        while (Rest(untilNext) != NothingLeftToDo) untilNext = RunRound();
    }
    if (g_diskBlock != NULL) { WmiCloseBlock(g_diskBlock); g_diskBlock = NULL; }
    return 0;
}

/*---------------------------------------------------------------------------
  Start and stop (exsvchost.c).
---------------------------------------------------------------------------*/

/* Best effort, like the other parts: without it RegisterIdleTask answers that nobody serves it,
   as on Windows XP when its Task Scheduler does not run. */
void ExsStartIdleTasks(HANDLE stopEvent)
{
    static const WCHAR kNtdll[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    HMODULE ntdll = GetModuleHandleW(kNtdll);

    if (ntdll == NULL) return;
    g_ntQuerySystemInformation = (PFN_NtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation");
    g_ntPowerInformation = (PFN_NtPowerInformation)GetProcAddress(ntdll, "NtPowerInformation");
    g_serviceStop = stopEvent;
    InitializeCriticalSection(&g_listLock);
    g_tasksThere      = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_noTasks         = CreateEventW(NULL, TRUE, TRUE, NULL);
    g_hurry           = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_runningTaskDone = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (g_ntQuerySystemInformation == NULL || g_tasksThere == NULL || g_noTasks == NULL || g_hurry == NULL ||
        g_runningTaskDone == NULL)
        return;
    g_idleThread = CreateThread(NULL, 0, (void *)IdleThread, NULL, 0, NULL);
    if (g_idleThread != NULL) g_pipeThread = CreateThread(NULL, 0, (void *)IdleTasksPipeThread, NULL, 0, NULL);
}

/* The service's stop event is set. The task that runs has to stop, as it has on Windows XP when its
   Task Scheduler is stopped; who waits in ProcessIdleTasks goes on. */
void ExsStopIdleTasks(void)
{
    WAITING_CLIENT *clients;
    HANDLE threads[2];
    DWORD count = 0;

    if (g_idleThread == NULL) return;
    EnterCriticalSection(&g_listLock);
    g_isStopping = TRUE;
    clients = EndHurry();
    LeaveCriticalSection(&g_listLock);
    AnswerWaitingClients(clients);

    threads[count++] = g_idleThread;
    if (g_pipeThread != NULL) threads[count++] = g_pipeThread;
    WaitForMultipleObjects(count, threads, TRUE, EXS_STOP_WAIT_MILLISECONDS);
    while (count != 0) CloseHandle(threads[--count]);
    g_idleThread = g_pipeThread = NULL;
}
