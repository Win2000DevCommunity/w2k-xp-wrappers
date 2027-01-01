/*============================================================================
 * exntdll_vistasync_hostshim.c -- the Windows underneath ExNtdll's keyed
 * events (exntdll_keyedevent.c) and its port of Windows Vista's slim
 * reader/writer locks, condition variables and one-time initialization
 * (exntdll_vistasync.c), for a host test with real threads.
 *
 * Unlike test/host/win32_hostshim.c (one thread), every stand-in here holds
 * up under many threads at once: events are pthread condition variables,
 * thread-local storage is per thread, Sleep and SwitchToThread give the
 * processor away, GetTickCount and GetSystemTimeAsFileTime read real clocks.
 *
 * Built two ways by exntdll_vistasync_hosttest.py:
 *   * 32-bit (the i386 data model, -m32) with exntdll_keyedevent.c: the Vista
 *     code over ExNtdll's real keyed-event engine;
 *   * 64-bit under ThreadSanitizer with HOST_KEYED_EVENT defined: the Vista
 *     code over the pthread keyed event at the end of this file (excore.h's
 *     LARGE_INTEGER halves are 64-bit wide in the LP64 model, which the
 *     engine's timeout arithmetic is not written for; ThreadSanitizer runs
 *     only 64-bit).
 *
 * The test sets the PEB's processor count (HostSetProcessorCount): 1 gives
 * Windows Vista's one-processor behavior (no spinning, no backing off).
 *==========================================================================*/
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "excore.h"

/*----------------------------------------------------------------------------
 * The process environment block: only NumberOfProcessors (+0x64) and
 * BeingDebugged (+0x02) are read.
 *--------------------------------------------------------------------------*/
static BYTE g_hostPeb[0x100];

BYTE *HostCurrentPeb(void) { return g_hostPeb; }

void HostSetProcessorCount(ULONG processors)
{
    memcpy(g_hostPeb + 0x64, &processors, sizeof(processors));
}

/*----------------------------------------------------------------------------
 * Clocks.
 *--------------------------------------------------------------------------*/
static void DeadlineAfter(struct timespec *deadline, unsigned long milliseconds)
{
    clock_gettime(CLOCK_MONOTONIC, deadline);
    deadline->tv_sec  += (time_t)(milliseconds / 1000);
    deadline->tv_nsec += (long)(milliseconds % 1000) * 1000000L;
    if (deadline->tv_nsec >= 1000000000L) {
        deadline->tv_sec++;
        deadline->tv_nsec -= 1000000000L;
    }
}

DWORD GetTickCount(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (DWORD)((unsigned long long)now.tv_sec * 1000ull + (unsigned long long)now.tv_nsec / 1000000ull);
}

VOID GetSystemTimeAsFileTime(LPFILETIME fileTime)
{
    struct timespec now;
    unsigned long long hundredNs;
    clock_gettime(CLOCK_REALTIME, &now);
    hundredNs = ((unsigned long long)now.tv_sec + 11644473600ull) * 10000000ull + (unsigned long long)now.tv_nsec / 100ull;
    fileTime->dwLowDateTime  = (DWORD)(hundredNs & 0xFFFFFFFFull);
    fileTime->dwHighDateTime = (DWORD)(hundredNs >> 32);
}

/*----------------------------------------------------------------------------
 * Scheduling.
 *--------------------------------------------------------------------------*/
BOOL SwitchToThread(void) { sched_yield(); return TRUE; }
__attribute__((weak)) BOOL ExCoreIsOnlyThread(void) { return FALSE; }       /* ExSpinLockAcquire asks it; no test ends its threads */

VOID Sleep(DWORD milliseconds)
{
    if (milliseconds == 0) { sched_yield(); return; }
    usleep((useconds_t)milliseconds * 1000u);
}

DWORD SleepEx(DWORD milliseconds, BOOL alertable)
{
    (void)alertable;                   /* no APCs on the host */
    Sleep(milliseconds);
    return 0;
}

LONG InterlockedExchange(LONG volatile *target, LONG value)
{
    return __atomic_exchange_n(target, value, __ATOMIC_SEQ_CST);
}

LONG InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand)
{
    __atomic_compare_exchange_n(target, &comparand, exchange, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return comparand;
}

/*----------------------------------------------------------------------------
 * Events, with a switch that makes this thread's creations fail (the keyed
 * event's event-less wait, KeWaitWithoutEvent).
 *--------------------------------------------------------------------------*/
typedef struct _HOST_EVENT {
    pthread_mutex_t mutex;
    pthread_cond_t  signal;
    int             signaled;
    int             manualReset;
} HOST_EVENT;

static __thread int t_failEventCreation;
static long volatile g_eventsCreated, g_eventsClosed;

void HostFailEventCreationOnThisThread(int fail) { t_failEventCreation = fail; }
long HostEventsCreated(void) { return __atomic_load_n(&g_eventsCreated, __ATOMIC_SEQ_CST); }
long HostEventsClosed(void)  { return __atomic_load_n(&g_eventsClosed, __ATOMIC_SEQ_CST); }

HANDLE CreateEventW(PVOID securityAttributes, BOOL manualReset, BOOL initialState, LPCWSTR name)
{
    HOST_EVENT *event;
    pthread_condattr_t attributes;
    (void)securityAttributes;
    (void)name;
    if (t_failEventCreation) return NULL;
    event = (HOST_EVENT *)calloc(1, sizeof(*event));
    if (event == NULL) return NULL;
    pthread_mutex_init(&event->mutex, NULL);
    pthread_condattr_init(&attributes);
    pthread_condattr_setclock(&attributes, CLOCK_MONOTONIC);
    pthread_cond_init(&event->signal, &attributes);
    pthread_condattr_destroy(&attributes);
    event->signaled = initialState ? 1 : 0;
    event->manualReset = manualReset ? 1 : 0;
    __atomic_fetch_add(&g_eventsCreated, 1, __ATOMIC_SEQ_CST);
    return (HANDLE)event;
}

BOOL SetEvent(HANDLE handle)
{
    HOST_EVENT *event = (HOST_EVENT *)handle;
    pthread_mutex_lock(&event->mutex);
    event->signaled = 1;
    if (event->manualReset) pthread_cond_broadcast(&event->signal);
    else                    pthread_cond_signal(&event->signal);
    pthread_mutex_unlock(&event->mutex);
    return TRUE;
}

BOOL CloseHandle(HANDLE handle)
{
    HOST_EVENT *event = (HOST_EVENT *)handle;
    pthread_cond_destroy(&event->signal);
    pthread_mutex_destroy(&event->mutex);
    free(event);
    __atomic_fetch_add(&g_eventsClosed, 1, __ATOMIC_SEQ_CST);
    return TRUE;
}

#define HOST_WAIT_OBJECT_0  0x00000000u
#define HOST_WAIT_TIMEOUT   0x00000102u
#define HOST_INFINITE       0xFFFFFFFFu

DWORD WaitForSingleObjectEx(HANDLE handle, DWORD milliseconds, BOOL alertable)
{
    HOST_EVENT *event = (HOST_EVENT *)handle;
    struct timespec deadline;
    DWORD result = HOST_WAIT_OBJECT_0;
    (void)alertable;
    if (milliseconds != HOST_INFINITE) DeadlineAfter(&deadline, milliseconds);
    pthread_mutex_lock(&event->mutex);
    while (!event->signaled) {
        if (milliseconds == HOST_INFINITE) {
            pthread_cond_wait(&event->signal, &event->mutex);
        } else if (pthread_cond_timedwait(&event->signal, &event->mutex, &deadline) == ETIMEDOUT) {
            if (!event->signaled) result = HOST_WAIT_TIMEOUT;
            break;
        }
    }
    if (result == HOST_WAIT_OBJECT_0 && !event->manualReset) event->signaled = 0;
    pthread_mutex_unlock(&event->mutex);
    return result;
}

DWORD WaitForSingleObject(HANDLE handle, DWORD milliseconds)
{
    return WaitForSingleObjectEx(handle, milliseconds, FALSE);
}

/*----------------------------------------------------------------------------
 * The process heap and thread-local storage.
 *--------------------------------------------------------------------------*/
#define HOST_HEAP_ZERO_MEMORY 0x00000008u
#define HOST_TLS_SLOTS        64

PVOID GetProcessHeap(void) { return (PVOID)1; }

PVOID HeapAlloc(PVOID heap, DWORD flags, SIZE_T bytes)
{
    (void)heap;
    return (flags & HOST_HEAP_ZERO_MEMORY) ? calloc(1, bytes) : malloc(bytes);
}

BOOL HeapFree(PVOID heap, DWORD flags, PVOID memory)
{
    (void)heap;
    (void)flags;
    free(memory);
    return TRUE;
}

static LONG volatile g_tlsNext;
static __thread PVOID t_tlsSlots[HOST_TLS_SLOTS];

DWORD TlsAlloc(void)
{
    LONG index = __atomic_fetch_add(&g_tlsNext, 1, __ATOMIC_SEQ_CST);
    return index < HOST_TLS_SLOTS ? (DWORD)index : (DWORD)0xFFFFFFFFu;
}
PVOID TlsGetValue(DWORD index) { return index < HOST_TLS_SLOTS ? t_tlsSlots[index] : NULL; }
BOOL  TlsSetValue(DWORD index, PVOID value)
{
    if (index >= HOST_TLS_SLOTS) return FALSE;
    t_tlsSlots[index] = value;
    return TRUE;
}

/*----------------------------------------------------------------------------
 * ntdll's routines, as ExCoreGetNtRoutine finds them: a critical section is
 * a recursive pthread mutex (HOST_CRITICAL_SECTION, which the test allocates),
 * RtlRaiseStatus and NtTerminateProcess end the test process with a code the
 * test can check.
 *--------------------------------------------------------------------------*/
typedef struct _HOST_CRITICAL_SECTION {
    pthread_mutex_t mutex;
} HOST_CRITICAL_SECTION;

void HostInitializeCriticalSection(HOST_CRITICAL_SECTION *section)
{
    pthread_mutexattr_t attributes;
    pthread_mutexattr_init(&attributes);
    pthread_mutexattr_settype(&attributes, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&section->mutex, &attributes);
    pthread_mutexattr_destroy(&attributes);
}

static VOID HostRtlEnterCriticalSection(HOST_CRITICAL_SECTION *section) { pthread_mutex_lock(&section->mutex); }
static VOID HostRtlLeaveCriticalSection(HOST_CRITICAL_SECTION *section) { pthread_mutex_unlock(&section->mutex); }

#define HOST_EXIT_RAISED      0x52   /* RtlRaiseStatus was called */

static VOID HostRtlRaiseStatus(NTSTATUS status)
{
    fprintf(stderr, "RtlRaiseStatus(0x%08X)\n", (unsigned)status);
    fflush(stderr);
    _exit(HOST_EXIT_RAISED);
}

static NTSTATUS HostNtTerminateProcess(HANDLE process, NTSTATUS status)
{
    (void)process;
    fprintf(stderr, "NtTerminateProcess(0x%08X)\n", (unsigned)status);
    fflush(stderr);
    _exit((int)((unsigned)status & 0xFFu));
}

FARPROC ExCoreGetNtRoutine(LPCSTR name)
{
    if (strcmp(name, "RtlEnterCriticalSection") == 0) return (FARPROC)(void *)HostRtlEnterCriticalSection;
    if (strcmp(name, "RtlLeaveCriticalSection") == 0) return (FARPROC)(void *)HostRtlLeaveCriticalSection;
    if (strcmp(name, "RtlRaiseStatus") == 0)          return (FARPROC)(void *)HostRtlRaiseStatus;
    if (strcmp(name, "NtTerminateProcess") == 0)      return (FARPROC)(void *)HostNtTerminateProcess;
    return NULL;
}

VOID OutputDebugStringA(LPCSTR text) { fputs(text, stderr); }

/*----------------------------------------------------------------------------
 * The pthread keyed event (HOST_KEYED_EVENT builds): the process keyed event
 * exntdll_vistasync.c parks on, with the semantics of ExNtdll's -- a waiter
 * and a releaser of one key pair, whichever comes first waits for the other,
 * a waiter's timeout (relative, absolute or zero) ends only an unpaired wait.
 *--------------------------------------------------------------------------*/
#ifdef HOST_KEYED_EVENT
typedef struct _HOST_KEYED_PARTY {
    struct _HOST_KEYED_PARTY *next;
    PVOID                     key;
    int                       releasing;     /* a releaser (1) or a waiter (0) */
    int                       paired;
    pthread_cond_t            signal;
} HOST_KEYED_PARTY;

static pthread_mutex_t   g_keyedMutex = PTHREAD_MUTEX_INITIALIZER;
static HOST_KEYED_PARTY *g_keyedParties;

#define HOST_STATUS_SUCCESS 0x00000000
#define HOST_STATUS_TIMEOUT 0x00000102

static NTSTATUS HostKeyedTransact(PVOID key, int releasing, LARGE_INTEGER *timeout)
{
    HOST_KEYED_PARTY self, **link;
    struct timespec deadline;
    NTSTATUS status = HOST_STATUS_SUCCESS;
    pthread_condattr_t attributes;

    pthread_mutex_lock(&g_keyedMutex);
    for (link = &g_keyedParties; *link != NULL; link = &(*link)->next) {
        HOST_KEYED_PARTY *party = *link;
        if (party->key == key && party->releasing != releasing) {
            *link = party->next;               /* paired: leaves the list */
            party->paired = 1;
            pthread_cond_signal(&party->signal);
            pthread_mutex_unlock(&g_keyedMutex);
            return HOST_STATUS_SUCCESS;
        }
    }
    if (timeout != NULL && timeout->QuadPart == 0) {
        pthread_mutex_unlock(&g_keyedMutex);
        return HOST_STATUS_TIMEOUT;
    }
    if (timeout != NULL) {
        long long hundredNs = timeout->QuadPart;
        if (hundredNs > 0) {                   /* absolute: against the system time */
            FILETIME now;
            GetSystemTimeAsFileTime(&now);
            hundredNs -= ((long long)now.dwHighDateTime << 32) | (long long)now.dwLowDateTime;
            if (hundredNs < 0) hundredNs = 0;
        } else {
            hundredNs = -hundredNs;
        }
        DeadlineAfter(&deadline, (unsigned long)((hundredNs + 9999) / 10000));
    }
    memset(&self, 0, sizeof(self));
    self.key = key;
    self.releasing = releasing;
    pthread_condattr_init(&attributes);
    pthread_condattr_setclock(&attributes, CLOCK_MONOTONIC);
    pthread_cond_init(&self.signal, &attributes);
    pthread_condattr_destroy(&attributes);
    self.next = g_keyedParties;
    g_keyedParties = &self;
    while (!self.paired) {
        if (timeout == NULL) {
            pthread_cond_wait(&self.signal, &g_keyedMutex);
        } else if (pthread_cond_timedwait(&self.signal, &g_keyedMutex, &deadline) == ETIMEDOUT && !self.paired) {
            for (link = &g_keyedParties; *link != &self; link = &(*link)->next) { }
            *link = self.next;
            status = HOST_STATUS_TIMEOUT;
            break;
        }
    }
    pthread_mutex_unlock(&g_keyedMutex);
    pthread_cond_destroy(&self.signal);
    return status;
}

NTSTATUS WINAPI ExNtdllWaitForProcessKeyedEvent(PVOID key, BOOLEAN alertable, LARGE_INTEGER *timeout)
{
    (void)alertable;
    return HostKeyedTransact(key, 0, timeout);
}

NTSTATUS WINAPI ExNtdllReleaseProcessKeyedEvent(PVOID key, BOOLEAN alertable, LARGE_INTEGER *timeout)
{
    (void)alertable;
    return HostKeyedTransact(key, 1, timeout);
}

void ExNtdllKeyedEventThreadDetach(void) { }
#endif /* HOST_KEYED_EVENT */
