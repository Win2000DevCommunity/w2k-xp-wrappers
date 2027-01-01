/*===========================================================================
  exwbem_threads_hostmodel.h -- Windows for a module of ExWbem.dll that is tested with many
  threads on the build host: its sections, events and threads, made of the host's; a clock
  that runs faster; memory that is counted; and the checks, with what is written of them.
  A driver includes this first, then its module's source.
===========================================================================*/
#ifndef EXWBEM_THREADS_HOSTMODEL_H
#define EXWBEM_THREADS_HOSTMODEL_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE                             /* gettid */
#endif
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "exwbem_providers.h"
/* The thread sanitizer wants 64 bits, and a LONG has as many then: an error is not below 0. */
#undef EXWMI_FAILED
#undef EXWMI_SUCCEEDED
#define EXWMI_FAILED(result)    ((int)(result) < 0)
#define EXWMI_SUCCEEDED(result) ((int)(result) >= 0)
/* ... and an identifier is longer than its 16 bytes. */
static inline BOOL IsSameGuid(const EXWMI_GUID *left, const EXWMI_GUID *right)
{
    return left->Data1 == right->Data1 && left->Data2 == right->Data2 && left->Data3 == right->Data3 && memcmp(left->Data4, right->Data4, 8) == 0;
}
#define ExWmiSameGuid IsSameGuid

/*---------------------------------------------------------------------------
  Windows. The clock: CLOCK_SPEED milliseconds in one of the host's.
---------------------------------------------------------------------------*/
#define CLOCK_SPEED 20u
static long volatile   g_blocks;                /* of memory, that have not been given back */

/* A module has a few sections; each finds its mutex by its address. */
#define SECTIONS_AT_MOST 8
static struct { PVOID Section; pthread_mutex_t Mutex; } g_sections[SECTIONS_AT_MOST];
static int IndexOfSection(PVOID section)
{
    int index;
    for (index = 0; index < SECTIONS_AT_MOST; index++) if (__atomic_load_n(&g_sections[index].Section, __ATOMIC_ACQUIRE) == section) return index;
    fprintf(stderr, "a section that is not there\n");
    abort();
}
static pthread_mutex_t *MutexOf(PVOID section) { return &g_sections[IndexOfSection(section)].Mutex; }
void InitializeCriticalSection(PVOID section)
{
    int index = IndexOfSection(NULL);
    pthread_mutex_init(&g_sections[index].Mutex, NULL);
    __atomic_store_n(&g_sections[index].Section, section, __ATOMIC_RELEASE);
}
void DeleteCriticalSection(PVOID section)
{
    int index = IndexOfSection(section);
    pthread_mutex_destroy(&g_sections[index].Mutex);
    __atomic_store_n(&g_sections[index].Section, NULL, __ATOMIC_RELEASE);
}
void EnterCriticalSection(PVOID section) { pthread_mutex_lock(MutexOf(section)); }
void LeaveCriticalSection(PVOID section) { pthread_mutex_unlock(MutexOf(section)); }

DWORD GetTickCount(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (DWORD)(((unsigned long long)now.tv_sec * 1000 + (unsigned)now.tv_nsec / 1000000) * CLOCK_SPEED);
}

static BOOL volatile g_noEvents;                /* none can be made */
/* An event: one that resets itself, or not. */
typedef struct { pthread_mutex_t Mutex; pthread_cond_t Changed; int IsSet, IsManual; } EVENT;
HANDLE CreateEventW(PVOID attributes, BOOL manualReset, BOOL initialState, LPCWSTR name)
{
    EVENT *event;
    pthread_condattr_t clock;
    (void)attributes; (void)name;
    if (g_noEvents) return NULL;
    event = (EVENT *)calloc(1, sizeof(*event));
    pthread_condattr_init(&clock);
    pthread_condattr_setclock(&clock, CLOCK_MONOTONIC);
    pthread_mutex_init(&event->Mutex, NULL);
    pthread_cond_init(&event->Changed, &clock);
    event->IsSet = initialState;
    event->IsManual = manualReset;
    return event;
}
BOOL SetEvent(HANDLE handle)
{
    EVENT *event = (EVENT *)handle;
    pthread_mutex_lock(&event->Mutex);
    event->IsSet = 1;
    if (event->IsManual) pthread_cond_broadcast(&event->Changed);
    else pthread_cond_signal(&event->Changed);
    pthread_mutex_unlock(&event->Mutex);
    return TRUE;
}
BOOL ResetEvent(HANDLE handle)
{
    EVENT *event = (EVENT *)handle;
    pthread_mutex_lock(&event->Mutex);
    event->IsSet = 0;
    pthread_mutex_unlock(&event->Mutex);
    return TRUE;
}
DWORD WaitForSingleObject(HANDLE handle, DWORD milliseconds)
{
    EVENT *event = (EVENT *)handle;
    struct timespec until;
    unsigned long long nanoseconds = (unsigned long long)milliseconds * (1000000 / CLOCK_SPEED);
    int isSet, isLate = 0;
    clock_gettime(CLOCK_MONOTONIC, &until);
    nanoseconds += (unsigned long long)until.tv_nsec;
    until.tv_sec += (time_t)(nanoseconds / 1000000000);
    until.tv_nsec = (long)(nanoseconds % 1000000000);
    pthread_mutex_lock(&event->Mutex);
    while (!event->IsSet && !isLate) {
        if (milliseconds == 0xFFFFFFFFu) pthread_cond_wait(&event->Changed, &event->Mutex);
        else isLate = pthread_cond_timedwait(&event->Changed, &event->Mutex, &until) != 0;
    }
    isSet = event->IsSet;
    if (!event->IsManual) event->IsSet = 0;
    pthread_mutex_unlock(&event->Mutex);
    return isSet ? 0 : 258;
}

#define THREAD_HANDLE ((HANDLE)0x7)
static long volatile g_threads;                 /* of the module's, that run */
static BOOL volatile g_noThreads;
typedef struct { DWORD (*Routine)(PVOID); PVOID Parameter; } STARTED;
static void *RunThread(void *parameter)
{
    STARTED started = *(STARTED *)parameter;
    free(parameter);
    started.Routine(started.Parameter);
    __atomic_sub_fetch(&g_threads, 1, __ATOMIC_SEQ_CST);
    return NULL;
}
HANDLE CreateThread(PVOID attributes, SIZE_T stackBytes, DWORD (*routine)(PVOID), PVOID parameter, DWORD flags, DWORD *threadId)
{
    STARTED *started;
    pthread_t thread;
    (void)attributes; (void)stackBytes; (void)flags; (void)threadId;
    if (g_noThreads) return NULL;
    started = (STARTED *)malloc(sizeof(*started));
    started->Routine = routine;
    started->Parameter = parameter;
    __atomic_add_fetch(&g_threads, 1, __ATOMIC_SEQ_CST);
    if (pthread_create(&thread, NULL, RunThread, started) != 0) abort();
    pthread_detach(thread);
    return THREAD_HANDLE;
}
BOOL CloseHandle(HANDLE handle)
{
    EVENT *event = (EVENT *)handle;
    if (handle == THREAD_HANDLE) return TRUE;
    pthread_cond_destroy(&event->Changed);
    pthread_mutex_destroy(&event->Mutex);
    free(event);
    return TRUE;
}
DWORD   GetCurrentThreadId(void)                { return (DWORD)gettid(); }
LONG    InterlockedIncrement(LONG volatile *value) { return __atomic_add_fetch(value, 1, __ATOMIC_SEQ_CST); }
LONG    InterlockedDecrement(LONG volatile *value) { return __atomic_sub_fetch(value, 1, __ATOMIC_SEQ_CST); }
PVOID   InterlockedCompareExchange(PVOID volatile *destination, PVOID exchange, PVOID comparand)
{
    __atomic_compare_exchange_n(destination, &comparand, exchange, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return comparand;
}
HRESULT CoInitializeEx(PVOID reserved, DWORD apartment) { (void)reserved; (void)apartment; return S_OK_; }
void    CoUninitialize(void) { }

/* Texts and values. */
static PVOID TakeMemory(size_t bytes) { __atomic_add_fetch(&g_blocks, 1, __ATOMIC_SEQ_CST); return calloc(1, bytes); }
static void  GiveMemory(PVOID memory) { if (memory != NULL) { __atomic_sub_fetch(&g_blocks, 1, __ATOMIC_SEQ_CST); free(memory); } }
HANDLE GetProcessHeap(void) { return (HANDLE)0x5; }
static BOOL volatile g_noMemory;
PVOID HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes) { (void)heap; (void)flags; return g_noMemory ? NULL : TakeMemory(bytes); }
BOOL  HeapFree(HANDLE heap, DWORD flags, PVOID memory) { (void)heap; (void)flags; GiveMemory(memory); return TRUE; }
static size_t LengthOf(LPCWSTR text) { size_t length = 0; while (text[length] != 0) length++; return length; }
BSTR SysAllocStringLen(LPCWSTR text, UINT length)
{
    BSTR copy = (BSTR)TakeMemory(((size_t)length + 1) * sizeof(WCHAR));
    if (text != NULL) memcpy(copy, text, (size_t)length * sizeof(WCHAR));
    return copy;
}
BSTR SysAllocString(LPCWSTR text) { return text != NULL ? SysAllocStringLen(text, (UINT)LengthOf(text)) : NULL; }
void SysFreeString(BSTR text) { GiveMemory(text); }
/* Names have nothing but ASCII here, and that the module maps itself. */
INT LCMapStringW(DWORD locale, DWORD flags, LPCWSTR text, INT length, LPWSTR mapped, INT room)
{
    (void)locale; (void)flags; (void)text; (void)length; (void)mapped; (void)room;
    abort();
}
WMI_ARRAY *SafeArrayCreateVector(WORD kind, LONG first, ULONG count) { (void)kind; (void)first; (void)count; return NULL; }
HRESULT VariantClear(WMI_VALUE *value)
{
    if (value->Kind == VT_BSTR_) SysFreeString(value->Text);
    value->Kind = VT_EMPTY_;
    return S_OK_;
}
BSTR ExWmiNamespaceOf(LPCWSTR path)
{
    BSTR name = SysAllocString(path);
    size_t at;
    for (at = 0; name[at] != 0; at++) if (name[at] == '/') name[at] = '\\';
    return name;
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static long g_checks, g_failures;
static pthread_mutex_t g_checkLock = PTHREAD_MUTEX_INITIALIZER;
static int Check(int isRight, const char *format, ...)
{
    va_list arguments;
    pthread_mutex_lock(&g_checkLock);
    g_checks++;
    if (!isRight) {
        g_failures++;
        printf("FAIL ");
        va_start(arguments, format);
        vprintf(format, arguments);
        va_end(arguments);
        putchar('\n');
    }
    pthread_mutex_unlock(&g_checkLock);
    return isRight;
}

static void Pause_(DWORD milliseconds) { usleep(milliseconds * 1000 / CLOCK_SPEED); }
static int AwaitNoThread(void)
{
    int tries;
    for (tries = 0; tries < 5000 && __atomic_load_n(&g_threads, __ATOMIC_SEQ_CST) != 0; tries++) usleep(1000);
    return __atomic_load_n(&g_threads, __ATOMIC_SEQ_CST) == 0;
}

#endif /* EXWBEM_THREADS_HOSTMODEL_H */
