/*===========================================================================
  excore_redirect_hostdriver.c -- ExCoreRedirectImport (core/excore.c) when
  several threads come at once, on the build host: excore_redirect_hosttest.py
  builds this, with the target's 32 bits, and runs it.

  A module in memory imports two functions of another one. Its table of them is
  on a page of its own that may only be read, as a DLL's is; VirtualProtect is
  mprotect, so that a write at the wrong moment ends the program as it would on
  Windows. In each round four threads redirect both functions, two of them in the
  other order, while a fifth one calls through the table.
    * Each call says that the slot is redirected, and it is.
    * The original is the module's own function, never the replacement.
    * Whoever gets to the replacement finds the original in its place.
    * In the end the page may only be read again.

  Usage:  driver ROUNDS             lines "FAIL ..." and "RESULT checks failures"
===========================================================================*/
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "../../core/excore.c"

#define PAGE_BYTES          4096u
#define REDIRECTING_THREADS 4
#define FUNCTIONS           2

/*---------------------------------------------------------------------------
  What ExCore needs of Windows.
---------------------------------------------------------------------------*/
static __thread DWORD g_lastError;
DWORD GetLastError(void) { return g_lastError; }
VOID SetLastError(DWORD error) { g_lastError = error; }
HMODULE GetModuleHandleA(LPCSTR name) { (void)name; return NULL; }
HMODULE LoadLibraryA(LPCSTR name) { (void)name; return NULL; }
FARPROC GetProcAddress(HMODULE module, LPCSTR name) { (void)module; (void)name; return NULL; }
INT MultiByteToWideChar(UINT page, DWORD flags, LPCSTR text, INT bytes, LPWSTR wide, INT characters)
{ (void)page; (void)flags; (void)text; (void)bytes; (void)wide; (void)characters; return 0; }
INT WideCharToMultiByte(UINT page, DWORD flags, LPCWSTR wide, INT characters, LPSTR text, INT bytes, LPCSTR other, PBOOL isUsed)
{ (void)page; (void)flags; (void)wide; (void)characters; (void)text; (void)bytes; (void)other; (void)isUsed; return 0; }
LONG InterlockedExchange(LONG volatile *target, LONG value) { return __atomic_exchange_n(target, value, __ATOMIC_SEQ_CST); }
LONG InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand)
{
    __atomic_compare_exchange_n(target, &comparand, exchange, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return comparand;
}
BOOL SwitchToThread(void) { return sched_yield() == 0; }
VOID Sleep(DWORD milliseconds) { usleep(milliseconds * 1000); }
LPCWSTR HostProcessImagePath(DWORD *length) { *length = 0; return NULL; }

static int volatile g_protection = PROT_READ;           /* of the page with the table */
BOOL VirtualProtect(PVOID address, SIZE_T bytes, DWORD protection, DWORD *before)
{
    int wanted = protection == EXCORE_PAGE_READWRITE ? PROT_READ | PROT_WRITE : PROT_READ;
    (void)bytes;
    *before = g_protection == PROT_READ ? 2u /* PAGE_READONLY */ : EXCORE_PAGE_READWRITE;
    g_protection = wanted;
    return mprotect((void *)((ULONG_PTR)address & ~(ULONG_PTR)(PAGE_BYTES - 1)), PAGE_BYTES, wanted) == 0;
}

/*---------------------------------------------------------------------------
  The module: headers, the description of its imports, the table.
---------------------------------------------------------------------------*/
static const char *const kFunctions[FUNCTIONS] = { "OpenIt", "CloseIt" };
static int Genuine0(void) { return 10; }
static int Genuine1(void) { return 11; }
static int Replacement0(void);
static int Replacement1(void);
static int (*const kGenuine[FUNCTIONS])(void) = { Genuine0, Genuine1 };
static int (*const kReplacements[FUNCTIONS])(void) = { Replacement0, Replacement1 };
static PVOID g_originals[FUNCTIONS];
static long volatile g_checks, g_failures;

static void Check(BOOL isRight, const char *what)
{
    __atomic_add_fetch(&g_checks, 1, __ATOMIC_SEQ_CST);
    if (isRight) return;
    if (__atomic_add_fetch(&g_failures, 1, __ATOMIC_SEQ_CST) <= 20) printf("FAIL %s\n", what);
}

/* A replacement goes on to the original: whoever gets here needs it. */
static int CallOriginal(int index)
{
    int (*original)(void) = (int (*)(void))*(PVOID volatile *)&g_originals[index];
    Check(original == kGenuine[index], original == NULL ? "the replacement is called before the original is known" :
          original == kReplacements[index] ? "the replacement is its own original" : "another original");
    return original == kGenuine[index] ? original() + 100 : -1;
}
static int Replacement0(void) { return CallOriginal(0); }
static int Replacement1(void) { return CallOriginal(1); }

static BYTE *g_module;
static PVOID *Table(void) { return (PVOID *)(g_module + 2 * PAGE_BYTES); }

static void MakeModule(void)
{
    DWORD *directory, *descriptor, *names;
    int index;
    g_module = (BYTE *)mmap(NULL, 3 * PAGE_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memcpy(g_module, "MZ", 2);
    *(DWORD *)(g_module + 0x3C) = 0x40;
    memcpy(g_module + 0x40, "PE\0\0", 4);
    directory = (DWORD *)(g_module + 0x40 + 24 + 104);
    descriptor = (DWORD *)(g_module + PAGE_BYTES);
    names = (DWORD *)(g_module + PAGE_BYTES + 0x100);
    directory[0] = PAGE_BYTES;
    descriptor[0] = PAGE_BYTES + 0x100;
    descriptor[3] = PAGE_BYTES + 0x200;
    descriptor[4] = 2 * PAGE_BYTES;
    strcpy((char *)g_module + PAGE_BYTES + 0x200, "OTHER.dll");
    for (index = 0; index < FUNCTIONS; index++) {
        names[index] = PAGE_BYTES + 0x300 + (DWORD)index * 0x40;
        strcpy((char *)g_module + names[index] + 2, kFunctions[index]);
    }
}

static void PutGenuine(void)
{
    int index;
    mprotect(Table(), PAGE_BYTES, PROT_READ | PROT_WRITE);
    for (index = 0; index < FUNCTIONS; index++) {
        Table()[index] = (PVOID)kGenuine[index];
        g_originals[index] = NULL;
    }
    mprotect(Table(), PAGE_BYTES, PROT_READ);
    g_protection = PROT_READ;
}

/*---------------------------------------------------------------------------
  The threads.
---------------------------------------------------------------------------*/
static pthread_barrier_t g_begin, g_end;
static int g_rounds;

static void *RedirectBoth(void *which)
{
    int round, step;
    for (round = 0; round < g_rounds; round++) {
        pthread_barrier_wait(&g_begin);
        for (step = 0; step < FUNCTIONS; step++) {
            int index = (step + (int)(ULONG_PTR)which) % FUNCTIONS;
            Check(ExCoreRedirectImport((HMODULE)g_module, "other.DLL", kFunctions[index], (PVOID)kReplacements[index], &g_originals[index]),
                  "a slot could not be redirected");
            Check(((int (*)(void))*(PVOID volatile *)&Table()[index])() == 110 + index, "the slot does not lead to the replacement and on");
        }
        pthread_barrier_wait(&g_end);
    }
    return NULL;
}

static void *CallThrough(void *unused)
{
    int round, call;
    (void)unused;
    for (round = 0; round < g_rounds; round++) {
        pthread_barrier_wait(&g_begin);
        for (call = 0; call < 40; call++) {
            int index = call % FUNCTIONS, answer = ((int (*)(void))*(PVOID volatile *)&Table()[index])();
            Check(answer == 10 + index || answer == 110 + index, "a call through the slot went wrong");
        }
        pthread_barrier_wait(&g_end);
    }
    return NULL;
}

int main(int count, char **arguments)
{
    pthread_t threads[REDIRECTING_THREADS + 1];
    int index, round;
    g_rounds = count > 1 ? atoi(arguments[1]) : 1000;
    setvbuf(stdout, NULL, _IOLBF, 0);
    MakeModule();
    PutGenuine();
    Check(!ExCoreRedirectImport((HMODULE)g_module, "other.dll", "NoSuch", (PVOID)Replacement0, NULL), "an import there is none of");
    Check(!ExCoreRedirectImport((HMODULE)g_module, "another.dll", kFunctions[0], (PVOID)Replacement0, NULL), "a module there is none of");
    Check(!ExCoreRedirectImport((HMODULE)g_module, "other.dll", kFunctions[0], NULL, NULL), "no replacement");
    pthread_barrier_init(&g_begin, NULL, REDIRECTING_THREADS + 2);
    pthread_barrier_init(&g_end, NULL, REDIRECTING_THREADS + 2);
    for (index = 0; index < REDIRECTING_THREADS; index++) pthread_create(&threads[index], NULL, RedirectBoth, (void *)(ULONG_PTR)index);
    pthread_create(&threads[REDIRECTING_THREADS], NULL, CallThrough, NULL);
    for (round = 0; round < g_rounds; round++) {
        PutGenuine();
        pthread_barrier_wait(&g_begin);
        pthread_barrier_wait(&g_end);
        for (index = 0; index < FUNCTIONS; index++) {
            Check(Table()[index] == (PVOID)kReplacements[index], "a slot is not redirected in the end");
            Check(g_originals[index] == (PVOID)kGenuine[index], "the original is not the module's own function");
        }
        Check(g_protection == PROT_READ, "the page can still be written");
    }
    for (index = 0; index <= REDIRECTING_THREADS; index++) pthread_join(threads[index], NULL);
    printf("RESULT %ld %ld\n", g_checks, g_failures);
    return 0;
}
