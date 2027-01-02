/*============================================================================
 * exntdll_loadercallout.c -- Windows XP's RtlIsThreadWithinLoaderCallout: is
 *                            this thread inside a DLL's initialisation?
 *
 * WHAT WINDOWS XP DOES (ntdll 5.1.2600.5512, read with its symbols)
 * ----------------------------------------------------------------
 * LdrpRunInitializeRoutines calls the entry points of the DLLs that a program
 * start or a LoadLibrary has brought in (DLL_PROCESS_ATTACH, and the
 * initialisers of their thread local storage). While it does, the variable
 * LdrpTopLevelDllBeingLoadedTeb says which thread it does it on; a LoadLibrary
 * from inside such an entry point puts the value back at its end.
 * RtlIsThreadWithinLoaderCallout compares it with the calling thread. The
 * other calls of entry points -- a thread that comes or goes, a DLL that is
 * freed, the end of the program -- are not "within" it. Windows XP's imm32
 * asks before it looks for an input method, which must not be loaded from
 * there.
 *
 * ON WINDOWS 2000
 * ---------------
 * The loader has the same routine, but it keeps no such variable. What it
 * leaves on the thread's stack for as long as it runs is its exception
 * registration: __except_handler3's record (the handler and, behind it, the
 * address of the routine's own table of __try blocks), linked into the chain
 * that starts at the thread's environment block. A chain holds the frames of
 * the calls that are running and nothing else, and the table's address belongs
 * to this one routine. So a thread is within a loader callout exactly when a
 * record with this table is in its chain.
 *
 * Which table it is, this DLL learns from its own start: its entry point is
 * called by LdrpCallInitRoutine, which has no record, for
 * LdrpRunInitializeRoutines, so the innermost record then is the one that is
 * looked for. No address of any build of ntdll.dll is assumed.
 *============================================================================*/
#include "excore.h"

/* The exception registration of a function with __try blocks (__except_handler3). */
typedef struct EXCEPTION_REGISTRATION {
    struct EXCEPTION_REGISTRATION *previous;
    const void                    *handler;
    const void                    *tryBlocks;           /* the function's table of __try blocks */
    LONG                           currentTryBlock;
} EXCEPTION_REGISTRATION;

#define END_OF_REGISTRATIONS        ((EXCEPTION_REGISTRATION *)(ULONG_PTR)0xFFFFFFFF)
#define TEB_STACK_BASE              0x04
#define TEB_STACK_LIMIT             0x08

/* The loader's frames between its record and a DLL's entry point: LdrpRunInitializeRoutines' own
   variables, LdrpCallInitRoutine's frame, the entry point's arguments. */
#define FARTHEST_LOADER_RECORD      0x400

static const void *g_loaderHandler;                     /* LdrpRunInitializeRoutines' record    */
static const void *g_loaderTryBlocks;

static ULONG_PTR ReadEnvironmentBlock(ULONG offset)
{
    ULONG_PTR value;
    __asm__ volatile ("movl %%fs:(%1), %0" : "=r"(value) : "r"(offset));
    return value;
}

static EXCEPTION_REGISTRATION *InnermostRegistration(void)
{
    return (EXCEPTION_REGISTRATION *)ReadEnvironmentBlock(0);
}

/* A record lies on the thread's own stack, above the one before it. */
static BOOL IsOnThisStack(const EXCEPTION_REGISTRATION *registration)
{
    ULONG_PTR address = (ULONG_PTR)registration;
    return (address & 3) == 0 && address >= ReadEnvironmentBlock(TEB_STACK_LIMIT) &&
           address + sizeof(EXCEPTION_REGISTRATION) <= ReadEnvironmentBlock(TEB_STACK_BASE);
}

/* ExNtdll.dll's own DLL_PROCESS_ATTACH (exntdll.c): the innermost record is the loader's. */
void ExNtdllLearnLoaderRegistration(void)
{
    const EXCEPTION_REGISTRATION *registration = InnermostRegistration();
    ULONG_PTR here = (ULONG_PTR)__builtin_frame_address(0);

    if (registration == END_OF_REGISTRATIONS || !IsOnThisStack(registration)) return;
    if ((ULONG_PTR)registration - here > FARTHEST_LOADER_RECORD) return;
    g_loaderHandler = registration->handler;
    g_loaderTryBlocks = registration->tryBlocks;
}

BOOLEAN WINAPI ExNtdllRtlIsThreadWithinLoaderCallout(void)
{
    const EXCEPTION_REGISTRATION *registration;

    if (g_loaderTryBlocks == NULL) return FALSE;
    for (registration = InnermostRegistration(); registration != END_OF_REGISTRATIONS && IsOnThisStack(registration);
         registration = registration->previous) {
        if (registration->tryBlocks == g_loaderTryBlocks && registration->handler == g_loaderHandler) return TRUE;
        if (registration->previous <= registration) break;      /* a chain goes up the stack    */
    }
    return FALSE;
}
