/*============================================================================
 * exkernel_native.c -- finds the genuine Windows 2000 kernel32 routines
 *                      behind the kernel32 exports that the augmented
 *                      kernel32 forwards to ExKernel (see exkernel_native.h).
 *
 * The augmented kernel32 keeps each original at an ordinal-only alias, which
 * adds no name to its export table. On a kernel32 that does not forward the
 * name (a plain Windows 2000, or a test that loads ExKernel.dll directly) the
 * name itself is the genuine routine. A forwarding kernel32 without its alias
 * would lead back to ExKernel's own entry point: that is detected and refused
 * instead of recursing.
 *
 * Shared by exkernel_filecopy.c (CopyFileExW/A), exkernel_jobclose.c
 * (SetInformationJobObject, QueryInformationJobObject) and exkernel_fiber.c
 * (ConvertThreadToFiber).
 *============================================================================*/
#include "excore.h"
#include "exkernel_native.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName);
__declspec(dllimport) LONG    WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                                LONG comparand);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);

/* ExKernel's own entry points of the redirected names (their modules define
   them; the parameter sizes here only have to match the stdcall decoration). */
BOOL WINAPI ExKernelCopyFileExW(LPCWSTR existingFileName, LPCWSTR newFileName, PVOID progressRoutine,
                                PVOID progressData, BOOL *cancel, DWORD copyFlags);
BOOL WINAPI ExKernelCopyFileExA(LPCSTR existingFileName, LPCSTR newFileName, PVOID progressRoutine,
                                PVOID progressData, BOOL *cancel, DWORD copyFlags);
BOOL WINAPI ExKernelSetInformationJobObject(HANDLE job, int informationClass, PVOID information,
                                            DWORD informationLength);
BOOL WINAPI ExKernelQueryInformationJobObject(HANDLE job, int informationClass, PVOID information,
                                              DWORD informationLength, DWORD *returnLength);
PVOID WINAPI ExKernelConvertThreadToFiber(PVOID parameter);

/* Per routine: its kernel32 name, ExKernel's own entry point of that name (the
   address the name resolves to when kernel32 forwards it -- never to be taken
   for the original) and its position in KERNEL32_REDIRECTS. */
typedef struct _EX_NATIVE_KERNEL32_ENTRY {
    const char *name;
    const void *ownEntryPoint;
    DWORD       redirectIndex;
} EX_NATIVE_KERNEL32_ENTRY;

static const EX_NATIVE_KERNEL32_ENTRY NativeKernel32Entries[ExNativeKernel32RoutineCount] = {
    { "CopyFileExW",               (const void *)ExKernelCopyFileExW,               0 },
    { "CopyFileExA",               (const void *)ExKernelCopyFileExA,               1 },
    { "SetInformationJobObject",   (const void *)ExKernelSetInformationJobObject,   37 },
    { "QueryInformationJobObject", (const void *)ExKernelQueryInformationJobObject, 38 },
    { "ConvertThreadToFiber",      (const void *)ExKernelConvertThreadToFiber,      39 },
};

/* Resolution state per routine. A routine resolves to the same address in
   every thread, so concurrent first calls may each look it up; one of them
   (elected by an interlocked compare-exchange) records the result, and the
   interlocked store of the final state publishes the address with it, so a
   thread that reads RESOLVED also reads the address. */
#define NATIVE_UNRESOLVED   0
#define NATIVE_RECORDING    1
#define NATIVE_RESOLVED     2
#define NATIVE_UNREACHABLE  3

static LONG volatile g_nativeKernel32State[ExNativeKernel32RoutineCount];
static void         *g_nativeKernel32Address[ExNativeKernel32RoutineCount];

/* Look the routine up in kernel32 (always loaded: every process that can
   call us has it). Returns the genuine routine, or NULL when it cannot be
   reached safely. */
static void *LookUpNativeKernel32Routine(EX_NATIVE_KERNEL32_ROUTINE routine)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    const EX_NATIVE_KERNEL32_ENTRY *entry = &NativeKernel32Entries[routine];
    HMODULE kernel32 = GetModuleHandleW(kernel32Name);
    DWORD aliasOrdinal = EX_NATIVE_KERNEL32_FIRST_ALIAS_ORDINAL + entry->redirectIndex;
    void *found;

    if (kernel32 == NULL) return NULL;

    /* 1. The ordinal-only alias of the untouched original (augmented kernel32). */
    found = (void *)GetProcAddress(kernel32, (LPCSTR)(ULONG_PTR)aliasOrdinal);

    /* 2. No alias: a kernel32 that does not forward the name, whose name IS
          the genuine routine -- unless the name leads back here, which means
          a forwarding kernel32 without its aliases (never call that). */
    if (found == NULL) {
        found = (void *)GetProcAddress(kernel32, entry->name);
        if (found == entry->ownEntryPoint) found = NULL;
    }
    return found;
}

void *ExKernelNativeKernel32Routine(EX_NATIVE_KERNEL32_ROUTINE routine)
{
    LONG state;
    void *address;

    if ((unsigned)routine >= (unsigned)ExNativeKernel32RoutineCount) return NULL;

    state = InterlockedCompareExchange(&g_nativeKernel32State[routine], NATIVE_UNRESOLVED,
                                       NATIVE_UNRESOLVED);
    if (state == NATIVE_RESOLVED)    return g_nativeKernel32Address[routine];
    if (state == NATIVE_UNREACHABLE) return NULL;

    address = LookUpNativeKernel32Routine(routine);
    if (InterlockedCompareExchange(&g_nativeKernel32State[routine], NATIVE_RECORDING, NATIVE_UNRESOLVED) ==
        NATIVE_UNRESOLVED) {
        g_nativeKernel32Address[routine] = address;
        InterlockedExchange(&g_nativeKernel32State[routine],
                            address != NULL ? NATIVE_RESOLVED : NATIVE_UNREACHABLE);
    }
    return address;
}
