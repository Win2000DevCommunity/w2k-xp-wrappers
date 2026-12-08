/*===========================================================================
  exoleaut_native.c -- reaching the genuine Windows 2000 oleaut32 routines.

  ExOleaut cannot import the oleaut32 entry points it extends by name: in
  the augmented oleaut32 those names ARE the forwarders to ExOleaut. The
  augmentation (tools/augment_sysrepl_office.py, OLEAUT32_REDIRECTS) keeps
  every redirected original at an ordinal-only alias, ordinals 1100 and up in
  the order of EX_OLEAUT_NATIVE_ROUTINE (exoleaut_private.h); the resolver
  looks each one up by that ordinal. Ordinal-only aliases add nothing to
  oleaut32's export name table, so the import hints compiled into the
  system's binaries stay valid.

  On an oleaut32 that does not redirect (a plain Windows 2000, where ExOleaut
  is only reached through the new entry points), there are no aliases and the
  names themselves are the genuine routines; the resolver then uses the
  names. The one unsafe mix -- a name that forwards here but no alias -- is
  detected (the name resolves into this module's own image) and refused, so a
  call can never recurse into itself.

  The routines that are never redirected (VarParseNumFromStr, the SafeArray
  primitives, ...) are simply looked up by name.

  oleaut32 is matched by module name only (never by path), so this works on
  every language edition of Windows 2000 and wherever Windows is installed.

  WHEN THE ROUTINES ARE RESOLVED
  ------------------------------
  All of them once, when the module is attached to a process
  (ExOleautNativeInitialize, from DllEntry). ExOleaut is loaded because
  oleaut32's forwarders lead to it, so oleaut32 is already mapped then, and
  the loader lock the lookups need is already held by the attaching thread.
  Resolving later, on a thread's first call, would take the loader lock
  from inside SysAllocString or VariantClear -- routines Windows 2000 runs
  without it -- and a thread that holds the lock in a DllMain while waiting
  for that thread would deadlock. A routine that could not be resolved at
  attach time (oleaut32 not mapped yet, which the forwarders make
  impossible in practice) is still resolved on first use.
===========================================================================*/
#include "exoleaut_private.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName);
__declspec(dllimport) LONG    WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                                LONG comparand);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);

/* Each routine's oleaut32 export name, indexed by EX_OLEAUT_NATIVE_ROUTINE. */
static const char *const NativeRoutineNames[ExOleautNativeRoutineCount] = {
    "VariantClear", "VariantCopy", "VariantCopyInd", "VariantChangeType", "VariantChangeTypeEx",
    "SafeArrayCreate", "SafeArrayCreateEx", "SafeArrayCreateVector", "SafeArrayCreateVectorEx",
    "SafeArrayDestroy", "SafeArrayDestroyData", "SafeArrayCopy", "SafeArrayCopyData",
    "SafeArrayPutElement", "SafeArrayGetElement", "SafeArrayRedim",
    "SysAllocString", "SysAllocStringLen", "SysAllocStringByteLen", "SysReAllocString",
    "SysReAllocStringLen", "SysFreeString", "DispCallFunc",
    /* not redirected */
    "VarParseNumFromStr", "VarR8FromCy", "VarCyFromR8",
    "SafeArrayLock", "SafeArrayUnlock", "SafeArrayPtrOfIndex", "SafeArrayAllocDescriptorEx",
    "SafeArrayAllocDescriptor", "SafeArrayAllocData", "SafeArrayGetVartype", "SysStringByteLen",
};

/* Resolution state per routine. A routine resolves to the same address in
   every thread, so concurrent first calls may each look it up; one of them
   (elected by an interlocked compare-exchange) records the result, and the
   interlocked store of the final state publishes the address with it. */
#define NATIVE_UNRESOLVED   0
#define NATIVE_RECORDING    1
#define NATIVE_RESOLVED     2
#define NATIVE_UNREACHABLE  3

static LONG volatile g_nativeState[ExOleautNativeRoutineCount];
static void         *g_nativeAddress[ExOleautNativeRoutineCount];
static HMODULE       g_thisModule;      /* set at process attach */

static const WCHAR OleautName[] = { 'o','l','e','a','u','t','3','2','.','d','l','l', 0 };

/* This module's own image range, from its PE header (the module handle is
   its base address). */
static BOOL IsInsideThisModule(const void *address)
{
    static const WCHAR ourName[] = { 'E','x','O','l','e','a','u','t','.','d','l','l', 0 };
    const BYTE *base = (const BYTE *)(g_thisModule != NULL ? g_thisModule : GetModuleHandleW(ourName));
    ULONG headerOffset, imageSize;
    if (base == NULL || address == NULL) return FALSE;
    headerOffset = *(const ULONG *)(base + 0x3C);                  /* IMAGE_DOS_HEADER.e_lfanew   */
    imageSize    = *(const ULONG *)(base + headerOffset + 0x50);   /* OptionalHeader.SizeOfImage  */
    return (const BYTE *)address >= base && (const BYTE *)address < base + imageSize;
}

/* The routine's address in the mapped oleaut32 (`oleaut`), or NULL. */
static void *LookUpNativeRoutine(HMODULE oleaut, EX_OLEAUT_NATIVE_ROUTINE routine)
{
    void *found = NULL;

    /* 1. A redirected routine: the ordinal-only alias of the untouched
          original (augmented oleaut32). */
    if (routine < ExOleautRedirectedRoutineCount)
        found = (void *)GetProcAddress(oleaut,
                    (LPCSTR)(ULONG_PTR)(EX_OLEAUT_FIRST_ALIAS_ORDINAL + (DWORD)routine));

    /* 2. Otherwise the name -- unless it leads back into this module, which
          means an oleaut32 that forwards the name without its alias. */
    if (found == NULL) {
        found = (void *)GetProcAddress(oleaut, NativeRoutineNames[routine]);
        if (IsInsideThisModule(found)) found = NULL;
    }
    return found;
}

/* Record a lookup's result once (one thread wins; the interlocked store of
   the final state publishes the address with it). */
static void RecordNativeRoutine(EX_OLEAUT_NATIVE_ROUTINE routine, void *address)
{
    if (InterlockedCompareExchange(&g_nativeState[routine], NATIVE_RECORDING, NATIVE_UNRESOLVED) ==
        NATIVE_UNRESOLVED) {
        g_nativeAddress[routine] = address;
        InterlockedExchange(&g_nativeState[routine], address != NULL ? NATIVE_RESOLVED : NATIVE_UNREACHABLE);
    }
}

void *ExOleautNativeRoutine(EX_OLEAUT_NATIVE_ROUTINE routine)
{
    LONG state;
    HMODULE oleaut;
    void *address;

    if ((unsigned)routine >= (unsigned)ExOleautNativeRoutineCount) return NULL;
    state = InterlockedCompareExchange(&g_nativeState[routine], NATIVE_UNRESOLVED, NATIVE_UNRESOLVED);
    if (state == NATIVE_RESOLVED)    return g_nativeAddress[routine];
    if (state == NATIVE_UNREACHABLE) return NULL;

    /* Not resolved at attach time: oleaut32 was not mapped then (a program
       that called one of our exports directly, before touching oleaut32). */
    oleaut = GetModuleHandleW(OleautName);
    if (oleaut == NULL) oleaut = LoadLibraryW(OleautName);
    address = oleaut != NULL ? LookUpNativeRoutine(oleaut, routine) : NULL;
    RecordNativeRoutine(routine, address);
    return address;
}

void ExOleautNativeInitialize(HMODULE thisModule)
{
    HMODULE oleaut;
    int routine;

    g_thisModule = thisModule;
    /* Inside DllMain: find, never load (the loader lock is held). */
    oleaut = GetModuleHandleW(OleautName);
    if (oleaut == NULL) return;
    for (routine = 0; routine < ExOleautNativeRoutineCount; routine++)
        RecordNativeRoutine((EX_OLEAUT_NATIVE_ROUTINE)routine,
                            LookUpNativeRoutine(oleaut, (EX_OLEAUT_NATIVE_ROUTINE)routine));
}
