/*===========================================================================
  excrypt.c -- ExCrypt, the crypt32.dll (CryptoAPI support library)
               extension module for Windows 2000.

  Windows XP's crypt32 (5.131.2600.5512) differs from Windows 2000's
  (5.131.2195, Update Rollup 1: 5.131.2195.6926) in ways programs written
  for XP rely on. ExCrypt supplies XP's behaviour, reverse-engineered from
  XP's crypt32; the augmented crypt32 that ExWrapper installs reaches it:

    * CryptProtectData -- XP made the description optional. Windows 2000
      refuses a NULL description with ERROR_INVALID_PARAMETER (Microsoft's
      documentation: "Windows 2000: This parameter is required and cannot be
      set to NULL"); XP stores an empty one. SharePoint Workspace protects
      its new account's secrets with a NULL description, and on Windows 2000
      its account wizard ends in "An account could not be created."
      (excrypt_dpapi.c).
    * CryptBinaryToStringA/W, CryptStringToBinaryA/W -- the conversions
      between binary data and text (Base64 with or without PEM headers, hex
      dumps) XP added. Office 2010's MSO.DLL, which every Office application
      loads, imports the Unicode pair through its delay-load table
      (excrypt_strings.c).

  HOW PROGRAMS REACH THESE ENTRY POINTS
  -------------------------------------
  The augmented crypt32 (tools/augment_sysrepl_office.py, CRYPT32_*)
  forwards the new names and the redirected exports here, so every program
  and DLL that imports them -- statically, through a delay-load table or
  with GetProcAddress -- gets XP's behaviour. Each genuine Windows 2000 routine
  stays at an ordinal-only alias of crypt32 (1100 and up, in the order of
  EX_NATIVE_CRYPT32_ROUTINE), which adds no name to crypt32's export table;
  this module calls the genuine routines through those aliases.

  On a crypt32 that does not redirect (a plain Windows 2000, where this
  module is only reached when a program loads it itself), there are no
  aliases and the names themselves are the genuine routines; the resolver
  then uses the names. The one unsafe mix -- a name that forwards here but
  no alias -- is detected (the name resolves into this module's own image)
  and refused, so a call can never recurse into itself.

  crypt32 is matched by module name only (never by path), so this works on
  every language edition of Windows 2000 and wherever Windows is installed.

  WHEN THE GENUINE ROUTINES ARE RESOLVED
  --------------------------------------
  All of them once, when the module is attached to a process
  (ExCryptNativeInitialize, from DllEntry). ExCrypt is loaded because
  crypt32's forwarders lead to it, so crypt32 is already mapped then, and
  the loader lock the lookups need is already held by the attaching thread.
  Resolving on a thread's first call instead would take the loader lock
  from inside a crypt32 call, which Windows 2000 makes without it -- and a
  thread holding the lock in a DllMain while waiting for that thread would
  deadlock. A routine that could not be resolved at attach time (crypt32
  not mapped yet: a program that loaded ExCrypt itself) is resolved on
  first use.
===========================================================================*/
#include "excrypt_private.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName);
__declspec(dllimport) LONG    WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                                LONG comparand);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);

/* Each redirected routine's crypt32 export name, indexed by
   EX_NATIVE_CRYPT32_ROUTINE (used only where crypt32 does not forward it). */
static const char *const NativeRoutineNames[ExNativeCrypt32RoutineCount] = {
    "CryptProtectData",
};

/* Resolution state per routine. A routine resolves to the same address in
   every thread, so concurrent first calls may each look it up; one of them
   (elected by an interlocked compare-exchange) records the result, and the
   interlocked store of the final state publishes the address with it. */
#define NATIVE_UNRESOLVED   0
#define NATIVE_RECORDING    1
#define NATIVE_RESOLVED     2
#define NATIVE_UNREACHABLE  3

static LONG volatile g_nativeState[ExNativeCrypt32RoutineCount];
static void         *g_nativeAddress[ExNativeCrypt32RoutineCount];
static HMODULE       g_thisModule;      /* set at process attach */

static const WCHAR Crypt32Name[] = { 'c','r','y','p','t','3','2','.','d','l','l', 0 };

/* This module's own image range, from its PE header (the module handle is
   its base address). */
static BOOL IsInsideThisModule(const void *address)
{
    static const WCHAR ourName[] = { 'E','x','C','r','y','p','t','.','d','l','l', 0 };
    const BYTE *base = (const BYTE *)(g_thisModule != NULL ? g_thisModule : GetModuleHandleW(ourName));
    ULONG headerOffset, imageSize;
    if (base == NULL || address == NULL) return FALSE;
    headerOffset = *(const ULONG *)(base + 0x3C);                  /* IMAGE_DOS_HEADER.e_lfanew  */
    imageSize    = *(const ULONG *)(base + headerOffset + 0x50);   /* OptionalHeader.SizeOfImage */
    return (const BYTE *)address >= base && (const BYTE *)address < base + imageSize;
}

/* The routine's address in the mapped crypt32, or NULL. */
static void *LookUpNativeRoutine(HMODULE crypt32, EX_NATIVE_CRYPT32_ROUTINE routine)
{
    /* 1. The ordinal-only alias of the untouched original (augmented crypt32). */
    void *found = (void *)GetProcAddress(crypt32,
                      (LPCSTR)(ULONG_PTR)(EX_CRYPT32_FIRST_ALIAS_ORDINAL + (DWORD)routine));

    /* 2. No alias: a crypt32 that does not forward the name, whose name IS
          the genuine routine -- unless the name leads back into this module,
          which means a forwarding crypt32 without its aliases. */
    if (found == NULL) {
        found = (void *)GetProcAddress(crypt32, NativeRoutineNames[routine]);
        if (IsInsideThisModule(found)) found = NULL;
    }
    return found;
}

/* Record a lookup's result once (one thread wins; the interlocked store of
   the final state publishes the address with it). */
static void RecordNativeRoutine(EX_NATIVE_CRYPT32_ROUTINE routine, void *address)
{
    if (InterlockedCompareExchange(&g_nativeState[routine], NATIVE_RECORDING, NATIVE_UNRESOLVED) ==
        NATIVE_UNRESOLVED) {
        g_nativeAddress[routine] = address;
        InterlockedExchange(&g_nativeState[routine], address != NULL ? NATIVE_RESOLVED : NATIVE_UNREACHABLE);
    }
}

void *ExCryptNativeRoutine(EX_NATIVE_CRYPT32_ROUTINE routine)
{
    LONG state;
    HMODULE crypt32;
    void *address;

    if ((unsigned)routine >= (unsigned)ExNativeCrypt32RoutineCount) return NULL;
    state = InterlockedCompareExchange(&g_nativeState[routine], NATIVE_UNRESOLVED, NATIVE_UNRESOLVED);
    if (state == NATIVE_RESOLVED)    return g_nativeAddress[routine];
    if (state == NATIVE_UNREACHABLE) return NULL;

    /* Not resolved at attach time: crypt32 was not mapped then. */
    crypt32 = GetModuleHandleW(Crypt32Name);
    if (crypt32 == NULL) crypt32 = LoadLibraryW(Crypt32Name);
    address = crypt32 != NULL ? LookUpNativeRoutine(crypt32, routine) : NULL;
    RecordNativeRoutine(routine, address);
    return address;
}

void ExCryptNativeInitialize(HMODULE thisModule)
{
    HMODULE crypt32;
    int routine;

    g_thisModule = thisModule;
    /* Inside DllMain: find, never load (the loader lock is held). */
    crypt32 = GetModuleHandleW(Crypt32Name);
    if (crypt32 == NULL) return;
    for (routine = 0; routine < ExNativeCrypt32RoutineCount; routine++)
        RecordNativeRoutine((EX_NATIVE_CRYPT32_ROUTINE)routine,
                            LookUpNativeRoutine(crypt32, (EX_NATIVE_CRYPT32_ROUTINE)routine));
}

/*===========================================================================
  DllEntry -- at process attach, resolve the genuine crypt32 routines once
  (see "WHEN THE GENUINE ROUTINES ARE RESOLVED" above).
===========================================================================*/
#define DLL_PROCESS_ATTACH 1

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) ExCryptNativeInitialize((HMODULE)instance);
    return TRUE;
}
