/*===========================================================================
  exshell_native.c -- find Windows 2000's own shell32 routines behind the
                      exports the augmented shell32.dll repoints at ExShell
                      (see exshell_native.h for the contract).
===========================================================================*/
#include "exshell_native.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);

/* shell32's names, in the order of EX_NATIVE_SHELL32_ROUTINE: used on a
   shell32 that does not repoint them (the name is then the original itself).
   The array takes its size from its names; the check below it refuses to
   compile when a routine added to EX_NATIVE_SHELL32_ROUTINE has no name. */
static const char *const kShell32RoutineNames[] = {
    "SHGetDesktopFolder",
    "SHBindToParent",
};
typedef char kShell32RoutineNamesMatchTheEnumeration[
    (sizeof(kShell32RoutineNames) / sizeof(kShell32RoutineNames[0]) == ExNativeShell32RoutineCount) ? 1 : -1];

/* The routines found so far, with the shell32 they were found in: shell32 can
   be unloaded and mapped again elsewhere by a program that loads it itself. */
static FARPROC volatile g_nativeRoutines[ExNativeShell32RoutineCount];
static HMODULE volatile g_nativeShell32;

/* Does `address` lie inside this module's own image? A shell32 name that
   resolves there is ExShell's function, not Windows 2000's. */
static BOOL InsideExShell(FARPROC address)
{
    const BYTE *image = (const BYTE *)g_exShellInstance;
    const BYTE *peHeader;
    DWORD sizeOfImage;
    if (image == NULL || address == NULL) return FALSE;
    peHeader = image + *(const LONG *)(image + 0x3C);           /* IMAGE_DOS_HEADER.e_lfanew */
    sizeOfImage = *(const DWORD *)(peHeader + 0x50);            /* IMAGE_OPTIONAL_HEADER32.SizeOfImage */
    return (const BYTE *)address >= image && (const BYTE *)address < image + sizeOfImage;
}

FARPROC ExShellNativeRoutine(EX_NATIVE_SHELL32_ROUTINE which)
{
    static const WCHAR shell32Name[] = { 's','h','e','l','l','3','2','.','d','l','l', 0 };
    HMODULE shell32;
    FARPROC found;
    ULONG i;

    if ((unsigned)which >= (unsigned)ExNativeShell32RoutineCount) return NULL;
    shell32 = GetModuleHandleW(shell32Name);
    if (shell32 == NULL) return NULL;
    if (shell32 != g_nativeShell32) {
        /* A shell32 not seen before: what was found in another is stale. */
        for (i = 0; i < (ULONG)ExNativeShell32RoutineCount; i++)
            InterlockedExchange((LONG volatile *)&g_nativeRoutines[i], 0);
        InterlockedExchange((LONG volatile *)&g_nativeShell32, (LONG)(ULONG_PTR)shell32);
    }
    if (g_nativeRoutines[which] != NULL) return g_nativeRoutines[which];
    found = GetProcAddress(shell32, (LPCSTR)(ULONG_PTR)(EX_NATIVE_SHELL32_FIRST_ALIAS_ORDINAL + (DWORD)which));
    if (found == NULL || InsideExShell(found)) {
        found = GetProcAddress(shell32, kShell32RoutineNames[which]);
        /* the name leads back here: a redirecting shell32 without its alias */
        if (InsideExShell(found)) found = NULL;
    }
    if (found != NULL) InterlockedExchange((LONG volatile *)&g_nativeRoutines[which], (LONG)(ULONG_PTR)found);
    return found;
}
