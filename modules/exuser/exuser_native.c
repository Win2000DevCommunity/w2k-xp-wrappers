/*===========================================================================
  exuser_native.c -- find Windows 2000's own user32 routines behind the
                     exports the augmented user32.dll repoints at ExUser
                     (see exuser_native.h for the contract).
===========================================================================*/
#include "exuser_native.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);

extern HINSTANCE g_exUserInstance;      /* exuser.c: this module, set at process attach */

/* user32's names, in the order of EX_NATIVE_USER32_ROUTINE: used on a user32
   that does not repoint them (the name is then the original itself). The
   array takes its size from its names; the check below it refuses to compile
   when a routine added to EX_NATIVE_USER32_ROUTINE has no name here. */
static const char *const kUser32RoutineNames[] = {
    "SetLayeredWindowAttributes",
    "CreateWindowExW",
    "CreateWindowExA",
    "GetWindowLongW",
    "GetWindowLongA",
    "SetWindowLongW",
    "SetWindowLongA",
    "GetWindowInfo",
    "SetParent",
    "RegisterClassW",
    "RegisterClassA",
    "RegisterClassExW",
    "RegisterClassExA",
    "UnregisterClassW",
    "UnregisterClassA",
    "GetClassInfoW",
    "GetClassInfoA",
    "GetClassInfoExW",
    "GetClassInfoExA",
    "GetClassLongW",
    "GetClassLongA",
    "SetClassLongW",
    "SetClassLongA",
    "SystemParametersInfoW",
    "SystemParametersInfoA",
    "CreateIconIndirect",
    "GetClassNameW",
    "GetClassNameA",
    "RealGetWindowClassW",
    "RealGetWindowClassA",
    "RealGetWindowClass",
    "GetClassWord",
    "FindWindowW",
    "FindWindowA",
    "FindWindowExW",
    "FindWindowExA",
    "CreateDialogParamW",
    "CreateDialogParamA",
    "CreateDialogIndirectParamW",
    "CreateDialogIndirectParamA",
    "CreateDialogIndirectParamAorW",
    "DialogBoxParamW",
    "DialogBoxParamA",
    "DialogBoxIndirectParamW",
    "DialogBoxIndirectParamA",
    "DialogBoxIndirectParamAorW",
    "GetQueueStatus",
    "PeekMessageW",
    "PeekMessageA",
    "MsgWaitForMultipleObjects",
    "MsgWaitForMultipleObjectsEx",
    "SetWindowsHookExW",
    "SetWindowsHookExA",
    "UnhookWindowsHookEx",
    "UnhookWindowsHook",
    "PrivateExtractIconsW",
    "PrivateExtractIconExW",
    "PrivateExtractIconsA",
    "PrivateExtractIconExA",
};
typedef char kUser32RoutineNamesMatchTheEnumeration[
    (sizeof(kUser32RoutineNames) / sizeof(kUser32RoutineNames[0]) == ExNativeUser32RoutineCount) ? 1 : -1];

/* The routines found so far (an address is the same in every thread). */
static FARPROC volatile g_nativeRoutines[ExNativeUser32RoutineCount];

/* Does `address` lie inside this module's own image? A user32 name that
   resolves there is ExUser's function, not Windows 2000's. */
static BOOL InsideExUser(FARPROC address)
{
    const BYTE *image = (const BYTE *)g_exUserInstance;
    const BYTE *peHeader;
    DWORD sizeOfImage;
    if (image == NULL || address == NULL) return FALSE;
    peHeader = image + *(const LONG *)(image + 0x3C);           /* IMAGE_DOS_HEADER.e_lfanew */
    sizeOfImage = *(const DWORD *)(peHeader + 0x50);            /* IMAGE_OPTIONAL_HEADER32.SizeOfImage */
    return (const BYTE *)address >= image && (const BYTE *)address < image + sizeOfImage;
}

FARPROC ExUserNativeRoutine(EX_NATIVE_USER32_ROUTINE which)
{
    static const WCHAR user32Name[] = { 'u','s','e','r','3','2','.','d','l','l', 0 };
    HMODULE user32;
    FARPROC found;

    if ((unsigned)which >= (unsigned)ExNativeUser32RoutineCount) return NULL;
    if (g_nativeRoutines[which] != NULL) return g_nativeRoutines[which];
    user32 = GetModuleHandleW(user32Name);
    if (user32 == NULL) return NULL;
    found = GetProcAddress(user32, (LPCSTR)(ULONG_PTR)(EX_NATIVE_USER32_FIRST_ALIAS_ORDINAL + (DWORD)which));
    if (found == NULL || InsideExUser(found)) {
        found = GetProcAddress(user32, kUser32RoutineNames[which]);
        /* the name leads back here: a redirecting user32 without its alias */
        if (InsideExUser(found)) found = NULL;
    }
    if (found != NULL) InterlockedExchange((LONG volatile *)&g_nativeRoutines[which], (LONG)(ULONG_PTR)found);
    return found;
}
