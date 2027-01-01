/*===========================================================================
  excomctl.c -- ExComctl.dll, the comctl32.dll extension module of ExWrapper.

  TWO THINGS ARE HERE
  -------------------
  1. Windows 2000's own functions under Windows XP's names. ExComctl's exports
     (excomctl.def) are forwarders to Windows 2000's comctl32.dll -- the DPA and
     DSA dynamic arrays, Str_SetPtrW, the window subclassing functions and the
     MRU lists, by the ordinals comctl32 has always exported them under.

     Windows 2000's comctl32.dll (5.81: 3502.6601 with Update Rollup 1, 4916.400
     with Internet Explorer 6 SP1) contains every one of these functions -- the
     same 179 exports, at the same ordinals, as Windows XP's system comctl32.dll
     (5.82.2900.5512). What Windows XP added is NAMES: it exports 25 of them by
     name (SetWindowSubclass is ordinal 410 on both systems), and programs
     written for XP look them up by name -- Office 2010's MSO.DLL calls
     GetProcAddress(comctl32, "SetWindowSubclass") for every window it
     subclasses. ExWrapper's augmented comctl32.dll exports those names itself,
     pointing at its own functions (tools/augment_sysrepl_office.py
     ORDINAL_NAMES), exactly as Windows XP's DLL is laid out;
     test/xpnamestest.c gives the same answers on both systems.

     An earlier ExComctl carried its own implementations of these functions,
     written on the belief that Windows 2000's comctl32 lacked them. It does not
     lack them, and a second implementation in a process is a hazard: a window
     subclassed through one SetWindowSubclass and passed on with the other's
     DefSubclassProc, a DPA created by one and sorted by the other, would break.
     So ExComctl forwards every name to comctl32 itself. (GetWindowSubclass,
     ordinal 411, is forwarded too: Windows XP's system comctl32 leaves that one
     unnamed, so the augmented comctl32 does as well.)

  2. Image lists both libraries of common controls can use: Windows 2000's
     comctl32.dll 5.81, which its shell uses, and Common Controls 6.0, which
     programs for Windows XP ask for. excomctl_imagelists.h tells it all.

     ExKernel loads this module into every program comctl32.dll is in, and calls
     ExComctlStartup when the program starts and after each DLL it loads
     (modules/exkernel/exkernel_moduleparts.c).
===========================================================================*/
#include "excomctl_imagelists.h"

__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);

/* Windows XP's functions of ntdll.dll, in ExNtdll. */
typedef VOID (WINAPI *LOADED_MODULE_CALLBACK)(PVOID entry, PVOID context, BOOLEAN *stop);
__declspec(dllimport) NTSTATUS WINAPI LdrEnumerateLoadedModules(ULONG reserved, LOADED_MODULE_CALLBACK callback, PVOID context);
__declspec(dllimport) NTSTATUS WINAPI LdrLockLoaderLock(ULONG flags, ULONG *disposition, ULONG *cookie);
__declspec(dllimport) NTSTATUS WINAPI LdrUnlockLoaderLock(ULONG flags, ULONG cookie);

#define DLL_PROCESS_ATTACH_  1

/* The compiler copies larger structures with this one; there is no C runtime
   here. */
void *memcpy(void *target, const void *source, unsigned int bytes)
{
    unsigned int i;
    for (i = 0; i < bytes; i++) ((volatile BYTE *)target)[i] = ((const BYTE *)source)[i];
    return target;
}

/*---------------------------------------------------------------------------
  Both are called comctl32.dll. Windows XP's has the function that asks a list
  for an interface.
---------------------------------------------------------------------------*/
#define LIBRARIES_LOOKED_AT  8

typedef struct LOADED_LIBRARIES {
    HMODULE Module[LIBRARIES_LOOKED_AT];
    ULONG   Count;
} LOADED_LIBRARIES;

static const WCHAR kLibraryName[] = { 'c','o','m','c','t','l','3','2','.','d','l','l' };

/* Called with the loader lock held: no more than a look at the entry. */
static VOID WINAPI NoteLibrary(PVOID entry, PVOID context, BOOLEAN *stop)
{
    LOADED_LIBRARIES *libraries = (LOADED_LIBRARIES *)context;
    HMODULE module = *(const HMODULE *)((const BYTE *)entry + 0x18);                  /* LDR_DATA_TABLE_ENTRY.DllBase     */
    USHORT nameBytes = *(const USHORT *)((const BYTE *)entry + 0x2C);                 /* .BaseDllName, a UNICODE_STRING   */
    const WCHAR *name = *(const WCHAR *const *)((const BYTE *)entry + 0x30);
    ULONG at;

    if (nameBytes != sizeof(kLibraryName)) return;
    for (at = 0; at < sizeof(kLibraryName) / sizeof(WCHAR); at++) {
        WCHAR letter = name[at];
        if (letter >= 'A' && letter <= 'Z') letter = (WCHAR)(letter + ('a' - 'A'));
        if (letter != kLibraryName[at]) return;
    }
    libraries->Module[libraries->Count++] = module;
    if (libraries->Count == LIBRARIES_LOOKED_AT) *stop = TRUE;
}

static void FindLibraries(HMODULE *windows2000s, HMODULE *windowsXps)
{
    LOADED_LIBRARIES libraries;
    ULONG index;

    *windows2000s = *windowsXps = NULL;
    libraries.Count = 0;
    LdrEnumerateLoadedModules(0, NoteLibrary, &libraries);
    for (index = 0; index < libraries.Count; index++) {
        HMODULE *found = GetProcAddress(libraries.Module[index], "HIMAGELIST_QueryInterface") != NULL ? windowsXps : windows2000s;
        if (*found == NULL) *found = libraries.Module[index];
    }
}

FARPROC ExComctlWindowsXpsFunction(LPCSTR name)
{
    HMODULE windows2000s, windowsXps;
    FindLibraries(&windows2000s, &windowsXps);
    return windowsXps != NULL ? GetProcAddress(windowsXps, name) : NULL;
}

/*---------------------------------------------------------------------------
  Windows 2000's functions.
---------------------------------------------------------------------------*/
EXCOMCTL_FUNCTIONS g_windows2000s;

static const LPCSTR kFunctionNames[] = {                    /* in the order of EXCOMCTL_FUNCTIONS */
    "ImageList_Add", "ImageList_ReplaceIcon", "ImageList_SetOverlayImage", "ImageList_Replace", "ImageList_AddMasked",
    "ImageList_DrawIndirect", "ImageList_Remove", "ImageList_GetIcon", "ImageList_GetImageInfo", "ImageList_Copy",
    "ImageList_Merge", "ImageList_Duplicate", "ImageList_SetIconSize", "ImageList_SetImageCount", "ImageList_SetBkColor",
    "ImageList_BeginDrag", "ImageList_EndDrag", "ImageList_DragEnter", "ImageList_DragLeave", "ImageList_DragMove",
    "ImageList_SetDragCursorImage", "ImageList_DragShowNolock", "ImageList_GetDragImage", "ImageList_GetFlags",
    "ImageList_SetFlags", "ImageList_Read", "ImageList_Write", "ImageList_Create", "ImageList_Destroy"
};
typedef char EveryFunctionHasItsName[sizeof(g_windows2000s) / sizeof(FARPROC) == sizeof(kFunctionNames) / sizeof(kFunctionNames[0]) ? 1 : -1];

static BOOL FindFunctions(HMODULE windows2000s)
{
    FARPROC *functions = (FARPROC *)&g_windows2000s;
    ULONG index;
    for (index = 0; index < sizeof(kFunctionNames) / sizeof(kFunctionNames[0]); index++) {
        functions[index] = GetProcAddress(windows2000s, kFunctionNames[index]);
        if (functions[index] == NULL) return FALSE;
    }
    return TRUE;
}

/* The interfaces of its lists use the library as long as the program runs. */
static void KeepLibrary(HMODULE library)
{
    ULONG cookie;
    if (LdrLockLoaderLock(0, NULL, &cookie) < 0) return;
    ExCorePinModuleForProcessLifetime(library);
    LdrUnlockLoaderLock(0, cookie);
}

/*---------------------------------------------------------------------------
  The start, which comes after every DLL the program loads.
---------------------------------------------------------------------------*/
VOID WINAPI ExComctlStartup(HMODULE oneOfThem)
{
    static BOOL areTogether;
    HMODULE windows2000s, windowsXps;

    (void)oneOfThem;
    if (areTogether) return;
    FindLibraries(&windows2000s, &windowsXps);
    if (windows2000s == NULL) return;
    ExComctlGiveListsFronts(windows2000s);
    if (windowsXps == NULL || !FindFunctions(windows2000s)) return;
    KeepLibrary(windows2000s);
    areTogether = ExComctlMarkLists();
}

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH_) {
        ExCorePinModuleForProcessLifetime((HMODULE)instance);           /* comctl32.dll's imports come here */
        ExComctlPrepareFronts();
    }
    return TRUE;
}
