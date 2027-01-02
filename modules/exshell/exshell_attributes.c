/*===========================================================================
  exshell_attributes.c -- Windows XP's SFGAO_STREAM: a folder of the file
                          system is not a stream.

  WHAT DIFFERS
  ------------
  IShellFolder::GetAttributesOf reports what an item is. Bit 0x00400000 was
  SFGAO_CANMONIKER in Windows 2000 ("can be bound with a moniker") and its
  shell sets it on every item of the file system, folders included:
      Windows 2000  C:\WINNT 0x70400177   C:\ 0x20400000   notepad.exe 0x40400177
  Windows XP gave the bit a new meaning, SFGAO_STREAM (with SFGAO_HASSTORAGE,
  the same value): the item is a stream, BindToObject/BindToStorage give it an
  IStream -- a file, or a file that is also a folder (a .zip). Its shell sets
  it on files and never on plain folders:
      Windows XP    C:\WINDOWS 0x7080017F  C:\ 0x20000000   notepad.exe 0x40400177
  (both measured with the desktop's ParseDisplayName and the parent folder's
  GetAttributesOf, asked for SFGAO_FOLDER | SFGAO_STREAM).

  A program written for Windows XP that asks for SFGAO_FOLDER | SFGAO_STREAM
  to tell a real folder from a file that browses like one therefore takes
  every folder of Windows 2000 for a file. Adobe's ZFile library does so
  (Bridge CS4, the CS4 applications' shared code: a "real folder" is FOLDER
  and not STREAM), and appends a child name to such a "file" as a sibling:
  Bridge looked for its embedded MySQL server's files in
  C:\Program Files\Adobe\db_support instead of ...\Adobe Bridge CS4\
  db_support, its cache database never started, and the browser window opened
  with no folder to show and stopped at once.

  HERE
  ----
  The augmented shell32 sends SHGetDesktopFolder and SHBindToParent -- the two
  ways a program reaches the shell's folder objects -- to this file, keeping
  Windows 2000's routines at ordinal-only aliases (exshell_native.h). Before
  the first folder is handed out, the GetAttributesOf method of each folder
  class a file-system item can be asked through -- the desktop, My Computer
  (drive roots), a file-system folder, My Documents -- is pointed at a routine
  here that calls Windows 2000's method and, when the answer has SFGAO_FOLDER,
  clears 0x00400000: Windows XP's answer. Files keep the bit (Windows XP sets
  SFGAO_STREAM on them too). The classes are reached through the shell's own
  interfaces, so the shell32 of any Windows 2000 language and service pack is
  served without an address of its own; the method table is changed in this
  process's memory only, never in shell32.dll.

  WHO GETS WHICH ANSWER
  ---------------------
  Windows 2000's own components keep Windows 2000's bit, CANMONIKER, which
  they may rely on: a call made from a module of the Windows directory gets
  Windows 2000's answer unchanged. Every other module -- the programs, and
  ExShell's own Windows XP interfaces (its Shell Item answers GetAttributes
  through these methods) -- gets Windows XP's. A folder class Windows 2000
  wraps around a file-system folder for its own components answers for them
  as before.

  Windows XP also adds SFGAO_STORAGE and SFGAO_STORAGEANCESTOR to folders;
  they promise IStorage access Windows 2000's folders do not give, and are not
  added.
===========================================================================*/
#include "exshell_internal.h"
#include "exshell_native.h"

__declspec(dllimport) SIZE_T WINAPI VirtualQuery(LPCVOID address, MEMORY_BASIC_INFORMATION *information,
                                                 SIZE_T length);
__declspec(dllimport) BOOL   WINAPI VirtualProtect(PVOID address, SIZE_T size, DWORD newProtect,
                                                   DWORD *oldProtect);
__declspec(dllimport) DWORD  WINAPI GetModuleFileNameW(HMODULE module, LPWSTR path, DWORD size);
__declspec(dllimport) UINT   WINAPI GetSystemWindowsDirectoryW(LPWSTR path, UINT size);
__declspec(dllimport) int    WINAPI CompareStringW(DWORD locale, DWORD flags, LPCWSTR first, int firstLength,
                                                   LPCWSTR second, int secondLength);
__declspec(dllimport) LONG   WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) LONG   WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                               LONG comparand);
__declspec(dllimport) VOID   WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) DWORD  WINAPI GetCurrentThreadId(void);
__declspec(dllimport) DWORD  WINAPI GetTickCount(void);

#define EXSH_SFGAO_FOLDER          0x20000000u
#define EXSH_SFGAO_STREAM          0x00400000u   /* Windows 2000: SFGAO_CANMONIKER */
#define EXSH_PAGE_READWRITE        0x04u
#define EXSH_LOCALE_SYSTEM_DEFAULT 0x0800u
#define EXSH_NORM_IGNORECASE       0x00000001u
#define EXSH_CSTR_EQUAL            2
#define EXSH_MAX_PATH              260

typedef HRESULT (WINAPI *PFN_GetAttributesOf)(EXSH_SHELLFOLDER *folder, UINT count, LPCITEMIDLIST *items,
                                             ULONG *attributes);
typedef HRESULT (WINAPI *PFN_NativeSHGetDesktopFolder)(EXSH_SHELLFOLDER **desktop);
typedef HRESULT (WINAPI *PFN_NativeSHBindToParent)(LPCITEMIDLIST pidl, EX_REFGUID riid, void **ppv,
                                                  LPCITEMIDLIST *last);

/*---------------------------------------------------------------------------
  Whether a caller is one of Windows 2000's own components: its module's
  file lies under the Windows directory (GetSystemWindowsDirectoryW: the
  system's, also under Terminal Services; never a fixed name). ExShell itself
  is not: its Windows XP interfaces want Windows XP's answer. The verdicts are
  kept per module, in a small table that a spin lock guards (a lookup is a
  handful of instructions; GetAttributesOf is called very often).
---------------------------------------------------------------------------*/
#define EXSH_MODULE_VERDICTS 32

typedef struct _EXSH_MODULE_VERDICT {
    HMODULE module;
    BOOL    windowsComponent;
} EXSH_MODULE_VERDICT;

static EXSH_MODULE_VERDICT g_moduleVerdicts[EXSH_MODULE_VERDICTS];
static ULONG               g_moduleVerdictCount, g_nextVerdictToReplace;
static LONG volatile       g_moduleVerdictLock;

static BOOL ModuleIsWindowsComponent(HMODULE module)
{
    WCHAR windowsDirectory[EXSH_MAX_PATH], modulePath[EXSH_MAX_PATH];
    UINT  directoryLength;
    DWORD pathLength;

    directoryLength = GetSystemWindowsDirectoryW(windowsDirectory, EXSH_MAX_PATH);
    if (directoryLength == 0 || directoryLength >= EXSH_MAX_PATH) return FALSE;
    if (windowsDirectory[directoryLength - 1] == L'\\') directoryLength--;   /* a root ("X:\") */
    pathLength = GetModuleFileNameW(module, modulePath, EXSH_MAX_PATH);
    if (pathLength <= directoryLength || pathLength >= EXSH_MAX_PATH) return FALSE;
    return modulePath[directoryLength] == L'\\' &&
           CompareStringW(EXSH_LOCALE_SYSTEM_DEFAULT, EXSH_NORM_IGNORECASE, modulePath, (int)directoryLength,
                          windowsDirectory, (int)directoryLength) == EXSH_CSTR_EQUAL;
}

static BOOL CallerIsWindowsComponent(const void *returnAddress)
{
    MEMORY_BASIC_INFORMATION region;
    HMODULE module;
    BOOL verdict;
    ULONG i;

    if (VirtualQuery(returnAddress, &region, sizeof(region)) != sizeof(region)) return FALSE;
    module = (HMODULE)region.AllocationBase;
    if (module == NULL || module == (HMODULE)g_exShellInstance) return FALSE;

    ExSpinLockAcquire(&g_moduleVerdictLock);
    for (i = 0; i < g_moduleVerdictCount; i++) {
        if (g_moduleVerdicts[i].module == module) {
            verdict = g_moduleVerdicts[i].windowsComponent;
            ExSpinLockRelease(&g_moduleVerdictLock);
            return verdict;
        }
    }
    ExSpinLockRelease(&g_moduleVerdictLock);

    verdict = ModuleIsWindowsComponent(module);          /* outside the lock: it reads the file name */

    ExSpinLockAcquire(&g_moduleVerdictLock);
    if (g_moduleVerdictCount < EXSH_MODULE_VERDICTS) {
        i = g_moduleVerdictCount++;
    } else {
        i = g_nextVerdictToReplace;                       /* full: replace round the table */
        g_nextVerdictToReplace = (g_nextVerdictToReplace + 1) % EXSH_MODULE_VERDICTS;
    }
    g_moduleVerdicts[i].module = module;
    g_moduleVerdicts[i].windowsComponent = verdict;
    ExSpinLockRelease(&g_moduleVerdictLock);
    return verdict;
}

/*---------------------------------------------------------------------------
  The GetAttributesOf methods in front of Windows 2000's: one routine per
  folder class reached (each must know the method it stands in front of), at
  most EXSH_FOLDER_CLASSES of them.
---------------------------------------------------------------------------*/
#define EXSH_FOLDER_CLASSES 6

static PFN_GetAttributesOf volatile  g_windows2000GetAttributesOf[EXSH_FOLDER_CLASSES];
static PFN_GetAttributesOf *volatile g_methodSlot[EXSH_FOLDER_CLASSES];

/* Serving the classes binds folders, and a folder's own code may call
   SHGetDesktopFolder or SHBindToParent again on the same thread (My
   Documents' class does): the thread doing the work is remembered and its
   nested calls go straight on. Other threads wait for it to finish, but not
   longer than WAIT_FOR_THE_OTHER_MS: binding a folder can load a library, which
   needs the loader's lock, and a thread that comes here from a DLL's DllMain has
   it. Such a thread gets its folder as Windows 2000 has it; the classes are
   served an instant later. The desktop's method table is remembered once every
   class is served. */
#define WAIT_FOR_THE_OTHER_MS 1000
static LONG volatile        g_hookLock;
static DWORD volatile       g_hookingThread;
static const void *volatile g_servedDesktopTable;

static BOOL BecomeTheServingThread(void)
{
    DWORD started = GetTickCount();
    while (InterlockedExchange(&g_hookLock, 1) != 0) {
        if (GetTickCount() - started >= WAIT_FOR_THE_OTHER_MS || ExCoreIsOnlyThread()) return FALSE;
        Sleep(1);
    }
    return TRUE;
}

static HRESULT AnswerAsWindowsXp(ULONG folderClass, const void *returnAddress, EXSH_SHELLFOLDER *folder,
                                 UINT count, LPCITEMIDLIST *items, ULONG *attributes)
{
    HRESULT result = g_windows2000GetAttributesOf[folderClass](folder, count, items, attributes);
    /* Several items are answered with the attributes all of them have: a
       folder bit in the answer means every item is a folder. */
    if (EX_SUCCEEDED(result) && attributes != NULL &&
        (*attributes & (EXSH_SFGAO_FOLDER | EXSH_SFGAO_STREAM)) == (EXSH_SFGAO_FOLDER | EXSH_SFGAO_STREAM) &&
        !CallerIsWindowsComponent(returnAddress))
        *attributes &= ~EXSH_SFGAO_STREAM;
    return result;
}

#define EXSH_DEFINE_GETATTRIBUTESOF(folderClass)                                                        \
    static HRESULT WINAPI GetAttributesOfAsWindowsXp##folderClass(EXSH_SHELLFOLDER *folder, UINT count, \
                                                                  LPCITEMIDLIST *items, ULONG *attributes) \
    {                                                                                                   \
        return AnswerAsWindowsXp(folderClass, __builtin_return_address(0), folder, count, items, attributes); \
    }
EXSH_DEFINE_GETATTRIBUTESOF(0)
EXSH_DEFINE_GETATTRIBUTESOF(1)
EXSH_DEFINE_GETATTRIBUTESOF(2)
EXSH_DEFINE_GETATTRIBUTESOF(3)
EXSH_DEFINE_GETATTRIBUTESOF(4)
EXSH_DEFINE_GETATTRIBUTESOF(5)

static const PFN_GetAttributesOf kGetAttributesOfAsWindowsXp[EXSH_FOLDER_CLASSES] = {
    GetAttributesOfAsWindowsXp0, GetAttributesOfAsWindowsXp1, GetAttributesOfAsWindowsXp2,
    GetAttributesOfAsWindowsXp3, GetAttributesOfAsWindowsXp4, GetAttributesOfAsWindowsXp5,
};

static BOOL IsOurMethod(PFN_GetAttributesOf method)
{
    ULONG i;
    for (i = 0; i < EXSH_FOLDER_CLASSES; i++)
        if (method == kGetAttributesOfAsWindowsXp[i]) return TRUE;
    return FALSE;
}

/* Put a routine here in front of the GetAttributesOf method of `folder`'s
   class, once per class. Called with g_hookLock held. */
static void AnswerForFolderClass(EXSH_SHELLFOLDER *folder)
{
    PFN_GetAttributesOf *slot;
    DWORD oldProtection;
    ULONG i, free = EXSH_FOLDER_CLASSES;

    if (folder == NULL || folder->lpVtbl == NULL) return;
    slot = (PFN_GetAttributesOf *)&folder->lpVtbl->GetAttributesOf;
    if (IsOurMethod(*slot)) return;                          /* this class is served already */
    for (i = 0; i < EXSH_FOLDER_CLASSES; i++) {
        if (g_methodSlot[i] == slot) {
            /* the same table again with Windows 2000's method in it: shell32
               was unloaded and mapped again at the same place */
            free = i;
            break;
        }
        if (g_methodSlot[i] == NULL && free == EXSH_FOLDER_CLASSES) free = i;
    }
    if (free == EXSH_FOLDER_CLASSES) return;                 /* no room: this class answers as before */

    /* The original is in place before the table can lead any thread here. */
    InterlockedExchange((LONG volatile *)&g_windows2000GetAttributesOf[free], (LONG)(ULONG_PTR)*slot);
    InterlockedExchange((LONG volatile *)&g_methodSlot[free], (LONG)(ULONG_PTR)slot);
    if (!VirtualProtect(slot, sizeof(*slot), EXSH_PAGE_READWRITE, &oldProtection)) return;
    InterlockedExchange((LONG volatile *)slot, (LONG)(ULONG_PTR)kGetAttributesOfAsWindowsXp[free]);
    VirtualProtect(slot, sizeof(*slot), oldProtection, &oldProtection);
}

/* The folder a display name leads to from the desktop (NULL if none). */
static EXSH_SHELLFOLDER *FolderNamed(EXSH_SHELLFOLDER *desktop, LPWSTR name)
{
    LPITEMIDLIST pidl = NULL;
    EXSH_SHELLFOLDER *folder = NULL;
    ULONG eaten = 0;

    if (EX_FAILED(desktop->lpVtbl->ParseDisplayName(desktop, NULL, NULL, name, &eaten, &pidl, NULL)) ||
        pidl == NULL)
        return NULL;
    if (EX_FAILED(desktop->lpVtbl->BindToObject(desktop, pidl, NULL, &EXSH_IID_IShellFolder, (void **)&folder)))
        folder = NULL;
    ExShellILFree(pidl);
    return folder;
}

static void AnswerForNamedFolder(EXSH_SHELLFOLDER *desktop, LPWSTR name)
{
    EXSH_SHELLFOLDER *folder = FolderNamed(desktop, name);
    if (folder != NULL) {
        AnswerForFolderClass(folder);
        folder->lpVtbl->Release(folder);
    }
}

/* The class of My Computer, which is the desktop's, too, gets Windows XP's delegate
   folders (exshell_delegatefolders.c). Before its GetAttributesOf is served: the
   routines there are behind the ones here. */
static void ServeDelegateFoldersOf(EXSH_SHELLFOLDER *desktop, LPWSTR name)
{
    EXSH_SHELLFOLDER *folder = FolderNamed(desktop, name);
    if (folder != NULL) {
        ExShellServeDelegateFolders(folder);
        folder->lpVtbl->Release(folder);
    }
}

/* Serve every folder class a file-system item can be asked through, given
   the desktop. Once per shell32: a later call finds the desktop's method
   already ours and returns at once. */
static void AnswerAsWindowsXpFor(EXSH_SHELLFOLDER *desktop)
{
    static WCHAR myComputer[] = L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}";
    static WCHAR myDocuments[] = L"::{450D8FBA-AD25-11D0-98A8-0800361B1103}";
    WCHAR windowsDirectory[EXSH_MAX_PATH];
    DWORD thisThread;
    UINT length;

    if (desktop == NULL || desktop->lpVtbl == NULL) return;
    if (desktop->lpVtbl == g_servedDesktopTable && IsOurMethod(desktop->lpVtbl->GetAttributesOf)) return;
    thisThread = GetCurrentThreadId();
    if (g_hookingThread == thisThread) return;               /* nested in the work below */

    if (!BecomeTheServingThread()) return;
    if (desktop->lpVtbl != g_servedDesktopTable || !IsOurMethod(desktop->lpVtbl->GetAttributesOf)) {
        g_hookingThread = thisThread;
        ServeDelegateFoldersOf(desktop, myComputer);
        AnswerForFolderClass(desktop);                      /* the desktop's own items */
        AnswerForNamedFolder(desktop, myComputer);          /* the drive roots */
        length = GetSystemWindowsDirectoryW(windowsDirectory, EXSH_MAX_PATH);
        if (length != 0 && length < EXSH_MAX_PATH)
            AnswerForNamedFolder(desktop, windowsDirectory);  /* a folder of the file system */
        AnswerForNamedFolder(desktop, myDocuments);         /* My Documents (mydocs.dll's class) */
        g_servedDesktopTable = desktop->lpVtbl;
        g_hookingThread = 0;
    }
    ExSpinLockRelease(&g_hookLock);
}

/*===========================================================================
  SHGetDesktopFolder, SHBindToParent
===========================================================================*/
HRESULT WINAPI ExShellSHGetDesktopFolder(EXSH_SHELLFOLDER **desktop)
{
    PFN_NativeSHGetDesktopFolder native =
        (PFN_NativeSHGetDesktopFolder)ExShellNativeRoutine(ExNativeSHGetDesktopFolder);
    HRESULT result;

    if (native == NULL) {
        if (desktop != NULL) *desktop = NULL;
        return EX_E_FAIL;
    }
    ExShellServeAutoPlay();
    result = native(desktop);
    if (EX_SUCCEEDED(result) && desktop != NULL) AnswerAsWindowsXpFor(*desktop);
    return result;
}

HRESULT WINAPI ExShellSHBindToParent(LPCITEMIDLIST pidl, EX_REFGUID riid, void **ppv, LPCITEMIDLIST *last)
{
    PFN_NativeSHGetDesktopFolder getDesktop =
        (PFN_NativeSHGetDesktopFolder)ExShellNativeRoutine(ExNativeSHGetDesktopFolder);
    PFN_NativeSHBindToParent native = (PFN_NativeSHBindToParent)ExShellNativeRoutine(ExNativeSHBindToParent);
    EXSH_SHELLFOLDER *desktop = NULL;

    if (native == NULL) {
        if (ppv != NULL) *ppv = NULL;
        return EX_E_FAIL;
    }
    if (getDesktop != NULL && EX_SUCCEEDED(getDesktop(&desktop)) && desktop != NULL) {
        AnswerAsWindowsXpFor(desktop);
        desktop->lpVtbl->Release(desktop);
    }
    return native(pidl, riid, ppv, last);
}
