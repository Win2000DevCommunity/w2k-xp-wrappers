/*===========================================================================
  exkernel_shutdown.c -- Windows XP's process-shutdown semantics at the
                         kernel32 -> ntdll loader boundary.

  When a process ends -- ExitProcess, or ExitThread of its last thread --
  kernel32 calls ntdll!LdrShutdownProcess, which sends every loaded DLL its
  DLL_PROCESS_DETACH, the most recently initialized first, and the process is
  then destroyed with everything it allocated. XP programs depend on two
  things about that moment which Windows 2000 does differently; this file
  supplies both.

  1. "DLL shutdown in progress" (RtlDllShutdownInProgress).
     Windows XP's ntdll marks shutdown as in progress the moment
     LdrShutdownProcess begins, so any DLL's detach can ask
     ntdll!RtlDllShutdownInProgress() whether the process is ending -- and if
     so leave alone the objects other DLLs may still hold. Windows 2000's ntdll
     keeps that state private and exports no RtlDllShutdownInProgress; ExNtdll
     implements the export (exntdll_rtlmisc.c). This file interposes on
     kernel32's call to LdrShutdownProcess (kernel32's import table, in memory)
     and reports the start of shutdown to ExNtdll before the genuine routine
     sends the first DLL_PROCESS_DETACH -- XP's point, so every DLL's detach,
     in whatever order they run, sees TRUE, as on XP.

  2. MLang's objects outlive mlang.dll's detach.
     Windows 2000's MLang (mlang.dll 5.0, e.g. 5.00.3700.6655 of SP4) allocates
     every object from a private heap it creates on first use (its operator new
     calls HeapCreate, then HeapAlloc), and its DLL_PROCESS_DETACH destroys
     that heap -- unconditionally, also when the process is ending (the only
     HeapDestroy call in the DLL). Windows XP's MLang (6.00.2900.5512) has the
     same detach routine but never creates that heap -- it imports no
     HeapCreate and allocates from the C runtime's heap (msvcrt malloc) -- so
     on XP nothing is destroyed at detach and an MLang object stays valid until
     the process is gone, whatever the detach order.
     Office 2010 relies on that lifetime. OneNote's fpsrvutl.dll keeps two MLang
     interfaces in a static object and releases them -- then frees its
     reference to mlang.dll -- from a C++ static destructor, i.e. in its own
     DLL_PROCESS_DETACH. fpsrvutl.dll loads mlang.dll after it initialized
     itself, so mlang.dll detaches first; on Windows 2000 the Release calls
     then read objects in the destroyed heap: an access violation at
     fpsrvutl.dll+0x88470, and "Microsoft OneNote has encountered a problem"
     (Office's crash reporter, which restarts OneNote) every time OneNote closes
     after a session that used MLang.
     The correction keeps XP's lifetime for Windows 2000's MLang: while the
     process is ending (after LdrShutdownProcess began, item 1), mlang.dll's
     HeapDestroy leaves the heap to the destruction of the process, which
     releases every heap the process has -- so MLang's objects stay valid
     until the process is gone, exactly as XP's do; whenever else mlang.dll
     destroys its heap (FreeLibrary while the process goes on) the heap is
     destroyed as always. It is applied in memory to mlang.dll's import of
     kernel32!HeapDestroy, only when mlang.dll has that private-heap design
     (it imports both HeapCreate and HeapDestroy from kernel32 -- XP's MLang
     imports no HeapCreate), whether mlang.dll was loaded with the process or
     later through LoadLibrary (ExKernelApplyModuleFixups runs after each).

  Started in every process the ExCompat resident reaches, by
  ExKernelSxsInitializeProcess (exsxs_loader.c); nothing changes on disk.
===========================================================================*/
#include "exkernel_loader.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);

/* ntdll!LdrShutdownProcess, ExNtdll's report entry, kernel32!HeapDestroy. */
typedef NTSTATUS (WINAPI *EXKERNEL_PFN_LdrShutdownProcess)(void);
typedef VOID     (WINAPI *EXKERNEL_PFN_NoteLoaderShutdown)(void);
typedef BOOL     (WINAPI *EXKERNEL_PFN_HeapDestroy)(HANDLE heap);

static EXKERNEL_PFN_LdrShutdownProcess g_genuineLdrShutdownProcess;
static EXKERNEL_PFN_NoteLoaderShutdown g_reportShutdownToExNtdll;
static EXKERNEL_PFN_HeapDestroy        g_genuineMlangHeapDestroy;

/* Non-zero once LdrShutdownProcess has begun: the process is ending. Written
   by the exiting thread, read by the corrections below (by then the only
   thread left -- ExitProcess terminates the others before LdrShutdownProcess). */
static LONG volatile g_processShutdownInProgress;

/*===========================================================================
  1. The start of loader shutdown.
===========================================================================*/
static NTSTATUS WINAPI ExKernelLdrShutdownProcess(void)
{
    InterlockedExchange(&g_processShutdownInProgress, 1);
    if (g_reportShutdownToExNtdll != NULL)
        g_reportShutdownToExNtdll();            /* RtlDllShutdownInProgress() -> TRUE */
    return g_genuineLdrShutdownProcess();       /* every DLL_PROCESS_DETACH follows */
}

/*===========================================================================
  2. Windows 2000's MLang: its private heap lives until the process is gone.
===========================================================================*/
static BOOL WINAPI ExKernelMlangHeapDestroy(HANDLE heap)
{
    if (g_processShutdownInProgress) {
        /* The process is ending: its destruction releases this heap together
           with every other, after the remaining detaches -- which may still
           release MLang objects (XP's lifetime, see above). */
        return TRUE;
    }
    return g_genuineMlangHeapDestroy(heap);     /* FreeLibrary while the process runs */
}

/* TRUE when `target`, read from an import slot of `module`, is a resolved
   address (outside the image), not the name-table RVA or in-image value an
   import slot holds before the loader has resolved it. */
static BOOL ExKernelIsResolvedImport(HMODULE module, PVOID target)
{
    const BYTE *imageBase = (const BYTE *)module;
    const BYTE *peHeader = imageBase + *(const DWORD *)(imageBase + 0x3C);
    /* PE signature (4) + file header (20) = optional header; SizeOfImage at +56 */
    ULONG_PTR imageSize = *(const DWORD *)(peHeader + 24 + 56);
    ULONG_PTR address = (ULONG_PTR)target;
    if (address < imageSize) return FALSE;                                  /* an RVA */
    if (address >= (ULONG_PTR)imageBase && address - (ULONG_PTR)imageBase < imageSize) return FALSE;
    return TRUE;
}

static void ExKernelFixUpMlang(void)
{
    static const WCHAR kMlang[] = { 'm','l','a','n','g','.','d','l','l', 0 };
    HMODULE mlang = GetModuleHandleW(kMlang);
    PVOID *slot;

    if (mlang == NULL) return;
    slot = ExCoreFindImportSlot(mlang, "kernel32.dll", "HeapDestroy");
    if (slot == NULL || *slot == NULL || *slot == (PVOID)ExKernelMlangHeapDestroy) return;
    /* Only the private-heap design (see above); XP's MLang needs nothing. */
    if (ExCoreFindImportSlot(mlang, "kernel32.dll", "HeapCreate") == NULL) return;
    if (!ExKernelIsResolvedImport(mlang, *slot)) return;
    /* The genuine target first, so the hook is never reachable without it. */
    g_genuineMlangHeapDestroy = (EXKERNEL_PFN_HeapDestroy)*slot;
    ExCoreRedirectImport(mlang, "kernel32.dll", "HeapDestroy", (PVOID)ExKernelMlangHeapDestroy, NULL);
}

/*===========================================================================
  Entry points (exkernel_loader.h).
===========================================================================*/
void ExKernelApplyModuleFixups(void)
{
    DWORD savedError;
    /* Every correction here rests on knowing when the process ends. */
    if (g_genuineLdrShutdownProcess == NULL) return;
    savedError = GetLastError();               /* GetModuleHandleW sets it on a miss */
    ExKernelFixUpMlang();
    SetLastError(savedError);
}

void ExKernelInitializeShutdownSemantics(HMODULE kernel32)
{
    static const WCHAR kExNtdll[] = { 'E','x','N','t','d','l','l','.','d','l','l', 0 };
    HMODULE exNtdll = GetModuleHandleW(kExNtdll);      /* loaded by the SxS engine */

    if (exNtdll != NULL)
        g_reportShutdownToExNtdll =
            (EXKERNEL_PFN_NoteLoaderShutdown)GetProcAddress(exNtdll, "ExNtdllNoteLoaderShutdown");
    ExKernelInterposeLoaderCall(kernel32, "LdrShutdownProcess", (PVOID)ExKernelLdrShutdownProcess,
                                (PVOID *)&g_genuineLdrShutdownProcess);
    ExKernelApplyModuleFixups();               /* DLLs loaded with the process */
}
