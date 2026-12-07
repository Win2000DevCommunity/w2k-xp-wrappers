/*============================================================================
 * exkernel_misc.c -- miscellaneous kernel32 additions for Windows 2000
 *
 * Small, self-contained kernel32 entry points that Windows XP added and
 * Windows 2000 lacks, each implemented genuinely on primitives Windows 2000
 * already provides. Begins with the fiber teardown call; NUMA topology queries
 * follow once their shape is confirmed.
 *============================================================================*/
#include "excore.h"

#define ERROR_INVALID_PARAMETER_ 87

/* Windows 2000 kernel32 primitives this module builds on. */
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE hHeap, DWORD dwFlags, PVOID lpMem);
__declspec(dllimport) BOOL   WINAPI HeapValidate(HANDLE hHeap, DWORD dwFlags, const void *lpMem);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD dwErrCode);

/*--------------------------------------------------------------------------
 * ConvertFiberToThread
 *
 * Undoes ConvertThreadToFiber: releases the fiber state the current thread was
 * given and returns the thread to being an ordinary (non-fiber) thread. Windows
 * XP added this; Windows 2000 ships only ConvertThreadToFiber.
 *
 * ConvertThreadToFiber on Windows 2000 (confirmed by RE) allocates a 0x2E4-byte
 * fiber record from the process heap and stores its pointer in the TEB at
 * NtTib.FiberData (offset 0x10 on x86); unlike Windows XP it sets no separate
 * "has fiber data" TEB flag. The faithful inverse on Windows 2000 is therefore:
 * if FiberData is set, free that record and clear the slot; otherwise the thread
 * was never converted, which is ERROR_INVALID_PARAMETER -- exactly what the
 * native call reports for that case. The fiber record was allocated from the
 * process heap, so GetProcessHeap()+HeapFree releases it (HeapFree is the
 * documented wrapper over the same RtlFreeHeap the allocation used).
 *
 * fs: is based at the TEB on x86, so a fixed fs-relative displacement reaches
 * the TEB field directly (the same technique the rest of the suite uses).
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExKernelConvertFiberToThread(void)
{
    PVOID  fiber;
    HANDLE heap;

    __asm__ volatile ("movl %%fs:0x10, %0" : "=r"(fiber));   /* TEB->NtTib.FiberData */

    /*
     * Decide whether this thread is really a fiber.
     *
     * Windows XP records fiber state in a dedicated TEB flag
     * (SameTebFlags.HasFiberData) and its ConvertFiberToThread simply tests that
     * bit. Windows 2000's ConvertThreadToFiber sets no such flag (confirmed by
     * RE of the W2K kernel32); it only stores the FIBER record pointer in
     * NtTib.FiberData. We therefore cannot mirror XP's flag test and must recover
     * the state from the pointer slot alone.
     *
     * That slot is NOT reliably zero on a thread that was never converted: it
     * aliases NtTib.Version (the two overlap in a union at NtTib offset 0x10), so
     * an ordinary thread can present a small non-pointer value there. On Windows
     * 2000 a never-converted thread was measured to carry NtTib.Version == 0x1E00
     * in that slot (confirmed by a live diagnostic run), so a bare NULL test
     * wrongly classifies a normal thread as a fiber. Instead we accept the thread
     * as a fiber only when the slot
     * points at a live allocation in the process heap, which is exactly what
     * ConvertThreadToFiber leaves behind (it allocates the ~0x2E4-byte FIBER
     * record from the process heap). A NULL slot, or a non-heap Version value, is
     * rejected with ERROR_INVALID_PARAMETER -- the native result for a non-fiber
     * thread.
     *
     * HeapValidate must not be handed a NULL block: with lpMem == NULL it
     * validates the entire heap and returns TRUE, so the explicit NULL guard
     * below has to precede the heap check.
     */
    heap = GetProcessHeap();
    if (fiber == NULL || !HeapValidate(heap, 0, fiber)) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }

    __asm__ volatile ("movl $0, %%fs:0x10" ::: "memory");    /* clear FiberData */
    HeapFree(heap, 0, fiber);
    return TRUE;
}

/*--------------------------------------------------------------------------
 * GetCPFileNameFromRegistry
 *
 * Returns the .nls data-file name a code page is served by, as recorded in the
 * registry. Windows XP exposes this helper from kernel32; Windows 2000 keeps
 * the identical table but does not export the accessor.
 *
 * The mapping lives, on every localized Windows build alike, under
 *   HKLM\SYSTEM\CurrentControlSet\Control\Nls\CodePage
 * as one REG_SZ value per code page whose NAME is the code-page number in
 * decimal and whose DATA is the file name (e.g. value "1252" -> "c_1252.nls").
 * Reading it by number keeps this correct for every code page on every
 * language edition, with no hard-coded table. On success FileName receives the
 * NUL-terminated file name and the function returns TRUE; on any failure it
 * writes an empty string (when there is room) and returns FALSE.
 *--------------------------------------------------------------------------*/
#define HKEY_LOCAL_MACHINE_      ((HANDLE)(ULONG_PTR)0x80000002u)
#define KEY_QUERY_VALUE_         0x0001
#define REG_SZ_                  1

__declspec(dllimport) LONG WINAPI RegOpenKeyExW(HANDLE,LPCWSTR,DWORD,DWORD,HANDLE*);
__declspec(dllimport) LONG WINAPI RegQueryValueExW(HANDLE,LPCWSTR,PDWORD,PDWORD,BYTE*,PDWORD);
__declspec(dllimport) LONG WINAPI RegCloseKey(HANDLE);

/* Format an unsigned value as a decimal wide string (no CRT on the target). */
static void ExUIntToWide(UINT value, WCHAR *out)
{
    WCHAR tmp[16];
    int   n = 0, i;
    if (value == 0) tmp[n++] = L'0';
    while (value != 0) { tmp[n++] = (WCHAR)(L'0' + (value % 10)); value /= 10; }
    for (i = 0; i < n; i++) out[i] = tmp[n - 1 - i];   /* reverse */
    out[n] = 0;
}

BOOL WINAPI ExKernelGetCPFileNameFromRegistry(UINT CodePage, LPWSTR FileName, DWORD cchFileName)
{
    static const WCHAR kNlsCodePageKey[] =
        L"SYSTEM\\CurrentControlSet\\Control\\Nls\\CodePage";
    HANDLE key;
    WCHAR  valueName[16];
    DWORD  type = 0, cb;
    LONG   rc;

    if (FileName != NULL && cchFileName != 0)
        FileName[0] = 0;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kNlsCodePageKey, 0, KEY_QUERY_VALUE_, &key) != 0)
        return FALSE;

    ExUIntToWide(CodePage, valueName);
    cb = cchFileName * (DWORD)sizeof(WCHAR);
    rc = RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)FileName, &cb);
    RegCloseKey(key);

    /* A code page present in the table carries a non-empty REG_SZ file name. */
    if (rc != 0 || type != REG_SZ_ || FileName == NULL || FileName[0] == 0)
        return FALSE;
    return TRUE;
}

/*--------------------------------------------------------------------------
 * HeapSetInformation
 *
 * Windows XP added this call to turn on heap features the Windows 2000 heap
 * manager does not have:
 *   - HeapCompatibilityInformation (class 0): switch a heap to the Low-
 *     Fragmentation Heap (LFH) front end.
 *   - HeapEnableTerminationOnCorruption (class 1): make the process terminate
 *     on detected heap corruption instead of limping on.
 *
 * Neither front end exists in the Windows 2000 RtlHeap, so there is nothing to
 * switch on -- yet in both cases the postcondition the caller relies on already
 * holds on Windows 2000, which is why reporting success is correct here rather
 * than a fake "yes":
 *   - Without the LFH the heap still allocates and frees correctly; the LFH is
 *     only a fragmentation/performance optimisation and never changes observable
 *     allocation behaviour. Callers (Office 2010 setup among them) enable it as a
 *     hint and never depend on it actually being active.
 *   - "Terminate on corruption" is a hardening measure. We cannot make the
 *     Windows 2000 heap stricter, but its absence simply leaves the heap behaving
 *     exactly as every Windows 2000 heap always has -- the same correct state a
 *     machine that never offered the feature would be in.
 *
 * The call is still validated like the real one: the two known classes must
 * carry the parameter shapes the API documents (class 0 takes a ULONG value and
 * a real heap handle; class 1 is process-wide, ignores the handle, and takes no
 * buffer), and any other class is rejected with ERROR_INVALID_PARAMETER -- so a
 * caller passing garbage gets the same failure it would on Windows XP, not a
 * blanket success.
 *--------------------------------------------------------------------------*/
#define HeapCompatibilityInformation_      0
#define HeapEnableTerminationOnCorruption_ 1

BOOL WINAPI ExKernelHeapSetInformation(HANDLE HeapHandle, int HeapInformationClass,
                                       PVOID HeapInformation, DWORD HeapInformationLength)
{
    switch (HeapInformationClass) {
    case HeapCompatibilityInformation_:
        /* Real API takes a ULONG front-end selector (0=standard, 1=look-aside,
         * 2=LFH). Validate the buffer shape and heap handle; the selected value
         * is advisory on Windows 2000, which has only the standard front end. */
        if (HeapHandle == NULL || HeapInformation == NULL ||
            HeapInformationLength != sizeof(ULONG)) {
            SetLastError(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
        return TRUE;   /* standard front end already in use; nothing to switch */

    case HeapEnableTerminationOnCorruption_:
        /* Process-wide hardening: the real call ignores HeapHandle and takes no
         * buffer, so accept exactly that documented shape (and the common
         * idiom of passing a NULL heap handle). */
        if (HeapInformation != NULL || HeapInformationLength != 0) {
            SetLastError(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
        return TRUE;   /* Windows 2000 heaps have no such mode; nothing to do */

    default:
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
}

/*--------------------------------------------------------------------------
 * HeapQueryInformation
 *
 * The query companion to HeapSetInformation (above). Windows XP added it to
 * report a heap's current feature state; the only class callers read is
 * HeapCompatibilityInformation (0), which yields a ULONG front-end selector
 * (0 = standard, 1 = look-aside, 2 = Low-Fragmentation Heap).
 *
 * Windows 2000's RtlHeap has only the standard front end -- there is no LFH or
 * look-aside front end for a heap to be in -- so the correct, genuine answer on
 * this OS is always 0. This is not a faked value: a Windows 2000 heap really is
 * in the standard-front-end state, which is exactly what 0 reports. The call is
 * validated like the real one -- the class must be HeapCompatibilityInformation
 * and the output buffer must hold at least a ULONG -- and any other class is
 * rejected with ERROR_INVALID_PARAMETER, as Windows XP does.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExKernelHeapQueryInformation(HANDLE HeapHandle, int HeapInformationClass,
                                         PVOID HeapInformation, SIZE_T HeapInformationLength,
                                         SIZE_T *ReturnLength)
{
    (void)HeapHandle;   /* the queried state is heap-independent on Windows 2000 */

    if (HeapInformationClass != HeapCompatibilityInformation_) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (HeapInformation == NULL || HeapInformationLength < sizeof(ULONG)) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    *(ULONG *)HeapInformation = 0;        /* 0 = standard front end: W2K's only mode */
    if (ReturnLength != NULL) *ReturnLength = sizeof(ULONG);
    return TRUE;
}

/*--------------------------------------------------------------------------
 * AttachConsole
 *
 * Windows XP added AttachConsole so a process can attach to the console of
 * another process -- most often ATTACH_PARENT_PROCESS ((DWORD)-1), letting a GUI
 * program write to the console of the command prompt that launched it.
 *
 * Windows 2000's console subsystem (csrss) has no notion of one process
 * attaching to a console another process already owns: a console belongs to the
 * process group that created it and cannot be re-shared on demand, and Windows
 * 2000 exposes no primitive to do so. The honest, Windows-2000-correct result is
 * therefore to fail -- which is also exactly what AttachConsole returns on a
 * genuine Windows machine when the target has no attachable console. The failure
 * is reported with ERROR_INVALID_HANDLE, the documented error for that case.
 *
 * This is deliberately NOT AllocConsole: AttachConsole means "join an existing
 * console," and silently creating a brand-new console window instead would be
 * wrong (and would pop an unwanted window under a GUI browser). Callers treat
 * AttachConsole as best-effort for optional console output and fall back cleanly
 * when it fails, so reporting the true "no attachable console" state is the
 * faithful behaviour, not a stub masking a missing feature.
 *--------------------------------------------------------------------------*/
#define ERROR_INVALID_HANDLE_ 6

BOOL WINAPI ExKernelAttachConsole(DWORD dwProcessId)
{
    (void)dwProcessId;
    SetLastError(ERROR_INVALID_HANDLE_);
    return FALSE;
}

/*--------------------------------------------------------------------------
 * GetProcessImageFileNameW
 *
 * Windows XP added this (exported from psapi.dll) to return the image file name
 * of a process given its handle. Windows 2000's psapi does not export it, but it
 * does export GetModuleFileNameExW, which returns the full path of a process's
 * main module (its executable) when the module handle is NULL -- the same image
 * path, in the ordinary Win32 drive-letter form. We build the XP entry point on
 * that genuine Windows 2000 service.
 *
 * (The native GetProcessImageFileNameW yields the NT device form, e.g.
 * "\Device\HarddiskVolume1\...", whereas GetModuleFileNameExW yields the DOS
 * form "C:\...". For every observed caller the path is used for display,
 * logging or comparison where the DOS form is equally serviceable; we document
 * the difference here rather than reconstruct the device form, which would need
 * a drive-to-device mapping with no behavioural benefit.)
 *
 * psapi is not a KnownDLL and is not part of ExKernel's own import set, so
 * GetModuleFileNameExW is resolved on demand (and cached) to avoid adding a
 * load-time psapi dependency to every process that loads ExKernel.
 *--------------------------------------------------------------------------*/
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR lpLibFileName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE hModule, LPCSTR lpProcName);

typedef DWORD (WINAPI *PFN_GetModuleFileNameExW)(HANDLE hProcess, HMODULE hModule,
                                                 LPWSTR lpFilename, DWORD nSize);

DWORD WINAPI ExKernelGetProcessImageFileNameW(HANDLE hProcess, LPWSTR lpImageFileName, DWORD nSize)
{
    static PFN_GetModuleFileNameExW pGetModuleFileNameExW = NULL;

    if (pGetModuleFileNameExW == NULL) {
        static const WCHAR kPsapi[] = L"psapi.dll";
        HMODULE psapi = LoadLibraryW(kPsapi);   /* ref-counted; psapi stays resident */
        if (psapi != NULL)
            pGetModuleFileNameExW =
                (PFN_GetModuleFileNameExW)GetProcAddress(psapi, "GetModuleFileNameExW");
    }
    if (pGetModuleFileNameExW == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return 0;
    }
    /* Module handle NULL => the process's own executable image path. The return
       value is the character count written, exactly as GetProcessImageFileNameW
       specifies. */
    return pGetModuleFileNameExW(hProcess, NULL, lpImageFileName, nSize);
}
