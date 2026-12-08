/*===========================================================================
  excore.c -- ExCore.dll, the shared runtime of the ExWrapper suite.

  ExCore provides the services every ExWrapper module depends on:

      * run-time resolution of ntdll native routines   (ExCoreGetNtRoutine)
      * locale-correct ANSI <-> Unicode conversion      (ExCoreAnsiToWide /
                                                          ExCoreWideToAnsi)
      * NTSTATUS -> Win32 error translation, including
        the XP-era codes W2K's table lacks              (ExCoreSetLastError-
                                                          FromNtStatus)
      * in-memory import redirection                    (ExCoreFindImportSlot /
                                                          ExCoreRedirectImport)
      * the running executable's path, lock-free        (ExCoreGetProcess-
                                                          ImagePath)
      * the printf-style formatting engine              (exformat.c)

  Keeping these here means the suite's locale handling and native-call
  plumbing are written and tested exactly once, and every module inherits the
  same correct behaviour on every localized Windows 2000 edition.

  The code is freestanding (no C runtime on the target), so it imports only a
  handful of kernel32 primitives that Windows 2000 has always exported, and
  supplies its own memcpy/memset for the compiler's benefit.
===========================================================================*/
#define EXCORE_BUILD          /* mark the ExCore API as dllexport, not import */
#include "excore.h"

/*---------------------------------------------------------------------------
  kernel32 primitives we import directly. Every one of these exists on the
  original Windows 2000 release, so ExCore itself loads on a bare W2K system.
---------------------------------------------------------------------------*/
__declspec(dllimport) HMODULE WINAPI GetModuleHandleA(LPCSTR lpModuleName);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR lpLibFileName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE hModule, LPCSTR lpProcName);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD dwErrCode);
__declspec(dllimport) INT     WINAPI MultiByteToWideChar(UINT CodePage, DWORD dwFlags,
                                   LPCSTR lpMultiByteStr, INT cbMultiByte,
                                   LPWSTR lpWideCharStr, INT cchWideChar);
__declspec(dllimport) INT     WINAPI WideCharToMultiByte(UINT CodePage, DWORD dwFlags,
                                   LPCWSTR lpWideCharStr, INT cchWideChar,
                                   LPSTR lpMultiByteStr, INT cbMultiByte,
                                   LPCSTR lpDefaultChar, PBOOL lpUsedDefaultChar);

/* ntdll!RtlNtStatusToDosError, resolved lazily (see error translation below). */
typedef DWORD (WINAPI *PFN_RtlNtStatusToDosError)(NTSTATUS Status);

/*---------------------------------------------------------------------------
  Module-wide state.

  g_ntdll caches ntdll's base so repeated native-routine lookups are cheap.
  g_RtlNtStatusToDosError caches the single most frequently used ntdll routine.
  g_initialized guards the one-time setup.

  These globals start zeroed. On the Windows 2000 loader a zero-backed data
  section must be emitted as true uninitialized (.bss) data; the suite's build
  step (tools/fix_w2k_bss.py) guarantees that, so these globals occupy
  committed, zeroed memory at load time.
---------------------------------------------------------------------------*/
static HMODULE                    g_ntdll                 = NULL;
static PFN_RtlNtStatusToDosError  g_RtlNtStatusToDosError = NULL;
static BOOL                       g_initialized           = FALSE;

/*===========================================================================
  Freestanding memory primitives.

  The compiler may emit calls to memcpy / memset for structure or array
  initialisation even when we never reference them by name, so we provide
  minimal, correct versions. They are not exported.
===========================================================================*/
#ifndef EXCORE_HOSTED      /* host unit-test builds use the C library's own */
void *memcpy(void *dst, const void *src, unsigned int n)
{
    unsigned char       *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) *d++ = *s++;
    return dst;
}

void *memset(void *dst, int value, unsigned int n)
{
    unsigned char *d = (unsigned char *)dst;
    while (n--) *d++ = (unsigned char)value;
    return dst;
}
#endif

/*===========================================================================
  ExCoreInitialize -- one-time, idempotent setup.

  ntdll.dll is mapped into every Win32 process before any user code runs, so
  GetModuleHandleA always finds it; LoadLibraryA is only a defensive fallback.
  We do the work lazily (never from DllMain) to stay clear of the loader lock.
===========================================================================*/
EXCORE_API BOOL WINAPI ExCoreInitialize(void)
{
    if (g_initialized)
        return TRUE;

    g_ntdll = GetModuleHandleA("ntdll.dll");
    if (g_ntdll == NULL)
        g_ntdll = LoadLibraryA("ntdll.dll");
    if (g_ntdll == NULL)
        return FALSE;                 /* cannot happen on a real NT system */

    /* Pre-resolve the error translator; absence is tolerated (see below). */
    g_RtlNtStatusToDosError =
        (PFN_RtlNtStatusToDosError)GetProcAddress(g_ntdll, "RtlNtStatusToDosError");

    g_initialized = TRUE;
    return TRUE;
}

/*===========================================================================
  ExCoreGetNtRoutine -- resolve an ntdll export by name.
===========================================================================*/
EXCORE_API FARPROC WINAPI ExCoreGetNtRoutine(LPCSTR routineName)
{
    if (!ExCoreInitialize() || routineName == NULL)
        return NULL;
    return GetProcAddress(g_ntdll, routineName);
}

/*===========================================================================
  ExCoreAnsiToWide -- CP_ACP ANSI -> UTF-16, locale-correct on any W2K.

  sourceLength == -1 means "NUL-terminated; convert including the terminator".
  A NULL destination (destCapacity 0) returns the required unit count.
===========================================================================*/
EXCORE_API INT WINAPI ExCoreAnsiToWide(LPCSTR source, INT sourceLength,
                                       LPWSTR destination, INT destCapacity)
{
    if (source == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    /* MultiByteToWideChar already honours the system ANSI code page, so a
       Japanese, Russian or German W2K converts its native encoding here with
       no special-casing on our part. */
    return MultiByteToWideChar(CP_ACP, 0, source, sourceLength,
                               destination, destCapacity);
}

/*===========================================================================
  ExCoreWideToAnsi -- CP_ACP UTF-16 -> ANSI, locale-correct on any W2K.
===========================================================================*/
EXCORE_API INT WINAPI ExCoreWideToAnsi(LPCWSTR source, INT sourceLength,
                                       LPSTR destination, INT destCapacity)
{
    if (source == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    /* Default character and "used default" are left NULL: we want the OS's
       own best-fit behaviour for the active code page, matching what the
       native ANSI Win32 functions do. */
    return WideCharToMultiByte(CP_ACP, 0, source, sourceLength,
                               destination, destCapacity, NULL, NULL);
}

/*===========================================================================
  ExCoreSetLastErrorFromNtStatus -- NTSTATUS -> Win32 error, then SetLastError.

  RtlNtStatusToDosError is the exact routine the Win32 subsystem uses to map
  native status codes, so callers observe the same GetLastError value the real
  XP function would have produced. If (improbably) the routine cannot be
  resolved, we fall back to a sensible generic error rather than misreport.
===========================================================================*/
/* Windows XP added status codes that Windows 2000's RtlNtStatusToDosError
   predates (it maps them to ERROR_MR_MID_NOT_FOUND). The Side-by-Side family
   (facility 0x15) is raised by ExWrapper's activation-context engine, so its
   translation is supplied here exactly as XP's table has it: the first eleven
   codes map one-to-one onto ERROR_SXS_SECTION_NOT_FOUND (14000) and onwards. */
static BOOL ExCoreTranslateXpStatus(NTSTATUS status, DWORD *win32Error)
{
    ULONG code = (ULONG)status;
    if (code >= 0xC0150001u && code <= 0xC015000Bu) {        /* SECTION_NOT_FOUND .. THREAD_QUERIES_DISABLED */
        *win32Error = 14000u + (code - 0xC0150001u);
        return TRUE;
    }
    if (code == 0xC015000Eu) {                                /* STATUS_SXS_PROCESS_DEFAULT_ALREADY_SET */
        *win32Error = 14011u;                                 /* ERROR_SXS_PROCESS_DEFAULT_ALREADY_SET  */
        return TRUE;
    }
    return FALSE;
}

EXCORE_API DWORD WINAPI ExCoreSetLastErrorFromNtStatus(NTSTATUS status)
{
    DWORD win32Error;

    if (!g_initialized)
        ExCoreInitialize();

    if (ExCoreTranslateXpStatus(status, &win32Error))
        ;                                       /* XP-era code W2K's table lacks */
    else if (g_RtlNtStatusToDosError != NULL)
        win32Error = g_RtlNtStatusToDosError(status);
    else
        win32Error = ERROR_INVALID_PARAMETER;   /* defensive fallback */

    SetLastError(win32Error);
    return win32Error;
}

/*===========================================================================
  In-memory import redirection.

  Several ExWrapper modules route one call site of a loaded image to their own
  implementation -- ExBcrypt answers the SPP engine's lookup of a crypt32 export
  Windows 2000 lacks, ExKernel's Side-by-Side layer interposes on kernel32's
  calls into the ntdll loader -- and all of them do it the same way: by
  rewriting the importing module's import-address-table slot in memory. Nothing
  on disk changes, and only that one module's calls through that one slot are
  affected. This is the single implementation they share.

  A loaded image's HMODULE is its base address, so its RVAs resolve directly.
  The import descriptors name each imported DLL; for each, the import-name table
  (OriginalFirstThunk) lists the imported functions in the same order as the
  address table (FirstThunk) the loader filled in. An image without a name table
  (OriginalFirstThunk == 0) can only be searched when it was not pre-bound
  (TimeDateStamp == 0), because a bound image's FirstThunk holds addresses.
===========================================================================*/
__declspec(dllimport) BOOL WINAPI VirtualProtect(PVOID address, SIZE_T size, DWORD newProtection,
                                                 DWORD *oldProtection);
__declspec(dllimport) LONG WINAPI InterlockedExchange(LONG volatile *target, LONG value);

#define EXCORE_PAGE_READWRITE 0x04u

static BOOL ExCoreAsciiEqualsIgnoreCase(const char *first, const char *second)
{
    for (;;) {
        char a = *first++, b = *second++;
        if (a >= 'A' && a <= 'Z') a = (char)(a + ('a' - 'A'));
        if (b >= 'A' && b <= 'Z') b = (char)(b + ('a' - 'A'));
        if (a != b) return FALSE;
        if (a == 0) return TRUE;
    }
}

EXCORE_API PVOID * WINAPI ExCoreFindImportSlot(HMODULE module, LPCSTR importedDllName,
                                               LPCSTR functionName)
{
    const BYTE *imageBase = (const BYTE *)module;
    const BYTE *peHeader, *descriptor;
    DWORD importDirectoryRva;

    if (module == NULL || importedDllName == NULL || functionName == NULL) return NULL;
    if (imageBase[0] != 'M' || imageBase[1] != 'Z') return NULL;
    peHeader = imageBase + *(const DWORD *)(imageBase + 0x3C);
    if (peHeader[0] != 'P' || peHeader[1] != 'E' || peHeader[2] != 0 || peHeader[3] != 0) return NULL;
    /* PE signature (4) + file header (20) = optional header; data directory 1 (imports) at +104 */
    importDirectoryRva = *(const DWORD *)(peHeader + 24 + 104);
    if (importDirectoryRva == 0) return NULL;

    for (descriptor = imageBase + importDirectoryRva; ; descriptor += 20) {
        DWORD nameTableRva  = *(const DWORD *)(descriptor + 0);    /* OriginalFirstThunk */
        DWORD timeDateStamp = *(const DWORD *)(descriptor + 4);
        DWORD dllNameRva    = *(const DWORD *)(descriptor + 12);
        DWORD slotTableRva  = *(const DWORD *)(descriptor + 16);   /* FirstThunk         */
        const DWORD *nameTable;
        DWORD *slotTable;
        DWORD index;

        if (dllNameRva == 0) break;                                /* end of descriptors */
        if (!ExCoreAsciiEqualsIgnoreCase((const char *)(imageBase + dllNameRva), importedDllName))
            continue;
        if (nameTableRva == 0 && timeDateStamp != 0) continue;     /* bound, no name table */
        nameTable = (const DWORD *)(imageBase + (nameTableRva != 0 ? nameTableRva : slotTableRva));
        slotTable = (DWORD *)(imageBase + slotTableRva);
        for (index = 0; nameTable[index] != 0; index++) {
            DWORD entry = nameTable[index];
            if (entry & 0x80000000u) continue;                     /* imported by ordinal */
            /* IMAGE_IMPORT_BY_NAME: a 16-bit hint, then the name */
            if (ExCoreAsciiEqualsIgnoreCase((const char *)(imageBase + entry + 2), functionName))
                return (PVOID *)&slotTable[index];
        }
    }
    return NULL;
}

EXCORE_API BOOL WINAPI ExCoreRedirectImport(HMODULE module, LPCSTR importedDllName,
                                            LPCSTR functionName, PVOID replacement,
                                            PVOID *original)
{
    PVOID *slot = ExCoreFindImportSlot(module, importedDllName, functionName);
    DWORD oldProtection;
    LONG previous;

    if (slot == NULL || replacement == NULL) return FALSE;
    if (*slot == replacement) return TRUE;                         /* already redirected */
    if (!VirtualProtect(slot, sizeof(PVOID), EXCORE_PAGE_READWRITE, &oldProtection)) return FALSE;
    previous = InterlockedExchange((LONG volatile *)slot, (LONG)(ULONG_PTR)replacement);
    VirtualProtect(slot, sizeof(PVOID), oldProtection, &oldProtection);
    if (original != NULL) *original = (PVOID)(ULONG_PTR)previous;
    return TRUE;
}

/*===========================================================================
  ExCoreGetProcessImagePath -- the running executable's full Win32 path.

  CreateProcess records the image it started in the process parameters,
  PEB->ProcessParameters->ImagePathName, and that string is never changed
  afterwards. Reading it there -- rather than through GetModuleFileNameW(NULL),
  which walks the loader's module list under the loader lock -- makes the path
  available inside DllMain and inside the loader's own call paths without any
  risk of lock-order inversion (the Side-by-Side layer needs exactly that).

  RTL_USER_PROCESS_PARAMETERS may still be "denormalized" very early in a
  process: its string buffers are then offsets from the block rather than
  pointers (Flags bit 0, RTL_USER_PROC_PARAMS_NORMALIZED, clear). Both forms are
  handled, as ntdll itself does.
===========================================================================*/
#define EXCORE_PEB_PROCESS_PARAMETERS        0x10   /* PEB.ProcessParameters             */
#define EXCORE_PARAMETERS_FLAGS              0x08   /* RTL_USER_PROCESS_PARAMETERS.Flags */
#define EXCORE_PARAMETERS_IMAGE_PATH_NAME    0x38   /* ...ImagePathName (UNICODE_STRING) */
#define EXCORE_PARAMETERS_NORMALIZED         0x00000001u

#ifdef EXCORE_HOSTED
/* Host unit tests have no PEB; the host harness supplies the executable path. */
LPCWSTR HostProcessImagePath(DWORD *lengthInCharacters);
#endif

EXCORE_API LPCWSTR WINAPI ExCoreGetProcessImagePath(DWORD *lengthInCharacters)
{
#ifdef EXCORE_HOSTED
    return HostProcessImagePath(lengthInCharacters);
#else
    const BYTE *peb, *parameters;
    USHORT      lengthInBytes;
    ULONG_PTR   buffer;

    if (lengthInCharacters != NULL) *lengthInCharacters = 0;
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(peb));     /* TEB.ProcessEnvironmentBlock */
    parameters = *(const BYTE * const *)(peb + EXCORE_PEB_PROCESS_PARAMETERS);
    if (parameters == NULL) return NULL;
    lengthInBytes = *(const USHORT *)(parameters + EXCORE_PARAMETERS_IMAGE_PATH_NAME);
    buffer        = *(const ULONG_PTR *)(parameters + EXCORE_PARAMETERS_IMAGE_PATH_NAME + 4);
    if (lengthInBytes == 0 || buffer == 0) return NULL;
    if ((*(const ULONG *)(parameters + EXCORE_PARAMETERS_FLAGS) & EXCORE_PARAMETERS_NORMALIZED) == 0)
        buffer += (ULONG_PTR)parameters;                       /* an offset from the block */
    if (lengthInCharacters != NULL) *lengthInCharacters = lengthInBytes / sizeof(WCHAR);
    return (LPCWSTR)buffer;
#endif
}

/*===========================================================================
  DllEntry -- module entry point.

  All real setup is lazy (ExCoreInitialize), so the entry point does nothing
  but succeed. Doing work here would run under the loader lock and risk
  deadlocks; we deliberately avoid that. (A host unit-test build links ExCore
  statically into a test program, which has no DLL entry point of its own.)
===========================================================================*/
#ifndef EXCORE_HOSTED
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}
#endif
