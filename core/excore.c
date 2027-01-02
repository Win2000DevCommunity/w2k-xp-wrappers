/*===========================================================================
  excore.c -- ExCore.dll, the shared runtime of the ExWrapper suite.

  ExCore provides the services every ExWrapper module depends on:

      * run-time resolution of ntdll native routines,
        without entering the loader                     (ExCoreGetNtRoutine)
      * locale-correct ANSI <-> Unicode conversion      (ExCoreAnsiToWide /
                                                          ExCoreWideToAnsi)
      * NTSTATUS -> Win32 error translation, including
        the XP-era codes W2K's table lacks              (ExCoreSetLastError-
                                                          FromNtStatus)
      * in-memory import redirection                    (ExCoreFindImportSlot /
                                                          ExCoreRedirectImport)
      * the running executable's path, lock-free        (ExCoreGetProcess-
                                                          ImagePath)
      * the record of session changes (logon, logoff,
        lock, unlock) between winlogon and the modules
        that tell programs about them                   (exsession.c)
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
  ntdll's routines, found without entering the loader.

  Windows 2000's GetModuleHandle and GetProcAddress both take the loader lock
  (LdrGetDllHandle; LdrpGetProcedureAddress enters PEB->LoaderLock unless the
  process is still initializing), and so would every module routine that
  resolves an ntdll function through them. Windows XP's ntdll functions never
  touch the loader lock, and their callers rely on that: LdrLockLoaderLock
  with TRY_ONLY must never wait, and a thread that holds the loader lock (in a
  DllMain, say) and waits for another thread deadlocks if that thread's call
  into ExWrapper blocks on the loader lock. So ExCore finds ntdll and its
  exports the way the loader itself does, by reading memory that never
  changes while the process lives:
    * ntdll's base is the second entry of PEB->Ldr->InLoadOrderModuleList --
      the loader lists the executable first and ntdll.dll second from process
      start to process end, and neither entry is ever removed, so reading
      them needs no lock (the entry's BaseDllName is checked);
    * a routine is looked up in ntdll's export directory, by binary search of
      its sorted name table, as LdrpSnapThunk does.
  An export that is a forwarder (the augmented ntdll forwards a few names to
  ExWrapper's modules) needs the loader to resolve its target: only that case
  goes through GetProcAddress. Should the loader list ever not show ntdll
  where expected, GetModuleHandleA is the fallback.
===========================================================================*/
#ifndef EXCORE_HOSTED
/* PEB / loader-data offsets, identical on Windows 2000 and Windows XP (x86). */
#define PEB_OFFSET_LOADER_DATA            0x0C   /* PEB->Ldr                          */
#define LOADER_DATA_OFFSET_LOAD_ORDER     0x0C   /* PEB_LDR_DATA.InLoadOrderModuleList */
#define LOADER_ENTRY_OFFSET_DLL_BASE      0x18   /* LDR_DATA_TABLE_ENTRY.DllBase       */
#define LOADER_ENTRY_OFFSET_BASE_NAME     0x2C   /* LDR_DATA_TABLE_ENTRY.BaseDllName   */

typedef struct _EXCORE_LIST_LINK {
    struct _EXCORE_LIST_LINK *Flink, *Blink;
} EXCORE_LIST_LINK;

typedef struct _EXCORE_COUNTED_WIDE_STRING {
    USHORT Length, MaximumLength;                /* bytes */
    WCHAR *Buffer;
} EXCORE_COUNTED_WIDE_STRING;

/* TRUE when the counted string is "ntdll.dll", letter case aside. */
static BOOL IsNtdllName(const EXCORE_COUNTED_WIDE_STRING *name)
{
    static const char expected[] = "ntdll.dll";
    USHORT i, characters;
    if (name->Buffer == NULL) return FALSE;
    characters = (USHORT)(name->Length / sizeof(WCHAR));
    if (characters != sizeof(expected) - 1) return FALSE;
    for (i = 0; i < characters; i++) {
        WCHAR c = name->Buffer[i];
        if (c >= L'A' && c <= L'Z') c = (WCHAR)(c - L'A' + L'a');
        if (c != (WCHAR)expected[i]) return FALSE;
    }
    return TRUE;
}

static HMODULE NtdllFromLoaderList(void)
{
    BYTE *peb, *loaderData, *entry;
    EXCORE_LIST_LINK *head, *first;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    if (peb == NULL) return NULL;
    loaderData = *(BYTE **)(peb + PEB_OFFSET_LOADER_DATA);
    if (loaderData == NULL) return NULL;
    head = (EXCORE_LIST_LINK *)(loaderData + LOADER_DATA_OFFSET_LOAD_ORDER);
    first = head->Flink;                         /* the executable */
    if (first == NULL || first == head || first->Flink == NULL || first->Flink == head) return NULL;
    entry = (BYTE *)first->Flink;                /* ntdll.dll */
    if (!IsNtdllName((const EXCORE_COUNTED_WIDE_STRING *)(entry + LOADER_ENTRY_OFFSET_BASE_NAME)))
        return NULL;
    return *(HMODULE *)(entry + LOADER_ENTRY_OFFSET_DLL_BASE);
}

/* An export of the loaded image at module, by name: the address, or NULL
   when the name is not exported. *isForwarder: the export is a forwarder
   (its "address" is then the forwarder string's). */
static FARPROC FindExportByName(HMODULE module, LPCSTR name, BOOL *isForwarder)
{
    const BYTE *base = (const BYTE *)module;
    const BYTE *ntHeaders = base + *(const LONG *)(base + 0x3C);         /* IMAGE_DOS_HEADER.e_lfanew */
    ULONG exportRva = *(const ULONG *)(ntHeaders + 0x78);                /* DataDirectory[EXPORT]    */
    ULONG exportSize = *(const ULONG *)(ntHeaders + 0x7C);
    const BYTE *directory = base + exportRva;
    ULONG nameCount = *(const ULONG *)(directory + 0x18);                /* NumberOfNames            */
    ULONG functionCount = *(const ULONG *)(directory + 0x14);            /* NumberOfFunctions        */
    const ULONG *functions = (const ULONG *)(base + *(const ULONG *)(directory + 0x1C));
    const ULONG *names = (const ULONG *)(base + *(const ULONG *)(directory + 0x20));
    const USHORT *nameOrdinals = (const USHORT *)(base + *(const ULONG *)(directory + 0x24));
    LONG low = 0, high = (LONG)nameCount - 1;

    *isForwarder = FALSE;
    if (exportRva == 0 || exportSize == 0) return NULL;
    while (low <= high) {
        LONG middle = (low + high) / 2;
        const unsigned char *candidate = (const unsigned char *)(base + names[middle]);
        const unsigned char *wanted = (const unsigned char *)name;
        int order;
        while (*candidate != 0 && *candidate == *wanted) { candidate++; wanted++; }
        order = (int)*wanted - (int)*candidate;
        if (order == 0) {
            USHORT index = nameOrdinals[middle];
            ULONG rva;
            if (index >= functionCount) return NULL;
            rva = functions[index];
            if (rva == 0) return NULL;
            *isForwarder = rva >= exportRva && rva < exportRva + exportSize;
            return (FARPROC)(base + rva);
        }
        if (order < 0) high = middle - 1; else low = middle + 1;
    }
    return NULL;
}
#endif /* !EXCORE_HOSTED */

/*===========================================================================
  ExCoreInitialize -- one-time, idempotent setup.

  ntdll.dll is mapped into every Win32 process before any user code runs:
  the loader list names it (see above); GetModuleHandleA, and LoadLibraryA,
  are only the defensive fallback. Two threads initializing at once store the
  same values.
===========================================================================*/
EXCORE_API BOOL WINAPI ExCoreInitialize(void)
{
    if (g_initialized)
        return TRUE;

#ifndef EXCORE_HOSTED
    g_ntdll = NtdllFromLoaderList();
#endif
    if (g_ntdll == NULL)
        g_ntdll = GetModuleHandleA("ntdll.dll");
    if (g_ntdll == NULL)
        g_ntdll = LoadLibraryA("ntdll.dll");
    if (g_ntdll == NULL)
        return FALSE;                 /* cannot happen on a real NT system */

    g_initialized = TRUE;

    /* Pre-resolve the error translator; absence is tolerated (see below). */
    g_RtlNtStatusToDosError = (PFN_RtlNtStatusToDosError)ExCoreGetNtRoutine("RtlNtStatusToDosError");
    return TRUE;
}

/*===========================================================================
  ExCoreGetNtRoutine -- resolve an ntdll export by name, without entering the
  loader (a forwarder excepted, see above).
===========================================================================*/
EXCORE_API FARPROC WINAPI ExCoreGetNtRoutine(LPCSTR routineName)
{
#ifndef EXCORE_HOSTED
    FARPROC routine;
    BOOL isForwarder;
#endif
    if (!ExCoreInitialize() || routineName == NULL)
        return NULL;
#ifndef EXCORE_HOSTED
    routine = FindExportByName(g_ntdll, routineName, &isForwarder);
    if (routine == NULL || !isForwarder)
        return routine;
#endif
    return GetProcAddress(g_ntdll, routineName);     /* a forwarder: the loader resolves it */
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

#ifdef EXCORE_HOSTED
/*===========================================================================
  ExCoreGuardedCall / ExCoreGuardedCallFiltered in a host unit-test build.

  The host has no Win32 structured exception handling (fs:[0] is the C
  library's thread pointer there), so the routine runs unguarded: a fault in
  it ends the test run -- where AddressSanitizer reports it -- instead of
  being turned into an exception code. No host suite expects an exception
  from a guarded routine; each that links ExCore only needs the routines to
  exist and to run the routine.
===========================================================================*/
EXCORE_API ULONG WINAPI ExCoreGuardedCall(EXCORE_GUARDED_ROUTINE routine, void *argument)
{
    routine(argument);
    return 0;                                   /* no exception */
}

EXCORE_API ULONG WINAPI ExCoreGuardedCallFiltered(EXCORE_GUARDED_ROUTINE routine, void *argument,
                                                  EXCORE_EXCEPTION_FILTER filter)
{
    (void)filter;                               /* asked only about an exception */
    routine(argument);
    return 0;                                   /* no exception */
}
#else /* !EXCORE_HOSTED */
/*===========================================================================
  ExCoreGuardedCall -- routine(argument) under an exception handler.

  The handler registration lives on the stack for the call only, linked at
  fs:[0] as every Win32 exception registration is:

      +0  next registration       +12 EBP of ExCoreGuardedCall
      +4  ExCoreGuardedCallHandler +16 where to resume (after the call)
      +8  ESP of the registration  +20 the exception's code (0: none)

  An exception the routine does not handle itself reaches the handler, which
  records its code and leaves the routine the way the handler of a compiler's
  __except block does: RtlUnwind first gives every frame between the exception
  and this one its unwinding call -- their __finally blocks run, so that a lock
  the RPC runtime holds, say, is let go -- and takes them off fs:[0]; then the
  call goes on behind the routine with ESP and EBP as they were. The
  callee-saved registers are popped from where ExCoreGuardedCall saved them, so
  the caller sees them unchanged. Unwinds pass through untouched.

  The handler never returns ExceptionContinueExecution with another EIP in the
  context instead: no __finally block would run, and an exception that must not
  be continued (EXCEPTION_NONCONTINUABLE: every failure RpcRaiseException
  reports, every C++ exception) would be answered with a new one,
  STATUS_NONCONTINUABLE_EXCEPTION, for the same handler, until the stack is
  used up and the process ends.
===========================================================================*/
#define EXCORE_EXCEPTION_UNWINDING   0x00000006u   /* EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND */

/* ntdll's, through kernel32. Named by the routine below only. */
__declspec(dllimport) VOID WINAPI RtlUnwind(PVOID targetFrame, PVOID targetIp, PVOID exceptionRecord, PVOID returnValue);

typedef struct EXCORE_GUARD_REGISTRATION {
    struct EXCORE_GUARD_REGISTRATION *Next;
    PVOID Handler;
    ULONG SavedStack;
    ULONG SavedFrame;
    ULONG ResumeAddress;
    ULONG ExceptionCode;
} EXCORE_GUARD_REGISTRATION;

/* Unwinds up to the registration, which stays linked, and goes on at its ResumeAddress. RtlUnwind
   comes back with nothing but ESP and EBP as they were, so the registration waits on the stack.
   Neither this one nor the handler is static: assembly code names them. */
__attribute__((naked, noreturn)) void __cdecl ExCoreLeaveGuardedRoutine(EXCORE_GUARD_REGISTRATION *registration,
                                                                        const DWORD *exceptionRecord)
{
    __asm__ volatile (
        "cld\n\t"                               /* as every routine expects it      */
        "movl 4(%esp), %eax\n\t"
        "movl 8(%esp), %edx\n\t"
        "pushl %eax\n\t"                        /* the registration, for later      */
        "pushl $0\n\t"                          /* ReturnValue                      */
        "pushl %edx\n\t"                        /* ExceptionRecord                  */
        "pushl $2f\n\t"                         /* TargetIp                         */
        "pushl %eax\n\t"                        /* TargetFrame                      */
        "call *__imp__RtlUnwind@16\n"
        "2:\n\t"
        "popl %ecx\n\t"
        "movl 12(%ecx), %ebp\n\t"               /* SavedFrame                       */
        "movl 8(%ecx), %esp\n\t"                /* SavedStack                       */
        "jmp *16(%ecx)\n");                     /* ResumeAddress                    */
}

/* Returns ExceptionContinueSearch (1) for an unwind, and not at all for an exception. */
int __cdecl ExCoreGuardedCallHandler(const DWORD *exceptionRecord, EXCORE_GUARD_REGISTRATION *registration,
                                     BYTE *context, PVOID dispatcherContext)
{
    (void)context; (void)dispatcherContext;
    if ((exceptionRecord[1] & EXCORE_EXCEPTION_UNWINDING) != 0) return 1;
    registration->ExceptionCode = exceptionRecord[0];
    ExCoreLeaveGuardedRoutine(registration, exceptionRecord);
}

__attribute__((naked)) EXCORE_API ULONG WINAPI ExCoreGuardedCall(EXCORE_GUARDED_ROUTINE routine, void *argument)
{
    __asm__ volatile (
        "pushl %ebp\n\t"
        "movl %esp, %ebp\n\t"
        "pushl %ebx\n\t"
        "pushl %esi\n\t"
        "pushl %edi\n\t"
        "subl $24, %esp\n\t"                    /* the EXCORE_GUARD_REGISTRATION    */
        "movl %fs:0, %eax\n\t"
        "movl %eax, 0(%esp)\n\t"                /* Next                             */
        "movl $_ExCoreGuardedCallHandler, 4(%esp)\n\t"
        "movl %esp, 8(%esp)\n\t"                /* SavedStack                       */
        "movl %ebp, 12(%esp)\n\t"               /* SavedFrame                       */
        "movl $1f, 16(%esp)\n\t"                /* ResumeAddress                    */
        "movl $0, 20(%esp)\n\t"                 /* ExceptionCode                    */
        "movl %esp, %fs:0\n\t"                  /* linked                           */
        "pushl 12(%ebp)\n\t"                    /* argument                         */
        "call *8(%ebp)\n\t"                     /* routine (cdecl)                  */
        "addl $4, %esp\n"
        "1:\n\t"                                /* here too after an exception      */
        "movl 0(%esp), %ecx\n\t"
        "movl %ecx, %fs:0\n\t"                  /* unlinked                         */
        "movl 20(%esp), %eax\n\t"               /* the exception's code, or 0       */
        "addl $24, %esp\n\t"
        "popl %edi\n\t"
        "popl %esi\n\t"
        "popl %ebx\n\t"
        "popl %ebp\n\t"
        "ret $8\n");
}

/*===========================================================================
  ExCoreGuardedCallFiltered -- routine(argument) under an exception handler
  that asks a filter first, as __except (filter(GetExceptionCode())) does.

  The registration is ExCoreGuardedCall's with the filter after it:

      +0  next registration               +16 where to resume (after the call)
      +4  ExCoreGuardedCallFilteredHandler +20 the exception's code (0: none)
      +8  ESP of the registration          +24 the filter
      +12 EBP of ExCoreGuardedCallFiltered

  The handler gives an unwind straight back (ExceptionContinueSearch), passes
  an exception the filter declines on to the next registration
  (ExceptionContinueSearch), resumes one the filter asks to continue
  (ExceptionContinueExecution, nothing changed) and otherwise leaves the routine
  exactly as ExCoreGuardedCall's handler does. The filter runs on the faulting
  thread's stack, as a compiler-generated filter does.
===========================================================================*/
typedef struct EXCORE_FILTERED_GUARD_REGISTRATION {
    EXCORE_GUARD_REGISTRATION Guard;           /* the layout ExCoreGuardedCall uses */
    EXCORE_EXCEPTION_FILTER   Filter;
} EXCORE_FILTERED_GUARD_REGISTRATION;

int __cdecl ExCoreGuardedCallFilteredHandler(const DWORD *exceptionRecord,
                                             EXCORE_FILTERED_GUARD_REGISTRATION *registration,
                                             BYTE *context, PVOID dispatcherContext)
{
    LONG verdict;
    if ((exceptionRecord[1] & EXCORE_EXCEPTION_UNWINDING) != 0) return 1;
    verdict = registration->Filter(exceptionRecord[0]);
    if (verdict == EXCORE_EXCEPTION_CONTINUE_EXECUTION) return 0;   /* resume at the fault         */
    if (verdict != EXCORE_EXCEPTION_EXECUTE_HANDLER) return 1;      /* not ours: search further out */
    return ExCoreGuardedCallHandler(exceptionRecord, &registration->Guard, context, dispatcherContext);
}

__attribute__((naked)) EXCORE_API ULONG WINAPI ExCoreGuardedCallFiltered(EXCORE_GUARDED_ROUTINE routine,
                                                                        void *argument,
                                                                        EXCORE_EXCEPTION_FILTER filter)
{
    __asm__ volatile (
        "pushl %ebp\n\t"
        "movl %esp, %ebp\n\t"
        "pushl %ebx\n\t"
        "pushl %esi\n\t"
        "pushl %edi\n\t"
        "subl $28, %esp\n\t"                    /* EXCORE_FILTERED_GUARD_REGISTRATION */
        "movl %fs:0, %eax\n\t"
        "movl %eax, 0(%esp)\n\t"                /* Next                             */
        "movl $_ExCoreGuardedCallFilteredHandler, 4(%esp)\n\t"
        "movl %esp, 8(%esp)\n\t"                /* SavedStack                       */
        "movl %ebp, 12(%esp)\n\t"               /* SavedFrame                       */
        "movl $1f, 16(%esp)\n\t"                /* ResumeAddress                    */
        "movl $0, 20(%esp)\n\t"                 /* ExceptionCode                    */
        "movl 16(%ebp), %eax\n\t"
        "movl %eax, 24(%esp)\n\t"               /* Filter                           */
        "movl %esp, %fs:0\n\t"                  /* linked                           */
        "pushl 12(%ebp)\n\t"                    /* argument                         */
        "call *8(%ebp)\n\t"                     /* routine (cdecl)                  */
        "addl $4, %esp\n"
        "1:\n\t"                                /* here too after an exception      */
        "movl 0(%esp), %ecx\n\t"
        "movl %ecx, %fs:0\n\t"                  /* unlinked                         */
        "movl 20(%esp), %eax\n\t"               /* the exception's code, or 0       */
        "addl $28, %esp\n\t"
        "popl %edi\n\t"
        "popl %esi\n\t"
        "popl %ebx\n\t"
        "popl %ebp\n\t"
        "ret $12\n");
}
#endif /* !EXCORE_HOSTED */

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

/* One redirection at a time in the process: two threads may come for the same slot, or for two
   on one page, whose protection is changed for the moment of the writing. */
static LONG volatile g_redirectionLock;

EXCORE_API BOOL WINAPI ExCoreRedirectImport(HMODULE module, LPCSTR importedDllName,
                                            LPCSTR functionName, PVOID replacement,
                                            PVOID *original)
{
    PVOID *slot = ExCoreFindImportSlot(module, importedDllName, functionName);
    DWORD  oldProtection;
    BOOL   isRedirected;

    if (slot == NULL || replacement == NULL) return FALSE;
    if (*(PVOID volatile *)slot == replacement) return TRUE;       /* already redirected */
    ExSpinLockAcquire(&g_redirectionLock);
    /* Looked at again: another thread may have been first, and what the slot holds then must
       not be taken for the original -- the replacement would call itself until the stack is
       used up. */
    isRedirected = *(PVOID volatile *)slot == replacement;
    if (!isRedirected && VirtualProtect(slot, sizeof(PVOID), EXCORE_PAGE_READWRITE, &oldProtection)) {
        /* The replacement can be called by another thread as soon as the slot holds it, and then
           needs the original: that is stored first. */
        if (original != NULL) *original = *slot;
        InterlockedExchange((LONG volatile *)slot, (LONG)(ULONG_PTR)replacement);
        VirtualProtect(slot, sizeof(PVOID), oldProtection, &oldProtection);
        isRedirected = TRUE;
    }
    ExSpinLockRelease(&g_redirectionLock);
    return isRedirected;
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
  ExCoreIsOnlyThread -- the kernel counts: NtQueryInformationThread's
  ThreadAmILastThread, which ExitThread asks, too, before it ends the process
  with its last thread.
===========================================================================*/
#define EXCORE_THREAD_AM_I_LAST_THREAD  12
typedef NTSTATUS (WINAPI *EXCORE_PFN_NtQueryInformationThread)(HANDLE thread, ULONG informationClass, PVOID information,
                                                               ULONG informationLength, ULONG *returnLength);

EXCORE_API BOOL WINAPI ExCoreIsOnlyThread(void)
{
    EXCORE_PFN_NtQueryInformationThread queryThread =
        (EXCORE_PFN_NtQueryInformationThread)ExCoreGetNtRoutine("NtQueryInformationThread");
    ULONG isLast = 0;
    return queryThread != NULL &&
           queryThread((HANDLE)(LONG_PTR)-2, EXCORE_THREAD_AM_I_LAST_THREAD, &isLast, sizeof(isLast), NULL) >= 0 && isLast != 0;
}

/*===========================================================================
  ExCorePinModuleForProcessLifetime -- keep a module mapped until the process
  ends.

  ExCore, ExNtdll and ExKernel hold state for the whole process and hand out
  their routines to the rest of it: the vectored exception handlers, the
  activation contexts and the keyed events threads are parked on live in
  ExNtdll, the loader calls kernel32 makes go through ExKernel, other modules
  and system DLLs keep pointers into all three. Like ntdll and kernel32 they
  must not be unmapped while the process runs. Windows 2000's loader can
  unload one of them anyway: a module that came in as the import of another
  loaded from a DllMain during process start-up (ExKernel, loaded by the
  ExCompat resident from user32's start-up, with ExNtdll as its import) does
  not always get its count raised for that import, and a later
  LoadLibrary / FreeLibrary pair on the importer then takes the import down to
  zero while the importer stays -- Windows 2000's Synchronization Manager,
  mobsync.exe, found ExNtdll gone at its exit that way.

  Windows XP's loader pins a module with LdrAddRefDll(LDR_ADDREF_DLL_PIN),
  which sets the module's LoadCount to 0xFFFF -- the count Windows 2000's
  loader gives an executable's static imports and never lowers. Windows 2000
  has no LdrAddRefDll (ExNtdll brings it, modules/exntdll/exntdll_addrefdll.c),
  so this sets that count on the module's own loader entry. The loader lock is
  held meanwhile, as another thread's LoadLibrary or FreeLibrary changes the list;
  in a DllMain, from where most modules call this, the thread has it already.
===========================================================================*/
#define PEB_OFFSET_LOADER_LOCK                 0xA0   /* PEB->LoaderLock (CRITICAL_SECTION *)    */
#define EXCORE_LOADER_ENTRY_OFFSET_LOAD_COUNT  0x38   /* LDR_DATA_TABLE_ENTRY.LoadCount (USHORT) */
#define EXCORE_LOAD_COUNT_PINNED               0xFFFF

#ifndef EXCORE_HOSTED
__declspec(dllimport) VOID WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) VOID WINAPI LeaveCriticalSection(PVOID section);
#endif

EXCORE_API VOID WINAPI ExCorePinModuleForProcessLifetime(HMODULE module)
{
#ifndef EXCORE_HOSTED
    const BYTE *peb, *loaderData;
    const EXCORE_LIST_LINK *head, *link;
    PVOID loaderLock;
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(peb));
    loaderData = *(const BYTE * const *)(peb + PEB_OFFSET_LOADER_DATA);
    loaderLock = *(PVOID const *)(peb + PEB_OFFSET_LOADER_LOCK);
    if (loaderData == NULL || loaderLock == NULL) return;
    EnterCriticalSection(loaderLock);
    head = (const EXCORE_LIST_LINK *)(loaderData + LOADER_DATA_OFFSET_LOAD_ORDER);
    for (link = head->Flink; link != NULL && link != head; link = link->Flink) {
        BYTE *entry = (BYTE *)link;                 /* InLoadOrderLinks is the entry's first field */
        if (*(HMODULE *)(entry + LOADER_ENTRY_OFFSET_DLL_BASE) == module) {
            *(USHORT *)(entry + EXCORE_LOADER_ENTRY_OFFSET_LOAD_COUNT) = EXCORE_LOAD_COUNT_PINNED;
            break;
        }
    }
    LeaveCriticalSection(loaderLock);
#else
    (void)module;
#endif
}

/*===========================================================================
  DllEntry -- module entry point.

  All real setup is lazy (ExCoreInitialize). The one thing done at process
  attach is pinning ExCore for the life of the process (see above) -- a store
  into the loader's own entry, nothing that can wait. (A host unit-test build
  links ExCore statically into a test program, which has no DLL entry point
  of its own.)
===========================================================================*/
#ifndef EXCORE_HOSTED
#define EXCORE_DLL_PROCESS_ATTACH 1
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == EXCORE_DLL_PROCESS_ATTACH) ExCorePinModuleForProcessLifetime((HMODULE)instance);
    return TRUE;
}
#endif
