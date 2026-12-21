/*============================================================================
 * exkernel_apprecovery.c -- Windows Vista's application recovery and restart
 *                           registration, for Windows 2000:
 *     RegisterApplicationRecoveryCallback   UnregisterApplicationRecoveryCallback
 *     GetApplicationRecoveryCallback        ApplicationRecoveryInProgress
 *     ApplicationRecoveryFinished           RegisterApplicationRestart
 *     UnregisterApplicationRestart          GetApplicationRestartSettings
 *     WerpInitiateRemoteRecovery            (the thread a crash handler starts
 *                                            in the program to run its callback)
 *
 * WHAT THEY ARE FOR
 * -----------------
 * A program built for Windows Vista tells Windows what to do if it crashes:
 *   * RegisterApplicationRecoveryCallback names a function that saves the
 *     user's work. When the program has crashed, Windows Error Reporting
 *     (another process) runs that function in the program; the function calls
 *     ApplicationRecoveryInProgress at least once per "ping interval" to show
 *     it is still working (and to learn whether the user cancelled), and
 *     ApplicationRecoveryFinished when it is done;
 *   * RegisterApplicationRestart gives the command line with which Windows
 *     starts the program again after the crash (flags exclude a restart after
 *     a crash, a hang, a patch or a reboot).
 * Office 2010, Visual Studio, Paint.NET and many other programs register
 * both; a program that imports these functions does not even start on
 * Windows 2000, whose kernel32 has none of them.
 *
 * WHERE IT COMES FROM
 * -------------------
 * Windows Vista SP2's kernel32.dll 6.0.6002.18005, read with Microsoft's
 * symbols:
 *   RegisterApplicationRecoveryCallback 77E8F492, Unregister...  77E8F4CF,
 *   GetApplicationRecoveryCallback      77E8F4EF, ApplicationRecoveryInProgress
 *   77E8F58B, ApplicationRecoveryFinished 77E8F57B, RegisterApplicationRestart
 *   77E0BD66, UnregisterApplicationRestart 77E8F4E0, GetApplicationRestart-
 *   Settings 77E8F56B, WerpInitiateRemoteRecovery 77E8F59B; and the internal
 *   routines they run: WerpRegisterRecovery 77EAF45C, WerpRegisterRestart
 *   77E0BD88, WerpCheckOkToRegister 77DFA85E, WerpInitPEBStore 77E0B7AC,
 *   WerpAcquirePebLock 77E0B67D, WerpValidatePebHeader 77E0B731,
 *   WerpGetHeaderFromProcess 77EAF9C2, WerpGetRestartCommandLine 77EAFC29,
 *   WerpGetRecoveryRoutine 77EAFD7B, WerpGetRecoveryInfoForSelf 77EAFE40,
 *   WerpRecoveryInProgress 77EAFF49, WerpRecoveryFinished 77EAFFFF,
 *   WerpInitiateRecovery 77EB0169, WerpRecoveryInvokedRemotely 77EB0311.
 *
 * Everything a program registers lives in one block of its own memory that
 * the PEB points to (PEB.WerRegistrationData, offset 0x230; layout in
 * include/exwer.h): the restart command line and flags, the recovery
 * callback -- encoded with RtlEncodeSystemPointer -- with its parameter,
 * ping interval and flags, and three events: "alive" (auto-reset, set by
 * ApplicationRecoveryInProgress), "finished" and "cancel" (manual-reset).
 * The first registration allocates the block (VirtualAlloc, 0x10C8 bytes)
 * and marks it L"PEB_SIGNATURE"; every change is made under the PEB lock,
 * taken with four tries a quarter second apart. The crash handler reads the
 * block from the crashed process (GetApplicationRestartSettings and
 * GetApplicationRecoveryCallback take a process handle for that), duplicates
 * the events, and starts the callback in the program with a thread at
 * WerpInitiateRemoteRecovery, which runs it on that thread with "in
 * recovery" set. Vista's error codes, argument checks and order are kept,
 * including:
 *   * a ping interval of 0 is RECOVERY_DEFAULT_PING_INTERVAL (5 seconds),
 *     more than RECOVERY_MAX_PING_INTERVAL (5 minutes) is E_INVALIDARG; the
 *     flags are not checked;
 *   * registering a callback while one runs: HRESULT_FROM_WIN32
 *     (ERROR_INVALID_STATE); unregistering stores an encoded NULL;
 *   * a restart command line of 2048 characters or more is E_INVALIDARG
 *     (Vista SP2's limit: its buffer holds 2047 and the terminator);
 *     RegisterApplicationRestart(NULL, ...) registers an empty command line,
 *     UnregisterApplicationRestart clears it; the flags are not checked;
 *   * GetApplicationRestartSettings: E_INVALIDARG without a size, or with a
 *     non-zero size and no buffer; HRESULT_FROM_WIN32(ERROR_NOT_FOUND) (size
 *     0) when nothing is registered; the size needed, with ERROR_INSUFFICIENT_
 *     BUFFER when a buffer was given and S_OK when it was not;
 *   * GetApplicationRecoveryCallback: S_FALSE when no callback is registered;
 *   * ApplicationRecoveryInProgress / ApplicationRecoveryFinished outside a
 *     recovery: E_FAIL / nothing.
 *
 * WHAT IS WINDOWS 2000'S
 * ----------------------
 *   * The PEB. Windows 2000's PEB structure ends at 0x1E8, but its kernel
 *     commits the PEB as a whole zero-filled page, and nothing in Windows
 *     2000 reads or writes offset 0x230: the block is kept in the same field
 *     Vista uses, so it is found exactly where Vista's readers look for it.
 *   * The PEB lock is Windows 2000's own (PEB.FastPebLock, offset 0x1C):
 *     Vista's RtlTryAcquirePebLock is RtlTryEnterCriticalSection on it, and
 *     Windows 2000's RtlReleasePebLock leaves it.
 *   * RtlEncodeSystemPointer / RtlDecodeSystemPointer are ExNtdll's, over the
 *     machine-wide cookie ExNtos.sys sets in SharedUserData as XP SP2's and
 *     Vista's kernels set it (modules/exntos/exntos_cookie.c) -- so a
 *     callback registered in one process decodes in another, as on Vista.
 *   * The crash handler is ExWerFault.exe (modules/exwerfault/), which
 *     Windows 2000's own UnhandledExceptionFilter starts as the AeDebug
 *     debugger; it reads the block through this module
 *     (ExKernelWerpGetRecoveryRoutine) and the public functions.
 *
 * WHERE THIS PORT DIFFERS (each marked where it happens)
 * -------------------------------------------------------
 *   * WerpRegisterRecovery keeps the PEB lock when allocating the block fails
 *     (out of memory); this port releases it.
 *   * GetApplicationRecoveryCallback without a registered callback hands back
 *     RtlDecodeSystemPointer(0) on Vista -- the machine's cookie itself --
 *     as the "callback"; this port gives NULL.
 *   * WerpInitiateRecovery calls whatever the encoded pointer decodes to;
 *     after UnregisterApplicationRecoveryCallback that is NULL. This port
 *     does not call a NULL callback ("no recovery function found").
 *   * Vista's WerpInitPEBStore also prepares the heap of WerRegisterFile and
 *     WerRegisterMemoryBlock (its header and a mutex); those functions are
 *     not part of this port (Windows 2000 has no error report for them to
 *     add to), and the heap's bytes stay zero.
 *============================================================================*/
#include "excore.h"
#include "exwer.h"

typedef LONG HRESULT;

/*----------------------------------------------------------------------------
 * Windows 2000 functions this file uses.
 *--------------------------------------------------------------------------*/
typedef struct _APPRECOVERY_SECURITY_ATTRIBUTES {
    DWORD  nLength;
    PVOID  lpSecurityDescriptor;
    BOOL   bInheritHandle;
} APPRECOVERY_SECURITY_ATTRIBUTES;

__declspec(dllimport) PVOID   WINAPI VirtualAlloc(PVOID address, SIZE_T size, DWORD allocationType, DWORD protect);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(APPRECOVERY_SECURITY_ATTRIBUTES *attributes, BOOL manualReset,
                                                  BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) BOOL    WINAPI ReadProcessMemory(HANDLE process, LPCVOID address, PVOID buffer, SIZE_T size,
                                                       SIZE_T *bytesRead);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) PVOID   WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(PVOID heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(PVOID heap, DWORD flags, PVOID memory);

/* ExNtdll's pointer encoding over the machine's cookie (exntdll.c). */
__declspec(dllimport) PVOID   WINAPI RtlEncodeSystemPointer(PVOID pointer);
__declspec(dllimport) PVOID   WINAPI RtlDecodeSystemPointer(PVOID pointer);

#define APPRECOVERY_MEM_COMMIT_RESERVE      0x00003000UL   /* MEM_COMMIT | MEM_RESERVE */
#define APPRECOVERY_PAGE_READWRITE          0x04UL
#define APPRECOVERY_WAIT_OBJECT_0           0UL

/* ntdll routines, found by name in Windows 2000's ntdll (ExCoreGetNtRoutine). */
typedef BOOLEAN  (WINAPI *PFN_RtlTryEnterCriticalSection)(PVOID criticalSection);
typedef VOID     (WINAPI *PFN_RtlReleasePebLock)(void);
typedef NTSTATUS (WINAPI *PFN_NtClearEvent)(HANDLE event);
typedef NTSTATUS (WINAPI *PFN_NtQueryInformationProcess)(HANDLE process, ULONG informationClass, PVOID information,
                                                         ULONG informationLength, ULONG *returnLength);

/* The recovery callback a program registers (winbase.h
   APPLICATION_RECOVERY_CALLBACK); its result is not used. */
typedef DWORD (WINAPI *APPRECOVERY_CALLBACK)(PVOID parameter);

/* PEB fields (x86; the same offsets on Windows 2000 and Vista). */
#define PEB_FAST_PEB_LOCK                   0x1C           /* PRTL_CRITICAL_SECTION */

/* WerpAcquirePebLock: four tries of RtlTryAcquirePebLock, a quarter second
   apart. */
#define PEB_LOCK_ATTEMPTS                   4
#define PEB_LOCK_RETRY_DELAY_MS             250

/* Compile-time checks that the block is laid out as Vista lays it out. */
_Static_assert(sizeof(EXWER_RECOVERY_INFO) == EXWER_RECOVERY_INFO_LENGTH, "WER_RECOVERY_INFO is 0x40 bytes");
_Static_assert(sizeof(EXWER_PEB_HEADER_BLOCK) == EXWER_PEB_HEADER_BLOCK_SIZE, "the WER PEB block is 0x10C8 bytes");
_Static_assert(__builtin_offsetof(EXWER_PEB_HEADER_BLOCK, RestartCommandLine) == 0x28, "restart command line");
_Static_assert(__builtin_offsetof(EXWER_PEB_HEADER_BLOCK, Recovery) == 0x1028, "recovery information");
_Static_assert(__builtin_offsetof(EXWER_PEB_HEADER_BLOCK, ErrorReportFlags) == 0x107C, "report flags");

static const WCHAR kBlockSignature[EXWER_SIGNATURE_CHARACTERS] = EXWER_SIGNATURE_TEXT;

/*----------------------------------------------------------------------------
 * The PEB, its lock and the block.
 *--------------------------------------------------------------------------*/
static BYTE *CurrentPeb(void)
{
    BYTE *peb;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    return peb;
}

/* PEB.WerRegistrationData of this process. */
static EXWER_PEB_HEADER_BLOCK **RegistrationSlot(void)
{
    return (EXWER_PEB_HEADER_BLOCK **)(CurrentPeb() + EXWER_PEB_REGISTRATION_DATA);
}

/* WerpAcquirePebLock: S_OK with the PEB lock held, or E_FAIL when another
   thread kept it through every try. */
static HRESULT AcquirePebLock(void)
{
    PFN_RtlTryEnterCriticalSection tryEnter =
        (PFN_RtlTryEnterCriticalSection)ExCoreGetNtRoutine("RtlTryEnterCriticalSection");
    PVOID pebLock = *(PVOID *)(CurrentPeb() + PEB_FAST_PEB_LOCK);
    int attempt;

    if (tryEnter == NULL) return EXWER_E_FAIL;
    for (attempt = 0; attempt < PEB_LOCK_ATTEMPTS; attempt++) {
        if (tryEnter(pebLock)) return EXWER_S_OK;
        Sleep(PEB_LOCK_RETRY_DELAY_MS);
    }
    return EXWER_E_FAIL;
}

static void ReleasePebLock(void)
{
    PFN_RtlReleasePebLock releasePebLock = (PFN_RtlReleasePebLock)ExCoreGetNtRoutine("RtlReleasePebLock");
    if (releasePebLock != NULL) releasePebLock();
}

/* WerpValidatePebHeader: the block carries Vista's signature (all 14
   characters, the terminator included, as Vista's wcsncmp compares them). */
static BOOL BlockIsValid(const EXWER_PEB_HEADER_BLOCK *block)
{
    int i;
    if (block == NULL) return FALSE;
    for (i = 0; i < EXWER_SIGNATURE_CHARACTERS; i++) {
        if (block->Signature[i] != kBlockSignature[i]) return FALSE;
        if (kBlockSignature[i] == 0) break;
    }
    return TRUE;
}

/* WerpInitPEBStore: the block exists after it (allocated by the first
   registration, zero-filled, marked with its size and signature). */
static HRESULT InitPebStore(void)
{
    EXWER_PEB_HEADER_BLOCK **slot = RegistrationSlot();
    HRESULT result = EXWER_S_OK;

    if (AcquirePebLock() < 0) return EXWER_E_FAIL;
    if (*slot == NULL) {
        EXWER_PEB_HEADER_BLOCK *block = (EXWER_PEB_HEADER_BLOCK *)VirtualAlloc(
            NULL, EXWER_PEB_HEADER_BLOCK_SIZE, APPRECOVERY_MEM_COMMIT_RESERVE, APPRECOVERY_PAGE_READWRITE);
        if (block == NULL) {
            result = EXWER_E_OUTOFMEMORY;
        } else {
            int i;
            for (i = 0; i < EXWER_SIGNATURE_CHARACTERS; i++) block->Signature[i] = kBlockSignature[i];
            block->Length = EXWER_PEB_HEADER_BLOCK_SIZE;
            /* The heap of WerRegisterFile / WerRegisterMemoryBlock that Vista
               prepares here is not part of this port (see the top). */
            *slot = block;
        }
    }
    ReleasePebLock();
    return result;
}

/* The block, under the PEB lock the caller holds, when it is valid. */
static EXWER_PEB_HEADER_BLOCK *ValidBlock(void)
{
    EXWER_PEB_HEADER_BLOCK *block = *RegistrationSlot();
    return BlockIsValid(block) ? block : NULL;
}

/*----------------------------------------------------------------------------
 * Registering.
 *--------------------------------------------------------------------------*/
/* WerpCheckOkToRegister: TRUE unless a recovery is running (or the block
   cannot be checked). */
static BOOL CheckOkToRegister(void)
{
    EXWER_PEB_HEADER_BLOCK *block;
    BOOL ok = TRUE;
    if (AcquirePebLock() < 0) return FALSE;
    block = *RegistrationSlot();
    if (block != NULL) ok = BlockIsValid(block) && block->Recovery.InRecovery == 0;
    ReleasePebLock();
    return ok;
}

/* One of the block's events, created when the slot is still empty. */
static BOOL EnsureEvent(ULONGLONG *slot, BOOL manualReset)
{
    APPRECOVERY_SECURITY_ATTRIBUTES inheritable = { sizeof(APPRECOVERY_SECURITY_ATTRIBUTES), NULL, TRUE };
    HANDLE event;
    if (*slot != 0) return TRUE;
    event = CreateEventW(&inheritable, manualReset, FALSE, NULL);
    *slot = (ULONGLONG)(ULONG_PTR)event;
    return event != NULL;
}

/* WerpRegisterRecovery: store the callback (encoded), its parameter, ping
   interval and flags, and make sure the three events exist. A NULL callback
   is the unregistration. */
static HRESULT RegisterRecovery(APPRECOVERY_CALLBACK callback, PVOID parameter, DWORD pingInterval, DWORD flags)
{
    EXWER_PEB_HEADER_BLOCK *block;
    HRESULT result = EXWER_E_FAIL;

    if (!CheckOkToRegister()) return EXWER_E_INVALID_STATE;
    if (AcquirePebLock() < 0) return EXWER_E_FAIL;
    if (InitPebStore() < 0) {
        /* Vista returns here with the PEB lock still held; this port lets
           it go (see the top). */
        ReleasePebLock();
        return EXWER_E_FAIL;
    }
    block = ValidBlock();
    if (block != NULL) {
        EXWER_RECOVERY_INFO *recovery = &block->Recovery;
        recovery->Length = EXWER_RECOVERY_INFO_LENGTH;
        recovery->EncodedCallback = (ULONGLONG)(ULONG_PTR)RtlEncodeSystemPointer((PVOID)callback);
        recovery->Parameter = (ULONGLONG)(ULONG_PTR)parameter;
        recovery->PingInterval = pingInterval;
        recovery->Flags = flags;
        if (EnsureEvent(&recovery->AliveEvent, FALSE) &&
            EnsureEvent(&recovery->FinishedEvent, TRUE) &&
            EnsureEvent(&recovery->CancelEvent, TRUE))
            result = EXWER_S_OK;
    }
    ReleasePebLock();
    return result;
}

/* WerpRegisterRestart: the command line and flags, or (commandLine NULL) no
   restart. */
static HRESULT RegisterRestart(LPCWSTR commandLine, DWORD flags)
{
    EXWER_PEB_HEADER_BLOCK *block;
    HRESULT result = InitPebStore();

    if (result < 0) return result;
    if (AcquirePebLock() < 0) return EXWER_E_FAIL;
    block = ValidBlock();
    if (block != NULL) {
        if (commandLine == NULL) {
            block->RestartRegistered = 0;
            block->RestartCommandLine[0] = 0;
        } else {
            DWORD length = 0;
            while (commandLine[length] != 0) length++;
            if (length < EXWER_RESTART_COMMAND_LINE_CHARACTERS) {
                DWORD i;
                for (i = 0; i <= length; i++) block->RestartCommandLine[i] = commandLine[i];
                block->RestartRegistered = 1;
                block->RestartFlags = flags;
            } else {
                result = EXWER_E_INVALIDARG;            /* "Too long restart command line passed" */
            }
        }
    }
    ReleasePebLock();
    return result;
}

/*----------------------------------------------------------------------------
 * Reading another process's block.
 *--------------------------------------------------------------------------*/
/* Vista's conversion of a failed ReadProcessMemory: HRESULT_FROM_WIN32 of the
   last error. (Vista would hand back a last error of 0 as success; a failed
   read always sets one, and this port makes that impossible case E_FAIL.) */
static HRESULT HresultFromLastError(void)
{
    DWORD error = GetLastError();
    if ((LONG)error > 0) return (HRESULT)((error & 0xFFFFUL) | 0x80070000UL);
    return error != 0 ? (HRESULT)error : EXWER_E_FAIL;
}

/* WerpGetHeaderFromProcess (the 32-bit path): a copy of the process's block,
   its restart command line terminated. */
static HRESULT ReadHeaderFromProcess(HANDLE process, EXWER_PEB_HEADER_BLOCK *header)
{
    PFN_NtQueryInformationProcess queryInformationProcess =
        (PFN_NtQueryInformationProcess)ExCoreGetNtRoutine("NtQueryInformationProcess");
    PROCESS_BASIC_INFORMATION basic;
    BYTE pebCopy[EXWER_PEB_READ_SIZE];
    ULONG blockAddress;

    if (process == NULL || header == NULL) return EXWER_E_INVALIDARG;
    if (queryInformationProcess == NULL ||
        queryInformationProcess(process, ProcessBasicInformation, &basic, sizeof(basic), NULL) < 0)
        return EXWER_E_HANDLE;                          /* "NtQueryInformationProcess failed" */
    if (basic.PebBaseAddress == NULL) return EXWER_E_FAIL;
    if (!ReadProcessMemory(process, basic.PebBaseAddress, pebCopy, sizeof(pebCopy), NULL))
        return HresultFromLastError();
    blockAddress = *(const ULONG *)(pebCopy + EXWER_PEB_REGISTRATION_DATA);
    if (blockAddress == 0) return EXWER_E_NOT_FOUND;    /* the process registered nothing */
    if (!ReadProcessMemory(process, (LPCVOID)(ULONG_PTR)blockAddress, header, sizeof(*header), NULL))
        return HresultFromLastError();
    if (!BlockIsValid(header)) return EXWER_E_FAIL;
    header->RestartCommandLine[EXWER_RESTART_COMMAND_LINE_CHARACTERS - 1] = 0;
    return EXWER_S_OK;
}

/* The copy of another process's block a reader works on: 4 KB, so on the
   process heap (Vista keeps it on the stack; this freestanding build has no
   stack probe for a frame that size). */
static EXWER_PEB_HEADER_BLOCK *NewHeaderCopy(void)
{
    return (EXWER_PEB_HEADER_BLOCK *)HeapAlloc(GetProcessHeap(), 0, sizeof(EXWER_PEB_HEADER_BLOCK));
}

static void FreeHeaderCopy(EXWER_PEB_HEADER_BLOCK *header)
{
    if (header != NULL) HeapFree(GetProcessHeap(), 0, header);
}

/* WerpGetRecoveryRoutine: the 0x40 bytes of a registered callback (S_OK), or
   zeros when none is registered (S_FALSE). */
static HRESULT GetRecoveryRoutine(HANDLE process, EXWER_RECOVERY_INFO *recovery)
{
    EXWER_PEB_HEADER_BLOCK *header;
    HRESULT result;
    unsigned i;

    if (process == NULL || recovery == NULL) return EXWER_E_INVALIDARG;
    for (i = 0; i < sizeof(*recovery); i++) ((BYTE *)recovery)[i] = 0;
    header = NewHeaderCopy();
    if (header == NULL) return EXWER_E_OUTOFMEMORY;
    result = ReadHeaderFromProcess(process, header);
    if (result >= 0) {
        if (header->Recovery.EncodedCallback == 0) result = EXWER_S_FALSE;
        else { *recovery = header->Recovery; result = EXWER_S_OK; }
    }
    FreeHeaderCopy(header);
    return result;
}

/* WerpGetRestartCommandLine. */
static HRESULT GetRestartCommandLine(HANDLE process, PWSTR buffer, DWORD *size, DWORD *flags)
{
    EXWER_PEB_HEADER_BLOCK *header;
    HRESULT result;
    DWORD length, needed;

    if (size == NULL) return EXWER_E_INVALIDARG;
    if (buffer == NULL) {
        if (*size != 0) return EXWER_E_INVALIDARG;
    } else {
        buffer[0] = 0;
    }
    header = NewHeaderCopy();
    if (header == NULL) return EXWER_E_OUTOFMEMORY;
    result = ReadHeaderFromProcess(process, header);
    if (result >= 0) {
        if (header->RestartRegistered == 0) {
            *size = 0;
            result = EXWER_E_NOT_FOUND;
        } else {
            if (flags != NULL) *flags = header->RestartFlags;
            for (length = 0; header->RestartCommandLine[length] != 0; length++) { }
            needed = length + 1;
            if (*size < needed) {
                /* The size needed; an error only when a buffer was given. */
                *size = needed;
                result = buffer != NULL ? EXWER_E_INSUFFICIENT_BUFFER : EXWER_S_OK;
            } else {
                DWORD i;
                for (i = 0; i < needed; i++) buffer[i] = header->RestartCommandLine[i];
                *size = needed;
                result = EXWER_S_OK;
            }
        }
    }
    FreeHeaderCopy(header);
    return result;
}

/*----------------------------------------------------------------------------
 * The recovery in this process.
 *--------------------------------------------------------------------------*/
/* WerpGetRecoveryInfoForSelf: this process's recovery information (inside
   its block), when a callback was ever registered. */
static HRESULT GetRecoveryInfoForSelf(EXWER_RECOVERY_INFO **recovery)
{
    EXWER_PEB_HEADER_BLOCK *block;
    HRESULT result;

    if (recovery == NULL) return EXWER_E_INVALIDARG;
    *recovery = NULL;
    if (AcquirePebLock() < 0) return EXWER_E_FAIL;
    block = ValidBlock();
    if (block == NULL) {
        result = EXWER_E_FAIL;                          /* "Invalid PEB entry" */
    } else if (block->Recovery.Length == EXWER_RECOVERY_INFO_LENGTH) {
        *recovery = &block->Recovery;
        result = EXWER_S_OK;
    } else {
        result = EXWER_E_HANDLE;                        /* "Invalid handle passed" */
    }
    ReleasePebLock();
    return result;
}

/* WerpInitiateRecovery: run the callback on this thread, "in recovery"
   meanwhile, with the three events cleared first. */
static HRESULT InitiateRecovery(EXWER_RECOVERY_INFO *recovery)
{
    PFN_NtClearEvent clearEvent = (PFN_NtClearEvent)ExCoreGetNtRoutine("NtClearEvent");
    APPRECOVERY_CALLBACK callback;

    if (recovery == NULL) return EXWER_E_INVALIDARG;
    if (recovery->InRecovery != 0) return EXWER_E_INVALID_STATE;          /* "Already in recovery" */
    if (clearEvent == NULL ||
        clearEvent((HANDLE)(ULONG_PTR)recovery->AliveEvent) < 0 ||
        clearEvent((HANDLE)(ULONG_PTR)recovery->FinishedEvent) < 0 ||
        clearEvent((HANDLE)(ULONG_PTR)recovery->CancelEvent) < 0)
        return EXWER_E_FAIL;                                              /* "Invalid events" */
    if (recovery->EncodedCallback == 0) return EXWER_E_FAIL;              /* "No recovery function found" */
    callback = (APPRECOVERY_CALLBACK)RtlDecodeSystemPointer((PVOID)(ULONG_PTR)recovery->EncodedCallback);
    /* An unregistered callback is an encoded NULL: never called here (see
       the top). */
    if (callback == NULL) return EXWER_E_FAIL;
    recovery->InRecovery = 1;
    callback((PVOID)(ULONG_PTR)recovery->Parameter);
    recovery->InRecovery = 0;
    return EXWER_S_OK;
}

/*----------------------------------------------------------------------------
 * kernel32's functions.
 *--------------------------------------------------------------------------*/
HRESULT WINAPI ExKernelRegisterApplicationRecoveryCallback(APPRECOVERY_CALLBACK recoveryCallback, PVOID parameter,
                                                           DWORD pingInterval, DWORD flags)
{
    if (recoveryCallback == NULL || pingInterval > EXWER_MAX_PING_INTERVAL) return EXWER_E_INVALIDARG;
    if (pingInterval == 0) pingInterval = EXWER_DEFAULT_PING_INTERVAL;
    return RegisterRecovery(recoveryCallback, parameter, pingInterval, flags);
}

HRESULT WINAPI ExKernelUnregisterApplicationRecoveryCallback(void)
{
    return RegisterRecovery(NULL, NULL, 0, 0);
}

HRESULT WINAPI ExKernelGetApplicationRecoveryCallback(HANDLE process, APPRECOVERY_CALLBACK *recoveryCallback,
                                                      PVOID *parameter, DWORD *pingInterval, DWORD *flags)
{
    EXWER_RECOVERY_INFO recovery;
    HRESULT result;

    if (process == NULL || recoveryCallback == NULL) return EXWER_E_INVALIDARG;
    result = GetRecoveryRoutine(process, &recovery);
    if (result >= 0) {
        /* Vista decodes even the zeros of "none registered" (S_FALSE), which
           hands out the machine's cookie; this port gives NULL then. */
        *recoveryCallback = result == EXWER_S_OK
            ? (APPRECOVERY_CALLBACK)RtlDecodeSystemPointer((PVOID)(ULONG_PTR)recovery.EncodedCallback)
            : NULL;
        if (parameter != NULL) *parameter = (PVOID)(ULONG_PTR)recovery.Parameter;
        if (pingInterval != NULL) *pingInterval = recovery.PingInterval;
        if (flags != NULL) *flags = recovery.Flags;
    }
    return result;
}

HRESULT WINAPI ExKernelApplicationRecoveryInProgress(BOOL *cancelled)
{
    EXWER_RECOVERY_INFO *recovery = NULL;

    if (cancelled == NULL) return EXWER_E_INVALIDARG;
    *cancelled = FALSE;
    if (GetRecoveryInfoForSelf(&recovery) < 0) return EXWER_E_FAIL;
    if (recovery->InRecovery == 0) return EXWER_E_FAIL;                   /* not called from a recovery */
    if (WaitForSingleObject((HANDLE)(ULONG_PTR)recovery->CancelEvent, 0) == APPRECOVERY_WAIT_OBJECT_0)
        *cancelled = TRUE;                                                /* the user cancelled */
    else if (recovery->AliveEvent != 0)
        SetEvent((HANDLE)(ULONG_PTR)recovery->AliveEvent);                /* still working */
    return EXWER_S_OK;
}

VOID WINAPI ExKernelApplicationRecoveryFinished(BOOL success)
{
    EXWER_RECOVERY_INFO *recovery = NULL;
    if (GetRecoveryInfoForSelf(&recovery) < 0) return;
    if (recovery->InRecovery == 1) {
        recovery->RecoverySucceeded = success;
        SetEvent((HANDLE)(ULONG_PTR)recovery->FinishedEvent);
    }
}

HRESULT WINAPI ExKernelRegisterApplicationRestart(LPCWSTR commandLine, DWORD flags)
{
    static const WCHAR noArguments[] = { 0 };
    return RegisterRestart(commandLine != NULL ? commandLine : noArguments, flags);
}

HRESULT WINAPI ExKernelUnregisterApplicationRestart(void)
{
    return RegisterRestart(NULL, 0);
}

HRESULT WINAPI ExKernelGetApplicationRestartSettings(HANDLE process, PWSTR commandLine, DWORD *size, DWORD *flags)
{
    return GetRestartCommandLine(process, commandLine, size, flags);
}

/* The thread a crash handler starts in the program (CreateRemoteThread) to
   run its recovery callback: WerpRecoveryInvokedRemotely. Always 0, as on
   Vista. */
DWORD WINAPI ExKernelWerpInitiateRemoteRecovery(PVOID unused)
{
    EXWER_RECOVERY_INFO *recovery = NULL;
    (void)unused;
    if (GetRecoveryInfoForSelf(&recovery) == EXWER_S_OK)
        (void)InitiateRecovery(recovery);
    return 0;
}

/*----------------------------------------------------------------------------
 * ExWrapper's own interface: ExWerFault reads a crashed program's recovery
 * registration (include/exwer.h).
 *--------------------------------------------------------------------------*/
HRESULT WINAPI ExKernelWerpGetRecoveryRoutine(HANDLE process, EXWER_RECOVERY_INFO *recovery)
{
    return GetRecoveryRoutine(process, recovery);
}
