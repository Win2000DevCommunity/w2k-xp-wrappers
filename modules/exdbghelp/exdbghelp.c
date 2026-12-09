/*===========================================================================
  exdbghelp.c -- ExDbghelp.dll: Windows XP's MiniDumpWriteDump and
                 MiniDumpReadDumpStream for Windows 2000.

  WHY
  The minidump arrived with Windows XP's dbghelp.dll (5.1). Windows 2000's
  dbghelp.dll (5.0.2195) has no MiniDumpWriteDump, so every error report made
  on Windows 2000 goes without the snapshot that makes it useful: Windows
  XP's error reporting (faultrep.dll, which Office 2010's ink analysis
  imports) looks the function up in <system32>\dbghelp.dll and goes on
  without a dump, and Office's own crash reporter DW20.EXE reports "Failed to
  get minidump".

  HOW
  The augmented system dbghelp.dll forwards both names here (the recipe's
  "forward ... MiniDumpWriteDump ExDbghelp.MiniDumpWriteDump"). The writer
  is Windows XP SP3's (dbghelp.dll 5.1.2600.5512, reverse engineered),
  running with the live-system provider XP's dbghelp itself uses on Windows
  2000; given the same process and arguments it writes the same bytes. See
  exdbghelp_private.h for the files and what each holds.

  MiniDumpWriteDump (XP: 0x59a8b9b0 and FUN_59a8b80a):
    1. the dump type is checked (0x7FF are the types XP's writer knows) and
       narrowed (MiniDumpWithoutOptionalData drops the optional memory,
       MiniDumpWithFullMemory everything a full dump makes redundant);
    2. the exception, if any, is copied -- from the caller, or from the
       target when ClientPointers says the pointers are the target's;
    3. the process is gathered, scanned, shown to the callback, laid out
       and written (exdbghelp_gather.c, exdbghelp_write.c);
    4. failure returns FALSE with the failing HRESULT as the last error,
       exactly as XP's does.
===========================================================================*/
#include "exdbghelp_private.h"

#define EXDBG_DLL_PROCESS_ATTACH   1

__declspec(dllimport) BOOL WINAPI DisableThreadLibraryCalls(HMODULE module);
__declspec(dllimport) VOID WINAPI SetLastError(DWORD error);

/*---------------------------------------------------------------------------
  The machine (XP: FUN_59a8ae5e).
---------------------------------------------------------------------------*/
#define IMAGE_FILE_MACHINE_I386        0x014C
#define EXDBG_X86_REGISTERS_OFFSET     0x9C      /* CONTEXT.Edi */
#define EXDBG_X86_REGISTER_COUNT       11        /* Edi Esi Ebx Edx Ecx Eax Ebp Eip SegCs EFlags Esp */
#define EXDBG_INSTRUCTION_WINDOW       0x100

static HRESULT InitializeMachine(EXDBG_DUMP *dump)
{
    HRESULT result = ExDbgSystemGetCpuType(dump->System, &dump->CpuType);
    if (result != EXDBG_S_OK) return result;
    if (dump->CpuType != IMAGE_FILE_MACHINE_I386) return EXDBG_E_INVALIDARG;
    result = ExDbgSystemGetOsInfo(dump->System, &dump->PlatformId, &dump->MajorVersion,
                                  &dump->MinorVersion, &dump->BuildNumber, &dump->ProductType,
                                  &dump->SuiteMask);
    if (result != EXDBG_S_OK) return result;
    /* XP's provider: the full CONTEXT (with the extended registers) on
       Windows 2000 and later -- platform 2, build above 2194. */
    dump->ContextSize = (dump->PlatformId == 2 && dump->BuildNumber > 2194) ? EXDBG_X86_CONTEXT_SIZE : 0xCC;
    dump->RegistersOffset = EXDBG_X86_REGISTERS_OFFSET;
    dump->RegisterCount = EXDBG_X86_REGISTER_COUNT;
    dump->PointerSize = 4;
    dump->PageSize = 0x1000;
    dump->InstructionWindowSize = EXDBG_INSTRUCTION_WINDOW;
    return EXDBG_S_OK;
}

/*---------------------------------------------------------------------------
  The exception (XP: FUN_59a8ad64, FUN_59a8acc2, FUN_59a8be98).
---------------------------------------------------------------------------*/
typedef struct _EXDBG_EXCEPTION_RECORD32 {   /* EXCEPTION_RECORD on x86 */
    DWORD ExceptionCode;
    DWORD ExceptionFlags;
    DWORD ExceptionRecord;
    DWORD ExceptionAddress;
    DWORD NumberParameters;
    DWORD ExceptionInformation[15];
} EXDBG_EXCEPTION_RECORD32;

static ULONG64 SignExtend(DWORD value) { return (ULONG64)(long long)(LONG)value; }

/* 32-bit record to MINIDUMP_EXCEPTION: addresses and parameters are
   sign-extended, all fifteen parameters copied. */
static void WidenExceptionRecord(const EXDBG_EXCEPTION_RECORD32 *record, MINIDUMP_EXCEPTION *wide)
{
    DWORD index;
    wide->ExceptionCode = record->ExceptionCode;
    wide->ExceptionFlags = record->ExceptionFlags;
    wide->ExceptionRecord = SignExtend(record->ExceptionRecord);
    wide->ExceptionAddress = SignExtend(record->ExceptionAddress);
    wide->NumberParameters = record->NumberParameters;
    wide->__unusedAlignment = 0;
    for (index = 0; index < 15; index++)
        wide->ExceptionInformation[index] = SignExtend(record->ExceptionInformation[index]);
}

/* The caller's exception information with both pointers as 64-bit target
   addresses (XP's MINIDUMP_EXCEPTION_INFORMATION64): MiniDumpWriteDump reads
   the EXCEPTION_POINTERS itself -- from the target when ClientPointers is
   set -- before anything else. */
typedef struct _EXDBG_EXCEPTION_INFORMATION64 {
    DWORD   ThreadId;
    ULONG64 ExceptionRecord;
    ULONG64 ContextRecord;
    BOOL    ClientPointers;
} EXDBG_EXCEPTION_INFORMATION64;

static HRESULT CaptureException(EXDBG_DUMP *dump, const EXDBG_EXCEPTION_INFORMATION64 *information,
                                EXDBG_EXCEPTION **captured)
{
    EXDBG_EXCEPTION *exception;
    EXDBG_EXCEPTION_RECORD32 record;
    HRESULT result;

    *captured = NULL;
    if (information == NULL) return EXDBG_S_OK;
    exception = (EXDBG_EXCEPTION *)ExDbgAllocate(dump, sizeof(EXDBG_EXCEPTION) +
                                                 (information->ClientPointers ? dump->ContextSize : 0));
    if (exception == NULL) return EXDBG_E_OUTOFMEMORY;
    exception->ThreadId = information->ThreadId;
    if (!information->ClientPointers) {
        /* The record and the context are in this process. */
        WidenExceptionRecord((const EXDBG_EXCEPTION_RECORD32 *)(ULONG_PTR)information->ExceptionRecord,
                             &exception->Record);
        exception->Context = (BYTE *)(ULONG_PTR)information->ContextRecord;
    } else {
        exception->Context = (BYTE *)(exception + 1);
        result = ExDbgSystemReadMemory(dump->System, dump->ProcessHandle, information->ExceptionRecord,
                                       &record, sizeof(record));
        if (result == EXDBG_S_OK) {
            WidenExceptionRecord(&record, &exception->Record);
            result = ExDbgSystemReadMemory(dump->System, dump->ProcessHandle, information->ContextRecord,
                                           exception->Context, dump->ContextSize);
        }
        if (result != EXDBG_S_OK) {
            ExDbgFree(exception);
            return result;
        }
    }
    if (exception->Record.NumberParameters > 15) exception->Record.NumberParameters = 15;
    *captured = exception;
    return EXDBG_S_OK;
}

/*---------------------------------------------------------------------------
  The generator (XP: FUN_59a8b80a).
---------------------------------------------------------------------------*/
static HRESULT GenerateDump(EXDBG_SYSTEM *system, HANDLE process, DWORD processId, HANDLE file,
                            DWORD dumpType, const EXDBG_EXCEPTION_INFORMATION64 *exceptionParam,
                            const MINIDUMP_USER_STREAM_INFORMATION *userStreamParam,
                            const MINIDUMP_CALLBACK_INFORMATION *callbackParam)
{
    EXDBG_DUMP dump;
    EXDBG_LAYOUT layout;
    EXDBG_EXCEPTION *exception = NULL;
    EXDBG_PROCESS *model = NULL;
    const MINIDUMP_USER_STREAM *userStreams = NULL;
    DWORD userStreamCount = 0, index;
    BYTE *clear = (BYTE *)&dump;
    HRESULT result;

    if (dumpType & ~EXDBG_VALID_DUMP_TYPES) return EXDBG_E_INVALIDARG;
    if (dumpType & MiniDumpWithoutOptionalData)
        dumpType &= ~(DWORD)(MiniDumpWithFullMemory | MiniDumpWithIndirectlyReferencedMemory |
                             MiniDumpWithPrivateReadWriteMemory);
    if (dumpType & MiniDumpWithFullMemory)
        dumpType &= ~(DWORD)(MiniDumpWithDataSegs | MiniDumpFilterMemory | MiniDumpScanMemory |
                             MiniDumpWithIndirectlyReferencedMemory | MiniDumpWithProcessThreadData |
                             MiniDumpWithPrivateReadWriteMemory);

    for (index = 0; index < sizeof(dump); index++) clear[index] = 0;
    dump.ProcessHandle = process;
    dump.ProcessId = processId;
    dump.System = system;
    dump.File = file;
    dump.DumpType = dumpType;
    if (callbackParam != NULL) {
        dump.CallbackRoutine = callbackParam->CallbackRoutine;
        dump.CallbackParam = callbackParam->CallbackParam;
    }
    result = InitializeMachine(&dump);
    if (result != EXDBG_S_OK) return result;
    result = CaptureException(&dump, exceptionParam, &exception);
    if (result != EXDBG_S_OK) return result;
    if (userStreamParam != NULL) {
        userStreamCount = userStreamParam->UserStreamCount;
        userStreams = userStreamParam->UserStreamArray;
    }

    result = ExDbgGatherProcess(&dump, &model);
    if (result == EXDBG_S_OK) result = ExDbgScanMemory(&dump, model);
    if (result == EXDBG_S_OK) result = ExDbgRunCallbacks(&dump, model);
    if (result == EXDBG_S_OK)
        result = ExDbgLayout(&dump, model, &layout, exception != NULL, userStreams, userStreamCount);
    if (result == EXDBG_S_OK)
        result = ExDbgWriteDump(&dump, &layout, model, exception, userStreams, userStreamCount);

    ExDbgFree(exception);
    ExDbgFreeProcess(&dump, model);
    return result;
}

/*---------------------------------------------------------------------------
  Exports.
---------------------------------------------------------------------------*/
BOOL WINAPI ExDbgMiniDumpWriteDump(HANDLE process, DWORD processId, HANDLE file, DWORD dumpType,
                                   const MINIDUMP_EXCEPTION_INFORMATION *exceptionParam,
                                   const MINIDUMP_USER_STREAM_INFORMATION *userStreamParam,
                                   const MINIDUMP_CALLBACK_INFORMATION *callbackParam)
{
    EXDBG_SYSTEM *system = NULL;
    EXDBG_EXCEPTION_INFORMATION64 exception;
    HRESULT result = ExDbgSystemCreate(&system);
    if (result == EXDBG_S_OK && exceptionParam != NULL) {
        /* XP reads the caller's EXCEPTION_POINTERS without a guard, as
           here; a failed read from the target ends the call below. */
        EXDBG_EXCEPTION_POINTERS pointers = { NULL, NULL };
        exception.ThreadId = exceptionParam->ThreadId;
        exception.ClientPointers = exceptionParam->ClientPointers;
        if (!exceptionParam->ClientPointers)
            pointers = *exceptionParam->ExceptionPointers;
        else
            result = ExDbgSystemReadMemory(system, process,
                                           SignExtend((DWORD)(ULONG_PTR)exceptionParam->ExceptionPointers),
                                           &pointers, sizeof(pointers));
        exception.ExceptionRecord = SignExtend((DWORD)(ULONG_PTR)pointers.ExceptionRecord);
        exception.ContextRecord = SignExtend((DWORD)(ULONG_PTR)pointers.ContextRecord);
    }
    if (result == EXDBG_S_OK)
        result = GenerateDump(system, process, processId, file, dumpType,
                              exceptionParam != NULL ? &exception : NULL, userStreamParam, callbackParam);
    ExDbgSystemDestroy(system);
    if (result != EXDBG_S_OK) SetLastError((DWORD)result);
    return result == EXDBG_S_OK;
}

/* XP: 0x59a8b019 -- the first directory entry of the type asked for; no
   other checks and no last error, as XP's. */
BOOL WINAPI ExDbgMiniDumpReadDumpStream(PVOID baseOfDump, ULONG streamNumber,
                                        MINIDUMP_DIRECTORY **directory, PVOID *streamPointer,
                                        ULONG *streamSize)
{
    const MINIDUMP_HEADER *header = (const MINIDUMP_HEADER *)baseOfDump;
    MINIDUMP_DIRECTORY *entries;
    DWORD index;
    if (header->Signature != MINIDUMP_SIGNATURE || (header->Version & 0xFFFF) != MINIDUMP_VERSION)
        return FALSE;
    entries = (MINIDUMP_DIRECTORY *)((BYTE *)baseOfDump + header->StreamDirectoryRva);
    for (index = 0; index < header->NumberOfStreams; index++) {
        if (entries[index].StreamType == streamNumber) {
            if (directory != NULL) *directory = &entries[index];
            if (streamPointer != NULL) *streamPointer = (BYTE *)baseOfDump + entries[index].Location.Rva;
            if (streamSize != NULL) *streamSize = entries[index].Location.DataSize;
            return TRUE;
        }
    }
    return FALSE;
}

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == EXDBG_DLL_PROCESS_ATTACH) DisableThreadLibraryCalls((HMODULE)instance);
    return TRUE;
}
