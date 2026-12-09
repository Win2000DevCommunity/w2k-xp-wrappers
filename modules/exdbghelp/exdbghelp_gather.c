/*===========================================================================
  exdbghelp_gather.c -- the process model a minidump is written from, as
                        Windows XP's dbghelp.dll 5.1.2600.5512 builds it.

  ExDbgGatherProcess (XP: FUN_59a8d2b7) walks the target the way XP's
  Windows 2000 provider does -- threads from a Toolhelp snapshot, modules
  from psapi -- and asks the caller's callback about each one
  (IncludeThreadCallback / IncludeModuleCallback) before it is captured:

    * a thread is opened and suspended (not the calling thread itself), its
      full context read (CONTEXT_ALL with the extended registers), its TEB
      and stack bounds looked up; its stack range starts 4 bytes below ESP;
    * a module's identity (size, checksum, timestamp) and its CodeView and
      misc debug records come from its FILE when the file can be mapped,
      else from the image in memory (no debug records then); its version
      resource comes from the file; its path is the long path name.

  Then ExDbgScanMemory (XP: FUN_59a8b679) marks the modules the stacks and
  registers point into (MiniDumpScanMemory / MiniDumpFilterMemory) and adds
  the memory around stack values that point elsewhere
  (MiniDumpWithIndirectlyReferencedMemory), and ExDbgRunCallbacks (XP:
  FUN_59a8a186) gives the callback the final say on each module and thread
  and lets it add memory (MemoryCallback).

  XP's writer is strict, and so is this one: a thread whose context or TEB
  cannot be read, or a module whose path cannot be read, fails the dump --
  only a thread that has already exited is skipped quietly.
===========================================================================*/
#include "exdbghelp_private.h"

#define THREAD_ALL_ACCESS_NT4   0x001F03FFUL     /* what XP's writer opens threads with */

/*---------------------------------------------------------------------------
  The default write flags and the include callbacks.
---------------------------------------------------------------------------*/

/* XP: FUN_59a8bad4. */
static DWORD DefaultModuleFlags(EXDBG_DUMP *dump)
{
    DWORD flags = ModuleWriteModule | ModuleWriteMiscRecord | ModuleWriteCvRecord;
    if (dump->DumpType & MiniDumpWithDataSegs) flags |= ModuleWriteDataSeg;
    return flags;
}

static DWORD DefaultThreadFlags(EXDBG_DUMP *dump)
{
    DWORD flags = ThreadWriteThread | ThreadWriteContext;
    if ((dump->DumpType & MiniDumpWithFullMemory) == 0)
        flags |= ThreadWriteStack | ThreadWriteInstructionWindow;  /* (+ BackingStore on IA-64) */
    if (dump->DumpType & MiniDumpWithProcessThreadData) flags |= ThreadWriteThreadData;
    return flags;
}

static void InitCallbackInput(EXDBG_DUMP *dump, MINIDUMP_CALLBACK_INPUT *input, DWORD type)
{
    input->ProcessId = dump->ProcessId;
    input->ProcessHandle = dump->ProcessHandle;
    input->CallbackType = type;
}

/* XP: FUN_59a8bb24. FALSE: leave the thread out. */
static BOOL IncludeThread(EXDBG_DUMP *dump, DWORD threadId, DWORD *flags)
{
    MINIDUMP_CALLBACK_INPUT input;
    MINIDUMP_CALLBACK_OUTPUT output;
    *flags = DefaultThreadFlags(dump);
    if (dump->CallbackRoutine == NULL) return TRUE;
    InitCallbackInput(dump, &input, IncludeThreadCallback);
    input.u.IncludeThreadId = threadId;
    output.u.ThreadWriteFlags = *flags;
    if (!dump->CallbackRoutine(dump->CallbackParam, &input, &output)) return FALSE;
    *flags &= output.u.ThreadWriteFlags;
    return TRUE;
}

/* XP: FUN_59a8bb97 -- note XP's "| ModuleReferencedByMemory" before the
   mask: a callback that sets that bit in its answer keeps it. */
static BOOL IncludeModule(EXDBG_DUMP *dump, ULONG64 base, DWORD *flags)
{
    MINIDUMP_CALLBACK_INPUT input;
    MINIDUMP_CALLBACK_OUTPUT output;
    *flags = DefaultModuleFlags(dump);
    if (dump->CallbackRoutine == NULL) return TRUE;
    InitCallbackInput(dump, &input, IncludeModuleCallback);
    input.u.IncludeModuleBase = base;
    output.u.ModuleWriteFlags = *flags;
    if (!dump->CallbackRoutine(dump->CallbackParam, &input, &output)) return FALSE;
    *flags = (*flags | ModuleReferencedByMemory) & output.u.ModuleWriteFlags;
    return TRUE;
}

/*---------------------------------------------------------------------------
  Threads.
---------------------------------------------------------------------------*/
static void FreeThread(EXDBG_DUMP *dump, EXDBG_THREAD *thread)
{
    if (thread->SuspendCount != 0xFFFFFFFFUL &&
        thread->ThreadId != ExDbgSystemGetCurrentThreadId(dump->System)) {
        ExDbgSystemResumeThread(dump->System, thread->Handle);
        thread->SuspendCount = 0xFFFFFFFFUL;
    }
    ExDbgSystemCloseThread(dump->System, thread->Handle);
    thread->Handle = NULL;
    ExDbgFree(thread);
}

/* XP: FUN_59a8bffe. EXDBG_S_OK: captured; EXDBG_S_FALSE: the thread has gone
   and is skipped; an error fails the dump. */
static HRESULT CaptureThread(EXDBG_DUMP *dump, EXDBG_PROCESS *process, DWORD threadId,
                             DWORD flags, EXDBG_THREAD **captured)
{
    EXDBG_THREAD *thread;
    HRESULT result;
    ULONG64 stackPointer, stackLimit;
    DWORD stackSize;

    thread = (EXDBG_THREAD *)ExDbgAllocate(dump, sizeof(EXDBG_THREAD) + dump->ContextSize);
    if (thread == NULL) return EXDBG_E_OUTOFMEMORY;
    thread->ThreadId = threadId;
    result = ExDbgSystemOpenThread(dump->System, THREAD_ALL_ACCESS_NT4, FALSE, threadId, &thread->Handle);
    if (result != EXDBG_S_OK) {
        if (result == EXDBG_E_INVALIDARG || result == EXDBG_E_FILE_NOT_FOUND ||
            result == EXDBG_E_INVALID_CID) {
            ExDbgFree(thread);                     /* exited meanwhile: skip it */
            return EXDBG_S_FALSE;
        }
        if (result >= 0) result = EXDBG_E_FAIL;
        dump->Status |= EXDBG_STATUS_THREAD_OR_MODULE;
        ExDbgFree(thread);
        return result;
    }
    if (thread->ThreadId == ExDbgSystemGetCurrentThreadId(dump->System))
        thread->SuspendCount = 0;                  /* the writing thread is not suspended */
    else
        thread->SuspendCount = ExDbgSystemSuspendThread(dump->System, thread->Handle);
    thread->PriorityClass = 0;
    thread->Priority = 0;
    thread->WriteFlags = flags;
    thread->Context = (BYTE *)(thread + 1);

    /* On the two failures below the dump fails. XP's writer then frees the
       thread's record without resuming the thread or closing its handle,
       which leaves the thread suspended for good; this one resumes it. */
    result = ExDbgSystemGetThreadContext(dump->System, thread->Handle, thread->Context,
                                         dump->ContextSize, &thread->InstructionPointer,
                                         &stackPointer);
    if (result != EXDBG_S_OK) {
        dump->Status |= EXDBG_STATUS_THREAD_OR_MODULE;
        FreeThread(dump, thread);
        return result;
    }
    stackPointer -= 4;              /* x86: the stack range begins below ESP */
    result = ExDbgSystemGetThreadInfo(dump->System, dump->ProcessHandle, thread->Handle,
                                      &thread->Teb, &thread->TebSize, &thread->StackBase, &stackLimit);
    if (result != EXDBG_S_OK) {
        FreeThread(dump, thread);
        return result;
    }
    /* A stack pointer outside [limit, base) keeps the whole committed stack. */
    if (stackPointer < stackLimit || stackPointer >= thread->StackBase)
        thread->StackEnd = stackLimit;
    else
        thread->StackEnd = stackPointer;
    stackSize = (DWORD)(thread->StackBase - thread->StackEnd);
    if (process->MaxStackSize < stackSize) process->MaxStackSize = stackSize;
    *captured = thread;
    return EXDBG_S_OK;
}

/*---------------------------------------------------------------------------
  Modules.
---------------------------------------------------------------------------*/
static void FreeModule(EXDBG_MODULE *module)
{
    ExDbgFree(module->CvRecord);
    module->CvRecord = NULL;
    ExDbgFree(module->MiscRecord);
    module->MiscRecord = NULL;
    ExDbgFree(module);
}

/* The part of a path after its last '\\', '/' or ':' (XP: FUN_59a8c194). */
static WCHAR *FilePart(WCHAR *path)
{
    WCHAR *scan = path + ExDbgWideLength(path);
    while (scan > path) {
        WCHAR unit = scan[-1];
        if (unit == '\\' || unit == '/' || unit == ':') return scan;
        scan--;
    }
    return path;
}

/* A debug record of the given type (2 CodeView, 4 misc) from a module file
   mapped as a plain file (XP: FUN_59a8bf3e): the debug directory's entries,
   the first of that type smaller than the limit; its data must lie inside
   the file. */
#define IMAGE_DIRECTORY_ENTRY_DEBUG   6
#define IMAGE_DEBUG_DIRECTORY_SIZE    0x1C
#define EXDBG_DEBUG_RECORD_LIMIT      0x2800

static DWORD Dword(const BYTE *at) { return at[0] | (at[1] << 8) | (at[2] << 16) | ((DWORD)at[3] << 24); }
static WORD  Word(const BYTE *at)  { return (WORD)(at[0] | (at[1] << 8)); }

/* RVA -> offset in the file (ImageRvaToSection / AddressInSectionTable). */
static BOOL RvaToFileOffset(const BYTE *view, DWORD fileSize, DWORD rva, DWORD *offset)
{
    DWORD sectionTable, sections, index, sizeOfHeaders, ntOffset = Dword(view + 0x3C);
    if (!ExDbgParseNtHeaders(view, fileSize, NULL, NULL, NULL, &sectionTable, &sections)) return FALSE;
    sizeOfHeaders = Dword(view + ntOffset + 0x18 + 0x3C);
    if (rva < sizeOfHeaders) { *offset = rva; return TRUE; }
    for (index = 0; index < sections; index++) {
        const BYTE *section = view + sectionTable + index * 0x28;
        DWORD virtualAddress, sizeOfRawData;
        if ((DWORD)(section - view) + 0x28 > fileSize) return FALSE;
        virtualAddress = Dword(section + 0x0C);
        sizeOfRawData = Dword(section + 0x10);
        if (virtualAddress <= rva && rva < virtualAddress + sizeOfRawData) {
            *offset = rva - virtualAddress + Dword(section + 0x14);   /* PointerToRawData */
            return TRUE;
        }
    }
    return FALSE;
}

static HRESULT ReadDebugRecordFromFile(EXDBG_DUMP *dump, const BYTE *view, DWORD fileSize,
                                       DWORD wantedType, BYTE **record, DWORD *recordSize)
{
    DWORD ntOffset, directoryCount, rva, size, offset, index;
    WORD magic;
    const BYTE *dataDirectories;

    if (!ExDbgParseNtHeaders(view, fileSize, NULL, NULL, NULL, NULL, NULL)) return EXDBG_E_INVALIDARG;
    ntOffset = Dword(view + 0x3C);
    magic = Word(view + ntOffset + 0x18);
    /* NumberOfRvaAndSizes and the data directories (32- and 64-bit headers). */
    if (magic == 0x10B) { directoryCount = Dword(view + ntOffset + 0x18 + 0x5C); dataDirectories = view + ntOffset + 0x18 + 0x60; }
    else                { directoryCount = Dword(view + ntOffset + 0x18 + 0x6C); dataDirectories = view + ntOffset + 0x18 + 0x70; }
    if (IMAGE_DIRECTORY_ENTRY_DEBUG >= directoryCount) return EXDBG_E_INVALIDARG;
    if ((DWORD)(dataDirectories - view) + (IMAGE_DIRECTORY_ENTRY_DEBUG + 1) * 8 > fileSize) return EXDBG_E_INVALIDARG;
    rva = Dword(dataDirectories + IMAGE_DIRECTORY_ENTRY_DEBUG * 8);
    size = Dword(dataDirectories + IMAGE_DIRECTORY_ENTRY_DEBUG * 8 + 4);
    if (rva == 0 || !RvaToFileOffset(view, fileSize, rva, &offset)) return EXDBG_E_INVALIDARG;
    if (size % IMAGE_DEBUG_DIRECTORY_SIZE != 0 || offset > fileSize || size > fileSize - offset ||
        size / IMAGE_DEBUG_DIRECTORY_SIZE == 0)
        return EXDBG_E_INVALIDARG;
    for (index = 0; index < size / IMAGE_DEBUG_DIRECTORY_SIZE; index++) {
        const BYTE *entry = view + offset + index * IMAGE_DEBUG_DIRECTORY_SIZE;
        DWORD type = Dword(entry + 0x0C), sizeOfData = Dword(entry + 0x10);
        DWORD pointerToRawData = Dword(entry + 0x18);
        if (type == wantedType && sizeOfData < EXDBG_DEBUG_RECORD_LIMIT) {
            BYTE *copy;
            DWORD byte;
            if (pointerToRawData > fileSize || sizeOfData > fileSize - pointerToRawData)
                return EXDBG_E_INVALIDARG;
            copy = (BYTE *)ExDbgAllocate(dump, sizeOfData);
            if (copy == NULL) return EXDBG_E_OUTOFMEMORY;
            for (byte = 0; byte < sizeOfData; byte++) copy[byte] = view[pointerToRawData + byte];
            *record = copy;
            *recordSize = sizeOfData;
            return EXDBG_S_OK;
        }
    }
    return EXDBG_E_INVALIDARG;
}

/* XP: FUN_59a8c1d2. */
static HRESULT CaptureModule(EXDBG_DUMP *dump, EXDBG_PROCESS *process, const WCHAR *path,
                             ULONG64 base, DWORD flags, EXDBG_MODULE **captured)
{
    EXDBG_MODULE *module;
    const BYTE *view = NULL;
    DWORD fileSize = 0;
    HRESULT result;

    module = (EXDBG_MODULE *)ExDbgAllocate(dump, sizeof(EXDBG_MODULE));
    if (module == NULL) return EXDBG_E_OUTOFMEMORY;
    if (ExDbgSystemGetImageVersionInfo(dump->System, path, &module->VersionInfo) != EXDBG_S_OK) {
        DWORD *field = (DWORD *)&module->VersionInfo, index;
        for (index = 0; index < 13; index++) field[index] = 0;
    }
    result = ExDbgSystemOpenMapping(dump->System, path, &fileSize, module->FullPath,
                                    EXDBG_PATH_CHARS, &view);
    if (result != EXDBG_S_OK) {
        /* No file: the identity comes from the image in memory, and there
           are no debug records (XP's live provider cannot read them from
           memory). */
        view = NULL;
        result = ExDbgSystemGetImageHeaderInfo(dump->System, dump->ProcessHandle, base,
                                               &module->SizeOfImage, &module->CheckSum,
                                               &module->TimeDateStamp);
        if (result != EXDBG_S_OK) {
            dump->Status |= EXDBG_STATUS_THREAD_OR_MODULE;
            ExDbgFree(module);
            return result;
        }
        ExDbgCopyWide(module->FullPath, path, EXDBG_PATH_CHARS);
    }
    module->Name = (dump->DumpType & MiniDumpFilterModulePaths) ? FilePart(module->FullPath)
                                                                : module->FullPath;
    module->BaseOfImage = base;
    module->WriteFlags = flags;
    if (view != NULL) {
        if (!ExDbgParseNtHeaders(view, fileSize, &module->SizeOfImage, &module->CheckSum,
                                 &module->TimeDateStamp, NULL, NULL)) {
            ExDbgSystemCloseMapping(dump->System, view);
            dump->Status |= EXDBG_STATUS_THREAD_OR_MODULE;
            ExDbgFree(module);
            return EXDBG_E_BAD_IMAGE;
        }
        if (module->WriteFlags & ModuleWriteCvRecord)
            ReadDebugRecordFromFile(dump, view, fileSize, 2, &module->CvRecord, &module->CvRecordSize);
        if (module->WriteFlags & ModuleWriteMiscRecord)
            ReadDebugRecordFromFile(dump, view, fileSize, 4, &module->MiscRecord, &module->MiscRecordSize);
        ExDbgSystemCloseMapping(dump->System, view);
    }
    *captured = module;
    return EXDBG_S_OK;
}

/*---------------------------------------------------------------------------
  The process.
---------------------------------------------------------------------------*/
void ExDbgFreeProcess(EXDBG_DUMP *dump, EXDBG_PROCESS *process)
{
    EXDBG_LIST *link;
    if (process == NULL) return;
    for (link = process->Modules.Next; link != &process->Modules; ) {
        EXDBG_MODULE *module = EXDBG_CONTAINER(link, EXDBG_MODULE, Link);
        link = link->Next;
        FreeModule(module);
    }
    for (link = process->Threads.Next; link != &process->Threads; ) {
        EXDBG_THREAD *thread = EXDBG_CONTAINER(link, EXDBG_THREAD, Link);
        link = link->Next;
        FreeThread(dump, thread);
    }
    for (link = process->MemoryBlocks.Next; link != &process->MemoryBlocks; ) {
        EXDBG_MEMORY_BLOCK *block = EXDBG_CONTAINER(link, EXDBG_MEMORY_BLOCK, Link);
        link = link->Next;
        ExDbgFree(block);
    }
    ExDbgFree(process);
}

/* XP: FUN_59a8c5a4. FILETIME (100 ns since 1601) to seconds, and to seconds
   since 1970 for the creation time. */
#define EXDBG_SECONDS_1601_TO_1970   11644473600ULL

static HRESULT CreateProcessModel(EXDBG_DUMP *dump, EXDBG_PROCESS **created)
{
    EXDBG_PROCESS *process = (EXDBG_PROCESS *)ExDbgAllocate(dump, sizeof(EXDBG_PROCESS));
    ULONG64 createTime, kernelTime, userTime;
    HRESULT result;
    if (process == NULL) return EXDBG_E_OUTOFMEMORY;
    process->ProcessId = dump->ProcessId;
    process->ProcessHandle = dump->ProcessHandle;
    ExDbgListInit(&process->Threads);
    ExDbgListInit(&process->Modules);
    ExDbgListInit(&process->MemoryBlocks);
    result = ExDbgSystemGetPeb(dump->System, dump->ProcessHandle, &process->Peb, &process->PebSize);
    if (result != EXDBG_S_OK) {
        if (dump->DumpType & MiniDumpWithProcessThreadData) {
            ExDbgFree(process);
            return result;
        }
        process->Peb = 0;
        process->PebSize = 0;
    }
    if (ExDbgSystemGetProcessTimes(dump->System, dump->ProcessHandle, &createTime, &kernelTime,
                                   &userTime) == EXDBG_S_OK) {
        process->TimesValid = TRUE;
        process->CreateTime = (DWORD)(ExDbgDivide64(createTime, 10000000UL) - EXDBG_SECONDS_1601_TO_1970);
        process->UserTimeField = (DWORD)ExDbgDivide64(kernelTime, 10000000UL);   /* as XP's writer */
        process->KernelTimeField = (DWORD)ExDbgDivide64(userTime, 10000000UL);
    }
    *created = process;
    return EXDBG_S_OK;
}

HRESULT ExDbgGatherProcess(EXDBG_DUMP *dump, EXDBG_PROCESS **gathered)
{
    EXDBG_PROCESS *process;
    HRESULT result;
    DWORD threadId, flags;
    ULONG64 base;
    WCHAR path[EXDBG_ENUM_PATH_CHARS];

    *gathered = NULL;
    result = CreateProcessModel(dump, &process);
    if (result != EXDBG_S_OK) return result;
    result = ExDbgSystemStartProcessEnum(dump->System, dump->ProcessHandle, dump->ProcessId);
    if (result != EXDBG_S_OK) {
        ExDbgFreeProcess(dump, process);
        return result;
    }

    /* Threads. */
    while ((result = ExDbgSystemEnumThreads(dump->System, &threadId)) != EXDBG_S_FALSE) {
        if (result != EXDBG_S_OK) goto finish;
        if (IncludeThread(dump, threadId, &flags) && (flags & ThreadWriteThread)) {
            EXDBG_THREAD *thread;
            result = CaptureThread(dump, process, threadId, flags, &thread);
            if (result < 0) goto finish;
            if (result == EXDBG_S_OK) {
                process->NumberOfThreads++;
                ExDbgListAppend(&process->Threads, &thread->Link);
            }
        }
    }

    /* Modules. */
    while ((result = ExDbgSystemEnumModules(dump->System, &base, path, EXDBG_ENUM_PATH_CHARS)) != EXDBG_S_FALSE) {
        if (result != EXDBG_S_OK) goto finish;
        if (IncludeModule(dump, base, &flags) && (flags & ModuleWriteModule)) {
            EXDBG_MODULE *module;
            result = CaptureModule(dump, process, path, base, flags, &module);
            if (result != EXDBG_S_OK) goto finish;
            process->NumberOfModules++;
            ExDbgListAppend(&process->Modules, &module->Link);
        }
    }
    /* (Function tables: none on x86. Unloaded modules: Windows 2000 keeps
       no unload event trace, so XP's provider never lists one.) */
    result = EXDBG_S_OK;

finish:
    ExDbgSystemFinishProcessEnum(dump->System);
    if (result != EXDBG_S_OK) {
        ExDbgFreeProcess(dump, process);
        return result;
    }
    ExDbgAddPrivateReadWriteMemory(dump, process);
    *gathered = process;
    return EXDBG_S_OK;
}

/*---------------------------------------------------------------------------
  Memory scans.
---------------------------------------------------------------------------*/
EXDBG_MODULE *ExDbgFindModule(EXDBG_PROCESS *process, ULONG64 address)
{
    EXDBG_LIST *link;
    for (link = process->Modules.Next; link != &process->Modules; link = link->Next) {
        EXDBG_MODULE *module = EXDBG_CONTAINER(link, EXDBG_MODULE, Link);
        if (module->BaseOfImage <= address && address < module->BaseOfImage + module->SizeOfImage)
            return module;
    }
    return NULL;
}

/* A pointer-sized value read from the target, widened as XP widens 32-bit
   addresses: sign extension. */
static ULONG64 PointerValue(EXDBG_DUMP *dump, const BYTE *at)
{
    (void)dump;
    return (ULONG64)(long long)(LONG)Dword(at);
}

/* MiniDumpFilterMemory (XP: FUN_59a8b09e, as the thread list calls it): every
   pointer-sized value of a stack that points neither into a module nor into
   any thread's stack is zeroed in the copy written; a value pointing into a
   module marks that module as referenced. */
void ExDbgFilterMemory(EXDBG_DUMP *dump, EXDBG_PROCESS *process, ULONG64 start, DWORD size,
                       BYTE *data, DWORD type)
{
    DWORD count, index;
    if (type != EXDBG_MEMORY_STACK || start == 0 || size == 0) return;
    if ((start & (dump->PointerSize - 1)) != 0) return;
    count = size / dump->PointerSize;
    for (index = 0; index < count; index++) {
        BYTE *at = data + index * dump->PointerSize;
        ULONG64 value = PointerValue(dump, at);
        EXDBG_MODULE *module = ExDbgFindModule(process, value);
        EXDBG_LIST *link;
        if (module != NULL) {
            module->WriteFlags |= ModuleReferencedByMemory;
            continue;
        }
        for (link = process->Threads.Next; link != &process->Threads; link = link->Next) {
            EXDBG_THREAD *thread = EXDBG_CONTAINER(link, EXDBG_THREAD, Link);
            if (thread->StackEnd <= value && value < thread->StackBase) break;
        }
        if (link == &process->Threads) {
            DWORD byte;
            for (byte = 0; byte < dump->PointerSize; byte++) at[byte] = 0;
        }
    }
}

/* The integer registers of a context (Edi .. Esp on x86) as references
   (XP: FUN_59a89fe4). */
static void MarkRegisterReferences(EXDBG_DUMP *dump, EXDBG_PROCESS *process, EXDBG_THREAD *thread)
{
    DWORD index;
    for (index = 0; index < dump->RegisterCount; index++) {
        EXDBG_MODULE *module = ExDbgFindModule(process,
            PointerValue(dump, thread->Context + dump->RegistersOffset + index * dump->PointerSize));
        if (module != NULL) module->WriteFlags |= ModuleReferencedByMemory;
    }
}

/* MiniDumpScanMemory / MiniDumpFilterMemory (XP: FUN_59a8b4cb). */
static void MarkStackReferences(EXDBG_DUMP *dump, EXDBG_PROCESS *process, BYTE *buffer)
{
    EXDBG_LIST *link;
    for (link = process->Threads.Next; link != &process->Threads; link = link->Next) {
        EXDBG_THREAD *thread = EXDBG_CONTAINER(link, EXDBG_THREAD, Link);
        DWORD size = (DWORD)(thread->StackBase - thread->StackEnd), bytesRead, index;
        MarkRegisterReferences(dump, process, thread);
        if (thread->StackEnd == 0 || size == 0 || (thread->StackEnd & (dump->PointerSize - 1)) != 0)
            continue;
        if (ExDbgSystemReadMemoryPartial(dump->System, dump->ProcessHandle, thread->StackEnd,
                                         buffer, size, &bytesRead) != EXDBG_S_OK)
            continue;
        for (index = 0; index < bytesRead / dump->PointerSize; index++) {
            EXDBG_MODULE *module = ExDbgFindModule(process, PointerValue(dump, buffer + index * dump->PointerSize));
            if (module != NULL) module->WriteFlags |= ModuleReferencedByMemory;
        }
    }
}

/* MiniDumpWithIndirectlyReferencedMemory (XP: FUN_59a8a037 per stack): a
   quarter page of memory around every stack value that does not point into
   a module (from 1/16 page before it). */
static HRESULT AddIndirectMemory(EXDBG_DUMP *dump, EXDBG_PROCESS *process, ULONG64 start,
                                 DWORD size, BYTE *buffer)
{
    HRESULT result;
    DWORD bytesRead, index;
    if (start == 0 || size == 0 || (start & (dump->PointerSize - 1)) != 0) return EXDBG_S_OK;
    result = ExDbgSystemReadMemoryPartial(dump->System, dump->ProcessHandle, start, buffer, size,
                                          &bytesRead);
    if (result != EXDBG_S_OK) return result;      /* (and the scan stops, as XP's does) */
    for (index = 0; index < bytesRead / dump->PointerSize; index++) {
        ULONG64 value = PointerValue(dump, buffer + index * dump->PointerSize);
        if (ExDbgFindModule(process, value) == NULL) {
            DWORD before = dump->PageSize >> 4;
            ULONG64 from = value < before ? 0 : value - before;
            HRESULT step = ExDbgAddMemoryBlock(dump, process, EXDBG_MEMORY_INDIRECT, from, dump->PageSize >> 2);
            if (step != EXDBG_S_OK) result = step;
        }
    }
    return result;
}

/* XP: FUN_59a8b679 (and FUN_59a8a124 for the indirect memory, which stops
   at the first thread whose stack reports an error). */
HRESULT ExDbgScanMemory(EXDBG_DUMP *dump, EXDBG_PROCESS *process)
{
    BYTE *buffer = (BYTE *)ExDbgAllocate(dump, process->MaxStackSize);
    if (buffer == NULL) return EXDBG_E_OUTOFMEMORY;
    if (dump->DumpType & (MiniDumpFilterMemory | MiniDumpScanMemory))
        MarkStackReferences(dump, process, buffer);
    if (dump->DumpType & MiniDumpWithIndirectlyReferencedMemory) {
        EXDBG_LIST *link;
        for (link = process->Threads.Next; link != &process->Threads; link = link->Next) {
            EXDBG_THREAD *thread = EXDBG_CONTAINER(link, EXDBG_THREAD, Link);
            if (AddIndirectMemory(dump, process, thread->StackEnd,
                                  (DWORD)(thread->StackBase - thread->StackEnd), buffer) != EXDBG_S_OK)
                break;
        }
    }
    ExDbgFree(buffer);
    return EXDBG_S_OK;
}

/*---------------------------------------------------------------------------
  The callback phase (XP: FUN_59a8a186): module and thread callbacks may
  only clear write flags; FALSE from either aborts the dump; then memory
  callbacks until one returns FALSE or a size of 0.
---------------------------------------------------------------------------*/
HRESULT ExDbgRunCallbacks(EXDBG_DUMP *dump, EXDBG_PROCESS *process)
{
    MINIDUMP_CALLBACK_INPUT input;
    MINIDUMP_CALLBACK_OUTPUT output;
    EXDBG_LIST *link;

    if (dump->CallbackRoutine == NULL) return EXDBG_S_OK;
    InitCallbackInput(dump, &input, ModuleCallback);
    for (link = process->Modules.Next; link != &process->Modules; link = link->Next) {
        EXDBG_MODULE *module = EXDBG_CONTAINER(link, EXDBG_MODULE, Link);
        input.u.Module.FullPath = module->FullPath;
        input.u.Module.BaseOfImage = module->BaseOfImage;
        input.u.Module.SizeOfImage = module->SizeOfImage;
        input.u.Module.CheckSum = module->CheckSum;
        input.u.Module.TimeDateStamp = module->TimeDateStamp;
        input.u.Module.VersionInfo = module->VersionInfo;
        input.u.Module.CvRecord = module->CvRecord;
        input.u.Module.SizeOfCvRecord = module->CvRecordSize;
        input.u.Module.MiscRecord = module->MiscRecord;
        input.u.Module.SizeOfMiscRecord = module->MiscRecordSize;
        output.u.ModuleWriteFlags = module->WriteFlags;
        if (!dump->CallbackRoutine(dump->CallbackParam, &input, &output)) return EXDBG_E_ABORT;
        module->WriteFlags &= output.u.ModuleWriteFlags;
    }
    input.CallbackType = ThreadCallback;          /* (ThreadExCallback: IA-64 only) */
    for (link = process->Threads.Next; link != &process->Threads; link = link->Next) {
        EXDBG_THREAD *thread = EXDBG_CONTAINER(link, EXDBG_THREAD, Link);
        DWORD byte;
        input.u.Thread.ThreadId = thread->ThreadId;
        input.u.Thread.ThreadHandle = thread->Handle;
        for (byte = 0; byte < EXDBG_X86_CONTEXT_SIZE; byte++)   /* XP copies a whole CONTEXT */
            input.u.Thread.Context[byte] = byte < dump->ContextSize ? thread->Context[byte] : 0;
        input.u.Thread.SizeOfContext = dump->ContextSize;
        input.u.Thread.StackBase = thread->StackBase;
        input.u.Thread.StackEnd = thread->StackEnd;
        output.u.ThreadWriteFlags = thread->WriteFlags;
        if (!dump->CallbackRoutine(dump->CallbackParam, &input, &output)) return EXDBG_E_ABORT;
        thread->WriteFlags &= output.u.ThreadWriteFlags;
    }
    input.CallbackType = MemoryCallback;
    for (;;) {
        output.u.Memory.MemoryBase = 0;
        output.u.Memory.MemorySize = 0;
        if (!dump->CallbackRoutine(dump->CallbackParam, &input, &output) || output.u.Memory.MemorySize == 0)
            break;
        ExDbgAddMemoryBlock(dump, process, EXDBG_MEMORY_CALLBACK, output.u.Memory.MemoryBase,
                            output.u.Memory.MemorySize);
    }
    return EXDBG_S_OK;
}
