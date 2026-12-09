/*===========================================================================
  exdbghelp_write.c -- the minidump file: its layout and every stream, as
                       Windows XP's dbghelp.dll 5.1.2600.5512 writes them.

  XP's writer measures everything first and gives each kind of data a
  region of its own (XP: FUN_59a8a5cf), in this order:

      header, stream directory, system information, misc information,
      exception, thread list, module list, (unloaded modules, function
      tables: never on x86 Windows 2000), strings, "other" data (contexts,
      debug records), user streams, memory descriptors, memory data,
      handle data -- and, for MiniDumpWithFullMemory, the Memory64 list
      after everything else

  then fills the regions (XP: FUN_59a8b6db), each through its own cursor
  that may never pass the region's measured end. The stream directory has
  room for 7 streams, one more for an exception, one per user stream and one
  for handle data; a stream with nothing in it (no exception, no handles, an
  empty user stream) gets no entry, and its slot stays zero -- part of the
  format XP's writer produces.

  Every value written is the one XP's writer writes; where XP's choices look
  odd they are named (the header's CheckSum holds the writer's status bits,
  PriorityClass and Priority are 0, a module's debug-record sizes are kept
  even when a callback drops the record itself).
===========================================================================*/
#include "exdbghelp_private.h"

/*---------------------------------------------------------------------------
  Writing into the regions.
---------------------------------------------------------------------------*/

/* XP: FUN_59a896a9. */
static HRESULT WriteAt(EXDBG_DUMP *dump, DWORD rva, const void *data, DWORD size)
{
    HRESULT result = ExDbgOutputSeek(dump->File, rva);
    if (result == EXDBG_S_OK) result = ExDbgOutputWrite(dump->File, data, size);
    return result;
}

/* One item of a region, at the region's cursor (XP: FUN_59a896df "other",
   FUN_59a89816 threads, FUN_59a8990c modules). */
static HRESULT WriteToRegion(EXDBG_DUMP *dump, DWORD regionRva, DWORD regionSize, DWORD *cursor,
                             const void *data, DWORD size, DWORD *rva)
{
    DWORD at = *cursor;
    HRESULT result;
    if (regionRva + regionSize < at + size) return EXDBG_E_INVALIDARG;
    result = WriteAt(dump, at, data, size);
    if (result != EXDBG_S_OK) return result;
    if (rva != NULL) *rva = at;
    *cursor += size;
    return EXDBG_S_OK;
}

static HRESULT WriteOther(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout, const void *data, DWORD size, DWORD *rva)
{
    return WriteToRegion(dump, layout->RvaOfOther, layout->SizeOfOther, &layout->RvaForCurrentOther,
                         data, size, rva);
}

/* A MINIDUMP_STRING -- byte length, characters, terminating NUL (XP:
   FUN_59a8987c). */
static HRESULT WriteString(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout, const WCHAR *text, DWORD *rva)
{
    DWORD at = layout->RvaForCurrentString;
    DWORD bytes = ExDbgWideLength(text) * 2;
    DWORD total = bytes + 6;
    HRESULT result;
    if (layout->RvaOfStringData + layout->SizeOfStringData < total + at) return EXDBG_E_INVALIDARG;
    result = ExDbgOutputSeek(dump->File, at);
    if (result == EXDBG_S_OK) result = ExDbgOutputWrite(dump->File, &bytes, 4);
    if (result == EXDBG_S_OK) result = ExDbgOutputWrite(dump->File, text, bytes + 2);
    if (result != EXDBG_S_OK) return result;
    if (rva != NULL) *rva = at;
    layout->RvaForCurrentString += total;
    return EXDBG_S_OK;
}

/* Memory data and its descriptor (XP: FUN_59a8974f). */
static HRESULT WriteMemoryData(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout, const void *data,
                               ULONG64 start, DWORD size, DWORD *rva)
{
    DWORD descriptorAt = layout->RvaForCurrentMemoryDescriptor;
    DWORD dataAt = layout->RvaForCurrentMemoryData;
    MINIDUMP_MEMORY_DESCRIPTOR descriptor;
    HRESULT result;
    if (layout->RvaOfMemoryDescriptors + layout->SizeOfMemoryDescriptors < descriptorAt + sizeof(descriptor) ||
        layout->RvaOfMemoryData + layout->SizeOfMemoryData < dataAt + size)
        return EXDBG_E_INVALIDARG;
    result = WriteAt(dump, dataAt, data, size);
    if (result != EXDBG_S_OK) return result;
    descriptor.StartOfMemoryRange = start;
    descriptor.Memory.DataSize = size;
    descriptor.Memory.Rva = dataAt;
    result = WriteAt(dump, descriptorAt, &descriptor, sizeof(descriptor));
    if (result != EXDBG_S_OK) return result;
    layout->RvaForCurrentMemoryDescriptor += sizeof(descriptor);
    layout->RvaForCurrentMemoryData += size;
    if (rva != NULL) *rva = dataAt;
    return EXDBG_S_OK;
}

/* Read a range from the target and write it (XP: FUN_59a8b25e); a stack is
   filtered first with MiniDumpFilterMemory. */
static HRESULT WriteMemoryRange(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout, EXDBG_PROCESS *process,
                                ULONG64 start, DWORD size, BOOL filter, DWORD type, DWORD *rva)
{
    BYTE *buffer = (BYTE *)ExDbgAllocate(dump, size);
    HRESULT result;
    if (buffer == NULL) return EXDBG_E_OUTOFMEMORY;
    result = ExDbgSystemReadMemory(dump->System, dump->ProcessHandle, start, buffer, size);
    if (result == EXDBG_S_OK) {
        if (filter) ExDbgFilterMemory(dump, process, start, size, buffer, type);
        result = WriteMemoryData(dump, layout, buffer, start, size, rva);
    }
    ExDbgFree(buffer);
    return result;
}

/*---------------------------------------------------------------------------
  Measuring.
---------------------------------------------------------------------------*/

/* XP: FUN_59a8a4b6 -- the system information and its service pack string. */
static HRESULT MeasureSystemInfo(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout)
{
    WCHAR csd[128];
    HRESULT result = ExDbgSystemGetCsdString(dump->System, csd, 128);
    DWORD bytes;
    if (result != EXDBG_S_OK) return result;
    bytes = ExDbgWideLength(csd) * 2 + 2;
    layout->SizeOfStringData += bytes + 4;
    layout->SizeOfCsdString = bytes;
    layout->SizeOfSystemInfo = sizeof(MINIDUMP_SYSTEM_INFO);
    return EXDBG_S_OK;
}

/* XP: FUN_59a89d74 -- and, as a side effect XP also has here, the
   instruction windows and TEBs join the memory ranges. */
static void MeasureThreads(EXDBG_DUMP *dump, EXDBG_PROCESS *process, EXDBG_LAYOUT *layout)
{
    DWORD count = 0, contexts = 0, ranges = 0, rangeBytes = 0;
    EXDBG_LIST *link;
    layout->ThreadStructSize = sizeof(MINIDUMP_THREAD);
    for (link = process->Threads.Next; link != &process->Threads; link = link->Next) {
        EXDBG_THREAD *thread = EXDBG_CONTAINER(link, EXDBG_THREAD, Link);
        if ((thread->WriteFlags & ThreadWriteThread) == 0) continue;
        count++;
        if (thread->WriteFlags & ThreadWriteContext) contexts += dump->ContextSize;
        if (thread->WriteFlags & ThreadWriteStack) {
            ranges++;
            rangeBytes += (DWORD)(thread->StackBase - thread->StackEnd);
        }
        if (thread->WriteFlags & ThreadWriteInstructionWindow)
            ExDbgAddInstructionWindow(dump, process, thread);
        if ((thread->WriteFlags & ThreadWriteThreadData) && thread->TebSize != 0)
            ExDbgAddTebMemory(dump, process, thread);
    }
    process->NumberOfThreadsToWrite = count;
    layout->SizeOfOther += contexts;
    layout->SizeOfMemoryData += rangeBytes;
    layout->SizeOfMemoryDescriptors += ranges * sizeof(MINIDUMP_MEMORY_DESCRIPTOR);
    layout->SizeOfThreadList += layout->ThreadStructSize * count + 4;
}

/* XP: FUN_59a89e59 -- and the data sections join the memory ranges. */
static void MeasureModules(EXDBG_DUMP *dump, EXDBG_PROCESS *process, EXDBG_LAYOUT *layout)
{
    DWORD count = 0, strings = 0, other = 0;
    EXDBG_LIST *link;
    for (link = process->Modules.Next; link != &process->Modules; link = link->Next) {
        EXDBG_MODULE *module = EXDBG_CONTAINER(link, EXDBG_MODULE, Link);
        if ((module->WriteFlags & ModuleWriteModule) == 0) continue;
        count++;
        strings += 6 + ExDbgWideLength(module->Name) * 2;
        if (module->WriteFlags & ModuleWriteCvRecord)   other += module->CvRecordSize;
        if (module->WriteFlags & ModuleWriteMiscRecord) other += module->MiscRecordSize;
        if (module->WriteFlags & ModuleWriteDataSeg) ExDbgAddDataSegments(dump, process, module);
    }
    process->NumberOfModulesToWrite = count;
    layout->SizeOfStringData += strings;
    layout->SizeOfOther += other;
    layout->SizeOfModuleList += count * sizeof(MINIDUMP_MODULE) + 4;
}

/* XP: FUN_59a8a5cf. */
HRESULT ExDbgLayout(EXDBG_DUMP *dump, EXDBG_PROCESS *process, EXDBG_LAYOUT *layout,
                    BOOL hasException, const MINIDUMP_USER_STREAM *userStreams, DWORD userStreamCount)
{
    DWORD rva, index, userBytes = 0, streams;
    HRESULT result;
    BYTE *clear = (BYTE *)layout;
    for (index = 0; index < sizeof(*layout); index++) clear[index] = 0;

    streams = userStreamCount + (hasException ? 8 : 7);
    if (dump->DumpType & MiniDumpWithHandleData) streams++;
    layout->NumberOfStreams = streams;
    layout->SizeOfDirectory = streams * sizeof(MINIDUMP_DIRECTORY);
    layout->RvaOfDirectory = sizeof(MINIDUMP_HEADER);
    layout->RvaOfSystemInfo = layout->SizeOfDirectory + sizeof(MINIDUMP_HEADER);
    result = MeasureSystemInfo(dump, layout);
    if (result != EXDBG_S_OK) return result;
    layout->RvaOfMiscInfo = layout->RvaOfSystemInfo + layout->SizeOfSystemInfo;
    rva = layout->RvaOfMiscInfo + sizeof(MINIDUMP_MISC_INFO);
    layout->RvaOfException = rva;
    if (hasException) {
        layout->SizeOfException = sizeof(MINIDUMP_EXCEPTION_STREAM);
        layout->SizeOfOther += dump->ContextSize;
    }
    rva += layout->SizeOfException;
    layout->RvaOfThreadList = rva;
    layout->RvaForCurrentThread = rva;
    MeasureThreads(dump, process, layout);
    MeasureModules(dump, process, layout);
    if ((dump->DumpType & MiniDumpWithProcessThreadData) && process->PebSize != 0)
        ExDbgAddPebMemory(dump, process);
    ExDbgRemoveThreadStacks(dump, process);
    layout->SizeOfMemoryData += process->SizeOfMemoryBlocks;
    layout->SizeOfMemoryDescriptors += process->NumberOfMemoryBlocks * sizeof(MINIDUMP_MEMORY_DESCRIPTOR);

    rva = layout->RvaOfThreadList + layout->SizeOfThreadList;
    layout->RvaOfModuleList = rva;
    layout->RvaForCurrentModule = rva;
    rva += layout->SizeOfModuleList;          /* (no unloaded modules, no function tables) */
    layout->RvaOfStringData = rva;
    layout->RvaForCurrentString = rva;
    rva += layout->SizeOfStringData;
    layout->RvaOfOther = rva;
    layout->RvaForCurrentOther = rva;
    for (index = 0; index < userStreamCount; index++) userBytes += userStreams[index].BufferSize;
    layout->RvaOfUserStreams = rva + layout->SizeOfOther;
    layout->SizeOfUserStreams = userBytes;

    /* MiniDumpWithFullMemory writes all memory as one Memory64 list and
       cannot carry separate ranges besides. */
    if ((dump->DumpType & MiniDumpWithFullMemory) &&
        (layout->SizeOfMemoryDescriptors != 0 || layout->SizeOfMemoryData != 0))
        return EXDBG_E_INVALIDARG;
    layout->SizeOfMemoryDescriptors += (dump->DumpType & MiniDumpWithFullMemory)
                                       ? sizeof(MINIDUMP_MEMORY64_LIST_HEADER) : 4;
    rva = layout->RvaOfUserStreams + userBytes;
    layout->RvaOfMemoryDescriptors = rva;
    layout->RvaForCurrentMemoryDescriptor = rva;
    rva += layout->SizeOfMemoryDescriptors;
    layout->RvaOfMemoryData = rva;
    layout->RvaForCurrentMemoryData = rva;
    layout->RvaOfHandleData = rva + layout->SizeOfMemoryData;
    return EXDBG_S_OK;
}

/*---------------------------------------------------------------------------
  The streams.
---------------------------------------------------------------------------*/

/* XP: FUN_59a8a7a2. */
static HRESULT WriteHeader(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout)
{
    MINIDUMP_HEADER header;
    HRESULT result;
    header.Signature = MINIDUMP_SIGNATURE;
    header.Version = MINIDUMP_VERSION | ((DWORD)EXDBG_IMPLEMENTATION_VERSION << 16);
    header.NumberOfStreams = layout->NumberOfStreams;
    header.StreamDirectoryRva = layout->RvaOfDirectory;
    header.CheckSum = dump->Status;
    header.Flags = dump->DumpType;
    result = ExDbgSystemGetTimeDateStamp(dump->System, &header.TimeDateStamp);
    if (result != EXDBG_S_OK) return result;
    return WriteAt(dump, 0, &header, sizeof(header));
}

/* XP: FUN_59a8a3a3. */
static HRESULT WriteSystemInfo(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout)
{
    MINIDUMP_SYSTEM_INFO info;
    WCHAR csd[128];
    HRESULT result;
    DWORD rva = 0;
    ExDbgSystemGetCpuInfo(dump->System, &info.ProcessorArchitecture, &info.ProcessorLevel,
                          &info.ProcessorRevision, &info.NumberOfProcessors, info.Cpu);
    info.ProductType = (BYTE)dump->ProductType;
    info.Reserved2 = 0;
    info.MajorVersion = dump->MajorVersion;
    info.MinorVersion = dump->MinorVersion;
    info.BuildNumber = dump->BuildNumber;
    info.PlatformId = dump->PlatformId;
    info.SuiteMask = dump->SuiteMask;
    result = ExDbgSystemGetCsdString(dump->System, csd, 128);
    if (result != EXDBG_S_OK) return result;
    if (ExDbgWideLength(csd) * 2 + 2 != layout->SizeOfCsdString) return EXDBG_E_INVALIDARG;
    result = WriteString(dump, layout, csd, &rva);
    if (result != EXDBG_S_OK) return result;
    info.CSDVersionRva = rva;
    return WriteAt(dump, layout->RvaOfSystemInfo, &info, sizeof(info));
}

/* XP: FUN_59a8a51c. */
static HRESULT WriteMiscInfo(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout, EXDBG_PROCESS *process)
{
    MINIDUMP_MISC_INFO misc;
    misc.SizeOfInfo = sizeof(misc);
    misc.Flags1 = MINIDUMP_MISC1_PROCESS_ID;
    misc.ProcessId = process->ProcessId;
    misc.ProcessCreateTime = 0;
    misc.ProcessUserTime = 0;
    misc.ProcessKernelTime = 0;
    if (process->TimesValid) {
        misc.Flags1 |= MINIDUMP_MISC1_PROCESS_TIMES;
        misc.ProcessCreateTime = process->CreateTime;
        misc.ProcessUserTime = process->UserTimeField;
        misc.ProcessKernelTime = process->KernelTimeField;
    }
    return WriteAt(dump, layout->RvaOfMiscInfo, &misc, sizeof(misc));
}

/* XP: FUN_59a8a94b. */
static HRESULT WriteException(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout, EXDBG_EXCEPTION *exception)
{
    MINIDUMP_EXCEPTION_STREAM stream;
    DWORD contextRva = 0;
    HRESULT result;
    if (exception == NULL) return EXDBG_S_OK;
    result = WriteOther(dump, layout, exception->Context, dump->ContextSize, &contextRva);
    if (result != EXDBG_S_OK) return result;
    stream.ThreadId = exception->ThreadId;
    stream.__alignment = 0;
    stream.ExceptionRecord = exception->Record;
    stream.ThreadContext.DataSize = dump->ContextSize;
    stream.ThreadContext.Rva = contextRva;
    return WriteAt(dump, layout->RvaOfException, &stream, layout->SizeOfException);
}

/* The memory list's count, then every range (XP: FUN_59a8aa19, FUN_59a8b482). */
static HRESULT WriteMemoryList(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout, EXDBG_PROCESS *process)
{
    DWORD count = (layout->SizeOfMemoryDescriptors - 4) >> 4;
    EXDBG_LIST *link;
    HRESULT result = WriteAt(dump, layout->RvaOfMemoryDescriptors, &count, 4);
    if (result != EXDBG_S_OK) return result;
    layout->RvaForCurrentMemoryDescriptor += 4;
    for (link = process->MemoryBlocks.Next; link != &process->MemoryBlocks; link = link->Next) {
        EXDBG_MEMORY_BLOCK *block = EXDBG_CONTAINER(link, EXDBG_MEMORY_BLOCK, Link);
        result = WriteMemoryRange(dump, layout, process, block->Start, block->Size, FALSE, block->Type, NULL);
        if (result != EXDBG_S_OK) return result;
    }
    return EXDBG_S_OK;
}

/* XP: FUN_59a8b2e4. */
static HRESULT WriteThreads(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout, EXDBG_PROCESS *process)
{
    DWORD count = process->NumberOfThreadsToWrite;
    EXDBG_LIST *link;
    HRESULT result = WriteAt(dump, layout->RvaOfThreadList, &count, 4);
    if (result != EXDBG_S_OK) return result;
    layout->RvaForCurrentThread += 4;
    for (link = process->Threads.Next; link != &process->Threads; link = link->Next) {
        EXDBG_THREAD *thread = EXDBG_CONTAINER(link, EXDBG_THREAD, Link);
        MINIDUMP_THREAD entry;
        DWORD contextRva = 0, stackRva = 0;
        DWORD stackSize = (DWORD)(thread->StackBase - thread->StackEnd);
        if ((thread->WriteFlags & ThreadWriteThread) == 0) continue;
        if (thread->WriteFlags & ThreadWriteContext) {
            result = WriteOther(dump, layout, thread->Context, dump->ContextSize, &contextRva);
            if (result != EXDBG_S_OK) return result;
        }
        if (thread->WriteFlags & ThreadWriteStack) {
            result = WriteMemoryRange(dump, layout, process, thread->StackEnd, stackSize,
                                      (dump->DumpType & MiniDumpFilterMemory) != 0,
                                      EXDBG_MEMORY_STACK, &stackRva);
            if (result != EXDBG_S_OK) return result;
        }
        entry.ThreadId = thread->ThreadId;
        entry.SuspendCount = thread->SuspendCount;
        entry.PriorityClass = thread->PriorityClass;
        entry.Priority = thread->Priority;
        entry.Teb = thread->Teb;
        entry.Stack.StartOfMemoryRange = thread->StackEnd;
        entry.Stack.Memory.DataSize = stackSize;          /* also when the stack is not written */
        entry.Stack.Memory.Rva = stackRva;
        entry.ThreadContext.DataSize = dump->ContextSize; /* also when the context is not written */
        entry.ThreadContext.Rva = contextRva;
        result = WriteToRegion(dump, layout->RvaOfThreadList, layout->SizeOfThreadList,
                               &layout->RvaForCurrentThread, &entry, layout->ThreadStructSize, NULL);
        if (result != EXDBG_S_OK) return result;
    }
    return EXDBG_S_OK;
}

/* XP: FUN_59a899d2. */
static HRESULT WriteModules(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout, EXDBG_PROCESS *process)
{
    DWORD count = process->NumberOfModulesToWrite;
    EXDBG_LIST *link;
    HRESULT result = WriteAt(dump, layout->RvaOfModuleList, &count, 4);
    if (result != EXDBG_S_OK) return result;
    layout->RvaForCurrentModule += 4;
    for (link = process->Modules.Next; link != &process->Modules; link = link->Next) {
        EXDBG_MODULE *module = EXDBG_CONTAINER(link, EXDBG_MODULE, Link);
        MINIDUMP_MODULE entry;
        DWORD nameRva = 0, cvRva = 0, miscRva = 0;
        if ((module->WriteFlags & ModuleWriteModule) == 0) continue;
        result = WriteString(dump, layout, module->Name, &nameRva);
        if (result != EXDBG_S_OK) return result;
        if ((module->WriteFlags & ModuleWriteCvRecord) && module->CvRecord != NULL && module->CvRecordSize != 0) {
            result = WriteOther(dump, layout, module->CvRecord, module->CvRecordSize, &cvRva);
            if (result != EXDBG_S_OK) return result;
        }
        if ((module->WriteFlags & ModuleWriteMiscRecord) && module->MiscRecord != NULL && module->MiscRecordSize != 0) {
            result = WriteOther(dump, layout, module->MiscRecord, module->MiscRecordSize, &miscRva);
            if (result != EXDBG_S_OK) return result;
        }
        entry.BaseOfImage = module->BaseOfImage;
        entry.SizeOfImage = module->SizeOfImage;
        entry.CheckSum = module->CheckSum;
        entry.TimeDateStamp = module->TimeDateStamp;
        entry.ModuleNameRva = nameRva;
        entry.VersionInfo = module->VersionInfo;
        entry.CvRecord.DataSize = module->CvRecordSize;     /* kept even if the record is left out */
        entry.CvRecord.Rva = cvRva;
        entry.MiscRecord.DataSize = module->MiscRecordSize;
        entry.MiscRecord.Rva = miscRva;
        entry.Reserved0 = 0;
        entry.Reserved1 = 0;
        result = WriteToRegion(dump, layout->RvaOfModuleList, layout->SizeOfModuleList,
                               &layout->RvaForCurrentModule, &entry, sizeof(entry), NULL);
        if (result != EXDBG_S_OK) return result;
    }
    return EXDBG_S_OK;
}

/* XP: FUN_59a8a9d0. */
static HRESULT WriteUserStreams(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout,
                                const MINIDUMP_USER_STREAM *userStreams, DWORD userStreamCount)
{
    DWORD rva = layout->RvaOfUserStreams, index;
    for (index = 0; index < userStreamCount; index++) {
        HRESULT result = WriteAt(dump, rva, userStreams[index].Buffer, userStreams[index].BufferSize);
        if (result != EXDBG_S_OK) return result;
        rva += userStreams[index].BufferSize;
    }
    return EXDBG_S_OK;
}

/* MiniDumpWithHandleData (XP: FUN_59a8cc12), at the file position: each
   handle's type name and object name (none for files) as strings, then the
   stream itself -- header and descriptors -- whose location is recorded. */
static HRESULT WriteHandleData(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout)
{
    MINIDUMP_HANDLE_DESCRIPTOR *descriptors, *next;
    MINIDUMP_HANDLE_DATA_STREAM header;
    DWORD handleCount = 0, written = 0, rva = layout->RvaOfHandleData;
    WCHAR typeName[0x40], objectName[0x104];
    HRESULT result;

    result = ExDbgSystemStartHandleEnum(dump->System, dump->ProcessHandle, dump->ProcessId, &handleCount);
    if (result != EXDBG_S_OK) return result;
    if (handleCount == 0) {
        ExDbgSystemFinishHandleEnum(dump->System);
        return EXDBG_S_OK;
    }
    descriptors = (MINIDUMP_HANDLE_DESCRIPTOR *)ExDbgAllocate(dump, handleCount * sizeof(MINIDUMP_HANDLE_DESCRIPTOR));
    if (descriptors == NULL) {
        ExDbgSystemFinishHandleEnum(dump->System);
        return EXDBG_E_OUTOFMEMORY;
    }
    next = descriptors;
    result = EXDBG_S_OK;
    while (written < handleCount) {
        DWORD bytes;
        if (ExDbgSystemEnumHandles(dump->System, &next->Handle, &next->Attributes, &next->GrantedAccess,
                                   &next->HandleCount, &next->PointerCount, typeName, 0x40,
                                   objectName, 0x104) != EXDBG_S_OK)
            break;
        written++;
        next->TypeNameRva = rva;
        bytes = ExDbgWideLength(typeName) * 2;
        result = ExDbgOutputWrite(dump->File, &bytes, 4);
        if (result != EXDBG_S_OK) goto done;
        bytes += 2;
        result = ExDbgOutputWrite(dump->File, typeName, bytes);
        if (result != EXDBG_S_OK) goto done;
        rva += 4 + bytes;
        if (objectName[0] == 0) {
            next->ObjectNameRva = 0;
        } else {
            next->ObjectNameRva = rva;
            bytes = ExDbgWideLength(objectName) * 2;
            result = ExDbgOutputWrite(dump->File, &bytes, 4);
            if (result != EXDBG_S_OK) goto done;
            bytes += 2;
            result = ExDbgOutputWrite(dump->File, objectName, bytes);
            if (result != EXDBG_S_OK) goto done;
            rva += 4 + bytes;
        }
        next++;
    }
    header.SizeOfHeader = sizeof(header);
    header.SizeOfDescriptor = sizeof(MINIDUMP_HANDLE_DESCRIPTOR);
    header.NumberOfDescriptors = (DWORD)(next - descriptors);
    header.Reserved = 0;
    layout->RvaOfHandleData = rva;
    layout->SizeOfHandleData = header.NumberOfDescriptors * sizeof(MINIDUMP_HANDLE_DESCRIPTOR) + sizeof(header);
    result = ExDbgOutputWrite(dump->File, &header, sizeof(header));
    if (result == EXDBG_S_OK)
        result = ExDbgOutputWrite(dump->File, descriptors, header.NumberOfDescriptors * sizeof(MINIDUMP_HANDLE_DESCRIPTOR));
done:
    ExDbgFree(descriptors);
    ExDbgSystemFinishHandleEnum(dump->System);
    return result;
}

/* MiniDumpWithFullMemory (XP: FUN_59a8aa51), at the file position: every
   committed, accessible region -- descriptors first, then the data in
   64 KB reads -- and finally the list header. */
#define EXDBG_PAGE_NOACCESS        0x00000001UL
#define EXDBG_PAGE_GUARD           0x00000100UL
#define EXDBG_MEM_NOT_COMMITTED    0x00012000UL   /* MEM_RESERVE | MEM_FREE */
#define EXDBG_FULL_MEMORY_CHUNK    0x10000UL

static BOOL RegionIsDumped(DWORD protect, DWORD state)
{
    return (protect & EXDBG_PAGE_GUARD) == 0 && (protect & EXDBG_PAGE_NOACCESS) == 0 &&
           (state & EXDBG_MEM_NOT_COMMITTED) == 0;
}

static HRESULT WriteFullMemory(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout)
{
    MINIDUMP_MEMORY64_LIST_HEADER header;
    ULONG64 address = 0, base, size;
    DWORD protect, state, type, position;
    BYTE *buffer;
    HRESULT result = ExDbgOutputTell(dump->File, &position);
    if (result != EXDBG_S_OK) return result;
    layout->RvaOfMemoryDescriptors = position;
    buffer = (BYTE *)ExDbgAllocate(dump, EXDBG_FULL_MEMORY_CHUNK);
    if (buffer == NULL) return EXDBG_E_OUTOFMEMORY;
    header.NumberOfMemoryRanges = 0;
    header.BaseRva = 0;
    result = ExDbgOutputWrite(dump->File, &header, sizeof(header));   /* placeholder */
    if (result != EXDBG_S_OK) goto done;

    while (ExDbgSystemQueryVirtual(dump->System, dump->ProcessHandle, address, &base, &size,
                                   &protect, &state, &type) == EXDBG_S_OK) {
        if (RegionIsDumped(protect, state)) {
            MINIDUMP_MEMORY_DESCRIPTOR64 descriptor;
            if (header.NumberOfMemoryRanges == 0xFFFFFFEULL) goto done;
            header.NumberOfMemoryRanges++;
            descriptor.StartOfMemoryRange = base;
            descriptor.DataSize = size;
            result = ExDbgOutputWrite(dump->File, &descriptor, sizeof(descriptor));
            if (result != EXDBG_S_OK) goto done;
        }
        address = base + size;
    }
    layout->SizeOfMemoryDescriptors += (DWORD)header.NumberOfMemoryRanges * sizeof(MINIDUMP_MEMORY_DESCRIPTOR64);
    header.BaseRva = (ULONG64)layout->SizeOfMemoryDescriptors + layout->RvaOfMemoryDescriptors;

    address = 0;
    while (ExDbgSystemQueryVirtual(dump->System, dump->ProcessHandle, address, &base, &size,
                                   &protect, &state, &type) == EXDBG_S_OK) {
        address = base + size;
        if (RegionIsDumped(protect, state)) {
            while (size != 0) {
                DWORD chunk = size > EXDBG_FULL_MEMORY_CHUNK ? EXDBG_FULL_MEMORY_CHUNK : (DWORD)size;
                result = ExDbgSystemReadMemory(dump->System, dump->ProcessHandle, base, buffer, chunk);
                if (result == EXDBG_S_OK) result = ExDbgOutputWrite(dump->File, buffer, chunk);
                if (result != EXDBG_S_OK) goto done;
                base += chunk;
                size -= chunk;
            }
        }
    }
    result = WriteAt(dump, layout->RvaOfMemoryDescriptors, &header, sizeof(header));
done:
    ExDbgFree(buffer);
    return result;
}

/* One directory entry, sequentially; an empty stream gets none (XP:
   FUN_59a89fa0). */
static HRESULT WriteDirectoryEntry(EXDBG_DUMP *dump, DWORD type, DWORD rva, DWORD size)
{
    MINIDUMP_DIRECTORY entry;
    if (size == 0) return EXDBG_S_OK;
    entry.StreamType = type;
    entry.Location.DataSize = size;
    entry.Location.Rva = rva;
    return ExDbgOutputWrite(dump->File, &entry, sizeof(entry));
}

/* XP: FUN_59a8a805. */
static HRESULT WriteDirectory(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout,
                              const MINIDUMP_USER_STREAM *userStreams, DWORD userStreamCount)
{
    DWORD rva, index;
    HRESULT result = ExDbgOutputSeek(dump->File, layout->RvaOfDirectory);
    if (result == EXDBG_S_OK) result = WriteDirectoryEntry(dump, ThreadListStream, layout->RvaOfThreadList, layout->SizeOfThreadList);
    if (result == EXDBG_S_OK) result = WriteDirectoryEntry(dump, ModuleListStream, layout->RvaOfModuleList, layout->SizeOfModuleList);
    if (result == EXDBG_S_OK)
        result = WriteDirectoryEntry(dump, (dump->DumpType & MiniDumpWithFullMemory) ? Memory64ListStream : MemoryListStream,
                                     layout->RvaOfMemoryDescriptors, layout->SizeOfMemoryDescriptors);
    if (result == EXDBG_S_OK) result = WriteDirectoryEntry(dump, ExceptionStream, layout->RvaOfException, layout->SizeOfException);
    if (result == EXDBG_S_OK) result = WriteDirectoryEntry(dump, SystemInfoStream, layout->RvaOfSystemInfo, layout->SizeOfSystemInfo);
    if (result == EXDBG_S_OK) result = WriteDirectoryEntry(dump, MiscInfoStream, layout->RvaOfMiscInfo, sizeof(MINIDUMP_MISC_INFO));
    if (result == EXDBG_S_OK && (dump->DumpType & MiniDumpWithHandleData) && layout->SizeOfHandleData != 0)
        result = WriteDirectoryEntry(dump, HandleDataStream, layout->RvaOfHandleData, layout->SizeOfHandleData);
    if (result != EXDBG_S_OK) return result;
    rva = layout->RvaOfUserStreams;
    for (index = 0; index < userStreamCount; index++) {
        result = WriteDirectoryEntry(dump, userStreams[index].Type, rva, userStreams[index].BufferSize);
        if (result != EXDBG_S_OK) return result;
        rva += userStreams[index].BufferSize;
    }
    return EXDBG_S_OK;
}

/* XP: FUN_59a8b6db -- the order of the writes is XP's. */
HRESULT ExDbgWriteDump(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout, EXDBG_PROCESS *process,
                       EXDBG_EXCEPTION *exception, const MINIDUMP_USER_STREAM *userStreams,
                       DWORD userStreamCount)
{
    HRESULT result = WriteHeader(dump, layout);
    if (result == EXDBG_S_OK) result = WriteSystemInfo(dump, layout);
    if (result == EXDBG_S_OK) result = WriteMiscInfo(dump, layout, process);
    if (result == EXDBG_S_OK) result = WriteException(dump, layout, exception);
    if (result != EXDBG_S_OK) return result;
    if ((dump->DumpType & MiniDumpWithFullMemory) == 0) {
        result = WriteMemoryList(dump, layout, process);
        if (result != EXDBG_S_OK) return result;
    }
    result = WriteThreads(dump, layout, process);
    if (result == EXDBG_S_OK) result = WriteModules(dump, layout, process);
    if (result == EXDBG_S_OK) result = WriteUserStreams(dump, layout, userStreams, userStreamCount);
    if (result == EXDBG_S_OK) result = ExDbgOutputSeek(dump->File, layout->RvaOfHandleData);
    if (result != EXDBG_S_OK) return result;
    if (dump->DumpType & MiniDumpWithHandleData) {
        result = WriteHandleData(dump, layout);
        if (result != EXDBG_S_OK) return result;
    }
    if (dump->DumpType & MiniDumpWithFullMemory) {
        result = WriteFullMemory(dump, layout);
        if (result != EXDBG_S_OK) return result;
    }
    return WriteDirectory(dump, layout, userStreams, userStreamCount);
}
