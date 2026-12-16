/*===========================================================================
  exntos_imagename_hostdriver.c -- ExNtos.sys's process image names
  (modules/exntos/exntos_imagename.c) run on the build host, the kernel
  played by this file. Built for 32-bit x86 (-m32: the driver's x86 layouts
  hold) with AddressSanitizer when available; test/host/
  exntos_imagename_hosttest.py builds and runs it.

  THE KERNEL PLAYED HERE
  ----------------------
    * processes: EPROCESS bodies with the fields the module reads (id,
      creation time, SectionHandle, ImageFileName -- filled exactly as Windows
      2000's MmInitializeProcessAddressSpace fills it), each with a small
      handle table (ExnReferenceProcessHandleObject) and found by id
      (PsLookupProcessByProcessId);
    * objects with headers (type, reference count): image sections ->
      segment -> control area -> file object, whose FileName is the name the
      file was opened by; ObQueryNameString answers the file system's name of
      each file object (which may differ, may fail, may need more than the
      first buffer);
    * pool: counted, and failing on request (the Nth allocation);
    * the kernel mutex: its owner depth, so that the module's rules can be
      checked -- the mutex never taken twice, never held while the file system
      or another process's handle table is asked;
    * a hook in ObQueryNameString runs a second query in the middle of the
      first one's unlocked window -- what a second thread does on Windows.
  All fake kernel structures live above 2 GB (the module accepts no other
  pointer for a kernel structure).

  Output: one line per check, "PASS <name>" or "FAIL <name> <detail>", then
  "RESULT checks=<n> failures=<m>"; exit status = failures (capped at 255).
===========================================================================*/
#define _GNU_SOURCE
#include "exntos.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <uchar.h>

/*---------------------------------------------------------------------------
  Checks.
---------------------------------------------------------------------------*/
static int g_checks, g_failures;

static void Check(int ok, const char *name, const char *detail)
{
    g_checks++;
    if (ok) {
        printf("PASS %s\n", name);
    } else {
        g_failures++;
        printf("FAIL %s %s\n", name, detail != NULL ? detail : "");
    }
}

/*---------------------------------------------------------------------------
  System-space arena for the fake kernel structures.
---------------------------------------------------------------------------*/
#define ARENA_BYTES     0x00400000UL
static UCHAR *g_arena;
static ULONG  g_arenaUsed;

static void *ArenaAllocate(ULONG bytes)
{
    void *block;
    bytes = (bytes + 15) & ~15UL;
    if (g_arenaUsed + bytes > ARENA_BYTES) { printf("FAIL arena exhausted\n"); exit(255); }
    block = g_arena + g_arenaUsed;
    g_arenaUsed += bytes;
    memset(block, 0, bytes);
    return block;
}

static int ArenaCreate(void)
{
    static const unsigned long candidates[] = { 0x90000000UL, 0xA0000000UL, 0xB0000000UL, 0xC0000000UL };
    unsigned i;
    for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        void *at = mmap((void *)candidates[i], ARENA_BYTES, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (at != MAP_FAILED && (unsigned long)at == candidates[i]) { g_arena = (UCHAR *)at; return 1; }
        if (at != MAP_FAILED) munmap(at, ARENA_BYTES);
    }
    return 0;
}

/*---------------------------------------------------------------------------
  Objects: a 0x18-byte header (PointerCount, HandleCount, Type, ...) then the
  body, as Windows 2000 lays them out.
---------------------------------------------------------------------------*/
typedef struct _FAKE_OBJECT_HEADER {
    LONG  PointerCount;
    LONG  HandleCount;
    PVOID Type;                         /* +0x08 */
    ULONG Reserved[3];
} FAKE_OBJECT_HEADER;

static FAKE_OBJECT_HEADER *HeaderOf(PVOID body) { return (FAKE_OBJECT_HEADER *)((UCHAR *)body - OBJECT_HEADER_BODY); }

static PVOID NewObject(PVOID type, ULONG bodyBytes)
{
    FAKE_OBJECT_HEADER *header = (FAKE_OBJECT_HEADER *)ArenaAllocate(OBJECT_HEADER_BODY + bodyBytes);
    header->PointerCount = 1;           /* the creator's, kept for the whole test */
    header->Type = type;
    return (UCHAR *)header + OBJECT_HEADER_BODY;
}

/* The object types (bodies of type objects). */
static UCHAR *g_processType, *g_sectionType, *g_fileType, *g_eventType;
PVOID MmSectionObjectType, IoFileObjectType, PsProcessType;

/*---------------------------------------------------------------------------
  Pool, counted, and failing on request.
---------------------------------------------------------------------------*/
static long  g_liveAllocations;
static long  g_allocationsAttempted;
static long  g_failAllocationNumber;    /* 0: none fails */

PVOID __stdcall ExAllocatePoolWithTag(int poolType, ULONG numberOfBytes, ULONG tag)
{
    void *block;
    (void)tag;
    if (poolType != PAGED_POOL) Check(0, "pool-type", "non-paged pool asked for");
    g_allocationsAttempted++;
    if (g_failAllocationNumber != 0 && g_allocationsAttempted == g_failAllocationNumber) return NULL;
    block = malloc(numberOfBytes != 0 ? numberOfBytes : 1);
    if (block != NULL) g_liveAllocations++;
    return block;
}

void __stdcall ExFreePool(PVOID pool)
{
    g_liveAllocations--;
    free(pool);
}

/*---------------------------------------------------------------------------
  The kernel mutex (the module has one: its kept names' lock).
---------------------------------------------------------------------------*/
static int   g_lockDepth;
static int   g_lockAcquisitions;
static PVOID g_lockObject;

void __stdcall KeInitializeMutex(KMUTEX *mutex, ULONG level)
{
    (void)level;
    g_lockObject = mutex;
    g_lockDepth = 0;
}

NTSTATUS __stdcall KeWaitForSingleObject(PVOID object, int waitReason, CHAR waitMode, BOOLEAN alertable,
                                         LONGLONG *timeout)
{
    (void)waitReason; (void)waitMode; (void)alertable; (void)timeout;
    if (object != g_lockObject) Check(0, "lock-object", "a wait on another object");
    if (g_lockDepth != 0) Check(0, "lock-not-recursive", "the kept names' lock taken twice");
    g_lockDepth++;
    g_lockAcquisitions++;
    return STATUS_SUCCESS;
}

LONG __stdcall KeReleaseMutex(KMUTEX *mutex, BOOLEAN wait)
{
    (void)wait;
    if ((PVOID)mutex != g_lockObject || g_lockDepth != 1) Check(0, "lock-release", "released without being held");
    g_lockDepth--;
    return 0;
}

/*---------------------------------------------------------------------------
  Processes, their handle tables, image sections and files.
---------------------------------------------------------------------------*/
#define MAXIMUM_FAKE_PROCESSES  96
#define MAXIMUM_FAKE_FILES      96
#define FAKE_HANDLES            4
#define EPROCESS_BYTES          0x290
#define EPROCESS_CREATE_TIME    0x088
#define EPROCESS_PROCESS_ID     0x09C
#define EPROCESS_SECTION_HANDLE 0x1AC
#define EPROCESS_IMAGE_FILE_NAME 0x1FC
#define SECTION_BYTES           0x28
#define FILE_OBJECT_BYTES       0x70
#define FILE_OBJECT_FILE_NAME   0x30
#define SECTION_HANDLE_VALUE    4

typedef struct { ULONG Value; PVOID Object; } FAKE_HANDLE;
typedef struct {
    UCHAR      *Body;                   /* the EPROCESS */
    FAKE_HANDLE Handles[FAKE_HANDLES];
    int         Alive;                  /* found by PsLookupProcessByProcessId */
} FAKE_PROCESS;

/* What the file system answers for a file object. */
enum { FILE_SYSTEM_ANSWERS, FILE_SYSTEM_FAILS, FILE_SYSTEM_REPORTS_NO_SIZE };
typedef struct {
    PVOID        FileObject;
    const WCHAR *FullName;              /* what ObQueryNameString gives */
    int          Behaviour;
    int          Queries;
} FAKE_FILE;

static FAKE_PROCESS g_processes[MAXIMUM_FAKE_PROCESSES];
static int          g_processCount;
static FAKE_FILE    g_files[MAXIMUM_FAKE_FILES];
static int          g_fileCount;
static UCHAR       *g_systemProcess;
static int          g_nameQueries;      /* ObQueryNameString calls */
static void       (*g_onNameQuery)(void);

static ULONG WideLength(const WCHAR *text) { ULONG n = 0; while (text[n] != 0) n++; return n; }

static WCHAR *ArenaWide(const WCHAR *text)
{
    ULONG bytes = (WideLength(text) + 1) * sizeof(WCHAR);
    WCHAR *copy = (WCHAR *)ArenaAllocate(bytes);
    memcpy(copy, text, bytes);
    return copy;
}

/* A file object opened by the path `openedPath`; the file system names it
   `fullName`. */
static PVOID NewFile(const WCHAR *openedPath, const WCHAR *fullName, int behaviour)
{
    UCHAR *fileObject = (UCHAR *)NewObject(g_fileType, FILE_OBJECT_BYTES);
    UNICODE_STRING *fileName = (UNICODE_STRING *)(fileObject + FILE_OBJECT_FILE_NAME);
    fileName->Buffer = ArenaWide(openedPath);
    fileName->Length = (USHORT)(WideLength(openedPath) * sizeof(WCHAR));
    fileName->MaximumLength = (USHORT)(fileName->Length + sizeof(WCHAR));
    g_files[g_fileCount].FileObject = fileObject;
    g_files[g_fileCount].FullName = fullName;
    g_files[g_fileCount].Behaviour = behaviour;
    g_files[g_fileCount].Queries = 0;
    g_fileCount++;
    return fileObject;
}

/* An image section of `fileObject` (or a data section: `image` 0). */
static PVOID NewSection(PVOID fileObject, int image)
{
    UCHAR *section = (UCHAR *)NewObject(g_sectionType, SECTION_BYTES);
    UCHAR *segment = (UCHAR *)ArenaAllocate(0x40);
    UCHAR *controlArea = (UCHAR *)ArenaAllocate(0x40);
    *(PVOID *)(controlArea + 0x24) = fileObject;
    *(PVOID *)(segment + 0x00) = controlArea;
    *(PVOID *)(section + 0x14) = segment;
    *(ULONG *)(section + 0x20) = image ? 0x20 : 0x00;
    return section;
}

/* EPROCESS.ImageFileName as Windows 2000 fills it from a file object's
   FileName: the last component's first 15 characters, each cut to its low
   byte, then a NUL. */
static void FillImageFileName(UCHAR *process, const WCHAR *openedPath)
{
    const WCHAR *component = openedPath, *character;
    ULONG index;
    for (character = openedPath; *character != 0; character++)
        if (*character == '\\') component = character + 1;
    memset(process + EPROCESS_IMAGE_FILE_NAME, 0, 16);
    for (index = 0; index < 15 && component[index] != 0; index++)
        process[EPROCESS_IMAGE_FILE_NAME + index] = (UCHAR)component[index];
}

static FAKE_PROCESS *NewProcess(ULONG processId, LONGLONG createTime, const WCHAR *imageFileNameSource,
                                PVOID sectionHandleObject)
{
    FAKE_PROCESS *fake = &g_processes[g_processCount++];
    fake->Body = (UCHAR *)NewObject(g_processType, EPROCESS_BYTES);
    *(LONGLONG *)(fake->Body + EPROCESS_CREATE_TIME) = createTime;
    *(ULONG *)(fake->Body + EPROCESS_PROCESS_ID) = processId;
    FillImageFileName(fake->Body, imageFileNameSource);
    if (sectionHandleObject != NULL) {
        *(ULONG *)(fake->Body + EPROCESS_SECTION_HANDLE) = SECTION_HANDLE_VALUE;
        fake->Handles[0].Value = SECTION_HANDLE_VALUE;
        fake->Handles[0].Object = sectionHandleObject;
    }
    fake->Alive = 1;
    return fake;
}

/* The usual process: created from the file `openedPath`, which the file
   system names `fullName`. */
static FAKE_PROCESS *NewImageProcess(ULONG processId, LONGLONG createTime, const WCHAR *openedPath,
                                     const WCHAR *fullName, int behaviour)
{
    PVOID file = NewFile(openedPath, fullName, behaviour);
    return NewProcess(processId, createTime, openedPath, NewSection(file, 1));
}

static FAKE_FILE *FileOf(PVOID fileObject)
{
    int index;
    for (index = 0; index < g_fileCount; index++)
        if (g_files[index].FileObject == fileObject) return &g_files[index];
    return NULL;
}

/* The file behind a process's section handle: section -> segment -> control
   area -> file object. */
static FAKE_FILE *ImageFileOf(const FAKE_PROCESS *process)
{
    const UCHAR *section = (const UCHAR *)process->Handles[0].Object;
    const UCHAR *segment, *controlArea;
    if (section == NULL) return NULL;
    segment = *(const UCHAR *const *)(section + 0x14);
    controlArea = *(const UCHAR *const *)(segment + 0x00);
    return FileOf(*(PVOID const *)(controlArea + 0x24));
}

/*---------------------------------------------------------------------------
  The kernel routines and the other parts' functions the module calls.
---------------------------------------------------------------------------*/
PVOID __stdcall IoGetCurrentProcess(void) { return g_systemProcess; }

NTSTATUS __stdcall PsLookupProcessByProcessId(HANDLE processId, PVOID *process)
{
    int index;
    if (g_lockDepth != 0) Check(0, "rule-no-lock-around-process-lookup", "process looked up under the lock");
    for (index = 0; index < g_processCount; index++) {
        FAKE_PROCESS *fake = &g_processes[index];
        if (fake->Alive && *(ULONG *)(fake->Body + EPROCESS_PROCESS_ID) == (ULONG)(ULONG_PTR)processId) {
            HeaderOf(fake->Body)->PointerCount++;
            *process = fake->Body;
            return STATUS_SUCCESS;
        }
    }
    return STATUS_INVALID_PARAMETER;
}

LONG __fastcall ObfReferenceObject(PVOID object)
{
    return ++HeaderOf(object)->PointerCount;
}

void __fastcall ObfDereferenceObject(PVOID object)
{
    if (--HeaderOf(object)->PointerCount < 1) Check(0, "references-balanced", "an object dereferenced too often");
}

PVOID ExnReferenceProcessHandleObject(PVOID process, HANDLE handle, PVOID objectType)
{
    ULONG value = (ULONG)(ULONG_PTR)handle & ~3UL;
    int index, slot;
    if (g_lockDepth != 0) Check(0, "rule-no-lock-around-handle-walk", "a handle table walked under the lock");
    for (index = 0; index < g_processCount; index++) {
        if (g_processes[index].Body != process) continue;
        for (slot = 0; slot < FAKE_HANDLES; slot++) {
            FAKE_HANDLE *entry = &g_processes[index].Handles[slot];
            if (entry->Object != NULL && entry->Value == value && HeaderOf(entry->Object)->Type == objectType) {
                HeaderOf(entry->Object)->PointerCount++;
                return entry->Object;
            }
        }
    }
    return NULL;
}

static int g_handleInformationAvailable = 1;
BOOLEAN ExnHandleInformationAvailable(void) { return (BOOLEAN)g_handleInformationAvailable; }

BOOLEAN ExnObjectTypeNamed(const UCHAR *objectType, const WCHAR *name)
{
    static const WCHAR section[] = u"Section", file[] = u"File";
    if (objectType == g_sectionType) return WideLength(name) == 7 && memcmp(name, section, 14) == 0;
    if (objectType == g_fileType) return WideLength(name) == 4 && memcmp(name, file, 8) == 0;
    return FALSE;
}

#define STATUS_OBJECT_PATH_NOT_FOUND_  ((NTSTATUS)0xC000003AL)
#define STATUS_BUFFER_OVERFLOW_        ((NTSTATUS)0x80000005L)

NTSTATUS __stdcall ObQueryNameString(PVOID object, OBJECT_NAME_INFORMATION *information, ULONG length,
                                     ULONG *returnLength)
{
    FAKE_FILE *file = FileOf(object);
    ULONG bytes, required;
    if (g_lockDepth != 0) Check(0, "rule-no-lock-around-file-system", "the file system asked under the lock");
    g_nameQueries++;
    if (file == NULL) { Check(0, "name-query-object", "not a file object"); return STATUS_INVALID_PARAMETER; }
    file->Queries++;
    if (g_onNameQuery != NULL) {
        void (*hook)(void) = g_onNameQuery;
        g_onNameQuery = NULL;                             /* once */
        hook();
    }
    if (file->Behaviour == FILE_SYSTEM_FAILS) return STATUS_OBJECT_PATH_NOT_FOUND_;
    bytes = WideLength(file->FullName) * sizeof(WCHAR);
    required = sizeof(OBJECT_NAME_INFORMATION) + bytes + sizeof(WCHAR);
    if (file->Behaviour == FILE_SYSTEM_REPORTS_NO_SIZE) {
        *returnLength = length;                           /* a file system that cannot say */
        return STATUS_BUFFER_OVERFLOW_;
    }
    *returnLength = required;
    if (length < required) return STATUS_INFO_LENGTH_MISMATCH;
    information->Name.Length = (USHORT)bytes;
    information->Name.MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
    information->Name.Buffer = (WCHAR *)(information + 1);
    memcpy(information->Name.Buffer, file->FullName, bytes + sizeof(WCHAR));
    return STATUS_SUCCESS;
}

/*---------------------------------------------------------------------------
  Snapshots (class 5 as Windows 2000 lays it out; the module reads each
  entry's NextEntryOffset, CreateTime and UniqueProcessId).
---------------------------------------------------------------------------*/
#define SNAPSHOT_ENTRY_BYTES 0xB8
typedef struct { ULONG ProcessId; LONGLONG CreateTime; } SNAPSHOT_PROCESS;

static UCHAR *NewSnapshot(const SNAPSHOT_PROCESS *processes, int count)
{
    UCHAR *snapshot = (UCHAR *)calloc((size_t)count, SNAPSHOT_ENTRY_BYTES);
    int index;
    for (index = 0; index < count; index++) {
        UCHAR *entry = snapshot + index * SNAPSHOT_ENTRY_BYTES;
        *(ULONG *)(entry + 0x00) = index + 1 < count ? SNAPSHOT_ENTRY_BYTES : 0;
        *(LONGLONG *)(entry + 0x20) = processes[index].CreateTime;
        *(ULONG *)(entry + 0x44) = processes[index].ProcessId;
    }
    return snapshot;
}

/* The name the list gives entry `index`: equal to `expected` (NULL: none). */
static int NameIs(const EXNTOS_IMAGE_NAMES *names, ULONG index, const WCHAR *expected)
{
    const EXNTOS_IMAGE_NAME *name;
    if (names == NULL || index >= names->Count) return 0;
    name = &names->Names[index];
    if (expected == NULL) return name->Length == 0 && name->Buffer == NULL && name->Holder == NULL;
    return name->Buffer != NULL && name->Length == WideLength(expected) * sizeof(WCHAR) &&
           memcmp(name->Buffer, expected, name->Length) == 0;
}

static void Detail(char *text, size_t size, const EXNTOS_IMAGE_NAMES *names, ULONG index)
{
    ULONG i, n;
    size_t used = 0;
    if (names == NULL || index >= names->Count) { snprintf(text, size, "(no list)"); return; }
    n = names->Names[index].Length / 2;
    used += snprintf(text + used, size - used, "length=%u name='", names->Names[index].Length);
    for (i = 0; i < n && used + 8 < size; i++) {
        WCHAR c = names->Names[index].Buffer[i];
        used += (c >= 0x20 && c < 0x7F) ? snprintf(text + used, size - used, "%c", c)
                                        : snprintf(text + used, size - used, "\\u%04X", c);
    }
    snprintf(text + used, size - used, "'");
}

static void CheckName(const char *check, const EXNTOS_IMAGE_NAMES *names, ULONG index, const WCHAR *expected)
{
    char detail[256];
    Detail(detail, sizeof(detail), names, index);
    Check(NameIs(names, index, expected), check, detail);
}

/*---------------------------------------------------------------------------
  The scenarios.
---------------------------------------------------------------------------*/
static const WCHAR kLongName[]    = u"ProcessImageNameProbeChild.exe";
static const WCHAR kUnicodeName[] = u"Пример-例子-Παράδειγμα.exe";
static const WCHAR kLowByteName[] = u"ĀЀ一-probe.exe";

static EXNTOS_IMAGE_NAMES *g_nestedNames;
static UCHAR *g_nestedSnapshot;

static void RunNestedQuery(void)
{
    g_nestedNames = ExnLocateImageNames(g_nestedSnapshot);
}

int main(void)
{
    static const WCHAR dir[] = u"\\Device\\HarddiskVolume1\\Documents and Settings\\Admin\\Local Settings\\Temp\\";
    WCHAR longPathName[2048];
    WCHAR fullLong[300], fullUnicode[300], fullLowByte[300], fullCase[300], fullDeep[2048];
    FAKE_PROCESS *processLong, *processUnicode, *processLowByte, *processCase, *processReuse, *processEvent;
    FAKE_PROCESS *processData, *processFails, *processNoSize, *processDeep, *processTrailing, *processBare;
    EXNTOS_IMAGE_NAMES *first, *second, *third;
    UCHAR *snapshot;
    long allocationsBefore;
    int nameQueriesBefore, index;

    if (!ArenaCreate()) { printf("FAIL arena: no system-space addresses\nRESULT checks=1 failures=1\n"); return 1; }
    g_processType = (UCHAR *)ArenaAllocate(0x80);
    g_sectionType = (UCHAR *)ArenaAllocate(0x80);
    g_fileType = (UCHAR *)ArenaAllocate(0x80);
    g_eventType = (UCHAR *)ArenaAllocate(0x80);
    PsProcessType = g_processType;
    MmSectionObjectType = g_sectionType;
    IoFileObjectType = g_fileType;

    /* The System process (DriverEntry's), the file names. */
    g_systemProcess = (UCHAR *)NewObject(g_processType, EPROCESS_BYTES);
    *(ULONG *)(g_systemProcess + EPROCESS_PROCESS_ID) = 8;
    memcpy(g_systemProcess + EPROCESS_IMAGE_FILE_NAME, "System", 7);
#define JOIN(target, name) do { size_t d = WideLength(dir); memcpy(target, dir, d * 2); \
        memcpy(target + d, name, (WideLength(name) + 1) * 2); } while (0)
    JOIN(fullLong, kLongName);
    JOIN(fullUnicode, kUnicodeName);
    JOIN(fullLowByte, kLowByteName);
    JOIN(fullCase, u"CaseProbeChild.exe");
    /* A path past the first 1 KB buffer: asked for again with the size reported. */
    {
        size_t used = 0;
        static const WCHAR deepDirectory[] = u"\\Deep Folder Name For A Long Path";
        memcpy(fullDeep, u"\\Device\\HarddiskVolume1", 23 * 2); used = 23;
        while (used + WideLength(deepDirectory) + 40 < 1000) {
            memcpy(fullDeep + used, deepDirectory, WideLength(deepDirectory) * 2);
            used += WideLength(deepDirectory);
        }
        memcpy(fullDeep + used, u"\\DeepImage.exe", 15 * 2);
        memcpy(longPathName, u"\\DeepImage.exe", 15 * 2);
    }

    /* Before the start checks: no names at all. */
    {
        SNAPSHOT_PROCESS none[1] = { { 0, 0 } };
        UCHAR *s = NewSnapshot(none, 1);
        EXNTOS_IMAGE_NAME whole;
        Check(ExnLocateImageNames(s) == NULL, "before-start-no-list", "a list before ExnStartImageNames");
        Check(ExnHoldProcessImageFileName(g_systemProcess, &whole) == STATUS_INVALID_INFO_CLASS,
              "before-start-class-27-not-served", "class 27 served before ExnStartImageNames");
        free(s);
    }
    /* Start checks: refused while the System process is not named "System". */
    memcpy(g_systemProcess + EPROCESS_IMAGE_FILE_NAME, "Systen", 7);
    ExnStartImageNames();
    {
        SNAPSHOT_PROCESS none[1] = { { 0, 0 } };
        UCHAR *s = NewSnapshot(none, 1);
        Check(ExnLocateImageNames(s) == NULL, "start-refused-on-unknown-layout", "names served anyway");
        free(s);
    }
    memcpy(g_systemProcess + EPROCESS_IMAGE_FILE_NAME, "System", 7);
    g_handleInformationAvailable = 0;
    ExnStartImageNames();
    {
        SNAPSHOT_PROCESS none[1] = { { 0, 0 } };
        UCHAR *s = NewSnapshot(none, 1);
        Check(ExnLocateImageNames(s) == NULL, "start-refused-without-handle-walk", "names served anyway");
        free(s);
    }
    g_handleInformationAvailable = 1;
    ExnStartImageNames();

    /* The processes. */
    processLong    = NewImageProcess(100, 1000, kLongName, fullLong, FILE_SYSTEM_ANSWERS);
    processUnicode = NewImageProcess(104, 1004, kUnicodeName, fullUnicode, FILE_SYSTEM_ANSWERS);
    processLowByte = NewImageProcess(108, 1008, kLowByteName, fullLowByte, FILE_SYSTEM_ANSWERS);
    /* Started as "caseprobechild.exe"; the file system's name keeps its own case. */
    processCase    = NewImageProcess(112, 1012, u"\\Temp\\caseprobechild.exe", fullCase, FILE_SYSTEM_ANSWERS);
    /* Its section handle closed and the value reused for a DLL's image section. */
    processReuse   = NewProcess(116, 1016, u"\\Temp\\ReusedHandleProcess.exe",
                                NewSection(NewFile(u"\\WINNT\\system32\\SomeLibrary.dll",
                                                   u"\\Device\\HarddiskVolume1\\WINNT\\system32\\SomeLibrary.dll",
                                                   FILE_SYSTEM_ANSWERS), 1));
    /* Its section handle's value now names an event. */
    processEvent   = NewProcess(120, 1020, u"\\Temp\\EventHandleProcess.exe", NewObject(g_eventType, 0x10));
    /* A data section, not an image section. */
    processData    = NewProcess(124, 1024, u"\\Temp\\DataSectionProcess.exe",
                                NewSection(NewFile(u"\\Temp\\DataSectionProcess.exe", u"\\X\\DataSectionProcess.exe",
                                                   FILE_SYSTEM_ANSWERS), 0));
    processFails   = NewImageProcess(128, 1028, u"\\Net\\Unreachable.exe", u"(none)", FILE_SYSTEM_FAILS);
    processNoSize  = NewImageProcess(132, 1032, u"\\Odd\\NoSizeFileSystem.exe", u"(none)", FILE_SYSTEM_REPORTS_NO_SIZE);
    processDeep    = NewImageProcess(136, 1036, longPathName, fullDeep, FILE_SYSTEM_ANSWERS);
    processTrailing = NewImageProcess(140, 1040, u"\\Temp\\Trailing.exe", u"\\Device\\HarddiskVolume1\\Temp\\",
                                      FILE_SYSTEM_ANSWERS);
    processBare    = NewImageProcess(144, 1044, u"BareName.exe", u"BareName.exe", FILE_SYSTEM_ANSWERS);
    /* Exactly the 15 characters Windows 2000 keeps. */
    NewImageProcess(148, 1048, u"\\T\\ABCDEFGHIJK.exe", u"\\D\\T\\ABCDEFGHIJK.exe", FILE_SYSTEM_ANSWERS);
    (void)processLong; (void)processUnicode; (void)processLowByte; (void)processCase; (void)processReuse;
    (void)processEvent; (void)processData; (void)processFails; (void)processNoSize; (void)processDeep;
    (void)processTrailing; (void)processBare;

    {
        /* Snapshot 1: idle, System, every process above, and one that has
           ended (id 200: no such process any more). */
        SNAPSHOT_PROCESS list[] = {
            { 0, 0 }, { 8, 0 }, { 100, 1000 }, { 104, 1004 }, { 108, 1008 }, { 112, 1012 }, { 116, 1016 },
            { 120, 1020 }, { 124, 1024 }, { 128, 1028 }, { 132, 1032 }, { 136, 1036 }, { 140, 1040 },
            { 144, 1044 }, { 200, 2000 }, { 100, 999 }, { 148, 1048 },
        };
        int count = (int)(sizeof(list) / sizeof(list[0]));
        snapshot = NewSnapshot(list, count);
        first = ExnLocateImageNames(snapshot);
        Check(first != NULL && first->Count == (ULONG)count, "list-has-every-entry", "wrong count");
        CheckName("idle-process-unnamed", first, 0, NULL);
        CheckName("system-keeps-windows-2000-name", first, 1, NULL);
        CheckName("long-name-whole", first, 2, kLongName);
        CheckName("unicode-name-exact", first, 3, kUnicodeName);
        CheckName("low-byte-name-exact", first, 4, kLowByteName);
        CheckName("case-from-file-system", first, 5, u"CaseProbeChild.exe");
        CheckName("reused-handle-other-file-refused", first, 6, NULL);
        CheckName("handle-of-another-type-refused", first, 7, NULL);
        CheckName("data-section-refused", first, 8, NULL);
        CheckName("file-system-failure-keeps-windows-2000-name", first, 9, NULL);
        CheckName("file-system-without-size-keeps-windows-2000-name", first, 10, NULL);
        CheckName("deep-path-asked-again-with-its-size", first, 11, u"DeepImage.exe");
        CheckName("name-ending-in-backslash-refused", first, 12, NULL);
        CheckName("name-without-backslash-whole", first, 13, u"BareName.exe");
        CheckName("ended-process-keeps-windows-2000-name", first, 14, NULL);
        CheckName("same-id-other-creation-time-not-mixed-up", first, 15, NULL);
        CheckName("fifteen-character-name", first, 16, u"ABCDEFGHIJK.exe");
        Check(ImageFileOf(processDeep) != NULL && ImageFileOf(processDeep)->Queries == 2,
              "deep-path-two-name-queries", "the long name was not asked for exactly twice");
        Check(ImageFileOf(processNoSize) != NULL && ImageFileOf(processNoSize)->Queries == 1,
              "no-size-asked-once", "a file system reporting no size was asked again");
        Check(g_lockDepth == 0, "lock-released-after-query", "the lock is still held");
    }

    /* The same processes again: the names come from what is kept -- the file
       system is asked only for those it could not name. */
    nameQueriesBefore = g_nameQueries;
    second = ExnLocateImageNames(snapshot);
    CheckName("kept-long-name", second, 2, kLongName);
    CheckName("kept-unicode-name", second, 3, kUnicodeName);
    CheckName("kept-case-name", second, 5, u"CaseProbeChild.exe");
    Check(second != NULL && second->Names[2].Buffer == first->Names[2].Buffer, "kept-name-shared",
          "the second query does not share the first one's kept name");
    {
        char detail[64];
        snprintf(detail, sizeof(detail), "asked %d times", g_nameQueries - nameQueriesBefore);
        /* Only the three the file system could not name are asked again (it
           failed, it gave no size, it gave a name ending in a backslash). */
        Check(g_nameQueries - nameQueriesBefore == 3, "kept-names-not-asked-again", detail);
    }
    ExnFreeImageNames(second);
    ExnFreeImageNames(first);
    free(snapshot);
    Check(g_lockDepth == 0, "lock-released-after-free", "the lock is still held");
    for (index = 0; index < g_processCount; index++)
        if (HeaderOf(g_processes[index].Body)->PointerCount != 1) break;
    Check(index == g_processCount, "process-references-balanced", "a process left referenced");

    /* A process ends: the next query lets its name go; its id is reused by
       another process, named afresh. */
    {
        SNAPSHOT_PROCESS before[] = { { 0, 0 }, { 8, 0 }, { 100, 1000 }, { 104, 1004 } };
        SNAPSHOT_PROCESS after[] = { { 0, 0 }, { 8, 0 }, { 100, 1000 }, { 104, 5004 } };
        UCHAR *s1 = NewSnapshot(before, 4), *s2;
        EXNTOS_IMAGE_NAMES *n1 = ExnLocateImageNames(s1), *n2;
        FAKE_PROCESS *successor;
        CheckName("before-exit-name", n1, 3, kUnicodeName);
        ExnFreeImageNames(n1);
        allocationsBefore = g_liveAllocations;
        processUnicode->Alive = 0;
        successor = NewImageProcess(104, 5004, u"\\Temp\\Successor.exe", u"\\D\\Temp\\Successor.exe", FILE_SYSTEM_ANSWERS);
        (void)successor;
        s2 = NewSnapshot(after, 4);
        n2 = ExnLocateImageNames(s2);
        CheckName("reused-id-named-afresh", n2, 3, u"Successor.exe");
        ExnFreeImageNames(n2);
        /* The ended process's name let go, the successor's kept: as many as before. */
        {
            char detail[64];
            snprintf(detail, sizeof(detail), "live %ld, before %ld", g_liveAllocations, allocationsBefore);
            Check(g_liveAllocations == allocationsBefore, "ended-process-name-let-go", detail);
        }
        free(s1);
        free(s2);
    }

    /* A query in flight keeps its names even when a newer query lets them go. */
    {
        SNAPSHOT_PROCESS withLong[] = { { 0, 0 }, { 8, 0 }, { 100, 1000 } };
        SNAPSHOT_PROCESS withoutLong[] = { { 0, 0 }, { 8, 0 } };
        UCHAR *s1 = NewSnapshot(withLong, 3), *s2 = NewSnapshot(withoutLong, 2);
        EXNTOS_IMAGE_NAMES *older = ExnLocateImageNames(s1), *newer;
        WCHAR copy[64];
        memcpy(copy, older->Names[2].Buffer, older->Names[2].Length);
        newer = ExnLocateImageNames(s2);                  /* process 100 unseen: let go by the table */
        Check(older->Names[2].Length == sizeof(kLongName) - 2 &&
              memcmp(older->Names[2].Buffer, copy, older->Names[2].Length) == 0,
              "held-name-survives-letting-go", "the name changed under the query holding it");
        ExnFreeImageNames(newer);
        allocationsBefore = g_liveAllocations;
        ExnFreeImageNames(older);
        Check(g_liveAllocations == allocationsBefore - 2, "last-holder-frees-name",
              "the name (and the list) not freed with the last holder");
        free(s1);
        free(s2);
    }

    /* A second query runs while the first is asking the file system (its
       unlocked window): both get the names, and each process's name is kept
       once. */
    {
        FAKE_PROCESS *fresh1 = NewImageProcess(300, 3000, u"\\T\\ConcurrentOne.exe", u"\\D\\T\\ConcurrentOne.exe",
                                               FILE_SYSTEM_ANSWERS);
        FAKE_PROCESS *fresh2 = NewImageProcess(304, 3004, u"\\T\\ConcurrentTwo.exe", u"\\D\\T\\ConcurrentTwo.exe",
                                               FILE_SYSTEM_ANSWERS);
        SNAPSHOT_PROCESS outerList[] = { { 0, 0 }, { 300, 3000 }, { 304, 3004 } };
        SNAPSHOT_PROCESS innerList[] = { { 0, 0 }, { 304, 3004 }, { 300, 3000 } };
        UCHAR *outerSnapshot = NewSnapshot(outerList, 3);
        EXNTOS_IMAGE_NAMES *outer;
        long allocationsAfterBoth;
        (void)fresh1; (void)fresh2;
        g_nestedSnapshot = NewSnapshot(innerList, 3);
        g_onNameQuery = RunNestedQuery;                   /* inside the outer query's first name query */
        nameQueriesBefore = g_nameQueries;
        outer = ExnLocateImageNames(outerSnapshot);
        {
            /* The outer query's first name, then the inner query's two; the
               outer query takes the second process's name as the inner one
               kept it. */
            char detail[64];
            snprintf(detail, sizeof(detail), "asked %d times", g_nameQueries - nameQueriesBefore);
            Check(g_nameQueries - nameQueriesBefore == 3, "concurrent-names-asked-once", detail);
        }
        CheckName("concurrent-outer-one", outer, 1, u"ConcurrentOne.exe");
        CheckName("concurrent-outer-two", outer, 2, u"ConcurrentTwo.exe");
        CheckName("concurrent-inner-two", g_nestedNames, 1, u"ConcurrentTwo.exe");
        CheckName("concurrent-inner-one", g_nestedNames, 2, u"ConcurrentOne.exe");
        Check(outer != NULL && g_nestedNames != NULL && outer->Names[1].Buffer == g_nestedNames->Names[2].Buffer &&
              outer->Names[2].Buffer == g_nestedNames->Names[1].Buffer,
              "concurrent-one-kept-name-per-process", "two kept names for one process");
        allocationsAfterBoth = g_liveAllocations;
        ExnFreeImageNames(g_nestedNames);
        ExnFreeImageNames(outer);
        Check(g_liveAllocations == allocationsAfterBoth - 2, "concurrent-lists-freed",
              "a list or a name freed twice or not at all");
        /* Both processes' names are still kept (both queries saw them): a
           third query asks the file system for neither. */
        nameQueriesBefore = g_nameQueries;
        third = ExnLocateImageNames(outerSnapshot);
        Check(g_nameQueries == nameQueriesBefore, "concurrent-names-still-kept", "asked again");
        ExnFreeImageNames(third);
        free(outerSnapshot);
        free(g_nestedSnapshot);
    }

    /* Class 27 (ExnHoldProcessImageFileName): the whole name, the kept name
       shared with class 5, XP's statuses where there is none. */
    {
        SNAPSHOT_PROCESS list[] = { { 0, 0 }, { 8, 0 }, { 100, 1000 } };
        UCHAR *s = NewSnapshot(list, 3);
        EXNTOS_IMAGE_NAMES *names = ExnLocateImageNames(s);    /* keeps process 100's name */
        EXNTOS_IMAGE_NAME whole, again;
        FAKE_PROCESS *fresh = NewImageProcess(500, 5000, u"\\T\\WholeNameProbe.exe",
                                              u"\\Device\\HarddiskVolume1\\T\\WholeNameProbe.exe",
                                              FILE_SYSTEM_ANSWERS);
        NTSTATUS status;
        status = ExnHoldProcessImageFileName(processLong->Body, &whole);
        Check(status == STATUS_SUCCESS && whole.Length == WideLength(fullLong) * 2 &&
              memcmp(whole.Buffer, fullLong, whole.Length) == 0, "class-27-whole-name",
              "not the whole name ObQueryNameString gave");
        Check(names != NULL && whole.Holder == names->Names[2].Holder &&
              names->Names[2].Buffer == whole.Buffer + (whole.Length - names->Names[2].Length) / 2,
              "class-27-shares-class-5-kept-name", "class 27 did not use the name class 5 kept");
        ExnReleaseImageName(&whole);
        Check(whole.Holder == NULL && whole.Buffer == NULL, "class-27-release-clears", "the released name still set");
        ExnFreeImageNames(names);

        /* A process no class 5 query has seen: asked once, then kept. */
        nameQueriesBefore = g_nameQueries;
        status = ExnHoldProcessImageFileName(fresh->Body, &whole);
        ExnReleaseImageName(&whole);
        status |= ExnHoldProcessImageFileName(fresh->Body, &again);
        Check(status == STATUS_SUCCESS && g_nameQueries == nameQueriesBefore + 1 &&
              again.Length == WideLength(u"\\Device\\HarddiskVolume1\\T\\WholeNameProbe.exe") * 2,
              "class-27-asked-once-then-kept", "the file system asked again, or a wrong name");
        ExnReleaseImageName(&again);

        Check(ExnHoldProcessImageFileName(g_systemProcess, &whole) == STATUS_UNSUCCESSFUL && whole.Holder == NULL,
              "class-27-system-unsuccessful", "System (no section) did not answer STATUS_UNSUCCESSFUL");
        Check(ExnHoldProcessImageFileName(processFails->Body, &whole) == STATUS_OBJECT_PATH_NOT_FOUND_,
              "class-27-file-system-status", "the file system's status not passed on");
        Check(ExnHoldProcessImageFileName(processReuse->Body, &whole) == STATUS_UNSUCCESSFUL,
              "class-27-reused-handle-unsuccessful", "a reused section handle named another file");
        Check(ExnHoldProcessImageFileName(processEvent->Body, &whole) == STATUS_UNSUCCESSFUL,
              "class-27-other-object-unsuccessful", "a section handle naming an event gave a name");

        /* Kept by class 27, its process ended: the next class 5 query lets it go. */
        allocationsBefore = g_liveAllocations;
        fresh->Alive = 0;
        names = ExnLocateImageNames(s);                   /* the snapshot no longer has process 500 */
        ExnFreeImageNames(names);
        {
            char detail[64];
            snprintf(detail, sizeof(detail), "live %ld, before %ld", g_liveAllocations, allocationsBefore);
            Check(g_liveAllocations == allocationsBefore - 1, "class-27-kept-name-let-go-by-class-5", detail);
        }
        free(s);
        Check(g_lockDepth == 0, "class-27-lock-released", "the lock is still held");
    }

    /* Every allocation failing in turn: never a crash, never a leak, never a
       name that is not the process's. */
    {
        SNAPSHOT_PROCESS list[] = { { 0, 0 }, { 8, 0 }, { 400, 4000 }, { 404, 4004 }, { 136, 1036 } };
        FAKE_PROCESS *a = NewImageProcess(400, 4000, u"\\T\\FailureProbeOne.exe", u"\\D\\T\\FailureProbeOne.exe",
                                          FILE_SYSTEM_ANSWERS);
        FAKE_PROCESS *b = NewImageProcess(404, 4004, u"\\T\\FailureProbeTwo.exe", u"\\D\\T\\FailureProbeTwo.exe",
                                          FILE_SYSTEM_ANSWERS);
        int failing, wrongNames = 0, unbalanced = 0;
        (void)a; (void)b;
        for (failing = 1; failing <= 24; failing++) {
            UCHAR *s = NewSnapshot(list, 5);
            EXNTOS_IMAGE_NAMES *names;
            ExnStopImageNames();                          /* nothing kept: every allocation happens */
            ExnStartImageNames();
            allocationsBefore = g_liveAllocations;
            g_allocationsAttempted = 0;
            g_failAllocationNumber = failing;
            names = ExnLocateImageNames(s);
            g_failAllocationNumber = 0;
            if (names != NULL) {
                if (!(NameIs(names, 2, u"FailureProbeOne.exe") || NameIs(names, 2, NULL))) wrongNames++;
                if (!(NameIs(names, 3, u"FailureProbeTwo.exe") || NameIs(names, 3, NULL))) wrongNames++;
                if (!(NameIs(names, 4, u"DeepImage.exe") || NameIs(names, 4, NULL))) wrongNames++;
            }
            ExnFreeImageNames(names);
            ExnStopImageNames();
            if (g_liveAllocations != allocationsBefore) unbalanced++;
            ExnStartImageNames();
            free(s);
        }
        Check(wrongNames == 0, "allocation-failures-no-wrong-name", "a wrong name under allocation failure");
        Check(unbalanced == 0, "allocation-failures-no-leak", "pool left allocated after a failure");
    }

    /* Unload: every kept name let go; no list afterwards. */
    {
        SNAPSHOT_PROCESS list[] = { { 0, 0 }, { 100, 1000 }, { 136, 1036 } };
        UCHAR *s = NewSnapshot(list, 3);
        EXNTOS_IMAGE_NAMES *names = ExnLocateImageNames(s);
        ExnFreeImageNames(names);
        ExnStopImageNames();
        {
            char detail[64];
            snprintf(detail, sizeof(detail), "%ld allocations left", g_liveAllocations);
            Check(g_liveAllocations == 0, "unload-frees-everything", detail);
        }
        Check(ExnLocateImageNames(s) == NULL, "no-names-after-unload", "a list after ExnStopImageNames");
        free(s);
    }
    for (index = 0; index < g_processCount; index++)
        if (HeaderOf(g_processes[index].Body)->PointerCount != 1) break;
    Check(index == g_processCount, "all-references-balanced", "a process left referenced");
    for (index = 0; index < g_fileCount; index++)
        if (HeaderOf(g_files[index].FileObject)->PointerCount != 1) break;
    Check(index == g_fileCount, "file-references-balanced", "a file object left referenced");
    for (index = 0; index < g_processCount; index++)
        if (g_processes[index].Handles[0].Object != NULL &&
            HeaderOf(g_processes[index].Handles[0].Object)->PointerCount != 1) break;
    Check(index == g_processCount, "section-references-balanced", "a section left referenced");
    Check(g_lockDepth == 0 && g_lockAcquisitions > 0, "lock-balanced", "the lock is held at the end");

    printf("RESULT checks=%d failures=%d\n", g_checks, g_failures);
    return g_failures > 255 ? 255 : g_failures;
}
