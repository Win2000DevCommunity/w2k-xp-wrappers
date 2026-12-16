/*============================================================================
 * exntos_imagename.c -- Windows XP's process image names on Windows 2000:
 *                       the ImageName of every entry of
 *                       SystemProcessInformation (NtQuerySystemInformation
 *                       class 5) and of class 57 (DEFERRED_LOWLEVEL.md, A13),
 *                       and the whole image file name NtQueryInformationProcess
 *                       class 27 (ProcessImageFileName) gives (A14), for
 *                       ExNtos.sys.
 *
 * WHAT WINDOWS XP GIVES
 * ---------------------
 * ntoskrnl 5.1.2600.5512, reverse-engineered with its symbols
 * (ExpGetProcessInformation, SeLocateProcessImageName,
 * PsReferenceProcessFilePointer, SeInitializeProcessAuditName): every process
 * but the idle process is named after the file its image section was made
 * from,
 *     EPROCESS.SectionObject -> SECTION.Segment -> SEGMENT.ControlArea
 *       -> CONTROL_AREA.FilePointer,
 * whose name ObQueryNameString gives -- "\Device\HarddiskVolume1\WINNT\
 * system32\notepad.exe". XP works that whole name out once per process and
 * keeps it (EPROCESS.SeAuditProcessCreationInfo):
 *   - a class 5 entry carries its last component, whole, in UTF-16: Length
 *     its bytes, MaximumLength (Length + 8) & ~7 (room for a NUL, to the
 *     entries' 8-byte alignment), the NUL after it; a process whose name
 *     cannot be had -- System, which has no section -- gets
 *     EPROCESS.ImageFileName instead, each byte widened; the idle process has
 *     no name;
 *   - NtQueryInformationProcess class 27 gives the whole name (a copy of the
 *     kept one: MaximumLength the characters and their NUL), or the reason
 *     there is none: STATUS_UNSUCCESSFUL for a process without a section,
 *     the file system's status when it cannot name the file.
 *
 * WHAT WINDOWS 2000 GIVES
 * -----------------------
 * Windows 2000's class 5 (5.0.2195) has EPROCESS.ImageFileName alone: 16
 * bytes MmInitializeProcessAddressSpace filled when the process was created,
 * from the same file object's FileName -- its last component's first 15
 * characters, each cut to its low byte. A longer name loses its end
 * ("steamwebhelper.exe" is "steamwebhelper."), every character past U+00FF
 * becomes another one -- Cyrillic, Greek, Arabic, Hebrew, Chinese, Japanese,
 * Korean names come out unreadable -- and a character whose low byte is 0 ends
 * the name there. Toolhelp's szExeFile and every task list built on class 5
 * show these names.
 *
 * HOW IT IS FOUND HERE
 * --------------------
 * Windows 2000's EPROCESS has no SectionObject: it keeps the image section as
 * a handle in the process's own handle table (EPROCESS.SectionHandle, +0x1AC,
 * which PspCreateProcess duplicates there), and its own
 * MmGetFileNameForSection -- through which the debugger support opens a
 * debugged process's image file -- reaches the file from that handle:
 *     ObReferenceObjectByHandle(SectionHandle, MmSectionObjectType)
 *       -> the section, u.Flags.Image (+0x20, bit 0x20) set
 *       -> Segment (+0x14) -> ControlArea (+0x00) -> FilePointer (+0x24)
 *       -> ObQueryNameString.
 * Here the same: the handle is looked up in the process's table without
 * attaching to the process (ExnReferenceProcessHandleObject,
 * exntos_handleinfo.c: under the kernel's kill mutant, as Windows 2000's own
 * NtDuplicateObject reaches another process's table), then XP's steps --
 * the file object referenced, its name asked of ObQueryNameString (that is,
 * of the file system), the last component kept.
 *
 * The handle belongs to the process, which may have closed it, and the value
 * may name another object by now. So the object must be a section (its
 * header's type), an image section, whose file pointer is a file object (its
 * header's type) -- and that file object must be the one the process was
 * created from: its FileName must give EPROCESS.ImageFileName exactly as
 * Windows 2000 derived it (FileNameGivesImageFileName). Otherwise -- and for
 * the idle process, a process without a section (System), one that has ended,
 * or a name the file system cannot give -- the entry keeps the name Windows
 * 2000 gave it, which is XP's own fallback.
 *
 * KEPT NAMES
 * ----------
 * Like XP, a name is worked out once per process and kept for as long as the
 * process is alive -- asking the file system for every process at every query
 * made a query cost more than ten times what it costs on XP. XP keeps it in the
 * EPROCESS; Windows 2000's has no room for it, so the names are kept here --
 * the whole name, class 5 taking its last component, class 27 all of it --,
 * each under the process's id and creation time (the same pair names one
 * process only), in a small table of buckets by process id:
 *   - a query takes the names it finds there, and works out the others
 *     (outside every lock), adding them;
 *   - each query has a generation number; a name is marked with the newest
 *     generation that saw its process, and one that no query since has seen
 *     -- its process ended -- is let go at the end of the query;
 *   - a kept name is shared: the table holds one reference while it keeps the
 *     name, each query using it another, and it is freed with the last one
 *     (all of it under g_keptNamesLock, a kernel mutex never held while the
 *     file system, the kill mutant or another lock is asked for);
 *   - names that could not be had are not kept (XP keeps only the names it
 *     found too): the next query tries again;
 *   - a class 27 query keeps the name it works out too, marked with the
 *     newest class 5 query's generation: the next class 5 query lets it go if
 *     its process has ended.
 * The table holds at most KEPT_NAMES_MAXIMUM names; past that, names are
 * worked out per query and not kept.
 *
 * The offsets are Windows 2000's (5.0.2195), the same in every build of it,
 * from its own code (PspCreateProcess, MmGetFileNameForSection,
 * MmInitializeProcessAddressSpace). The names are served only on a kernel
 * exntos_procinfo.c verified, once class 64's handle walk is verified
 * (exntos_handleinfo.c), and once the object types and the System process
 * read as this file expects (ExnStartImageNames).
 *============================================================================*/
#include "exntos.h"

/*----------------------------------------------------------------------------
 * SystemProcessInformation's fields this file reads (x86).
 *--------------------------------------------------------------------------*/
#define PROCESS_NEXT_ENTRY_OFFSET           0x00
#define PROCESS_CREATE_TIME                 0x20
#define PROCESS_UNIQUE_PROCESS_ID           0x44

/*----------------------------------------------------------------------------
 * Windows 2000's kernel structures (5.0.2195).
 *--------------------------------------------------------------------------*/
#define EPROCESS_CREATE_TIME                0x088
#define EPROCESS_UNIQUE_PROCESS_ID          0x09C
#define EPROCESS_SECTION_HANDLE             0x1AC   /* in the process's own table */
#define EPROCESS_IMAGE_FILE_NAME            0x1FC   /* UCHAR[16]                  */
#define IMAGE_FILE_NAME_BYTES               16
#define IMAGE_FILE_NAME_CHARACTERS          15      /* what Windows 2000 copies into it */

#define SECTION_SEGMENT                     0x14
#define SECTION_FLAGS                       0x20    /* u.LongFlags                */
#define SECTION_FLAG_IMAGE                  0x20    /* u.Flags.Image              */
#define SEGMENT_CONTROL_AREA                0x00
#define CONTROL_AREA_FILE_POINTER           0x24
#define FILE_OBJECT_FILE_NAME               0x30    /* UNICODE_STRING (also XP's) */

/* Kernel structures live in system space: at 2 GB or above on x86 (3 GB with
   the /3GB option), at least 4-byte aligned. */
#define LOWEST_SYSTEM_ADDRESS               0x80000000UL
#define STRUCTURE_ALIGNMENT_MASK            0x3UL

/*----------------------------------------------------------------------------
 * Asking ObQueryNameString.
 *--------------------------------------------------------------------------*/
#define NAME_QUERY_FIRST_BYTES              0x400   /* Windows 2000's own MmGetFileNameForSection asks
                                                       with 1 KB: almost every path fits */
#define NAME_QUERY_MAXIMUM_BYTES            (sizeof(OBJECT_NAME_INFORMATION) + 0xFFFE)
#define STATUS_BUFFER_OVERFLOW              ((NTSTATUS)0x80000005L)
#define STATUS_BUFFER_TOO_SMALL             ((NTSTATUS)0xC0000023L)
/* A name's bytes such that XP's MaximumLength, (Length + 8) & ~7, still fits
   a UNICODE_STRING. */
#define MAXIMUM_IMAGE_NAME_BYTES            0xFFF0
#define PATH_SEPARATOR                      ((WCHAR)'\\')

#define EXNTOS_IMAGE_NAME_POOL_TAG          0x694E7845UL  /* 'ExNi' */

/* The kept names (see KEPT NAMES). */
#define KEPT_NAME_BUCKETS                   64      /* by process id          */
#define KEPT_NAMES_MAXIMUM                  4096    /* far more processes than a machine runs */
#define EXECUTIVE_WAIT_REASON               0       /* KWAIT_REASON Executive */

/* One process's whole image name, as the first query that found it worked
   it out. ProcessId, CreateTime, Length, ComponentOffset and Name are set
   once; Next, References, Kept and Generation change only under
   g_keptNamesLock. */
typedef struct _KEPT_IMAGE_NAME {
    struct _KEPT_IMAGE_NAME *Next;      /* in its bucket, while kept           */
    ULONG    References;                /* the table's (while kept) + one per query */
    BOOLEAN  Kept;                      /* in the table                        */
    ULONG    ProcessId;
    LONGLONG CreateTime;                /* with the id: the process            */
    LONGLONG Generation;                /* the newest query that saw the process */
    USHORT   Length;                    /* bytes of Name, the whole name       */
    USHORT   ComponentOffset;           /* bytes of Name before its last component */
    WCHAR    Name[1];
} KEPT_IMAGE_NAME;

static BOOLEAN          g_imageNamesAvailable;   /* every check of ExnStartImageNames passed */
static KMUTEX           g_keptNamesLock;
static KEPT_IMAGE_NAME *g_keptNames[KEPT_NAME_BUCKETS];
static ULONG            g_keptNameCount;
static LONGLONG         g_queryGeneration;       /* the newest query's generation */

static ULONG ReadUlong(const UCHAR *base, ULONG offset) { return *(const ULONG *)(base + offset); }
static LONGLONG ReadLonglong(const UCHAR *base, ULONG offset) { return *(const LONGLONG *)(base + offset); }
static const UCHAR *ReadPointer(const UCHAR *base, ULONG offset) { return *(const UCHAR *const *)(base + offset); }

/* A pointer a kernel structure can hold: in system space, aligned. */
static BOOLEAN PlausibleSystemPointer(const UCHAR *pointer)
{
    ULONG address = (ULONG)(ULONG_PTR)pointer;
    return address >= LOWEST_SYSTEM_ADDRESS && (address & STRUCTURE_ALIGNMENT_MASK) == 0;
}

/*----------------------------------------------------------------------------
 * From a section to its file.
 *--------------------------------------------------------------------------*/
/* The file object an image section was made from, referenced -- XP's
   MmGetFileObjectForSection with PsReferenceProcessFilePointer's reference.
   NULL when the section is no image section or its file pointer is no file
   object. */
static PVOID ReferenceImageFileObject(const UCHAR *section)
{
    const UCHAR *segment, *controlArea, *fileObject;
    if ((ReadUlong(section, SECTION_FLAGS) & SECTION_FLAG_IMAGE) == 0) return NULL;
    segment = ReadPointer(section, SECTION_SEGMENT);
    if (!PlausibleSystemPointer(segment)) return NULL;
    controlArea = ReadPointer(segment, SEGMENT_CONTROL_AREA);
    if (!PlausibleSystemPointer(controlArea)) return NULL;
    fileObject = ReadPointer(controlArea, CONTROL_AREA_FILE_POINTER);
    if (!PlausibleSystemPointer(fileObject) || ExnObjectTypeOf(fileObject) != IoFileObjectType) return NULL;
    ObfReferenceObject((PVOID)fileObject);
    return (PVOID)fileObject;
}

/* Is this the file object the process was created from? Windows 2000 filled
   EPROCESS.ImageFileName from it (MmInitializeProcessAddressSpace): the last
   component of FILE_OBJECT.FileName -- the characters after its last
   backslash --, its first 15 characters each cut to its low byte, a NUL
   after them. TRUE when `imageFileName` is exactly that. */
static BOOLEAN FileNameGivesImageFileName(const UCHAR *fileObject, const UCHAR *imageFileName)
{
    const UNICODE_STRING *fileName = (const UNICODE_STRING *)(fileObject + FILE_OBJECT_FILE_NAME);
    const WCHAR *componentStart = fileName->Buffer, *componentEnd = fileName->Buffer;
    ULONG characters, index;
    if (fileName->Buffer != NULL) {
        componentEnd = fileName->Buffer + fileName->Length / sizeof(WCHAR);
        componentStart = componentEnd;
        while (componentStart > fileName->Buffer && componentStart[-1] != PATH_SEPARATOR)
            componentStart--;
    }
    characters = (ULONG)(componentEnd - componentStart);
    if (characters > IMAGE_FILE_NAME_CHARACTERS) characters = IMAGE_FILE_NAME_CHARACTERS;
    for (index = 0; index < characters; index++)
        if ((UCHAR)componentStart[index] != imageFileName[index]) return FALSE;
    return imageFileName[characters] == 0;
}

/* `fullName` as a new kept name of the process (paged pool, no references
   yet), with where its last component -- the characters after its last
   backslash -- begins. NULL with *status when the name has no such
   component (STATUS_UNSUCCESSFUL) or there is no memory for it. */
static KEPT_IMAGE_NAME *NewKeptName(const UNICODE_STRING *fullName, ULONG processId, LONGLONG createTime,
                                    NTSTATUS *status)
{
    const WCHAR *componentStart, *componentEnd;
    KEPT_IMAGE_NAME *kept;
    *status = STATUS_UNSUCCESSFUL;
    if (fullName->Buffer == NULL || fullName->Length < sizeof(WCHAR) || fullName->Length > MAXIMUM_IMAGE_NAME_BYTES)
        return NULL;
    componentEnd = fullName->Buffer + fullName->Length / sizeof(WCHAR);
    componentStart = componentEnd;
    while (componentStart > fullName->Buffer && componentStart[-1] != PATH_SEPARATOR)
        componentStart--;
    if (componentStart == componentEnd) return NULL;      /* the name ends in a backslash */
    kept = (KEPT_IMAGE_NAME *)ExAllocatePoolWithTag(PAGED_POOL, sizeof(KEPT_IMAGE_NAME) + fullName->Length,
                                                    EXNTOS_IMAGE_NAME_POOL_TAG);
    if (kept == NULL) {
        *status = STATUS_INSUFFICIENT_RESOURCES;
        return NULL;
    }
    kept->Next = NULL;
    kept->References = 0;
    kept->Kept = FALSE;
    kept->ProcessId = processId;
    kept->CreateTime = createTime;
    kept->Generation = 0;
    kept->Length = fullName->Length;
    kept->ComponentOffset = (USHORT)((componentStart - fullName->Buffer) * sizeof(WCHAR));
    memcpy(kept->Name, fullName->Buffer, fullName->Length);
    *status = STATUS_SUCCESS;
    return kept;
}

/* The file's name as ObQueryNameString gives it -- as XP's
   SeInitializeProcessAuditName asks for it -- as a new kept name. A name
   longer than the first buffer is asked for once more with the size the file
   system reported. NULL with *status (the file system's) when it cannot be
   had. */
static KEPT_IMAGE_NAME *QueryImageName(PVOID fileObject, ULONG processId, LONGLONG createTime, NTSTATUS *status)
{
    ULONG size = NAME_QUERY_FIRST_BYTES;
    int attempt;
    for (attempt = 0; attempt < 2; attempt++) {
        OBJECT_NAME_INFORMATION *nameInformation =
            (OBJECT_NAME_INFORMATION *)ExAllocatePoolWithTag(PAGED_POOL, size, EXNTOS_IMAGE_NAME_POOL_TAG);
        KEPT_IMAGE_NAME *kept;
        ULONG returned = 0;
        if (nameInformation == NULL) {
            *status = STATUS_INSUFFICIENT_RESOURCES;
            return NULL;
        }
        *status = ObQueryNameString(fileObject, nameInformation, size, &returned);
        if (NT_SUCCESS(*status)) {
            kept = NewKeptName(&nameInformation->Name, processId, createTime, status);
            ExFreePool(nameInformation);
            return kept;
        }
        ExFreePool(nameInformation);
        if ((*status != STATUS_INFO_LENGTH_MISMATCH && *status != STATUS_BUFFER_OVERFLOW &&
             *status != STATUS_BUFFER_TOO_SMALL) ||
            returned <= size || returned > NAME_QUERY_MAXIMUM_BYTES)
            return NULL;
        size = returned;
    }
    return NULL;
}

/*----------------------------------------------------------------------------
 * One process's name.
 *--------------------------------------------------------------------------*/
/* The whole image name of `process` (an EPROCESS the caller references),
   worked out from its image section as a new kept name (no references yet)
   -- NULL with *status when it has none: STATUS_UNSUCCESSFUL for a process
   without an image section (XP's PsReferenceProcessFilePointer) or whose
   section handle no longer names its image, the file system's status when it
   cannot name the file. Called with no lock held. */
static KEPT_IMAGE_NAME *LocateProcessImageName(PVOID process, NTSTATUS *status)
{
    const UCHAR *processBody = (const UCHAR *)process;
    ULONG processId = ReadUlong(processBody, EPROCESS_UNIQUE_PROCESS_ID);
    LONGLONG createTime = ReadLonglong(processBody, EPROCESS_CREATE_TIME);
    HANDLE sectionHandle = *(HANDLE const *)(processBody + EPROCESS_SECTION_HANDLE);
    UCHAR imageFileName[IMAGE_FILE_NAME_BYTES];
    PVOID section, fileObject;
    KEPT_IMAGE_NAME *kept = NULL;

    *status = STATUS_UNSUCCESSFUL;
    memcpy(imageFileName, processBody + EPROCESS_IMAGE_FILE_NAME, IMAGE_FILE_NAME_BYTES);
    if (sectionHandle == NULL) return NULL;               /* System has no section */
    section = ExnReferenceProcessHandleObject(process, sectionHandle, MmSectionObjectType);
    if (section == NULL) return NULL;
    fileObject = ReferenceImageFileObject((const UCHAR *)section);
    ObfDereferenceObject(section);
    if (fileObject == NULL) return NULL;
    if (FileNameGivesImageFileName((const UCHAR *)fileObject, imageFileName))
        kept = QueryImageName(fileObject, processId, createTime, status);
    ObfDereferenceObject(fileObject);
    return kept;
}

/* The image name of the snapshot's process `entry`, worked out as a new
   kept name (no references yet) -- NULL where the entry keeps the name
   Windows 2000 gave it. The process is found again by its id: the
   snapshot's own (the same creation time), or it has ended. Called with no
   lock held. */
static KEPT_IMAGE_NAME *LocateImageName(const UCHAR *entry)
{
    ULONG processId = ReadUlong(entry, PROCESS_UNIQUE_PROCESS_ID);
    PVOID object = NULL;
    KEPT_IMAGE_NAME *kept = NULL;
    NTSTATUS status;

    if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)processId, &object))) return NULL;
    if (ReadUlong((const UCHAR *)object, EPROCESS_UNIQUE_PROCESS_ID) == processId &&
        ReadLonglong((const UCHAR *)object, EPROCESS_CREATE_TIME) == ReadLonglong(entry, PROCESS_CREATE_TIME))
        kept = LocateProcessImageName(object, &status);
    ObfDereferenceObject(object);
    return kept;
}

/*----------------------------------------------------------------------------
 * The kept names: LockKeptNames / UnlockKeptNames bracket every use of the
 * table, and every function after them is called with the lock held.
 *--------------------------------------------------------------------------*/
static void LockKeptNames(void)
{
    KeWaitForSingleObject(&g_keptNamesLock, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
}

static void UnlockKeptNames(void)
{
    KeReleaseMutex(&g_keptNamesLock, FALSE);
}

static ULONG KeptNameBucket(ULONG processId)
{
    return (processId >> 2) % KEPT_NAME_BUCKETS;      /* process ids are multiples of 4 */
}

/* The kept name of the process (id, creation time), or NULL. */
static KEPT_IMAGE_NAME *FindKeptName(ULONG processId, LONGLONG createTime)
{
    KEPT_IMAGE_NAME *kept;
    for (kept = g_keptNames[KeptNameBucket(processId)]; kept != NULL; kept = kept->Next)
        if (kept->ProcessId == processId && kept->CreateTime == createTime) return kept;
    return NULL;
}

/* One reference less; the last one frees the name. */
static void ReleaseKeptName(KEPT_IMAGE_NAME *kept)
{
    if (--kept->References == 0) ExFreePool(kept);
}

/* `name` holds `kept` for a query (one reference more): its last component
   (class 5) or the whole name (class 27, `wholeName`). Its process was seen
   by the query of `generation`. */
static void HoldKeptName(EXNTOS_IMAGE_NAME *name, KEPT_IMAGE_NAME *kept, LONGLONG generation, BOOLEAN wholeName)
{
    ULONG offset = wholeName ? 0 : kept->ComponentOffset;
    kept->References++;
    if (kept->Generation < generation) kept->Generation = generation;
    name->Length = (USHORT)(kept->Length - offset);
    name->Buffer = kept->Name + offset / sizeof(WCHAR);
    name->Holder = kept;
}

/* Kept from now on, unless the table is full. */
static void KeepName(KEPT_IMAGE_NAME *kept)
{
    ULONG bucket = KeptNameBucket(kept->ProcessId);
    if (g_keptNameCount >= KEPT_NAMES_MAXIMUM) return;
    kept->Next = g_keptNames[bucket];
    g_keptNames[bucket] = kept;
    kept->Kept = TRUE;
    kept->References++;                                   /* the table's */
    g_keptNameCount++;
}

/* Let go of every kept name whose process no query since the one of
   `generation` began has seen: its process has ended. */
static void LetGoOfUnseenNames(LONGLONG generation)
{
    ULONG bucket;
    for (bucket = 0; bucket < KEPT_NAME_BUCKETS; bucket++) {
        KEPT_IMAGE_NAME **link = &g_keptNames[bucket];
        while (*link != NULL) {
            KEPT_IMAGE_NAME *kept = *link;
            if (kept->Generation >= generation) {
                link = &kept->Next;
                continue;
            }
            *link = kept->Next;
            kept->Kept = FALSE;
            g_keptNameCount--;
            ReleaseKeptName(kept);                        /* the table's reference */
        }
    }
}

/*----------------------------------------------------------------------------
 * The names of a snapshot, and the checks at start.
 *--------------------------------------------------------------------------*/
EXNTOS_IMAGE_NAMES *ExnLocateImageNames(const UCHAR *snapshot)
{
    EXNTOS_IMAGE_NAMES *names;
    ULONG count = 0, offset = 0, index;
    LONGLONG generation;

    if (!g_imageNamesAvailable) return NULL;
    /* The snapshot was checked readable (ExnProcessSnapshotReadable). */
    for (;;) {
        ULONG next = ReadUlong(snapshot + offset, PROCESS_NEXT_ENTRY_OFFSET);
        count++;
        if (next == 0) break;
        offset += next;
    }
    names = (EXNTOS_IMAGE_NAMES *)ExAllocatePoolWithTag(
        PAGED_POOL, sizeof(EXNTOS_IMAGE_NAMES) + (count - 1) * sizeof(EXNTOS_IMAGE_NAME), EXNTOS_IMAGE_NAME_POOL_TAG);
    if (names == NULL) return NULL;
    names->Count = count;
    memset(names->Names, 0, count * sizeof(EXNTOS_IMAGE_NAME));

    /* The names kept already. */
    LockKeptNames();
    generation = ++g_queryGeneration;
    for (offset = 0, index = 0; index < count; index++) {
        const UCHAR *entry = snapshot + offset;
        KEPT_IMAGE_NAME *kept = FindKeptName(ReadUlong(entry, PROCESS_UNIQUE_PROCESS_ID),
                                             ReadLonglong(entry, PROCESS_CREATE_TIME));
        if (kept != NULL) HoldKeptName(&names->Names[index], kept, generation, FALSE);
        offset += ReadUlong(entry, PROCESS_NEXT_ENTRY_OFFSET);
    }
    UnlockKeptNames();

    /* The others, worked out with no lock held, then kept -- unless another
       query kept the same process's name meanwhile. The idle process has no
       name, as on XP. */
    for (offset = 0, index = 0; index < count; index++) {
        const UCHAR *entry = snapshot + offset;
        ULONG processId = ReadUlong(entry, PROCESS_UNIQUE_PROCESS_ID);
        offset += ReadUlong(entry, PROCESS_NEXT_ENTRY_OFFSET);
        if (processId != 0 && names->Names[index].Holder == NULL) {
            KEPT_IMAGE_NAME *found, *kept;
            /* Kept by another query since the first look? */
            LockKeptNames();
            kept = FindKeptName(processId, ReadLonglong(entry, PROCESS_CREATE_TIME));
            if (kept != NULL) HoldKeptName(&names->Names[index], kept, generation, FALSE);
            UnlockKeptNames();
            if (kept != NULL) continue;
            found = LocateImageName(entry);
            if (found == NULL) continue;                  /* Windows 2000's name, tried again next time */
            LockKeptNames();
            kept = FindKeptName(found->ProcessId, found->CreateTime);
            if (kept == NULL) {
                kept = found;
                KeepName(kept);
            } else {
                ExFreePool(found);
            }
            HoldKeptName(&names->Names[index], kept, generation, FALSE);
            UnlockKeptNames();
        }
    }

    LockKeptNames();
    LetGoOfUnseenNames(generation);
    UnlockKeptNames();
    return names;
}

void ExnFreeImageNames(EXNTOS_IMAGE_NAMES *names)
{
    ULONG index;
    if (names == NULL) return;
    LockKeptNames();
    for (index = 0; index < names->Count; index++)
        if (names->Names[index].Holder != NULL) ReleaseKeptName((KEPT_IMAGE_NAME *)names->Names[index].Holder);
    UnlockKeptNames();
    ExFreePool(names);
}

NTSTATUS ExnHoldProcessImageFileName(PVOID process, EXNTOS_IMAGE_NAME *fileName)
{
    ULONG processId = ReadUlong((const UCHAR *)process, EPROCESS_UNIQUE_PROCESS_ID);
    LONGLONG createTime = ReadLonglong((const UCHAR *)process, EPROCESS_CREATE_TIME);
    KEPT_IMAGE_NAME *kept, *found;
    NTSTATUS status;

    fileName->Length = 0;
    fileName->Buffer = NULL;
    fileName->Holder = NULL;
    if (!g_imageNamesAvailable) return STATUS_INVALID_INFO_CLASS;

    /* Kept already (by a class 5 query or an earlier class 27 one)? Marked
       with the newest class 5 query's generation: the next one lets it go
       if the process has ended. */
    LockKeptNames();
    kept = FindKeptName(processId, createTime);
    if (kept != NULL) HoldKeptName(fileName, kept, g_queryGeneration, TRUE);
    UnlockKeptNames();
    if (kept != NULL) return STATUS_SUCCESS;

    /* Worked out with no lock held, then kept as a class 5 query keeps it. */
    found = LocateProcessImageName(process, &status);
    if (found == NULL) return status;
    LockKeptNames();
    kept = FindKeptName(processId, createTime);
    if (kept == NULL) {
        kept = found;
        KeepName(kept);
    } else {
        ExFreePool(found);
    }
    HoldKeptName(fileName, kept, g_queryGeneration, TRUE);
    UnlockKeptNames();
    return STATUS_SUCCESS;
}

void ExnReleaseImageName(EXNTOS_IMAGE_NAME *name)
{
    if (name->Holder == NULL) return;
    LockKeptNames();
    ReleaseKeptName((KEPT_IMAGE_NAME *)name->Holder);
    UnlockKeptNames();
    name->Holder = NULL;
    name->Buffer = NULL;
    name->Length = 0;
}

void ExnStartImageNames(void)
{
    static const WCHAR sectionTypeName[] = { 'S','e','c','t','i','o','n', 0 };
    static const WCHAR fileTypeName[] = { 'F','i','l','e', 0 };
    static const UCHAR systemProcessName[] = { 'S','y','s','t','e','m', 0 };
    /* DriverEntry runs in the System process (the kernel's own thread). */
    const UCHAR *process = (const UCHAR *)IoGetCurrentProcess();
    ULONG index;

    g_imageNamesAvailable = FALSE;
    KeInitializeMutex(&g_keptNamesLock, 0);
    /* Handle tables walked as class 64 walks them; the two object types
       this file compares with are the kernel's sections and files. */
    if (!ExnHandleInformationAvailable() ||
        !ExnObjectTypeNamed((const UCHAR *)MmSectionObjectType, sectionTypeName) ||
        !ExnObjectTypeNamed((const UCHAR *)IoFileObjectType, fileTypeName))
        return;
    /* EPROCESS.ImageFileName and SectionHandle where this file reads them:
       the System process is named "System" and has no image section. */
    for (index = 0; index < sizeof(systemProcessName); index++)
        if (process[EPROCESS_IMAGE_FILE_NAME + index] != systemProcessName[index]) return;
    if (ReadPointer(process, EPROCESS_SECTION_HANDLE) != NULL) return;
    g_imageNamesAvailable = TRUE;
}

void ExnStopImageNames(void)
{
    if (!g_imageNamesAvailable) return;
    LockKeptNames();
    g_imageNamesAvailable = FALSE;
    LetGoOfUnseenNames(g_queryGeneration + 1);           /* every one */
    UnlockKeptNames();
}
