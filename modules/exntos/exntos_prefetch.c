/*============================================================================
 * exntos_prefetch.c -- Windows XP's MmPrefetchPages for drivers built for
 *                      Windows XP: pages of files read into memory ahead of
 *                      their use.
 *
 * WHY
 * ---
 * Windows XP's memory manager can be asked to read a list of a file's pages
 * into memory before anyone touches them (the prefetcher uses it at boot and
 * at application launch). Kaspersky Anti-Virus's file system filter (klif)
 * imports MmPrefetchPages and asks for every page of a file before it scans
 * it; a driver importing a name the kernel does not export does not load.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 * MmPrefetchPages(NumberOfLists, ReadLists)
 *   READ_LIST: { FileObject, NumberOfEntries, IsImage, List[] } -- List[] the
 *   file offsets (FILE_SEGMENT_ELEMENT, 64-bit) of the pages wanted.
 *   For each list (MiPfPrepareReadList): the file's section -- its data
 *   section (SectionObjectPointer->DataSectionObject, dereferenced without a
 *   check: the caller guarantees one) or, for IsImage, its image section --
 *   is skipped when it is being deleted or has no file; each page wanted
 *   that is neither resident nor being read is collected. Then
 *   (MiPfPutPagesInTransition / MiPfExecuteReadList) physical pages are
 *   taken, put in transition in the section's prototype PTEs, and read with
 *   paging I/O in runs; when the reads complete the pages sit on the
 *   standby list, belonging to the file's section, until someone maps them
 *   or memory is short. STATUS_SUCCESS, or the failure of an allocation.
 *
 * ON WINDOWS 2000
 * ---------------
 * The same end state -- the wanted pages read by paging I/O into the file's
 * section, resident on the standby list afterwards -- reached through the
 * memory manager's own fault path instead of its internal prefetch
 * machinery, which Windows 2000 does not have: for each list whose section
 * exists (checked, not assumed), a section object is made on it
 * (MmCreateSection with the caller's file object -- the existing data or
 * image section is used, none is created), views of it are mapped in turn
 * into the System process (MmMapViewOfSection: views of up to
 * PREFETCH_WINDOW_BYTES at the requested offsets for a data file, the whole
 * image for an image file, whose file offsets are turned into image
 * addresses through its section headers), each wanted page is touched once
 * (the fault reads it, with the memory manager's own clustering of
 * neighbouring pages), and each view is unmapped again -- its pages go to
 * the standby list exactly as XP's prefetched pages do. A page beyond the
 * end of the file is not touched, a page that cannot be read (an in-page
 * error) is passed over: a prefetch is advice, the file is read again when
 * used.
 *
 * Making a section object takes the file system's lock on the file
 * (FsRtlAcquireFileExclusive through AcquireFileForNtCreateSection), which
 * Windows XP's paging reads do not need: a caller holding a file system
 * lock would wait for itself. A list is therefore prefetched only from a
 * thread that can hold none -- at PASSIVE_LEVEL, with normal kernel APCs
 * enabled (every ERESOURCE holder disables them) and no file system request
 * in progress on it (IoGetTopLevelIrp() == NULL); elsewhere its pages are
 * left to be read when they are used. The status is Windows XP's: success,
 * or STATUS_INVALID_PARAMETER for a list without a file object.
 *============================================================================*/
#include "exntos.h"
#include "exntos_layout.h"

/* READ_LIST (Windows XP's ntddk.h). */
typedef struct _EXN_READ_LIST {
    PVOID     FileObject;
    ULONG     NumberOfEntries;
    LONG      IsImage;
    ULONGLONG List[1];                      /* FILE_SEGMENT_ELEMENT: the page's file offset */
} EXN_READ_LIST;

/* The parts of a file object and its section pointers read here. */
#define FILE_OBJECT_SECTION_OBJECT_POINTER      0x14
#define SECTION_POINTERS_DATA_SECTION           0x00
#define SECTION_POINTERS_IMAGE_SECTION          0x08

/* MmCreateSection / MmMapViewOfSection arguments (winnt.h, ntddk.h). */
#define SECTION_MAP_READ_ACCESS                 0x0004UL
#define PAGE_READONLY_PROTECTION                0x02UL
#define SEC_IMAGE_ATTRIBUTE                     0x01000000UL
#define SEC_COMMIT_ATTRIBUTE                    0x08000000UL
#define VIEW_UNMAP_DISPOSITION                  2

/* How much of a data file one view covers, and the alignment of a view's
   offset (the allocation granularity). */
#define PREFETCH_WINDOW_BYTES                   0x00400000UL    /* 4 MB */
#define VIEW_OFFSET_ALIGNMENT                   0x00010000UL    /* 64 KB */
#define PAGE_BYTES                              0x1000UL

/* FILE_STANDARD_INFORMATION (the file's end, for a data file's views). */
#define FILE_STANDARD_INFORMATION_CLASS         5
typedef struct _EXN_FILE_STANDARD_INFORMATION {
    LONGLONG AllocationSize;
    LONGLONG EndOfFile;
    ULONG    NumberOfLinks;
    BOOLEAN  DeletePending;
    BOOLEAN  Directory;
} EXN_FILE_STANDARD_INFORMATION;

/* A process attachment's saved state (KAPC_STATE, 0x18 bytes on x86). */
typedef struct _EXN_APC_STATE { ULONG Opaque[6]; } EXN_APC_STATE;

__declspec(dllimport) NTSTATUS __stdcall MmCreateSection(PVOID *sectionObject, ULONG desiredAccess,
                                                         OBJECT_ATTRIBUTES *objectAttributes, LONGLONG *maximumSize,
                                                         ULONG sectionPageProtection, ULONG allocationAttributes,
                                                         HANDLE fileHandle, PVOID fileObject);
__declspec(dllimport) NTSTATUS __stdcall MmMapViewOfSection(PVOID sectionObject, PVOID process, PVOID *baseAddress,
                                                            ULONG zeroBits, ULONG commitSize, LONGLONG *sectionOffset,
                                                            ULONG *viewSize, int inheritDisposition,
                                                            ULONG allocationType, ULONG protect);
__declspec(dllimport) NTSTATUS __stdcall MmUnmapViewOfSection(PVOID process, PVOID baseAddress);
__declspec(dllimport) NTSTATUS __stdcall IoQueryFileInformation(PVOID fileObject, int fileInformationClass,
                                                                ULONG length, PVOID fileInformation,
                                                                ULONG *returnedLength);
__declspec(dllimport) PVOID    __stdcall IoGetTopLevelIrp(void);
__declspec(dllimport) KIRQL    __stdcall KeGetCurrentIrql(void);
__declspec(dllimport) void     __stdcall KeStackAttachProcess(PVOID process, EXN_APC_STATE *apcState);
__declspec(dllimport) void     __stdcall KeUnstackDetachProcess(EXN_APC_STATE *apcState);

#define PASSIVE_IRQL                            0

/*----------------------------------------------------------------------------
 * Touching pages.
 *--------------------------------------------------------------------------*/

/* One page read through the view: the fault brings it in. An in-page error
   is passed over. */
static void TouchPage(const volatile UCHAR *address)
{
    __try {
        (void)*address;
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
    }
}

/* Whether a thread may make a section object: it can hold no file system
   lock (see the top of the file). */
static BOOLEAN SafeToTakeFileLock(void)
{
    const UCHAR *thread = (const UCHAR *)KeGetCurrentThread();
    return KeGetCurrentIrql() == PASSIVE_IRQL &&
           *(const LONG *)(thread + KTHREAD_KERNEL_APC_DISABLE) == 0 &&
           IoGetTopLevelIrp() == NULL;
}

/*----------------------------------------------------------------------------
 * A data file: views of up to PREFETCH_WINDOW_BYTES at the requested offsets.
 *--------------------------------------------------------------------------*/
static void PrefetchDataPages(PVOID section, const EXN_READ_LIST *readList, LONGLONG endOfFile)
{
    ULONG entry = 0;
    while (entry < readList->NumberOfEntries) {
        LONGLONG pageOffset = (LONGLONG)readList->List[entry];
        LONGLONG viewOffset, viewEnd;
        ULONG viewSize;
        PVOID viewBase = NULL;

        if (pageOffset < 0 || pageOffset >= endOfFile) {         /* beyond the file: nothing to read */
            entry++;
            continue;
        }
        viewOffset = pageOffset & ~(LONGLONG)(VIEW_OFFSET_ALIGNMENT - 1);
        viewEnd = viewOffset + PREFETCH_WINDOW_BYTES;
        if (viewEnd > endOfFile) viewEnd = endOfFile;
        viewSize = (ULONG)(viewEnd - viewOffset);
        if (!NT_SUCCESS(MmMapViewOfSection(section, PsInitialSystemProcess, &viewBase, 0, 0, &viewOffset, &viewSize,
                                           VIEW_UNMAP_DISPOSITION, 0, PAGE_READONLY_PROTECTION))) {
            entry++;
            continue;
        }
        /* Every wanted page inside this view (the view's offset may have
           been rounded down further by the memory manager). */
        while (entry < readList->NumberOfEntries) {
            LONGLONG offset = (LONGLONG)readList->List[entry];
            if (offset < viewOffset || offset >= viewOffset + (LONGLONG)viewSize) break;
            TouchPage((const UCHAR *)viewBase + (ULONG)(offset - viewOffset));
            entry++;
        }
        MmUnmapViewOfSection(PsInitialSystemProcess, viewBase);
    }
}

/*----------------------------------------------------------------------------
 * An image file: the whole image mapped once; file offsets turned into
 * image addresses through its section headers.
 *--------------------------------------------------------------------------*/
#define DOS_HEADER_LFANEW                       0x3C
#define NT_SIGNATURE_VALUE                      0x00004550UL
#define NT_NUMBER_OF_SECTIONS                   0x06
#define NT_SIZE_OF_OPTIONAL_HEADER              0x14
#define NT_OPTIONAL_HEADER                      0x18
#define OPTIONAL_SIZE_OF_HEADERS                0x3C
#define SECTION_HEADER_BYTES                    40
#define SECTION_VIRTUAL_SIZE                    0x08
#define SECTION_VIRTUAL_ADDRESS                 0x0C
#define SECTION_RAW_SIZE                        0x10
#define SECTION_RAW_POINTER                     0x14

/* The image address of a file offset (0 when no part of the image holds it). */
static ULONG ImageOffsetOf(const UCHAR *image, ULONG imageSize, ULONG fileOffset)
{
    ULONG ntHeaders, sectionCount, sectionsAt, index;
    if (imageSize < 0x200) return 0;
    ntHeaders = *(const ULONG *)(image + DOS_HEADER_LFANEW);
    if (ntHeaders > imageSize - NT_OPTIONAL_HEADER - OPTIONAL_SIZE_OF_HEADERS - 4 ||
        *(const ULONG *)(image + ntHeaders) != NT_SIGNATURE_VALUE)
        return 0;
    if (fileOffset < *(const ULONG *)(image + ntHeaders + NT_OPTIONAL_HEADER + OPTIONAL_SIZE_OF_HEADERS))
        return fileOffset < imageSize ? fileOffset : 0;          /* the headers lie as in the file */
    sectionCount = *(const USHORT *)(image + ntHeaders + NT_NUMBER_OF_SECTIONS);
    sectionsAt = ntHeaders + NT_OPTIONAL_HEADER + *(const USHORT *)(image + ntHeaders + NT_SIZE_OF_OPTIONAL_HEADER);
    for (index = 0; index < sectionCount; index++) {
        const UCHAR *header = image + sectionsAt + index * SECTION_HEADER_BYTES;
        ULONG rawPointer, rawSize, virtualAddress, virtualSize, inSection;
        if (sectionsAt + (index + 1) * SECTION_HEADER_BYTES > PAGE_BYTES) break;   /* headers in the first page */
        rawPointer = *(const ULONG *)(header + SECTION_RAW_POINTER);
        rawSize = *(const ULONG *)(header + SECTION_RAW_SIZE);
        virtualAddress = *(const ULONG *)(header + SECTION_VIRTUAL_ADDRESS);
        virtualSize = *(const ULONG *)(header + SECTION_VIRTUAL_SIZE);
        if (fileOffset < rawPointer || fileOffset - rawPointer >= rawSize) continue;
        inSection = fileOffset - rawPointer;
        if (virtualSize != 0 && inSection >= virtualSize) return 0;
        if (virtualAddress + inSection >= imageSize) return 0;
        return virtualAddress + inSection;
    }
    return 0;
}

static void PrefetchImagePages(PVOID section, const EXN_READ_LIST *readList)
{
    PVOID viewBase = NULL;
    LONGLONG viewOffset = 0;
    ULONG viewSize = 0, entry;
    if (!NT_SUCCESS(MmMapViewOfSection(section, PsInitialSystemProcess, &viewBase, 0, 0, &viewOffset, &viewSize,
                                       VIEW_UNMAP_DISPOSITION, 0, PAGE_READONLY_PROTECTION)))
        return;
    __try {
        for (entry = 0; entry < readList->NumberOfEntries; entry++) {
            LONGLONG offset = (LONGLONG)readList->List[entry];
            ULONG imageOffset;
            if (offset < 0 || offset > 0x7FFFFFFF) continue;
            imageOffset = ImageOffsetOf((const UCHAR *)viewBase, viewSize, (ULONG)offset);
            if (imageOffset != 0 || offset == 0) TouchPage((const UCHAR *)viewBase + imageOffset);
        }
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER: an unreadable header page */) {
    }
    MmUnmapViewOfSection(PsInitialSystemProcess, viewBase);
}

/*----------------------------------------------------------------------------
 * One list.
 *--------------------------------------------------------------------------*/
static void PrefetchList(const EXN_READ_LIST *readList)
{
    UCHAR *fileObject = (UCHAR *)readList->FileObject;
    UCHAR *sectionPointers = *(UCHAR **)(fileObject + FILE_OBJECT_SECTION_OBJECT_POINTER);
    PVOID existingSection, section = NULL;
    LONGLONG maximumSize = 0;
    EXN_FILE_STANDARD_INFORMATION standard;
    EXN_APC_STATE apcState;
    BOOLEAN attached = FALSE;
    ULONG returned = 0;

    if (sectionPointers == NULL) return;
    existingSection = *(PVOID *)(sectionPointers + (readList->IsImage ? SECTION_POINTERS_IMAGE_SECTION
                                                                      : SECTION_POINTERS_DATA_SECTION));
    if (existingSection == NULL) return;                     /* nothing of it is in memory to add to */
    if (!SafeToTakeFileLock()) return;

    memset(&standard, 0, sizeof(standard));
    if (!readList->IsImage &&
        (!NT_SUCCESS(IoQueryFileInformation(fileObject, FILE_STANDARD_INFORMATION_CLASS, sizeof(standard), &standard,
                                            &returned)) || standard.EndOfFile <= 0))
        return;
    if (!NT_SUCCESS(MmCreateSection(&section, SECTION_MAP_READ_ACCESS, NULL, &maximumSize, PAGE_READONLY_PROTECTION,
                                    readList->IsImage ? SEC_IMAGE_ATTRIBUTE : SEC_COMMIT_ATTRIBUTE, NULL,
                                    fileObject)))
        return;
    if (IoGetCurrentProcess() != PsInitialSystemProcess) {
        KeStackAttachProcess(PsInitialSystemProcess, &apcState);
        attached = TRUE;
    }
    if (readList->IsImage) PrefetchImagePages(section, readList);
    else PrefetchDataPages(section, readList, standard.EndOfFile);
    if (attached) KeUnstackDetachProcess(&apcState);
    ObfDereferenceObject(section);
}

/*----------------------------------------------------------------------------
 * The export.
 *--------------------------------------------------------------------------*/
NTSTATUS __stdcall ExnMmPrefetchPages(ULONG numberOfLists, EXN_READ_LIST **readLists)
{
    ULONG list;
    for (list = 0; list < numberOfLists; list++) {
        if (readLists[list] == NULL || readLists[list]->FileObject == NULL) return STATUS_INVALID_PARAMETER;
    }
    for (list = 0; list < numberOfLists; list++) PrefetchList(readLists[list]);
    return STATUS_SUCCESS;
}
