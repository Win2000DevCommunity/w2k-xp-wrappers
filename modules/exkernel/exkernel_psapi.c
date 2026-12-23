/*===========================================================================
  exkernel_psapi.c -- Windows XP's GetPerformanceInfo,
                      GetProcessImageFileNameW / GetProcessImageFileNameA
                      and EnumPageFilesW / EnumPageFilesA (psapi.dll) for
                      Windows 2000. The image file names follow
                      GetPerformanceInfo (DEFERRED_LOWLEVEL.md, A14), the
                      page files end the file.

  Windows XP added GetPerformanceInfo to psapi; Windows 2000's psapi does not
  have it. Chromium Embedded (Steam's web helper) looks it up at run time for
  its memory statistics. The augmented psapi.dll forwards the name here.

  Windows XP's function (psapi 5.1.2600.5512, reverse engineered) reads four
  system information classes that Windows 2000's kernel serves the same way,
  and so does this one, step for step:
    * a size below sizeof(PERFORMANCE_INFORMATION) (56 bytes):
      STATUS_INFO_LENGTH_MISMATCH as the last error (ERROR_BAD_LENGTH), FALSE;
    * SystemBasicInformation (44 bytes): the page size, the physical pages;
    * SystemPerformanceInformation (312 bytes): the available, committed,
      commit-limit and peak-commit pages, the paged and nonpaged pool pages;
    * SystemFileCacheInformation (36 bytes): the system cache's pages
      including transition pages;
    * SystemProcessInformation, in a LocalAlloc'd buffer that starts at 4 KB
      and grows to the size the kernel asks for (or by 4 KB) while the answer
      is STATUS_INFO_LENGTH_MISMATCH: the processes, their threads and handles
      are counted entry by entry -- an entry is counted while at least 185
      bytes of the returned length remain, and the walk ends at an entry with
      no next one or whose next one lies beyond what remains (Windows XP's own
      bounds, kept);
    * a failure of any query: its status as the last error, FALSE; a buffer
      that cannot be allocated: STATUS_INSUFFICIENT_RESOURCES;
    * on success the structure is filled (cb = 56; every count in pages,
      except the handle, process and thread counts) and TRUE returned.
===========================================================================*/
#include "excore.h"

#define STATUS_INFO_LENGTH_MISMATCH_     ((NTSTATUS)0xC0000004)
#define STATUS_INSUFFICIENT_RESOURCES_   ((NTSTATUS)0xC000009A)

#define SYSTEM_BASIC_INFORMATION_CLASS        0
#define SYSTEM_PERFORMANCE_INFORMATION_CLASS  2
#define SYSTEM_PROCESS_INFORMATION_CLASS      5
#define SYSTEM_FILECACHE_INFORMATION_CLASS    21

#define BASIC_INFORMATION_BYTES        0x2C
#define PERFORMANCE_INFORMATION_BYTES  0x138
#define FILECACHE_INFORMATION_BYTES    0x24
#define PROCESS_LIST_FIRST_BYTES       0x1000
#define PROCESS_LIST_GROWTH_BYTES      0x1000
#define PROCESS_ENTRY_MINIMUM_BYTES    0xB9     /* Windows XP's bound for counting an entry */

/* PERFORMANCE_INFORMATION (psapi.h) */
typedef struct {
    DWORD  cb;
    SIZE_T CommitTotal;
    SIZE_T CommitLimit;
    SIZE_T CommitPeak;
    SIZE_T PhysicalTotal;
    SIZE_T PhysicalAvailable;
    SIZE_T SystemCache;
    SIZE_T KernelTotal;
    SIZE_T KernelPaged;
    SIZE_T KernelNonpaged;
    SIZE_T PageSize;
    DWORD  HandleCount;
    DWORD  ProcessCount;
    DWORD  ThreadCount;
} EX_PERFORMANCE_INFORMATION;

typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(ULONG informationClass, PVOID information,
                                                        ULONG informationBytes, PULONG returnedBytes);

__declspec(dllimport) PVOID WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID WINAPI LocalFree(PVOID memory);
__declspec(dllimport) DWORD WINAPI GetLastError(void);
__declspec(dllimport) VOID  WINAPI SetLastError(DWORD errorCode);

static ULONG FieldAt(const BYTE *information, ULONG offset)
{
    return *(const ULONG *)(information + offset);
}

static BOOL FailWith(NTSTATUS status)
{
    ExCoreSetLastErrorFromNtStatus(status);
    return FALSE;
}

BOOL WINAPI ExKernelGetPerformanceInfo(EX_PERFORMANCE_INFORMATION *information, DWORD size)
{
    PFN_NtQuerySystemInformation query =
        (PFN_NtQuerySystemInformation)ExCoreGetNtRoutine("NtQuerySystemInformation");
    BYTE basic[BASIC_INFORMATION_BYTES];
    BYTE performance[PERFORMANCE_INFORMATION_BYTES];
    BYTE fileCache[FILECACHE_INFORMATION_BYTES];
    ULONG listBytes = PROCESS_LIST_FIRST_BYTES, returnedBytes = 0;
    DWORD processes = 0, threads = 0, handles = 0;
    BYTE *list, *entry;
    NTSTATUS status;

    if (size < sizeof(EX_PERFORMANCE_INFORMATION)) return FailWith(STATUS_INFO_LENGTH_MISMATCH_);
    if (query == NULL) return FailWith(STATUS_INSUFFICIENT_RESOURCES_);    /* every Windows 2000 ntdll has it */
    status = query(SYSTEM_BASIC_INFORMATION_CLASS, basic, sizeof(basic), NULL);
    if (status >= 0) status = query(SYSTEM_PERFORMANCE_INFORMATION_CLASS, performance, sizeof(performance), NULL);
    if (status >= 0) status = query(SYSTEM_FILECACHE_INFORMATION_CLASS, fileCache, sizeof(fileCache), NULL);
    if (status < 0) return FailWith(status);

    /* the process list, in a buffer grown until it fits */
    for (;;) {
        list = (BYTE *)LocalAlloc(0, listBytes);
        if (list == NULL) return FailWith(STATUS_INSUFFICIENT_RESOURCES_);
        status = query(SYSTEM_PROCESS_INFORMATION_CLASS, list, listBytes, &returnedBytes);
        if (status >= 0) break;
        LocalFree(list);
        if (status != STATUS_INFO_LENGTH_MISMATCH_) return FailWith(status);
        listBytes = (listBytes < returnedBytes) ? returnedBytes : listBytes + PROCESS_LIST_GROWTH_BYTES;
    }

    /* count the processes, their threads and handles (Windows XP's walk) */
    entry = list;
    while (returnedBytes >= PROCESS_ENTRY_MINIMUM_BYTES) {
        ULONG nextOffset = FieldAt(entry, 0x00);        /* NextEntryOffset */
        processes++;
        threads += FieldAt(entry, 0x04);                /* NumberOfThreads */
        handles += FieldAt(entry, 0x4C);                /* HandleCount     */
        if (nextOffset == 0 || returnedBytes < nextOffset) break;
        returnedBytes -= nextOffset;
        entry += nextOffset;
    }
    LocalFree(list);

    information->CommitTotal       = FieldAt(performance, 0x30);   /* CommittedPages     */
    information->CommitLimit       = FieldAt(performance, 0x34);   /* CommitLimit        */
    information->CommitPeak        = FieldAt(performance, 0x38);   /* PeakCommitment     */
    information->PhysicalTotal     = FieldAt(basic, 0x0C);         /* NumberOfPhysicalPages */
    information->PhysicalAvailable = FieldAt(performance, 0x2C);   /* AvailablePages     */
    information->SystemCache       = FieldAt(fileCache, 0x14);     /* CurrentSizeIncludingTransitionInPages */
    information->KernelNonpaged    = FieldAt(performance, 0x74);   /* NonPagedPoolPages  */
    information->PageSize          = FieldAt(basic, 0x08);         /* PageSize           */
    information->cb                = sizeof(EX_PERFORMANCE_INFORMATION);
    information->KernelTotal       = FieldAt(performance, 0x70) + FieldAt(performance, 0x74);
    information->KernelPaged       = FieldAt(performance, 0x70);   /* PagedPoolPages     */
    information->HandleCount       = handles;
    information->ProcessCount      = processes;
    information->ThreadCount       = threads;
    return TRUE;
}

/*===========================================================================
  GetProcessImageFileNameW / GetProcessImageFileNameA (A14)

  Windows XP added both to psapi; Windows 2000's psapi has neither (Mypal
  imports the W form). Windows XP's (psapi 5.1.2600.5512, reverse
  engineered), step for step:
    * a buffer for a UNICODE_STRING and nSize characters (nSize * 2 + 8
      bytes, LocalAlloc'd); none: 0 returned;
    * NtQueryInformationProcess(hProcess, ProcessImageFileName (27), that
      buffer, its size, no ReturnLength): the process's whole image file name
      in the kernel's form, "\Device\HarddiskVolume1\WINNT\explorer.exe";
      STATUS_INFO_LENGTH_MISMATCH becomes STATUS_BUFFER_TOO_SMALL
      (ERROR_INSUFFICIENT_BUFFER), and any failure the last error, 0
      returned;
    * W: the characters copied (Length bytes), a NUL after them only when
      there is room (fewer characters than nSize), the characters returned;
    * A: WideCharToMultiByte(CP_ACP, 0, the characters, Length -- the name's
      length in BYTES, which XP passes as the count of characters --,
      lpImageFileName, nSize, NULL, NULL), and one less than the bytes it
      wrote returned (0 stays 0). XP so converts the name, its NUL and as
      many characters again: what follows the NUL in its buffer is whatever
      LocalAlloc's memory held -- and with a long name, what lies past its
      buffer. Here the buffer is zero-filled and has room past the size asked
      of the kernel (which is asked with XP's size) for as many bytes again
      as a name can have: the string is the same (the name and its NUL),
      nothing is read past the allocation, and in every single-byte code page
      the count is the one XP returns (each UTF-16 unit makes one byte: for a
      66-character name XP SP3 returns 131, as here); a buffer smaller than
      twice the name fails as on XP (ERROR_INSUFFICIENT_BUFFER).
    * nSize * 2 + 8 is worked out in 32 bits, as XP does: a size too large to
      allocate fails in LocalAlloc as XP's does.

  The name comes from the kernel: ntdll's NtQueryInformationProcess routine
  sends class 27 to ExNtos.sys (\Device\ExNtos), which answers as Windows XP's
  kernel does (exntos_imagename.c). Only where no such answer exists --
  STATUS_INVALID_INFO_CLASS, Windows 2000's own answer, when the driver is
  not there or did not verify the kernel -- is the name taken from Windows
  2000's psapi instead: GetModuleFileNameExW of the process's main module,
  the same file in the DOS form ("C:\WINNT\explorer.exe"), so that programs
  keep getting a name.
===========================================================================*/
#define PROCESS_IMAGE_FILE_NAME_CLASS    27
#define STATUS_SUCCESS_                  ((NTSTATUS)0x00000000)
#define STATUS_INVALID_INFO_CLASS_       ((NTSTATUS)0xC0000003)
#define STATUS_BUFFER_TOO_SMALL_         ((NTSTATUS)0xC0000023)
#define LMEM_ZEROINIT_                   0x0040
#define NAME_STRING_BYTES                8        /* the UNICODE_STRING before the characters */
/* The most bytes the A form's conversion reads past the name's end: as many
   as the name has, and a name has at most 0xFFFE bytes (a UNICODE_STRING's
   Length). */
#define ANSI_CONVERSION_ROOM_BYTES       0x10000UL

typedef NTSTATUS (WINAPI *PFN_NtQueryInformationProcess_)(HANDLE process, ULONG informationClass,
                                                          PVOID information, ULONG informationBytes,
                                                          PULONG returnedBytes);
typedef DWORD (WINAPI *PFN_GetModuleFileNameExW)(HANDLE process, HMODULE module, LPWSTR fileName, DWORD size);

/* The UNICODE_STRING class 27 answers with. */
typedef struct {
    USHORT Length;                       /* bytes, without the NUL */
    USHORT MaximumLength;
    WCHAR *Buffer;
} EX_IMAGE_NAME_STRING;

__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR libraryName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName);
/* ExKernel's freestanding memcpy (exkernel.c). */
void *memcpy(void *destination, const void *source, unsigned int count);

/* The bytes to allocate for a query of `bufferBytes`: those, and room for
   the ANSI form's conversion past the name -- no more than the query's own
   size (the name lies inside it), no more than a name's maximum. A size
   that leaves no room for that is beyond what LocalAlloc can give anyway:
   it is asked for as it is, and refused as XP's own allocation is. */
static ULONG ImageNameAllocationBytes(ULONG bufferBytes)
{
    ULONG room = bufferBytes < ANSI_CONVERSION_ROOM_BYTES ? bufferBytes : ANSI_CONVERSION_ROOM_BYTES;
    if (bufferBytes > 0xFFFFFFFFUL - room) return bufferBytes;
    return bufferBytes + room;
}

/* The process's image file name from the kernel (class 27), asked for as
   XP's psapi asks: a buffer of nSize characters after the UNICODE_STRING
   (nSize * 2 + 8 bytes, in 32 bits as XP works it out). The allocation is
   zero-filled, with room after that for the ANSI form's conversion of twice
   the name's length (ImageNameAllocationBytes). Returns the buffer
   (LocalFree it) or NULL -- with *status the query's status (STATUS_SUCCESS
   with a NULL buffer: no memory, the last error set by LocalAlloc). */
static EX_IMAGE_NAME_STRING *QueryImageFileName(HANDLE process, DWORD size, NTSTATUS *status)
{
    PFN_NtQueryInformationProcess_ query =
        (PFN_NtQueryInformationProcess_)ExCoreGetNtRoutine("NtQueryInformationProcess");
    ULONG bufferBytes = size * sizeof(WCHAR) + NAME_STRING_BYTES;
    EX_IMAGE_NAME_STRING *name =
        (EX_IMAGE_NAME_STRING *)LocalAlloc(LMEM_ZEROINIT_, ImageNameAllocationBytes(bufferBytes));
    *status = STATUS_SUCCESS_;
    if (name == NULL) return NULL;
    *status = query != NULL ? query(process, PROCESS_IMAGE_FILE_NAME_CLASS, name, bufferBytes, NULL)
                            : STATUS_INVALID_INFO_CLASS_;
    if (*status == STATUS_INFO_LENGTH_MISMATCH_) *status = STATUS_BUFFER_TOO_SMALL_;
    if (*status < 0) {
        LocalFree(name);
        return NULL;
    }
    return name;
}

/* Windows 2000's psapi's name of the process's main module (the DOS form),
   where the kernel has no class 27 answer. */
static DWORD Windows2000ModuleFileName(HANDLE process, LPWSTR fileName, DWORD size)
{
    static PFN_GetModuleFileNameExW moduleFileName;
    if (moduleFileName == NULL) {
        static const WCHAR psapiName[] = { 'p','s','a','p','i','.','d','l','l', 0 };
        HMODULE psapi = LoadLibraryW(psapiName);                      /* psapi stays loaded */
        if (psapi != NULL) moduleFileName = (PFN_GetModuleFileNameExW)GetProcAddress(psapi, "GetModuleFileNameExW");
    }
    if (moduleFileName == NULL) {
        ExCoreSetLastErrorFromNtStatus(STATUS_INVALID_INFO_CLASS_);
        return 0;
    }
    return moduleFileName(process, NULL, fileName, size);             /* NULL: the executable */
}

DWORD WINAPI ExKernelGetProcessImageFileNameW(HANDLE hProcess, LPWSTR lpImageFileName, DWORD nSize)
{
    NTSTATUS status;
    EX_IMAGE_NAME_STRING *name = QueryImageFileName(hProcess, nSize, &status);
    DWORD characters;
    if (name == NULL) {
        if (status == STATUS_INVALID_INFO_CLASS_) return Windows2000ModuleFileName(hProcess, lpImageFileName, nSize);
        if (status < 0) ExCoreSetLastErrorFromNtStatus(status);
        return 0;
    }
    characters = name->Length / sizeof(WCHAR);
    memcpy(lpImageFileName, name->Buffer, name->Length);
    if (characters < nSize) lpImageFileName[characters] = 0;
    LocalFree(name);
    return characters;
}

DWORD WINAPI ExKernelGetProcessImageFileNameA(HANDLE hProcess, LPSTR lpImageFileName, DWORD nSize)
{
    NTSTATUS status;
    EX_IMAGE_NAME_STRING *name = QueryImageFileName(hProcess, nSize, &status);
    INT written;
    if (name == NULL) {
        if (status == STATUS_INVALID_INFO_CLASS_) {
            /* Windows 2000's DOS form, converted the way XP converts its name
               (its length in bytes as the count). */
            WCHAR *fileName = (WCHAR *)LocalAlloc(LMEM_ZEROINIT_, (2 * nSize + 1) * sizeof(WCHAR));
            DWORD characters = fileName != NULL ? Windows2000ModuleFileName(hProcess, fileName, nSize) : 0;
            written = characters != 0 ? ExCoreWideToAnsi(fileName, (INT)(characters * sizeof(WCHAR)),
                                                         lpImageFileName, (INT)nSize) : 0;
            if (fileName != NULL) LocalFree(fileName);
            return written != 0 ? (DWORD)written - 1 : 0;
        }
        if (status < 0) ExCoreSetLastErrorFromNtStatus(status);
        return 0;
    }
    written = ExCoreWideToAnsi(name->Buffer, (INT)name->Length, lpImageFileName, (INT)nSize);
    LocalFree(name);
    return written != 0 ? (DWORD)written - 1 : 0;
}

/*===========================================================================
  EnumPageFilesW / EnumPageFilesA

  Windows XP added both to psapi; Windows 2000's psapi has neither.
  Kaspersky Anti-Virus 2019's plug-in bl.ppl imports the A form. Windows
  XP's (psapi 5.1.2600.5512, reverse engineered with REA's Ghidra), step for
  step:
    W * SystemPageFileInformation (class 18) in a LocalAlloc'd buffer that
        starts at 4 KB and grows to the size the kernel asks for (or by 4 KB)
        while the answer is STATUS_INFO_LENGTH_MISMATCH; a buffer that cannot
        be allocated: STATUS_INSUFFICIENT_RESOURCES as the last error, any
        other failure its status, FALSE;
      * the page files entry by entry -- an entry is read while more than 24
        bytes (one SYSTEM_PAGEFILE_INFORMATION) of the returned length
        remain, and the walk ends at an entry with no next one or whose next
        one lies beyond what remains (Windows XP's own bounds, kept): an
        ENUM_PAGE_FILE_INFORMATION (cb = 20, Reserved 0, the entry's total
        size, pages in use and peak use, in pages), and the file's name from
        the character before its first ':' on -- the kernel names a page file
        "\??\C:\pagefile.sys", the callback gets "C:\pagefile.sys" -- a name
        without a drive letter is passed over;
      * the callback's answer does not end the walk (Windows XP's does not
        look at it); TRUE.
    A * EnumPageFilesW with a routine of its own that converts each name to
        the system's ANSI code page and calls the caller's routine with it;
        a name that cannot be converted (or memory for it) is passed over,
        and once the walk is done its error becomes the last error and the
        answer FALSE (a later such error replaces an earlier one, as in
        Windows XP).
        Windows XP sizes the ANSI name as one byte per UTF-16 unit, so on a
        double-byte code page (Japanese, Chinese, Korean Windows 2000) a name
        with non-ASCII characters would not convert; here the buffer is the
        size the conversion asks for, so the same names convert on every
        language of Windows 2000 (for ASCII names, every page file named by
        Windows itself, the result is XP's).
===========================================================================*/
#define SYSTEM_PAGEFILE_INFORMATION_CLASS   18
#define PAGEFILE_LIST_FIRST_BYTES           0x1000
#define PAGEFILE_LIST_GROWTH_BYTES          0x1000
#define PAGEFILE_ENTRY_BYTES                0x18     /* SYSTEM_PAGEFILE_INFORMATION */

/* SYSTEM_PAGEFILE_INFORMATION (Windows 2000 and XP, x86). */
typedef struct {
    ULONG          NextEntryOffset;
    ULONG          TotalSize;               /* pages */
    ULONG          TotalInUse;              /* pages */
    ULONG          PeakUsage;               /* pages */
    /* PageFileName, a UNICODE_STRING: "\??\C:\pagefile.sys", its characters
       (NUL-terminated) in the same buffer */
    USHORT         PageFileNameLength;      /* bytes */
    USHORT         PageFileNameMaximumLength;
    WCHAR         *PageFileNameBuffer;
} EX_SYSTEM_PAGEFILE_INFORMATION;

/* ENUM_PAGE_FILE_INFORMATION (psapi.h). */
typedef struct {
    DWORD  cb;
    DWORD  Reserved;
    SIZE_T TotalSize;
    SIZE_T TotalInUse;
    SIZE_T PeakUsage;
} EX_ENUM_PAGE_FILE_INFORMATION;

typedef BOOL (WINAPI *EX_ENUM_PAGE_FILE_CALLBACKW)(LPVOID context, EX_ENUM_PAGE_FILE_INFORMATION *information,
                                                   LPCWSTR fileName);
typedef BOOL (WINAPI *EX_ENUM_PAGE_FILE_CALLBACKA)(LPVOID context, EX_ENUM_PAGE_FILE_INFORMATION *information,
                                                   LPCSTR fileName);

/* The first ':' of a NUL-terminated name (wcschr, as Windows XP's walk). */
static const WCHAR *FirstColon(const WCHAR *name)
{
    for (; *name != 0; name++)
        if (*name == L':') return name;
    return NULL;
}

BOOL WINAPI ExKernelEnumPageFilesW(EX_ENUM_PAGE_FILE_CALLBACKW callback, LPVOID context)
{
    PFN_NtQuerySystemInformation query =
        (PFN_NtQuerySystemInformation)ExCoreGetNtRoutine("NtQuerySystemInformation");
    ULONG listBytes = PAGEFILE_LIST_FIRST_BYTES, remainingBytes = 0;
    BYTE *list, *entry;
    NTSTATUS status;

    if (query == NULL) return FailWith(STATUS_INSUFFICIENT_RESOURCES_);    /* every Windows 2000 ntdll has it */
    for (;;) {
        list = (BYTE *)LocalAlloc(0, listBytes);
        if (list == NULL) return FailWith(STATUS_INSUFFICIENT_RESOURCES_);
        status = query(SYSTEM_PAGEFILE_INFORMATION_CLASS, list, listBytes, &remainingBytes);
        if (status >= 0) break;
        LocalFree(list);
        if (status != STATUS_INFO_LENGTH_MISMATCH_) return FailWith(status);
        listBytes = (listBytes < remainingBytes) ? remainingBytes : listBytes + PAGEFILE_LIST_GROWTH_BYTES;
    }

    entry = list;
    while (remainingBytes > PAGEFILE_ENTRY_BYTES) {
        const EX_SYSTEM_PAGEFILE_INFORMATION *pageFile = (const EX_SYSTEM_PAGEFILE_INFORMATION *)entry;
        EX_ENUM_PAGE_FILE_INFORMATION information;
        const WCHAR *colon = pageFile->PageFileNameBuffer != NULL ? FirstColon(pageFile->PageFileNameBuffer) : NULL;
        information.cb = sizeof(information);
        information.Reserved = 0;
        information.TotalSize = pageFile->TotalSize;
        information.TotalInUse = pageFile->TotalInUse;
        information.PeakUsage = pageFile->PeakUsage;
        if (colon != NULL && colon > pageFile->PageFileNameBuffer)
            callback(context, &information, colon - 1);              /* the drive letter on */
        if (pageFile->NextEntryOffset == 0 || remainingBytes < pageFile->NextEntryOffset) break;
        remainingBytes -= pageFile->NextEntryOffset;
        entry += pageFile->NextEntryOffset;
    }
    LocalFree(list);
    return TRUE;
}

/* EnumPageFilesA's own routine and what it carries (Windows XP's layout:
   the caller's context, the caller's routine, the error to report). */
typedef struct {
    LPVOID                      CallerContext;
    EX_ENUM_PAGE_FILE_CALLBACKA CallerRoutine;
    DWORD                       Error;
} EX_PAGE_FILE_ANSI_WALK;

static BOOL WINAPI CallWithAnsiName(LPVOID context, EX_ENUM_PAGE_FILE_INFORMATION *information, LPCWSTR fileName)
{
    EX_PAGE_FILE_ANSI_WALK *walk = (EX_PAGE_FILE_ANSI_WALK *)context;
    INT ansiBytes = ExCoreWideToAnsi(fileName, -1, NULL, 0);
    LPSTR ansiName;
    BOOL answer = FALSE;
    if (ansiBytes == 0) {
        walk->Error = GetLastError();
        return FALSE;
    }
    ansiName = (LPSTR)LocalAlloc(0, (SIZE_T)ansiBytes);
    if (ansiName == NULL) {
        walk->Error = ExCoreSetLastErrorFromNtStatus(STATUS_INSUFFICIENT_RESOURCES_);
        return FALSE;
    }
    if (ExCoreWideToAnsi(fileName, -1, ansiName, ansiBytes) == 0) walk->Error = GetLastError();
    else answer = walk->CallerRoutine(walk->CallerContext, information, ansiName);
    LocalFree(ansiName);
    return answer;
}

BOOL WINAPI ExKernelEnumPageFilesA(EX_ENUM_PAGE_FILE_CALLBACKA callback, LPVOID context)
{
    EX_PAGE_FILE_ANSI_WALK walk;
    BOOL answer;
    walk.CallerContext = context;
    walk.CallerRoutine = callback;
    walk.Error = 0;
    answer = ExKernelEnumPageFilesW(CallWithAnsiName, &walk);
    if (answer && walk.Error != 0) {
        SetLastError(walk.Error);
        return FALSE;
    }
    return answer;
}
