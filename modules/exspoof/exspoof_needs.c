/*===========================================================================
  exspoof_needs.c -- the oldest Windows a program can run on, told from its
                     file.

  "Run as newer NT" (ExSpoof /newer) leaves the choice of a Windows to ExSpoof.
  The best one is the oldest that the program takes: a program that hears of a
  newer Windows than it needs uses what only that Windows has. Three things in
  a program's file tell how old it may be.

    THE HEADER   names a Windows version, below which Windows does not start
                 the program (MajorSubsystemVersion). Visual C++ writes the
                 oldest Windows its own libraries support: 5.1 is Windows XP,
                 6.0 Vista.
    THE IMPORTS  Not every tool chain writes the truth there: MinGW's programs
                 say "Windows NT 4.0", whatever they call. But a program that
                 imports GetTickCount64 of KERNEL32.dll cannot run on Windows
                 XP, which has no such function; it was made for Windows Vista
                 or later. exspoof_newerfunctions.c knows the functions and
                 libraries that came after Windows XP. Only what the loader has
                 to find before the program starts counts: imports it can do
                 without ("delay-loaded") say nothing.
    ITS OWN LIBRARIES  in the program's folder are part of it: their imports
                 count like the program's, and so do those of the libraries
                 they import in turn. What is there does not come from Windows:
                 a program can bring a newer library with it, or a copy of its
                 own of one that Windows XP lacks.

  What a program asks for while it runs -- setup programs above all -- is not in
  its file; see exspoofgui_newer.c for that.

  The file is read in blocks with ReadFile, not mapped: a bad sector of a CD is
  an error then, and not the end of ExSpoof. Its contents are not trusted: every
  offset is checked by the one function that reads, and every loop has an end.
===========================================================================*/
#include "exspoof_needs.h"

__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR path, DWORD access, DWORD share, void *security,
                                                DWORD disposition, DWORD flags, HANDLE templateFile);
__declspec(dllimport) BOOL   WINAPI ReadFile(HANDLE file, void *buffer, DWORD bytes, DWORD *bytesRead, void *overlapped);
__declspec(dllimport) DWORD  WINAPI SetFilePointer(HANDLE file, LONG distance, LONG *distanceHigh, DWORD method);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD  WINAPI GetFileAttributesW(LPCWSTR path);
__declspec(dllimport) DWORD  WINAPI GetTickCount(void);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);

#define EXS_READ_ACCESS          0x80000000u     /* GENERIC_READ */
#define EXS_SHARE_ALL            0x00000007u     /* others may read, write and delete it meanwhile */
#define EXS_EXISTING_FILE        3u              /* OPEN_EXISTING */
#define EXS_NO_FILE              ((HANDLE)(LONG_PTR)-1)
#define EXS_NO_ATTRIBUTES        0xFFFFFFFFu
#define EXS_IS_FOLDER            0x00000010u     /* FILE_ATTRIBUTE_DIRECTORY */
#define EXS_ZEROED               0x00000008u     /* HEAP_ZERO_MEMORY */

/* A program is a few libraries of its own; one that has more than this is
   judged by the first of them, and one on a slow disk by what was read in time. */
#define EXS_OWN_LIBRARIES        96u
#define EXS_TIME_LIMIT_MS        4000u

/* The loops over a file's tables end here at the latest; real programs stay far
   below. */
#define EXS_MOST_LIBRARIES       2048u
#define EXS_MOST_FUNCTIONS       32768u
#define EXS_MOST_SECTIONS        96u             /* the loader's own limit */

#define EXS_PATH_CAPACITY        600u

/*---------------------------------------------------------------------------
  Reading a file.
---------------------------------------------------------------------------*/
#define EXS_BLOCK_BYTES          4096u
#define EXS_BLOCKS               16u
#define EXS_NO_BLOCK             0xFFFFFFFFu

typedef struct _EXS_SECTION {
    DWORD Address;                       /* where the loader puts it, from the image's start */
    DWORD Bytes;                         /* as many as the file has of it                    */
    DWORD FileOffset;
} EXS_SECTION;

typedef struct _EXS_IMAGE {
    HANDLE      File;
    DWORD       HeaderBytes;
    ULONG       SectionCount;
    EXS_SECTION Sections[EXS_MOST_SECTIONS];
    DWORD       BlockNumber[EXS_BLOCKS];         /* which block of the file is in Blocks[i] */
    DWORD       BlockBytes[EXS_BLOCKS];
    BYTE        Blocks[EXS_BLOCKS][EXS_BLOCK_BYTES];
} EXS_IMAGE;

/* `bytes` bytes at `offset`; FALSE when the file does not have them all. */
static BOOL ExsReadFileAt(EXS_IMAGE *image, DWORD offset, void *buffer, DWORD bytes)
{
    BYTE *target = (BYTE *)buffer;

    while (bytes != 0) {
        DWORD number = offset / EXS_BLOCK_BYTES, within = offset % EXS_BLOCK_BYTES, slot = number % EXS_BLOCKS;
        if (image->BlockNumber[slot] != number) {
            DWORD bytesRead = 0;
            LONG  high = 0;                      /* (the offset is a number without a sign) */
            image->BlockNumber[slot] = EXS_NO_BLOCK;
            SetFilePointer(image->File, (LONG)(number * EXS_BLOCK_BYTES), &high, 0 /* from the beginning */);
            if (!ReadFile(image->File, image->Blocks[slot], EXS_BLOCK_BYTES, &bytesRead, NULL)) return FALSE;
            image->BlockNumber[slot] = number;
            image->BlockBytes[slot]  = bytesRead;
        }
        if (within >= image->BlockBytes[slot] || offset + 1 == 0) return FALSE;
        *target++ = image->Blocks[slot][within];
        offset++;
        bytes--;
    }
    return TRUE;
}

/* The same for an address in the loaded image. */
static BOOL ExsReadImageAt(EXS_IMAGE *image, DWORD address, void *buffer, DWORD bytes)
{
    ULONG i;
    if (address < image->HeaderBytes && bytes <= image->HeaderBytes - address)
        return ExsReadFileAt(image, address, buffer, bytes);
    for (i = 0; i < image->SectionCount; i++) {
        const EXS_SECTION *section = &image->Sections[i];
        if (address >= section->Address && address - section->Address < section->Bytes &&
            bytes <= section->Bytes - (address - section->Address))
            return ExsReadFileAt(image, section->FileOffset + (address - section->Address), buffer, bytes);
    }
    return FALSE;
}

/* A text in the image; FALSE when it does not fit, or has no end. */
static BOOL ExsReadImageText(EXS_IMAGE *image, DWORD address, char text[EXS_NAME_CAPACITY])
{
    ULONG i;
    for (i = 0; i < EXS_NAME_CAPACITY; i++) {
        if (!ExsReadImageAt(image, address + i, &text[i], 1)) return FALSE;
        if (text[i] == 0) return i != 0;
    }
    return FALSE;
}

static DWORD ExsWord(const BYTE *bytes)  { return (DWORD)bytes[0] | (DWORD)bytes[1] << 8; }
static DWORD ExsDword(const BYTE *bytes) { return ExsWord(bytes) | ExsWord(bytes + 2) << 16; }

/* The parts of the headers that are used (winnt.h has the whole structures). */
#define EXS_DOS_HEADER_BYTES     64u
#define EXS_DOS_NEW_HEADER       0x3Cu           /* e_lfanew */
#define EXS_PE_MACHINE           4u              /* from "PE\0\0" on */
#define EXS_PE_SECTION_COUNT     6u
#define EXS_PE_OPTIONAL_BYTES    20u
#define EXS_PE_OPTIONAL          24u
#define EXS_OPTIONAL_HEADERS     60u             /* from the optional header's start on: SizeOfHeaders */
#define EXS_OPTIONAL_SUBSYSTEM   48u             /* MajorSubsystemVersion, MinorSubsystemVersion */
#define EXS_OPTIONAL_DIRECTORIES 92u             /* how many data directories there are */
#define EXS_OPTIONAL_IMPORTS     104u            /* the second of them */
#define EXS_OPTIONAL_BYTES       112u
#define EXS_SECTION_BYTES        40u
#define EXS_MACHINE_X86          0x014Cu
#define EXS_MAGIC_32_BIT         0x010Bu
#define EXS_IMPORT_BYTES         20u
#define EXS_BY_ORDINAL           0x80000000u

/* Open a file as an image. *imports: the address of its import table, 0 for
   none. A library's version numbers are not asked for (NULL). */
static EXS_PROGRAM_KIND ExsOpenImage(EXS_IMAGE *image, const WCHAR *path, DWORD *imports,
                                     ULONG *major, ULONG *minor)
{
    BYTE  dos[EXS_DOS_HEADER_BYTES], pe[EXS_PE_OPTIONAL + EXS_OPTIONAL_BYTES], section[EXS_SECTION_BYTES];
    DWORD header, sections, i;

    for (i = 0; i < EXS_BLOCKS; i++) image->BlockNumber[i] = EXS_NO_BLOCK;
    image->HeaderBytes  = 0;
    image->SectionCount = 0;
    image->File = CreateFileW(path, EXS_READ_ACCESS, EXS_SHARE_ALL, NULL, EXS_EXISTING_FILE, 0, NULL);
    if (image->File == EXS_NO_FILE) return ExsProgramUnreadable;

    if (!ExsReadFileAt(image, 0, dos, sizeof(dos)) || dos[0] != 'M' || dos[1] != 'Z') return ExsProgramUnreadable;
    header = ExsDword(dos + EXS_DOS_NEW_HEADER);
    if (header > 0x7FFFFFFFu || !ExsReadFileAt(image, header, pe, sizeof(pe)) ||
        pe[0] != 'P' || pe[1] != 'E' || pe[2] != 0 || pe[3] != 0)
        return ExsProgramForDos;                 /* a program all the same: DOS runs whatever begins with MZ */
    if (ExsWord(pe + EXS_PE_MACHINE) != EXS_MACHINE_X86 || ExsWord(pe + EXS_PE_OPTIONAL) != EXS_MAGIC_32_BIT)
        return ExsProgramForOtherProcessor;

    if (major != NULL) *major = ExsWord(pe + EXS_PE_OPTIONAL + EXS_OPTIONAL_SUBSYSTEM);
    if (minor != NULL) *minor = ExsWord(pe + EXS_PE_OPTIONAL + EXS_OPTIONAL_SUBSYSTEM + 2);
    *imports = ExsDword(pe + EXS_PE_OPTIONAL + EXS_OPTIONAL_DIRECTORIES) >= 2
               ? ExsDword(pe + EXS_PE_OPTIONAL + EXS_OPTIONAL_IMPORTS) : 0;

    image->HeaderBytes = ExsDword(pe + EXS_PE_OPTIONAL + EXS_OPTIONAL_HEADERS);
    sections = header + EXS_PE_OPTIONAL + ExsWord(pe + EXS_PE_OPTIONAL_BYTES);
    for (i = 0; i < ExsWord(pe + EXS_PE_SECTION_COUNT) && i < EXS_MOST_SECTIONS; i++) {
        if (!ExsReadFileAt(image, sections + i * EXS_SECTION_BYTES, section, sizeof(section))) break;
        image->Sections[i].Address    = ExsDword(section + 12);
        image->Sections[i].Bytes      = ExsDword(section + 16);
        image->Sections[i].FileOffset = ExsDword(section + 20) & ~0x1FFu;       /* as the loader rounds it */
        image->SectionCount = i + 1;
    }
    return ExsProgramForWindows;
}

static void ExsCloseImage(EXS_IMAGE *image)
{
    if (image->File != EXS_NO_FILE) CloseHandle(image->File);
}

/*---------------------------------------------------------------------------
  What came with which Windows.
---------------------------------------------------------------------------*/

/* Whether `name` is one of the `names`, which have a space after each. */
static BOOL ExsIsAmong(const char *names, const char *name)
{
    while (*names != 0) {
        ULONG i = 0;
        while (name[i] != 0 && names[i] == name[i]) i++;
        if (name[i] == 0 && names[i] == ' ') return TRUE;
        while (*names != ' ') names++;
        names++;
    }
    return FALSE;
}

static BOOL ExsBeginsWith(const char *text, const char *beginning)
{
    while (*beginning != 0 && *text == *beginning) { text++; beginning++; }
    return *beginning == 0;
}

static BOOL ExsIsSameName(const char *name, const char *other)
{
    while (*name != 0 && *name == *other) { name++; other++; }
    return *name == *other;
}

/* The libraries Windows always takes from its own folder, even when there is a
   copy beside the program (the registry's KnownDLLs, and what those are linked
   with). */
static BOOL ExsIsAlwaysWindowsOwn(const char *library)
{
    return ExsIsAmong("advapi32.dll comdlg32.dll gdi32.dll imagehlp.dll kernel32.dll lz32.dll msvcrt.dll ntdll.dll "
                      "ole32.dll oleaut32.dll rpcrt4.dll shell32.dll shlwapi.dll url.dll urlmon.dll user32.dll "
                      "version.dll wininet.dll wldap32.dll ", library);
}

/*
 * "API sets": Windows 7 began to divide its libraries into small ones named by
 * a purpose, a level and a version, "api-ms-win-core-file-l1-1-0.dll"; Windows
 * 8 has many more. Returns the version (major << 8 | minor) of the Windows
 * that has the library, or 0. The C runtime's ("api-ms-win-crt-") say nothing:
 * they can be installed on Windows XP.
 */
static ULONG ExsApiSetVersion(const char *library)
{
    static const char kPrefix[] = "api-ms-win-", kFirstVersion[] = "-l1-1-0.dll";
    char  group[EXS_NAME_CAPACITY];
    ULONG length = 0, i;

    if (ExsBeginsWith(library, "ext-ms-")) return 6u << 8 | 2u;
    if (!ExsBeginsWith(library, kPrefix) || ExsBeginsWith(library, "api-ms-win-crt-")) return 0;
    library += sizeof(kPrefix) - 1;
    while (library[length] != 0) length++;
    if (length > sizeof(kFirstVersion) - 1 && ExsBeginsWith(library + length - (sizeof(kFirstVersion) - 1), kFirstVersion)) {
        for (i = 0; i < length - (sizeof(kFirstVersion) - 1); i++) group[i] = library[i];
        group[i] = 0;
        if (ExsIsAmong("core-console core-datetime core-debug core-delayload core-errorhandling core-fibers core-file "
                       "core-handle core-heap core-interlocked core-io core-libraryloader core-localization "
                       "core-localregistry core-memory core-misc core-namedpipe core-processenvironment "
                       "core-processthreads core-profile core-rtlsupport core-string core-synch core-sysinfo "
                       "core-threadpool core-util core-xstate security-base security-lsalookup security-sddl "
                       "service-core service-management service-winsvc ", group))
            return 6u << 8 | 1u;
    }
    return 6u << 8 | 2u;
}

/*---------------------------------------------------------------------------
  The program and its own libraries.
---------------------------------------------------------------------------*/
typedef struct _EXS_ANALYSIS {
    EXS_PROGRAM_NEEDS *Needs;
    DWORD Began;                                 /* GetTickCount */
    WCHAR Folder[EXS_PATH_CAPACITY];             /* the program's, with the last backslash */
    ULONG FolderLength;
    ULONG OwnCount;                              /* libraries in it that the program loads */
    char  Own[EXS_OWN_LIBRARIES][EXS_NAME_CAPACITY];
    EXS_IMAGE Image;                             /* the file that is looked at */
} EXS_ANALYSIS;

static ULONG ExsVersionSoFar(const EXS_ANALYSIS *analysis)
{
    return analysis->Needs->Major << 8 | analysis->Needs->Minor;
}

static void ExsCopyName(char *target, const char *source)
{
    while ((*target++ = *source++) != 0) { }
}

/* The program needs `version`: `library` came with it, or its `function`. */
static void ExsRaise(EXS_ANALYSIS *analysis, ULONG version, const char *library, const char *function)
{
    if (version <= ExsVersionSoFar(analysis)) return;
    analysis->Needs->Major = version >> 8;
    analysis->Needs->Minor = version & 0xFFu;
    ExsCopyName(analysis->Needs->Library, library);
    ExsCopyName(analysis->Needs->Function, function);
}

/* Whether the program has a library of that name in its folder; then its path
   is in `path`. */
static BOOL ExsHasOwnLibrary(const EXS_ANALYSIS *analysis, const char *library, WCHAR path[EXS_PATH_CAPACITY])
{
    ULONG i;
    DWORD attributes;

    for (i = 0; i < analysis->FolderLength; i++) path[i] = analysis->Folder[i];
    for (; *library != 0; library++) {
        /* (A name of an import is no path: nothing outside the folder.) */
        if (i + 1 >= EXS_PATH_CAPACITY || *library == '\\' || *library == '/' || *library == ':') return FALSE;
        path[i++] = (WCHAR)(BYTE)*library;
    }
    path[i] = 0;
    attributes = GetFileAttributesW(path);
    return attributes != EXS_NO_ATTRIBUTES && (attributes & EXS_IS_FOLDER) == 0;
}

/* Remember one of the program's own libraries, to be looked at as well. */
static void ExsNoteOwnLibrary(EXS_ANALYSIS *analysis, const char *library)
{
    ULONG i;
    for (i = 0; i < analysis->OwnCount; i++) if (ExsIsSameName(analysis->Own[i], library)) return;
    if (analysis->OwnCount < EXS_OWN_LIBRARIES) ExsCopyName(analysis->Own[analysis->OwnCount++], library);
}

/* The functions imported from one of Windows' libraries: `names` is the address
   of the list of their names. */
static void ExsAskFunctions(EXS_ANALYSIS *analysis, const char *library, DWORD names)
{
    const EXS_NEWER_NAMES *newer, *first = NULL;
    char  function[EXS_NAME_CAPACITY];
    BYTE  entry[4];
    ULONG i;

    for (newer = kExsNewerFunctions; newer->Names != NULL && first == NULL; newer++)
        if (ExsIsSameName(newer->Library, library)) first = newer;
    if (first == NULL) return;                   /* nothing new in it since Windows XP */

    for (i = 0; i < EXS_MOST_FUNCTIONS; i++) {
        if (!ExsReadImageAt(&analysis->Image, names + 4 * i, entry, sizeof(entry)) || ExsDword(entry) == 0) return;
        if ((ExsDword(entry) & EXS_BY_ORDINAL) != 0) continue;
        if (!ExsReadImageText(&analysis->Image, ExsDword(entry) + 2, function)) continue;
        for (newer = first; newer->Names != NULL && ExsIsSameName(newer->Library, library); newer++) {
            ULONG version = (ULONG)newer->Major << 8 | newer->Minor;
            if (version > ExsVersionSoFar(analysis) && ExsIsAmong(newer->Names, function))
                ExsRaise(analysis, version, library, function);
        }
    }
}

/* All imports of the file that is open. */
static void ExsAskImports(EXS_ANALYSIS *analysis, DWORD imports)
{
    const EXS_NEWER_NAMES *newer;
    char  library[EXS_NAME_CAPACITY];
    WCHAR path[EXS_PATH_CAPACITY];
    BYTE  entry[EXS_IMPORT_BYTES];
    DWORD names;
    ULONG i, k;
    BOOL  hasExtension;

    for (i = 0; imports != 0 && i < EXS_MOST_LIBRARIES; i++) {
        if (!ExsReadImageAt(&analysis->Image, imports + i * EXS_IMPORT_BYTES, entry, sizeof(entry)) ||
            ExsDword(entry + 12) == 0)
            return;                              /* the empty entry at the end */
        if (GetTickCount() - analysis->Began > EXS_TIME_LIMIT_MS) return;
        if (!ExsReadImageText(&analysis->Image, ExsDword(entry + 12), library)) continue;

        /* In small letters, and with the extension the loader adds. */
        hasExtension = FALSE;
        for (k = 0; library[k] != 0; k++) {
            if (library[k] >= 'A' && library[k] <= 'Z') library[k] = (char)(library[k] - 'A' + 'a');
            if (library[k] == '.') hasExtension = TRUE;
        }
        if (!hasExtension) {
            if (k + 5 > EXS_NAME_CAPACITY) continue;
            ExsCopyName(&library[k], ".dll");
        }

        if (!ExsIsAlwaysWindowsOwn(library) && ExsHasOwnLibrary(analysis, library, path)) {
            ExsNoteOwnLibrary(analysis, library);
            continue;
        }
        for (newer = kExsNewerLibraries; newer->Names != NULL; newer++)
            if (ExsIsAmong(newer->Names, library))
                ExsRaise(analysis, (ULONG)newer->Major << 8 | newer->Minor, library, "");
        ExsRaise(analysis, ExsApiSetVersion(library), library, "");

        names = ExsDword(entry);                 /* old linkers leave it empty, and the names in the other list */
        ExsAskFunctions(analysis, library, names != 0 ? names : ExsDword(entry + 16));
    }
}

void ExsAnalyzeProgram(const WCHAR *path, EXS_PROGRAM_NEEDS *needs)
{
    EXS_ANALYSIS *analysis;
    WCHAR ownPath[EXS_PATH_CAPACITY];
    DWORD imports = 0;
    ULONG i;

    needs->Kind = ExsProgramUnreadable;
    needs->HeaderMajor = needs->HeaderMinor = needs->Major = needs->Minor = 0;
    needs->Library[0] = needs->Function[0] = 0;
    analysis = (EXS_ANALYSIS *)HeapAlloc(GetProcessHeap(), EXS_ZEROED, sizeof(*analysis));
    if (analysis == NULL) return;
    analysis->Needs = needs;
    analysis->Began = GetTickCount();
    for (i = 0; path[i] != 0 && i < EXS_PATH_CAPACITY; i++) {
        analysis->Folder[i] = path[i];
        if (path[i] == '\\' || path[i] == '/') analysis->FolderLength = i + 1;
    }

    needs->Kind = ExsOpenImage(&analysis->Image, path, &imports, &needs->HeaderMajor, &needs->HeaderMinor);
    if (needs->Kind == ExsProgramForWindows) {
        needs->Major = needs->HeaderMajor;
        needs->Minor = needs->HeaderMinor;
        ExsAskImports(analysis, imports);
    }
    ExsCloseImage(&analysis->Image);

    /* (The list grows while it is worked off.) */
    for (i = 0; i < analysis->OwnCount; i++) {
        if (!ExsHasOwnLibrary(analysis, analysis->Own[i], ownPath)) continue;
        if (ExsOpenImage(&analysis->Image, ownPath, &imports, NULL, NULL) == ExsProgramForWindows)
            ExsAskImports(analysis, imports);
        ExsCloseImage(&analysis->Image);
    }
    HeapFree(GetProcessHeap(), 0, analysis);
}
