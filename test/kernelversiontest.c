/*===========================================================================
  kernelversiontest.c -- KRNLVER.EXE: on-target test of ExCompat's kernel
                         image version presentation
                         (modules/excompat/exc_kernelimage.c).

  A process ExCompat or ExSpoof presents with a newer Windows reads the kernel
  image's version resource (the system directory's ntoskrnl.exe) as the
  presented Windows' kernel image: kernel32's LoadResource gives it with the
  presented version in VS_FIXEDFILEINFO when the resource is read from a view
  of the kernel image itself. update.exe-based installers, such as the XML
  Paper Specification pack in .NET Framework 3.0, choose their Windows 2000 or
  Windows XP payload by it -- update.exe 6.2.29.0 maps the file and reads the
  resource with FindResource / LoadResource; version.dll's GetFileVersionInfo
  does the same through LoadLibraryEx(LOAD_LIBRARY_AS_DATAFILE). Every other
  process, file and byte keeps its genuine value.

  KRNLVER          not presented: the program must see the running system's own
                   version, and every block read must be the file's own
                   version resource byte for byte. (Windows 2000 with
                   ExWrapper, and Windows XP SP3, where nothing is presented.)
  KRNLVER /given   run after "ExCompatCfg /set KRNLVER.EXE xpsp3", or launched
                   as "ExSpoof KRNLVER.EXE /given": the program must see
                   Windows XP SP3 (5.1.2600, service pack 3), and the kernel
                   image's version resource must carry Windows XP SP3's kernel
                   image version, 5.1.2600.5512, as file and product version of
                   its VS_FIXEDFILEINFO -- read as update.exe reads it (a data
                   view of the file, FindResource and LoadResource), as a
                   data-file module, and through GetFileVersionInfoW / A by
                   full path (wide and ANSI), in upper case, by short path and
                   by bare name -- with every other byte as in the file. A copy
                   of the kernel image in the temporary folder (read both ways)
                   and kernel32.dll keep their genuine bytes.

  The genuine resource is read without any of the functions under test: the
  file mapped as data and its resource directory walked by hand (RT_VERSION,
  the name 1, its first language).

  The registry's record of the service pack (modules/excompat/
  exc_registryversion.c): the value CSDVersion of
  HKLM\SYSTEM\CurrentControlSet\Control\Windows, which update.exe 6.3 checks
  the service pack by, read with RegQueryValueExA and RegQueryValueExW through
  the CurrentControlSet link, through the current control set's own
  ControlSetNNN name (from HKLM\SYSTEM\Select, "Current"), and found by
  RegEnumValueW. Plain run: the record the running kernel started from --
  the service pack GetVersionExW reports to a process nobody presents. Given
  run: Windows XP SP3's record, 0x300, every way; the key's other values keep
  their own data.

  One "KRNLVER: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "KRNLVER: RESULT pass=<n> fail=<m>" at the end; the exit code is
  the number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateFileMappingW(HANDLE, PVOID, DWORD, DWORD, DWORD, LPCWSTR);
__declspec(dllimport) PVOID   WINAPI MapViewOfFile(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
__declspec(dllimport) BOOL    WINAPI UnmapViewOfFile(LPCVOID);
__declspec(dllimport) DWORD   WINAPI GetFileSize(HANDLE, PDWORD);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) DWORD   WINAPI GetShortPathNameW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI CreateDirectoryW(LPCWSTR, PVOID);
__declspec(dllimport) BOOL    WINAPI RemoveDirectoryW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryExW(LPCWSTR, HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE);
__declspec(dllimport) HANDLE  WINAPI FindResourceW(HMODULE, LPCWSTR, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI LoadResource(HMODULE, HANDLE);
__declspec(dllimport) DWORD   WINAPI SizeofResource(HMODULE, HANDLE);
__declspec(dllimport) BOOL    WINAPI GetVersionExW(PVOID);
__declspec(dllimport) INT     WINAPI WideCharToMultiByte(UINT, DWORD, LPCWSTR, INT, LPSTR, INT, LPCSTR, PBOOL);

__declspec(dllimport) DWORD   WINAPI GetFileVersionInfoSizeW(LPCWSTR, PDWORD);
__declspec(dllimport) BOOL    WINAPI GetFileVersionInfoW(LPCWSTR, DWORD, DWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI GetFileVersionInfoA(LPCSTR, DWORD, DWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI VerQueryValueW(LPCVOID, LPCWSTR, PVOID *, PUINT);
__declspec(dllimport) BOOL    WINAPI VerQueryValueA(LPCVOID, LPCSTR, PVOID *, PUINT);

/* advapi32: the registry's record of the service pack. */
__declspec(dllimport) LONG    WINAPI RegOpenKeyExA(HANDLE, LPCSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExA(HANDLE, LPCSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegEnumValueW(HANDLE, DWORD, LPWSTR, PDWORD, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);

/* user32: linked so that AppInit_DLLs loads ExCompat into this program (the
   /given run through ExCompatCfg depends on it). */
__declspec(dllimport) int     WINAPI GetSystemMetrics(int);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_READ_               0x80000000UL
#define GENERIC_WRITE_              0x40000000UL
#define FILE_SHARE_ALL_             0x00000007UL
#define OPEN_EXISTING_              3UL
#define PAGE_READONLY_              0x00000002UL
#define FILE_MAP_READ_              0x00000004UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define LOAD_LIBRARY_AS_DATAFILE_   0x00000002UL
#define RT_VERSION_                 ((LPCWSTR)(ULONG_PTR)16)
#define VS_VERSION_INFO_            ((LPCWSTR)(ULONG_PTR)1)
#define SM_CLEANBOOT_               67
#define HKEY_LOCAL_MACHINE_         ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_READ_                   0x00020019UL
#define REG_DWORD_                  4UL
#define ERROR_SUCCESS_              0L
#define ERROR_NO_MORE_ITEMS_        259L

/* KUSER_SHARED_DATA: the running system's version, which no process changes. */
#define SHARED_NT_MAJOR_VERSION     (*(const volatile ULONG *)0x7FFE026Cu)
#define SHARED_NT_MINOR_VERSION     (*(const volatile ULONG *)0x7FFE0270u)

/* The presentation the /given run expects: Windows XP SP3, whose kernel image
   is 5.1.2600.5512 (xpsp.080413-2111). */
#define GIVEN_MAJOR                 5
#define GIVEN_MINOR                 1
#define GIVEN_BUILD                 2600
#define GIVEN_SERVICE_PACK          3
#define GIVEN_KERNEL_REVISION       5512

/* Where a 32-bit version block keeps its VS_FIXEDFILEINFO, and the four version
   numbers in it (exc_kernelimage.c has the layout). */
#define FIXED_INFO_OFFSET           40
#define FIXED_FILE_VERSION_MS       (FIXED_INFO_OFFSET + 8)
#define FIXED_FILE_VERSION_LS       (FIXED_INFO_OFFSET + 12)
#define FIXED_PRODUCT_VERSION_MS    (FIXED_INFO_OFFSET + 16)
#define FIXED_PRODUCT_VERSION_LS    (FIXED_INFO_OFFSET + 20)

#define BLOCK_CAPACITY              16384

typedef struct {
    DWORD dwOSVersionInfoSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformId;
    WCHAR szCSDVersion[128];
    WORD  wServicePackMajor;
    WORD  wServicePackMinor;
    WORD  wSuiteMask;
    BYTE  wProductType;
    BYTE  wReserved;
} TEST_OSVERSIONINFOEXW;

typedef struct {
    DWORD dwSignature;
    DWORD dwStrucVersion;
    DWORD dwFileVersionMS;
    DWORD dwFileVersionLS;
    DWORD dwProductVersionMS;
    DWORD dwProductVersionLS;
    DWORD dwFileFlagsMask;
    DWORD dwFileFlags;
    DWORD dwFileOS;
    DWORD dwFileType;
    DWORD dwFileSubtype;
    DWORD dwFileDateMS;
    DWORD dwFileDateLS;
} TEST_VS_FIXEDFILEINFO;

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other on-target tests).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = L"COM1";
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE_) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE_) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitUnsigned(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

/* Hexadecimal, at least three digits ("300", "400", "ffffffff"). */
static void EmitHex(DWORD value)
{
    static const char kDigits[] = "0123456789abcdef";
    char text[9];
    int position = 8;
    text[position] = 0;
    do { text[--position] = kDigits[value & 0xF]; value >>= 4; } while (value != 0 || position > 5);
    Emit(text + position);
}

/* A four-part version, "a.b.c.d". */
static void EmitVersion(DWORD high, DWORD low)
{
    EmitUnsigned(high >> 16); Emit(".");
    EmitUnsigned(high & 0xFFFF); Emit(".");
    EmitUnsigned(low >> 16); Emit(".");
    EmitUnsigned(low & 0xFFFF);
}

static void Report(BOOL passed, const char *check)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "KRNLVER: PASS " : "KRNLVER: FAIL ");
    Emit(check);
}

/*---------------------------------------------------------------------------
  Helpers.
---------------------------------------------------------------------------*/
static void CopyWide(WCHAR *target, LPCWSTR source)
{
    while ((*target++ = *source++) != 0) { }
}

static void AppendWide(WCHAR *target, LPCWSTR source)
{
    while (*target != 0) target++;
    CopyWide(target, source);
}

/* Two names compared as the registry compares them (letters a-z folded). */
static BOOL SameWideNoCase(LPCWSTR a, LPCWSTR b)
{
    for (;; a++, b++) {
        WCHAR x = *a, y = *b;
        if (x >= 'a' && x <= 'z') x = (WCHAR)(x - ('a' - 'A'));
        if (y >= 'a' && y <= 'z') y = (WCHAR)(y - ('a' - 'A'));
        if (x != y) return FALSE;
        if (x == 0) return TRUE;
    }
}

/* TRUE when the command line holds /given (any case). */
static BOOL CommandLineHasGiven(void)
{
    static const char kSwitch[] = "/given";
    LPCWSTR scan = GetCommandLineW();
    ULONG i;
    for (; *scan != 0; scan++) {
        for (i = 0; kSwitch[i] != 0; i++) {
            WCHAR c = scan[i];
            if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + ('a' - 'A'));
            if (c != (WCHAR)kSwitch[i]) break;
        }
        if (kSwitch[i] == 0) return TRUE;
    }
    return FALSE;
}

static DWORD ReadDword(const BYTE *at) { return *(const DWORD *)at; }
static WORD  ReadWord(const BYTE *at)  { return *(const WORD *)at; }

/*
 * The data entry (RVA and size) of a file's version resource, found by walking
 * the resource directory at root by hand: RT_VERSION (16), the name 1, its
 * first language. Each directory holds its named entries first, then its ID
 * entries; an entry's offset has its top bit set when it leads to another
 * directory. Returns FALSE when the file has no such resource.
 */
static BOOL FindVersionDataEntry(const BYTE *root, DWORD *dataRva, DWORD *dataSize)
{
    static const DWORD kWanted[2] = { 16, 1 };   /* RT_VERSION, then VS_VERSION_INFO */
    const BYTE *directory = root;
    DWORD level;

    for (level = 0; level < 3; level++) {
        WORD named = ReadWord(directory + 12), ids = ReadWord(directory + 14);
        const BYTE *entry = directory + 16;
        DWORD e, next = 0xFFFFFFFFUL;
        for (e = 0; e < (DWORD)(named + ids); e++, entry += 8) {
            DWORD name = ReadDword(entry), offset = ReadDword(entry + 4);
            if (level == 2 || (!(name & 0x80000000UL) && name == kWanted[level])) {
                next = offset;
                break;
            }
        }
        if (next == 0xFFFFFFFFUL) return FALSE;
        if (level < 2) {
            if (!(next & 0x80000000UL)) return FALSE;
            directory = root + (next & 0x7FFFFFFFUL);
        } else {
            if (next & 0x80000000UL) return FALSE;
            *dataRva  = ReadDword(root + next);
            *dataSize = ReadDword(root + next + 4);
        }
    }
    return TRUE;
}

/*
 * The file's own version resource, without the functions under test: the file
 * mapped as data, its PE headers read and its resource directory walked by
 * hand, the data copied to resource (capacity bytes). Returns the size, or 0.
 */
static DWORD ReadGenuineVersionResource(LPCWSTR path, BYTE *resource, DWORD capacity)
{
    HANDLE file, mapping;
    const BYTE *view;
    DWORD fileSize, size = 0;

    file = CreateFileW(path, GENERIC_READ_, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL);
    if (file == INVALID_HANDLE_VALUE_) return 0;
    fileSize = GetFileSize(file, NULL);
    mapping = CreateFileMappingW(file, NULL, PAGE_READONLY_, 0, 0, NULL);
    view = (mapping != NULL) ? (const BYTE *)MapViewOfFile(mapping, FILE_MAP_READ_, 0, 0, 0) : NULL;
    if (view != NULL && fileSize > 0x400) {
        DWORD peHeader = ReadDword(view + 0x3C);
        if (peHeader + 0xF8 < fileSize && ReadDword(view + peHeader) == 0x00004550UL) {   /* "PE\0\0" */
            WORD  sectionCount = ReadWord(view + peHeader + 6);
            WORD  optionalSize = ReadWord(view + peHeader + 20);
            DWORD resourceRva  = ReadDword(view + peHeader + 24 + 96 + 2 * 8);   /* data directory 2 */
            const BYTE *sections = view + peHeader + 24 + optionalSize;
            DWORD i;
            for (i = 0; i < sectionCount && resourceRva != 0; i++) {
                DWORD virtualAddress = ReadDword(sections + 40 * i + 12);
                DWORD rawSize        = ReadDword(sections + 40 * i + 16);
                DWORD rawOffset      = ReadDword(sections + 40 * i + 20);
                if (resourceRva >= virtualAddress && resourceRva < virtualAddress + rawSize &&
                    rawOffset + rawSize <= fileSize) {
                    /* In this section a file offset is the RVA minus delta. */
                    DWORD delta = virtualAddress - rawOffset, dataRva = 0, dataSize = 0;
                    if (FindVersionDataEntry(view + (resourceRva - delta), &dataRva, &dataSize) &&
                        dataSize > 0 && dataSize <= capacity &&
                        dataRva - delta + dataSize <= fileSize) {
                        DWORD k;
                        for (k = 0; k < dataSize; k++) resource[k] = view[dataRva - delta + k];
                        size = dataSize;
                    }
                    break;
                }
            }
        }
    }
    if (view != NULL) UnmapViewOfFile(view);
    if (mapping != NULL) CloseHandle(mapping);
    CloseHandle(file);
    return size;
}

static BYTE g_genuine[BLOCK_CAPACITY];     /* the file's own resource            */
static BYTE g_expected[BLOCK_CAPACITY];    /* what this run must read            */
static BYTE g_block[BLOCK_CAPACITY];       /* what was read                      */

/* The version a block's VS_FIXEDFILEINFO names (file version). */
static BOOL FixedVersionOf(const BYTE *block, DWORD *high, DWORD *low)
{
    const TEST_VS_FIXEDFILEINFO *fixed = (const TEST_VS_FIXEDFILEINFO *)(block + FIXED_INFO_OFFSET);
    if (fixed->dwSignature != 0xFEEF04BDUL) return FALSE;
    *high = fixed->dwFileVersionMS;
    *low  = fixed->dwFileVersionLS;
    return TRUE;
}

/* g_expected: the genuine resource, with expectHigh.expectLow as file and
   product version. */
static void BuildExpected(DWORD size, DWORD expectHigh, DWORD expectLow)
{
    DWORD i;
    for (i = 0; i < size; i++) g_expected[i] = g_genuine[i];
    *(DWORD *)(g_expected + FIXED_FILE_VERSION_MS)    = expectHigh;
    *(DWORD *)(g_expected + FIXED_FILE_VERSION_LS)    = expectLow;
    *(DWORD *)(g_expected + FIXED_PRODUCT_VERSION_MS) = expectHigh;
    *(DWORD *)(g_expected + FIXED_PRODUCT_VERSION_LS) = expectLow;
}

/* Report bytes [first, count) of block against g_expected, with the version
   the block names. */
static void ReportBytes(const char *check, const BYTE *block, DWORD first, DWORD count)
{
    DWORD i, differs = 0xFFFFFFFFUL, high = 0, low = 0;
    for (i = first; i < count; i++) {
        if (block[i] != g_expected[i]) { differs = i; break; }
    }
    Report(differs == 0xFFFFFFFFUL, check);
    if (count >= FIXED_INFO_OFFSET + sizeof(TEST_VS_FIXEDFILEINFO) && FixedVersionOf(block, &high, &low)) {
        Emit(" file="); EmitVersion(high, low);
    }
    if (differs != 0xFFFFFFFFUL) { Emit(" byte-differs-at="); EmitUnsigned(differs); }
    Emit("\n");
}

/*
 * Read path's version block through version.dll (wide, or ANSI when ansi is
 * TRUE): VerQueryValue "\" must find the fixed information, and the block's
 * first size bytes must be g_expected.
 */
static void CheckBlock(const char *check, LPCWSTR path, BOOL ansi, DWORD size)
{
    TEST_VS_FIXEDFILEINFO *fixed = NULL;
    UINT  fixedBytes = 0;
    DWORD handle = 0, total, i;
    BOOL  read, queried;

    total = GetFileVersionInfoSizeW(path, &handle);
    if (total == 0 || total > BLOCK_CAPACITY || total < size) {
        Report(FALSE, check); Emit(" size="); EmitUnsigned(total); Emit("\n");
        return;
    }
    for (i = 0; i < total; i++) g_block[i] = 0;
    if (ansi) {
        static char narrow[MAX_PATH * 2];
        if (WideCharToMultiByte(CP_ACP, 0, path, -1, narrow, sizeof(narrow), NULL, NULL) == 0) {
            Report(FALSE, check); Emit(" path-conversion\n");
            return;
        }
        read    = GetFileVersionInfoA(narrow, 0, total, g_block);
        queried = read && VerQueryValueA(g_block, "\\", (PVOID *)&fixed, &fixedBytes);
    } else {
        read    = GetFileVersionInfoW(path, 0, total, g_block);
        queried = read && VerQueryValueW(g_block, L"\\", (PVOID *)&fixed, &fixedBytes);
    }
    if (!queried || fixed == NULL || fixedBytes < sizeof(TEST_VS_FIXEDFILEINFO)) {
        Report(FALSE, check); Emit(" read="); EmitUnsigned((DWORD)read); Emit("\n");
        return;
    }
    ReportBytes(check, g_block, 0, size);
}

/* The version resource of module (a data view or data-file module), taken with
   kernel32's FindResourceW / LoadResource / SizeofResource -- update.exe's way
   and version.dll's -- must be g_expected. */
static void CheckLoadedResource(const char *check, HMODULE module, DWORD size)
{
    HANDLE found = FindResourceW(module, VS_VERSION_INFO_, RT_VERSION_);
    HANDLE loaded = (found != NULL) ? LoadResource(module, found) : NULL;
    DWORD  loadedSize = (found != NULL) ? SizeofResource(module, found) : 0;
    if (loaded == NULL || loadedSize != size) {
        Report(FALSE, check); Emit(" size="); EmitUnsigned(loadedSize); Emit("\n");
        return;
    }
    ReportBytes(check, (const BYTE *)loaded, 0, size);
}

/* update.exe 6.2.29.0's reading of a file's version: the file mapped as data,
   the view's base with the low bit set as the module, FindResource and
   LoadResource. */
static void CheckMappedView(const char *check, LPCWSTR path, DWORD size)
{
    HANDLE file = CreateFileW(path, GENERIC_READ_, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL);
    HANDLE mapping = NULL;
    PVOID  view = NULL;
    if (file != INVALID_HANDLE_VALUE_) mapping = CreateFileMappingW(file, NULL, PAGE_READONLY_, 0, 0, NULL);
    if (mapping != NULL) view = MapViewOfFile(mapping, FILE_MAP_READ_, 0, 0, 0);
    if (view != NULL) {
        CheckLoadedResource(check, (HMODULE)((ULONG_PTR)view | 1), size);
        UnmapViewOfFile(view);
    } else {
        Report(FALSE, check); Emit(" not-mapped\n");
    }
    if (mapping != NULL) CloseHandle(mapping);
    if (file != INVALID_HANDLE_VALUE_) CloseHandle(file);
}

/*---------------------------------------------------------------------------
  The test.
---------------------------------------------------------------------------*/

/* The paths the test works with (static: together they would pass the one
   stack page the freestanding build may use without a stack probe). */
/*---------------------------------------------------------------------------
  The registry's record of the service pack:
  HKLM\SYSTEM\<control set>\Control\Windows, value CSDVersion (REG_DWORD).
---------------------------------------------------------------------------*/

/* One REG_DWORD read by name, ANSI or wide; FALSE when it is not a REG_DWORD
   of four bytes. */
static BOOL ReadDwordValue(HANDLE key, const char *ansiName, LPCWSTR wideName, DWORD *value)
{
    DWORD type = 0, size = sizeof(*value);
    LONG  result = ansiName != NULL
                       ? RegQueryValueExA(key, ansiName, NULL, &type, (BYTE *)value, &size)
                       : RegQueryValueExW(key, wideName, NULL, &type, (BYTE *)value, &size);
    return result == ERROR_SUCCESS_ && type == REG_DWORD_ && size == sizeof(*value);
}

static void ReportRecord(const char *check, BOOL read, DWORD value, DWORD expected)
{
    Report(read && value == expected, check);
    Emit(" csd=0x"); EmitHex(read ? value : 0xFFFFFFFFUL);
    Emit(" expected=0x"); EmitHex(expected); Emit("\n");
}

/* Every REG_DWORD of the key, found by RegEnumValueW: the record (CSDVersion)
   must read as expectedRecord; any other value must read as RegQueryValueExW
   reads it. */
static void CheckEnumeratedValues(HANDLE key, DWORD expectedRecord)
{
    WCHAR name[64];
    DWORD index, nameLength, type, size, data, queried;
    BOOL  recordFound = FALSE, othersSame = TRUE;
    LONG  result;

    for (index = 0; index < 256; index++) {
        nameLength = sizeof(name) / sizeof(name[0]);
        size = sizeof(data);
        type = 0;
        result = RegEnumValueW(key, index, name, &nameLength, NULL, &type, (BYTE *)&data, &size);
        if (result == ERROR_NO_MORE_ITEMS_) break;
        if (result != ERROR_SUCCESS_ || type != REG_DWORD_ || size != sizeof(data)) continue;
        if (SameWideNoCase(name, L"CSDVersion")) {
            recordFound = TRUE;
            ReportRecord("csd-record-enumerated", TRUE, data, expectedRecord);
        } else if (!ReadDwordValue(key, NULL, name, &queried) || queried != data) {
            othersSame = FALSE;
        }
    }
    if (!recordFound) ReportRecord("csd-record-enumerated", FALSE, 0, expectedRecord);
    Report(othersSame, "windows-key-other-values-own"); Emit("\n");
}

static void CheckServicePackRecord(BOOL presented, DWORD expectedRecord)
{
    static const char kWindowsKeyAnsi[] = "SYSTEM\\CurrentControlSet\\Control\\Windows";
    HANDLE key = NULL, select = NULL;
    DWORD  value = 0, currentSet = 0;
    WCHAR  setPath[64];
    BOOL   read;

    Emit("KRNLVER: INFO csd-record-expected 0x"); EmitHex(expectedRecord);
    Emit(presented ? " (presented)\n" : " (the running system's)\n");

    /* Through the CurrentControlSet link, as update.exe 6.3 reads it. */
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE_, kWindowsKeyAnsi, 0, KEY_READ_, &key) != ERROR_SUCCESS_) {
        Report(FALSE, "csd-record-key"); Emit(" not-opened\n");
        return;
    }
    /* (Each value is read before it is reported: the arguments of one call
       are not evaluated in a defined order.) */
    read = ReadDwordValue(key, "CSDVersion", NULL, &value);
    ReportRecord("csd-record-ansi", read, value, expectedRecord);
    read = ReadDwordValue(key, NULL, L"CSDVersion", &value);
    ReportRecord("csd-record-wide", read, value, expectedRecord);
    read = ReadDwordValue(key, "csdversion", NULL, &value);
    ReportRecord("csd-record-other-case", read, value, expectedRecord);
    CheckEnumeratedValues(key, expectedRecord);
    RegCloseKey(key);

    /* Through the current control set's own name. */
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"SYSTEM\\Select", 0, KEY_READ_, &select) == ERROR_SUCCESS_ &&
        ReadDwordValue(select, NULL, L"Current", &currentSet) && currentSet >= 1 && currentSet <= 999) {
        CopyWide(setPath, L"SYSTEM\\ControlSet000\\Control\\Windows");
        setPath[17] = (WCHAR)('0' + currentSet / 100);
        setPath[18] = (WCHAR)('0' + (currentSet / 10) % 10);
        setPath[19] = (WCHAR)('0' + currentSet % 10);
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, setPath, 0, KEY_READ_, &key) == ERROR_SUCCESS_) {
            read = ReadDwordValue(key, NULL, L"CSDVersion", &value);
            ReportRecord("csd-record-controlset-name", read, value, expectedRecord);
            RegCloseKey(key);
        } else {
            Report(FALSE, "csd-record-controlset-name"); Emit(" not-opened\n");
        }
    } else {
        Report(FALSE, "csd-record-controlset-name"); Emit(" no-current-set\n");
    }
    if (select != NULL) RegCloseKey(select);
}

static WCHAR g_systemDirectory[MAX_PATH], g_kernelPath[MAX_PATH], g_upperPath[MAX_PATH];
static WCHAR g_shortPath[MAX_PATH], g_kernel32Path[MAX_PATH];
static WCHAR g_tempDirectory[MAX_PATH], g_copyDirectory[MAX_PATH], g_copyPath[MAX_PATH];

static int TestMain(void)
{
    TEST_OSVERSIONINFOEXW version;
    WCHAR *systemDirectory = g_systemDirectory, *kernelPath = g_kernelPath, *upperPath = g_upperPath;
    WCHAR *shortPath = g_shortPath, *kernel32Path = g_kernel32Path;
    WCHAR *tempDirectory = g_tempDirectory, *copyDirectory = g_copyDirectory, *copyPath = g_copyPath;
    BOOL  given = CommandLineHasGiven();
    BOOL  presented;
    DWORD kernelSize, kernel32Size, genuineHigh, genuineLow, expectHigh, expectLow, i;
    HMODULE dataModule;

    Emit("KRNLVER: INFO mode ");
    Emit(given ? "given" : "plain");
    Emit(GetSystemMetrics(SM_CLEANBOOT_) == 0 ? " normal-boot\n" : " safe-mode-boot\n");

    /* 1. Is this program presented, and as what? */
    for (i = 0; i < sizeof(version); i++) ((BYTE *)&version)[i] = 0;
    version.dwOSVersionInfoSize = sizeof(version);
    if (!GetVersionExW(&version)) {
        Report(FALSE, "version-read"); Emit("\n");
        return g_failed;
    }
    presented = version.dwMajorVersion > SHARED_NT_MAJOR_VERSION ||
                (version.dwMajorVersion == SHARED_NT_MAJOR_VERSION &&
                 version.dwMinorVersion > SHARED_NT_MINOR_VERSION);
    if (given) {
        Report(presented && version.dwMajorVersion == GIVEN_MAJOR &&
               version.dwMinorVersion == GIVEN_MINOR && version.dwBuildNumber == GIVEN_BUILD &&
               version.wServicePackMajor == GIVEN_SERVICE_PACK, "given-windows-xp-sp3");
    } else {
        Report(!presented, "not-presented");
    }
    Emit(" sees="); EmitUnsigned(version.dwMajorVersion); Emit(".");
    EmitUnsigned(version.dwMinorVersion); Emit("."); EmitUnsigned(version.dwBuildNumber);
    Emit(" sp="); EmitUnsigned(version.wServicePackMajor);
    Emit(" running="); EmitUnsigned(SHARED_NT_MAJOR_VERSION); Emit(".");
    EmitUnsigned(SHARED_NT_MINOR_VERSION); Emit("\n");

    /* 2. The kernel image and its genuine version resource. */
    i = GetSystemDirectoryW(systemDirectory, MAX_PATH);
    if (i == 0 || i >= MAX_PATH - 16) {
        Report(FALSE, "system-directory"); Emit("\n");
        return g_failed;
    }
    CopyWide(kernelPath, systemDirectory);
    AppendWide(kernelPath, L"\\ntoskrnl.exe");
    kernelSize = ReadGenuineVersionResource(kernelPath, g_genuine, BLOCK_CAPACITY);
    if (kernelSize < FIXED_INFO_OFFSET + sizeof(TEST_VS_FIXEDFILEINFO) ||
        !FixedVersionOf(g_genuine, &genuineHigh, &genuineLow)) {
        Report(FALSE, "kernel-genuine-resource"); Emit(" size="); EmitUnsigned(kernelSize); Emit("\n");
        return g_failed;
    }
    Emit("KRNLVER: INFO kernel-image-on-disk "); EmitVersion(genuineHigh, genuineLow); Emit("\n");

    /* What the kernel image's resource must say in this run. */
    if (given && presented) {
        expectHigh = ((DWORD)GIVEN_MAJOR << 16) | GIVEN_MINOR;
        expectLow  = ((DWORD)GIVEN_BUILD << 16) | GIVEN_KERNEL_REVISION;
    } else {
        expectHigh = genuineHigh;
        expectLow  = genuineLow;
    }
    BuildExpected(kernelSize, expectHigh, expectLow);
    Emit("KRNLVER: INFO kernel-image-expected "); EmitVersion(expectHigh, expectLow); Emit("\n");

    /* 3. The kernel image's resource, as update.exe reads it and as a
          data-file module. */
    CheckMappedView("kernel-mapped-view", kernelPath, kernelSize);
    dataModule = LoadLibraryExW(kernelPath, NULL, LOAD_LIBRARY_AS_DATAFILE_);
    if (dataModule != NULL) {
        CheckLoadedResource("kernel-datafile-module", dataModule, kernelSize);
        FreeLibrary(dataModule);
    } else {
        Report(FALSE, "kernel-datafile-module"); Emit(" not-loaded\n");
    }

    /* 4. The kernel image through version.dll, named every way a caller may
          name it. */
    CheckBlock("kernel-full-path-wide", kernelPath, FALSE, kernelSize);
    CheckBlock("kernel-full-path-ansi", kernelPath, TRUE, kernelSize);
    CopyWide(upperPath, kernelPath);
    for (i = 0; upperPath[i] != 0; i++) {
        if (upperPath[i] >= 'a' && upperPath[i] <= 'z') upperPath[i] = (WCHAR)(upperPath[i] - ('a' - 'A'));
    }
    CheckBlock("kernel-upper-case", upperPath, FALSE, kernelSize);
    i = GetShortPathNameW(kernelPath, shortPath, MAX_PATH);
    if (i != 0 && i < MAX_PATH) {
        CheckBlock("kernel-short-path", shortPath, FALSE, kernelSize);
    } else {
        Report(FALSE, "kernel-short-path"); Emit(" no-short-name\n");
    }
    CheckBlock("kernel-bare-name", L"ntoskrnl.exe", FALSE, kernelSize);

    /* 5. A copy of the kernel image is another file: genuine, presented or not. */
    copyDirectory[0] = 0;
    i = GetTempPathW(MAX_PATH, tempDirectory);
    if (i != 0 && i < MAX_PATH - 32) {
        CopyWide(copyDirectory, tempDirectory);
        AppendWide(copyDirectory, L"ExKrnlVer");
        CreateDirectoryW(copyDirectory, NULL);
        CopyWide(copyPath, copyDirectory);
        AppendWide(copyPath, L"\\ntoskrnl.exe");
        if (CopyFileW(kernelPath, copyPath, FALSE)) {
            DWORD handle = 0;
            BuildExpected(kernelSize, genuineHigh, genuineLow);
            CheckMappedView("kernel-copy-mapped-view-genuine", copyPath, kernelSize);
            CheckBlock("kernel-copy-genuine", copyPath, FALSE, kernelSize);
            Report(GetFileVersionInfoSizeW(copyPath, &handle) == GetFileVersionInfoSizeW(kernelPath, &handle),
                   "kernel-size-unchanged");
            Emit("\n");
            DeleteFileW(copyPath);
        } else {
            Report(FALSE, "kernel-copy"); Emit(" copy-failed\n");
        }
        RemoveDirectoryW(copyDirectory);
    } else {
        Report(FALSE, "kernel-copy"); Emit(" no-temporary-folder\n");
    }

    /* 6. Another system file keeps its own version. */
    CopyWide(kernel32Path, systemDirectory);
    AppendWide(kernel32Path, L"\\kernel32.dll");
    kernel32Size = ReadGenuineVersionResource(kernel32Path, g_genuine, BLOCK_CAPACITY);
    if (kernel32Size >= FIXED_INFO_OFFSET + sizeof(TEST_VS_FIXEDFILEINFO) &&
        FixedVersionOf(g_genuine, &genuineHigh, &genuineLow)) {
        BuildExpected(kernel32Size, genuineHigh, genuineLow);
        CheckBlock("kernel32-genuine", kernel32Path, FALSE, kernel32Size);
    } else {
        Report(FALSE, "kernel32-genuine-resource"); Emit("\n");
    }

    /* 7. The registry's record of the service pack. */
    CheckServicePackRecord(given && presented,
                           given && presented ? ((DWORD)GIVEN_SERVICE_PACK << 8)
                                              : (((DWORD)version.wServicePackMajor << 8) |
                                                 version.wServicePackMinor));

    Emit("KRNLVER: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    return g_failed;
}

void start(void)
{
    ExitProcess((UINT)TestMain());
}
