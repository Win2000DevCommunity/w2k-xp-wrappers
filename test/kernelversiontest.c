/*===========================================================================
  kernelversiontest.c -- KRNLVER.EXE: on-target test of the versions ExCompat
                         gives Windows' own files in a presented process
                         (modules/excompat/exc_systemfiles.c).

  A process ExCompat or ExSpoof presents with a newer Windows reads the version
  resources of the system directory's ntoskrnl.exe and kernel32.dll as the
  presented Windows' files have them: kernel32's LoadResource gives each with
  the presented version in VS_FIXEDFILEINFO when the resource is read from a
  view of the file itself. update.exe-based installers, such as the XML Paper
  Specification pack in .NET Framework 3.0, choose their Windows 2000 or Windows
  XP payload by the first -- update.exe 6.2.29.0 maps the file and reads the
  resource with FindResource / LoadResource; IExpress packages, such as Windows
  Media Player 10's, can ask for the second -- version.dll's GetFileVersionInfo
  does the same through LoadLibraryEx(LOAD_LIBRARY_AS_DATAFILE). Every other
  process, file and byte keeps its genuine value.

  KRNLVER          not presented: the program must see the running system's own
                   version, and every block read must be the file's own
                   version resource byte for byte. (Windows 2000 with
                   ExWrapper, and Windows XP SP3, where nothing is presented.)
  KRNLVER /given   run after "ExCompatCfg /set KRNLVER.EXE xpsp3", or launched
                   as "ExSpoof KRNLVER.EXE /given": the program must see
                   Windows XP SP3 (5.1.2600, service pack 3), and the version
                   resources of both files must carry Windows XP SP3's version
                   of them, 5.1.2600.5512, as file and product version of
                   their VS_FIXEDFILEINFO -- read as update.exe reads them (a
                   data view of the file, FindResource and LoadResource), as a
                   data-file module, and through GetFileVersionInfoW / A by
                   full path (wide and ANSI), in upper case, by short path and
                   by bare name -- with every other byte as in the file. A copy
                   of each file in the temporary folder (read both ways) and
                   another system file, user32.dll, keep their genuine bytes.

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

  The registry's description of Windows (same file): CurrentVersion,
  CurrentBuildNumber, CSDVersion and ProductName of HKLM\SOFTWARE\Microsoft\
  Windows NT\CurrentVersion, which Windows Media Player 10's setup chooses its
  packages by. Plain run: what GetVersionExW says. Given run: Windows XP SP3's.
  Their answers are then made in the program and not by the kernel, so each is
  compared with the kernel's own answer for the same name and data in a key of
  this test's, in every form NtQueryValueKey and NtEnumerateValueKey have and
  for every length of the caller's memory.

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

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);

/* advapi32: what the registry says of the version. */
__declspec(dllimport) LONG    WINAPI RegOpenKeyExA(HANDLE, LPCSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExA(HANDLE, LPCSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegEnumValueW(HANDLE, DWORD, LPWSTR, PDWORD, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HANDLE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG    WINAPI RegDeleteKeyW(HANDLE, LPCWSTR);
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
#define HKEY_CURRENT_USER_          ((HANDLE)(ULONG_PTR)0x80000001UL)
#define KEY_READ_                   0x00020019UL
#define KEY_SET_VALUE_              0x0002UL
#define REG_OPTION_VOLATILE_        1UL
#define REG_SZ_                     1UL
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
#define GIVEN_FILE_REVISION         5512

/* Where a 32-bit version block keeps its VS_FIXEDFILEINFO, and the four version
   numbers in it (exc_systemfiles.c has the layout). */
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

static const char *g_fileName = "";             /* the file whose version is checked, or the value */

static BOOL Report(BOOL passed, const char *check)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "KRNLVER: PASS " : "KRNLVER: FAIL ");
    Emit(g_fileName);
    if (g_fileName[0] != 0) Emit(" ");
    Emit(check);
    return passed;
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

static BOOL SameWide(LPCWSTR a, LPCWSTR b)
{
    while (*a != 0 && *a == *b) { a++; b++; }
    return *a == *b;
}

/* Registry texts of Windows' version are plain ASCII. */
static void EmitWide(LPCWSTR text)
{
    char letter[2] = { 0, 0 };
    for (; *text != 0; text++) { letter[0] = *text < 0x80 ? (char)*text : '?'; Emit(letter); }
}

static void WideDecimal(WCHAR *text, DWORD value)
{
    WCHAR digits[12];
    int count = 0;
    do { digits[count++] = (WCHAR)('0' + value % 10); value /= 10; } while (value != 0);
    while (count > 0) *text++ = digits[--count];
    *text = 0;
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

/*---------------------------------------------------------------------------
  The registry's description of Windows:
  HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion.
---------------------------------------------------------------------------*/
typedef struct { USHORT Length, MaximumLength; const WCHAR *Buffer; } TEST_UNICODE_STRING;
typedef NTSTATUS (WINAPI *NT_QUERY_VALUE)(HANDLE, TEST_UNICODE_STRING *, ULONG, PVOID, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *NT_ENUMERATE_VALUE)(HANDLE, ULONG, ULONG, PVOID, ULONG, ULONG *);

#define OWN_KEY                     L"Software\\ExKrnlVer"
#define INFORMATION_CLASSES         5                       /* basic, full, partial, and the last two aligned */
#define ANSWER_BYTES                160
#define TEXT_CHARACTERS             64

static NT_QUERY_VALUE     g_ntQueryValueKey;
static NT_ENUMERATE_VALUE g_ntEnumerateValueKey;
static HANDLE             g_ownKey, g_versionKey;

static ULONG WideBytes(const WCHAR *text)
{
    ULONG i;
    for (i = 0; text[i] != 0; i++) { }
    return i * sizeof(WCHAR);
}

/* The place of a value in its key's order; 0xFFFFFFFF when it is not there. */
static DWORD IndexOfValue(HANDLE key, const WCHAR *wanted)
{
    WCHAR name[64];
    DWORD index, length;
    LONG  result;
    for (index = 0; index < 256; index++) {
        length = sizeof(name) / sizeof(name[0]);
        result = RegEnumValueW(key, index, name, &length, NULL, NULL, NULL, NULL);
        if (result == ERROR_NO_MORE_ITEMS_) break;
        if (result == ERROR_SUCCESS_ && SameWideNoCase(name, wanted)) return index;
    }
    return 0xFFFFFFFFUL;
}

/* One question to each key: the same status, the same length, the same bytes. By name, or by place
   when `name` is NULL. */
static BOOL AnswersAreTheSame(const WCHAR *name, DWORD ownIndex, DWORD index, ULONG informationClass, ULONG length)
{
    static BYTE ownAnswer[ANSWER_BYTES], answer[ANSWER_BYTES];
    TEST_UNICODE_STRING text;
    ULONG ownResult = 0xA5A5A5A5UL, result = 0xA5A5A5A5UL, i;
    NTSTATUS ownStatus, status;

    for (i = 0; i < ANSWER_BYTES; i++) ownAnswer[i] = answer[i] = 0xA5;
    if (name != NULL) {
        text.Buffer = name;
        text.Length = text.MaximumLength = (USHORT)WideBytes(name);
        ownStatus = g_ntQueryValueKey(g_ownKey, &text, informationClass, ownAnswer, length, &ownResult);
        status = g_ntQueryValueKey(g_versionKey, &text, informationClass, answer, length, &result);
    } else {
        ownStatus = g_ntEnumerateValueKey(g_ownKey, ownIndex, informationClass, ownAnswer, length, &ownResult);
        status = g_ntEnumerateValueKey(g_versionKey, index, informationClass, answer, length, &result);
    }
    if (ownStatus != status || ownResult != result) return FALSE;
    for (i = 0; i < length && i < result; i++) if (ownAnswer[i] != answer[i]) return FALSE;
    return TRUE;
}

static void CheckAnswersOf(const WCHAR *name, const WCHAR *inAnotherCase)
{
    DWORD ownIndex = IndexOfValue(g_ownKey, name), index = IndexOfValue(g_versionKey, name);
    ULONG informationClass, length, different[3] = { 0, 0, 0 };

    Report(index != 0xFFFFFFFFUL, "is-enumerated"); Emit("\n");
    for (informationClass = 0; informationClass < INFORMATION_CLASSES; informationClass++) {
        for (length = 0; length <= ANSWER_BYTES; length++) {
            different[0] += !AnswersAreTheSame(name, 0, 0, informationClass, length);
            different[1] += !AnswersAreTheSame(inAnotherCase, 0, 0, informationClass, length);
            different[2] += !AnswersAreTheSame(NULL, ownIndex, index, informationClass, length);
        }
    }
    Report(different[0] == 0, "answers-like-the-kernel"); Emit(" different="); EmitUnsigned(different[0]); Emit("\n");
    Report(different[1] == 0, "answers-in-another-case"); Emit(" different="); EmitUnsigned(different[1]); Emit("\n");
    Report(different[2] == 0, "answers-when-enumerated"); Emit(" different="); EmitUnsigned(different[2]); Emit("\n");
}

/* A value of the key has to be `expected` (NULL: whatever is there); then every form of the answer. */
static void CheckVersionValue(const char *name, const WCHAR *wideName, const WCHAR *inAnotherCase, const WCHAR *expected)
{
    static WCHAR text[TEXT_CHARACTERS];
    DWORD type = 0, bytes = sizeof(text);
    LONG  result;

    g_fileName = name;
    result = RegQueryValueExW(g_versionKey, wideName, NULL, &type, (BYTE *)text, &bytes);
    if (Report(result == ERROR_SUCCESS_ && type == REG_SZ_ && bytes >= sizeof(WCHAR) && bytes <= sizeof(text) &&
               text[bytes / sizeof(WCHAR) - 1] == 0 && (expected == NULL || (SameWide(text, expected) &&
               bytes == WideBytes(expected) + sizeof(WCHAR))), "says")) {
        Emit(" \""); EmitWide(text); Emit("\"\n");
        RegSetValueExW(g_ownKey, wideName, 0, REG_SZ_, (const BYTE *)text, bytes);
        CheckAnswersOf(wideName, inAnotherCase);
    } else {
        Emit(" result="); EmitUnsigned((DWORD)result); Emit("\n");
    }
    g_fileName = "";
}

static void CheckVersionKey(const TEST_OSVERSIONINFOEXW *version, BOOL presented)
{
    static WCHAR versionText[16], buildText[16];
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");

    g_ntQueryValueKey = (NT_QUERY_VALUE)GetProcAddress(ntdll, "NtQueryValueKey");
    g_ntEnumerateValueKey = (NT_ENUMERATE_VALUE)GetProcAddress(ntdll, "NtEnumerateValueKey");
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ_,
                      &g_versionKey) != ERROR_SUCCESS_ ||
        RegCreateKeyExW(HKEY_CURRENT_USER_, OWN_KEY, 0, NULL, REG_OPTION_VOLATILE_, KEY_READ_ | KEY_SET_VALUE_, NULL,
                        &g_ownKey, NULL) != ERROR_SUCCESS_) {
        Report(FALSE, "version-key"); Emit(" not-opened\n");
        return;
    }
    versionText[0] = (WCHAR)('0' + version->dwMajorVersion);
    versionText[1] = '.';
    versionText[2] = (WCHAR)('0' + version->dwMinorVersion);
    WideDecimal(buildText, version->dwBuildNumber & 0xFFFF);
    CheckVersionValue("CurrentVersion", L"CurrentVersion", L"currentversion", versionText);
    CheckVersionValue("CurrentBuildNumber", L"CurrentBuildNumber", L"CURRENTBUILDNUMBER", buildText);
    CheckVersionValue("CSDVersion", L"CSDVersion", L"csdVERSION", version->szCSDVersion);
    CheckVersionValue("ProductName", L"ProductName", L"productname", presented ? L"Microsoft Windows XP" : NULL);
    RegCloseKey(g_versionKey);
    RegCloseKey(g_ownKey);
    RegDeleteKeyW(HKEY_CURRENT_USER_, OWN_KEY);
}

static WCHAR g_systemDirectory[MAX_PATH], g_path[MAX_PATH], g_upperPath[MAX_PATH], g_shortPath[MAX_PATH];
static WCHAR g_copyDirectory[MAX_PATH], g_copyPath[MAX_PATH], g_bareName[MAX_PATH];

/* A copy of the file is another file: genuine, presented or not. */
static void CheckCopy(DWORD size, DWORD genuineHigh, DWORD genuineLow)
{
    DWORD length = GetTempPathW(MAX_PATH, g_copyDirectory), handle = 0;

    if (length == 0 || length >= MAX_PATH - 32) {
        Report(FALSE, "copy"); Emit(" no-temporary-folder\n");
        return;
    }
    AppendWide(g_copyDirectory, L"ExKrnlVer");
    CreateDirectoryW(g_copyDirectory, NULL);
    CopyWide(g_copyPath, g_copyDirectory);
    AppendWide(g_copyPath, L"\\");
    AppendWide(g_copyPath, g_bareName);
    if (CopyFileW(g_path, g_copyPath, FALSE)) {
        BuildExpected(size, genuineHigh, genuineLow);
        CheckMappedView("copy-mapped-view-genuine", g_copyPath, size);
        CheckBlock("copy-genuine", g_copyPath, FALSE, size);
        Report(GetFileVersionInfoSizeW(g_copyPath, &handle) == GetFileVersionInfoSizeW(g_path, &handle),
               "size-unchanged");
        Emit("\n");
        DeleteFileW(g_copyPath);
    } else {
        Report(FALSE, "copy"); Emit(" copy-failed\n");
    }
    RemoveDirectoryW(g_copyDirectory);
}

/* The version resource of one of the system directory's files, read every way a
   program may read it: the file's own, or -- presented -- with Windows XP SP3's
   version in it. */
static void CheckSystemFile(const char *name, BOOL presented)
{
    DWORD size, genuineHigh, genuineLow, expectHigh, expectLow, i;
    HMODULE dataModule;

    g_fileName = name;
    for (i = 0; (g_bareName[i] = (WCHAR)(unsigned char)name[i]) != 0; i++) { }
    CopyWide(g_path, g_systemDirectory);
    AppendWide(g_path, L"\\");
    AppendWide(g_path, g_bareName);
    size = ReadGenuineVersionResource(g_path, g_genuine, BLOCK_CAPACITY);
    if (size < FIXED_INFO_OFFSET + sizeof(TEST_VS_FIXEDFILEINFO) ||
        !FixedVersionOf(g_genuine, &genuineHigh, &genuineLow)) {
        Report(FALSE, "genuine-resource"); Emit(" size="); EmitUnsigned(size); Emit("\n");
        g_fileName = "";
        return;
    }
    expectHigh = presented ? ((DWORD)GIVEN_MAJOR << 16) | GIVEN_MINOR : genuineHigh;
    expectLow  = presented ? ((DWORD)GIVEN_BUILD << 16) | GIVEN_FILE_REVISION : genuineLow;
    Emit("KRNLVER: INFO "); Emit(name); Emit(" on-disk "); EmitVersion(genuineHigh, genuineLow);
    Emit(" expected "); EmitVersion(expectHigh, expectLow); Emit("\n");
    BuildExpected(size, expectHigh, expectLow);

    /* As update.exe reads it, and as a data-file module. */
    CheckMappedView("mapped-view", g_path, size);
    dataModule = LoadLibraryExW(g_path, NULL, LOAD_LIBRARY_AS_DATAFILE_);
    if (dataModule != NULL) {
        CheckLoadedResource("datafile-module", dataModule, size);
        FreeLibrary(dataModule);
    } else {
        Report(FALSE, "datafile-module"); Emit(" not-loaded\n");
    }

    /* Through version.dll, named every way a caller may name the file. */
    CheckBlock("full-path-wide", g_path, FALSE, size);
    CheckBlock("full-path-ansi", g_path, TRUE, size);
    CopyWide(g_upperPath, g_path);
    for (i = 0; g_upperPath[i] != 0; i++) {
        if (g_upperPath[i] >= 'a' && g_upperPath[i] <= 'z') g_upperPath[i] = (WCHAR)(g_upperPath[i] - ('a' - 'A'));
    }
    CheckBlock("upper-case", g_upperPath, FALSE, size);
    i = GetShortPathNameW(g_path, g_shortPath, MAX_PATH);
    if (i != 0 && i < MAX_PATH) {
        CheckBlock("short-path", g_shortPath, FALSE, size);
    } else {
        Report(FALSE, "short-path"); Emit(" no-short-name\n");
    }
    CheckBlock("bare-name", g_bareName, FALSE, size);
    CheckCopy(size, genuineHigh, genuineLow);
    g_fileName = "";
}

static int TestMain(void)
{
    TEST_OSVERSIONINFOEXW version;
    BOOL  given = CommandLineHasGiven();
    BOOL  presented;
    DWORD i;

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

    /* 2. The files Windows is known by, and one that says nothing of it. */
    i = GetSystemDirectoryW(g_systemDirectory, MAX_PATH);
    if (i == 0 || i >= MAX_PATH - 16) {
        Report(FALSE, "system-directory"); Emit("\n");
        return g_failed;
    }
    CheckSystemFile("ntoskrnl.exe", given && presented);
    CheckSystemFile("kernel32.dll", given && presented);
    CheckSystemFile("user32.dll", FALSE);

    /* 3. The registry's record of the service pack. */
    CheckServicePackRecord(given && presented,
                           given && presented ? ((DWORD)GIVEN_SERVICE_PACK << 8)
                                              : (((DWORD)version.wServicePackMajor << 8) |
                                                 version.wServicePackMinor));

    /* 4. And what it says of Windows. */
    CheckVersionKey(&version, given && presented);

    Emit("KRNLVER: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    return g_failed;
}

void start(void)
{
    ExitProcess((UINT)TestMain());
}
