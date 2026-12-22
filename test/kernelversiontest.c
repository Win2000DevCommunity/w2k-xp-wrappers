/*===========================================================================
  kernelversiontest.c -- KRNLVER.EXE: on-target test of ExCompat's kernel
                         image version presentation
                         (modules/excompat/exc_kernelimage.c).

  A process ExCompat or ExSpoof presents with a newer Windows reads the kernel
  image's version (the system directory's ntoskrnl.exe, through version.dll's
  GetFileVersionInfoW / GetFileVersionInfoA and VerQueryValue "\") as the
  presented Windows' kernel image -- update.exe-based installers, such as the
  XML Paper Specification pack in .NET Framework 3.0, choose their Windows 2000
  or Windows XP payload by it. Every other process, file and byte keeps its
  genuine value.

  KRNLVER          not presented: the program must see the running system's own
                   version, and every block read must be the file's own
                   version resource byte for byte. (Windows 2000 with
                   ExWrapper, and Windows XP SP3, where nothing is presented.)
  KRNLVER /given   run after "ExCompatCfg /set KRNLVER.EXE xpsp3", or launched
                   as "ExSpoof KRNLVER.EXE /given": the program must see
                   Windows XP SP3 (5.1.2600, service pack 3), and the kernel
                   image's block must carry Windows XP SP3's kernel image
                   version, 5.1.2600.5512, as file and product version of its
                   VS_FIXEDFILEINFO -- read by full path (wide and ANSI), in
                   upper case, by short path and by bare name -- with every
                   other byte as in the file. A copy of the kernel image in
                   the temporary folder, kernel32.dll, and a block cut short by
                   a small buffer keep their genuine bytes (a short block's
                   first WORD is the length Windows 2000 copied).

  The genuine resource is read without version.dll: the file mapped as data
  (LoadLibraryExW, LOAD_LIBRARY_AS_DATAFILE) and its RT_VERSION resource taken
  with kernel32's resource functions.

  One "KRNLVER: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "KRNLVER: RESULT pass=<n> fail=<m>" at the end; the exit code is
  the number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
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
__declspec(dllimport) PVOID   WINAPI LockResource(HANDLE);
__declspec(dllimport) DWORD   WINAPI SizeofResource(HMODULE, HANDLE);
__declspec(dllimport) BOOL    WINAPI GetVersionExW(PVOID);
__declspec(dllimport) INT     WINAPI WideCharToMultiByte(UINT, DWORD, LPCWSTR, INT, LPSTR, INT, LPCSTR, PBOOL);

__declspec(dllimport) DWORD   WINAPI GetFileVersionInfoSizeW(LPCWSTR, PDWORD);
__declspec(dllimport) BOOL    WINAPI GetFileVersionInfoW(LPCWSTR, DWORD, DWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI GetFileVersionInfoA(LPCSTR, DWORD, DWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI VerQueryValueW(LPCVOID, LPCWSTR, PVOID *, PUINT);
__declspec(dllimport) BOOL    WINAPI VerQueryValueA(LPCVOID, LPCSTR, PVOID *, PUINT);

/* user32: linked so that AppInit_DLLs loads ExCompat into this program (the
   /given run through ExCompatCfg depends on it). */
__declspec(dllimport) int     WINAPI GetSystemMetrics(int);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_WRITE_              0x40000000UL
#define OPEN_EXISTING_              3UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define LOAD_LIBRARY_AS_DATAFILE_   0x00000002UL
#define RT_VERSION_                 ((LPCWSTR)(ULONG_PTR)16)
#define VS_VERSION_INFO_            ((LPCWSTR)(ULONG_PTR)1)
#define SM_CLEANBOOT_               67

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

/* Where a 32-bit version block keeps its VS_FIXEDFILEINFO, and the offsets of
   the four version numbers inside it (exc_kernelimage.c has the layout). */
#define FIXED_INFO_OFFSET           40
#define FIXED_VERSIONS_OFFSET       (FIXED_INFO_OFFSET + 8)   /* FileVersionMS  */
#define FIXED_VERSIONS_BYTES        16                        /* .. ProductLS   */

#define BLOCK_CAPACITY              16384
#define SMALL_BUFFER_BYTES          64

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

/* The file's own version resource, read without version.dll, into resource
   (capacity bytes). Returns its size, or 0. */
static DWORD ReadGenuineVersionResource(LPCWSTR path, BYTE *resource, DWORD capacity)
{
    HMODULE module = LoadLibraryExW(path, NULL, LOAD_LIBRARY_AS_DATAFILE_);
    HANDLE  found, loaded;
    const BYTE *bytes;
    DWORD   size = 0, i;

    if (module == NULL) return 0;
    found = FindResourceW(module, VS_VERSION_INFO_, RT_VERSION_);
    if (found != NULL) {
        loaded = LoadResource(module, found);
        bytes  = (loaded != NULL) ? (const BYTE *)LockResource(loaded) : NULL;
        size   = SizeofResource(module, found);
        if (bytes == NULL || size == 0 || size > capacity) {
            size = 0;
        } else {
            for (i = 0; i < size; i++) resource[i] = bytes[i];
        }
    }
    FreeLibrary(module);
    return size;
}

static BYTE g_genuine[BLOCK_CAPACITY];
static BYTE g_block[BLOCK_CAPACITY];

/* The version a block's VS_FIXEDFILEINFO names (file version). */
static BOOL FixedVersionOf(const BYTE *block, DWORD *high, DWORD *low)
{
    const TEST_VS_FIXEDFILEINFO *fixed = (const TEST_VS_FIXEDFILEINFO *)(block + FIXED_INFO_OFFSET);
    if (fixed->dwSignature != 0xFEEF04BDUL) return FALSE;
    *high = fixed->dwFileVersionMS;
    *low  = fixed->dwFileVersionLS;
    return TRUE;
}

/*
 * Read path's version block through version.dll (wide, or ANSI when ansi is
 * TRUE) and check it against the genuine resource (genuineSize bytes in
 * g_genuine): VerQueryValue "\" must give expectHigh.expectLow as file AND
 * product version, and every byte of the block -- outside the four version
 * numbers when presented is TRUE -- must be the file's own.
 */
static void CheckBlock(const char *check, LPCWSTR path, BOOL ansi, DWORD genuineSize,
                       BOOL presented, DWORD expectHigh, DWORD expectLow)
{
    TEST_VS_FIXEDFILEINFO *fixed = NULL;
    UINT  fixedBytes = 0;
    DWORD handle = 0, size, i, firstDifference = 0xFFFFFFFFUL;
    BOOL  read, queried;

    size = GetFileVersionInfoSizeW(path, &handle);
    if (size == 0 || size > BLOCK_CAPACITY || size < genuineSize) {
        Report(FALSE, check); Emit(" size="); EmitUnsigned(size); Emit("\n");
        return;
    }
    for (i = 0; i < size; i++) g_block[i] = 0;
    if (ansi) {
        static char narrow[MAX_PATH * 2];
        if (WideCharToMultiByte(CP_ACP, 0, path, -1, narrow, sizeof(narrow), NULL, NULL) == 0) {
            Report(FALSE, check); Emit(" path-conversion\n");
            return;
        }
        read    = GetFileVersionInfoA(narrow, 0, size, g_block);
        queried = read && VerQueryValueA(g_block, "\\", (PVOID *)&fixed, &fixedBytes);
    } else {
        read    = GetFileVersionInfoW(path, 0, size, g_block);
        queried = read && VerQueryValueW(g_block, L"\\", (PVOID *)&fixed, &fixedBytes);
    }
    if (!queried || fixed == NULL || fixedBytes < sizeof(TEST_VS_FIXEDFILEINFO)) {
        Report(FALSE, check); Emit(" read="); EmitUnsigned((DWORD)read); Emit("\n");
        return;
    }
    for (i = 0; i < genuineSize; i++) {
        BOOL versionField = presented && i >= FIXED_VERSIONS_OFFSET &&
                            i < FIXED_VERSIONS_OFFSET + FIXED_VERSIONS_BYTES;
        if (!versionField && g_block[i] != g_genuine[i]) { firstDifference = i; break; }
    }
    Report(fixed->dwFileVersionMS == expectHigh && fixed->dwFileVersionLS == expectLow &&
           fixed->dwProductVersionMS == expectHigh && fixed->dwProductVersionLS == expectLow &&
           firstDifference == 0xFFFFFFFFUL, check);
    Emit(" file="); EmitVersion(fixed->dwFileVersionMS, fixed->dwFileVersionLS);
    Emit(" product="); EmitVersion(fixed->dwProductVersionMS, fixed->dwProductVersionLS);
    Emit(" expected="); EmitVersion(expectHigh, expectLow);
    if (firstDifference != 0xFFFFFFFFUL) { Emit(" byte-differs-at="); EmitUnsigned(firstDifference); }
    Emit("\n");
}

/*---------------------------------------------------------------------------
  The test.
---------------------------------------------------------------------------*/
/* The paths the test works with (static: together they would pass the one
   stack page the freestanding build may use without a stack probe). */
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
    DWORD handle = 0;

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

    /* What the kernel image's block must say in this run. */
    if (given && presented) {
        expectHigh = ((DWORD)GIVEN_MAJOR << 16) | GIVEN_MINOR;
        expectLow  = ((DWORD)GIVEN_BUILD << 16) | GIVEN_KERNEL_REVISION;
    } else {
        expectHigh = genuineHigh;
        expectLow  = genuineLow;
    }

    /* 3. The kernel image, named every way a caller may name it. */
    CheckBlock("kernel-full-path-wide", kernelPath, FALSE, kernelSize, presented, expectHigh, expectLow);
    CheckBlock("kernel-full-path-ansi", kernelPath, TRUE, kernelSize, presented, expectHigh, expectLow);
    CopyWide(upperPath, kernelPath);
    for (i = 0; upperPath[i] != 0; i++) {
        if (upperPath[i] >= 'a' && upperPath[i] <= 'z') upperPath[i] = (WCHAR)(upperPath[i] - ('a' - 'A'));
    }
    CheckBlock("kernel-upper-case", upperPath, FALSE, kernelSize, presented, expectHigh, expectLow);
    i = GetShortPathNameW(kernelPath, shortPath, MAX_PATH);
    if (i != 0 && i < MAX_PATH) {
        CheckBlock("kernel-short-path", shortPath, FALSE, kernelSize, presented, expectHigh, expectLow);
    } else {
        Report(FALSE, "kernel-short-path"); Emit(" no-short-name\n");
    }
    CheckBlock("kernel-bare-name", L"ntoskrnl.exe", FALSE, kernelSize, presented, expectHigh, expectLow);

    /* 4. A block cut short by a small buffer is left as Windows 2000 copied it:
          the resource's bytes, the first WORD (the block's length) excepted --
          Windows 2000's GetFileVersionInfoW writes the length it copied there,
          presented or not. Bytes 48..63 are the file and product version. */
    for (i = 0; i < SMALL_BUFFER_BYTES; i++) g_block[i] = 0;
    if (GetFileVersionInfoW(kernelPath, 0, SMALL_BUFFER_BYTES, g_block)) {
        DWORD differs = 0xFFFFFFFFUL;
        for (i = sizeof(WORD); i < SMALL_BUFFER_BYTES && i < kernelSize; i++) {
            if (g_block[i] != g_genuine[i]) { differs = i; break; }
        }
        Report(differs == 0xFFFFFFFFUL, "kernel-small-buffer-genuine");
        Emit(" length-word="); EmitUnsigned(*(const WORD *)g_block);
        if (differs != 0xFFFFFFFFUL) { Emit(" byte-differs-at="); EmitUnsigned(differs); }
        Emit("\n");
    } else {
        Emit("KRNLVER: INFO kernel-small-buffer refused\n");
    }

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
            CheckBlock("kernel-copy-genuine", copyPath, FALSE, kernelSize, FALSE, genuineHigh, genuineLow);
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
        CheckBlock("kernel32-genuine", kernel32Path, FALSE, kernel32Size, FALSE, genuineHigh, genuineLow);
    } else {
        Report(FALSE, "kernel32-genuine-resource"); Emit("\n");
    }

    Emit("KRNLVER: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    return g_failed;
}

void start(void)
{
    ExitProcess((UINT)TestMain());
}
