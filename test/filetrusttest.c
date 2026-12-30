/*===========================================================================
  filetrusttest.c -- FILETRST.EXE: does Windows File Protection know the
                     protected files of this machine, and does it take care of
                     them?

  WHY
  ---
  ExWrapper replaces protected system files: the augmented system DLLs, Windows
  Installer 4.5, MSXML 3.0, the Windows Media DRM client. Windows File
  Protection has to know them, by the catalog the installation makes
  (modules/exsetupgui/exwrapsetup.c, Section 6b). For a long time it did not:
  the catalog was installed and trusted, but its members were not in the order
  Windows 2000 searches them in, and nothing showed it. Everything worked --
  until something changed such a file: then Windows File Protection had no copy
  it knew and waited for the Windows CD.

  WHAT
  ----
    - Every protected file there is (SfcGetNextProtectedFile): what Windows File
      Protection says about it (exwfpverdict.c asks its own question). One that
      ExWrapper has replaced must be accepted, in system32 and in the cache Windows File
      Protection restores it from. Windows' own that are not accepted are named and counted
      for a comparison with the same machine without ExWrapper.
    - /damage: some of them that no program uses are overwritten with a damaged
      copy, and with them one of Windows' own. Windows File Protection must put
      each one right again, bit by bit. (One it does not is put right by this
      program.)

  Which files are ExWrapper's is read in the install record; without one there
  is only the first list. No name depends on the language of Windows. Run it as
  an administrator; the list alone reads some hundred megabytes.

  Output: "FILETRST: PASS|FAIL|INFO ..." on the console and COM1, the last line
  "FILETRST: RESULT pass=... fail=...". Exit code: the number of failed checks.
===========================================================================*/
#include "excore.h"
#include "exwfpverdict.h"

#define REPORT_PREFIX           "FILETRST: "
#define PATH_CHARACTERS         520u
#define LINE_BYTES              700u
#define OWN_MAX                 80u             /* files ExWrapper has replaced */
#define RESTORED_WITHIN_MS      180000u         /* Windows File Protection waits some seconds, and does one after the other */
#define DAMAGE                  "This is not a part of the file."

#define GENERIC_READ_           0x80000000UL
#define GENERIC_WRITE_          0x40000000UL
#define SHARE_ALL_              7UL
#define CREATE_ALWAYS_          2UL
#define OPEN_EXISTING_          3UL
#define PAGE_READWRITE_         4UL
#define MEM_COMMIT_RESERVE_     0x3000UL
#define MEM_RELEASE_            0x8000UL
#define KEY_READ_               0x20019UL
#define HKEY_LOCAL_MACHINE_     ((HANDLE)(ULONG_PTR)0x80000002u)
#define NO_ATTRIBUTES_          0xFFFFFFFFUL
#define FILE_ATTRIBUTE_NORMAL_  0x80UL

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) DWORD   WINAPI GetFileSize(HANDLE, PDWORD);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) DWORD   WINAPI ExpandEnvironmentStringsW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) PVOID   WINAPI VirtualAlloc(PVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI VirtualFree(PVOID, SIZE_T, DWORD);
__declspec(dllimport) int     WINAPI lstrcmpiW(LPCWSTR, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, DWORD *, DWORD *, PVOID, DWORD *);
__declspec(dllimport) LONG    WINAPI RegEnumValueW(HANDLE, DWORD, LPWSTR, DWORD *, DWORD *, DWORD *, PVOID, DWORD *);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);

/* PROTECTED_FILE_DATA. The first call gets number 0. */
typedef struct { WCHAR Path[MAX_PATH]; DWORD Number; } PROTECTED_FILE;

static DWORD g_passed, g_failed;
static WCHAR g_systemFolder[PATH_CHARACTERS], g_cacheFolder[PATH_CHARACTERS];

/* The files ExWrapper's install record names, and whether the list of protected files has them. */
static struct { WCHAR Name[MAX_PATH]; BOOL IsProtected; } g_own[OWN_MAX];
static DWORD g_ownCount;

/*---------------------------------------------------------------------------
  The report.
---------------------------------------------------------------------------*/
static char *PutText(char *to, const char *text)
{
    while (*text != 0) *to++ = *text++;
    *to = 0;
    return to;
}

static char *PutWide(char *to, const WCHAR *text)
{
    for (; *text != 0; text++) *to++ = *text < 0x7F ? (char)*text : '?';
    *to = 0;
    return to;
}

static char *PutNumber(char *to, DWORD number)
{
    char digits[12];
    int count = 0;
    do { digits[count++] = (char)('0' + number % 10); number /= 10; } while (number != 0);
    while (count > 0) *to++ = digits[--count];
    *to = 0;
    return to;
}

static char *PutHex(char *to, DWORD number)
{
    int shift;
    to = PutText(to, "0x");
    for (shift = 28; shift >= 0; shift -= 4) *to++ = "0123456789ABCDEF"[(number >> shift) & 15];
    *to = 0;
    return to;
}

static void Say(const char *line)
{
    DWORD length = 0, written, attempt;
    HANDLE port = INVALID_HANDLE_VALUE;
    while (line[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11), line, length, &written, NULL);
    for (attempt = 0; attempt < 50 && port == INVALID_HANDLE_VALUE; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port == INVALID_HANDLE_VALUE) Sleep(4);
    }
    if (port == INVALID_HANDLE_VALUE) return;
    WriteFile(port, line, length, &written, NULL);
    CloseHandle(port);
}

/* "FILETRST: <kind> <path>: <what> <number>" */
static void Report(const char *kind, const WCHAR *path, const char *what, DWORD number)
{
    char line[LINE_BYTES], *end = PutText(PutText(line, REPORT_PREFIX), kind);
    end = PutText(PutWide(PutText(end, " "), path), ": ");
    end = PutText(PutText(end, what), " ");
    PutText(number > 0xFFFFu ? PutHex(end, number) : PutNumber(end, number), "\r\n");
    Say(line);
}

static BOOL Check(BOOL isRight, const WCHAR *path, const char *what, DWORD number)
{
    if (isRight) g_passed++; else g_failed++;
    Report(isRight ? "PASS" : "FAIL", path, what, number);
    return isRight;
}

/*---------------------------------------------------------------------------
  Texts and files.
---------------------------------------------------------------------------*/
static void Join(WCHAR *path, const WCHAR *folder, const WCHAR *name)
{
    ULONG at = 0, index;
    for (index = 0; folder[index] != 0 && at + 2 < PATH_CHARACTERS; index++) path[at++] = folder[index];
    if (at > 0 && path[at - 1] != L'\\') path[at++] = L'\\';
    for (index = 0; name[index] != 0 && at + 1 < PATH_CHARACTERS; index++) path[at++] = name[index];
    path[at] = 0;
}

static const WCHAR *NameOf(const WCHAR *path)
{
    const WCHAR *name = path;
    for (; *path != 0; path++) if (*path == L'\\') name = path + 1;
    return name;
}

static BOOL IsThere(const WCHAR *path) { return GetFileAttributesW(path) != NO_ATTRIBUTES_; }

/* The whole file; to be given back with FreeBytes. NULL when it cannot be read. */
static BYTE *ReadBytes(const WCHAR *path, DWORD *size)
{
    HANDLE file = CreateFileW(path, GENERIC_READ_, SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL);
    BYTE *bytes = NULL;
    DWORD read = 0;
    if (file == INVALID_HANDLE_VALUE) return NULL;
    *size = GetFileSize(file, NULL);
    if (*size != 0 && *size != 0xFFFFFFFFUL) bytes = (BYTE *)VirtualAlloc(NULL, *size, MEM_COMMIT_RESERVE_, PAGE_READWRITE_);
    if (bytes != NULL && (!ReadFile(file, bytes, *size, &read, NULL) || read != *size)) {
        VirtualFree(bytes, 0, MEM_RELEASE_);
        bytes = NULL;
    }
    CloseHandle(file);
    return bytes;
}

static void FreeBytes(BYTE *bytes) { if (bytes != NULL) VirtualFree(bytes, 0, MEM_RELEASE_); }

/* Write the file in its place, as a careless program does it. The error, or 0. */
static DWORD Overwrite(const WCHAR *path, const BYTE *bytes, DWORD size, const char *more)
{
    DWORD written = 0, moreBytes = 0, moreWritten = 0, error = 0;
    HANDLE file;
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL_);
    file = CreateFileW(path, GENERIC_WRITE_, 0, NULL, CREATE_ALWAYS_, FILE_ATTRIBUTE_NORMAL_, NULL);
    if (file == INVALID_HANDLE_VALUE) return GetLastError();
    while (more[moreBytes] != 0) moreBytes++;
    if (!WriteFile(file, bytes, size, &written, NULL) || !WriteFile(file, more, moreBytes, &moreWritten, NULL)) error = GetLastError();
    CloseHandle(file);
    return error;
}

static BOOL HoldsBytes(const WCHAR *path, const BYTE *bytes, DWORD size)
{
    DWORD presentSize = 0, index;
    BYTE *present = ReadBytes(path, &presentSize);
    BOOL isSame = present != NULL && presentSize == size;
    for (index = 0; isSame && index < size; index++) if (present[index] != bytes[index]) isSame = FALSE;
    FreeBytes(present);
    return isSame;
}

/*---------------------------------------------------------------------------
  What this machine has.
---------------------------------------------------------------------------*/
/* Where Windows File Protection keeps its copies: its policy, its setting, or the usual folder. */
static void FindCacheFolder(void)
{
    static const WCHAR *const places[] = {
        L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\Windows File Protection",
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"
    };
    DWORD index;
    Join(g_cacheFolder, g_systemFolder, L"dllcache");
    for (index = 0; index < 2; index++) {
        WCHAR setting[PATH_CHARACTERS];
        DWORD bytes = sizeof(setting) - sizeof(WCHAR), type = 0;
        HANDLE key;
        LONG result;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, places[index], 0, KEY_READ_, &key) != 0) continue;
        result = RegQueryValueExW(key, L"SFCDllCacheDir", NULL, &type, setting, &bytes);
        RegCloseKey(key);
        if (result != 0 || bytes < 2 * sizeof(WCHAR)) continue;
        setting[bytes / sizeof(WCHAR)] = 0;
        ExpandEnvironmentStringsW(setting, g_cacheFolder, PATH_CHARACTERS);
        return;
    }
}

static void AddOwn(const WCHAR *name)
{
    DWORD index;
    for (index = 0; index < g_ownCount; index++) if (lstrcmpiW(g_own[index].Name, name) == 0) return;
    if (g_ownCount == OWN_MAX) return;
    for (index = 0; name[index] != 0 && index + 1 < MAX_PATH; index++) g_own[g_ownCount].Name[index] = name[index];
    g_own[g_ownCount].Name[index] = 0;
    g_ownCount++;
}

static BOOL BeginsWith(const WCHAR *text, const WCHAR *begin)
{
    while (*begin != 0) if (*text++ != *begin++) return FALSE;
    return TRUE;
}

/* The install record: "Replaced<n>" = a system DLL or a file of Windows XP, "Fingerprint.<name>" also for Windows
   Installer 4.5. */
static void ReadInstallRecord(void)
{
    static WCHAR value[MAX_PATH], text[PATH_CHARACTERS];
    HANDLE key;
    DWORD index;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"SOFTWARE\\ExWrapper", 0, KEY_READ_, &key) != 0) return;
    for (index = 0; ; index++) {
        DWORD characters = MAX_PATH, bytes = sizeof(text) - sizeof(WCHAR), type = 0;
        LONG result = RegEnumValueW(key, index, value, &characters, NULL, &type, text, &bytes);
        if (result == 259) break;                                                /* ERROR_NO_MORE_ITEMS */
        if (result != 0) continue;
        if (BeginsWith(value, L"Fingerprint.")) {
            AddOwn(value + 12);
        } else if (BeginsWith(value, L"Replaced") && value[8] >= L'0' && value[8] <= L'9' && type == 1) {
            text[bytes / sizeof(WCHAR)] = 0;
            AddOwn(text);
        }
    }
    RegCloseKey(key);
}

/*---------------------------------------------------------------------------
  The verdicts.
---------------------------------------------------------------------------*/
static BOOL (WINAPI *g_nextProtectedFile)(HANDLE, PROTECTED_FILE *);

static BOOL IsOwn(const WCHAR *path)
{
    static WCHAR own[PATH_CHARACTERS];
    DWORD index;
    for (index = 0; index < g_ownCount; index++) {
        Join(own, g_systemFolder, g_own[index].Name);
        if (lstrcmpiW(own, path) == 0) { g_own[index].IsProtected = TRUE; return TRUE; }
    }
    return FALSE;
}

/* Every protected file there is: Windows' own, and which ones of ExWrapper's are among them. */
static void AskAboutEveryFile(void)
{
    static PROTECTED_FILE file;
    static WCHAR path[PATH_CHARACTERS];
    DWORD listed = 0, present = 0, unknown = 0;
    file.Number = 0;
    while (g_nextProtectedFile(NULL, &file)) {
        LONG verdict;
        listed++;
        ExpandEnvironmentStringsW(file.Path, path, PATH_CHARACTERS);
        if (IsOwn(path) || !IsThere(path)) continue;
        present++;
        verdict = ExWfpVerdict(path, NameOf(path));
        if (verdict != 0) {
            unknown++;
            Report("INFO", path, "Windows' own, not accepted:", (DWORD)verdict);
        }
    }
    Check(listed != 0, L"the list of protected files", "names", listed);
    Report("INFO", L"Windows' own protected files", "there are", present);
    Report("INFO", L"Windows' own protected files", "not accepted:", unknown);
}

/* ExWrapper's: in the system folder, and the copy Windows File Protection would restore. That one has to be
   ExWrapper's, too: Windows' own would be accepted as well, and one day it would come back. */
static void AskAboutOwnFiles(void)
{
    static WCHAR path[PATH_CHARACTERS];
    DWORD index, count = 0;
    for (index = 0; index < g_ownCount; index++) {
        LONG verdict;
        BYTE *bytes;
        DWORD size = 0;
        if (!g_own[index].IsProtected) continue;
        count++;
        Join(path, g_systemFolder, g_own[index].Name);
        verdict = ExWfpVerdict(path, g_own[index].Name);
        Check(verdict == 0, path, "ExWrapper's, the verdict is", (DWORD)verdict);
        bytes = ReadBytes(path, &size);
        Join(path, g_cacheFolder, g_own[index].Name);
        if (IsThere(path)) {                                                     /* a small cache holds only some of them */
            verdict = ExWfpVerdict(path, g_own[index].Name);
            Check(verdict == 0, path, "in the cache, the verdict is", (DWORD)verdict);
            Check(bytes != NULL && HoldsBytes(path, bytes, size), path, "in the cache, the same file, bytes:", size);
        }
        FreeBytes(bytes);
    }
    if (g_ownCount != 0) Check(count != 0, L"the install record", "protected files:", count);
}

/*---------------------------------------------------------------------------
  /damage
---------------------------------------------------------------------------*/
/* Files hardly a program ever uses: Windows' own Write starter first, then ExWrapper's. */
static const WCHAR *const kRarelyUsed[] = { L"write.exe", L"msxml3.dll", L"drmstor.dll", L"drmclien.dll", L"msimsg.dll" };
#define RARELY_USED (sizeof(kRarelyUsed) / sizeof(kRarelyUsed[0]))

static void DamageSome(void)
{
    static WCHAR path[RARELY_USED][PATH_CHARACTERS];
    BYTE *bytes[RARELY_USED];
    DWORD size[RARELY_USED], index, waiting = 0, begin;
    BOOL isDamaged[RARELY_USED];
    for (index = 0; index < RARELY_USED; index++) {
        DWORD error;
        isDamaged[index] = FALSE;
        Join(path[index], g_systemFolder, kRarelyUsed[index]);
        bytes[index] = ReadBytes(path[index], &size[index]);
        if (bytes[index] == NULL) { Report("INFO", path[index], "is not there or cannot be read:", GetLastError()); continue; }
        error = Overwrite(path[index], bytes[index], size[index], DAMAGE);
        isDamaged[index] = !HoldsBytes(path[index], bytes[index], size[index]);
        if (error != 0) Report("INFO", path[index], "is in use, error", error);
        if (isDamaged[index]) waiting++;
    }
    for (begin = GetTickCount(); waiting != 0 && GetTickCount() - begin < RESTORED_WITHIN_MS; Sleep(1000)) {
        for (index = 0; index < RARELY_USED; index++) {
            if (!isDamaged[index] || !HoldsBytes(path[index], bytes[index], size[index])) continue;
            Check(TRUE, path[index], "damaged, put right again after ms:", GetTickCount() - begin);
            isDamaged[index] = FALSE;
            waiting--;
        }
    }
    for (index = 0; index < RARELY_USED; index++) {
        if (isDamaged[index]) {
            Check(FALSE, path[index], "damaged and still not right after ms:", GetTickCount() - begin);
            Overwrite(path[index], bytes[index], size[index], "");
        }
        FreeBytes(bytes[index]);
    }
}

static BOOL HasSwitch(const WCHAR *line, const WCHAR *name)
{
    for (; *line != 0; line++) if (*line == L'/' && BeginsWith(line + 1, name)) return TRUE;
    return FALSE;
}

void __stdcall start(void)
{
    char line[LINE_BYTES], *end;
    HANDLE library = LoadLibraryW(L"sfc.dll");
    GetSystemDirectoryW(g_systemFolder, PATH_CHARACTERS);
    FindCacheFolder();
    ReadInstallRecord();
    g_nextProtectedFile = (BOOL (WINAPI *)(HANDLE, PROTECTED_FILE *))GetProcAddress(library, "SfcGetNextProtectedFile");
    if (Check(g_nextProtectedFile != NULL, L"sfc.dll", "gives the list of protected files", GetLastError())) {
        AskAboutEveryFile();
        AskAboutOwnFiles();
        ExWfpForgetCatalog();
        if (HasSwitch(GetCommandLineW(), L"damage")) DamageSome();
    }
    end = PutNumber(PutText(line, REPORT_PREFIX "RESULT pass="), g_passed);
    PutText(PutNumber(PutText(end, " fail="), g_failed), "\r\n");
    Say(line);
    ExitProcess(g_failed);
}
