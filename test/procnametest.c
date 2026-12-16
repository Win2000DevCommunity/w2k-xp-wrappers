/*===========================================================================
  procnametest.c -- PNAMES.EXE: on-target test of the process image names
                    Windows XP's NtQuerySystemInformation gives in
                    SystemProcessInformation (class 5) and
                    SystemExtendedProcessInformation (class 57) -- the names
                    CreateToolhelp32Snapshot's PROCESSENTRY32 szExeFile, Task
                    Manager and every process list built on class 5 show
                    (DEFERRED_LOWLEVEL.md, A13).

  Windows XP names each process by the last component of its image file's
  name, whole, in UTF-16 (ExpGetProcessInformation: SeLocateProcessImageName,
  the file system's own name of the file). Windows 2000 names it by
  EPROCESS.ImageFileName: that component's first 15 characters, each cut to
  its low byte -- longer names lose their end, names in other scripts come out
  as other characters, and one whose first character's low byte is 0 has no
  name at all.

  The test copies itself to the temporary folder under several names, starts
  each copy (it only waits), and looks for them:
    class-5-long-name    a copy named past 15 characters is named whole
    class-5-unicode-name a copy named in Cyrillic, Chinese and Greek letters
                         is named exactly so
    class-5-low-byte-name a copy whose name begins with U+0100, U+0400 and
                         U+4E00 (low byte 0) is named exactly so
    class-5-case         a copy started under another case of its name is
                         named as the file system names that open of the file
                         (FileNameInformation -- what XP's ObQueryNameString
                         asks the file system for)
    class-5-own-name     this program's own (short) name, as it is
    class-5-idle-unnamed the idle process has no name
    class-5-system       the System process is named "System"
    class-5-name-layout  every name as XP lays it out: Length even and not 0,
                         MaximumLength (Length + 8) & ~7, a NUL after the
                         characters, all of it inside its own entry after the
                         thread entries
    class-57-names       class 57 names every process exactly as class 5 does
    toolhelp-long-name   Toolhelp32's szExeFile is the whole long name
    toolhelp-unicode-name and exactly the name in other scripts
  One "PNAMES: PASS|FAIL <check> ..." line per check (console and COM1; names
  shown with \uXXXX for characters outside ASCII), "PNAMES: INFO" lines for
  context, then "PNAMES: RESULT pass=<n> fail=<m>" (the exit code is the
  number of failures). The copies are ended and deleted afterwards.
===========================================================================*/
#include "excore.h"

typedef LONG (WINAPI *PFN_NtQuerySystemInformation)(ULONG informationClass, PVOID information,
                                                      ULONG length, ULONG *returnLength);
typedef LONG (WINAPI *PFN_NtQueryInformationFile)(HANDLE file, PVOID ioStatusBlock, PVOID information,
                                                    ULONG length, ULONG informationClass);

/* PROCESSENTRY32W (tlhelp32.h). */
typedef struct _PROCESS_ENTRY_W {
    DWORD     dwSize;
    DWORD     cntUsage;
    DWORD     th32ProcessID;
    ULONG_PTR th32DefaultHeapID;
    DWORD     th32ModuleID;
    DWORD     cntThreads;
    DWORD     th32ParentProcessID;
    LONG      pcPriClassBase;
    DWORD     dwFlags;
    WCHAR     szExeFile[260];
} PROCESS_ENTRY_W;

/* STARTUPINFOW and PROCESS_INFORMATION (winbase.h). */
typedef struct _STARTUP_INFO_W {
    DWORD cb; LPWSTR lpReserved, lpDesktop, lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD  wShowWindow, cbReserved2; BYTE *lpReserved2; HANDLE hStdInput, hStdOutput, hStdError;
} STARTUP_INFO_W;
typedef struct _PROCESS_INFO {
    HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId;
} PROCESS_INFO;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) BOOL    WINAPI GetVolumeInformationW(LPCWSTR, LPWSTR, DWORD, PDWORD, PDWORD, PDWORD,
                                                           LPWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR,
                                                    STARTUP_INFO_W *, PROCESS_INFO *);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateToolhelp32Snapshot(DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI Process32FirstW(HANDLE, PROCESS_ENTRY_W *);
__declspec(dllimport) BOOL    WINAPI Process32NextW(HANDLE, PROCESS_ENTRY_W *);
__declspec(dllimport) PVOID   WINAPI VirtualAlloc(PVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI VirtualFree(PVOID, SIZE_T, DWORD);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);

#define SYSTEM_PROCESS_INFORMATION_CLASS           5
#define SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS 57
#define FILE_NAME_INFORMATION_CLASS                9
#define STATUS_SUCCESS_                   0x00000000UL
#define STATUS_INFO_LENGTH_MISMATCH_      0xC0000004UL
#define MEM_COMMIT_                       0x00001000UL
#define MEM_RESERVE_                      0x00002000UL
#define MEM_RELEASE_                      0x00008000UL
#define PAGE_READWRITE_                   0x04UL
#define TH32CS_SNAPPROCESS_               0x00000002UL
#define CREATE_NO_WINDOW_                 0x08000000UL
#define FILE_SHARE_ALL_                   0x00000007UL  /* read, write, delete */
#define FILE_ATTRIBUTE_NORMAL_            0x00000080UL
#define CHILD_WAIT_MS                     60000UL       /* a copy waits at most this long */
#define CHILD_START_MS                    2000UL        /* time for the copies to start */
#define CHILD_END_MS                      10000UL
#define FIRST_BUFFER_BYTES                0x00010000UL
#define LARGEST_BUFFER_BYTES              0x04000000UL
#define FILE_NAME_BUFFER_BYTES            0x1000UL
#define PATH_CHARACTERS                   (MAX_PATH + 64)
#define MINIMUM_COMPARED_PROCESSES        3

/* Class 5's and class 57's entries (x86). */
#define PROCESS_ENTRY_BYTES               0xB8
#define PROCESS_NEXT_ENTRY_OFFSET         0x00
#define PROCESS_NUMBER_OF_THREADS         0x04
#define PROCESS_CREATE_TIME               0x20
#define PROCESS_IMAGE_NAME_LENGTH         0x38
#define PROCESS_IMAGE_NAME_MAXIMUM_LENGTH 0x3A
#define PROCESS_IMAGE_NAME_BUFFER         0x3C
#define PROCESS_UNIQUE_PROCESS_ID         0x44
#define THREAD_ENTRY_BYTES                0x40
#define EXTENDED_THREAD_ENTRY_BYTES       0x60

/*---------------------------------------------------------------------------
  The copies. Each is this program under another name; started with the
  argument "child" it only waits.
---------------------------------------------------------------------------*/
typedef struct _CHILD {
    const char  *Label;                 /* the check's name part             */
    const WCHAR *FileName;              /* the copy's file name              */
    const WCHAR *LaunchName;            /* the name it is started under      */
    WCHAR        FilePath[PATH_CHARACTERS];
    WCHAR        LaunchPath[PATH_CHARACTERS];
    PROCESS_INFO Process;
    BOOL         Started;
} CHILD;

enum { LONG_NAME_CHILD, UNICODE_NAME_CHILD, LOW_BYTE_NAME_CHILD, CASE_CHILD, CHILD_COUNT };

/* Past the 15 characters Windows 2000 keeps. */
static const WCHAR g_longName[] = L"ProcessImageNameProbeChild.exe";
/* "Example" in Russian, Chinese and Greek: "Пример-例子-Παράδειγμα.exe". */
static const WCHAR g_unicodeName[] =
    L"\x041F\x0440\x0438\x043C\x0435\x0440-\x4F8B\x5B50-\x03A0\x03B1\x03C1\x03AC\x03B4\x03B5\x03B9\x03B3\x03BC\x03B1.exe";
/* U+0100, U+0400, U+4E00: every low byte 0 -- Windows 2000's name is empty. */
static const WCHAR g_lowByteName[] = L"\x0100" L"\x0400" L"\x4E00" L"-probe.exe";
/* Started as "caseprobechild.exe". */
static const WCHAR g_caseFileName[] = L"CaseProbeChild.exe";
static const WCHAR g_caseLaunchName[] = L"caseprobechild.exe";

static CHILD g_children[CHILD_COUNT] = {
    { "long-name",     g_longName,     g_longName      },
    { "unicode-name",  g_unicodeName,  g_unicodeName   },
    { "low-byte-name", g_lowByteName,  g_lowByteName   },
    { "case",          g_caseFileName, g_caseLaunchName },
};

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime).
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitHex(DWORD value)
{
    static const char hexDigits[] = "0123456789ABCDEF";
    char text[11];
    int k;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (k = 0; k < 8; k++) text[9 - k] = hexDigits[(value >> (4 * k)) & 0xF];
    Emit(text);
}

static void EmitDecimal(DWORD value)
{
    char text[12]; int k = 11;
    text[k] = 0;
    do { text[--k] = (char)('0' + value % 10); value /= 10; } while (value);
    Emit(text + k);
}

/* A counted UTF-16 name in quotes: ASCII as it is, any other character as
   \uXXXX. */
static void EmitName(const WCHAR *name, DWORD characters)
{
    static const char hexDigits[] = "0123456789ABCDEF";
    DWORD i;
    Emit("'");
    for (i = 0; i < characters; i++) {
        char text[7];
        if (name[i] >= 0x20 && name[i] < 0x7F) {
            text[0] = (char)name[i];
            text[1] = 0;
        } else {
            text[0] = '\\'; text[1] = 'u';
            text[2] = hexDigits[(name[i] >> 12) & 0xF]; text[3] = hexDigits[(name[i] >> 8) & 0xF];
            text[4] = hexDigits[(name[i] >> 4) & 0xF];  text[5] = hexDigits[name[i] & 0xF];
            text[6] = 0;
        }
        Emit(text);
    }
    Emit("'");
}

static void Verdict(BOOL ok, const char *check)
{
    if (ok) g_passed++; else g_failed++;
    Emit(ok ? "PNAMES: PASS " : "PNAMES: FAIL ");
    Emit(check);
}

static DWORD ReadUlong(const BYTE *base, DWORD offset) { return *(const DWORD *)(base + offset); }
static WORD  ReadUshort(const BYTE *base, DWORD offset) { return *(const WORD *)(base + offset); }

static DWORD WideLength(const WCHAR *text) { DWORD n = 0; while (text[n] != 0) n++; return n; }

static void CopyWide(WCHAR *target, const WCHAR *source)
{
    while ((*target++ = *source++) != 0) { }
}

/* The same characters; `ignoreCase` folds ASCII letters only (file names
   compare without case). */
static BOOL SameName(const WCHAR *name, DWORD characters, const WCHAR *expected, DWORD expectedCharacters,
                     BOOL ignoreCase)
{
    DWORD i;
    if (characters != expectedCharacters) return FALSE;
    for (i = 0; i < characters; i++) {
        WCHAR a = name[i], b = expected[i];
        if (ignoreCase && a >= 'a' && a <= 'z') a = (WCHAR)(a - 32);
        if (ignoreCase && b >= 'a' && b <= 'z') b = (WCHAR)(b - 32);
        if (a != b) return FALSE;
    }
    return TRUE;
}

/* The last path component of the counted path `path`: its offset. */
static DWORD LastComponentStart(const WCHAR *path, DWORD characters)
{
    DWORD start = characters;
    while (start > 0 && path[start - 1] != '\\' && path[start - 1] != '/') start--;
    return start;
}

/*---------------------------------------------------------------------------
  The process classes.
---------------------------------------------------------------------------*/
/* Class 5 or 57, whole (the buffer doubles until it fits); NULL when it never
   does. *returned: the answer's bytes. */
static BYTE *QueryProcesses(PFN_NtQuerySystemInformation query, ULONG informationClass, DWORD *answerBytes,
                            DWORD *lastStatus)
{
    DWORD size = FIRST_BUFFER_BYTES;
    *lastStatus = 0;
    while (size <= LARGEST_BUFFER_BYTES) {
        BYTE *buffer = (BYTE *)VirtualAlloc(NULL, size, MEM_COMMIT_ | MEM_RESERVE_, PAGE_READWRITE_);
        ULONG returned = 0;
        DWORD status;
        if (buffer == NULL) return NULL;
        status = (DWORD)query(informationClass, buffer, size, &returned);
        *lastStatus = status;
        if (status == STATUS_SUCCESS_) {
            *answerBytes = returned;
            return buffer;
        }
        VirtualFree(buffer, 0, MEM_RELEASE_);
        if (status != STATUS_INFO_LENGTH_MISMATCH_) return NULL;
        size *= 2;
    }
    return NULL;
}

static const BYTE *FindProcess(const BYTE *answer, DWORD processId)
{
    const BYTE *entry = answer;
    for (;;) {
        if (ReadUlong(entry, PROCESS_UNIQUE_PROCESS_ID) == processId) return entry;
        if (ReadUlong(entry, PROCESS_NEXT_ENTRY_OFFSET) == 0) return NULL;
        entry += ReadUlong(entry, PROCESS_NEXT_ENTRY_OFFSET);
    }
}

static const WCHAR *EntryName(const BYTE *entry, DWORD *characters)
{
    *characters = entry != NULL ? ReadUshort(entry, PROCESS_IMAGE_NAME_LENGTH) / sizeof(WCHAR) : 0;
    return entry != NULL ? *(const WCHAR *const *)(entry + PROCESS_IMAGE_NAME_BUFFER) : NULL;
}

/* A class 5 entry's name check, in one line. */
static void NameVerdict(const char *check, const BYTE *entry, const WCHAR *expected, DWORD expectedCharacters,
                        BOOL ignoreCase)
{
    DWORD characters;
    const WCHAR *name = EntryName(entry, &characters);
    Verdict(name != NULL && SameName(name, characters, expected, expectedCharacters, ignoreCase), check);
    Emit(" name=");
    if (entry == NULL) Emit("(process not found)");
    else if (name == NULL) Emit("(none)");
    else EmitName(name, characters);
    Emit(" expected="); EmitName(expected, expectedCharacters); Emit("\r\n");
}

/* Every named entry laid out as XP lays names out. Returns how many entries
   break the rule (and shows the first). */
static DWORD NameLayoutViolations(const BYTE *answer, DWORD answerBytes, DWORD threadEntryBytes, DWORD *named)
{
    const BYTE *entry = answer;
    DWORD violations = 0;
    *named = 0;
    for (;;) {
        DWORD next = ReadUlong(entry, PROCESS_NEXT_ENTRY_OFFSET);
        DWORD span = next != 0 ? next : (DWORD)(answer + answerBytes - entry);
        DWORD length = ReadUshort(entry, PROCESS_IMAGE_NAME_LENGTH);
        DWORD maximum = ReadUshort(entry, PROCESS_IMAGE_NAME_MAXIMUM_LENGTH);
        const BYTE *buffer = *(const BYTE *const *)(entry + PROCESS_IMAGE_NAME_BUFFER);
        const BYTE *namesStart = entry + PROCESS_ENTRY_BYTES +
                                 ReadUlong(entry, PROCESS_NUMBER_OF_THREADS) * threadEntryBytes;
        if (buffer != NULL) {
            BOOL ok = length != 0 && (length & 1) == 0 && maximum == ((length + 8) & ~7UL) &&
                      buffer >= namesStart && buffer + maximum <= entry + span &&
                      *(const WCHAR *)(buffer + length) == 0;
            (*named)++;
            if (!ok) {
                if (violations == 0) {
                    Emit("PNAMES: INFO layout pid="); EmitDecimal(ReadUlong(entry, PROCESS_UNIQUE_PROCESS_ID));
                    Emit(" length="); EmitDecimal(length); Emit(" maximum="); EmitDecimal(maximum);
                    Emit(" name-offset="); EmitDecimal((DWORD)(buffer - entry)); Emit(" span="); EmitDecimal(span);
                    Emit("\r\n");
                }
                violations++;
            }
        }
        if (next == 0) return violations;
        entry += next;
    }
}

/* Class 57's names against class 5's, process by process (the same id and
   creation time). */
static void CompareExtendedNames(const BYTE *classic, const BYTE *extended)
{
    const BYTE *entry = extended;
    DWORD compared = 0, differing = 0;
    for (;;) {
        const BYTE *match = FindProcess(classic, ReadUlong(entry, PROCESS_UNIQUE_PROCESS_ID));
        if (match != NULL && ReadUlong(match, PROCESS_CREATE_TIME) == ReadUlong(entry, PROCESS_CREATE_TIME) &&
            ReadUlong(match, PROCESS_CREATE_TIME + 4) == ReadUlong(entry, PROCESS_CREATE_TIME + 4)) {
            DWORD extendedCharacters, classicCharacters;
            const WCHAR *extendedName = EntryName(entry, &extendedCharacters);
            const WCHAR *classicName = EntryName(match, &classicCharacters);
            BOOL same = (extendedName == NULL && classicName == NULL) ||
                        (extendedName != NULL && classicName != NULL &&
                         SameName(extendedName, extendedCharacters, classicName, classicCharacters, FALSE));
            compared++;
            if (!same) {
                if (differing == 0) {
                    Emit("PNAMES: INFO class-57 pid="); EmitDecimal(ReadUlong(entry, PROCESS_UNIQUE_PROCESS_ID));
                    Emit(" class-57=");
                    if (extendedName != NULL) EmitName(extendedName, extendedCharacters); else Emit("(none)");
                    Emit(" class-5=");
                    if (classicName != NULL) EmitName(classicName, classicCharacters); else Emit("(none)");
                    Emit("\r\n");
                }
                differing++;
            }
        }
        if (ReadUlong(entry, PROCESS_NEXT_ENTRY_OFFSET) == 0) break;
        entry += ReadUlong(entry, PROCESS_NEXT_ENTRY_OFFSET);
    }
    Verdict(compared >= MINIMUM_COMPARED_PROCESSES && differing == 0, "class-57-names");
    Emit(" compared="); EmitDecimal(compared); Emit(" differing="); EmitDecimal(differing); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  The file system's own name of a file (FileNameInformation, which XP's
  ObQueryNameString asks for): its last component into `name`. Returns its
  characters, 0 when it cannot be had.
---------------------------------------------------------------------------*/
static DWORD FileSystemFileName(PFN_NtQueryInformationFile queryFile, const WCHAR *path, WCHAR *name,
                                DWORD capacity)
{
    DWORD ioStatus[2], characters = 0, start, i;
    BYTE *information;
    HANDLE file;
    if (queryFile == NULL) return 0;
    file = CreateFileW(path, 0, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    information = (BYTE *)VirtualAlloc(NULL, FILE_NAME_BUFFER_BYTES, MEM_COMMIT_ | MEM_RESERVE_, PAGE_READWRITE_);
    if (information != NULL &&
        queryFile(file, ioStatus, information, FILE_NAME_BUFFER_BYTES, FILE_NAME_INFORMATION_CLASS) == 0) {
        const WCHAR *fileName = (const WCHAR *)(information + sizeof(DWORD));
        DWORD total = ReadUlong(information, 0) / sizeof(WCHAR);
        if (total <= (FILE_NAME_BUFFER_BYTES - sizeof(DWORD)) / sizeof(WCHAR)) {
            start = LastComponentStart(fileName, total);
            characters = total - start;
            if (characters >= capacity) characters = 0;
            for (i = 0; i < characters; i++) name[i] = fileName[start + i];
        }
    }
    if (information != NULL) VirtualFree(information, 0, MEM_RELEASE_);
    CloseHandle(file);
    return characters;
}

/*---------------------------------------------------------------------------
  Starting and ending the copies.
---------------------------------------------------------------------------*/
/* Why a copy could not be started, for the log. */
static void ChildSetupFailure(const CHILD *child, const char *call, DWORD error)
{
    Emit("PNAMES: INFO setup "); Emit(child->Label); Emit(": "); Emit(call);
    Emit(" failed, error "); EmitDecimal(error); Emit(" path="); EmitName(child->FilePath, WideLength(child->FilePath));
    Emit("\r\n");
}

static void StartChild(CHILD *child, const WCHAR *ownPath, const WCHAR *folder)
{
    static const WCHAR childArgument[] = L"\" child";
    WCHAR commandLine[PATH_CHARACTERS + 16];
    STARTUP_INFO_W startup;
    DWORD i, folderLength = WideLength(folder);

    child->Started = FALSE;
    if (folderLength + WideLength(child->FileName) >= PATH_CHARACTERS) return;
    CopyWide(child->FilePath, folder);
    CopyWide(child->FilePath + folderLength, child->FileName);
    CopyWide(child->LaunchPath, folder);
    CopyWide(child->LaunchPath + folderLength, child->LaunchName);
    commandLine[0] = '"';
    CopyWide(commandLine + 1, child->LaunchPath);
    CopyWide(commandLine + 1 + WideLength(child->LaunchPath), childArgument);
    for (i = 0; i < sizeof(startup); i++) ((BYTE *)&startup)[i] = 0;
    startup.cb = sizeof(startup);
    /* A copy left by an earlier run may be read-only (CopyFileW copies the
       source's attributes, and this program may itself be a read-only file):
       made writable before it is replaced, and the new copy too, so that it
       can be deleted at the end. */
    SetFileAttributesW(child->FilePath, FILE_ATTRIBUTE_NORMAL_);
    if (!CopyFileW(ownPath, child->FilePath, FALSE)) {
        ChildSetupFailure(child, "CopyFileW", GetLastError());
        return;
    }
    SetFileAttributesW(child->FilePath, FILE_ATTRIBUTE_NORMAL_);
    if (!CreateProcessW(child->LaunchPath, commandLine, NULL, NULL, FALSE, CREATE_NO_WINDOW_, NULL, NULL,
                        &startup, &child->Process)) {
        ChildSetupFailure(child, "CreateProcessW", GetLastError());
        DeleteFileW(child->FilePath);
        return;
    }
    child->Started = TRUE;
}

static void EndChild(CHILD *child)
{
    if (!child->Started) return;
    TerminateProcess(child->Process.hProcess, 0);
    WaitForSingleObject(child->Process.hProcess, CHILD_END_MS);
    CloseHandle(child->Process.hThread);
    CloseHandle(child->Process.hProcess);
    DeleteFileW(child->FilePath);
    child->Started = FALSE;
}

/* A copy that could not be started: its check fails, saying so. */
static BOOL ChildStarted(const CHILD *child, const char *check)
{
    if (child->Started) return TRUE;
    Verdict(FALSE, check);
    Emit(" (the copy could not be started) file="); EmitName(child->FileName, WideLength(child->FileName));
    Emit("\r\n");
    return FALSE;
}

/* A copy named by class 5 exactly as its file is named. */
static void ChildNameVerdict(const char *check, const BYTE *answer, const CHILD *child)
{
    if (!ChildStarted(child, check)) return;
    NameVerdict(check, FindProcess(answer, child->Process.dwProcessId), child->FileName,
                WideLength(child->FileName), FALSE);
}

/* The temporary folder's file system, for context. */
static void EmitFileSystem(const WCHAR *folder)
{
    WCHAR root[4], fileSystem[32];
    if (folder[0] == 0 || folder[1] != ':') return;
    root[0] = folder[0]; root[1] = ':'; root[2] = '\\'; root[3] = 0;
    if (!GetVolumeInformationW(root, NULL, 0, NULL, NULL, NULL, fileSystem, 32)) return;
    Emit("PNAMES: INFO temporary-folder-file-system=");
    EmitName(fileSystem, WideLength(fileSystem));
    Emit("\r\n");
}

void __stdcall start(void)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    static const WCHAR systemName[] = { 'S','y','s','t','e','m', 0 };
    HMODULE ntdll = GetModuleHandleW(ntdllName);
    PFN_NtQuerySystemInformation query =
        (PFN_NtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation");
    PFN_NtQueryInformationFile queryFile =
        (PFN_NtQueryInformationFile)GetProcAddress(ntdll, "NtQueryInformationFile");
    WCHAR ownPath[MAX_PATH], folder[PATH_CHARACTERS];
    BYTE *classic = NULL, *extended = NULL;
    DWORD classicBytes = 0, extendedBytes = 0, status, length, i;
    const WCHAR *argument = GetCommandLineW();

    /* A copy: wait, then end. */
    for (i = 0; argument[i] != 0; i++)
        if (argument[i] == 'c' && argument[i + 1] == 'h' && argument[i + 2] == 'i' && argument[i + 3] == 'l' &&
            argument[i + 4] == 'd' && argument[i + 5] == 0) {
            Sleep(CHILD_WAIT_MS);
            ExitProcess(0);
        }

    Emit("PNAMES: START\r\n");
    length = GetTempPathW(PATH_CHARACTERS, folder);
    if (query == NULL || GetModuleFileNameW(NULL, ownPath, MAX_PATH) == 0 || length == 0 ||
        length >= PATH_CHARACTERS) {
        Verdict(FALSE, "setup");
        Emit("\r\n");
        ExitProcess(1);
    }
    EmitFileSystem(folder);
    for (i = 0; i < CHILD_COUNT; i++) StartChild(&g_children[i], ownPath, folder);
    Sleep(CHILD_START_MS);

    /* class 5 */
    classic = QueryProcesses(query, SYSTEM_PROCESS_INFORMATION_CLASS, &classicBytes, &status);
    if (classic == NULL) {
        Verdict(FALSE, "class-5");
        Emit("\r\n");
    } else {
        const BYTE *idle = classic;
        const CHILD *child = &g_children[CASE_CHILD];
        DWORD named, violations;

        ChildNameVerdict("class-5-long-name", classic, &g_children[LONG_NAME_CHILD]);
        ChildNameVerdict("class-5-unicode-name", classic, &g_children[UNICODE_NAME_CHILD]);
        ChildNameVerdict("class-5-low-byte-name", classic, &g_children[LOW_BYTE_NAME_CHILD]);
        if (ChildStarted(child, "class-5-case")) {
            const BYTE *entry = FindProcess(classic, child->Process.dwProcessId);
            WCHAR fileSystemName[MAX_PATH];
            DWORD fileSystemCharacters = FileSystemFileName(queryFile, child->LaunchPath, fileSystemName, MAX_PATH);
            Emit("PNAMES: INFO case started-as=");
            EmitName(child->LaunchName, WideLength(child->LaunchName));
            Emit(" file="); EmitName(child->FileName, WideLength(child->FileName));
            Emit(" file-system-name=");
            if (fileSystemCharacters != 0) EmitName(fileSystemName, fileSystemCharacters); else Emit("(none)");
            Emit("\r\n");
            if (fileSystemCharacters == 0) {
                Verdict(FALSE, "class-5-case (the file system gave no name)");
                Emit("\r\n");
            } else {
                NameVerdict("class-5-case", entry, fileSystemName, fileSystemCharacters, FALSE);
            }
        }
        {
            DWORD ownStart = LastComponentStart(ownPath, WideLength(ownPath));
            NameVerdict("class-5-own-name", FindProcess(classic, GetCurrentProcessId()), ownPath + ownStart,
                        WideLength(ownPath) - ownStart, TRUE);
        }
        Verdict(ReadUlong(idle, PROCESS_UNIQUE_PROCESS_ID) == 0 &&
                *(const WCHAR *const *)(idle + PROCESS_IMAGE_NAME_BUFFER) == NULL, "class-5-idle-unnamed");
        Emit("\r\n");
        /* the System process: the entry after the idle process */
        NameVerdict("class-5-system", idle + ReadUlong(idle, PROCESS_NEXT_ENTRY_OFFSET), systemName,
                    WideLength(systemName), FALSE);
        violations = NameLayoutViolations(classic, classicBytes, THREAD_ENTRY_BYTES, &named);
        Verdict(violations == 0 && named > 0, "class-5-name-layout");
        Emit(" named="); EmitDecimal(named); Emit(" violations="); EmitDecimal(violations); Emit("\r\n");
    }

    /* class 57, against the class 5 answer just taken */
    extended = QueryProcesses(query, SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS, &extendedBytes, &status);
    if (extended == NULL || classic == NULL) {
        Verdict(FALSE, "class-57-names");
        Emit(" status="); EmitHex(status); Emit("\r\n");
    } else {
        DWORD named, violations = NameLayoutViolations(extended, extendedBytes, EXTENDED_THREAD_ENTRY_BYTES, &named);
        CompareExtendedNames(classic, extended);
        if (violations != 0) {
            Emit("PNAMES: INFO class-57 layout violations="); EmitDecimal(violations); Emit("\r\n");
        }
    }
    if (classic != NULL) VirtualFree(classic, 0, MEM_RELEASE_);
    if (extended != NULL) VirtualFree(extended, 0, MEM_RELEASE_);

    /* Toolhelp32: the long name and the name in other scripts */
    {
        static const int toolhelpChildren[2] = { LONG_NAME_CHILD, UNICODE_NAME_CHILD };
        static const char *const toolhelpChecks[2] = { "toolhelp-long-name", "toolhelp-unicode-name" };
        int k;
        for (k = 0; k < 2; k++) {
            const CHILD *child = &g_children[toolhelpChildren[k]];
            HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS_, 0);
            PROCESS_ENTRY_W entry;
            BOOL found = FALSE, ok = FALSE;
            entry.dwSize = sizeof(entry);
            if (child->Started && snapshot != INVALID_HANDLE_VALUE && Process32FirstW(snapshot, &entry)) {
                do {
                    if (entry.th32ProcessID != child->Process.dwProcessId) continue;
                    found = TRUE;
                    ok = SameName(entry.szExeFile, WideLength(entry.szExeFile), child->FileName,
                                  WideLength(child->FileName), FALSE);
                    break;
                } while (Process32NextW(snapshot, &entry));
            }
            if (snapshot != INVALID_HANDLE_VALUE) CloseHandle(snapshot);
            Verdict(found && ok, toolhelpChecks[k]);
            Emit(" szExeFile=");
            if (found) EmitName(entry.szExeFile, WideLength(entry.szExeFile)); else Emit("(not found)");
            Emit(" expected="); EmitName(child->FileName, WideLength(child->FileName));
            Emit("\r\n");
        }
    }

    for (i = 0; i < CHILD_COUNT; i++) EndChild(&g_children[i]);
    Emit("PNAMES: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
