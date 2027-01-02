/*===========================================================================
  shortnametest.c -- SHORTNAM.EXE: SetFileShortNameW / A, Windows XP's way to
                     give a file another 8.3 name.

  WHAT
  ----
    set         a new short name: the directory shows it, the file is found by it,
                and the long name, the file's contents and times stay; small letters
                become capitals; the same name again; the A form; a file whose long
                name is an 8.3 name itself; a name without letters; a directory;
    refused     names that are no 8.3 names; no name; a console handle; without
                DELETE access; without the right to write; without the privilege
                SeRestorePrivilege; another file's name, short or long; the second
                name of a file with two;
    others      the short names NTFS makes for other files are its own all the time;
    stress      for some time: several threads change the short names of their
                files, one looks whether every file is always there by its long
                name, others make files and remove them.

  The same answers on Windows XP SP3 and on Windows 2000 with ExWrapper. The
  folder for temporary files has to be on an NTFS volume ("INFO volume: NTFS 1").

  Usage:  SHORTNAM [SECONDS]     SECONDS: how long the stress lasts (20)
  Output: see testkit.h.
===========================================================================*/
#define TEST_NAME "SHORTNAM"
#include "testkit.h"

typedef struct {                                        /* WIN32_FIND_DATAW */
    DWORD Attributes, Created[2], Accessed[2], Written[2], SizeHigh, SizeLow, Reserved[2];
    WCHAR Name[260], ShortName[14];
} FOUND_FILE;

typedef BOOL    (WINAPI *SET_FILE_SHORT_NAME_W)(HANDLE file, LPCWSTR shortName);
typedef BOOL    (WINAPI *SET_FILE_SHORT_NAME_A)(HANDLE file, LPCSTR shortName);
typedef LONG    (WINAPI *RTL_ADJUST_PRIVILEGE)(ULONG privilege, BOOLEAN enable, BOOLEAN thread, BOOLEAN *wasEnabled);

__declspec(dllimport) DWORD  WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) BOOL   WINAPI CreateDirectoryW(LPCWSTR, PVOID);
__declspec(dllimport) BOOL   WINAPI RemoveDirectoryW(LPCWSTR);
__declspec(dllimport) BOOL   WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) HANDLE WINAPI FindFirstFileW(LPCWSTR, FOUND_FILE *);
__declspec(dllimport) BOOL   WINAPI FindNextFileW(HANDLE, FOUND_FILE *);
__declspec(dllimport) BOOL   WINAPI FindClose(HANDLE);
__declspec(dllimport) DWORD  WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) BOOL   WINAPI GetFileTime(HANDLE, PVOID created, PVOID accessed, PVOID written);
__declspec(dllimport) BOOL   WINAPI CreateHardLinkW(LPCWSTR newName, LPCWSTR name, PVOID security);
__declspec(dllimport) BOOL   WINAPI GetVolumeInformationW(LPCWSTR, LPWSTR, DWORD, DWORD *, DWORD *, DWORD *, LPWSTR, DWORD);

#define RESTORE_PRIVILEGE           18
#define BACKUP_SEMANTICS            0x02000000UL        /* FILE_FLAG_BACKUP_SEMANTICS */
#define FILE_IS_MISSING             0xFFFFFFFFUL
#define ERROR_ACCESS_DENIED_        5u
#define ERROR_INVALID_HANDLE_       6u
#define ERROR_BAD_LENGTH_           24u
#define ERROR_INVALID_PARAMETER_    87u
#define ERROR_ALREADY_EXISTS_       183u
#define ERROR_PRIVILEGE_NOT_HELD_   1314u

static SET_FILE_SHORT_NAME_W g_setShortNameW;
static SET_FILE_SHORT_NAME_A g_setShortNameA;
static RTL_ADJUST_PRIVILEGE  g_adjustPrivilege;
static WCHAR                 g_folder[TEST_PATH_CHARACTERS];        /* with its backslash */

static void PathOf(LPWSTR path, LPCWSTR name)
{
    path[0] = 0;
    AppendWide(path, g_folder);
    AppendWide(path, name);
}

static HANDLE Open(LPCWSTR name, DWORD access, DWORD disposition, DWORD flags)
{
    WCHAR path[TEST_PATH_CHARACTERS];
    PathOf(path, name);
    return CreateFileW(path, access, FILE_SHARE_ALL_, NULL, disposition, flags, NULL);
}

static HANDLE OpenToName(LPCWSTR name) { return Open(name, GENERIC_WRITE_ | DELETE_, OPEN_EXISTING_, BACKUP_SEMANTICS); }

static void MakeFile(LPCWSTR name)
{
    HANDLE file = Open(name, GENERIC_WRITE_, CREATE_ALWAYS_, 0);
    DWORD written;
    WriteFile(file, "contents", 8, &written, NULL);
    CloseHandle(file);
}

static void RemoveFile(LPCWSTR name)
{
    WCHAR path[TEST_PATH_CHARACTERS];
    PathOf(path, name);
    DeleteFileW(path);
}

static BOOL IsThere(LPCWSTR name)
{
    WCHAR path[TEST_PATH_CHARACTERS];
    PathOf(path, name);
    return GetFileAttributesW(path) != FILE_IS_MISSING;
}

/* What the directory says about a file; its short name is empty when it has none beside the long one. */
static BOOL Find(LPCWSTR name, FOUND_FILE *found)
{
    WCHAR path[TEST_PATH_CHARACTERS];
    HANDLE search;
    PathOf(path, name);
    search = FindFirstFileW(path, found);
    if (search == INVALID_HANDLE_VALUE) return FALSE;
    FindClose(search);
    return TRUE;
}

/* 0: done; else the error. */
static DWORD SetName(LPCWSTR name, LPCWSTR shortName)
{
    HANDLE file = OpenToName(name);
    DWORD error = 0;
    if (file == INVALID_HANDLE_VALUE) return GetLastError();
    SetLastError(0);
    if (!g_setShortNameW(file, shortName)) error = GetLastError();
    CloseHandle(file);
    return error;
}

static void CheckNames(LPCWSTR longName, LPCWSTR shortName, const char *what)
{
    FOUND_FILE found;
    BOOL isRight = Find(longName, &found) && IsSameWide(found.Name, longName) && IsSameWide(found.ShortName, shortName);
    Check(isRight && IsThere(shortName), "set", what, 0);
    if (!isRight) {
        char line[TEST_LINE_BYTES], *at = PutText(line, TEST_NAME ": INFO set: the directory says \"");
        at = PutWide(at, found.Name, 100);
        at = PutWide(PutText(at, "\" and \""), found.ShortName, 14);
        PutText(at, "\"\r\n");
        Say(line);
    }
}

/*---------------------------------------------------------------------------
  One after the other.
---------------------------------------------------------------------------*/
static void TestSetting(void)
{
    static const WCHAR kName[] = L"A long file name.text";
    LONGLONG timesBefore[3], timesAfter[3];
    FOUND_FILE before, after;
    HANDLE file;
    char contents[8];
    DWORD read = 0;

    MakeFile(kName);
    Find(kName, &before);
    file = Open(kName, GENERIC_READ_, OPEN_EXISTING_, 0);
    GetFileTime(file, &timesBefore[0], &timesBefore[1], &timesBefore[2]);
    CloseHandle(file);
    Sleep(50);
    CheckValue(SetName(kName, L"NEWNAME.TXT"), 0, "set", "a new short name");
    CheckNames(kName, L"NEWNAME.TXT", "both names are there");
    Check(!IsThere(before.ShortName), "set", "the former short name is not", 0);
    Find(kName, &after);
    file = Open(L"newname.txt", GENERIC_READ_, OPEN_EXISTING_, 0);
    Check(file != INVALID_HANDLE_VALUE, "set", "the file is opened by it", GetLastError());
    GetFileTime(file, &timesAfter[0], &timesAfter[1], &timesAfter[2]);
    Check(ReadFile(file, contents, 8, &read, NULL) && read == 8 && contents[0] == 'c' && contents[7] == 's', "set", "its contents", read);
    CloseHandle(file);
    Check(timesBefore[0] == timesAfter[0] && timesBefore[2] == timesAfter[2], "set", "when it was made and written", 0);
    Check(after.Attributes == before.Attributes, "set", "its attributes", after.Attributes);

    CheckValue(SetName(kName, L"small.let"), 0, "set", "small letters");
    CheckNames(kName, L"SMALL.LET", "they become capitals");
    CheckValue(SetName(kName, L"SMALL.LET"), 0, "set", "the same name again");
    CheckNames(kName, L"SMALL.LET", "it stays");
    CheckValue(SetName(kName, L"NOEXT"), 0, "set", "a name without an extension");
    CheckNames(kName, L"NOEXT", "there");
    CheckValue(SetName(kName, L"A~1.1_2"), 0, "set", "a name with signs");
    CheckNames(kName, L"A~1.1_2", "there");

    file = OpenToName(kName);
    SetLastError(0);
    Check(g_setShortNameA(file, "ansi.nam"), "set", "the A form", GetLastError());
    CheckNames(kName, L"ANSI.NAM", "there");
    Check(g_setShortNameW(file, L"ONCE.MOR"), "set", "twice by one handle", GetLastError());
    CloseHandle(file);
    CheckNames(kName, L"ONCE.MOR", "there");

    MakeFile(L"PLAIN.TXT");
    CheckValue(SetName(L"PLAIN.TXT", L"OTHER.TXT"), 0, "set", "a file whose name is an 8.3 name");
    CheckNames(L"PLAIN.TXT", L"OTHER.TXT", "it has two now");
    MakeFile(L"1234 5678.90 12");
    CheckValue(SetName(L"1234 5678.90 12", L"12345.678"), 0, "set", "a file without a letter in its name");
    CheckNames(L"1234 5678.90 12", L"12345.678", "both names are there");
    {
        static const WCHAR kAccents[] = { 0xE9, 't', 0xE9, ' ', 0x4E2D, 0x6587, '.', 0x3B1, 0x3B2, 0 };     /* French, Chinese, Greek */
        MakeFile(kAccents);
        CheckValue(SetName(kAccents, L"ACCENTS.TXT"), 0, "set", "a file with letters of other languages");
        CheckNames(kAccents, L"ACCENTS.TXT", "both names are there");
        RemoveFile(kAccents);
    }
    {
        WCHAR path[TEST_PATH_CHARACTERS];
        PathOf(path, L"A folder with a name");
        CreateDirectoryW(path, NULL);
        CheckValue(SetName(L"A folder with a name", L"FOLDER.X"), 0, "set", "a folder");
        CheckNames(L"A folder with a name", L"FOLDER.X", "both names are there");
        RemoveDirectoryW(path);
    }
    Check(SetName(kName, L"PLAIN.TXT") == ERROR_ALREADY_EXISTS_, "refused", "another file's long name", GetLastError());
    Check(SetName(kName, L"other.txt") == ERROR_ALREADY_EXISTS_, "refused", "another file's short name", GetLastError());
    CheckNames(kName, L"ONCE.MOR", "its own one stays");
    CheckNames(L"PLAIN.TXT", L"OTHER.TXT", "and the other file's");
    RemoveFile(kName);
    RemoveFile(L"PLAIN.TXT");
    RemoveFile(L"1234 5678.90 12");
}

static void TestRefusals(void)
{
    static const WCHAR kName[] = L"Refusing file.text";
    static const WCHAR kAccent[] = { 'A', 0xE9, '.', 'T', 'X', 'T', 0 };
    static const struct { LPCWSTR name; const char *what; } kWrongNames[] = {
        { L"NINELETTE.TXT", "nine letters" }, { L"NAME.TEXT", "four letters behind the dot" },
        { L"A B.TXT", "a blank" }, { L"A.B.C", "two dots" }, { L"A|B.TXT", "a bar" }, { L"A*.TXT", "an asterisk" },
        { L"A+B.TXT", "a plus sign" }, { L"A[B.TXT", "a bracket" }, { L".TXT", "nothing before the dot" },
        { L"A\\B.TXT", "a backslash" }, { kAccent, "an accent" },
    };
    FOUND_FILE before, after;
    BOOLEAN wasEnabled;
    HANDLE file;
    DWORD index;

    MakeFile(kName);
    Find(kName, &before);
    for (index = 0; index < sizeof(kWrongNames) / sizeof(kWrongNames[0]); index++)
        CheckValue(SetName(kName, kWrongNames[index].name), ERROR_INVALID_PARAMETER_, "refused", kWrongNames[index].what);
    CheckValue(SetName(kName, L""), ERROR_BAD_LENGTH_, "refused", "an empty name");
    file = OpenToName(kName);
    SetLastError(0);
    Check(!g_setShortNameW(file, NULL) && GetLastError() == ERROR_INVALID_PARAMETER_, "refused", "no name", GetLastError());
    CloseHandle(file);
    SetLastError(0);
    Check(!g_setShortNameW((HANDLE)(ULONG_PTR)0x13, L"A.B") && GetLastError() == ERROR_INVALID_HANDLE_, "refused", "a console's handle",
          GetLastError());
    SetLastError(0);
    Check(!g_setShortNameW((HANDLE)(ULONG_PTR)0x7FF8, L"A.B") && GetLastError() == ERROR_INVALID_HANDLE_, "refused", "no handle",
          GetLastError());

    file = Open(kName, GENERIC_WRITE_, OPEN_EXISTING_, BACKUP_SEMANTICS);
    SetLastError(0);
    Check(!g_setShortNameW(file, L"A.B") && GetLastError() == ERROR_ACCESS_DENIED_, "refused", "without DELETE access", GetLastError());
    CloseHandle(file);
    file = Open(kName, GENERIC_READ_ | DELETE_, OPEN_EXISTING_, BACKUP_SEMANTICS);
    SetLastError(0);
    Check(!g_setShortNameW(file, L"A.B") && GetLastError() == ERROR_PRIVILEGE_NOT_HELD_, "refused", "without the right to write",
          GetLastError());
    CloseHandle(file);
    g_adjustPrivilege(RESTORE_PRIVILEGE, FALSE, FALSE, &wasEnabled);
    CheckValue(SetName(kName, L"A.B"), ERROR_PRIVILEGE_NOT_HELD_, "refused", "without the privilege");
    g_adjustPrivilege(RESTORE_PRIVILEGE, TRUE, FALSE, &wasEnabled);
    Find(kName, &after);
    Check(IsSameWide(before.ShortName, after.ShortName) && IsSameWide(after.Name, kName), "refused", "the file has its names still", 0);

    /* A file with two names has one short name. */
    {
        WCHAR first[TEST_PATH_CHARACTERS], second[TEST_PATH_CHARACTERS];
        PathOf(first, kName);
        PathOf(second, L"Second name of it.text");
        if (CreateHardLinkW(second, first, NULL)) {
            CheckValue(SetName(L"Second name of it.text", L"SECOND.TXT"), ERROR_ALREADY_EXISTS_, "refused", "a file's second name");
            CheckValue(SetName(kName, L"FIRST.TXT"), 0, "set", "its first name");
            CheckNames(kName, L"FIRST.TXT", "both names are there");
            Check(IsThere(L"Second name of it.text"), "set", "and the second long one", 0);
            RemoveFile(L"Second name of it.text");
        } else {
            Check(FALSE, "refused", "a second name for a file", GetLastError());
        }
    }
    RemoveFile(kName);
}

/* NTFS's own short names: first letters, "~" and a number. */
static BOOL HasMadeShortName(LPCWSTR name)
{
    FOUND_FILE found;
    SIZE_T index;
    if (!Find(name, &found)) return FALSE;
    for (index = 0; found.ShortName[index] != 0; index++)
        if (found.ShortName[index] == '~') return TRUE;
    return FALSE;
}

static void TestOthers(void)
{
    MakeFile(L"Before the change.text");
    Check(HasMadeShortName(L"Before the change.text"), "others", "NTFS makes short names", 0);
    SetName(L"Before the change.text", L"CHANGED.TXT");
    MakeFile(L"After the change.text");
    Check(HasMadeShortName(L"After the change.text"), "others", "and still does", 0);
    MakeFile(L"EIGHT.TXT");
    {
        FOUND_FILE found;
        Check(Find(L"EIGHT.TXT", &found) && found.ShortName[0] == 0, "others", "but not for an 8.3 name", 0);
    }
    RemoveFile(L"Before the change.text");
    RemoveFile(L"After the change.text");
    RemoveFile(L"EIGHT.TXT");
}

/*---------------------------------------------------------------------------
  All at once.
---------------------------------------------------------------------------*/
#define NAMING_THREADS      4
#define FILES_OF_THREAD     4
#define MAKING_THREADS      2

static DWORD         g_stressEnd;
static LONG volatile g_named, g_wrongNames, g_errors, g_anError, g_missing, g_looks, g_made, g_wrongMade;

static BOOL IsStressOver(void) { return (LONG)(GetTickCount() - g_stressEnd) >= 0; }

static void NameOfStressFile(LPWSTR name, DWORD thread, DWORD file)
{
    name[0] = 0;
    AppendWide(name, L"Stress file of thread ");
    AppendWideNumber(name, thread);
    AppendWide(name, L" number ");
    AppendWideNumber(name, file);
    AppendWide(name, L".text");
}

static DWORD WINAPI NameFiles(PVOID parameter)
{
    DWORD thread = (DWORD)(ULONG_PTR)parameter, round;
    for (round = 0; !IsStressOver(); round++) {
        WCHAR name[80], shortName[20];
        FOUND_FILE found;
        NameOfStressFile(name, thread, round % FILES_OF_THREAD);
        shortName[0] = (WCHAR)('A' + thread);
        shortName[1] = 0;
        AppendWideNumber(shortName, round % 100000);
        AppendWide(shortName, L".NAM");
        {
            DWORD error = SetName(name, shortName);
            if (error != 0) { InterlockedIncrement(&g_errors); g_anError = (LONG)error; continue; }
        }
        if (!Find(name, &found) || !IsSameWide(found.Name, name) || !IsSameWide(found.ShortName, shortName))
            InterlockedIncrement(&g_wrongNames);
        InterlockedIncrement(&g_named);
    }
    return 0;
}

static DWORD WINAPI LookForFiles(PVOID parameter)
{
    DWORD turn;
    (void)parameter;
    for (turn = 0; !IsStressOver(); turn++) {
        WCHAR name[80];
        NameOfStressFile(name, turn % NAMING_THREADS, turn / NAMING_THREADS % FILES_OF_THREAD);
        if (!IsThere(name)) InterlockedIncrement(&g_missing);
        InterlockedIncrement(&g_looks);
    }
    return 0;
}

static DWORD WINAPI MakeFiles(PVOID parameter)
{
    DWORD thread = (DWORD)(ULONG_PTR)parameter, round;
    for (round = 0; !IsStressOver(); round++) {
        WCHAR name[80];
        name[0] = 0;
        AppendWide(name, L"Made by another thread ");
        AppendWideNumber(name, thread);
        AppendWide(name, L" ");
        AppendWideNumber(name, round % 50);
        AppendWide(name, L".document");
        MakeFile(name);
        if (!HasMadeShortName(name)) InterlockedIncrement(&g_wrongMade);
        RemoveFile(name);
        InterlockedIncrement(&g_made);
    }
    return 0;
}

static void TestUnderStress(DWORD seconds)
{
    HANDLE threads[NAMING_THREADS + 1 + MAKING_THREADS];
    DWORD count = 0, index, file, waited;
    WCHAR name[80];

    for (index = 0; index < NAMING_THREADS; index++)
        for (file = 0; file < FILES_OF_THREAD; file++) { NameOfStressFile(name, index, file); MakeFile(name); }
    g_stressEnd = GetTickCount() + seconds * 1000;
    for (index = 0; index < NAMING_THREADS; index++) threads[count++] = CreateThread(NULL, 0, NameFiles, (PVOID)(ULONG_PTR)index, 0, NULL);
    threads[count++] = CreateThread(NULL, 0, LookForFiles, NULL, 0, NULL);
    for (index = 0; index < MAKING_THREADS; index++) threads[count++] = CreateThread(NULL, 0, MakeFiles, (PVOID)(ULONG_PTR)index, 0, NULL);
    waited = WaitForMultipleObjects(count, threads, TRUE, (seconds + 60) * 1000);
    for (index = 0; index < count; index++) CloseHandle(threads[index]);
    Check(waited < count, "stress", "the threads have ended", waited);
    Check(g_named > 0, "stress", "short names set", (DWORD)g_named);
    Info("stress", "files looked for", (DWORD)g_looks);
    Info("stress", "files made by others", (DWORD)g_made);
    CheckValue((DWORD)g_errors, 0, "stress", "short names that could not be set");
    if (g_errors != 0) Info("stress", "one of the errors", (DWORD)g_anError);
    CheckValue((DWORD)g_wrongNames, 0, "stress", "files with wrong names");
    CheckValue((DWORD)g_missing, 0, "stress", "files that were not there");
    CheckValue((DWORD)g_wrongMade, 0, "stress", "other files without a short name of NTFS's");
    for (index = 0; index < NAMING_THREADS; index++)
        for (file = 0; file < FILES_OF_THREAD; file++) { NameOfStressFile(name, index, file); RemoveFile(name); }
}

void __stdcall start(void)
{
    WCHAR fileSystem[20], root[4];
    DWORD seconds = WideToNumber(TestArguments());
    BOOLEAN wasEnabled;
    BOOL isNtfs;

    g_setShortNameW = (SET_FILE_SHORT_NAME_W)Routine(L"kernel32.dll", "SetFileShortNameW");
    g_setShortNameA = (SET_FILE_SHORT_NAME_A)Routine(L"kernel32.dll", "SetFileShortNameA");
    g_adjustPrivilege = (RTL_ADJUST_PRIVILEGE)Routine(L"ntdll.dll", "RtlAdjustPrivilege");
    if (g_testsFailed != 0) ExitProcess(TestResult());
    g_adjustPrivilege(RESTORE_PRIVILEGE, TRUE, FALSE, &wasEnabled);

    GetTempPathW(TEST_PATH_CHARACTERS, g_folder);
    root[0] = g_folder[0]; root[1] = ':'; root[2] = '\\'; root[3] = 0;
    isNtfs = GetVolumeInformationW(root, NULL, 0, NULL, NULL, NULL, fileSystem, 20) && IsSameWide(fileSystem, L"NTFS");
    Info("volume", "NTFS", isNtfs);
    AppendWide(g_folder, L"Short names ");
    AppendWideNumber(g_folder, GetCurrentProcessId());
    CreateDirectoryW(g_folder, NULL);
    AppendWide(g_folder, L"\\");
    if (isNtfs) {
        TestSetting();
        TestRefusals();
        TestOthers();
        TestUnderStress(seconds != 0 ? seconds : 20);
    } else {
        MakeFile(L"A file.text");
        CheckValue(SetName(L"A file.text", L"SHORT.TXT"), ERROR_INVALID_PARAMETER_, "refused", "a volume that is not NTFS");
        RemoveFile(L"A file.text");
    }
    g_folder[WideLength(g_folder) - 1] = 0;
    Check(RemoveDirectoryW(g_folder), "volume", "the folder is empty again", GetLastError());
    ExitProcess(TestResult());
}
