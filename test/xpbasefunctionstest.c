/*===========================================================================
  xpbasefunctionstest.c -- XPBASEFN.EXE: functions of ntdll and kernel32 that
                           Windows XP, Windows Server 2003 or Windows Vista have
                           and Windows 2000 does not.

  WHAT
  ----
    bootstatus   RtlLockBootStatusData, RtlGetSetBootStatusData,
                 RtlUnlockBootStatusData, RtlCreateBootStatusDataFile: each item,
                 each error, the lock, and that this start of Windows is known to
                 have succeeded;
    strings      RtlDuplicateUnicodeString: every flag with every kind of source;
    statuses     RtlNtStatusToDosErrorNoTeb: all statuses at once, by a checksum
                 that Windows XP SP3 gives, and the thread's last status as it was;
    callouts     RtlIsThreadWithinLoaderCallout and RtlDllShutdownInProgress in a
                 DLL's entry point (CALLOUT.DLL, beside this program): for each
                 reason, after a LoadLibrary inside it, on another thread
                 meanwhile, at the end of a process;
    environment  SetEnvironmentStringsW / A, NeedCurrentDirectoryForExePathW / A
                 (Windows XP has none of them: skipped there);
    cache        BaseCheckAppcompatCache and the functions around it: what is
                 known, what is never asked, a file that changes, a layer the user
                 has chosen, the oldest of 97, the registry's copy, a cache that is
                 busy, and many threads in two processes at once.

  The same answers on Windows XP SP3 and on Windows 2000 with ExWrapper.

  Usage:  XPBASEFN [SECONDS]    SECONDS: how long the threads work (10)
  The program starts itself with "/end <mapping>" and "/cache <seconds>".
  Output: see testkit.h.
===========================================================================*/
#define TEST_NAME "XPBASEFN"
#include "testkit.h"
#include "xpbasefunctionstest.h"

typedef HANDLE HKEY;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } NT_TEXT;

__declspec(dllimport) DWORD  WINAPI GetEnvironmentVariableW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) BOOL   WINAPI SetEnvironmentVariableW(LPCWSTR, LPCWSTR);
__declspec(dllimport) LPWSTR WINAPI GetEnvironmentStringsW(void);
__declspec(dllimport) int    WINAPI MultiByteToWideChar(UINT, DWORD, LPCSTR, int, LPWSTR, int);
__declspec(dllimport) DWORD  WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) UINT   WINAPI GetWindowsDirectoryW(LPWSTR, UINT);
__declspec(dllimport) BOOL   WINAPI CreateDirectoryW(LPCWSTR, PVOID);
__declspec(dllimport) BOOL   WINAPI RemoveDirectoryW(LPCWSTR);
__declspec(dllimport) BOOL   WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) DWORD  WINAPI SetFilePointer(HANDLE, LONG, LONG *, DWORD);
__declspec(dllimport) UINT   WINAPI GetDriveTypeW(LPCWSTR);
__declspec(dllimport) HANDLE WINAPI OpenMutexW(DWORD, BOOL, LPCWSTR);
__declspec(dllimport) BOOL   WINAPI ReleaseMutex(HANDLE);
__declspec(dllimport) HANDLE WINAPI CreateFileMappingW(HANDLE, PVOID, DWORD, DWORD, DWORD, LPCWSTR);
__declspec(dllimport) HANDLE WINAPI OpenFileMappingW(DWORD, BOOL, LPCWSTR);
__declspec(dllimport) PVOID  WINAPI MapViewOfFile(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
__declspec(dllimport) BOOL   WINAPI UnmapViewOfFile(LPCVOID);
__declspec(dllimport) BOOL   WINAPI GetExitCodeThread(HANDLE, DWORD *);
__declspec(dllimport) LONG   WINAPI RegCreateKeyExW(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HKEY *, DWORD *);
__declspec(dllimport) LONG   WINAPI RegOpenKeyExW(HKEY, LPCWSTR, DWORD, DWORD, HKEY *);
__declspec(dllimport) LONG   WINAPI RegSetValueExW(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG   WINAPI RegQueryValueExW(HKEY, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG   WINAPI RegDeleteValueW(HKEY, LPCWSTR);
__declspec(dllimport) LONG   WINAPI RegCloseKey(HKEY);

#define CURRENT_USER                ((HKEY)(ULONG_PTR)0x80000001)
#define LOCAL_MACHINE               ((HKEY)(ULONG_PTR)0x80000002)
#define KEY_READ_ONLY               0x00020019UL
#define KEY_READ_WRITE              0x0002001FUL
#define HEAP_ZERO                   0x00000008UL

#define STATUS_INVALID_PARAMETER_   0xC000000DUL
#define STATUS_BUFFER_TOO_SMALL_    0xC0000023UL
#define STATUS_OBJECT_NAME_COLLISION_ 0xC0000035UL
#define STATUS_SHARING_VIOLATION_   0xC0000043UL
#define STATUS_REVISION_MISMATCH_   0xC0000059UL
#define STATUS_NAME_TOO_LONG_       0xC0000106UL
#define ERROR_INVALID_PARAMETER_    87u

/* RtlNtStatusToDosErrorNoTeb over the ranges of TestStatuses, measured on Windows XP SP3. */
#define STATUS_CHECKSUM_OF_WINDOWS_XP   0x57FC4662u

/*---------------------------------------------------------------------------
  The boot status.
---------------------------------------------------------------------------*/
typedef NTSTATUS (WINAPI *RTL_LOCK_BOOT_STATUS)(HANDLE *file);
typedef VOID     (WINAPI *RTL_UNLOCK_BOOT_STATUS)(HANDLE file);
typedef NTSTATUS (WINAPI *RTL_GET_SET_BOOT_STATUS)(HANDLE file, BOOLEAN isRead, ULONG item, PVOID buffer, ULONG length, ULONG *returned);
typedef NTSTATUS (WINAPI *RTL_CREATE_BOOT_STATUS)(void);

#define BOOT_ITEMS  6

static void TestBootStatus(void)
{
    static const struct { ULONG length; const char *what; } kItems[BOOT_ITEMS] = {
        { 4, "the version" }, { 4, "the kind of Windows" }, { 1, "the recovery menu" }, { 1, "its seconds" },
        { 1, "the start succeeded" }, { 1, "the session ended with a shutdown" }
    };
    RTL_LOCK_BOOT_STATUS lock = (RTL_LOCK_BOOT_STATUS)Routine(L"ntdll.dll", "RtlLockBootStatusData");
    RTL_UNLOCK_BOOT_STATUS unlock = (RTL_UNLOCK_BOOT_STATUS)Routine(L"ntdll.dll", "RtlUnlockBootStatusData");
    RTL_GET_SET_BOOT_STATUS getSet = (RTL_GET_SET_BOOT_STATUS)Routine(L"ntdll.dll", "RtlGetSetBootStatusData");
    RTL_CREATE_BOOT_STATUS create = (RTL_CREATE_BOOT_STATUS)Routine(L"ntdll.dll", "RtlCreateBootStatusDataFile");
    ULONG values[BOOT_ITEMS], item, returned, number;
    HANDLE file = NULL, second = (HANDLE)(ULONG_PTR)1;
    BYTE buffer[16];

    if (lock == NULL || unlock == NULL || getSet == NULL || create == NULL) return;
    CheckValue((DWORD)create(), STATUS_OBJECT_NAME_COLLISION_, "bootstatus", "the file is there already");
    if (!Check(lock(&file) == 0 && file != NULL, "bootstatus", "locked", 0)) return;
    CheckValue((DWORD)lock(&second), STATUS_SHARING_VIOLATION_, "bootstatus", "a second lock meanwhile");
    Check(second == NULL, "bootstatus", "it gives no handle", 0);

    for (item = 0; item < BOOT_ITEMS; item++) {
        returned = 99;
        values[item] = 0;
        number = (ULONG)getSet(file, TRUE, item, &values[item], sizeof(values[item]), &returned);
        Check(number == 0 && returned == kItems[item].length, "bootstatus", kItems[item].what, values[item]);
        if (kItems[item].length == 4)
            CheckValue((DWORD)getSet(file, TRUE, item, buffer, 3, &returned), STATUS_BUFFER_TOO_SMALL_, "bootstatus", "a buffer too short");
    }
    CheckValue(values[0], 12, "bootstatus", "the version is");
    Check(values[1] >= 1 && values[1] <= 3, "bootstatus", "the kind is one of three", values[1]);
    CheckValue(values[4], 1, "bootstatus", "this start has succeeded");
    CheckValue(values[5], 0, "bootstatus", "and no shutdown yet");
    CheckValue((DWORD)getSet(file, TRUE, 2, buffer, 0, NULL), STATUS_BUFFER_TOO_SMALL_, "bootstatus", "no buffer");
    CheckValue((DWORD)getSet(file, TRUE, BOOT_ITEMS, buffer, sizeof(buffer), NULL), STATUS_INVALID_PARAMETER_, "bootstatus", "no such item");

    number = 77;
    returned = 99;
    CheckValue((DWORD)getSet(file, FALSE, 3, &number, sizeof(number), &returned), 0, "bootstatus", "an item written from a longer buffer");
    CheckValue(returned, 1, "bootstatus", "its length");
    number = 0;
    getSet(file, TRUE, 3, &number, sizeof(number), NULL);
    CheckValue(number, 77, "bootstatus", "read again");
    getSet(file, FALSE, 3, &values[3], 1, NULL);

    /* A file of an earlier version has fewer items. */
    number = 8;
    CheckValue((DWORD)getSet(file, FALSE, 0, &number, 4, NULL), 0, "bootstatus", "an earlier version");
    CheckValue((DWORD)getSet(file, TRUE, 2, buffer, 1, NULL), STATUS_REVISION_MISMATCH_, "bootstatus", "without the recovery menu");
    CheckValue((DWORD)getSet(file, TRUE, 1, &number, 4, NULL), 0, "bootstatus", "but with the kind of Windows");
    getSet(file, FALSE, 0, &values[0], 4, NULL);
    unlock(file);

    CheckValue((DWORD)lock(&file), 0, "bootstatus", "locked again");
    number = 0;
    getSet(file, TRUE, 3, &number, 1, NULL);
    CheckValue(number, values[3], "bootstatus", "everything is as it was");
    unlock(file);
}

/*---------------------------------------------------------------------------
  Strings and statuses.
---------------------------------------------------------------------------*/
typedef NTSTATUS (WINAPI *RTL_DUPLICATE_STRING)(ULONG flags, const NT_TEXT *source, NT_TEXT *copy);
typedef VOID     (WINAPI *RTL_FREE_STRING)(NT_TEXT *text);
typedef ULONG    (WINAPI *RTL_STATUS_TO_ERROR)(NTSTATUS status);

static void TestStrings(void)
{
    RTL_DUPLICATE_STRING duplicate = (RTL_DUPLICATE_STRING)Routine(L"ntdll.dll", "RtlDuplicateUnicodeString");
    RTL_FREE_STRING freeString = (RTL_FREE_STRING)Routine(L"ntdll.dll", "RtlFreeUnicodeString");
    static WCHAR text[] = { 'a', 'b', 0xE9, 0x4E2D, 'X', 0 };
    static const NT_TEXT kSources[] = {
        { 8, 12, text }, { 0, 12, text }, { 0, 0, NULL }, { 7, 12, text }, { 8, 6, text }, { 8, 8, NULL }, { 0, 2, NULL }
    };
    static const char *const kWhat[] = {
        "a text", "an empty one with a buffer", "an empty one", "an odd length", "longer than its buffer", "no buffer", "no buffer, but a size"
    };
    /* For the flags 0, 1, 2, 3 and 4: the status; then the copy's length, size and whether it has a buffer. */
    static const DWORD kStatuses[][5] = {
        { 0, 0, STATUS_INVALID_PARAMETER_, 0, STATUS_INVALID_PARAMETER_ },
        { 0, 0, STATUS_INVALID_PARAMETER_, 0, STATUS_INVALID_PARAMETER_ },
        { 0, 0, STATUS_INVALID_PARAMETER_, 0, STATUS_INVALID_PARAMETER_ },
        { STATUS_INVALID_PARAMETER_, STATUS_INVALID_PARAMETER_, STATUS_INVALID_PARAMETER_, STATUS_INVALID_PARAMETER_, STATUS_INVALID_PARAMETER_ },
        { STATUS_INVALID_PARAMETER_, STATUS_INVALID_PARAMETER_, STATUS_INVALID_PARAMETER_, STATUS_INVALID_PARAMETER_, STATUS_INVALID_PARAMETER_ },
        { STATUS_INVALID_PARAMETER_, STATUS_INVALID_PARAMETER_, STATUS_INVALID_PARAMETER_, STATUS_INVALID_PARAMETER_, STATUS_INVALID_PARAMETER_ },
        { STATUS_INVALID_PARAMETER_, STATUS_INVALID_PARAMETER_, STATUS_INVALID_PARAMETER_, STATUS_INVALID_PARAMETER_, STATUS_INVALID_PARAMETER_ },
    };
    static const USHORT kSizes[][4] = { { 8, 10, 0, 10 }, { 0, 0, 0, 2 }, { 0, 0, 0, 2 } };
    ULONG source, flags;
    NT_TEXT longest, copy;

    if (duplicate == NULL || freeString == NULL) return;
    for (source = 0; source < sizeof(kSources) / sizeof(kSources[0]); source++) {
        DWORD wrong = 0;
        for (flags = 0; flags < 5; flags++) {
            NTSTATUS status;
            copy.Length = copy.MaximumLength = 0x1111;
            copy.Buffer = (PWSTR)(ULONG_PTR)0x2222;
            status = duplicate(flags, &kSources[source], &copy);
            if ((DWORD)status != kStatuses[source][flags]) { wrong |= 1u << flags; continue; }
            if (status < 0) { if (copy.Length != 0x1111 || copy.Buffer != (PWSTR)(ULONG_PTR)0x2222) wrong |= 0x100u << flags; continue; }
            if (copy.Length != kSources[source].Length || copy.MaximumLength != kSizes[source][flags] ||
                (copy.Buffer != NULL) != (copy.MaximumLength != 0)) wrong |= 0x10000u << flags;
            if (copy.Length == 8 && (copy.Buffer[0] != 'a' || copy.Buffer[2] != 0xE9 || copy.Buffer[3] != 0x4E2D ||
                                     (copy.MaximumLength == 10 && copy.Buffer[4] != 0))) wrong |= 0x1000000u << flags;
            if (copy.Length == 0 && copy.Buffer != NULL && copy.Buffer[0] != 0) wrong |= 0x1000000u << flags;
            freeString(&copy);
        }
        Check(wrong == 0, "strings", kWhat[source], wrong);
    }
    copy.Buffer = NULL;
    CheckValue((DWORD)duplicate(1, NULL, &copy), 0, "strings", "no source");
    Check(copy.Length == 0 && copy.MaximumLength == 0 && copy.Buffer == NULL, "strings", "it is an empty one", copy.MaximumLength);
    CheckValue((DWORD)duplicate(0, &kSources[0], NULL), STATUS_INVALID_PARAMETER_, "strings", "no place for the copy");
    longest.Buffer = (PWSTR)HeapAlloc(GetProcessHeap(), HEAP_ZERO, 0x10000);
    longest.Length = longest.MaximumLength = 0xFFFE;
    CheckValue((DWORD)duplicate(1, &longest, &copy), STATUS_NAME_TOO_LONG_, "strings", "the longest one and its NUL");
    CheckValue((DWORD)duplicate(0, &longest, &copy), 0, "strings", "the longest one without");
    CheckValue(copy.MaximumLength, 0xFFFE, "strings", "its size");
    freeString(&copy);
    HeapFree(GetProcessHeap(), 0, longest.Buffer);
}

static DWORD ThreadBlockWord(DWORD offset)
{
    DWORD value;
    __asm__ volatile ("movl %%fs:(%1), %0" : "=r"(value) : "r"(offset));
    return value;
}

static void TestStatuses(void)
{
    static const struct { DWORD first, last; } kRanges[] = {
        { 0x00000000, 0x00000200 }, { 0x00010000, 0x00010010 }, { 0x40000000, 0x40000100 }, { 0x80000000, 0x80000100 },
        { 0x40000360, 0x40000380 }, { 0x80090300, 0x80090350 }, { 0x80092000, 0x80092020 }, { 0x80096000, 0x80096010 }, { 0x80100000, 0x80100070 }, { 0x80130000, 0x80130010 }, { 0xC0000000, 0xC0000400 },
        { 0xC0009800, 0xC0009900 }, { 0xC0010000, 0xC0010020 }, { 0xC0020000, 0xC0020100 }, { 0xC0030000, 0xC0030100 },
        { 0xC0070000, 0xC0070010 }, { 0xC00A0000, 0xC00A0060 }, { 0xC0130000, 0xC0130030 }, { 0xC0140000, 0xC0140030 },
        { 0xC0150000, 0xC0150020 }, { 0xD0000000, 0xD0000100 }, { 0x20000000, 0x20000010 }, { 0xE0000001, 0xE0000010 },
    };
    RTL_STATUS_TO_ERROR toErrorNoTeb = (RTL_STATUS_TO_ERROR)Routine(L"ntdll.dll", "RtlNtStatusToDosErrorNoTeb");
    RTL_STATUS_TO_ERROR toError = (RTL_STATUS_TO_ERROR)Routine(L"ntdll.dll", "RtlNtStatusToDosError");
    DWORD range, status, checksum = 2166136261u, changed = 0;
    enum { LAST_STATUS = 0xBF4 };                       /* TEB.LastStatusValue */

    if (toErrorNoTeb == NULL || toError == NULL) return;
    toError((NTSTATUS)0xC0000022);
    CheckValue(ThreadBlockWord(LAST_STATUS), 0xC0000022, "statuses", "RtlNtStatusToDosError keeps the status");
    for (range = 0; range < sizeof(kRanges) / sizeof(kRanges[0]); range++)
        for (status = kRanges[range].first; status != kRanges[range].last; status++) {
            checksum = (checksum ^ toErrorNoTeb((NTSTATUS)status)) * 16777619u;
            if (ThreadBlockWord(LAST_STATUS) != 0xC0000022) changed++;
        }
    CheckValue(changed, 0, "statuses", "the other one never does");
    CheckValue(checksum, STATUS_CHECKSUM_OF_WINDOWS_XP, "statuses", "the errors of all statuses, as on Windows XP");
    CheckValue(toErrorNoTeb((NTSTATUS)0xC0000364), 1260, "statuses", "one that only Windows XP knows");
}

/*---------------------------------------------------------------------------
  A DLL's entry point.
---------------------------------------------------------------------------*/
typedef BOOLEAN (WINAPI *ASK)(void);
static ASK           g_isWithinCallout, g_isShuttingDown;
static HMODULE       g_calloutDll;
static LONG volatile g_otherThreadsAnswer = 99;

static DWORD WINAPI DoNothing(PVOID parameter) { (void)parameter; return 0; }

/* Waits until the DLL is starting on the other thread. */
static DWORD WINAPI AskMeanwhile(PVOID parameter)
{
    HANDLE *events = (HANDLE *)parameter;
    WaitForSingleObject(events[0], 30000);
    g_otherThreadsAnswer = g_isWithinCallout();
    SetEvent(events[1]);
    return 0;
}

static void PathBesideMe(LPWSTR path, LPCWSTR name)
{
    SIZE_T length;
    GetModuleFileNameW(NULL, path, TEST_PATH_CHARACTERS);
    for (length = WideLength(path); length != 0 && path[length - 1] != '\\'; length--) { }
    path[length] = 0;
    AppendWide(path, name);
}

static void TestCallouts(void)
{
    WCHAR path[TEST_PATH_CHARACTERS], arguments[60];
    CALLOUT_ANSWERS_ROUTINE answersRoutine;
    CALLOUT_ANSWERS answers, *shared;
    HANDLE events[2], thread, mapping, process;

    g_isWithinCallout = (ASK)Routine(L"ntdll.dll", "RtlIsThreadWithinLoaderCallout");
    g_isShuttingDown = (ASK)Routine(L"ntdll.dll", "RtlDllShutdownInProgress");
    if (g_isWithinCallout == NULL || g_isShuttingDown == NULL) return;
    Check(!g_isWithinCallout(), "callouts", "the program itself is not within one", 0);
    Check(!g_isShuttingDown(), "callouts", "and is not ending", 0);

    /* Loaded while another thread asks. */
    events[0] = CreateEventW(NULL, TRUE, FALSE, CALLOUT_INSIDE_EVENT);
    events[1] = CreateEventW(NULL, TRUE, FALSE, CALLOUT_GO_ON_EVENT);
    thread = CreateThread(NULL, 0, AskMeanwhile, events, 0, NULL);
    Sleep(200);                                         /* its own DLL_THREAD_ATTACH is over */
    PathBesideMe(path, L"CALLOUT.DLL");
    g_calloutDll = LoadLibraryW(path);
    WaitForSingleObject(thread, 30000);
    CloseHandle(thread);
    CloseHandle(events[0]);
    CloseHandle(events[1]);
    if (!Check(g_calloutDll != NULL, "callouts", "CALLOUT.DLL is loaded", GetLastError())) return;
    answersRoutine = (CALLOUT_ANSWERS_ROUTINE)GetProcAddress(g_calloutDll, "CalloutAnswers");
    memset(&answers, 0, sizeof(answers));
    CheckValue(answersRoutine(NULL)->WithinCallout[CALLOUT_PROCESS_ATTACH], 1, "callouts", "a DLL that is loaded");
    CheckValue(answersRoutine(NULL)->AfterNestedLoad, 1, "callouts", "after it has loaded another one");
    CheckValue(answersRoutine(NULL)->AfterNestedFree, 1, "callouts", "and freed it");
    CheckValue((DWORD)g_otherThreadsAnswer, 0, "callouts", "another thread meanwhile");
    CheckValue(answersRoutine(NULL)->ShuttingDown[CALLOUT_PROCESS_ATTACH], 0, "callouts", "the process is not ending");
    Check(!g_isWithinCallout(), "callouts", "it is over when LoadLibrary returns", 0);

    thread = CreateThread(NULL, 0, DoNothing, NULL, 0, NULL);
    WaitForSingleObject(thread, 30000);
    CloseHandle(thread);
    Check(answersRoutine(NULL)->Calls[CALLOUT_THREAD_ATTACH] != 0, "callouts", "a thread came", 0);
    CheckValue(answersRoutine(NULL)->WithinCallout[CALLOUT_THREAD_ATTACH], 0, "callouts", "a thread that comes");
    CheckValue(answersRoutine(NULL)->WithinCallout[CALLOUT_THREAD_DETACH], 0, "callouts", "a thread that goes");
    CheckValue(answersRoutine(NULL)->ShuttingDown[CALLOUT_THREAD_DETACH], 0, "callouts", "that is not the end of the process");
    answersRoutine(&answers);
    FreeLibrary(g_calloutDll);
    CheckValue(answers.Calls[CALLOUT_PROCESS_DETACH], 1, "callouts", "the DLL is freed");
    CheckValue(answers.WithinCallout[CALLOUT_PROCESS_DETACH], 0, "callouts", "a DLL that is freed");
    CheckValue(answers.ShuttingDown[CALLOUT_PROCESS_DETACH], 0, "callouts", "that is not the end of the process, either");

    /* The end of a process. */
    mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, 4 /* PAGE_READWRITE */, 0, sizeof(*shared), L"ExWCalloutAnswers");
    shared = (CALLOUT_ANSWERS *)MapViewOfFile(mapping, 2 /* FILE_MAP_WRITE */, 0, 0, 0);
    arguments[0] = 0;
    AppendWide(arguments, L"/end");
    process = StartMyself(arguments);
    WaitForSingleObject(process, 60000);
    CloseHandle(process);
    CheckValue(shared->WithinCallout[CALLOUT_PROCESS_ATTACH], 1, "callouts", "the other process: a DLL that is loaded");
    CheckValue(shared->Calls[CALLOUT_PROCESS_DETACH], 1, "callouts", "it has ended");
    CheckValue(shared->ShuttingDown[CALLOUT_PROCESS_DETACH], 1, "callouts", "the end of a process");
    CheckValue(shared->WithinCallout[CALLOUT_PROCESS_DETACH], 0, "callouts", "is not within a callout");
    UnmapViewOfFile(shared);
    CloseHandle(mapping);
}

/* "/end": a process whose end is looked at. */
static void EndWithDll(void)
{
    WCHAR path[TEST_PATH_CHARACTERS];
    HANDLE mapping = OpenFileMappingW(2, FALSE, L"ExWCalloutAnswers");
    CALLOUT_ANSWERS *shared = (CALLOUT_ANSWERS *)MapViewOfFile(mapping, 2, 0, 0, 0);
    HMODULE dll;
    PathBesideMe(path, L"CALLOUT.DLL");
    dll = LoadLibraryW(path);
    if (dll != NULL && shared != NULL) ((CALLOUT_ANSWERS_ROUTINE)GetProcAddress(dll, "CalloutAnswers"))(shared);
    ExitProcess(0);
}

/*---------------------------------------------------------------------------
  The environment.
---------------------------------------------------------------------------*/
typedef BOOL (WINAPI *SET_STRINGS_W)(LPWSTR strings);
typedef BOOL (WINAPI *SET_STRINGS_A)(LPSTR strings);
typedef BOOL (WINAPI *NEED_DIRECTORY_W)(LPCWSTR name);
typedef BOOL (WINAPI *NEED_DIRECTORY_A)(LPCSTR name);

static BOOL IsVariable(LPCWSTR name, LPCWSTR expected)
{
    WCHAR value[100];
    value[0] = 0;
    return GetEnvironmentVariableW(name, value, 100) != 0 && IsSameWide(value, expected);
}

static SIZE_T BlockLength(LPCWSTR strings)              /* with its last NUL */
{
    SIZE_T length = 0;
    while (strings[length] != 0) length += WideLength(strings + length) + 1;
    return length + 1;
}

static DWORD         g_environmentEnd;
static SET_STRINGS_W g_setStringsW;
static LONG volatile g_environmentErrors, g_environmentRounds;

static DWORD WINAPI UseEnvironment(PVOID parameter)
{
    DWORD thread = (DWORD)(ULONG_PTR)parameter;
    while ((LONG)(GetTickCount() - g_environmentEnd) < 0) {
        WCHAR value[20];
        if (thread == 0) {
            WCHAR block[] = L"ALWAYS=there\0OTHER=1\0";
            if (!g_setStringsW(block)) InterlockedIncrement(&g_environmentErrors);
        } else if (thread == 1) {
            SetEnvironmentVariableW(L"GROWING", L"a value that makes the block longer than it was");
        }
        if (GetEnvironmentVariableW(L"ALWAYS", value, 20) != 5 || value[0] != 't') InterlockedIncrement(&g_environmentErrors);
        InterlockedIncrement(&g_environmentRounds);
    }
    return 0;
}

static void TestEnvironment(DWORD seconds)
{
    HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
    SET_STRINGS_W setW = (SET_STRINGS_W)GetProcAddress(kernel, "SetEnvironmentStringsW");
    SET_STRINGS_A setA = (SET_STRINGS_A)GetProcAddress(kernel, "SetEnvironmentStringsA");
    NEED_DIRECTORY_W needW = (NEED_DIRECTORY_W)GetProcAddress(kernel, "NeedCurrentDirectoryForExePathW");
    NEED_DIRECTORY_A needA = (NEED_DIRECTORY_A)GetProcAddress(kernel, "NeedCurrentDirectoryForExePathA");
    WCHAR block[] = L"=C:=C:\\\0FIRST=1\0SECOND=two=2\0EMPTY=\0", noSign[] = L"FIRST=1\0WRONG\0", signFirst[] = L"=ONLY\0", empty[] = L"\0";
    char ansiBlock[] = "OEM=x\x82y\0\0", ansiWrong[] = "FIRST=1\0=X\0\0";
    LPWSTR original, longest;
    LPSTR longestAnsi;
    SIZE_T length, index;
    WCHAR expected[8], value[8];
    HANDLE threads[4];

    if (setW == NULL && setA == NULL && needW == NULL && needA == NULL) {
        Info("environment", "not on this Windows", 0);
        return;
    }
    if (!Check(setW != NULL && setA != NULL && needW != NULL && needA != NULL, "exports", "the four functions of the environment", 0)) return;
    length = BlockLength(GetEnvironmentStringsW());
    original = (LPWSTR)HeapAlloc(GetProcessHeap(), 0, length * sizeof(WCHAR));
    memcpy(original, GetEnvironmentStringsW(), length * sizeof(WCHAR));

    Check(needW(L"program.exe"), "environment", "a program is looked for in the current directory", 0);
    Check(needA("program.exe"), "environment", "the A form", 0);
    SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", L"1");
    Check(!needW(L"program.exe") && !needA("program.exe"), "environment", "not any more", 0);
    Check(needW(L".\\program.exe") && needA("folder\\program.exe"), "environment", "but when its name has a folder", 0);
    Check(!needW(L"folder/program.exe"), "environment", "the other slash is no folder", 0);
    SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", NULL);
    Check(needW(L"program.exe"), "environment", "the variable is gone", 0);

    Check(setW(block), "environment", "a new environment", GetLastError());
    Check(IsVariable(L"FIRST", L"1") && IsVariable(L"SECOND", L"two=2"), "environment", "its variables", 0);
    Check(!IsVariable(L"PATH", L"") && GetEnvironmentVariableW(L"PATH", NULL, 0) == 0, "environment", "and no others", 0);
    length = BlockLength(block);
    Check(BlockLength(GetEnvironmentStringsW()) == length, "environment", "its length", (DWORD)length);
    for (index = 0; index < length && GetEnvironmentStringsW()[index] == block[index]; index++) { }
    Check(index == length, "environment", "it is the block, in its order", (DWORD)index);

    SetLastError(0);
    Check(!setW(empty) && GetLastError() == ERROR_INVALID_PARAMETER_, "environment", "an empty one is refused", GetLastError());
    SetLastError(0);
    Check(!setW(noSign) && GetLastError() == ERROR_INVALID_PARAMETER_, "environment", "one without an equals sign", GetLastError());
    SetLastError(0);
    Check(!setW(signFirst) && GetLastError() == ERROR_INVALID_PARAMETER_, "environment", "one without a name", GetLastError());
    Check(IsVariable(L"FIRST", L"1"), "environment", "the old one is still there", 0);

    longest = (LPWSTR)HeapAlloc(GetProcessHeap(), HEAP_ZERO, 0x40000);
    longest[0] = 'L'; longest[1] = '=';
    for (index = 0; index < 0x7FFF; index++) longest[2 + index] = 'v';
    Check(setW(longest), "environment", "the longest value", GetLastError());
    CheckValue(GetEnvironmentVariableW(L"L", NULL, 0), 0x8000, "environment", "its length, with its NUL");
    longest[2 + index] = 'v';
    Check(!setW(longest), "environment", "one more is too many", GetLastError());
    HeapFree(GetProcessHeap(), 0, longest);

    Check(setA(ansiBlock), "environment", "the A form", GetLastError());
    MultiByteToWideChar(1 /* CP_OEMCP */, 0, "x\x82y", -1, expected, 8);
    value[0] = 0;
    GetEnvironmentVariableW(L"OEM", value, 8);
    Check(IsSameWide(value, expected), "environment", "in the characters of the console", value[1]);
    SetLastError(0);
    Check(!setA(ansiWrong) && GetLastError() == ERROR_INVALID_PARAMETER_, "environment", "one without a name, the A form", GetLastError());
    longestAnsi = (LPSTR)HeapAlloc(GetProcessHeap(), HEAP_ZERO, 0x10000);
    longestAnsi[0] = 'L'; longestAnsi[1] = '=';
    for (index = 2; index < 0x7FFD; index++) longestAnsi[index] = 'v';
    Check(setA(longestAnsi), "environment", "the longest block of the A form", GetLastError());
    longestAnsi[index] = 'v';
    Check(!setA(longestAnsi), "environment", "one more is too many", GetLastError());
    HeapFree(GetProcessHeap(), 0, longestAnsi);

    /* The new environment grows like the one a program starts with. */
    setW(block);
    for (index = 0; index < 1000; index++) {
        WCHAR name[20];
        name[0] = 0;
        AppendWide(name, L"GROW");
        AppendWideNumber(name, (DWORD)index);
        if (!SetEnvironmentVariableW(name, L"a value of some length, so that the block needs more pages")) break;
    }
    CheckValue((DWORD)index, 1000, "environment", "variables added to it");
    Check(IsVariable(L"GROW999", L"a value of some length, so that the block needs more pages") && IsVariable(L"FIRST", L"1"),
          "environment", "all there", 0);

    g_setStringsW = setW;
    { WCHAR first[] = L"ALWAYS=there\0"; setW(first); }
    g_environmentEnd = GetTickCount() + seconds * 500;
    for (index = 0; index < 4; index++) threads[index] = CreateThread(NULL, 0, UseEnvironment, (PVOID)index, 0, NULL);
    WaitForMultipleObjects(4, threads, TRUE, INFINITE_);
    for (index = 0; index < 4; index++) CloseHandle(threads[index]);
    Info("environment", "rounds of four threads", (DWORD)g_environmentRounds);
    CheckValue((DWORD)g_environmentErrors, 0, "environment", "their errors");
    Check(setW(original), "environment", "the first environment again", GetLastError());
    Check(GetEnvironmentVariableW(L"PATH", NULL, 0) != 0, "environment", "with its variables", 0);
    HeapFree(GetProcessHeap(), 0, original);
}

/*---------------------------------------------------------------------------
  The cache of programs without compatibility layers.
---------------------------------------------------------------------------*/
typedef BOOL    (WINAPI *BASE_CHECK_CACHE)(PCWSTR path, HANDLE file, PVOID environment, DWORD *reason);
typedef BOOL    (WINAPI *BASE_UPDATE_CACHE)(PCWSTR path, HANDLE file, BOOL isGone);
typedef BOOL    (WINAPI *BASE_CACHE_ROUTINE)(void);
typedef VOID    (WINAPI *BASE_CACHE_VOID)(void);
typedef BOOL    (WINAPI *BASE_CLEANUP_SUPPORT)(BOOL isToBeSaved);
typedef NTSTATUS (WINAPI *RTL_CREATE_ENVIRONMENT)(BOOLEAN isCopy, PVOID *environment);
typedef NTSTATUS (WINAPI *RTL_SET_VARIABLE)(PVOID *environment, NT_TEXT *name, NT_TEXT *value);

static BASE_CHECK_CACHE  g_check;
static BASE_UPDATE_CACHE g_update;
static const WCHAR kLayersKey[] = L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers";

static BOOL IsKnown(PCWSTR path, HANDLE file, DWORD expectedReason, const char *what)
{
    DWORD reason = 99;
    BOOL isKnown = g_check(path, file, NULL, &reason);
    Check(reason == expectedReason && isKnown == (expectedReason == 0), "cache", what, reason);
    return isKnown;
}

static DWORD WINAPI AskBusyCache(PVOID parameter)
{
    DWORD reason = 99;
    g_check((PCWSTR)parameter, INVALID_HANDLE_VALUE, NULL, &reason);
    return reason;
}

static void NumberedProgram(LPWSTR path, LPCWSTR folder, DWORD number)
{
    path[0] = 0;
    AppendWide(path, folder);
    AppendWide(path, L"program");
    AppendWideNumber(path, number);
    AppendWide(path, L".exe");
}

static DWORD         g_cacheEnd;
static WCHAR         g_cacheFolder[TEST_PATH_CHARACTERS];           /* "\??\C:\ExWCacheTest\" */
static LONG volatile g_cacheRounds, g_cacheWrong, g_cacheBusy;

static DWORD WINAPI UseCache(PVOID parameter)
{
    DWORD number = (DWORD)(ULONG_PTR)parameter * 1000;
    while ((LONG)(GetTickCount() - g_cacheEnd) < 0) {
        WCHAR path[TEST_PATH_CHARACTERS];
        DWORD reason;
        NumberedProgram(path, g_cacheFolder, number++ % 200);
        if (!g_check(path, INVALID_HANDLE_VALUE, NULL, &reason)) {
            if (reason == 0x20) InterlockedIncrement(&g_cacheBusy);
            else if (reason != 1) InterlockedIncrement(&g_cacheWrong);
            g_update(path, INVALID_HANDLE_VALUE, FALSE);
        } else if (number % 7 == 0) {
            g_update(path, INVALID_HANDLE_VALUE, TRUE);
        }
        InterlockedIncrement(&g_cacheRounds);
    }
    return 0;
}

static void UseCacheOnThreads(DWORD seconds)
{
    HANDLE threads[4];
    DWORD index;
    g_cacheEnd = GetTickCount() + seconds * 1000;
    for (index = 0; index < 4; index++) threads[index] = CreateThread(NULL, 0, UseCache, (PVOID)(ULONG_PTR)index, 0, NULL);
    WaitForMultipleObjects(4, threads, TRUE, INFINITE_);
    for (index = 0; index < 4; index++) CloseHandle(threads[index]);
}

/* The registry's copy: a header of four numbers, the order of 96 entries, the entries of 552 bytes. */
static void CheckSavedCache(PCWSTR newest)
{
    HKEY key = NULL;
    DWORD type = 0, bytes = 0x10000, *saved = (DWORD *)HeapAlloc(GetProcessHeap(), HEAP_ZERO, 0x10000), place, seen = 0;

    RegOpenKeyExW(LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatibility", 0, KEY_READ_ONLY, &key);
    RegQueryValueExW(key, L"AppCompatCache", NULL, &type, (BYTE *)saved, &bytes);
    RegCloseKey(key);
    Check(type == 3 && bytes == 0xD090, "cache", "the registry's copy has its length", bytes);
    Check(saved[0] == 0xDEADBEEF && saved[1] == 96 && saved[2] <= 96, "cache", "its header", saved[2]);
    for (place = 0; place < saved[2]; place++) if (saved[4 + place] < 96) seen++;
    CheckValue(seen, saved[2], "cache", "its order");
    if (newest != NULL && saved[2] != 0 && saved[4] < 96)
        Check(IsSameWide((PCWSTR)((BYTE *)saved + 16 + 96 * 4 + saved[4] * 0x228), newest), "cache", "the program used last is the first", saved[4]);
    HeapFree(GetProcessHeap(), 0, saved);
}

static void TestCache(DWORD seconds)
{
    BASE_CACHE_ROUTINE flush = (BASE_CACHE_ROUTINE)Routine(L"kernel32.dll", "BaseFlushAppcompatCache");
    BASE_CACHE_ROUTINE init = (BASE_CACHE_ROUTINE)Routine(L"kernel32.dll", "BaseInitAppcompatCache");
    BASE_CACHE_VOID dump = (BASE_CACHE_VOID)Routine(L"kernel32.dll", "BaseDumpAppcompatCache");
    BASE_CACHE_VOID cleanup = (BASE_CACHE_VOID)Routine(L"kernel32.dll", "BaseCleanupAppcompatCache");
    BASE_CLEANUP_SUPPORT save = (BASE_CLEANUP_SUPPORT)Routine(L"kernel32.dll", "BaseCleanupAppcompatCacheSupport");
    RTL_CREATE_ENVIRONMENT createEnvironment = (RTL_CREATE_ENVIRONMENT)Routine(L"ntdll.dll", "RtlCreateEnvironment");
    RTL_SET_VARIABLE setVariable = (RTL_SET_VARIABLE)Routine(L"ntdll.dll", "RtlSetEnvironmentVariable");
    WCHAR windows[TEST_PATH_CHARACTERS], ntPath[TEST_PATH_CHARACTERS], otherPath[TEST_PATH_CHARACTERS], dosFolder[TEST_PATH_CHARACTERS];
    static WCHAR layerName[] = L"__COMPAT_LAYER", layerValue[] = L"Win95";
    NT_TEXT name = { sizeof(layerName) - 2, sizeof(layerName), layerName }, value = { sizeof(layerValue) - 2, sizeof(layerValue), layerValue };
    HANDLE file, mutex, thread, process;
    PVOID environment = NULL;
    DWORD reason, index, written, known;
    HKEY layers = NULL;

    g_check = (BASE_CHECK_CACHE)Routine(L"kernel32.dll", "BaseCheckAppcompatCache");
    g_update = (BASE_UPDATE_CACHE)Routine(L"kernel32.dll", "BaseUpdateAppcompatCache");
    if (Routine(L"kernel32.dll", "BaseInitAppcompatCacheSupport") == NULL || g_check == NULL || g_update == NULL || flush == NULL ||
        init == NULL || dump == NULL || cleanup == NULL || save == NULL || createEnvironment == NULL || setVariable == NULL) return;

    GetWindowsDirectoryW(windows, TEST_PATH_CHARACTERS);
    ntPath[0] = 0;
    AppendWide(ntPath, L"\\??\\");
    AppendWide(ntPath, windows);
    AppendWide(ntPath, L"\\regedit.exe");
    file = CreateFileW(ntPath + 4, GENERIC_READ_, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL);
    if (!Check(flush(), "cache", "emptied", GetLastError())) return;
    CheckSavedCache(NULL);
    IsKnown(ntPath, file, 1, "a program nobody knows");
    Check(g_update(ntPath, file, FALSE), "cache", "it is put in", 0);
    IsKnown(ntPath, file, 0, "now it is known");
    IsKnown(ntPath, INVALID_HANDLE_VALUE, 0, "by its name alone, too");
    for (index = 0; index < WideLength(ntPath); index++)
        otherPath[index] = ntPath[index] >= 'a' && ntPath[index] <= 'z' ? (WCHAR)(ntPath[index] - 32) : ntPath[index];
    otherPath[index] = 0;
    IsKnown(otherPath, file, 0, "in capitals");
    Check(g_check(ntPath, file, NULL, NULL), "cache", "nobody asks why", 0);

    createEnvironment(FALSE, &environment);
    setVariable(&environment, &name, &value);
    reason = 99;
    Check(!g_check(ntPath, file, environment, &reason) && reason == 6, "cache", "a layer in the environment", reason);
    Check(g_update(ntPath, file, TRUE), "cache", "it is taken out", 0);
    IsKnown(ntPath, file, 1, "it is not known any more");
    Check(!g_update(ntPath, file, TRUE), "cache", "it cannot be taken out again", 0);

    /* The user's choice in the program's properties. */
    g_update(ntPath, file, FALSE);
    RegCreateKeyExW(CURRENT_USER, kLayersKey, 0, NULL, 0, KEY_READ_WRITE, NULL, &layers, NULL);
    RegSetValueExW(layers, ntPath + 4, 0, 1, (const BYTE *)layerValue, sizeof(layerValue));
    IsKnown(ntPath, file, 1, "the user has chosen a layer");
    RegDeleteValueW(layers, ntPath + 4);
    RegCloseKey(layers);
    IsKnown(ntPath, file, 1, "then it has left the cache");
    CloseHandle(file);

    /* Files for a short time are never asked for. */
    otherPath[0] = 0;
    AppendWide(otherPath, L"\\??\\");
    GetTempPathW(TEST_PATH_CHARACTERS - 4, otherPath + 4);
    AppendWide(otherPath, L"program.exe");
    IsKnown(otherPath, INVALID_HANDLE_VALUE, 0x12, "in the user's folder for temporary files");
    Check(!g_update(otherPath, INVALID_HANDLE_VALUE, FALSE), "cache", "nor can it be put in", 0);
    otherPath[4] = 0;
    AppendWide(otherPath, windows);
    AppendWide(otherPath, L"\\Temp\\program.exe");
    IsKnown(otherPath, INVALID_HANDLE_VALUE, 0x12, "in Windows' folder for temporary files");
    GetModuleFileNameW(NULL, otherPath + 4, TEST_PATH_CHARACTERS - 4);
    {
        WCHAR root[4] = { otherPath[4], ':', '\\', 0 };
        if (GetDriveTypeW(root) == 5 /* DRIVE_CDROM */) {
            file = CreateFileW(otherPath + 4, GENERIC_READ_, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL);
            IsKnown(otherPath, file, 0x0A, "this program, on its CD");
            CloseHandle(file);
        }
    }

    /* A file that changes. */
    dosFolder[0] = windows[0]; dosFolder[1] = ':'; dosFolder[2] = '\\'; dosFolder[3] = 0;
    AppendWide(dosFolder, L"ExWCacheTest");
    CreateDirectoryW(dosFolder, NULL);
    AppendWide(dosFolder, L"\\");
    g_cacheFolder[0] = 0;
    AppendWide(g_cacheFolder, L"\\??\\");
    AppendWide(g_cacheFolder, dosFolder);
    NumberedProgram(otherPath, g_cacheFolder, 1000);
    file = CreateFileW(otherPath + 4, GENERIC_READ_ | GENERIC_WRITE_, FILE_SHARE_ALL_, NULL, CREATE_ALWAYS_, 0, NULL);
    WriteFile(file, "one", 3, &written, NULL);
    Check(g_update(otherPath, file, FALSE), "cache", "a file of our own", 0);
    IsKnown(otherPath, file, 0, "it is known");
    WriteFile(file, "two", 3, &written, NULL);
    IsKnown(otherPath, file, 1, "it has changed");
    IsKnown(otherPath, INVALID_HANDLE_VALUE, 1, "and left the cache");
    CloseHandle(file);
    DeleteFileW(otherPath + 4);

    /* 97 programs: the one that was used longest ago is not there any more. */
    flush();
    for (index = 0; index < 97; index++) {
        NumberedProgram(otherPath, g_cacheFolder, index);
        g_update(otherPath, INVALID_HANDLE_VALUE, FALSE);
        if (index == 50) { NumberedProgram(otherPath, g_cacheFolder, 0); g_check(otherPath, INVALID_HANDLE_VALUE, NULL, NULL); }
    }
    NumberedProgram(otherPath, g_cacheFolder, 1);
    IsKnown(otherPath, INVALID_HANDLE_VALUE, 1, "of 97 programs the second one is out");
    for (index = 0, known = 0; index < 97; index++) {
        NumberedProgram(otherPath, g_cacheFolder, index);
        if (g_check(otherPath, INVALID_HANDLE_VALUE, NULL, NULL)) known++;
    }
    CheckValue(known, 96, "cache", "the others are known, the first one was used once more");
    Check(save(TRUE), "cache", "saved in the registry", 0);
    CheckSavedCache(otherPath);
    dump();
    Check(save(FALSE), "cache", "the same without saving", 0);

    /* One program has the cache to itself. */
    Check(init(), "cache", "opened, and kept", 0);
    thread = CreateThread(NULL, 0, AskBusyCache, otherPath, 0, NULL);
    WaitForSingleObject(thread, 30000);
    reason = 99;
    GetExitCodeThread(thread, &reason);
    CloseHandle(thread);
    CheckValue(reason, 0x20, "cache", "another thread finds it busy");
    mutex = OpenMutexW(0x00120001UL, FALSE, L"ShimCacheMutex");
    Check(mutex != NULL && ReleaseMutex(mutex), "cache", "given back", GetLastError());
    CloseHandle(mutex);
    IsKnown(otherPath, INVALID_HANDLE_VALUE, 0, "it can be asked again");
    cleanup();
    IsKnown(otherPath, INVALID_HANDLE_VALUE, 0, "also after it was closed");

    /* Two processes with four threads each. */
    {
        WCHAR arguments[40];
        arguments[0] = 0;
        AppendWide(arguments, L"/cache ");
        AppendWideNumber(arguments, seconds);
        process = StartMyself(arguments);
        UseCacheOnThreads(seconds);
        WaitForSingleObject(process, 60000);
        reason = 99;
        GetExitCodeProcess(process, &reason);
        CloseHandle(process);
    }
    Check(g_cacheRounds > 0, "cache", "asked by eight threads of two processes", (DWORD)g_cacheRounds);
    Info("cache", "busy for a tenth of a second", (DWORD)g_cacheBusy);
    CheckValue((DWORD)g_cacheWrong, 0, "cache", "wrong answers");
    CheckValue(reason, 0, "cache", "wrong answers in the other process");
    save(TRUE);
    CheckSavedCache(NULL);
    flush();
    RemoveDirectoryW(dosFolder);
}

void __stdcall start(void)
{
    LPCWSTR arguments = TestArguments();
    DWORD seconds = WideToNumber(arguments);

    if (arguments[0] == '/' && arguments[1] == 'e') EndWithDll();
    if (arguments[0] == '/' && arguments[1] == 'c') {
        WCHAR windows[TEST_PATH_CHARACTERS];
        g_check = (BASE_CHECK_CACHE)Routine(L"kernel32.dll", "BaseCheckAppcompatCache");
        g_update = (BASE_UPDATE_CACHE)Routine(L"kernel32.dll", "BaseUpdateAppcompatCache");
        GetWindowsDirectoryW(windows, TEST_PATH_CHARACTERS);
        AppendWide(g_cacheFolder, L"\\??\\");
        windows[3] = 0;
        AppendWide(g_cacheFolder, windows);
        AppendWide(g_cacheFolder, L"ExWCacheTest\\");
        UseCacheOnThreads(WideToNumber(arguments + 6));
        ExitProcess((UINT)g_cacheWrong);
    }
    if (seconds == 0) seconds = 10;
    TestBootStatus();
    TestStrings();
    TestStatuses();
    TestCallouts();
    TestEnvironment(seconds);
    TestCache(seconds);
    ExitProcess(TestResult());
}
