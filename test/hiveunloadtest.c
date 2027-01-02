/*===========================================================================
  hiveunloadtest.c -- HIVEUNL.EXE: NtUnloadKeyEx, Windows XP's way to unload a
                      registry hive that is still in use.

  WHAT
  ----
    refused     without the privilege, for a key that is not there, is not a
                hive's root, with something that is not an event;
    at once     a hive nobody uses: gone when the call returns, the event reset
                and not set;
    frozen      a hive with open keys: STATUS_PENDING; its keys work, and new ones
                can be opened; NtUnloadKey, NtUnloadKeyEx and NtRestoreKey come too
                late; the last key closed, the hive goes and the event is set;
    kept        the same file loaded again meanwhile: the hive stays, and the event
                is set when it is unloaded at last;
    processes   the last key belongs to another process, which ends;
    many        forty hives wait at the same time;
    stress      for some time, each on several threads: hives loaded, opened from
                several threads, unloaded and waited for, some of them loaded again
                in between.

  The same answers on Windows XP SP3 and on Windows 2000 with ExWrapper.

  Usage:  HIVEUNL [SECONDS]     SECONDS: how long the stress lasts (20)
  The program starts itself with "/hold <key>". Output: see testkit.h.
===========================================================================*/
#define TEST_NAME "HIVEUNL"
#include "testkit.h"

typedef HANDLE HKEY;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } NT_TEXT;
typedef struct { ULONG Length; HANDLE Root; NT_TEXT *Name; ULONG Attributes; PVOID Security, Quality; } NT_ATTRIBUTES;

typedef NTSTATUS (WINAPI *NT_UNLOAD_KEY_EX)(NT_ATTRIBUTES *key, HANDLE event);
typedef NTSTATUS (WINAPI *NT_UNLOAD_KEY)(NT_ATTRIBUTES *key);
typedef NTSTATUS (WINAPI *NT_LOAD_KEY)(NT_ATTRIBUTES *key, NT_ATTRIBUTES *file);
typedef NTSTATUS (WINAPI *NT_RESTORE_KEY)(HANDLE key, HANDLE file, ULONG flags);
typedef NTSTATUS (WINAPI *RTL_ADJUST_PRIVILEGE)(ULONG privilege, BOOLEAN enable, BOOLEAN thread, BOOLEAN *wasEnabled);
typedef BOOLEAN  (WINAPI *RTL_DOS_PATH_TO_NT_PATH)(PCWSTR dosPath, NT_TEXT *ntPath, PWSTR *filePart, PVOID relative);

__declspec(dllimport) LONG  WINAPI RegCreateKeyExW(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HKEY *, DWORD *);
__declspec(dllimport) LONG  WINAPI RegOpenKeyExW(HKEY, LPCWSTR, DWORD, DWORD, HKEY *);
__declspec(dllimport) LONG  WINAPI RegSetValueExW(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG  WINAPI RegQueryValueExW(HKEY, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG  WINAPI RegDeleteKeyW(HKEY, LPCWSTR);
__declspec(dllimport) LONG  WINAPI RegSaveKeyW(HKEY, LPCWSTR, PVOID);
__declspec(dllimport) LONG  WINAPI RegCloseKey(HKEY);
__declspec(dllimport) DWORD WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) BOOL  WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL  WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) HANDLE WINAPI OpenEventW(DWORD, BOOL, LPCWSTR);

#define USERS                       ((HKEY)(ULONG_PTR)0x80000003)
#define CURRENT_USER                ((HKEY)(ULONG_PTR)0x80000001)
#define KEY_ALL                     0x000F003FUL
#define BACKUP_PRIVILEGE            17
#define RESTORE_PRIVILEGE           18
#define OBJ_CASE_INSENSITIVE_       0x40UL

#define STATUS_PENDING_             0x00000103UL
#define STATUS_INVALID_HANDLE_      0xC0000008UL
#define STATUS_INVALID_PARAMETER_   0xC000000DUL
#define STATUS_ACCESS_DENIED_       0xC0000022UL
#define STATUS_OBJECT_TYPE_MISMATCH_ 0xC0000024UL
#define STATUS_OBJECT_NAME_NOT_FOUND_ 0xC0000034UL
#define STATUS_SHARING_VIOLATION_   0xC0000043UL
#define STATUS_PRIVILEGE_NOT_HELD_  0xC0000061UL
#define STATUS_CANNOT_DELETE_       0xC0000121UL
#define STATUS_TOO_LATE_            0xC0000189UL

#define HIVE_COUNT                  40
#define EVENT_WAIT_MS               10000       /* the hive goes at once; a busy machine may take a while */
#define QUIET_WAIT_MS               1000        /* nothing is to happen                                    */

static NT_UNLOAD_KEY_EX        g_unloadKeyEx;
static NT_UNLOAD_KEY           g_unloadKey;
static NT_LOAD_KEY             g_loadKey;
static NT_RESTORE_KEY          g_restoreKey;
static RTL_ADJUST_PRIVILEGE    g_adjustPrivilege;
static RTL_DOS_PATH_TO_NT_PATH g_dosPathToNtPath;
static WCHAR                   g_hiveTemplate[TEST_PATH_CHARACTERS];

/* The hive number `index` of this process: its key below HKEY_USERS, and its file. */
typedef struct {
    WCHAR Name[40];                             /* "ExWHive-1234-5"                            */
    WCHAR Key[60];                              /* "\Registry\User\ExWHive-1234-5"             */
    WCHAR File[TEST_PATH_CHARACTERS];
} HIVE;

static void NameHive(HIVE *hive, DWORD index)
{
    hive->Name[0] = 0;
    AppendWide(hive->Name, L"ExWHive-");
    AppendWideNumber(hive->Name, GetCurrentProcessId());
    AppendWide(hive->Name, L"-");
    AppendWideNumber(hive->Name, index);
    hive->Key[0] = 0;
    AppendWide(hive->Key, L"\\Registry\\User\\");
    AppendWide(hive->Key, hive->Name);
    GetTempPathW(TEST_PATH_CHARACTERS, hive->File);
    AppendWide(hive->File, hive->Name);
    AppendWide(hive->File, L".dat");
}

static void NameKey(NT_ATTRIBUTES *attributes, NT_TEXT *text, LPCWSTR name)
{
    text->Buffer = (PWSTR)name;
    text->Length = (USHORT)(WideLength(name) * sizeof(WCHAR));
    text->MaximumLength = text->Length + sizeof(WCHAR);
    attributes->Length = sizeof(*attributes);
    attributes->Root = NULL;
    attributes->Name = text;
    attributes->Attributes = OBJ_CASE_INSENSITIVE_;
    attributes->Security = attributes->Quality = NULL;
}

static NTSTATUS UnloadEx(LPCWSTR key, HANDLE event)
{
    NT_ATTRIBUTES attributes;
    NT_TEXT text;
    NameKey(&attributes, &text, key);
    return g_unloadKeyEx(&attributes, event);
}

static NTSTATUS Unload(LPCWSTR key)
{
    NT_ATTRIBUTES attributes;
    NT_TEXT text;
    NameKey(&attributes, &text, key);
    return g_unloadKey(&attributes);
}

static NTSTATUS Load(LPCWSTR key, LPCWSTR file)
{
    NT_ATTRIBUTES keyAttributes, fileAttributes;
    NT_TEXT keyText, fileText;
    NameKey(&keyAttributes, &keyText, key);
    NameKey(&fileAttributes, &fileText, L"");
    if (!g_dosPathToNtPath(file, &fileText, NULL, NULL)) return (NTSTATUS)0xC0000001;
    return g_loadKey(&keyAttributes, &fileAttributes);          /* the path's memory stays: a test */
}

static BOOL LoadHive(const HIVE *hive)
{
    CopyFileW(g_hiveTemplate, hive->File, FALSE);
    return Load(hive->Key, hive->File) >= 0;
}

static HKEY OpenInHive(const HIVE *hive, LPCWSTR below)
{
    WCHAR path[100];
    HKEY key = NULL;
    path[0] = 0;
    AppendWide(path, hive->Name);
    AppendWide(path, below);
    return RegOpenKeyExW(USERS, path, 0, KEY_ALL, &key) == 0 ? key : NULL;
}

static BOOL IsHiveThere(const HIVE *hive)
{
    HKEY key = OpenInHive(hive, L"");
    if (key != NULL) RegCloseKey(key);
    return key != NULL;
}

static BOOL IsSet(HANDLE event, DWORD milliseconds) { return WaitForSingleObject(event, milliseconds) == WAIT_OBJECT_0_; }

/* A hive file with two levels of keys, made from a key of the user's. */
static BOOL MakeTemplate(void)
{
    static const WCHAR kKey[] = L"Software\\ExWrapperHiveTest";
    HKEY key = NULL, inner = NULL;
    DWORD number = 1234;
    LONG result;

    GetTempPathW(TEST_PATH_CHARACTERS, g_hiveTemplate);
    AppendWide(g_hiveTemplate, L"ExWHive-template-");
    AppendWideNumber(g_hiveTemplate, GetCurrentProcessId());
    AppendWide(g_hiveTemplate, L".dat");
    DeleteFileW(g_hiveTemplate);
    RegCreateKeyExW(CURRENT_USER, kKey, 0, NULL, 0, KEY_ALL, NULL, &key, NULL);
    RegSetValueExW(key, L"Number", 0, 4, (const BYTE *)&number, sizeof(number));
    RegCreateKeyExW(key, L"Inner", 0, NULL, 0, KEY_ALL, NULL, &inner, NULL);
    RegCloseKey(inner);
    result = RegSaveKeyW(key, g_hiveTemplate, NULL);
    RegDeleteKeyW(key, L"Inner");
    RegCloseKey(key);
    RegDeleteKeyW(CURRENT_USER, kKey);
    return Check(result == 0, "hive", "a file to load", (DWORD)result);
}

static BOOL CanReadNumber(HKEY key)
{
    DWORD number = 0, bytes = sizeof(number);
    return RegQueryValueExW(key, L"Number", NULL, NULL, (BYTE *)&number, &bytes) == 0 && number == 1234;
}

/*---------------------------------------------------------------------------
  One after the other.
---------------------------------------------------------------------------*/
static void TestRefusals(void)
{
    HANDLE event = CreateEventW(NULL, TRUE, TRUE, L"ExWHiveEvent"), waitOnly, thread;
    WCHAR below[100];
    BOOLEAN wasEnabled;
    HIVE hive;

    NameHive(&hive, 0);
    /* As NtUnloadKey, Windows XP's opens the key in a way that makes one that is not there, and right below
       HKEY_USERS no program may make one. */
    CheckValue((DWORD)UnloadEx(hive.Key, event), STATUS_INVALID_PARAMETER_, "refused", "no such key");
    CheckValue((DWORD)Unload(hive.Key), STATUS_INVALID_PARAMETER_, "refused", "NtUnloadKey says the same");
    CheckValue((DWORD)UnloadEx(L"\\Registry\\User\\NoSuchHive\\Below", event), STATUS_OBJECT_NAME_NOT_FOUND_, "refused", "nor what is above it");
    Check(IsSet(event, 0), "refused", "the event of such a call is as it was", 0);
    if (!Check(LoadHive(&hive), "refused", "a hive is loaded", GetLastError())) return;

    g_adjustPrivilege(RESTORE_PRIVILEGE, FALSE, FALSE, &wasEnabled);
    CheckValue((DWORD)UnloadEx(hive.Key, event), STATUS_PRIVILEGE_NOT_HELD_, "refused", "without the privilege");
    CheckValue((DWORD)UnloadEx(L"\\Registry\\User\\NoSuchHive", NULL), STATUS_PRIVILEGE_NOT_HELD_, "refused",
               "the privilege comes first");
    g_adjustPrivilege(RESTORE_PRIVILEGE, TRUE, FALSE, &wasEnabled);

    below[0] = 0;
    AppendWide(below, hive.Key);
    AppendWide(below, L"\\Inner");
    CheckValue((DWORD)UnloadEx(below, event), STATUS_INVALID_PARAMETER_, "refused", "a key that is no hive's root");
    Check(!IsSet(event, 0), "refused", "its event is reset", 0);
    CheckValue((DWORD)UnloadEx(hive.Key, (HANDLE)(ULONG_PTR)0x7FFC), STATUS_INVALID_HANDLE_, "refused", "no handle");
    waitOnly = OpenEventW(0x00100000UL /* SYNCHRONIZE */, FALSE, L"ExWHiveEvent");
    CheckValue((DWORD)UnloadEx(hive.Key, waitOnly), STATUS_ACCESS_DENIED_, "refused", "an event one may only wait for");
    thread = CreateFileW(hive.File, 0, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL);
    CheckValue((DWORD)UnloadEx(hive.Key, thread), STATUS_OBJECT_TYPE_MISMATCH_, "refused", "a file instead of an event");
    CloseHandle(thread);
    CloseHandle(waitOnly);
    Check(IsHiveThere(&hive), "refused", "the hive is still there", 0);

    SetEvent(event);
    CheckValue((DWORD)UnloadEx(hive.Key, event), 0, "at once", "a hive nobody uses");
    Check(!IsSet(event, 0), "at once", "the event is reset, and not set", 0);
    Check(!IsHiveThere(&hive), "at once", "the hive is gone", 0);
    Check(DeleteFileW(hive.File), "at once", "its file is free", GetLastError());
    Check(LoadHive(&hive), "at once", "loaded again", GetLastError());
    CheckValue((DWORD)UnloadEx(hive.Key, NULL), 0, "at once", "without an event");
    Check(!IsHiveThere(&hive), "at once", "gone again", 0);
    DeleteFileW(hive.File);
    CloseHandle(event);
}

static void TestFrozenHive(void)
{
    HANDLE event = CreateEventW(NULL, TRUE, TRUE, NULL), file;
    HKEY root, inner, late;
    DWORD number = 77;
    HIVE hive;

    NameHive(&hive, 1);
    if (!Check(LoadHive(&hive), "frozen", "a hive is loaded", GetLastError())) return;
    root = OpenInHive(&hive, L"");
    inner = OpenInHive(&hive, L"\\Inner");
    CheckValue((DWORD)Unload(hive.Key), STATUS_CANNOT_DELETE_, "frozen", "NtUnloadKey with open keys");
    CheckValue((DWORD)UnloadEx(hive.Key, event), STATUS_PENDING_, "frozen", "NtUnloadKeyEx with open keys");
    Check(!IsSet(event, 0), "frozen", "the event is reset", 0);

    Check(CanReadNumber(root), "frozen", "an open key can be read", 0);
    Check(RegSetValueExW(inner, L"Written", 0, 4, (const BYTE *)&number, sizeof(number)) == 0, "frozen", "and written", 0);
    late = OpenInHive(&hive, L"\\Inner");
    Check(late != NULL, "frozen", "a new key can be opened", 0);

    CheckValue((DWORD)Unload(hive.Key), STATUS_TOO_LATE_, "frozen", "NtUnloadKey comes too late");
    CheckValue((DWORD)UnloadEx(hive.Key, event), STATUS_TOO_LATE_, "frozen", "NtUnloadKeyEx comes too late");
    CheckValue((DWORD)UnloadEx(hive.Key, NULL), STATUS_TOO_LATE_, "frozen", "and without an event");
    file = CreateFileW(g_hiveTemplate, GENERIC_READ_, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL);
    CheckValue((DWORD)g_restoreKey(inner, file, 0), STATUS_TOO_LATE_, "frozen", "NtRestoreKey comes too late");
    CloseHandle(file);

    RegCloseKey(root);
    RegCloseKey(inner);
    Check(!IsSet(event, QUIET_WAIT_MS), "frozen", "one key is still open: nothing happens", 0);
    Check(IsHiveThere(&hive), "frozen", "the hive is still there", 0);
    RegCloseKey(late);
    Check(IsSet(event, EVENT_WAIT_MS), "frozen", "the last key is closed: the event", 0);
    Check(!IsHiveThere(&hive), "frozen", "the hive is gone", 0);

    /* What was written while it was frozen is in the file. */
    Check(Load(hive.Key, hive.File) >= 0, "frozen", "its file can be loaded again", 0);
    inner = OpenInHive(&hive, L"\\Inner");
    number = 0;
    { DWORD bytes = sizeof(number); RegQueryValueExW(inner, L"Written", NULL, NULL, (BYTE *)&number, &bytes); }
    RegCloseKey(inner);
    CheckValue(number, 77, "frozen", "what was written meanwhile");
    CheckValue((DWORD)Unload(hive.Key), 0, "frozen", "NtUnloadKey unloads it");

    /* Without an event the hive goes, too. */
    Load(hive.Key, hive.File);
    root = OpenInHive(&hive, L"");
    CheckValue((DWORD)UnloadEx(hive.Key, NULL), STATUS_PENDING_, "frozen", "without an event");
    RegCloseKey(root);
    for (number = 0; number < 100 && IsHiveThere(&hive); number++) Sleep(50);
    Check(number < 100, "frozen", "gone without an event, too", number * 50);
    DeleteFileW(hive.File);
    CloseHandle(event);
}

static void TestKeptHive(void)
{
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    HIVE hive, other;
    HKEY root;

    NameHive(&hive, 2);
    NameHive(&other, 3);
    if (!Check(LoadHive(&hive), "kept", "a hive is loaded", GetLastError())) return;
    root = OpenInHive(&hive, L"");
    CheckValue((DWORD)UnloadEx(hive.Key, event), STATUS_PENDING_, "kept", "it is to go");
    CheckValue((DWORD)Load(other.Key, hive.File), STATUS_SHARING_VIOLATION_, "kept", "its file is in use for another key");
    CheckValue((DWORD)Load(hive.Key, hive.File), 0, "kept", "the same file at the same key: it stays");
    RegCloseKey(root);
    Check(!IsSet(event, QUIET_WAIT_MS), "kept", "the last key is closed: nothing happens", 0);
    Check(IsHiveThere(&hive), "kept", "the hive is still there", 0);
    CheckValue((DWORD)Unload(hive.Key), 0, "kept", "NtUnloadKey unloads it");
    Check(IsSet(event, EVENT_WAIT_MS), "kept", "the event is set now", 0);
    Check(!IsHiveThere(&hive), "kept", "the hive is gone", 0);
    DeleteFileW(hive.File);
    CloseHandle(event);
}

static void TestOtherProcess(void)
{
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL), ready, process;
    WCHAR arguments[100];
    HIVE hive;

    NameHive(&hive, 4);
    if (!Check(LoadHive(&hive), "processes", "a hive is loaded", GetLastError())) return;
    ready = CreateEventW(NULL, TRUE, FALSE, L"ExWHiveHeld");
    arguments[0] = 0;
    AppendWide(arguments, L"/hold ");
    AppendWide(arguments, hive.Name);
    process = StartMyself(arguments);
    Check(process != NULL && IsSet(ready, 30000), "processes", "another process has it open", GetLastError());
    CheckValue((DWORD)UnloadEx(hive.Key, event), STATUS_PENDING_, "processes", "it is to go");
    Check(IsSet(event, 30000), "processes", "the process has ended: the event", 0);
    Check(!IsHiveThere(&hive), "processes", "the hive is gone", 0);
    WaitForSingleObject(process, 30000);
    CloseHandle(process);
    CloseHandle(ready);
    CloseHandle(event);
    DeleteFileW(hive.File);
}

/* "/hold <name>": a key of the hive is open for two seconds, and is closed by the process's end. */
static void HoldHive(LPCWSTR name)
{
    HANDLE ready = CreateEventW(NULL, TRUE, FALSE, L"ExWHiveHeld");
    HKEY key = NULL;
    RegOpenKeyExW(USERS, name, 0, KEY_ALL, &key);
    SetEvent(ready);
    Sleep(2000);
    ExitProcess(0);
}

static HIVE   g_hives[HIVE_COUNT];
static HANDLE g_events[HIVE_COUNT];
static HKEY   g_keys[HIVE_COUNT];

static void TestManyHives(void)
{
    DWORD index, pending = 0, early = 0, set = 0, gone = 0;

    for (index = 0; index < HIVE_COUNT; index++) {
        NameHive(&g_hives[index], 100 + index);
        g_events[index] = CreateEventW(NULL, TRUE, FALSE, NULL);
        LoadHive(&g_hives[index]);
        g_keys[index] = OpenInHive(&g_hives[index], L"\\Inner");
        if (UnloadEx(g_hives[index].Key, g_events[index]) == (NTSTATUS)STATUS_PENDING_) pending++;
    }
    CheckValue(pending, HIVE_COUNT, "many", "hives wait");
    for (index = 0; index < HIVE_COUNT; index += 2) RegCloseKey(g_keys[index]);
    for (index = 0; index < HIVE_COUNT; index += 2) if (IsSet(g_events[index], EVENT_WAIT_MS)) set++;
    for (index = 1; index < HIVE_COUNT; index += 2) if (IsSet(g_events[index], 0)) early++;
    CheckValue(set, HIVE_COUNT / 2, "many", "every second one goes");
    CheckValue(early, 0, "many", "and no other");
    for (index = 1; index < HIVE_COUNT; index += 2) RegCloseKey(g_keys[index]);
    for (index = 1, set = 0; index < HIVE_COUNT; index += 2) if (IsSet(g_events[index], EVENT_WAIT_MS)) set++;
    CheckValue(set, HIVE_COUNT / 2, "many", "the others go");
    for (index = 0; index < HIVE_COUNT; index++) {
        if (!IsHiveThere(&g_hives[index]) && DeleteFileW(g_hives[index].File)) gone++;
        CloseHandle(g_events[index]);
    }
    CheckValue(gone, HIVE_COUNT, "many", "all are gone");
}

/*---------------------------------------------------------------------------
  All at once.
---------------------------------------------------------------------------*/
#define STRESS_THREADS      4                   /* each with a hive of its own */
#define OPENER_THREADS      3                   /* open and close keys of all of them */

static DWORD         g_stressEnd;
static LONG volatile g_rounds, g_kept, g_closedKeys, g_wrongAnswers, g_lostEvents, g_leftHives, g_earlyEvents, g_opened;
static LONG volatile g_busyHives;
static HIVE          g_stressHives[STRESS_THREADS];
static BOOL volatile g_isHiveLeftAlone[STRESS_THREADS];     /* the openers keep away from it */

static BOOL IsStressOver(void) { return (LONG)(GetTickCount() - g_stressEnd) >= 0; }

/* The event of a hive that is to go. The openers may have one of its keys all the time; but when
   they leave it alone, nothing holds it any more. */
static BOOL HasHiveGone(DWORD number, HANDLE event)
{
    BOOL hasGone = IsSet(event, QUIET_WAIT_MS);
    if (!hasGone) {
        InterlockedIncrement(&g_busyHives);
        g_isHiveLeftAlone[number] = TRUE;
        hasGone = IsSet(event, EVENT_WAIT_MS);
        g_isHiveLeftAlone[number] = FALSE;
    }
    return hasGone;
}

static DWORD WINAPI UnloadHives(PVOID parameter)
{
    DWORD number = (DWORD)(ULONG_PTR)parameter, round;
    HIVE *hive = &g_stressHives[number];
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);

    for (round = 0; !IsStressOver(); round++) {
        HKEY keys[4];
        DWORD index;
        NTSTATUS status;
        BOOL isLoadedAgain = FALSE;

        if (round == 0) LoadHive(hive);
        else if (Load(hive->Key, hive->File) < 0) { InterlockedIncrement(&g_wrongAnswers); break; }
        for (index = 0; index < 4; index++) {
            keys[index] = OpenInHive(hive, index % 2 == 0 ? L"" : L"\\Inner");
            if (keys[index] == NULL) InterlockedIncrement(&g_closedKeys);
        }
        status = UnloadEx(hive->Key, event);
        if (status != (NTSTATUS)STATUS_PENDING_) InterlockedIncrement(&g_wrongAnswers);
        if (IsSet(event, 0)) InterlockedIncrement(&g_earlyEvents);
        if (round % 5 == 4) {                   /* somebody wants it after all */
            isLoadedAgain = Load(hive->Key, hive->File) >= 0;
            if (!isLoadedAgain) InterlockedIncrement(&g_wrongAnswers);
            InterlockedIncrement(&g_kept);
        }
        for (index = 0; index < 4; index++) RegCloseKey(keys[(index + round) % 4]);
        if (isLoadedAgain) {
            /* The openers have keys of it now and then. */
            while ((status = UnloadEx(hive->Key, event)) == (NTSTATUS)STATUS_CANNOT_DELETE_) Sleep(1);
            if (status == 0) { InterlockedIncrement(&g_rounds); continue; }
            if (status != (NTSTATUS)STATUS_PENDING_) InterlockedIncrement(&g_wrongAnswers);
        }
        if (!HasHiveGone(number, event)) { InterlockedIncrement(&g_lostEvents); break; }
        InterlockedIncrement(&g_rounds);
    }
    if (IsHiveThere(hive)) InterlockedIncrement(&g_leftHives);
    CloseHandle(event);
    return 0;
}

static DWORD WINAPI OpenKeys(PVOID parameter)
{
    DWORD turn = (DWORD)(ULONG_PTR)parameter;
    for (; !IsStressOver(); turn++) {
        HKEY key = g_isHiveLeftAlone[turn % STRESS_THREADS] ? NULL :
                   OpenInHive(&g_stressHives[turn % STRESS_THREADS], turn % 3 == 0 ? L"\\Inner" : L"");
        if (key == NULL) continue;
        InterlockedIncrement(&g_opened);
        CanReadNumber(key);
        if (turn % 61 == 0) Sleep(1);           /* now with this hive's key, now with that one's */
        RegCloseKey(key);
    }
    return 0;
}

static void TestUnderStress(DWORD seconds)
{
    HANDLE threads[STRESS_THREADS + OPENER_THREADS];
    DWORD index, waited;

    for (index = 0; index < STRESS_THREADS; index++) NameHive(&g_stressHives[index], 200 + index);
    g_stressEnd = GetTickCount() + seconds * 1000;
    for (index = 0; index < STRESS_THREADS + OPENER_THREADS; index++)
        threads[index] = CreateThread(NULL, 0, index < STRESS_THREADS ? UnloadHives : OpenKeys, (PVOID)(ULONG_PTR)index, 0, NULL);
    waited = WaitForMultipleObjects(STRESS_THREADS + OPENER_THREADS, threads, TRUE, (seconds + 60) * 1000);
    for (index = 0; index < STRESS_THREADS + OPENER_THREADS; index++) CloseHandle(threads[index]);
    Check(waited < STRESS_THREADS + OPENER_THREADS, "stress", "the threads have ended", waited);
    Check(g_rounds > 0, "stress", "hives unloaded", (DWORD)g_rounds);
    Info("stress", "loaded again meanwhile", (DWORD)g_kept);
    Info("stress", "keys opened by others", (DWORD)g_opened);
    Info("stress", "hives that others had open for long", (DWORD)g_busyHives);
    CheckValue((DWORD)g_closedKeys, 0, "stress", "keys that could not be opened");
    CheckValue((DWORD)g_wrongAnswers, 0, "stress", "wrong answers");
    CheckValue((DWORD)g_earlyEvents, 0, "stress", "events set while keys were open");
    CheckValue((DWORD)g_lostEvents, 0, "stress", "events that did not come");
    CheckValue((DWORD)g_leftHives, 0, "stress", "hives left");
    for (index = 0; index < STRESS_THREADS; index++) DeleteFileW(g_stressHives[index].File);
}

void __stdcall start(void)
{
    LPCWSTR arguments = TestArguments();
    DWORD seconds;
    BOOLEAN wasEnabled;

    g_adjustPrivilege = (RTL_ADJUST_PRIVILEGE)Routine(L"ntdll.dll", "RtlAdjustPrivilege");
    if (arguments[0] == '/' && arguments[1] == 'h') HoldHive(arguments + 6);
    g_unloadKeyEx = (NT_UNLOAD_KEY_EX)Routine(L"ntdll.dll", "NtUnloadKeyEx");
    g_unloadKey = (NT_UNLOAD_KEY)Routine(L"ntdll.dll", "NtUnloadKey");
    g_loadKey = (NT_LOAD_KEY)Routine(L"ntdll.dll", "NtLoadKey");
    g_restoreKey = (NT_RESTORE_KEY)Routine(L"ntdll.dll", "NtRestoreKey");
    g_dosPathToNtPath = (RTL_DOS_PATH_TO_NT_PATH)Routine(L"ntdll.dll", "RtlDosPathNameToNtPathName_U");
    if (g_testsFailed != 0) ExitProcess(TestResult());
    Check(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "ZwUnloadKeyEx") != NULL, "exports", "ZwUnloadKeyEx", 0);

    g_adjustPrivilege(BACKUP_PRIVILEGE, TRUE, FALSE, &wasEnabled);
    g_adjustPrivilege(RESTORE_PRIVILEGE, TRUE, FALSE, &wasEnabled);
    seconds = WideToNumber(arguments);
    if (MakeTemplate()) {
        TestRefusals();
        TestFrozenHive();
        TestKeptHive();
        TestOtherProcess();
        TestManyHives();
        TestUnderStress(seconds != 0 ? seconds : 20);
    }
    DeleteFileW(g_hiveTemplate);
    ExitProcess(TestResult());
}
