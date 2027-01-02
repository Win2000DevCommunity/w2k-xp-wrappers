/*===========================================================================
  saferpolicytest.c -- SAFERPOL.EXE: Windows XP's software restriction policies:
                       what an administrator's rules say about a file
                       (SaferIdentifyLevel), what a program can ask about the
                       answer (SaferGetLevelInformation), and the event for a file
                       that was refused (SaferRecordEventLogEntry).

  WHAT
  ----
    refused     wrong arguments and handles;
    paths       rules for a file, its folder, its name, with wildcards, variables,
                values of the registry, short names; which of several counts;
    hash, zone  the other kinds of rules, and the order of them all;
    several     a question about several files; the user's own rules; the policy
                that is not for administrators;
    told        what SaferGetLevelInformation says about the rule that was found;
    log         the line in the policy's log file, and the event;
    stress      for some time: threads that ask about files, one that changes the
                rules. Every answer is one the rules can give.

  The same answers on Windows XP SP3 and on Windows 2000 with ExWrapper. The
  computer's own policy stays as it is: only rules with the identifiers of this
  test are written and deleted, and the few settings it changes are put back. No
  program is refused meanwhile (TransparentEnabled is 0).

  Usage:  SAFERPOL [SECONDS]     SECONDS: how long the stress lasts (20)
  Output: see testkit.h.
===========================================================================*/
#define TEST_NAME "SAFERPOL"
#include "testkit.h"

typedef HANDLE HKEY;
typedef struct { DWORD Data1; USHORT Data2, Data3; BYTE Data4[8]; } RULE_ID;

typedef struct {                                        /* SAFER_CODE_PROPERTIES (winsafer.h) */
    DWORD     Size, CheckFlags;
    LPCWSTR   ImagePath;
    HANDLE    ImageFile;
    DWORD     UrlZone;
    BYTE      ImageHash[64];
    DWORD     ImageHashSize;
    ULONGLONG ImageSize;
    DWORD     HashAlgorithm;
    BYTE     *ByteBlock;
    HANDLE    Window;
    DWORD     UiChoice;
} CODE_PROPERTIES;

typedef struct { DWORD Type, Size; RULE_ID Rule; DWORD LastModified[2]; } IDENTIFICATION;       /* ..._HEADER */

typedef BOOL (WINAPI *SAFER_CREATE_LEVEL)(DWORD scope, DWORD level, DWORD openFlags, HANDLE *handle, PVOID reserved);
typedef BOOL (WINAPI *SAFER_CLOSE_LEVEL)(HANDLE level);
typedef BOOL (WINAPI *SAFER_IDENTIFY_LEVEL)(DWORD count, const CODE_PROPERTIES *properties, HANDLE *level, PVOID reserved);
typedef BOOL (WINAPI *SAFER_GET_LEVEL_INFORMATION)(HANDLE level, DWORD what, PVOID buffer, DWORD bytes, DWORD *needed);
typedef BOOL (WINAPI *SAFER_RECORD_EVENT)(HANDLE level, LPCWSTR path, PVOID reserved);

__declspec(dllimport) LONG   WINAPI RegCreateKeyExW(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HKEY *, DWORD *);
__declspec(dllimport) LONG   WINAPI RegOpenKeyExW(HKEY, LPCWSTR, DWORD, DWORD, HKEY *);
__declspec(dllimport) LONG   WINAPI RegSetValueExW(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG   WINAPI RegQueryValueExW(HKEY, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG   WINAPI RegDeleteKeyW(HKEY, LPCWSTR);
__declspec(dllimport) LONG   WINAPI RegDeleteValueW(HKEY, LPCWSTR);
__declspec(dllimport) LONG   WINAPI RegCloseKey(HKEY);
__declspec(dllimport) HANDLE WINAPI OpenEventLogW(LPCWSTR, LPCWSTR);
__declspec(dllimport) BOOL   WINAPI ReadEventLogW(HANDLE, DWORD, DWORD, PVOID, DWORD, DWORD *, DWORD *);
__declspec(dllimport) BOOL   WINAPI CloseEventLog(HANDLE);
__declspec(dllimport) DWORD  WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) DWORD  WINAPI GetLongPathNameW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) DWORD  WINAPI GetShortPathNameW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) BOOL   WINAPI CreateDirectoryW(LPCWSTR, PVOID);
__declspec(dllimport) BOOL   WINAPI RemoveDirectoryW(LPCWSTR);
__declspec(dllimport) BOOL   WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL   WINAPI SetCurrentDirectoryW(LPCWSTR);
__declspec(dllimport) BOOL   WINAPI SetEnvironmentVariableW(LPCWSTR, LPCWSTR);
__declspec(dllimport) BOOL   WINAPI DefineDosDeviceW(DWORD, LPCWSTR, LPCWSTR);

#define HKCU                        ((HKEY)(ULONG_PTR)0x80000001UL)
#define HKLM                        ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_ALL                     0x000F003Fu
#define REG_SZ_                     1u
#define REG_EXPAND_SZ_              2u
#define REG_BINARY_                 3u
#define REG_DWORD_                  4u
#define REG_QWORD_                  11u

#define COMPUTER                    1u
#define USER                        2u
#define DISALLOWED                  0u
#define CONSTRAINED                 0x10000u
#define NORMAL_USER                 0x20000u
#define UNRESTRICTED                0x40000u

#define BY_PATH                     0x00001u
#define BY_HASH                     0x00004u
#define BY_PUBLISHER                0x00008u
#define BY_ZONE                     0x00010u
#define BY_NT_PATH                  0x01000u

#define ASK_LEVEL                   1u
#define ASK_SCOPE                   2u
#define ASK_BUILT_IN                5u
#define ASK_ALL_RULES               14u
#define ASK_RULE                    15u
#define ASK_EXTENDED_ERROR          16u

#define ERROR_FILE_NOT_FOUND_       2u
#define ERROR_INVALID_HANDLE_       6u
#define ERROR_BAD_LENGTH_           24u
#define ERROR_INVALID_PARAMETER_    87u
#define ERROR_INSUFFICIENT_BUFFER_  122u
#define ERROR_NOT_FOUND_            1168u
#define ERROR_NOACCESS_             998u

#define POLICY_KEY                  L"Software\\Policies\\Microsoft\\Windows\\Safer\\CodeIdentifiers"
#define CALG_MD5_                   0x8003u

static SAFER_CREATE_LEVEL          g_createLevel;
static SAFER_CLOSE_LEVEL           g_closeLevel;
static SAFER_IDENTIFY_LEVEL        g_identify;
static SAFER_GET_LEVEL_INFORMATION g_getInformation;
static SAFER_RECORD_EVENT          g_recordEvent;

static WCHAR g_folder[TEST_PATH_CHARACTERS];            /* "...\EXWSafer Folder", long, without a "\" at its end */
static WCHAR g_program[TEST_PATH_CHARACTERS];           /* "...\EXWSafer Folder\Sub Folder\Program One.exe"        */

/*--------------------------------------------------------------------------- the policy --------*/
#define MOST_RULES                  12
/* The identifier of rule `number` of this test. */
static RULE_ID RuleId(DWORD number)
{
    RULE_ID id = { 0xE5A9F3B0, 0x52D1, 0x4C7E, { 0x9A, 0x41, 0x45, 0x58, 0x57, 0x53, 0x50, 0x00 } };
    id.Data4[7] = (BYTE)number;
    return id;
}

static LPWSTR PutHex(LPWSTR at, DWORD value, int digits)
{
    while (digits-- > 0) *at++ = L"0123456789abcdef"[(value >> (digits * 4)) & 15];
    return at;
}

static void RuleText(DWORD number, LPWSTR text)
{
    RULE_ID id = RuleId(number);
    int index;
    *text++ = '{'; text = PutHex(text, id.Data1, 8);
    *text++ = '-'; text = PutHex(text, id.Data2, 4);
    *text++ = '-'; text = PutHex(text, id.Data3, 4);
    *text++ = '-'; text = PutHex(PutHex(text, id.Data4[0], 2), id.Data4[1], 2);
    *text++ = '-'; for (index = 2; index < 8; index++) text = PutHex(text, id.Data4[index], 2);
    *text++ = '}'; *text = 0;
}

static void RuleKey(LPWSTR path, DWORD level, LPCWSTR type, DWORD number)
{
    path[0] = 0;
    AppendWide(path, POLICY_KEY L"\\");
    AppendWideNumber(path, level);
    AppendWide(path, L"\\");
    AppendWide(path, type);
    AppendWide(path, L"\\");
    RuleText(number, path + WideLength(path));
}

/* Windows XP reads the rules again when the policy's own key has changed -- group policy writes its
   settings there -- since it has read them, by the clock of the registry, and no level is open. */
static HKEY g_policy;

static void AnnounceChange(void)
{
    static DWORD changes;
    Sleep(20);
    changes++;
    RegSetValueExW(g_policy, L"ExWrapperTest", 0, REG_DWORD_, (const BYTE *)&changes, sizeof(changes));
}

static const DWORD  kLevels[] = { DISALLOWED, CONSTRAINED, NORMAL_USER, UNRESTRICTED };
static const LPCWSTR kTypes[] = { L"Paths", L"Hashes", L"UrlZones" };

static void RemoveRules(void)
{
    WCHAR path[300];
    DWORD number, level, type;
    for (number = 0; number < MOST_RULES; number++)
        for (level = 0; level < 4; level++)
            for (type = 0; type < 3; type++) {
                RuleKey(path, kLevels[level], kTypes[type], number);
                RegDeleteKeyW(HKLM, path);
                RegDeleteKeyW(HKCU, path);
            }
    AnnounceChange();
}

static HKEY NewRule(DWORD scope, DWORD level, LPCWSTR type, DWORD number, DWORD flags)
{
    WCHAR path[300];
    DWORD modified[2] = { 0x12345678, 0x01C00000 };
    HKEY key = NULL;
    RuleKey(path, level, type, number);
    if (RegCreateKeyExW(scope == COMPUTER ? HKLM : HKCU, path, 0, NULL, 0, KEY_ALL, NULL, &key, NULL) != 0) return NULL;
    RegSetValueExW(key, L"SaferFlags", 0, REG_DWORD_, (const BYTE *)&flags, sizeof(flags));
    RegSetValueExW(key, L"Description", 0, REG_SZ_, (const BYTE *)L"ExWrapper test", 30);
    RegSetValueExW(key, L"LastModified", 0, REG_QWORD_, (const BYTE *)modified, sizeof(modified));
    return key;
}

static void PathRule(DWORD scope, DWORD level, DWORD number, LPCWSTR pattern, DWORD valueType, DWORD flags)
{
    HKEY key = NewRule(scope, level, L"Paths", number, flags);
    RegSetValueExW(key, L"ItemData", 0, valueType, (const BYTE *)pattern, (DWORD)(WideLength(pattern) + 1) * sizeof(WCHAR));
    RegCloseKey(key);
    AnnounceChange();
}

static void HashRule(DWORD level, DWORD number, const BYTE *hash, DWORD hashBytes, ULONGLONG imageBytes)
{
    HKEY key = NewRule(COMPUTER, level, L"Hashes", number, 0);
    DWORD algorithm = CALG_MD5_;
    RegSetValueExW(key, L"FriendlyName", 0, REG_SZ_, (const BYTE *)L"One program", 24);
    RegSetValueExW(key, L"ItemData", 0, REG_BINARY_, hash, hashBytes);
    RegSetValueExW(key, L"HashAlg", 0, REG_DWORD_, (const BYTE *)&algorithm, sizeof(algorithm));
    RegSetValueExW(key, L"ItemSize", 0, REG_QWORD_, (const BYTE *)&imageBytes, sizeof(imageBytes));
    RegCloseKey(key);
    AnnounceChange();
}

static void ZoneRule(DWORD level, DWORD number, DWORD zone)
{
    HKEY key = NewRule(COMPUTER, level, L"UrlZones", number, 0);
    RegSetValueExW(key, L"ItemData", 0, REG_DWORD_, (const BYTE *)&zone, sizeof(zone));
    RegCloseKey(key);
    AnnounceChange();
}

/* The settings this test changes, as they were. */
typedef struct { LPCWSTR Name; BOOL WasThere; DWORD Type, Bytes; BYTE Data[600]; } SETTING;
static SETTING g_settings[] = { { L"DefaultLevel" }, { L"PolicyScope" }, { L"TransparentEnabled" }, { L"LogFileName" } };
static BOOL    g_isPolicyNew;

static void SetNumber(LPCWSTR name, DWORD value)
{
    RegSetValueExW(g_policy, name, 0, REG_DWORD_, (const BYTE *)&value, sizeof(value));
    AnnounceChange();
}

static BOOL KeepSettings(void)
{
    DWORD index, disposition;
    if (RegCreateKeyExW(HKLM, POLICY_KEY, 0, NULL, 0, KEY_ALL, NULL, &g_policy, &disposition) != 0) return FALSE;
    g_isPolicyNew = disposition == 1;
    for (index = 0; index < 4; index++) {
        SETTING *setting = &g_settings[index];
        setting->Bytes = sizeof(setting->Data);
        setting->WasThere = RegQueryValueExW(g_policy, setting->Name, NULL, &setting->Type, setting->Data, &setting->Bytes) == 0;
    }
    SetNumber(L"TransparentEnabled", 0);
    SetNumber(L"DefaultLevel", UNRESTRICTED);
    SetNumber(L"PolicyScope", 0);
    RegDeleteValueW(g_policy, L"LogFileName");
    return TRUE;
}

static void PutSettingsBack(void)
{
    WCHAR path[200];
    DWORD index, type;
    for (index = 0; index < 4; index++) {
        SETTING *setting = &g_settings[index];
        if (setting->WasThere) RegSetValueExW(g_policy, setting->Name, 0, setting->Type, setting->Data, setting->Bytes);
        else                   RegDeleteValueW(g_policy, setting->Name);
    }
    RegDeleteValueW(g_policy, L"ExWrapperTest");
    /* The folders for rules that were not there; one with other rules in it stays. */
    for (index = 0; index < 4; index++) {
        for (type = 0; type <= 3; type++) {
            path[0] = 0;
            AppendWideNumber(path, kLevels[index]);
            if (type < 3) { AppendWide(path, L"\\"); AppendWide(path, kTypes[type]); }
            if (g_isPolicyNew) RegDeleteKeyW(g_policy, path);
        }
    }
    RegCloseKey(g_policy);
    if (g_isPolicyNew) RegDeleteKeyW(HKLM, POLICY_KEY);
}

/*--------------------------------------------------------------------------- questions ---------*/
#define THE_DEFAULT                 100u
#define THE_PUBLISHER               101u
#define NO_RULE                     102u

static BOOL IsSameId(const RULE_ID *first, const RULE_ID *second)
{
    const DWORD *one = (const DWORD *)first, *other = (const DWORD *)second;
    return one[0] == other[0] && one[1] == other[1] && one[2] == other[2] && one[3] == other[3];
}

/* The rule a level was found by, as a number of this test's. */
static DWORD RuleOf(HANDLE level)
{
    static const RULE_ID byDefault   = { 0x11015445, 0xD282, 0x4F86, { 0x96, 0xA2, 0x9E, 0x48, 0x5F, 0x59, 0x33, 0x02 } };
    static const RULE_ID byPublisher = { 0xC59E7B5A, 0xAF71, 0x4595, { 0xB8, 0xDB, 0x46, 0xB4, 0x91, 0xE8, 0x90, 0x07 } };
    static DWORD buffer[1000];              /* only the program's first thread asks */
    DWORD needed = 0, number;
    IDENTIFICATION *identification = (IDENTIFICATION *)buffer;

    memset(buffer, 0, sizeof(IDENTIFICATION));
    identification->Size = sizeof(buffer);
    if (!g_getInformation(level, ASK_RULE, buffer, sizeof(buffer), &needed)) return NO_RULE;
    if (IsSameId(&identification->Rule, &byDefault)) return THE_DEFAULT;
    if (IsSameId(&identification->Rule, &byPublisher)) return THE_PUBLISHER;
    for (number = 0; number < MOST_RULES; number++) {
        RULE_ID id = RuleId(number);
        if (IsSameId(&identification->Rule, &id)) return number;
    }
    return NO_RULE;
}

static void Ask(CODE_PROPERTIES *properties, LPCWSTR path, DWORD checkFlags)
{
    memset(properties, 0, sizeof(*properties));
    properties->Size = sizeof(*properties);
    properties->CheckFlags = checkFlags;
    properties->ImagePath = path;
    properties->UiChoice = 2;                           /* WTD_UI_NONE */
}

/* One question and both halves of its answer. */
static __declspec(noinline) void Expect(const CODE_PROPERTIES *properties, DWORD count, DWORD expectedLevel, DWORD expectedRule, const char *part, const char *what)
{
    HANDLE level = NULL;
    DWORD value = 0xDEAD, needed = 0, rule;
    char text[TEST_LINE_BYTES], *at;

    SetLastError(0);
    if (!g_identify(count, properties, &level, NULL)) { Check(FALSE, part, what, GetLastError()); return; }
    g_getInformation(level, ASK_LEVEL, &value, sizeof(value), &needed);
    rule = RuleOf(level);
    g_closeLevel(level);
    at = PutText(PutText(text, what), ", rule ");
    at = PutNumber(at, rule, 10);
    if (rule != expectedRule || value != expectedLevel) {
        at = PutNumber(PutText(at, " (expected rule "), expectedRule, 10);
        at = PutText(PutValue(PutText(at, ", level "), expectedLevel), ")");
    }
    PutText(at, ", level");
    Check(rule == expectedRule && value == expectedLevel, part, text, value);
}

static void ExpectFor(LPCWSTR path, DWORD expectedLevel, DWORD expectedRule, const char *part, const char *what)
{
    CODE_PROPERTIES properties;
    Ask(&properties, path, BY_PATH);
    Expect(&properties, 1, expectedLevel, expectedRule, part, what);
}

/*--------------------------------------------------------------------------- refused -----------*/
static void CheckError(BOOL isDone, DWORD expectedError, const char *part, const char *what)
{
    DWORD error = GetLastError();
    CheckValue(isDone ? 0 : error, expectedError, part, what);
}

static __declspec(noinline) void TestRefused(void)
{
    CODE_PROPERTIES properties;
    HANDLE level = NULL, closed;
    DWORD value, needed;

    Ask(&properties, g_program, BY_PATH);
    SetLastError(0);
    CheckError(g_identify(1, &properties, NULL, NULL), ERROR_NOACCESS_, "refused", "no place for the level, error");
    properties.Size--;
    CheckError(g_identify(1, &properties, &level, NULL), ERROR_BAD_LENGTH_, "refused", "properties of another size, error");
    Ask(&properties, NULL, BY_PATH);
    properties.ImageFile = (HANDLE)(ULONG_PTR)0x4444;
    CheckError(g_identify(1, &properties, &level, NULL), ERROR_INVALID_PARAMETER_, "refused", "a file without a name, error");
    CheckError(g_createLevel(3, NORMAL_USER, 1, &level, NULL), ERROR_INVALID_PARAMETER_, "refused", "a scope there is not, error");
    CheckError(g_createLevel(COMPUTER, 0x12345, 1, &level, NULL), ERROR_NOT_FOUND_, "refused", "a level there is not, error");
    CheckError(g_createLevel(COMPUTER, NORMAL_USER, 1, NULL, NULL), ERROR_NOACCESS_, "refused", "no place for a new level, error");
    CheckError(g_createLevel(COMPUTER, NORMAL_USER, 1, &level, NULL), 0, "refused", "a level there is, error");
    CheckError(g_getInformation(level, ASK_LEVEL, &value, sizeof(value), NULL), ERROR_INVALID_PARAMETER_, "refused", "no place for the size, error");
    needed = 0;
    CheckError(g_getInformation(level, ASK_LEVEL, NULL, 0, &needed), ERROR_INSUFFICIENT_BUFFER_, "refused", "no buffer, error");
    CheckValue(needed, 4, "refused", "but the size that is needed");
    CheckError(g_getInformation(level, 99, &value, sizeof(value), &needed), ERROR_INVALID_PARAMETER_, "refused", "a question there is not, error");
    closed = level;
    CheckError(g_closeLevel(level), 0, "refused", "the level is closed, error");
    CheckError(g_closeLevel(closed), ERROR_INVALID_HANDLE_, "refused", "once more, error");
    CheckError(g_getInformation(closed, ASK_LEVEL, &value, sizeof(value), &needed), ERROR_INVALID_HANDLE_, "refused", "a question about it, error");
    CheckError(g_closeLevel(NULL), ERROR_INVALID_HANDLE_, "refused", "no handle, error");
}

/*--------------------------------------------------------------------------- paths -------------*/
static void Join(LPWSTR path, LPCWSTR folder, LPCWSTR rest) { path[0] = 0; AppendWide(path, folder); AppendWide(path, rest); }

/* One path rule at a time: whether it is for the program. */
static __declspec(noinline) void OnePathRule(LPCWSTR pattern, DWORD valueType, BOOL isForIt, const char *what)
{
    PathRule(COMPUTER, DISALLOWED, 0, pattern, valueType, 0);
    ExpectFor(g_program, isForIt ? DISALLOWED : UNRESTRICTED, isForIt ? 0 : THE_DEFAULT, "paths", what);
    RemoveRules();
}

static __declspec(noinline) void TestPaths(void)
{
    WCHAR path[2 * TEST_PATH_CHARACTERS], other[2 * TEST_PATH_CHARACTERS];
    DWORD index;
    HKEY key;

    ExpectFor(g_program, UNRESTRICTED, THE_DEFAULT, "paths", "no rule");
    OnePathRule(g_program, REG_SZ_, TRUE, "the file itself");
    for (index = 0, path[0] = 0; g_program[index] != 0; index++)
        path[index] = g_program[index] >= 'a' && g_program[index] <= 'z' ? (WCHAR)(g_program[index] - 32) : g_program[index];
    path[index] = 0;
    OnePathRule(path, REG_SZ_, TRUE, "in capitals");
    OnePathRule(g_folder, REG_SZ_, TRUE, "a folder above it");
    Join(path, g_folder, L"\\");
    OnePathRule(path, REG_SZ_, TRUE, "a folder above it with its \\");
    Join(path, g_folder, L"\\Sub");
    OnePathRule(path, REG_SZ_, FALSE, "the beginning of a folder's name");
    Join(path, g_folder, L"\\Sub*");
    OnePathRule(path, REG_SZ_, TRUE, "the beginning of a folder's name with *");
    Join(path, g_folder, L"\\*");
    OnePathRule(path, REG_SZ_, TRUE, "everything in a folder above it");
    Join(path, g_folder, L"\\*.exe");
    OnePathRule(path, REG_SZ_, FALSE, "programs of the folder above its own");
    Join(path, g_folder, L"\\*\\*.exe");
    OnePathRule(path, REG_SZ_, TRUE, "programs of the folders there");
    Join(path, g_folder, L"\\Sub Folder\\Program ???.exe");
    OnePathRule(path, REG_SZ_, TRUE, "three ? for three characters");
    Join(path, g_folder, L"\\Sub Folder\\Program ?????.exe");
    OnePathRule(path, REG_SZ_, TRUE, "five ? for three characters");
    Join(path, g_folder, L"\\Sub Folder\\Program ??.exe");
    OnePathRule(path, REG_SZ_, FALSE, "two ? for three characters");
    OnePathRule(L"*.exe", REG_SZ_, TRUE, "every program");
    OnePathRule(L"*.EXE", REG_SZ_, TRUE, "every program, in capitals");
    OnePathRule(L"Program One.exe", REG_SZ_, TRUE, "its name anywhere");
    OnePathRule(L"Program*", REG_SZ_, TRUE, "its name's beginning anywhere");
    OnePathRule(L"Program", REG_SZ_, FALSE, "its name without the ending");
    OnePathRule(L"Sub Folder", REG_SZ_, FALSE, "its folder's name anywhere");
    OnePathRule(L"*.com", REG_SZ_, FALSE, "another kind of program");
    OnePathRule(L"*", REG_SZ_, TRUE, "everything");
    OnePathRule(L"", REG_SZ_, FALSE, "nothing");

    /* Variables and the registry. */
    SetEnvironmentVariableW(L"EXWSAFERTEST", g_folder);
    OnePathRule(L"%EXWSAFERTEST%", REG_EXPAND_SZ_, TRUE, "a variable");
    OnePathRule(L"%EXWSAFERTEST%\\Sub Folder\\*.exe", REG_EXPAND_SZ_, TRUE, "a variable with more behind it");
    OnePathRule(L"%EXWSAFERTEST%", REG_SZ_, FALSE, "a variable in a text that is not to be expanded");
    OnePathRule(L"%EXWSAFERTESTNONE%\\Sub Folder", REG_EXPAND_SZ_, FALSE, "a variable there is not");
    if (RegCreateKeyExW(HKLM, L"SOFTWARE\\ExWrapperSaferTest", 0, NULL, 0, KEY_ALL, NULL, &key, NULL) == 0) {
        RegSetValueExW(key, L"Folder", 0, REG_SZ_, (const BYTE *)g_folder, (DWORD)(WideLength(g_folder) + 1) * sizeof(WCHAR));
        RegCloseKey(key);
    }
    OnePathRule(L"%HKEY_LOCAL_MACHINE\\SOFTWARE\\ExWrapperSaferTest\\Folder%", REG_EXPAND_SZ_, TRUE, "a value of the registry");
    OnePathRule(L"%HKEY_LOCAL_MACHINE\\SOFTWARE\\ExWrapperSaferTest\\Folder%Sub Folder", REG_EXPAND_SZ_, TRUE, "a value with more behind it");
    OnePathRule(L"%HKEY_LOCAL_MACHINE\\SOFTWARE\\ExWrapperSaferTest\\Folder%*", REG_EXPAND_SZ_, TRUE, "a value with a wildcard behind it");
    OnePathRule(L"%HKEY_LOCAL_MACHINE\\SOFTWARE\\ExWrapperSaferTest\\Folder%*\\*.exe", REG_EXPAND_SZ_, FALSE, "a value with a folder and a name behind it");
    OnePathRule(L"%HKEY_LOCAL_MACHINE\\SOFTWARE\\ExWrapperSaferTest\\None%", REG_EXPAND_SZ_, FALSE, "a value there is not");
    OnePathRule(L"%HKEY_LOCAL_MACHINE\\SOFTWARE\\ExWrapperSaferTest\\Folder%", REG_SZ_, FALSE, "a value in a text that is not to be expanded");
    RegDeleteKeyW(HKLM, L"SOFTWARE\\ExWrapperSaferTest");

    /* Short names, in the rule and in the question. */
    if (GetShortPathNameW(g_folder, path, TEST_PATH_CHARACTERS) != 0) OnePathRule(path, REG_SZ_, TRUE, "a folder's short name");
    PathRule(COMPUTER, DISALLOWED, 0, g_program, REG_SZ_, 0);
    if (GetShortPathNameW(g_program, path, TEST_PATH_CHARACTERS) != 0)
        ExpectFor(path, DISALLOWED, 0, "paths", "asked by the short name");
    SetCurrentDirectoryW(g_folder);
    ExpectFor(L"Sub Folder\\..\\Sub Folder\\Program One.exe", DISALLOWED, 0, "paths", "asked by a relative name");
    if (DefineDosDeviceW(0, L"Q:", g_folder)) {
        ExpectFor(L"Q:\\Sub Folder\\Program One.exe", DISALLOWED, 0, "paths", "asked by a name on a SUBST drive");
        DefineDosDeviceW(2 /* DDD_REMOVE_DEFINITION */, L"Q:", NULL);
    }
    {
        CODE_PROPERTIES properties;
        Join(path, L"\\??\\", g_program);
        Ask(&properties, path, BY_PATH | BY_NT_PATH);
        Expect(&properties, 1, DISALLOWED, 0, "paths", "asked by the kernel's name");
        Ask(&properties, g_program, BY_PATH);
        properties.ImageFile = CreateFileW(g_program, GENERIC_READ_, 1, NULL, OPEN_EXISTING_, 0, NULL);
        Expect(&properties, 1, DISALLOWED, 0, "paths", "asked with the file open");
        CloseHandle(properties.ImageFile);
        Ask(&properties, g_program, BY_HASH);
        Expect(&properties, 1, UNRESTRICTED, THE_DEFAULT, "paths", "nobody asks for paths");
    }
    RemoveRules();
    Join(path, g_folder, L"\\Nobody.exe");
    PathRule(COMPUTER, DISALLOWED, 0, g_folder, REG_SZ_, 0);
    ExpectFor(path, DISALLOWED, 0, "paths", "a file there is not");
    RemoveRules();

    /* Which of several. */
    PathRule(COMPUTER, DISALLOWED, 1, g_folder, REG_SZ_, 0);
    PathRule(COMPUTER, UNRESTRICTED, 2, g_program, REG_SZ_, 0);
    ExpectFor(g_program, UNRESTRICTED, 2, "paths", "the file's own rule before its folder's");
    Join(path, g_folder, L"\\Sub Folder\\Program Two.exe");
    ExpectFor(path, DISALLOWED, 1, "paths", "its neighbour has the folder's");
    Join(other, g_folder, L"\\Sub Folder");
    PathRule(COMPUTER, NORMAL_USER, 3, other, REG_SZ_, 0);
    ExpectFor(path, NORMAL_USER, 3, "paths", "the nearer folder's rule");
    PathRule(COMPUTER, UNRESTRICTED, 4, other, REG_SZ_, 0);
    ExpectFor(path, NORMAL_USER, 3, "paths", "of two for one folder the more restrictive one");
    Join(other, g_folder, L"\\Sub Folder\\*.exe");
    PathRule(COMPUTER, CONSTRAINED, 5, other, REG_SZ_, 0);
    ExpectFor(path, CONSTRAINED, 5, "paths", "the folder's programs before the folder");
    PathRule(COMPUTER, DISALLOWED, 6, L"*.exe", REG_SZ_, 0);
    ExpectFor(path, CONSTRAINED, 5, "paths", "the folder's programs before every program");
    ExpectFor(g_program, UNRESTRICTED, 2, "paths", "and still the file's own first");
    RemoveRules();
    PathRule(COMPUTER, NORMAL_USER, 1, L"*.exe", REG_SZ_, 0);
    PathRule(COMPUTER, CONSTRAINED, 2, L"Program*", REG_SZ_, 0);
    PathRule(COMPUTER, UNRESTRICTED, 3, L"Program One.exe", REG_SZ_, 0);
    ExpectFor(g_program, CONSTRAINED, 2, "paths", "of three for a name anywhere the most restrictive one");
    RemoveRules();
}

/*--------------------------------------------------------------------------- hash, zone --------*/
/* The MD5 of the program's contents, "ExWrapper test program one\r\n". */
static const BYTE kProgramText[] = "ExWrapper test program one\r\n";
#define PROGRAM_BYTES               (sizeof(kProgramText) - 1)
static BYTE g_programHash[16];

static __declspec(noinline) void TestHashAndZone(void)
{
    CODE_PROPERTIES properties;
    BYTE other[16];
    DWORD index;

    for (index = 0; index < 16; index++) other[index] = (BYTE)~g_programHash[index];
    Ask(&properties, g_program, BY_HASH | BY_PATH);
    HashRule(NORMAL_USER, 1, g_programHash, 16, PROGRAM_BYTES);
    Expect(&properties, 1, NORMAL_USER, 1, "hash", "the file's");
    PathRule(COMPUTER, DISALLOWED, 2, g_program, REG_SZ_, 0);
    Expect(&properties, 1, NORMAL_USER, 1, "hash", "before the file's path");
    HashRule(CONSTRAINED, 3, g_programHash, 16, PROGRAM_BYTES);
    Expect(&properties, 1, CONSTRAINED, 3, "hash", "of two the more restrictive one");
    Ask(&properties, g_program, BY_PATH);
    Expect(&properties, 1, DISALLOWED, 2, "hash", "nobody asks for it: the path");
    RemoveRules();
    HashRule(DISALLOWED, 1, g_programHash, 16, PROGRAM_BYTES + 1);
    HashRule(DISALLOWED, 2, other, 16, PROGRAM_BYTES);
    Ask(&properties, g_program, BY_HASH | BY_PATH);
    Expect(&properties, 1, UNRESTRICTED, THE_DEFAULT, "hash", "another size, another hash");
    RemoveRules();
    HashRule(DISALLOWED, 1, g_programHash, 16, PROGRAM_BYTES);
    Ask(&properties, NULL, BY_HASH);
    memcpy(properties.ImageHash, g_programHash, 16);
    properties.ImageHashSize = 16;
    properties.ImageSize = PROGRAM_BYTES;
    properties.HashAlgorithm = CALG_MD5_;
    Expect(&properties, 1, DISALLOWED, 1, "hash", "the caller's hash, without a file");
    Ask(&properties, NULL, BY_HASH);
    properties.ByteBlock = (BYTE *)kProgramText;
    properties.ImageSize = PROGRAM_BYTES;
    Expect(&properties, 1, DISALLOWED, 1, "hash", "the file in the caller's memory");
    RemoveRules();

    ZoneRule(NORMAL_USER, 1, 3);
    Ask(&properties, g_program, BY_PATH | BY_ZONE);
    properties.UrlZone = 3;
    Expect(&properties, 1, NORMAL_USER, 1, "zone", "the Internet's");
    properties.UrlZone = 1;
    Expect(&properties, 1, UNRESTRICTED, THE_DEFAULT, "zone", "another zone");
    properties.UrlZone = 3;
    PathRule(COMPUTER, DISALLOWED, 2, g_folder, REG_SZ_, 0);
    Expect(&properties, 1, DISALLOWED, 2, "zone", "a more restrictive folder");
    RemoveRules();
    ZoneRule(NORMAL_USER, 1, 3);
    PathRule(COMPUTER, UNRESTRICTED, 2, g_folder, REG_SZ_, 0);
    Expect(&properties, 1, NORMAL_USER, 1, "zone", "a less restrictive folder");
    PathRule(COMPUTER, UNRESTRICTED, 3, g_program, REG_SZ_, 0);
    Expect(&properties, 1, UNRESTRICTED, 3, "zone", "the file's own rule before the zone's");
    RemoveRules();
}

/*--------------------------------------------------------------------------- several -----------*/
static __declspec(noinline) void TestSeveral(void)
{
    CODE_PROPERTIES properties[3];
    WCHAR second[TEST_PATH_CHARACTERS];
    DWORD level = 0xDEAD;
    HANDLE child;

    Join(second, g_folder, L"\\Sub Folder\\Program Two.exe");
    PathRule(COMPUTER, NORMAL_USER, 1, g_program, REG_SZ_, 0);
    PathRule(COMPUTER, CONSTRAINED, 2, second, REG_SZ_, 0);
    Ask(&properties[0], g_program, BY_PATH);
    Ask(&properties[1], second, BY_PATH);
    Ask(&properties[2], g_program, BY_PATH);
    Expect(properties, 3, CONSTRAINED, 2, "several", "three files: the most restricted one");
    /* (Windows XP looks at the first file's name also when there is none: a place for it is needed.) */
    Expect(properties, 0, UNRESTRICTED, THE_DEFAULT, "several", "no file: the default level");
    RemoveRules();

    PathRule(USER, DISALLOWED, 1, g_program, REG_SZ_, 0);
    ExpectFor(g_program, DISALLOWED, 1, "several", "a rule of the user's");
    PathRule(COMPUTER, UNRESTRICTED, 2, g_program, REG_SZ_, 0);
    ExpectFor(g_program, DISALLOWED, 1, "several", "and the computer's less restrictive one");
    RemoveRules();

    SetNumber(L"DefaultLevel", DISALLOWED);
    ExpectFor(g_program, DISALLOWED, THE_DEFAULT, "several", "everything is refused by default");
    PathRule(COMPUTER, UNRESTRICTED, 1, g_folder, REG_SZ_, 0);
    ExpectFor(g_program, UNRESTRICTED, 1, "several", "but for a folder");
    RemoveRules();
    /* Windows XP reads this one once in the life of a program. */
    SetNumber(L"PolicyScope", 1);
    child = StartMyself(L"LEVEL");
    if (child != NULL && WaitForSingleObject(child, 60000) == WAIT_OBJECT_0_) GetExitCodeProcess(child, &level);
    if (child != NULL) CloseHandle(child);
    CheckValue(level, UNRESTRICTED + THE_DEFAULT, "several", "the policy is not for administrators: level and rule");
    SetNumber(L"PolicyScope", 0);
    SetNumber(L"DefaultLevel", UNRESTRICTED);
}

/* Another program of this test: the level of the file as its exit code, and the rule's number. */
static __declspec(noinline) DWORD LevelAndRule(void)
{
    CODE_PROPERTIES properties;
    DWORD value = 0xDEAD0000, needed;
    HANDLE level;

    Ask(&properties, g_program, BY_PATH);
    if (!g_identify(1, &properties, &level, NULL)) return GetLastError();
    g_getInformation(level, ASK_LEVEL, &value, sizeof(value), &needed);
    value += RuleOf(level);
    g_closeLevel(level);
    return value;
}

/*--------------------------------------------------------------------------- told --------------*/
static __declspec(noinline) void TestTold(void)
{
    CODE_PROPERTIES properties;
    HANDLE level = NULL;
    static DWORD buffer[1000];
    DWORD value, needed = 0, index, count;
    BYTE *bytes = (BYTE *)buffer;
    IDENTIFICATION *rule = (IDENTIFICATION *)buffer;
    RULE_ID id;

    PathRule(COMPUTER, NORMAL_USER, 1, g_folder, REG_SZ_, 7);
    HashRule(NORMAL_USER, 2, g_programHash, 16, PROGRAM_BYTES);
    ZoneRule(NORMAL_USER, 3, 3);
    PathRule(COMPUTER, DISALLOWED, 4, L"*.nothing", REG_SZ_, 0);
    Ask(&properties, g_program, BY_PATH);
    if (!g_identify(1, &properties, &level, NULL)) { Check(FALSE, "told", "the level, last error", GetLastError()); return; }

    Check(g_getInformation(level, ASK_LEVEL, &value, 4, &needed) && value == NORMAL_USER && needed == 4, "told", "the level", value);
    Check(g_getInformation(level, ASK_SCOPE, &value, 4, &needed) && value == COMPUTER && needed == 4, "told", "the scope", value);
    Check(g_getInformation(level, ASK_BUILT_IN, &value, 4, &needed) && value == 1 && needed == 4, "told", "that Windows has made the level", value);
    Check(g_getInformation(level, ASK_EXTENDED_ERROR, &value, 4, &needed) && value == 0 && needed == 4, "told", "what the signature's check said", value);

    /* All rules of this level. */
    SetLastError(0);
    Check(!g_getInformation(level, ASK_ALL_RULES, buffer, 16, &needed) && GetLastError() == ERROR_INSUFFICIENT_BUFFER_, "told",
          "too little room for its rules, last error", GetLastError());
    Check(needed >= 48 && needed % 16 == 0, "told", "they need bytes", needed);
    count = needed / 16;
    Check(g_getInformation(level, ASK_ALL_RULES, buffer, sizeof(buffer), &needed), "told", "its rules, last error", GetLastError());
    for (index = 0, value = 0; index < count; index++) {
        DWORD number;
        for (number = 1; number <= 4; number++) { id = RuleId(number); if (IsSameId(&((RULE_ID *)buffer)[index], &id)) value |= 1u << number; }
    }
    CheckValue(value, 2 | 4 | 8, "told", "they are the three of this level");

    /* The path rule, which has led here. */
    memset(buffer, 0, sizeof(buffer));
    SetLastError(0);
    Check(!g_getInformation(level, ASK_RULE, NULL, 0, &needed) && GetLastError() == ERROR_INSUFFICIENT_BUFFER_ && needed == 0x20, "told",
          "no buffer for a rule: it needs", needed);
    rule->Size = sizeof(IDENTIFICATION);
    Check(!g_getInformation(level, ASK_RULE, buffer, sizeof(IDENTIFICATION), &needed) && GetLastError() == ERROR_INSUFFICIENT_BUFFER_, "told",
          "too little room for the path, last error", GetLastError());
    CheckValue(needed, (DWORD)(0x22A + WideLength(g_folder) * 2), "told", "the path rule needs");
    memset(buffer, 0, sizeof(buffer));
    rule->Size = sizeof(buffer);
    Check(g_getInformation(level, ASK_RULE, buffer, sizeof(buffer), &needed), "told", "the rule, last error", GetLastError());
    id = RuleId(1);
    Check(rule->Type == 1 && IsSameId(&rule->Rule, &id), "told", "it is the path rule", rule->Type);
    CheckValue(rule->Size, needed, "told", "its size");
    Check(rule->LastModified[0] == 0x12345678 && rule->LastModified[1] == 0x01C00000, "told", "when it was changed", rule->LastModified[1]);
    Check(IsSameWide((LPCWSTR)(bytes + 0x20), L"ExWrapper test"), "told", "its description", 0);
    Check(*(LPCWSTR *)(bytes + 0x220) == (LPCWSTR)(bytes + 0x228) && IsSameWide(*(LPCWSTR *)(bytes + 0x220), g_folder), "told", "its path", 0);
    CheckValue(*(DWORD *)(bytes + 0x224), 7, "told", "its flags");

    /* The others by their identifiers. */
    memset(buffer, 0, sizeof(buffer));
    rule->Size = sizeof(buffer);
    rule->Rule = RuleId(2);
    Check(g_getInformation(level, ASK_RULE, buffer, sizeof(buffer), &needed) && needed == 0x478 && rule->Size == 0x478, "told",
          "the hash rule needs", needed);
    Check(rule->Type == 2 && IsSameWide((LPCWSTR)(bytes + 0x220), L"One program") && *(DWORD *)(bytes + 0x420) == 16 &&
          *(DWORD *)(bytes + 0x424) == *(const DWORD *)g_programHash && *(DWORD *)(bytes + 0x464) == CALG_MD5_ &&
          *(DWORD *)(bytes + 0x468) == PROGRAM_BYTES, "told", "its name, hash, algorithm and size", *(DWORD *)(bytes + 0x468));
    memset(buffer, 0, sizeof(buffer));
    rule->Size = sizeof(buffer);
    rule->Rule = RuleId(3);
    Check(g_getInformation(level, ASK_RULE, buffer, sizeof(buffer), &needed) && needed == 0x28 && rule->Type == 3 &&
          *(DWORD *)(bytes + 0x20) == 3, "told", "the zone rule, its zone", *(DWORD *)(bytes + 0x20));
    memset(buffer, 0, sizeof(buffer));
    rule->Size = sizeof(buffer);
    rule->Rule = RuleId(4);
    CheckError(g_getInformation(level, ASK_RULE, buffer, sizeof(buffer), &needed), ERROR_NOT_FOUND_, "told", "a rule of another level, error");
    g_closeLevel(level);

    /* A level the program has asked for itself was found by nothing. */
    g_createLevel(COMPUTER, NORMAL_USER, 1, &level, NULL);
    memset(buffer, 0, sizeof(buffer));
    rule->Size = sizeof(buffer);
    CheckError(g_getInformation(level, ASK_RULE, buffer, sizeof(buffer), &needed), ERROR_NOT_FOUND_, "told", "the rule of a level one has asked for, error");
    g_closeLevel(level);
    RemoveRules();
}

/*--------------------------------------------------------------------------- log ---------------*/
/* The newest entry of the Application log that came from the policies: its number, and whether the
   text is among its strings. */
static DWORD LastEvent(LPCWSTR text, BOOL *hasText)
{
    static BYTE buffer[65536];
    HANDLE log = OpenEventLogW(NULL, L"Application");
    DWORD bytes = 0, needed = 0, number = 0;

    *hasText = FALSE;
    while (log != NULL && number == 0 &&
           ReadEventLogW(log, 0x9 /* SEQUENTIAL | BACKWARDS */, 0, buffer, sizeof(buffer), &bytes, &needed)) {
        BYTE *at = buffer;
        while (at < buffer + bytes && number == 0) {
            if (IsSameWide((LPCWSTR)(at + 0x38), L"Software Restriction Policies")) {
                LPCWSTR string = (LPCWSTR)(at + *(DWORD *)(at + 0x24));
                WORD count = *(WORD *)(at + 0x1A);
                number = *(DWORD *)(at + 0x14);
                while (count-- != 0) { if (IsSameWide(string, text)) *hasText = TRUE; string += WideLength(string) + 1; }
            }
            at += *(DWORD *)at;
        }
    }
    if (log != NULL) CloseEventLog(log);
    return number;
}

static BOOL ContainsWide(LPCWSTR text, LPCWSTR part)
{
    for (; *text != 0; text++) {
        SIZE_T index = 0;
        while (part[index] != 0 && text[index] == part[index]) index++;
        if (part[index] == 0) return TRUE;
    }
    return FALSE;
}

static __declspec(noinline) void TestLog(void)
{
    static WCHAR written[8000];
    WCHAR logName[TEST_PATH_CHARACTERS], rule[64];
    CODE_PROPERTIES properties;
    HANDLE level = NULL, file;
    DWORD bytes = 0, number;
    BOOL hasPath;

    Join(logName, g_folder, L"\\Safer.log");
    RegSetValueExW(g_policy, L"LogFileName", 0, REG_SZ_, (const BYTE *)logName, (DWORD)(WideLength(logName) + 1) * sizeof(WCHAR));
    PathRule(COMPUTER, DISALLOWED, 1, g_folder, REG_SZ_, 0);
    Ask(&properties, g_program, BY_PATH);
    if (!Check(g_identify(1, &properties, &level, NULL), "log", "a refused file, last error", GetLastError())) return;
    RegDeleteValueW(g_policy, L"LogFileName");
    file = CreateFileW(logName, GENERIC_READ_, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL);
    if (Check(file != INVALID_HANDLE_VALUE, "log", "the policy's log file is there, last error", GetLastError())) {
        ReadFile(file, written, sizeof(written) - sizeof(WCHAR), &bytes, NULL);
        CloseHandle(file);
        RuleText(1, rule);
        Check(ContainsWide(written, g_program), "log", "the file's path is in it, bytes", bytes);
        Check(ContainsWide(written, L"Disallowed using path rule, Guid = "), "log", "and what has become of it", 0);
        Check(ContainsWide(written, rule), "log", "and the rule", 0);
    }
    DeleteFileW(logName);

    SetLastError(0);
    Check(g_recordEvent(level, g_program, NULL), "log", "the event, last error", GetLastError());
    number = LastEvent(g_program, &hasPath);
    CheckValue(number, 0xC0000362, "log", "it is the one for a path rule");
    Check(hasPath, "log", "and names the file", 0);
    g_closeLevel(level);
    RemoveRules();

    SetNumber(L"DefaultLevel", DISALLOWED);
    if (g_identify(1, &properties, &level, NULL)) {
        Check(g_recordEvent(level, g_program, NULL), "log", "the event for the default level, last error", GetLastError());
        CheckValue(LastEvent(g_program, &hasPath), 0xC0000361, "log", "it is the one for it");
        g_closeLevel(level);
    }
    SetNumber(L"DefaultLevel", UNRESTRICTED);
    HashRule(DISALLOWED, 1, g_programHash, 16, PROGRAM_BYTES);
    properties.CheckFlags = BY_HASH;
    if (g_identify(1, &properties, &level, NULL)) {
        Check(g_recordEvent(level, g_program, NULL), "log", "the event for a hash, last error", GetLastError());
        CheckValue(LastEvent(g_program, &hasPath), 0xC0000364, "log", "it is the one for it");
        g_closeLevel(level);
    }
    RemoveRules();
    CheckError(g_recordEvent(NULL, g_program, NULL), ERROR_INVALID_HANDLE_, "log", "an event for no level, error");
}

/*--------------------------------------------------------------------------- stress ------------*/
#define STRESS_THREADS              5
static LONG volatile g_isOver, g_questions, g_wrong, g_failures, g_changes;

/* The file's own rule is there all the time; what comes and goes is less than that for it, and the
   only thing for its neighbour. */
static DWORD WINAPI AskingThread(PVOID which)
{
    WCHAR second[TEST_PATH_CHARACTERS];
    CODE_PROPERTIES first, neighbour;
    DWORD round;

    Join(second, g_folder, L"\\Sub Folder\\Program Two.exe");
    Ask(&first, g_program, BY_PATH | BY_HASH);
    Ask(&neighbour, second, BY_PATH);
    for (round = (DWORD)(ULONG_PTR)which; !g_isOver; round++) {
        BOOL isFirst = round % 2 == 0;
        DWORD value = 0xDEAD, needed;
        HANDLE level;
        if (!g_identify(1, isFirst ? &first : &neighbour, &level, NULL)) { InterlockedIncrement(&g_failures); continue; }
        if (!g_getInformation(level, ASK_LEVEL, &value, sizeof(value), &needed)) InterlockedIncrement(&g_failures);
        if (isFirst ? value != CONSTRAINED : value != DISALLOWED && value != UNRESTRICTED) InterlockedIncrement(&g_wrong);
        if (!g_closeLevel(level)) InterlockedIncrement(&g_failures);
        InterlockedIncrement(&g_questions);
    }
    return 0;
}

static __declspec(noinline) void TestStress(DWORD seconds)
{
    HANDLE threads[STRESS_THREADS], level, levels[64];
    DWORD start = GetTickCount(), index;
    WCHAR folder[TEST_PATH_CHARACTERS];

    Join(folder, g_folder, L"\\Sub Folder");
    HashRule(CONSTRAINED, 1, g_programHash, 16, PROGRAM_BYTES);
    for (index = 0; index < STRESS_THREADS; index++) threads[index] = CreateThread(NULL, 0, AskingThread, (PVOID)(ULONG_PTR)index, 0, NULL);
    while (GetTickCount() - start < seconds * 1000) {
        WCHAR key[300];
        PathRule(COMPUTER, DISALLOWED, 2, folder, REG_SZ_, 0);
        RuleKey(key, DISALLOWED, L"Paths", 2);
        RegDeleteKeyW(HKLM, key);
        AnnounceChange();
        g_changes++;
    }
    g_isOver = 1;
    Check(WaitForMultipleObjects(STRESS_THREADS, threads, TRUE, 60000) == WAIT_OBJECT_0_, "stress", "all threads end", STRESS_THREADS);
    for (index = 0; index < STRESS_THREADS; index++) CloseHandle(threads[index]);
    Check(g_questions > 0, "stress", "questions", (DWORD)g_questions);
    Info("stress", "times the rules were changed", (DWORD)g_changes);
    CheckValue((DWORD)g_wrong, 0, "stress", "levels the rules cannot give");
    CheckValue((DWORD)g_failures, 0, "stress", "questions without an answer");
    for (index = 0; index < 64; index++) if (!g_createLevel(COMPUTER, NORMAL_USER, 1, &levels[index], NULL)) break;
    CheckValue(index, 64, "stress", "levels that can be open at once afterwards");
    while (index-- != 0) g_closeLevel(levels[index]);
    (void)level;
    RemoveRules();
}

/*--------------------------------------------------------------------------- the files ---------*/
static BOOL MakeFile(LPCWSTR path, const void *contents, DWORD bytes)
{
    DWORD written = 0;
    HANDLE file = CreateFileW(path, GENERIC_WRITE_, 0, NULL, CREATE_ALWAYS_, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    WriteFile(file, contents, bytes, &written, NULL);
    CloseHandle(file);
    return written == bytes;
}

/* Where they are. */
static __declspec(noinline) BOOL FindFolder(void)
{
    WCHAR temp[TEST_PATH_CHARACTERS];
    GetTempPathW(TEST_PATH_CHARACTERS, temp);
    if (GetLongPathNameW(temp, g_folder, TEST_PATH_CHARACTERS) == 0) return FALSE;
    AppendWide(g_folder, L"EXWSafer Folder");
    Join(g_program, g_folder, L"\\Sub Folder\\Program One.exe");
    return TRUE;
}

static __declspec(noinline) BOOL MakeFiles(void)
{
    WCHAR path[TEST_PATH_CHARACTERS];
    typedef struct { DWORD Count[2], State[4]; BYTE Block[64], Digest[16]; } MD5_STATE;        /* advapi32's MD5_CTX */
    MD5_STATE state;
    void (WINAPI *md5Begin)(MD5_STATE *) = (void (WINAPI *)(MD5_STATE *))Routine(L"advapi32.dll", "MD5Init");
    void (WINAPI *md5Update)(MD5_STATE *, const BYTE *, DWORD) =
        (void (WINAPI *)(MD5_STATE *, const BYTE *, DWORD))Routine(L"advapi32.dll", "MD5Update");
    void (WINAPI *md5Finish)(MD5_STATE *) = (void (WINAPI *)(MD5_STATE *))Routine(L"advapi32.dll", "MD5Final");

    if (!FindFolder()) return FALSE;
    CreateDirectoryW(g_folder, NULL);
    Join(path, g_folder, L"\\Sub Folder");
    CreateDirectoryW(path, NULL);
    AppendWide(path, L"\\Program Two.exe");
    if (md5Begin == NULL || md5Update == NULL || md5Finish == NULL) return FALSE;
    md5Begin(&state);
    md5Update(&state, kProgramText, PROGRAM_BYTES);
    md5Finish(&state);
    memcpy(g_programHash, state.Digest, 16);
    return MakeFile(g_program, kProgramText, PROGRAM_BYTES) && MakeFile(path, "another one", 11);
}

static __declspec(noinline) void RemoveFiles(void)
{
    WCHAR path[TEST_PATH_CHARACTERS];
    SetCurrentDirectoryW(L"\\");
    DeleteFileW(g_program);
    Join(path, g_folder, L"\\Sub Folder\\Program Two.exe");
    DeleteFileW(path);
    Join(path, g_folder, L"\\Sub Folder");
    RemoveDirectoryW(path);
    RemoveDirectoryW(g_folder);
}

/* The entry: there is no C runtime. */
void __stdcall start(void)
{
    LPCWSTR arguments = TestArguments();
    HMODULE advapi32 = GetModuleHandleW(L"advapi32.dll");

    g_createLevel    = (SAFER_CREATE_LEVEL)Routine(L"advapi32.dll", "SaferCreateLevel");
    g_closeLevel     = (SAFER_CLOSE_LEVEL)Routine(L"advapi32.dll", "SaferCloseLevel");
    g_identify       = (SAFER_IDENTIFY_LEVEL)Routine(L"advapi32.dll", "SaferIdentifyLevel");
    g_getInformation = (SAFER_GET_LEVEL_INFORMATION)Routine(L"advapi32.dll", "SaferGetLevelInformation");
    g_recordEvent    = (SAFER_RECORD_EVENT)Routine(L"advapi32.dll", "SaferRecordEventLogEntry");
    Check(GetProcAddress(advapi32, "IdentifyCodeAuthzLevelW") != NULL && GetProcAddress(advapi32, "SaferiRecordEventLogEntry") != NULL,
          "exports", "the two functions' other names", 0);
    if (g_testsFailed != 0) ExitProcess(TestResult());
    if (arguments[0] == 'L') {
        FindFolder();
        ExitProcess(LevelAndRule());
    }
    if (Check(MakeFiles(), "files", "the files for it, last error", GetLastError()) &&
        Check(KeepSettings(), "files", "the policy's key, last error", GetLastError())) {
        RemoveRules();                                  /* of a run that did not end */
        TestRefused();
        TestPaths();
        TestHashAndZone();
        TestSeveral();
        TestTold();
        TestLog();
        TestStress(arguments[0] != 0 ? WideToNumber(arguments) : 20);
        RemoveRules();
        PutSettingsBack();
    }
    RemoveFiles();
    ExitProcess(TestResult());
}
