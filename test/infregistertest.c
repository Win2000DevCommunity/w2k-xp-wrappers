/*===========================================================================
  infregistertest.c -- INFREGT.EXE and INFREGT.DLL: the modules an INF section
                       registers and unregisters, as Windows XP does it
                       (modules/exsetup/exsetup_registration.c).

  The program writes an INF into the temporary folder and puts copies of
  INFREGT.DLL beside it: GOOD.DLL, whose functions succeed, FAIL.DLL, whose
  DllRegisterServer and DllUnregisterServer fail. The module writes each call
  into an environment variable of the process (setupapi loads it here); what
  DllInstall does is said by its text in the INF.

    goes-on           a section with a module that is not there, one that fails,
                      one without the functions, one that raises an exception and
                      one that takes too long succeeds, and the modules between
                      and after them are registered
    unregisters       the same the other way round; DllInstall comes first then
    bad-entry         an entry without a file name ends the section with
                      ERROR_INVALID_DATA
    told-*            with SPINST_REGISTERCALLBACKAWARE the callback is told about
                      every entry, before and after, with the error and the step
                      that failed; the program of an entry (this one, started with
                      /RegServer) is waited for; its exit code is not looked at
    skipped, ended    the callback leaves an entry out; it ends the installation,
                      with its own last error or ERROR_OPERATION_ABORTED
    ansi-*            the same with the ANSI functions and an ANSI path
    default-callback  SetupDefaultQueueCallback has the modules registered

  The same on Windows XP SP3 and on Windows 2000 with ExWrapper. Output:
  "INFREGT: PASS|FAIL <check>" on the console and COM1, the last line
  "INFREGT: RESULT pass=... fail=...". Exit code: the number of failed checks.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetEnvironmentVariableA(LPCSTR, LPSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI SetEnvironmentVariableA(LPCSTR, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);

#define E_FAIL_                 ((LONG)0x80004005L)
#define CALLS_VARIABLE          "INFREGT_CALLS"
#define CALLS_CAPACITY          256u

#ifdef INFREGISTER_DLL
/*---------------------------------------------------------------------------
  The module. R and U: registered and unregistered by DllRegisterServer and
  DllUnregisterServer; I and J: the same by DllInstall.
---------------------------------------------------------------------------*/
static HINSTANCE g_module;

/* One more call in the process's list of them. */
static void NoteCall(char call)
{
    char calls[CALLS_CAPACITY];
    DWORD length = GetEnvironmentVariableA(CALLS_VARIABLE, calls, sizeof(calls) - 2);
    if (length >= sizeof(calls) - 2) return;
    calls[length] = call;
    calls[length + 1] = 0;
    SetEnvironmentVariableA(CALLS_VARIABLE, calls);
}

/* FAIL.DLL by its name, wherever it lies. */
static BOOL IsTheFailingCopy(void)
{
    WCHAR path[MAX_PATH];
    DWORD length = GetModuleFileNameW(g_module, path, MAX_PATH), last = length;
    while (last != 0 && path[last - 1] != '\\') last--;
    return length - last == 8 && (path[last] | 0x20) == 'f';
}

LONG WINAPI RegisterServer(void)   { NoteCall('R'); return IsTheFailingCopy() ? E_FAIL_ : 0; }
LONG WINAPI UnregisterServer(void) { NoteCall('U'); return IsTheFailingCopy() ? E_FAIL_ : 0; }

/* The first letter of the text: f fails, e raises an exception, w takes three seconds. */
LONG WINAPI Install(BOOL install, LPCWSTR text)
{
    NoteCall(install ? 'I' : 'J');
    if (text == NULL) return 0;
    if (text[0] == 'f') return E_FAIL_;
    if (text[0] == 'e') *(volatile DWORD *)(ULONG_PTR)8 = 0;
    if (text[0] == 'w') Sleep(3000);
    return 0;
}

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == 1) g_module = instance;
    return TRUE;
}

#else
/*---------------------------------------------------------------------------
  The program.
---------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) BOOL    WINAPI CreateDirectoryW(LPCWSTR, PVOID);
__declspec(dllimport) BOOL    WINAPI RemoveDirectoryW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR, DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);

#define ERROR_MOD_NOT_FOUND_            126u
#define ERROR_PROC_NOT_FOUND_           127u
#define ERROR_INVALID_DATA_             13u
#define ERROR_OPERATION_ABORTED_        995u
#define WAIT_TIMEOUT_                   0x102u
#define STATUS_ACCESS_VIOLATION_        0xC0000005u
#define SPINST_REGSVR_                  0x00000040u
#define SPINST_UNREGSVR_                0x00000080u
#define SPINST_REGISTERCALLBACKAWARE_   0x00080000u
#define START_REGISTRATION_             0x19u
#define END_REGISTRATION_               0x20u
#define FILEOP_ABORT_                   0u
#define FILEOP_DOIT_                    1u
#define FILEOP_SKIP_                    2u
#define INF_STYLE_WIN4_                 2u
#define REGISTERED_EVENT                L"ExWrapper.InfRegisterTest"

/* SPREG_... */
#define NOWHERE_        0u
#define LOADING_        1u
#define FINDING_        2u
#define IN_SERVER_      3u
#define IN_INSTALL_     4u
#define IN_TIME_        5u

typedef struct { DWORD Size; const void *FileName; DWORD Error, FailureCode; } STATUS_;      /* SP_REGISTER_CONTROL_STATUS */
typedef UINT (WINAPI *CALLBACK_)(PVOID context, UINT notification, ULONG_PTR first, ULONG_PTR second);

static HANDLE  (WINAPI *g_openInf)(LPCWSTR, LPCWSTR, DWORD, UINT *);
static VOID    (WINAPI *g_closeInf)(HANDLE);
static BOOL    (WINAPI *g_setDirectoryId)(HANDLE, DWORD, LPCWSTR);
static BOOL    (WINAPI *g_installW)(HANDLE, HANDLE, LPCWSTR, UINT, HANDLE, LPCWSTR, UINT, CALLBACK_, PVOID, HANDLE, PVOID);
static BOOL    (WINAPI *g_installA)(HANDLE, HANDLE, LPCSTR, UINT, HANDLE, LPCSTR, UINT, CALLBACK_, PVOID, HANDLE, PVOID);
static PVOID   (WINAPI *g_initDefaultCallback)(HANDLE);
static VOID    (WINAPI *g_termDefaultCallback)(PVOID);
static CALLBACK_ g_defaultCallback;

static int g_passed, g_failed;
static WCHAR g_folder[MAX_PATH], g_ownFolder[MAX_PATH], g_ownName[64];

/*---------------------------------------------------------------------------
  Output.
---------------------------------------------------------------------------*/
static DWORD Length(const char *text) { DWORD length = 0; while (text[length] != 0) length++; return length; }

static void Emit(const char *text)
{
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD length = Length(text), written;
    int attempt;
    WriteFile(GetStdHandle((DWORD)-11), text, length, &written, NULL);
    for (attempt = 0; attempt < 25 && port == INVALID_HANDLE_VALUE; attempt++) {
        port = CreateFileW(L"COM1", 0x40000000UL, 0, NULL, 3, 0, NULL);
        if (port == INVALID_HANDLE_VALUE) Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) { WriteFile(port, text, length, &written, NULL); CloseHandle(port); }
}

static char g_line[700];
static DWORD g_lineLength;

static void Add(const char *text)
{
    while (*text != 0 && g_lineLength < sizeof(g_line) - 3) g_line[g_lineLength++] = *text++;
}

static void AddHex(DWORD value)
{
    char digits[9];
    int i;
    for (i = 7; i >= 0; i--, value >>= 4) digits[i] = "0123456789abcdef"[value & 15];
    digits[8] = 0;
    Add(digits);
}

static void AddNumber(DWORD value)
{
    char digits[11];
    int i = 10;
    digits[10] = 0;
    do digits[--i] = (char)('0' + value % 10); while ((value /= 10) != 0);
    Add(digits + i);
}

static void EndLine(void)
{
    g_line[g_lineLength] = '\r'; g_line[g_lineLength + 1] = '\n'; g_line[g_lineLength + 2] = 0;
    Emit(g_line);
    g_lineLength = 0;
}

static BOOL IsSame(const char *left, const char *right)
{
    while (*left == *right && *left != 0) { left++; right++; }
    return *left == *right;
}

/* A check: what the call gave, its last error, and the calls the modules got. */
static void Check(const char *name, BOOL succeeded, DWORD error, BOOL expectedSuccess, DWORD expectedError, const char *expectedCalls)
{
    char calls[CALLS_CAPACITY];
    BOOL isRight;

    calls[GetEnvironmentVariableA(CALLS_VARIABLE, calls, sizeof(calls)) % sizeof(calls)] = 0;
    isRight = (succeeded != 0) == expectedSuccess && (expectedSuccess || error == expectedError) && IsSame(calls, expectedCalls);
    if (isRight) g_passed++; else g_failed++;
    Add("INFREGT: "); Add(isRight ? "PASS " : "FAIL "); Add(name);
    if (!isRight) {
        Add(": answer "); AddNumber((DWORD)succeeded); Add(" error "); AddNumber(error); Add(" calls "); Add(calls);
        Add(" expected "); Add(expectedCalls);
    }
    EndLine();
    SetEnvironmentVariableA(CALLS_VARIABLE, NULL);
}

static void CheckThat(const char *name, BOOL isRight, DWORD value)
{
    if (isRight) g_passed++; else g_failed++;
    Add("INFREGT: "); Add(isRight ? "PASS " : "FAIL "); Add(name);
    if (!isRight) { Add(": "); AddHex(value); }
    EndLine();
}

/*---------------------------------------------------------------------------
  Text and files.
---------------------------------------------------------------------------*/
static DWORD WideLength(LPCWSTR text) { DWORD length = 0; while (text[length] != 0) length++; return length; }

static void Join(LPWSTR target, LPCWSTR folder, LPCWSTR name)
{
    while (*folder != 0) *target++ = *folder++;
    while ((*target++ = *name++) != 0) { }
}

/* The folder (with its last backslash) and the name of this program's file. */
static void FindOwnFile(void)
{
    WCHAR path[MAX_PATH];
    DWORD length = GetModuleFileNameW(NULL, path, MAX_PATH), i, last = 0;
    for (i = 0; i < length; i++) if (path[i] == '\\') last = i + 1;
    for (i = 0; i < last; i++) g_ownFolder[i] = path[i];
    for (i = 0; last + i < length && i < 63; i++) g_ownName[i] = path[last + i];
}

static BOOL WriteText(LPCWSTR path, const char *text)
{
    HANDLE file = CreateFileW(path, 0x40000000UL, 0, NULL, 2, 0x80, NULL);
    DWORD written = 0;
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    WriteFile(file, text, Length(text), &written, NULL);
    CloseHandle(file);
    return written == Length(text);
}

/* Directory 32768 is the test's folder, 32769 this program's. An entry: folder, subfolder,
   file, calls (1 DllRegisterServer, 2 DllInstall), seconds, text. */
static const char kInfText[] =
    "[Version]\r\n"
    "Signature=\"$Windows NT$\"\r\n"
    "[Mixed]\r\n"
    "RegisterDlls=Mixed.Modules\r\n"
    "UnregisterDlls=Mixed.Modules\r\n"
    "[Mixed.Modules]\r\n"
    "32768,,NOTHERE.DLL,1\r\n"
    "32768,,GOOD.DLL,1\r\n"
    "32768,,FAIL.DLL,3\r\n"
    "11,,LZ32.DLL,1\r\n"
    "32768,,GOOD.DLL,3,,text\r\n"
    "32768,,GOOD.DLL,2,,fail\r\n"
    "32768,,GOOD.DLL,2,,exception\r\n"
    "32768,,GOOD.DLL,2,1,wait\r\n"
    "32768,,GOOD.DLL,1\r\n"
    "[NoName]\r\n"
    "RegisterDlls=NoName.Modules\r\n"
    "[NoName.Modules]\r\n"
    "32768,,GOOD.DLL,1\r\n"
    "32768\r\n"
    "32768,,GOOD.DLL,1\r\n"
    "[Program]\r\n"
    "RegisterDlls=Program.Modules\r\n"
    "[Program.Modules]\r\n"
    "32769,,INFREGT.EXE,1\r\n"
    "[Three]\r\n"
    "RegisterDlls=Three.Modules\r\n"
    "[Three.Modules]\r\n"
    "32768,,GOOD.DLL,1\r\n"
    "32768,,GOOD.DLL,2\r\n"
    "32768,,GOOD.DLL,1\r\n";

/*---------------------------------------------------------------------------
  The callback.
---------------------------------------------------------------------------*/
typedef struct {
    UINT  Notification;
    DWORD Error, FailureCode;
} NOTICE;

typedef struct {
    NOTICE Notices[40];
    DWORD  Count;
    BOOL   ExpectsRegistration, IsAnsi;
    DWORD  WrongPaths, WrongOthers;
    /* what to answer to the start of entry AnswerAt (from 0), and to its end */
    DWORD  AnswerAt;
    UINT   StartAnswer, EndAnswer;
    DWORD  LastError;
    DWORD  Starts, Ends;
} WATCH;

/* The path ends in one of the names of the INF. */
static BOOL IsOneOfTheModules(const void *path, BOOL isAnsi)
{
    const char *ansi = (const char *)path;
    const WCHAR *wide = (const WCHAR *)path;
    DWORD length = isAnsi ? Length(ansi) : WideLength(wide), i;
    static const char kEnd[] = ".DLL", kProgramEnd[] = ".EXE";
    for (i = 0; i < 4; i++) {
        WCHAR character = length < 8 ? 0 : isAnsi ? (BYTE)ansi[length - 4 + i] : wide[length - 4 + i];
        if (character >= 'a' && character <= 'z') character -= 32;
        if (character != (BYTE)kEnd[i] && character != (BYTE)kProgramEnd[i]) return FALSE;
    }
    return (isAnsi ? ansi[1] : (char)wide[1]) == ':';
}

static UINT WINAPI Watch(PVOID context, UINT notification, ULONG_PTR first, ULONG_PTR second)
{
    WATCH *watch = (WATCH *)context;
    const STATUS_ *status = (const STATUS_ *)first;
    UINT answer = FILEOP_DOIT_;

    if (notification != START_REGISTRATION_ && notification != END_REGISTRATION_) {
        watch->WrongOthers++;
        return FILEOP_DOIT_;
    }
    if (status->Size != sizeof(*status) || (second != 0) != watch->ExpectsRegistration) watch->WrongOthers++;
    if (!IsOneOfTheModules(status->FileName, watch->IsAnsi)) watch->WrongPaths++;
    if (watch->Count < 40) {
        watch->Notices[watch->Count].Notification = notification;
        watch->Notices[watch->Count].Error = status->Error;
        watch->Notices[watch->Count++].FailureCode = status->FailureCode;
    }
    if (notification == START_REGISTRATION_) {
        if (watch->Starts++ == watch->AnswerAt) answer = watch->StartAnswer;
    } else {
        if (watch->Starts == watch->AnswerAt + 1) answer = watch->EndAnswer;
        watch->Ends++;
    }
    if (answer == FILEOP_ABORT_) SetLastError(watch->LastError);
    return answer;
}

static void Expect(WATCH *watch, BOOL isRegistration, BOOL isAnsi)
{
    DWORD i;
    for (i = 0; i < sizeof(*watch); i++) ((volatile BYTE *)watch)[i] = 0;
    watch->ExpectsRegistration = isRegistration;
    watch->IsAnsi = isAnsi;
    watch->AnswerAt = 0xFFFFFFFFu;
    watch->StartAnswer = watch->EndAnswer = FILEOP_DOIT_;
}

typedef struct { DWORD Error, FailureCode; } OUTCOME;

/* Start and end of each entry, the end with its outcome. */
static void CheckNotices(const char *name, const WATCH *watch, const OUTCOME *outcomes, DWORD count)
{
    BOOL isRight = watch->Count == 2 * count && watch->WrongPaths == 0 && watch->WrongOthers == 0;
    DWORD i;

    for (i = 0; isRight && i < count; i++) {
        const NOTICE *start = &watch->Notices[2 * i], *end = start + 1;
        isRight = start->Notification == START_REGISTRATION_ && start->Error == 0 && start->FailureCode == NOWHERE_ &&
                  end->Notification == END_REGISTRATION_ && end->Error == outcomes[i].Error &&
                  end->FailureCode == outcomes[i].FailureCode;
    }
    if (isRight) g_passed++; else g_failed++;
    Add("INFREGT: "); Add(isRight ? "PASS " : "FAIL "); Add(name);
    if (!isRight) {
        Add(": wrong paths "); AddNumber(watch->WrongPaths); Add(" others "); AddNumber(watch->WrongOthers);
        for (i = 0; i < watch->Count; i++) {
            Add(watch->Notices[i].Notification == START_REGISTRATION_ ? " | start " : " end "); AddHex(watch->Notices[i].Error);
            Add(" "); AddHex(watch->Notices[i].FailureCode);
        }
    }
    EndLine();
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static const OUTCOME kRegistered[] = {
    { ERROR_MOD_NOT_FOUND_, LOADING_ }, { 0, NOWHERE_ }, { (DWORD)E_FAIL_, IN_SERVER_ }, { ERROR_PROC_NOT_FOUND_, FINDING_ },
    { 0, NOWHERE_ }, { (DWORD)E_FAIL_, IN_INSTALL_ }, { STATUS_ACCESS_VIOLATION_, IN_INSTALL_ }, { WAIT_TIMEOUT_, IN_TIME_ },
    { 0, NOWHERE_ }
};
/* FAIL.DLL's DllInstall succeeds, and comes first when it is unregistered. */
#define MIXED_ENTRIES           (sizeof(kRegistered) / sizeof(kRegistered[0]))
#define CALLS_REGISTERED        "RRRIIIIR"
#define CALLS_UNREGISTERED      "UJUJUJJJU"

static void CheckWithoutCallback(HANDLE inf)
{
    BOOL succeeded;

    SetLastError(0);
    succeeded = g_installW(NULL, inf, L"Mixed", SPINST_REGSVR_, NULL, NULL, 0, NULL, NULL, NULL, NULL);
    Check("goes-on", succeeded, GetLastError(), TRUE, 0, CALLS_REGISTERED);
    succeeded = g_installW(NULL, inf, L"Mixed", SPINST_UNREGSVR_, NULL, NULL, 0, NULL, NULL, NULL, NULL);
    Check("unregisters", succeeded, GetLastError(), TRUE, 0, CALLS_UNREGISTERED);
    succeeded = g_installW(NULL, inf, L"NoName", SPINST_REGSVR_, NULL, NULL, 0, NULL, NULL, NULL, NULL);
    Check("bad-entry", succeeded, GetLastError(), FALSE, ERROR_INVALID_DATA_, "R");
    succeeded = g_installA(NULL, inf, "Mixed", SPINST_REGSVR_, NULL, NULL, 0, NULL, NULL, NULL, NULL);
    Check("ansi-goes-on", succeeded, GetLastError(), TRUE, 0, CALLS_REGISTERED);
}

static void CheckWithCallback(HANDLE inf)
{
    static WATCH watch;
    BOOL succeeded;
    HANDLE event;

    Expect(&watch, TRUE, FALSE);
    succeeded = g_installW(NULL, inf, L"Mixed", SPINST_REGSVR_ | SPINST_REGISTERCALLBACKAWARE_, NULL, NULL, 0, Watch, &watch, NULL, NULL);
    Check("told-registered", succeeded, GetLastError(), TRUE, 0, CALLS_REGISTERED);
    CheckNotices("told-registered-notices", &watch, kRegistered, MIXED_ENTRIES);

    Expect(&watch, FALSE, FALSE);
    succeeded = g_installW(NULL, inf, L"Mixed", SPINST_UNREGSVR_ | SPINST_REGISTERCALLBACKAWARE_, NULL, NULL, 0, Watch, &watch, NULL, NULL);
    Check("told-unregistered", succeeded, GetLastError(), TRUE, 0, CALLS_UNREGISTERED);
    CheckNotices("told-unregistered-notices", &watch, kRegistered, MIXED_ENTRIES);

    Expect(&watch, TRUE, TRUE);
    succeeded = g_installA(NULL, inf, "Mixed", SPINST_REGSVR_ | SPINST_REGISTERCALLBACKAWARE_, NULL, NULL, 0, Watch, &watch, NULL, NULL);
    Check("ansi-registered", succeeded, GetLastError(), TRUE, 0, CALLS_REGISTERED);
    CheckNotices("ansi-registered-notices", &watch, kRegistered, MIXED_ENTRIES);

    /* Without the flag nobody is told. */
    Expect(&watch, TRUE, FALSE);
    succeeded = g_installW(NULL, inf, L"Three", SPINST_REGSVR_, NULL, NULL, 0, Watch, &watch, NULL, NULL);
    Check("not-told", succeeded, GetLastError(), TRUE, 0, "RIR");
    CheckThat("not-told-notices", watch.Count == 0 && watch.WrongOthers == 0, watch.Count);

    Expect(&watch, TRUE, FALSE);
    watch.AnswerAt = 1;
    watch.StartAnswer = FILEOP_SKIP_;
    succeeded = g_installW(NULL, inf, L"Three", SPINST_REGSVR_ | SPINST_REGISTERCALLBACKAWARE_, NULL, NULL, 0, Watch, &watch, NULL, NULL);
    Check("skipped", succeeded, GetLastError(), TRUE, 0, "RR");
    CheckThat("skipped-has-no-end", watch.Starts == 3 && watch.Ends == 2, (watch.Starts << 16) | watch.Ends);

    Expect(&watch, TRUE, FALSE);
    watch.AnswerAt = 1;
    watch.StartAnswer = FILEOP_ABORT_;
    watch.LastError = 1234;
    succeeded = g_installW(NULL, inf, L"Three", SPINST_REGSVR_ | SPINST_REGISTERCALLBACKAWARE_, NULL, NULL, 0, Watch, &watch, NULL, NULL);
    Check("ended-at-start", succeeded, GetLastError(), FALSE, 1234, "R");

    Expect(&watch, TRUE, FALSE);
    watch.AnswerAt = 1;
    watch.EndAnswer = FILEOP_ABORT_;
    succeeded = g_installW(NULL, inf, L"Three", SPINST_REGSVR_ | SPINST_REGISTERCALLBACKAWARE_, NULL, NULL, 0, Watch, &watch, NULL, NULL);
    Check("ended-at-end", succeeded, GetLastError(), FALSE, ERROR_OPERATION_ABORTED_, "RI");

    /* A program: this one, with /RegServer. */
    event = CreateEventW(NULL, TRUE, FALSE, REGISTERED_EVENT);
    Expect(&watch, TRUE, FALSE);
    succeeded = g_installW(NULL, inf, L"Program", SPINST_REGSVR_ | SPINST_REGISTERCALLBACKAWARE_, NULL, NULL, 0, Watch, &watch, NULL, NULL);
    Check("told-program", succeeded, GetLastError(), TRUE, 0, "");
    CheckNotices("told-program-notices", &watch, kRegistered + 1, 1);
    CheckThat("program-was-started", WaitForSingleObject(event, 0) == 0, 0);
    CloseHandle(event);
}

static void CheckDefaultCallback(HANDLE inf)
{
    PVOID context = g_initDefaultCallback(NULL);
    BOOL succeeded = g_installW(NULL, inf, L"Three", SPINST_REGSVR_ | SPINST_REGISTERCALLBACKAWARE_, NULL, NULL, 0, g_defaultCallback, context,
                                NULL, NULL);
    Check("default-callback", succeeded, GetLastError(), TRUE, 0, "RIR");
    g_termDefaultCallback(context);
}

static BOOL FindFunctions(void)
{
    HMODULE setupapi = LoadLibraryW(L"setupapi.dll");
    *(FARPROC *)&g_openInf = GetProcAddress(setupapi, "SetupOpenInfFileW");
    *(FARPROC *)&g_closeInf = GetProcAddress(setupapi, "SetupCloseInfFile");
    *(FARPROC *)&g_setDirectoryId = GetProcAddress(setupapi, "SetupSetDirectoryIdW");
    *(FARPROC *)&g_installW = GetProcAddress(setupapi, "SetupInstallFromInfSectionW");
    *(FARPROC *)&g_installA = GetProcAddress(setupapi, "SetupInstallFromInfSectionA");
    *(FARPROC *)&g_initDefaultCallback = GetProcAddress(setupapi, "SetupInitDefaultQueueCallback");
    *(FARPROC *)&g_termDefaultCallback = GetProcAddress(setupapi, "SetupTermDefaultQueueCallback");
    *(FARPROC *)&g_defaultCallback = GetProcAddress(setupapi, "SetupDefaultQueueCallbackW");
    return g_openInf != NULL && g_closeInf != NULL && g_setDirectoryId != NULL && g_installW != NULL && g_installA != NULL &&
           g_initDefaultCallback != NULL && g_termDefaultCallback != NULL && g_defaultCallback != NULL;
}

/* "/RegServer": the program of an entry. Its exit code says that it failed, and nobody looks at it. */
static void RegisterAsProgram(void)
{
    LPCWSTR text = GetCommandLineW();
    HANDLE event;
    for (; *text != 0; text++) {
        if (text[0] != '/' || text[1] != 'R' || text[2] != 'e' || text[3] != 'g') continue;
        event = CreateEventW(NULL, TRUE, FALSE, REGISTERED_EVENT);
        SetEvent(event);
        CloseHandle(event);
        ExitProcess(5);
    }
}

void start(void)
{
    WCHAR infPath[MAX_PATH], goodPath[MAX_PATH], failPath[MAX_PATH], modulePath[MAX_PATH];
    HANDLE inf = INVALID_HANDLE_VALUE;
    UINT errorLine = 0;
    BOOL isReady;

    RegisterAsProgram();
    FindOwnFile();
    GetTempPathW(MAX_PATH - 32, g_folder);
    Join(g_folder, g_folder, L"INFREGT.TMP\\");
    CreateDirectoryW(g_folder, NULL);
    Join(infPath, g_folder, L"INFREGT.INF");
    Join(goodPath, g_folder, L"GOOD.DLL");
    Join(failPath, g_folder, L"FAIL.DLL");
    Join(modulePath, g_ownFolder, L"INFREGT.DLL");
    SetEnvironmentVariableA(CALLS_VARIABLE, NULL);

    isReady = FindFunctions() && WriteText(infPath, kInfText) && CopyFileW(modulePath, goodPath, FALSE) &&
              CopyFileW(modulePath, failPath, FALSE);
    if (isReady) inf = g_openInf(infPath, NULL, INF_STYLE_WIN4_, &errorLine);
    isReady = isReady && inf != INVALID_HANDLE_VALUE && g_setDirectoryId(inf, 32768, g_folder) &&
              g_setDirectoryId(inf, 32769, g_ownFolder);
    CheckThat("prepared", isReady, GetLastError());
    if (isReady) {
        CheckWithoutCallback(inf);
        CheckWithCallback(inf);
        CheckDefaultCallback(inf);
        Sleep(3000);                                /* the module that takes too long is still loaded */
    }
    if (inf != INVALID_HANDLE_VALUE) g_closeInf(inf);
    SetFileAttributesW(goodPath, 0x80);
    SetFileAttributesW(failPath, 0x80);
    DeleteFileW(goodPath);
    DeleteFileW(failPath);
    DeleteFileW(infPath);
    RemoveDirectoryW(g_folder);

    Add("INFREGT: RESULT pass="); AddNumber((DWORD)g_passed); Add(" fail="); AddNumber((DWORD)g_failed);
    EndLine();
    ExitProcess((UINT)g_failed);
}
#endif
