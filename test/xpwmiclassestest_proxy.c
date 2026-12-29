/*===========================================================================
  xpwmiclassestest_proxy.c -- XPWMIC.EXE /strings and /users: how a program
                              reaches a namespace, and as whom.
===========================================================================*/
#include "xpwmiclassestest.h"

__declspec(dllimport) PVOID WINAPI VirtualAlloc(PVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) BOOL  WINAPI VirtualProtect(PVOID, SIZE_T, DWORD, DWORD *);
__declspec(dllimport) BOOL  WINAPI VirtualFree(PVOID, SIZE_T, DWORD);
#define MEM_COMMIT_RESERVE_         0x3000u
#define MEM_RELEASE_                0x8000u
#define PAGE_READWRITE_             4u
#define PAGE_NOACCESS_              1u
#define PAGE_BYTES                  4096u

#define RPC_X_NULL_REF_POINTER_     0x800706F4u
#define WBEM_E_ACCESS_DENIED_       0x80041003u
#define WBEM_E_NOT_FOUND_CODE       0x80041002u

/*---------------------------------------------------------------------------
  /strings

  Windows XP makes a BSTR of every string a program passes; without that the
  length of a string is looked for in the four bytes before it. Here nothing may
  be read there: each string begins at the beginning of a page, and the page
  before it cannot be read at all. A text of 0 characters, too.
---------------------------------------------------------------------------*/
#define STRINGS 4
static WCHAR *g_string[STRINGS];

static WCHAR *PageString(DWORD which, LPCWSTR text)
{
    DWORD index = 0, previous;
    if (g_string[which] == NULL) {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 2 * PAGE_BYTES, MEM_COMMIT_RESERVE_, PAGE_READWRITE_);
        if (pages == NULL || !VirtualProtect(pages, PAGE_BYTES, PAGE_NOACCESS_, &previous)) return NULL;
        g_string[which] = (WCHAR *)(pages + PAGE_BYTES);
    }
    do g_string[which][index] = text[index]; while (text[index++] != 0);
    return g_string[which];
}

static void FreePageStrings(void)
{
    DWORD which;
    for (which = 0; which < STRINGS; which++) {
        if (g_string[which] != NULL) VirtualFree((BYTE *)g_string[which] - PAGE_BYTES, 0, MEM_RELEASE_);
        g_string[which] = NULL;
    }
}

static DWORD CountAll(WBEM_ENUMERATOR *enumerator)
{
    WBEM_OBJECT *object;
    ULONG returned;
    DWORD count = 0;
    while (enumerator->Methods->Next(enumerator, WBEM_INFINITE_, 1, &object, &returned) == S_OK_) {
        count++;
        Release(object);
    }
    return count;
}

/* A class and an instance of the test's own in root\default. */
#define TEST_CLASS                  L"XPWMICTestClass"
#define TEST_INSTANCE               TEST_CLASS L".Name=\"one\""

static void CheckOwnClass(WBEM_SERVICES *services)
{
    const WBEM_SERVICES_METHODS *call = services->Methods;
    WBEM_OBJECT *classObject = NULL, *instance = NULL;
    WMI_VALUE none, yes;
    PVOID qualifiers = NULL;
    HRESULT (WINAPI **qualifierMethods)(PVOID, LPCWSTR, WMI_VALUE *, LONG);

    Same("an empty class", (DWORD)call->GetObject(services, NULL, 0, NULL, (PVOID *)&classObject, NULL), 0);
    if (classObject == NULL) return;
    PutText(classObject, L"__CLASS", TEST_CLASS);
    none.Kind = VT_NULL_;
    classObject->Methods->Put(classObject, L"Name", 0, &none, VT_BSTR_);
    classObject->Methods->Put(classObject, L"Number", 0, &none, VT_I4_);
    if (EXWMI_SUCCEEDED(classObject->Methods->GetPropertyQualifierSet(classObject, L"Name", &qualifiers))) {
        qualifierMethods = *(HRESULT (WINAPI ***)(PVOID, LPCWSTR, WMI_VALUE *, LONG))qualifiers;
        yes.Kind = VT_BOOL_;
        yes.Truth = -1;
        qualifierMethods[4](qualifiers, L"key", &yes, 0);               /* IWbemQualifierSet::Put */
        Release(qualifiers);
    }
    Same("PutClass", (DWORD)call->PutClass(services, classObject, 0, NULL, NULL), 0);
    Release(classObject);
    classObject = NULL;
    Same("GetObject of it", (DWORD)call->GetObject(services, PageString(0, TEST_CLASS), 0, NULL, (PVOID *)&classObject, NULL), 0);
    if (classObject != NULL && EXWMI_SUCCEEDED(classObject->Methods->SpawnInstance(classObject, 0, &instance))) {
        PutText(instance, L"Name", L"one");
        PutNumber(instance, L"Number", 4711);
        Same("PutInstance", (DWORD)call->PutInstance(services, instance, 0, NULL, NULL), 0);
        Release(instance);
        instance = NULL;
        Same("GetObject of the instance", (DWORD)call->GetObject(services, PageString(0, TEST_INSTANCE), 0, NULL, (PVOID *)&instance, NULL), 0);
        Same("what was put there", NumberIn(instance, L"Number"), 4711);
        Release(instance);
        Same("DeleteInstance", (DWORD)call->DeleteInstance(services, PageString(0, TEST_INSTANCE), 0, NULL, NULL), 0);
        Same("once more", (DWORD)call->DeleteInstance(services, PageString(0, TEST_INSTANCE), 0, NULL, NULL), WBEM_E_NOT_FOUND_CODE);
    }
    Release(classObject);
    Same("DeleteClass", (DWORD)call->DeleteClass(services, PageString(0, TEST_CLASS), 0, NULL, NULL), 0);
    Same("once more", (DWORD)call->DeleteClass(services, PageString(0, TEST_CLASS), 0, NULL, NULL), WBEM_E_NOT_FOUND_CODE);
}

/* The asynchronous form of a method: begun, and how it ended. */
#define ASYNCHRONOUS(name, begin, atLeast) \
    do { \
        TEST_SINK *sink = MakeSink(NULL, NULL); \
        if (Same(name " begins", (DWORD)(begin), 0)) { \
            Same("... and ends", (DWORD)WaitForSink(sink, 60000), 0); \
            Check(sink->Objects >= (LONG)(atLeast), "... objects", (DWORD)sink->Objects); \
        } \
        Release(sink); \
    } while (0)

void CheckStrings(void)
{
    WBEM_SERVICES *services = g_cimv2, *root = NULL, *opened = NULL, *defaults = NULL;
    const WBEM_SERVICES_METHODS *call = services->Methods;
    WBEM_ENUMERATOR *enumerator = NULL;
    WBEM_OBJECT *object = NULL;
    TEST_SINK *cancelled;

    g_part = "strings";
    Same("GetObject", (DWORD)call->GetObject(services, PageString(0, L"Win32_Process"), 0, NULL, (PVOID *)&object, NULL), 0);
    Release(object);
    object = NULL;
    Same("ExecQuery", (DWORD)call->ExecQuery(services, PageString(0, L"WQL"), PageString(1, L"SELECT * FROM Win32_UTCTime"),
                                             WBEM_FLAG_FORWARD_ONLY_, NULL, (PVOID *)&enumerator), 0);
    if (enumerator != NULL) Same("its answers", CountAll(enumerator), 1);
    Release(enumerator);
    enumerator = NULL;
    Same("CreateInstanceEnum", (DWORD)call->CreateInstanceEnum(services, PageString(0, L"Win32_LogicalDisk"), 0, NULL, (PVOID *)&enumerator), 0);
    if (enumerator != NULL) Check(CountAll(enumerator) >= 1, "its answers", 0);
    Release(enumerator);
    enumerator = NULL;
    Same("CreateClassEnum", (DWORD)call->CreateClassEnum(services, PageString(0, L"Win32_Account"), 0, NULL, (PVOID *)&enumerator), 0);
    if (enumerator != NULL) Check(CountAll(enumerator) >= 3, "its answers", 0);
    Release(enumerator);
    enumerator = NULL;
    Same("CreateClassEnum without a class", (DWORD)call->CreateClassEnum(services, NULL, 1 /* WBEM_FLAG_SHALLOW */, NULL, (PVOID *)&enumerator), 0);
    if (enumerator != NULL) Check(CountAll(enumerator) >= 10, "its answers", 0);
    Release(enumerator);
    Same("ExecMethod", (DWORD)call->ExecMethod(services, PageString(0, L"Win32_Process.Handle=\"4294967295\""), PageString(1, L"Terminate"), 0, NULL,
                                               NULL, (PVOID *)&object, NULL), WBEM_E_NOT_FOUND_CODE);
    Release(object);
    if (Same("root", (DWORD)Connect(L"root", &root), 0)) {
        Same("OpenNamespace", (DWORD)root->Methods->OpenNamespace(root, PageString(0, L"cimv2"), 0, NULL, &opened, NULL), 0);
        Release(opened);
        opened = NULL;
        Same("one there is not", (DWORD)root->Methods->OpenNamespace(root, PageString(0, L"nosuchnamespace"), 0, NULL, &opened, NULL), 0x8004100E);
        Release(root);
    }
    Check(EXWMI_FAILED(call->GetObject(services, PageString(0, L""), 0, NULL, (PVOID *)&object, NULL)) || object != NULL, "a text without a character", 0);
    Release(object);

    g_part = "no place for the answer";
    Same("ExecQuery", (DWORD)call->ExecQuery(services, PageString(0, L"WQL"), PageString(1, L"SELECT * FROM Win32_UTCTime"), 0, NULL, NULL), RPC_X_NULL_REF_POINTER_);
    Same("CreateInstanceEnum", (DWORD)call->CreateInstanceEnum(services, PageString(0, L"Win32_UTCTime"), 0, NULL, NULL), RPC_X_NULL_REF_POINTER_);
    Same("CreateClassEnum", (DWORD)call->CreateClassEnum(services, NULL, 0, NULL, NULL), RPC_X_NULL_REF_POINTER_);
    Same("ExecNotificationQuery", (DWORD)call->ExecNotificationQuery(services, PageString(0, L"WQL"), PageString(1, L"SELECT * FROM __TimerEvent"), 0x30, NULL, NULL),
         RPC_X_NULL_REF_POINTER_);

    g_part = "own class";
    if (Same("root\\default", (DWORD)Connect(L"root\\default", &defaults), 0)) {
        CheckOwnClass(defaults);
        Release(defaults);
    }

    g_part = "asynchronous";
    ASYNCHRONOUS("GetObjectAsync", call->GetObjectAsync(services, PageString(0, L"Win32_Process"), 0, NULL, sink), 1);
    ASYNCHRONOUS("ExecQueryAsync", call->ExecQueryAsync(services, PageString(0, L"WQL"), PageString(1, L"SELECT * FROM Win32_Process"), 0, NULL, sink), 10);
    ASYNCHRONOUS("CreateInstanceEnumAsync", call->CreateInstanceEnumAsync(services, PageString(0, L"Win32_UTCTime"), 0, NULL, sink), 1);
    ASYNCHRONOUS("CreateClassEnumAsync", call->CreateClassEnumAsync(services, PageString(0, L"Win32_Account"), 0, NULL, sink), 3);
    cancelled = MakeSink(NULL, NULL);
    if (Same("ExecNotificationQueryAsync begins", (DWORD)call->ExecNotificationQueryAsync(services, PageString(0, L"WQL"),
             PageString(1, L"SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Share'"), 0x80, NULL, cancelled), 0)) {
        Same("... goes on", (DWORD)WaitForSink(cancelled, 1000), WBEM_S_TIMEDOUT_);
        Same("CancelAsyncCall", (DWORD)call->CancelAsyncCall(services, cancelled), 0);
        Same("... and is cancelled", (DWORD)WaitForSink(cancelled, 30000), 0x80041032);
    }
    Release(cancelled);
    FreePageStrings();
}

/*---------------------------------------------------------------------------
  /users
---------------------------------------------------------------------------*/
#define TEST_USER                   L"xpwmictest"
#define TEST_PASSWORD               L"Xpwmic-2026!"
typedef struct { LPWSTR Name, Password; DWORD PasswordAge, Privilege; LPWSTR HomeFolder, Comment; DWORD Flags; LPWSTR Script; } NEW_USER;
typedef struct { LPWSTR Name; } GROUP_MEMBER;
typedef struct {
    DWORD Size; LPWSTR Reserved, Desktop, Title; DWORD X, Y, Width, Height, Columns, Rows, Fill, Flags; WORD Show, ReservedBytes;
    BYTE *ReservedData; HANDLE Input, Output, Error;
} STARTUP;
typedef struct { HANDLE Process, Thread; DWORD ProcessId, ThreadId; } STARTED;
typedef DWORD (WINAPI *USER_ADD)(LPCWSTR, DWORD, BYTE *, DWORD *);
typedef DWORD (WINAPI *USER_DELETE)(LPCWSTR, LPCWSTR);
typedef BOOL  (WINAPI *CREATE_PROCESS_WITH_LOGON)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPWSTR, DWORD, PVOID, LPCWSTR, STARTUP *, STARTED *);

__declspec(dllimport) BOOL WINAPI GetUserNameW(LPWSTR, DWORD *);
__declspec(dllimport) BOOL WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL WINAPI SetFileAttributesW(LPCWSTR, DWORD);
#define FILE_ATTRIBUTE_NORMAL_      0x80u

/* The account that owns a process, asked of WMI. */
static BSTR OwnerOf(DWORD processId)
{
    static WCHAR path[TEXT_CHARACTERS];
    WBEM_OBJECT *output = NULL;
    BSTR user;
    SetText(path, L"Win32_Process.Handle=\"");
    AppendNumber(path, processId);
    Append(path, L"\"");
    Call(path, L"GetOwner", NULL, &output);
    user = TextOf(output, L"User");
    Release(output);
    return user;
}

/* What an ordinary user gets: this part runs as one ("/asuser <the process of the
   administrator who runs the test>"). */
void CheckAsUser(void)
{
    static FOUND found;
    static WCHAR program[TEXT_CHARACTERS], line[TEXT_CHARACTERS], path[TEXT_CHARACTERS];
    DWORD administrator = NumberOf(SwitchValue(L"/asuser")), characters = TEXT_CHARACTERS, processId, result, sessions, index;
    WBEM_OBJECT *object, *input, *output = NULL;
    BSTR text;

    g_part = "as a user";
    GetUserNameW(line, &characters);
    SameText("who this is", line, TEST_USER);
    object = FindOne(g_cimv2, L"SELECT * FROM Win32_LocalTime");
    Check(object != NULL, "the time", 0);
    Release(object);
    object = FindOne(g_cimv2, L"SELECT * FROM Win32_PingStatus WHERE Address='127.0.0.1'");
    Check(HasValue(object, L"StatusCode") && NumberIn(object, L"StatusCode") == 0, "an echo", NumberIn(object, L"StatusCode"));
    Release(object);

    SetText(path, L"SELECT * FROM Win32_Process WHERE Handle='");
    AppendNumber(path, GetCurrentProcessId());
    Append(path, L"'");
    object = FindOne(g_cimv2, path);
    text = TextOf(object, L"CommandLine");
    SameText("the own command line", text, GetCommandLineW());
    SysFreeString(text);
    Release(object);
    SetText(path, L"SELECT * FROM Win32_Process WHERE Handle='");
    AppendNumber(path, administrator);
    Append(path, L"'");
    object = FindOne(g_cimv2, path);
    Check(object != NULL, "the administrator's process is seen", administrator);
    Check(!HasValue(object, L"CommandLine"), "its command line is not", 0);
    Release(object);
    SetText(path, L"Win32_Process.Handle=\"");
    AppendNumber(path, administrator);
    Append(path, L"\"");
    input = MethodInput(L"Win32_Process", L"Terminate");
    PutNumber(input, L"Reason", 0);
    Same("nor can it be ended", Call(path, L"Terminate", input, NULL), 2);              /* access denied */
    Release(input);

    /* A program started through WMI runs as who asks for it. */
    GetModuleFileNameW(NULL, program, TEXT_CHARACTERS);
    SetText(line, L"\"");
    Append(line, program);
    Append(line, L"\" /wait 30000");
    input = MethodInput(L"Win32_Process", L"Create");
    PutText(input, L"CommandLine", line);
    result = Call(L"Win32_Process", L"Create", input, &output);
    Release(input);
    processId = NumberIn(output, L"ProcessId");
    Release(output);
    if (Same("a program is started", result, 0)) {
        text = OwnerOf(processId);
        SameText("as this user", text, TEST_USER);
        SysFreeString(text);
        SetText(path, L"Win32_Process.Handle=\"");
        AppendNumber(path, processId);
        Append(path, L"\"");
        input = MethodInput(L"Win32_Process", L"Terminate");
        PutNumber(input, L"Reason", 0);
        Same("and ended", Call(path, L"Terminate", input, NULL), 0);
        Release(input);
    }
    Find(g_cimv2, L"SELECT * FROM Win32_LogonSession", &found);
    sessions = found.Count;
    Forget(&found);
    Info("logon sessions seen", sessions);
    Find(g_cimv2, L"SELECT * FROM Win32_LogicalDisk", &found);
    for (index = 0; index < found.Count; index++) if (NumberIn(found.Object[index], L"DriveType") == 3) break;
    Check(index < found.Count, "the disks", found.Count);
    Forget(&found);
    Find(g_cimv2, L"SELECT * FROM Win32_PhysicalMedia", &found);
    Info("disks' serial numbers", (DWORD)found.Result);
    Forget(&found);
    CheckProvidersAsUser();
}

/* A copy of this program every user may run; one from a CD would be read-only. */
static BOOL CopyForUsers(WCHAR *copy)
{
    static WCHAR program[TEXT_CHARACTERS];
    BOOL isCopied;
    GetModuleFileNameW(NULL, program, TEXT_CHARACTERS);
    copy[0] = 0;
    GetWindowsDirectoryW(copy, TEXT_CHARACTERS);
    Append(copy, L"\\xpwmicus.exe");
    SetFileAttributesW(copy, FILE_ATTRIBUTE_NORMAL_);
    isCopied = CopyFileW(program, copy, FALSE);
    if (isCopied) SetFileAttributesW(copy, FILE_ATTRIBUTE_NORMAL_);
    return isCopied;
}

BOOL RunAsNewUser(LPCWSTR switches, DWORD *exitCode)
{
    static WCHAR copy[TEXT_CHARACTERS], line[TEXT_CHARACTERS];
    USER_ADD userAdd = (USER_ADD)Function(L"netapi32.dll", "NetUserAdd");
    USER_DELETE userDelete = (USER_DELETE)Function(L"netapi32.dll", "NetUserDel");
    CREATE_PROCESS_WITH_LOGON createProcess = (CREATE_PROCESS_WITH_LOGON)Function(L"advapi32.dll", "CreateProcessWithLogonW");
    NEW_USER user = { TEST_USER, TEST_PASSWORD, 0, 1, NULL, NULL, 0x10201, NULL };      /* script, normal account, the password never expires */
    STARTUP startup;
    STARTED started;
    DWORD error;
    BOOL hasRun = FALSE;

    userDelete(NULL, TEST_USER);
    error = userAdd(NULL, 1, (BYTE *)&user, NULL);
    if (!Same("a user is made", error, 0)) return FALSE;
    error = CopyForUsers(copy) ? 0 : GetLastError();
    if (Same("a copy of this program", error, 0)) {
        SetText(line, L"\"");
        Append(line, copy);
        Append(line, L"\" ");
        Append(line, switches);
        memset(&startup, 0, sizeof(startup));
        startup.Size = sizeof(startup);
        if (Check(createProcess(TEST_USER, L".", TEST_PASSWORD, 0, copy, line, 0, NULL, NULL, &startup, &started), "runs as this user", GetLastError())) {
            hasRun = Same("and ends", WaitForSingleObject(started.Process, 180000), WAIT_OBJECT_0_);
            GetExitCodeProcess(started.Process, exitCode);
            CloseHandle(started.Thread);
            CloseHandle(started.Process);
        }
        Sleep(500);
        DeleteFileW(copy);
    }
    Same("the user is removed", userDelete(NULL, TEST_USER), 0);
    return hasRun;
}

void CheckUsers(void)
{
    static FOUND found;
    static WCHAR switches[TEXT_CHARACTERS];
    WBEM_SERVICES *services = NULL;
    DWORD exitCode = 0xFFFFFFFFu;

    g_part = "users";
    /* A program that lets nobody act for it gets nothing about the machine. */
    if (Same("identify only", (DWORD)ConnectAtLevel(L"root\\cimv2", 2, &services), 0)) {
        Find(services, L"SELECT * FROM Win32_Process", &found);
        Same("is refused", (DWORD)found.Result, WBEM_E_ACCESS_DENIED_);
        Forget(&found);
        Release(services);
    }
    SetText(switches, L"/asuser ");
    AppendNumber(switches, GetCurrentProcessId());
    if (RunAsNewUser(switches, &exitCode)) Same("failures there", exitCode, 0);
}
