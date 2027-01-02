/*===========================================================================
  consolenotificationtest.c -- CONSNOTE.EXE: what Windows XP's winsta.dll tells
                               programs about the console's session.

  WHAT
  ----
    refused     WinStationRegisterConsoleNotification and ...UnRegister...: other
                flags, a window that is not registered, a computer without a terminal
                server;
    counted     a window that is registered twice has to be taken back twice, whether
                with winsta's or with wtsapi32's function;
    events      the workstation is locked and unlocked: every registered window gets
                each event once -- one registered twice, too, and one of another
                program --, a window that was taken back gets none, and a window that
                is gone harms nobody. The harness unlocks the workstation when it reads
                "CONSNOTE: LOCKED" (Ctrl+Alt+Del and the password);
    helper      WinStationIsHelpAssistantSession: this session, the console's, one that
                does not exist;
    restore     RemoteAssistancePrepareSystemRestore: without an invitation, with the
                key of one (what it keeps there), for somebody who is no administrator;
    stress      for some time: threads that register and take back their windows and ask
                about sessions, with programs that end without taking theirs back. Every
                answer is right, and nothing is left behind.

  The same answers on Windows XP SP3 and on Windows 2000 with ExWrapper.

  Usage:  CONSNOTE [SECONDS]     SECONDS: how long the stress lasts (20)
          CONSNOTE QUIET [SECONDS]   without locking the workstation
  Output: see testkit.h.
===========================================================================*/
#define TEST_NAME "CONSNOTE"
#include "testkit.h"

typedef HANDLE HWND;
typedef LONG_PTR LRESULT;
typedef ULONG_PTR WPARAM;
typedef struct { HWND Window; UINT Message; WPARAM WParam; LPARAM LParam; DWORD Time; LONG X, Y; } MESSAGE;
typedef LRESULT (WINAPI *WINDOW_PROCEDURE)(HWND, UINT, WPARAM, LPARAM);
typedef struct { UINT Style; WINDOW_PROCEDURE Procedure; int ClassBytes, WindowBytes; HANDLE Instance, Icon, Cursor, Brush;
                 LPCWSTR Menu, Name; } WINDOW_CLASS;
typedef struct { PVOID Sid; DWORD Attributes; } SID_ENTRY;
typedef struct { BYTE Value[6]; } SID_AUTHORITY;
typedef struct { USHORT Length, MaximumLength; LPWSTR Buffer; } LSA_TEXT;
typedef struct { ULONG Length; PVOID Fields[5]; } LSA_ATTRIBUTES;

__declspec(dllimport) WORD    WINAPI RegisterClassW(const WINDOW_CLASS *);
__declspec(dllimport) HWND    WINAPI CreateWindowExW(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HANDLE, HANDLE, PVOID);
__declspec(dllimport) BOOL    WINAPI DestroyWindow(HWND);
__declspec(dllimport) LRESULT WINAPI DefWindowProcW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) BOOL    WINAPI PeekMessageW(MESSAGE *, HWND, UINT, UINT, UINT);
__declspec(dllimport) LRESULT WINAPI DispatchMessageW(const MESSAGE *);
__declspec(dllimport) DWORD   WINAPI MsgWaitForMultipleObjects(DWORD, const HANDLE *, BOOL, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI LockWorkStation(void);
__declspec(dllimport) BOOL    WINAPI ProcessIdToSessionId(DWORD, DWORD *);
__declspec(dllimport) HANDLE  WINAPI CreateFileMappingW(HANDLE, PVOID, DWORD, DWORD, DWORD, LPCWSTR);
__declspec(dllimport) PVOID   WINAPI MapViewOfFile(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
__declspec(dllimport) BOOL    WINAPI CreateRestrictedToken(HANDLE, DWORD, DWORD, SID_ENTRY *, DWORD, PVOID, DWORD, PVOID, HANDLE *);
__declspec(dllimport) BOOL    WINAPI DuplicateToken(HANDLE, int level, HANDLE *);
__declspec(dllimport) BOOL    WINAPI SetThreadToken(HANDLE *, HANDLE);
__declspec(dllimport) BOOL    WINAPI AllocateAndInitializeSid(SID_AUTHORITY *, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD,
                                                              PVOID *);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HANDLE *, DWORD *);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegDeleteKeyW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);
__declspec(dllimport) NTSTATUS WINAPI LsaOpenPolicy(LSA_TEXT *, LSA_ATTRIBUTES *, DWORD, HANDLE *);
__declspec(dllimport) NTSTATUS WINAPI LsaClose(HANDLE);
__declspec(dllimport) NTSTATUS WINAPI LsaRetrievePrivateData(HANDLE, LSA_TEXT *, LSA_TEXT **);
__declspec(dllimport) NTSTATUS WINAPI LsaStorePrivateData(HANDLE, LSA_TEXT *, LSA_TEXT *);
__declspec(dllimport) NTSTATUS WINAPI LsaFreeMemory(PVOID);

typedef BOOL (WINAPI *REGISTER_CONSOLE)(HANDLE server, HWND window, DWORD flags);
typedef BOOL (WINAPI *UNREGISTER_CONSOLE)(HANDLE server, HWND window);
typedef BOOL (WINAPI *REGISTER_SESSION)(HWND window, DWORD flags);
typedef BOOL (WINAPI *UNREGISTER_SESSION)(HWND window);
typedef BYTE (WINAPI *IS_HELP_ASSISTANT)(HANDLE server, DWORD sessionId);
typedef BYTE (WINAPI *PREPARE_RESTORE)(HANDLE server);

static REGISTER_CONSOLE   g_register;
static UNREGISTER_CONSOLE g_unregister;
static REGISTER_SESSION   g_registerSession;
static UNREGISTER_SESSION g_unregisterSession;
static IS_HELP_ASSISTANT  g_isHelpAssistant;
static PREPARE_RESTORE    g_prepareRestore;

#define ERROR_FILE_NOT_FOUND_           2u
#define ERROR_ACCESS_DENIED_            5u
#define ERROR_INVALID_PARAMETER_        87u
#define ERROR_APP_WRONG_OS_             1151u
#define ERROR_NOT_FOUND_                1168u
#define ERROR_INTERNAL_ERROR_           1359u
#define ERROR_CTX_WINSTATION_NOT_FOUND_ 7022u
#define WM_WTSSESSION_CHANGE_           0x02B1u
#define WTS_SESSION_LOCK_               7u
#define WTS_SESSION_UNLOCK_             8u
#define NOT_A_TERMINAL_SERVER           ((HANDLE)(LONG_PTR)-3)
#define NO_SESSION                      4711u
#define HKEY_LOCAL_MACHINE_             ((HANDLE)(ULONG_PTR)0x80000002u)
#define KEY_ALL_ACCESS_                 0x000F003Fu
#define MARKER                          0x20001234u     /* a last error nobody sets */

/*--------------------------------------------------------------------------- the windows ---------*/
typedef struct {
    HWND  Window;
    LONG  volatile Locked, Unlocked, Others;            /* the events that came */
    DWORD Session;
} WATCHED;

enum { PLAIN, TWICE, TAKEN_BACK, HALF_TAKEN_BACK, BY_WTSAPI, GONE, NOT_REGISTERED, WATCHED_WINDOWS };
static WATCHED g_watched[WATCHED_WINDOWS];
static WATCHED *g_others;                               /* the window of the other program, in shared memory */

static void CountEvent(WATCHED *watched, WPARAM event, LPARAM session)
{
    InterlockedIncrement(event == WTS_SESSION_LOCK_ ? &watched->Locked : event == WTS_SESSION_UNLOCK_ ? &watched->Unlocked : &watched->Others);
    watched->Session = (DWORD)session;
}

static LRESULT WINAPI WindowProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    DWORD index;
    if (message == WM_WTSSESSION_CHANGE_) {
        for (index = 0; index < WATCHED_WINDOWS; index++)
            if (g_watched[index].Window == window) CountEvent(&g_watched[index], wParam, lParam);
        if (g_others != NULL && g_others->Window == window) CountEvent(g_others, wParam, lParam);
        return 0;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

static HWND MakeWindow(void)
{
    static const WCHAR kClass[] = L"ExwConsoleNotification";
    static BOOL isRegistered;
    WINDOW_CLASS windowClass;
    if (!isRegistered) {
        memset(&windowClass, 0, sizeof(windowClass));
        windowClass.Procedure = WindowProcedure;
        windowClass.Name = kClass;
        isRegistered = RegisterClassW(&windowClass) != 0;
    }
    return CreateWindowExW(0, kClass, L"", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
}

static void ServeMessages(DWORD milliseconds)
{
    DWORD start = GetTickCount(), passed = 0;
    MESSAGE message;
    while (passed < milliseconds) {
        MsgWaitForMultipleObjects(0, NULL, FALSE, milliseconds - passed, 0xFF /* QS_ALLINPUT */);
        while (PeekMessageW(&message, NULL, 0, 0, 1 /* PM_REMOVE */)) DispatchMessageW(&message);
        passed = GetTickCount() - start;
    }
}

/* "WINDOW": another program with a window, until the test ends it. */
static void OtherProgram(void)
{
    HANDLE ready = CreateEventW(NULL, TRUE, FALSE, L"ExwConsoleNotificationReady");
    memset(g_others, 0, sizeof(*g_others));
    g_others->Window = MakeWindow();
    SetEvent(ready);
    for (;;) ServeMessages(1000);
}

/* A call and the last error it left; 0 for one that succeeded. */
static DWORD ErrorOf(BOOL hasSucceeded) { return hasSucceeded ? 0 : GetLastError(); }
#define ERROR_OF(call)  (SetLastError(MARKER), ErrorOf(call))

/*--------------------------------------------------------------------------- refused, counted ---*/
static void TestAnswers(void)
{
    HWND window = MakeWindow(), nobodys = (HWND)(ULONG_PTR)0x7FFF1234u;

    CheckValue(ERROR_OF(g_register(NULL, window, 2)), ERROR_INVALID_PARAMETER_, "refused", "other flags than 0 and 1, error");
    CheckValue(ERROR_OF(g_register(NULL, window, 0xFFFFFFFFu)), ERROR_INVALID_PARAMETER_, "refused", "all flags, error");
    CheckValue(ERROR_OF(g_unregister(NULL, window)), ERROR_NOT_FOUND_, "refused", "a window that is not registered, error");
    CheckValue(ERROR_OF(g_register(NOT_A_TERMINAL_SERVER, window, 0)), ERROR_APP_WRONG_OS_, "refused", "no terminal server, error");
    CheckValue(ERROR_OF(g_unregister(NOT_A_TERMINAL_SERVER, window)), ERROR_APP_WRONG_OS_, "refused", "... and to take it back, error");
    CheckValue(ERROR_OF(g_registerSession(nobodys, 0)), ERROR_INVALID_PARAMETER_, "refused", "wtsapi32's: no window, error");
    CheckValue(ERROR_OF(g_registerSession(window, 2)), ERROR_INVALID_PARAMETER_, "refused", "wtsapi32's: other flags, error");
    CheckValue(ERROR_OF(g_unregisterSession(window)), ERROR_NOT_FOUND_, "refused", "wtsapi32's: not registered, error");

    CheckValue(ERROR_OF(g_register(NULL, window, 0)), 0, "counted", "registered, error");
    CheckValue(ERROR_OF(g_register(NULL, window, 1)), 0, "counted", "registered again, error");
    CheckValue(ERROR_OF(g_registerSession(window, 0)), 0, "counted", "and once with wtsapi32's function, error");
    CheckValue(ERROR_OF(g_unregister(NULL, window)), 0, "counted", "taken back, error");
    CheckValue(ERROR_OF(g_unregisterSession(window)), 0, "counted", "taken back with wtsapi32's function, error");
    CheckValue(ERROR_OF(g_unregister(NULL, window)), 0, "counted", "taken back the third time, error");
    CheckValue(ERROR_OF(g_unregister(NULL, window)), ERROR_NOT_FOUND_, "counted", "once more, error");

    /* winsta's functions take the number as it is. */
    CheckValue(ERROR_OF(g_register(NULL, nobodys, 0)), 0, "counted", "a number that is no window, error");
    CheckValue(ERROR_OF(g_unregister(NULL, nobodys)), 0, "counted", "... and back, error");
    DestroyWindow(window);
}

/*--------------------------------------------------------------------------- events -------------*/
static void CheckEvents(const WATCHED *watched, DWORD locked, DWORD unlocked, const char *who)
{
    char text[TEST_LINE_BYTES];
    PutText(PutText(text, who), ": told that it is locked, times");
    CheckValue((DWORD)watched->Locked, locked, "events", text);
    PutText(PutText(text, who), ": ... unlocked, times");
    CheckValue((DWORD)watched->Unlocked, unlocked, "events", text);
}

static void TestEvents(void)
{
    static const char *const kWho[] = { "a window", "registered twice", "taken back", "taken back once of twice", "by wtsapi32", "gone",
                                        "never registered" };
    HANDLE ready = CreateEventW(NULL, TRUE, FALSE, L"ExwConsoleNotificationReady"), program = StartMyself(L"WINDOW");
    DWORD  index, session = 0xFFFFFFFFu, waited;

    for (index = 0; index < WATCHED_WINDOWS; index++) g_watched[index].Window = MakeWindow();
    Check(program != NULL && WaitForSingleObject(ready, 20000) == WAIT_OBJECT_0_, "events", "another program with a window", 0);
    g_register(NULL, g_watched[PLAIN].Window, 0);
    g_register(NULL, g_watched[TWICE].Window, 1);
    g_register(NULL, g_watched[TWICE].Window, 0);
    g_register(NULL, g_watched[TAKEN_BACK].Window, 0);
    g_unregister(NULL, g_watched[TAKEN_BACK].Window);
    g_register(NULL, g_watched[HALF_TAKEN_BACK].Window, 0);
    g_register(NULL, g_watched[HALF_TAKEN_BACK].Window, 0);
    g_unregister(NULL, g_watched[HALF_TAKEN_BACK].Window);
    g_registerSession(g_watched[BY_WTSAPI].Window, 0);
    g_register(NULL, g_watched[GONE].Window, 1);
    DestroyWindow(g_watched[GONE].Window);
    CheckValue(ERROR_OF(g_register(NULL, g_others->Window, 0)), 0, "events", "the other program's window is registered, error");

    Check(LockWorkStation(), "events", "the workstation is being locked", 0);
    for (waited = 0; waited < 60 && g_watched[PLAIN].Locked == 0; waited++) ServeMessages(500);
    ServeMessages(2000);
    Say(TEST_NAME ": LOCKED (unlock the workstation)\r\n");
    for (waited = 0; waited < 360 && g_watched[PLAIN].Unlocked == 0; waited++) ServeMessages(500);
    ServeMessages(3000);

    for (index = 0; index < WATCHED_WINDOWS; index++) {
        DWORD times = index == TAKEN_BACK || index == GONE || index == NOT_REGISTERED ? 0 : 1;
        CheckEvents(&g_watched[index], times, times, kWho[index]);
    }
    CheckEvents(g_others, 1, 1, "the other program's");
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    CheckValue(g_watched[PLAIN].Session, session, "events", "about the session");

    CheckValue(ERROR_OF(g_unregister(NULL, g_others->Window)), 0, "events", "the other program's is taken back, error");
    /* The one that is gone was taken off the list when there was something to tell it. */
    CheckValue(ERROR_OF(g_unregister(NULL, g_watched[GONE].Window)), ERROR_NOT_FOUND_, "events", "the one that is gone is off the list, error");
    CheckValue(ERROR_OF(g_unregister(NULL, g_watched[PLAIN].Window)), 0, "events", "the first is taken back, error");
    g_unregister(NULL, g_watched[TWICE].Window);
    g_unregister(NULL, g_watched[TWICE].Window);
    g_unregister(NULL, g_watched[HALF_TAKEN_BACK].Window);
    g_unregister(NULL, g_watched[BY_WTSAPI].Window);
    if (program != NULL) TerminateProcess(program, 0);
}

/*--------------------------------------------------------------------------- helper, restore ----*/
/* Impersonates this program's user as somebody who is no administrator. */
static BOOL BecomeNoAdministrator(void)
{
    SID_AUTHORITY ntAuthority = { { 0, 0, 0, 0, 0, 5 } };
    SID_ENTRY administrators = { NULL, 0 };
    HANDLE token = NULL, restricted = NULL, impersonation = NULL;
    return AllocateAndInitializeSid(&ntAuthority, 2, 32, 544, 0, 0, 0, 0, 0, 0, &administrators.Sid) &&
           OpenProcessToken(GetCurrentProcess(), 0x000F00FFu, &token) &&
           CreateRestrictedToken(token, 0, 1, &administrators, 0, NULL, 0, NULL, &restricted) &&
           DuplicateToken(restricted, 2 /* SecurityImpersonation */, &impersonation) && SetThreadToken(NULL, impersonation);
}

static void TestHelper(void)
{
    DWORD session = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    SetLastError(MARKER);
    CheckValue(g_isHelpAssistant(NULL, session), FALSE, "helper", "this session is the Help Assistant's");
    CheckValue(GetLastError(), 0, "helper", "... last error");
    SetLastError(MARKER);
    CheckValue(g_isHelpAssistant(NULL, 0xFFFFFFFFu), FALSE, "helper", "the current session is");
    CheckValue(GetLastError(), 0, "helper", "... last error");
    CheckValue(ERROR_OF(g_isHelpAssistant(NULL, NO_SESSION)), ERROR_CTX_WINSTATION_NOT_FOUND_, "helper", "a session that is not there, error");
    CheckValue(ERROR_OF(g_isHelpAssistant(NOT_A_TERMINAL_SERVER, 0)), ERROR_APP_WRONG_OS_, "helper", "no terminal server, error");
}

static const WCHAR kPendingKey[] = L"Software\\Microsoft\\Remote Desktop\\Pending Help Session";
static const WCHAR kRemoteDesktopKey[] = L"Software\\Microsoft\\Remote Desktop";
static const WCHAR *const kKeptValues[] = { L"SystemRestore", L"SystemRestore_KEY", L"SystemRestore_AllowToGetHelp", L"SystemRestore_fInHelpMode" };

/* A value's bytes, or 0. */
static DWORD ReadValue(HANDLE key, LPCWSTR name, DWORD type, PVOID data, DWORD room)
{
    DWORD found = 0, bytes = room;
    return RegQueryValueExW(key, name, NULL, &found, (BYTE *)data, &bytes) == 0 && found == type ? bytes : 0;
}

static DWORD ReadSetting(LPCWSTR keyPath, LPCWSTR name)
{
    DWORD value = 0;
    HANDLE key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, keyPath, 0, 1 /* KEY_QUERY_VALUE */, &key) != 0) return 0;
    if (ReadValue(key, name, 4 /* REG_DWORD */, &value, sizeof(value)) == 0) value = 0;
    RegCloseKey(key);
    return value;
}

static void TestRestore(void)
{
    static const WCHAR kTerminalServer[] = L"System\\CurrentControlSet\\Control\\Terminal Server";
    static WCHAR secretName[] = L"c261dd33-c55b-4a37-924b-746bbf3569ad-RemoteDesktopHelpAssistantEncrypt";
    static BYTE  mySecret[24] = { 1, 2, 3, 0, 5, 6, 7, 8, 9, 10, 11, 12, 0, 0, 15, 16, 17, 18, 19, 20, 21, 22, 23, 0xFF };
    LSA_ATTRIBUTES attributes = { sizeof(attributes), { NULL, NULL, NULL, NULL, NULL } };
    LSA_TEXT name = { sizeof(secretName) - sizeof(WCHAR), sizeof(secretName), secretName }, mine = { 24, 24, (LPWSTR)mySecret }, *secret = NULL;
    BYTE   kept[512];
    DWORD  disposition = 0, value = 0, bytes, index;
    BOOL   hadKey, isMySecret = FALSE, isSame;
    HANDLE key, policy = NULL;
    LONG   error;

    CheckValue(ERROR_OF(g_prepareRestore(NOT_A_TERMINAL_SERVER)), ERROR_APP_WRONG_OS_, "restore", "no terminal server, error");
    error = RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kPendingKey, 0, KEY_ALL_ACCESS_, &key);
    if (error == (LONG)ERROR_ACCESS_DENIED_) {          /* Windows XP, where it is the terminal server's alone */
        Info("restore", "the key of the invitations is closed: nothing is tried", 0);
        return;
    }
    hadKey = error == 0;
    Info("restore", "this computer has the key of the invitations (1: yes)", hadKey);
    if (!hadKey) {
        CheckValue(ERROR_OF(g_prepareRestore(NULL)), ERROR_INTERNAL_ERROR_, "restore", "nobody has ever invited anybody, error");
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE_, kPendingKey, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &key, &disposition) != 0) return;
    }
    if (ReadValue(key, kKeptValues[0], 4, &value, sizeof(value)) != 0) {
        Info("restore", "a restoration is under way: nothing is tried", value);
        RegCloseKey(key);
        return;
    }

    /* The secret: this computer's own, or one of the test's. */
    LsaOpenPolicy(NULL, &attributes, 0x000F0FFFu, &policy);
    if (LsaRetrievePrivateData(policy, &name, &secret) != 0 || secret == NULL) {
        secret = NULL;
        CheckValue(ERROR_OF(g_prepareRestore(NULL)), ERROR_FILE_NOT_FOUND_, "restore", "there is no secret, error");
        isMySecret = LsaStorePrivateData(policy, &name, &mine) == 0;
        Check(isMySecret, "restore", "a secret of the test's own", 0);
    }
    CheckValue(ERROR_OF(g_prepareRestore(NULL)), 0, "restore", "with the key of an invitation, error");
    CheckValue(ReadValue(key, kKeptValues[0], 4, &value, sizeof(value)), 4, "restore", "it says that a restoration is under way, bytes");
    CheckValue(value, 1, "restore", "... value");
    bytes = ReadValue(key, kKeptValues[1], 3 /* REG_BINARY */, kept, sizeof(kept));
    CheckValue(bytes, secret != NULL ? secret->Length : 24, "restore", "the secret is kept, bytes");
    isSame = TRUE;
    for (index = 0; index < bytes; index++)
        if (kept[index] != (secret != NULL ? (const BYTE *)secret->Buffer : mySecret)[index]) isSame = FALSE;
    memset(kept, 0, sizeof(kept));
    Check(isSame, "restore", "... and no byte of it is different", 0);
    CheckValue(ReadValue(key, kKeptValues[2], 4, &value, sizeof(value)), 4, "restore", "whether help is allowed is kept, bytes");
    CheckValue(value, ReadSetting(kTerminalServer, L"fEnableSalem"), "restore", "... value");
    CheckValue(ReadValue(key, kKeptValues[3], 4, &value, sizeof(value)), 4, "restore", "whether somebody helps is kept, bytes");
    CheckValue(value, ReadSetting(kTerminalServer, L"fInHelpMode"), "restore", "... value");

    if (Check(BecomeNoAdministrator(), "restore", "somebody who is no administrator", GetLastError())) {
        CheckValue(ERROR_OF(g_prepareRestore(NULL)), ERROR_ACCESS_DENIED_, "restore", "... is refused, error");
        SetThreadToken(NULL, NULL);
    }
    /* As it was before. */
    for (index = 0; index < 4; index++) RegDeleteValueW(key, kKeptValues[index]);
    RegCloseKey(key);
    if (!hadKey) {
        RegDeleteKeyW(HKEY_LOCAL_MACHINE_, kPendingKey);
        RegDeleteKeyW(HKEY_LOCAL_MACHINE_, kRemoteDesktopKey);
    }
    if (isMySecret) LsaStorePrivateData(policy, &name, NULL);
    if (secret != NULL) LsaFreeMemory(secret);
    if (policy != NULL) LsaClose(policy);
}

/*--------------------------------------------------------------------------- stress -------------*/
#define STRESS_THREADS                  8u
#define WINDOWS_OF_A_THREAD             16u
static LONG volatile g_isOver, g_calls, g_wrongAnswers;

static void Expect(DWORD error, DWORD expected)
{
    InterlockedIncrement(&g_calls);
    if (error != expected && InterlockedIncrement(&g_wrongAnswers) <= 3) Info("stress", "a wrong answer", error);
}

static DWORD WINAPI StressThread(PVOID parameter)
{
    HWND  windows[WINDOWS_OF_A_THREAD];
    DWORD counts[WINDOWS_OF_A_THREAD], seed = 7919u * ((DWORD)(ULONG_PTR)parameter + 1), index, round;

    for (index = 0; index < WINDOWS_OF_A_THREAD; index++) { windows[index] = MakeWindow(); counts[index] = 0; }
    for (round = 0; !g_isOver; round++) {
        seed = seed * 1664525u + 1013904223u;
        index = (seed >> 9) % WINDOWS_OF_A_THREAD;
        if ((seed >> 20) % 100 < 55) {
            Expect(ERROR_OF(seed & 0x100 ? g_register(NULL, windows[index], (seed >> 7) & 1) : g_registerSession(windows[index], (seed >> 7) & 1)), 0);
            counts[index]++;
        } else {
            Expect(ERROR_OF(seed & 0x100 ? g_unregister(NULL, windows[index]) : g_unregisterSession(windows[index])),
                   counts[index] != 0 ? 0 : ERROR_NOT_FOUND_);
            if (counts[index] != 0) counts[index]--;
        }
        if (round % 50 == 0) {
            Expect(ERROR_OF(g_isHelpAssistant(NULL, NO_SESSION)), ERROR_CTX_WINSTATION_NOT_FOUND_);
            Expect((DWORD)g_isHelpAssistant(NULL, 0xFFFFFFFFu), 0);
        }
        if (round % 400 == 0) ServeMessages(1);
        if (round % 1000 == 0 && counts[index] == 0) {  /* a new window, perhaps with the number of an old one */
            DestroyWindow(windows[index]);
            windows[index] = MakeWindow();
        }
    }
    for (index = 0; index < WINDOWS_OF_A_THREAD; index++) {
        while (counts[index] != 0) { Expect(ERROR_OF(g_unregister(NULL, windows[index])), 0); counts[index]--; }
        Expect(ERROR_OF(g_unregister(NULL, windows[index])), ERROR_NOT_FOUND_);
        DestroyWindow(windows[index]);
    }
    return 0;
}

/* "LEAVE": a program that ends with windows registered. */
static void LeavingProgram(void)
{
    DWORD index;
    for (index = 0; index < 20; index++) g_register(NULL, MakeWindow(), index & 1);
}

static void TestStress(DWORD seconds)
{
    HANDLE threads[STRESS_THREADS], program;
    DWORD index, start = GetTickCount(), before, after, left = 0;

    before = HandlesOfPrograms(L"CONSNOTE.EXE");
    for (index = 0; index < STRESS_THREADS; index++) threads[index] = CreateThread(NULL, 0, StressThread, (PVOID)(ULONG_PTR)index, 0, NULL);
    while (GetTickCount() - start < seconds * 1000) {
        program = StartMyself(L"LEAVE");
        if (program != NULL) { WaitForSingleObject(program, 30000); CloseHandle(program); left++; }
        Sleep(200);
    }
    g_isOver = 1;
    WaitForMultipleObjects(STRESS_THREADS, threads, TRUE, 60000);
    for (index = 0; index < STRESS_THREADS; index++) CloseHandle(threads[index]);
    Check(g_calls > 1000, "stress", "calls", (DWORD)g_calls);
    CheckValue((DWORD)g_wrongAnswers, 0, "stress", "wrong answers");
    Info("stress", "programs that ended with windows registered", left);
    Info("stress", "handles of this program before", before);
    after = HandlesOfPrograms(L"CONSNOTE.EXE");
    Check(after <= before + 10, "stress", "and afterwards", after);
}

/* The entry: there is no C runtime. */
void __cdecl start(void)
{
    LPCWSTR arguments = TestArguments();
    HANDLE  mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, 4 /* PAGE_READWRITE */, 0, sizeof(WATCHED), L"ExwConsoleNotificationTest");
    DWORD   seconds;
    BOOL    isQuiet = arguments[0] == 'Q';

    g_others = mapping != NULL ? (WATCHED *)MapViewOfFile(mapping, 0xF001Fu, 0, 0, 0) : NULL;
    if (g_others == NULL) ExitProcess(100);
    if (arguments[0] == 'W') OtherProgram();
    g_register = (REGISTER_CONSOLE)Routine(L"winsta.dll", "WinStationRegisterConsoleNotification");
    g_unregister = (UNREGISTER_CONSOLE)Routine(L"winsta.dll", "WinStationUnRegisterConsoleNotification");
    g_isHelpAssistant = (IS_HELP_ASSISTANT)Routine(L"winsta.dll", "WinStationIsHelpAssistantSession");
    g_prepareRestore = (PREPARE_RESTORE)Routine(L"winsta.dll", "RemoteAssistancePrepareSystemRestore");
    g_registerSession = (REGISTER_SESSION)Routine(L"wtsapi32.dll", "WTSRegisterSessionNotification");
    g_unregisterSession = (UNREGISTER_SESSION)Routine(L"wtsapi32.dll", "WTSUnRegisterSessionNotification");
    if (g_testsFailed != 0) ExitProcess(TestResult());
    if (arguments[0] == 'L') { LeavingProgram(); ExitProcess(0); }
    while (*arguments != 0 && (*arguments < '0' || *arguments > '9')) arguments++;
    seconds = WideToNumber(arguments);
    if (seconds == 0) seconds = 20;

    TestAnswers();
    TestHelper();
    TestRestore();
    if (!isQuiet) TestEvents();
    TestStress(seconds);
    ExitProcess(TestResult());
}
