/*===========================================================================
  usernametest.c -- USERNAME.EXE: whose name a thread gets that acts for
                    somebody, at every level a client can allow.

  WHY
  ---
  A server's thread acts for its client at the level the client allows, and
  "identification" is what a client allows that says nothing: a COM client, a
  program behind a driver of the User-Mode Driver Framework. Windows XP's
  GetUserName gives the client's name at that level. Windows 2000's refuses, as
  its way to the LSA is a pipe, which such a thread cannot open; and when the
  first question a process has for the LSA comes from such a thread, all of
  secur32 refuses (modules/exadvapi/exadvapi_username.c and _securityclient.c).

  WHAT
  ----
    first       in a new process each: the first question of all comes at each
                level, GetUserName's, GetUserNameEx's, those of SSPI;
    later       the same questions in this process, after the first one;
    room        a buffer that is too short, one that is just long enough;
    pipe        a pipe's server asks for the client's name, whose client
                allowed each of the levels;
    services    a service of the system, of LocalService and of NetworkService:
                the name at "identification" is the account's;
    threads     four threads at different levels ask at the same time.
  After each question the thread has to be at the level it was.

  The names are this Windows' own: what LookupAccountSid gives for the process's
  user. Same answers on Windows XP SP3 and on Windows 2000 with ExWrapper; where
  Windows XP refuses, only that it refuses is looked at, as the numbers of SSPI's
  errors differ. Run it as an administrator (the services).

  The program starts itself: "/first QUESTION LEVEL" answers in its exit code,
  "/service" is the service. Output: "USERNAME: PASS|FAIL|INFO ..." on the
  console and COM1, "USERNAME: RESULT pass=<n> fail=<m>" at the end. Exit code:
  the number of failed checks.
===========================================================================*/
#include "excore.h"

#define TEXT_CHARACTERS         520u
#define NAME_CHARACTERS         400u
#define LINE_BYTES              400u

#define GENERIC_READ_           0x80000000UL
#define GENERIC_WRITE_          0x40000000UL
#define OPEN_EXISTING_          3UL
#define SECURITY_SQOS_PRESENT_  0x00100000UL
#define TOKEN_DUPLICATE_        0x0002UL
#define TOKEN_IMPERSONATE_      0x0004UL
#define TOKEN_QUERY_            0x0008UL
#define TOKEN_USER_             1               /* TOKEN_INFORMATION_CLASS */
#define TOKEN_IMPERSONATION_LEVEL_ 9
#define TOKEN_IMPERSONATION_    2               /* TOKEN_TYPE              */
#define NAME_SAM_COMPATIBLE     2u
#define SECPKG_CRED_OUTBOUND_   2u
#define ERROR_INSUFFICIENT_BUFFER_ 122u
#define ERROR_SERVICE_SPECIFIC_ERROR_ 1066u
#define ERROR_CANT_OPEN_ANONYMOUS_ 1347u
#define WAIT_MS                 60000u

#define SERVICE_NAME            L"USERNAMETEST"
#define PIPE_NAME               L"\\\\.\\pipe\\USERNAMETEST"
#define SC_MANAGER_ALL_ACCESS_  0x000F003FUL
#define SERVICE_ALL_ACCESS_     0x000F01FFUL
#define SERVICE_OWN_PROCESS_    0x00000010UL
#define SERVICE_DEMAND_START_   3UL
#define SERVICE_STOPPED_        1UL
#define SERVICE_RUNNING_        4UL

typedef struct { LPWSTR Name; VOID (WINAPI *Main)(DWORD, LPWSTR *); } SERVICE_ENTRY;
typedef struct { DWORD Type, State, Accepted, Win32Exit, ServiceExit, CheckPoint, WaitHint; } SERVICE_STATUS_;
typedef struct { DWORD Size; LPWSTR Reserved, Desktop, Title; DWORD Numbers[7]; DWORD Flags; WORD Show, More; PVOID Bytes; HANDLE Std[3]; } STARTUP;
typedef struct { HANDLE Process, Thread; DWORD ProcessId, ThreadId; } STARTED;
typedef struct { ULONG_PTR Lower, Upper; } SSPI_HANDLE;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, DWORD *, PVOID);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, DWORD *, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, DWORD (WINAPI *)(PVOID), PVOID, DWORD, DWORD *);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeThread(HANDLE, DWORD *);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, DWORD *);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR, STARTUP *, STARTED *);
__declspec(dllimport) HANDLE  WINAPI CreateNamedPipeW(LPCWSTR, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI ConnectNamedPipe(HANDLE, PVOID);
__declspec(dllimport) int     WINAPI MultiByteToWideChar(UINT, DWORD, LPCSTR, int, LPWSTR, int);
__declspec(dllimport) int     WINAPI lstrcmpiW(LPCWSTR, LPCWSTR);
__declspec(dllimport) int     WINAPI lstrlenW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
__declspec(dllimport) BOOL    WINAPI OpenThreadToken(HANDLE, DWORD, BOOL, HANDLE *);
__declspec(dllimport) BOOL    WINAPI DuplicateTokenEx(HANDLE, DWORD, PVOID, int level, int type, HANDLE *);
__declspec(dllimport) BOOL    WINAPI SetThreadToken(HANDLE *, HANDLE);
__declspec(dllimport) BOOL    WINAPI RevertToSelf(void);
__declspec(dllimport) BOOL    WINAPI ImpersonateNamedPipeClient(HANDLE);
__declspec(dllimport) BOOL    WINAPI GetTokenInformation(HANDLE, int, PVOID, DWORD, DWORD *);
__declspec(dllimport) BOOL    WINAPI LookupAccountSidW(LPCWSTR, PVOID, LPWSTR, DWORD *, LPWSTR, DWORD *, DWORD *);
__declspec(dllimport) BOOL    WINAPI GetUserNameW(LPWSTR, DWORD *);
__declspec(dllimport) BOOL    WINAPI GetUserNameA(LPSTR, DWORD *);
__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateServiceW(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR, LPCWSTR, DWORD *, LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI StartServiceW(HANDLE, DWORD, LPCWSTR *);
__declspec(dllimport) BOOL    WINAPI QueryServiceStatus(HANDLE, SERVICE_STATUS_ *);
__declspec(dllimport) BOOL    WINAPI DeleteService(HANDLE);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE);
__declspec(dllimport) BOOL    WINAPI StartServiceCtrlDispatcherW(const SERVICE_ENTRY *);
__declspec(dllimport) HANDLE  WINAPI RegisterServiceCtrlHandlerW(LPCWSTR, VOID (WINAPI *)(DWORD));
__declspec(dllimport) BOOL    WINAPI SetServiceStatus(HANDLE, SERVICE_STATUS_ *);
/* A server has user32.dll, every COM server by ole32.dll; and ExWrapper's part of secur32.dll
   is started in programs with it (modules/exkernel/exkernel_moduleparts.c). */
__declspec(dllimport) int     WINAPI GetSystemMetrics(int);

/*---------------------------------------------------------------------------
  Output.
---------------------------------------------------------------------------*/
static int g_passed, g_failed;

static char *PutText(char *at, const char *text) { while (*text != 0) *at++ = *text++; *at = 0; return at; }
static char *PutNumber(char *at, DWORD number)
{
    char digits[12];
    int  count = 0;
    do digits[count++] = (char)('0' + number % 10); while ((number /= 10) != 0);
    while (count > 0) *at++ = digits[--count];
    *at = 0;
    return at;
}

static void Say(const char *line)
{
    DWORD  written, length = 0;
    int    attempt;
    HANDLE port;
    while (line[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), line, length, &written, NULL);
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) {
            WriteFile(port, line, length, &written, NULL);
            CloseHandle(port);
            return;
        }
        Sleep(20);
    }
}

static void Line(const char *verdict, const char *part, const char *what, const char *level, DWORD value)
{
    char line[LINE_BYTES], *at = PutText(line, "USERNAME: ");
    at = PutText(PutText(PutText(PutText(at, verdict), " "), part), ": ");
    at = PutText(at, what);
    if (level != NULL) at = PutText(PutText(at, " at "), level);
    PutText(PutNumber(PutText(at, " "), value), "\r\n");
    Say(line);
}

static void Check(BOOL isRight, const char *part, const char *what, const char *level, DWORD value)
{
    if (isRight) g_passed++;
    else g_failed++;
    Line(isRight ? "PASS" : "FAIL", part, what, level, value);
}

/* The compiler calls it, too: there is no C runtime. */
void *memset(void *destination, int value, SIZE_T bytes)
{
    BYTE *at = (BYTE *)destination;
    while (bytes-- != 0) *at++ = (BYTE)value;
    return destination;
}

static void Append(LPWSTR text, LPCWSTR more)
{
    while (*text != 0) text++;
    while ((*text++ = *more++) != 0) { }
}

/*---------------------------------------------------------------------------
  The levels (SECURITY_IMPERSONATION_LEVEL), and acting at one of them for the
  process's own user.
---------------------------------------------------------------------------*/
enum { ANONYMOUS, IDENTIFICATION, IMPERSONATION, LEVELS, NOT_ACTING = LEVELS };
static const char *const kLevels[] = { "anonymous", "identification", "impersonation" };

static BOOL ActAt(int level)
{
    HANDLE own, token;
    BOOL isActing = FALSE;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE_ | TOKEN_QUERY_, &own)) return FALSE;
    if (DuplicateTokenEx(own, TOKEN_QUERY_ | TOKEN_IMPERSONATE_, NULL, level, TOKEN_IMPERSONATION_, &token)) {
        isActing = SetThreadToken(NULL, token);
        CloseHandle(token);
    }
    CloseHandle(own);
    return isActing;
}

/* The level this thread acts at now. */
static int LevelNow(void)
{
    HANDLE token;
    DWORD  level = 99, bytes;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_, TRUE, &token))
        return GetLastError() == ERROR_CANT_OPEN_ANONYMOUS_ ? ANONYMOUS : NOT_ACTING;
    GetTokenInformation(token, TOKEN_IMPERSONATION_LEVEL_, &level, sizeof(level), &bytes);
    CloseHandle(token);
    return (int)level;
}

/* The account this process runs as, by its SID. */
static BOOL NameOfProcess(LPWSTR name)
{
    static DWORD user[64];                              /* TOKEN_USER and the SID */
    WCHAR  domain[NAME_CHARACTERS];
    DWORD  bytes, characters = NAME_CHARACTERS, domainCharacters = NAME_CHARACTERS, use;
    HANDLE token;
    BOOL   isKnown;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY_, &token)) return FALSE;
    isKnown = GetTokenInformation(token, TOKEN_USER_, user, sizeof(user), &bytes) &&
              LookupAccountSidW(NULL, *(PVOID *)user, name, &characters, domain, &domainCharacters, &use);
    CloseHandle(token);
    return isKnown;
}

/*---------------------------------------------------------------------------
  The questions.
---------------------------------------------------------------------------*/
enum { NAME_W, NAME_A, EXTENDED_NAME_W, EXTENDED_NAME_A, QUESTIONS_FOR_NAMES, CREDENTIALS = QUESTIONS_FOR_NAMES, PACKAGES, QUESTIONS };
static const char *const kQuestions[] = { "GetUserNameW", "GetUserNameA", "GetUserNameExW", "GetUserNameExA", "AcquireCredentialsHandle",
                                          "EnumerateSecurityPackages" };

static BYTE (WINAPI *g_extendedNameW)(DWORD format, LPWSTR name, DWORD *characters);
static BYTE (WINAPI *g_extendedNameA)(DWORD format, LPSTR name, DWORD *bytes);
static LONG (WINAPI *g_acquire)(LPWSTR principal, LPWSTR package, DWORD use, PVOID logonId, PVOID authentication, PVOID getKey, PVOID argument,
                                SSPI_HANDLE *credentials, LONGLONG *expiry);
static LONG (WINAPI *g_freeCredentials)(SSPI_HANDLE *credentials);
static LONG (WINAPI *g_enumerate)(DWORD *count, PVOID *packages);
static LONG (WINAPI *g_freeBuffer)(PVOID buffer);

static BOOL FindSecurityFunctions(void)
{
    HMODULE secur32 = LoadLibraryW(L"secur32.dll");
    *(FARPROC *)&g_extendedNameW = GetProcAddress(secur32, "GetUserNameExW");
    *(FARPROC *)&g_extendedNameA = GetProcAddress(secur32, "GetUserNameExA");
    *(FARPROC *)&g_acquire = GetProcAddress(secur32, "AcquireCredentialsHandleW");
    *(FARPROC *)&g_freeCredentials = GetProcAddress(secur32, "FreeCredentialsHandle");
    *(FARPROC *)&g_enumerate = GetProcAddress(secur32, "EnumerateSecurityPackagesW");
    *(FARPROC *)&g_freeBuffer = GetProcAddress(secur32, "FreeContextBuffer");
    return g_extendedNameW != NULL && g_extendedNameA != NULL && g_acquire != NULL && g_freeCredentials != NULL && g_enumerate != NULL &&
           g_freeBuffer != NULL;
}

/* 0 and, to a question for a name, the name without its domain; or the error. */
static DWORD Ask(int question, LPWSTR name)
{
    char  ansi[NAME_CHARACTERS];
    DWORD count = NAME_CHARACTERS, error = 0, index, begin = 0;
    LONG  status;
    name[0] = 0;
    ansi[0] = 0;
    SetLastError(0);
    switch (question) {
    case NAME_W:          error = GetUserNameW(name, &count) ? 0 : GetLastError(); break;
    case NAME_A:          error = GetUserNameA(ansi, &count) ? 0 : GetLastError(); break;
    case EXTENDED_NAME_W: error = g_extendedNameW(NAME_SAM_COMPATIBLE, name, &count) ? 0 : GetLastError(); break;
    case EXTENDED_NAME_A: error = g_extendedNameA(NAME_SAM_COMPATIBLE, ansi, &count) ? 0 : GetLastError(); break;
    case CREDENTIALS: {
        static WCHAR package[] = L"NTLM";
        SSPI_HANDLE credentials;
        LONGLONG    expiry;
        status = g_acquire(NULL, package, SECPKG_CRED_OUTBOUND_, NULL, NULL, NULL, NULL, &credentials, &expiry);
        if (status == 0) g_freeCredentials(&credentials);
        return (DWORD)status;
    }
    default: {
        PVOID packages = NULL;
        status = g_enumerate(&count, &packages);
        if (status == 0) g_freeBuffer(packages);
        return (DWORD)status;
    }
    }
    if (question == NAME_A || question == EXTENDED_NAME_A) MultiByteToWideChar(0, 0, ansi, -1, name, NAME_CHARACTERS);
    for (index = 0; name[index] != 0; index++) if (name[index] == '\\') begin = index + 1;
    for (index = 0; (name[index] = name[begin + index]) != 0; index++) { }
    return error;
}

/* What Windows XP does: names from "identification" up, credentials only where the thread may
   use them, the list of packages for everybody. */
static BOOL IsToBeAnswered(int question, int level)
{
    if (question == PACKAGES) return TRUE;
    return level > (question == CREDENTIALS ? IDENTIFICATION : ANONYMOUS);
}

/* One question at a level. 0: answered, and rightly; the thread acts as before. */
#define WRONG_NAME              50001u
#define ANOTHER_LEVEL           50002u
#define CANNOT_ACT              50003u
static DWORD AskAt(int question, int level, LPCWSTR expected)
{
    WCHAR name[NAME_CHARACTERS];
    DWORD result;
    int   levelAfterwards;
    if (level != NOT_ACTING && !ActAt(level)) return CANNOT_ACT;
    result = Ask(question, name);
    levelAfterwards = LevelNow();
    RevertToSelf();
    if (levelAfterwards != level) return ANOTHER_LEVEL;
    if (result == 0 && question < QUESTIONS_FOR_NAMES && lstrcmpiW(name, expected) != 0) return WRONG_NAME;
    return result;
}

static void CheckAnswer(const char *part, int question, int level, DWORD result)
{
    BOOL isToBeAnswered = IsToBeAnswered(question, level), isOwnRefusal = result == WRONG_NAME || result == ANOTHER_LEVEL || result == CANNOT_ACT;
    BOOL isRight = isToBeAnswered ? result == 0 : result != 0 && !isOwnRefusal;
    if (!isToBeAnswered && (question == NAME_W || question == NAME_A)) isRight = result == ERROR_CANT_OPEN_ANONYMOUS_;
    Check(isRight, part, kQuestions[question], level == NOT_ACTING ? "no level" : kLevels[level], result);
}

/*---------------------------------------------------------------------------
  The parts.
---------------------------------------------------------------------------*/
static WCHAR g_program[TEXT_CHARACTERS];        /* this program, in quotation marks */
static WCHAR g_ownName[NAME_CHARACTERS];

/* A new process whose first question is this one; its exit code. */
static DWORD InNewProcess(int question, int level)
{
    static WCHAR line[TEXT_CHARACTERS];
    WCHAR   digits[] = { ' ', (WCHAR)('0' + question), ' ', (WCHAR)('0' + level), 0 };
    STARTUP startup;
    STARTED started;
    DWORD   result = CANNOT_ACT;
    memset(&startup, 0, sizeof(startup));
    startup.Size = sizeof(startup);
    line[0] = 0;
    Append(line, g_program);
    Append(line, L" /first");
    Append(line, digits);
    if (!CreateProcessW(NULL, line, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &started)) return CANNOT_ACT;
    if (WaitForSingleObject(started.Process, WAIT_MS) == 0) GetExitCodeProcess(started.Process, &result);
    CloseHandle(started.Thread);
    CloseHandle(started.Process);
    return result;
}

static void CheckFirst(void)
{
    int question, level;
    for (question = 0; question < QUESTIONS; question++)
        for (level = 0; level <= NOT_ACTING; level++) CheckAnswer("first", question, level, InNewProcess(question, level));
}

static void CheckLater(void)
{
    WCHAR name[NAME_CHARACTERS];
    int   question, level;
    for (question = 0; question < QUESTIONS; question++) Ask(question, name);
    for (question = 0; question < QUESTIONS; question++)
        for (level = 0; level <= NOT_ACTING; level++) CheckAnswer("later", question, level, AskAt(question, level, g_ownName));
}

static void CheckRoom(void)
{
    DWORD needed = (DWORD)lstrlenW(g_ownName) + 1, room, count, error;
    int   level;
    for (level = IDENTIFICATION; level <= NOT_ACTING; level++) {
        const char *levelName = level == NOT_ACTING ? "no level" : kLevels[level];
        for (room = 0; room <= needed + 1; room += room == 0 ? 1 : room < needed - 1 ? needed - 1 - room : 1) {
            WCHAR name[NAME_CHARACTERS];
            char  ansi[NAME_CHARACTERS];
            BOOL  isGiven;
            if (level != NOT_ACTING) ActAt(level);
            count = room;
            isGiven = GetUserNameW(name, &count);
            error = isGiven ? 0 : GetLastError();
            RevertToSelf();
            Check(isGiven == (room >= needed) && count == needed && (isGiven || error == ERROR_INSUFFICIENT_BUFFER_) &&
                  (!isGiven || lstrcmpiW(name, g_ownName) == 0), "room", "GetUserNameW, characters", levelName, room);
            if (level != NOT_ACTING) ActAt(level);
            count = room;
            isGiven = GetUserNameA(ansi, &count);
            error = isGiven ? 0 : GetLastError();
            RevertToSelf();
            /* Windows XP asks for twice as many bytes as there are characters. */
            Check(isGiven == (room >= needed) && (isGiven ? count == needed : count >= needed && error == ERROR_INSUFFICIENT_BUFFER_), "room",
                  "GetUserNameA, bytes", levelName, room);
        }
    }
}

static DWORD WINAPI PipeClient(PVOID level)
{
    HANDLE pipe = CreateFileW(PIPE_NAME, GENERIC_READ_ | GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_,
                              SECURITY_SQOS_PRESENT_ | (DWORD)(ULONG_PTR)level << 16, NULL);
    DWORD done;
    char  letter = 'x';
    if (pipe == INVALID_HANDLE_VALUE) return GetLastError();
    WriteFile(pipe, &letter, 1, &done, NULL);
    ReadFile(pipe, &letter, 1, &done, NULL);            /* until the server has asked */
    CloseHandle(pipe);
    return 0;
}

static void CheckPipe(void)
{
    int level, question;
    for (level = 0; level < LEVELS; level++) {
        HANDLE pipe = CreateNamedPipeW(PIPE_NAME, 3 /* both ways */, 0, 1, 64, 64, 0, NULL), client;
        WCHAR  name[NAME_CHARACTERS];
        DWORD  done;
        char   letter;
        client = CreateThread(NULL, 0, PipeClient, (PVOID)(ULONG_PTR)level, 0, NULL);
        ConnectNamedPipe(pipe, NULL);
        ReadFile(pipe, &letter, 1, &done, NULL);
        for (question = 0; question < QUESTIONS_FOR_NAMES; question++) {
            DWORD result = ImpersonateNamedPipeClient(pipe) ? Ask(question, name) : CANNOT_ACT;
            RevertToSelf();
            if (result == 0 && lstrcmpiW(name, g_ownName) != 0) result = WRONG_NAME;
            CheckAnswer("pipe", question, level, result);
        }
        WriteFile(pipe, &letter, 1, &done, NULL);
        WaitForSingleObject(client, WAIT_MS);
        CloseHandle(client);
        CloseHandle(pipe);
    }
}

/* The service says what was wrong: a bit for each question at each level, and ANSWERED. */
#define ANSWERED                0x40000000UL
static VOID WINAPI ServiceControl(DWORD control) { (void)control; }
static VOID WINAPI ServiceMain(DWORD count, LPWSTR *arguments)
{
    SERVICE_STATUS_ status = { SERVICE_OWN_PROCESS_, SERVICE_RUNNING_, 0, 0, 0, 0, 0 };
    HANDLE service = RegisterServiceCtrlHandlerW(SERVICE_NAME, ServiceControl);
    DWORD  wrong = 0;
    int    question, level;
    (void)count; (void)arguments;
    SetServiceStatus(service, &status);
    if (NameOfProcess(g_ownName)) {
        for (level = IDENTIFICATION; level <= NOT_ACTING; level++)
            for (question = NAME_W; question <= NAME_A; question++)
                if (AskAt(question, level, g_ownName) != 0) wrong |= 1u << (level * 4 + question);
        wrong |= ANSWERED;
    }
    status.State = SERVICE_STOPPED_;
    status.Win32Exit = ERROR_SERVICE_SPECIFIC_ERROR_;
    status.ServiceExit = wrong;
    SetServiceStatus(service, &status);
}

static void CheckServices(void)
{
    static const struct { const char *Name; LPCWSTR Account; } kAccounts[] = {
        { "the system's service", NULL }, { "LocalService's", L"NT AUTHORITY\\LocalService" }, { "NetworkService's", L"NT AUTHORITY\\NetworkService" } };
    static WCHAR line[TEXT_CHARACTERS];
    HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_), service;
    DWORD  index, waited;
    Append(line, g_program);
    Append(line, L" /service");
    for (index = 0; index < sizeof(kAccounts) / sizeof(kAccounts[0]); index++) {
        SERVICE_STATUS_ status;
        memset(&status, 0, sizeof(status));
        for (waited = 0; waited < 100; waited++) {      /* the one before may still be on its way out */
            service = CreateServiceW(manager, SERVICE_NAME, SERVICE_NAME, SERVICE_ALL_ACCESS_, SERVICE_OWN_PROCESS_, SERVICE_DEMAND_START_, 0, line,
                                     NULL, NULL, NULL, kAccounts[index].Account, kAccounts[index].Account != NULL ? L"" : NULL);
            if (service != NULL) break;
            Sleep(200);
        }
        if (service == NULL || !StartServiceW(service, 0, NULL)) {
            Check(FALSE, "services", kAccounts[index].Name, NULL, GetLastError());
        } else {
            for (waited = 0; waited < WAIT_MS / 100 && QueryServiceStatus(service, &status) && status.State != SERVICE_STOPPED_; waited++) Sleep(100);
            Check(status.Win32Exit == ERROR_SERVICE_SPECIFIC_ERROR_ && status.ServiceExit == ANSWERED, "services", kAccounts[index].Name, NULL,
                  status.ServiceExit & ~ANSWERED);
        }
        if (service != NULL) {
            DeleteService(service);
            CloseServiceHandle(service);
        }
    }
    CloseServiceHandle(manager);
}

#define ASKING_THREADS          4
#define ROUNDS                  200
static DWORD WINAPI AskAgainAndAgain(PVOID first)
{
    DWORD round, wrong = 0;
    for (round = 0; round < ROUNDS; round++) {
        int   level = (int)((round + (DWORD)(ULONG_PTR)first) % (LEVELS + 1)), question = (int)(round / (LEVELS + 1) % QUESTIONS_FOR_NAMES);
        DWORD result = AskAt(question, level, g_ownName);
        if ((result == 0) != IsToBeAnswered(question, level) || result >= WRONG_NAME) wrong++;
    }
    return wrong;
}

static DWORD OpenHandles(void)
{
    LONG (WINAPI *queryProcess)(HANDLE, int, PVOID, DWORD, DWORD *) =
        (LONG (WINAPI *)(HANDLE, int, PVOID, DWORD, DWORD *))GetProcAddress(LoadLibraryW(L"ntdll.dll"), "NtQueryInformationProcess");
    DWORD handles = 0;
    queryProcess(GetCurrentProcess(), 20 /* ProcessHandleCount */, &handles, sizeof(handles), NULL);
    return handles;
}

static void CheckThreads(void)
{
    HANDLE threads[ASKING_THREADS];
    DWORD  index, wrong, total = 0, before, after;
    AskAgainAndAgain((PVOID)0);                         /* what is opened once is open */
    before = OpenHandles();
    for (index = 0; index < ASKING_THREADS; index++) threads[index] = CreateThread(NULL, 0, AskAgainAndAgain, (PVOID)(ULONG_PTR)index, 0, NULL);
    for (index = 0; index < ASKING_THREADS; index++) {
        WaitForSingleObject(threads[index], WAIT_MS * 2);
        if (GetExitCodeThread(threads[index], &wrong)) total += wrong;
        CloseHandle(threads[index]);
    }
    after = OpenHandles();
    Check(total == 0, "threads", "wrong answers", NULL, total);
    Check(after <= before + 4, "threads", "handles left open", NULL, after > before ? after - before : 0);
}

/*---------------------------------------------------------------------------
  The start.
---------------------------------------------------------------------------*/
static LPCWSTR SwitchOnCommandLine(LPCWSTR name)
{
    LPCWSTR text = GetCommandLineW();
    DWORD   length = (DWORD)lstrlenW(name), index;
    for (; *text != 0; text++) {
        for (index = 0; index < length && text[index] == name[index]; index++) { }
        if (index == length) return text + length;
    }
    return NULL;
}

void start(void)
{
    LPCWSTR first = SwitchOnCommandLine(L" /first ");
    GetSystemMetrics(0);
    if (SwitchOnCommandLine(L" /service") != NULL) {
        static WCHAR serviceName[] = SERVICE_NAME;
        SERVICE_ENTRY entries[2] = { { serviceName, ServiceMain }, { NULL, NULL } };
        StartServiceCtrlDispatcherW(entries);
        ExitProcess(0);
    }
    if (first != NULL) {
        /* LookupAccountSid does not use the connection to the LSA this is about. GetUserName
           has to come by itself to what it needs. */
        int question = first[0] - '0', level = first[2] - '0';
        if (!NameOfProcess(g_ownName) || (question > NAME_A && !FindSecurityFunctions())) ExitProcess(CANNOT_ACT);
        ExitProcess(AskAt(question, level, g_ownName));
    }
    g_program[0] = '"';
    GetModuleFileNameW(NULL, g_program + 1, TEXT_CHARACTERS - 40);
    Append(g_program, L"\"");
    if (NameOfProcess(g_ownName) && FindSecurityFunctions()) {
        CheckFirst();
        CheckLater();
        CheckRoom();
        CheckPipe();
        CheckServices();
        CheckThreads();
    } else {
        Check(FALSE, "start", "the process's own name", NULL, GetLastError());
    }
    {
        char line[LINE_BYTES];
        PutText(PutNumber(PutText(PutNumber(PutText(line, "USERNAME: RESULT pass="), (DWORD)g_passed), " fail="), (DWORD)g_failed), "\r\n");
        Say(line);
    }
    ExitProcess((UINT)g_failed);
}
