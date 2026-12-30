/*===========================================================================
  svcprofiletest.c -- SVCPROFT.EXE: the profiles of the service accounts
                      LocalService (S-1-5-19) and NetworkService (S-1-5-20)
                      as Windows XP's userenv makes and loads them, checked
                      the same way on Windows XP SP3 and on Windows 2000 with
                      ExWrapper.

  WHY
  ---
  Programs that run as these accounts keep their settings and caches in the
  account's own profile, as on Windows XP: Windows Presentation Foundation's
  setup asks SHGetFolderPath for the LocalService account's
  CSIDL_LOCAL_APPDATA to build its font cache there, and the profile and the
  hive must belong to the account so that it can write them. On Windows 2000
  the accounts' profiles are made by ExAdvapi (modules/exadvapi/
  exadvapi_svcprofile.c, a port of Windows XP's userenv steps); on Windows XP
  SP3 by its own userenv, which gives the expected answers.

  WHAT
  ----
  As the administrator, for each account:
    profile-path       ProfileList\<SID>\ProfileImagePath names a folder that
                       exists;
    folder-dacl        the profile folder's DACL is Windows XP's six ACEs:
                       the account, LocalSystem and Administrators
                       FILE_ALL_ACCESS, then the same three GENERIC_ALL
                       inherited by everything below (OI|CI|IO) -- nothing
                       for Users, Power Users or Everyone;
    hive-file-dacl     NTUSER.DAT is the account's, LocalSystem's and the
                       Administrators' alone (FILE_ALL_ACCESS each);
    hive-dacl          HKEY_USERS\<SID> carries Windows XP's eight ACEs: the
                       account, LocalSystem and Administrators KEY_ALL_ACCESS,
                       RESTRICTED KEY_READ, and the four inheritable ones
                       (GENERIC_ALL, RESTRICTED GENERIC_READ);
    policies-dacl      Software\Policies and Software\Microsoft\Windows\
    windows-policies-dacl  CurrentVersion\Policies the same, with the account
                       limited to KEY_READ / GENERIC_READ (SecureUserKey);
    classes-hive-dacl  HKEY_USERS\<SID>_Classes is loaded, with the eight
                       hive ACEs;
    classes-link       the hive's Software\Classes is a registry link to
                       \Registry\User\<SID>_Classes;
    classes-file       UsrClass.dat is in the account's Local AppData
                       \Microsoft\Windows, hidden.
  As the account itself -- this program started by the Service Control
  Manager as a service of the account (CreateService with
  "NT AUTHORITY\LocalService" / "NT AUTHORITY\NetworkService", no password,
  as a program's setup registers one):
    svc-start-first          the first StartService, called right after
                             CreateService, starts it (Windows 2000's
                             service controller links a Net Logon
                             dependency into the service at its first
                             start unless the account is already in the
                             ".\" form; ExAdvapi's CreateService writes
                             that form before it returns);
    svc-token-user           the process runs as the account;
    svc-local-appdata-token  SHGetFolderPath(CSIDL_LOCAL_APPDATA) with the
                             account's token -- what WPF's setup asks --
                             answers a folder that exists;
    svc-local-appdata        the same with no token (the calling user);
    svc-profile-write        a file can be made and removed in it;
    svc-hkcu-write           a key and a value can be made and removed in
                             the account's HKEY_CURRENT_USER;
    svc-classes-write        a key made under HKEY_CURRENT_USER\Software\
                             Classes lands in HKEY_USERS\<SID>_Classes;
    svc-exit                 the service reports SERVICE_STOPPED with no
                             error.
  The service writes its verdicts to a log file the driver makes for it (in
  the account's profile folder, with a DACL that lets the account write it);
  the driver reports them. Everything the test leaves (the service, the log,
  the copy of this program it runs) is removed at the end; the keys and the
  file the service makes are removed by the service.

  Every path comes from the running system (ProfileList, the account's own
  User Shell Folders); every SID is built from fixed numbers -- the same on
  every language edition of Windows 2000 and Windows XP.

  One "SVCPROFT: PASS|FAIL <check> [<account>] <detail>" line per check
  (console and COM1) and "SVCPROFT: RESULT pass=<n> fail=<m>" at the end; the
  exit code is the number of failures. Run it as an administrator.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) DWORD   WINAPI ExpandEnvironmentStringsW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);

__declspec(dllimport) LONG WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG WINAPI RegCreateKeyExW(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HANDLE *,
                                                  DWORD *);
__declspec(dllimport) LONG WINAPI RegQueryValueExW(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG WINAPI RegDeleteKeyW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG WINAPI RegCloseKey(HANDLE);
__declspec(dllimport) LONG WINAPI RegGetKeySecurity(HANDLE, DWORD, PVOID, DWORD *);
__declspec(dllimport) BOOL WINAPI GetFileSecurityW(LPCWSTR, DWORD, PVOID, DWORD, DWORD *);
__declspec(dllimport) BOOL WINAPI GetSecurityDescriptorDacl(PVOID, BOOL *, PVOID *, BOOL *);
__declspec(dllimport) BOOL WINAPI GetAce(PVOID, DWORD, PVOID *);
__declspec(dllimport) BOOL WINAPI InitializeSecurityDescriptor(PVOID, DWORD);
__declspec(dllimport) BOOL WINAPI InitializeAcl(PVOID, DWORD, DWORD);
__declspec(dllimport) BOOL WINAPI AddAccessAllowedAce(PVOID, DWORD, DWORD, PVOID);
__declspec(dllimport) BOOL WINAPI SetSecurityDescriptorDacl(PVOID, BOOL, PVOID, BOOL);
__declspec(dllimport) BOOL WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
__declspec(dllimport) BOOL WINAPI GetTokenInformation(HANDLE, DWORD, PVOID, DWORD, DWORD *);

typedef HANDLE SC_HANDLE_;
typedef struct { DWORD type, state, accepted, win32Exit, serviceExit, checkPoint, waitHint; } TEST_SERVICE_STATUS;
typedef DWORD (WINAPI *TEST_HANDLER_EX)(DWORD control, DWORD eventType, PVOID eventData, PVOID context);
typedef struct { LPWSTR name; VOID (WINAPI *main)(DWORD, LPWSTR *); } TEST_SERVICE_TABLE_ENTRY;

__declspec(dllimport) SC_HANDLE_ WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) SC_HANDLE_ WINAPI CreateServiceW(SC_HANDLE_, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD,
                                                       LPCWSTR, LPCWSTR, PDWORD, LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) SC_HANDLE_ WINAPI OpenServiceW(SC_HANDLE_, LPCWSTR, DWORD);
__declspec(dllimport) BOOL WINAPI StartServiceW(SC_HANDLE_, DWORD, LPCWSTR *);
__declspec(dllimport) BOOL WINAPI ControlService(SC_HANDLE_, DWORD, TEST_SERVICE_STATUS *);
__declspec(dllimport) BOOL WINAPI QueryServiceStatus(SC_HANDLE_, TEST_SERVICE_STATUS *);
__declspec(dllimport) BOOL WINAPI DeleteService(SC_HANDLE_);
__declspec(dllimport) BOOL WINAPI CloseServiceHandle(SC_HANDLE_);
__declspec(dllimport) BOOL WINAPI StartServiceCtrlDispatcherW(const TEST_SERVICE_TABLE_ENTRY *);
__declspec(dllimport) HANDLE WINAPI RegisterServiceCtrlHandlerExW(LPCWSTR, TEST_HANDLER_EX, PVOID);
__declspec(dllimport) BOOL WINAPI SetServiceStatus(HANDLE, TEST_SERVICE_STATUS *);

/* shell32's SHGetFolderPathW, looked up at run time (no import library). */
typedef LONG (WINAPI *PFN_SHGetFolderPathW)(HANDLE owner, int folder, HANDLE token, DWORD flags, LPWSTR path);

/*---------------------------------------------------------------------------
  Constants (winnt.h, winreg.h, winsvc.h, shlobj.h).
---------------------------------------------------------------------------*/
#define STD_OUTPUT_HANDLE_            ((DWORD)-11)
#define INVALID_HANDLE_VALUE_         ((HANDLE)(LONG_PTR)-1)
#define INVALID_FILE_ATTRIBUTES_      0xFFFFFFFFUL
#define FILE_ATTRIBUTE_HIDDEN_        0x00000002UL
#define FILE_ATTRIBUTE_DIRECTORY_     0x00000010UL
#define FILE_ATTRIBUTE_NORMAL_        0x00000080UL
#define GENERIC_READ_                 0x80000000UL
#define GENERIC_WRITE_                0x40000000UL
#define GENERIC_ALL_                  0x10000000UL
#define FILE_ALL_ACCESS_              0x001F01FFUL
#define FILE_APPEND_DATA_             0x00000004UL
#define FILE_SHARE_READ_WRITE_        0x00000003UL
#define CREATE_ALWAYS_                2UL
#define OPEN_EXISTING_                3UL
#define FILE_END_OF_LOG               2UL

#define HKEY_CURRENT_USER_            ((HANDLE)(ULONG_PTR)0x80000001UL)
#define HKEY_LOCAL_MACHINE_           ((HANDLE)(ULONG_PTR)0x80000002UL)
#define HKEY_USERS_                   ((HANDLE)(ULONG_PTR)0x80000003UL)
#define KEY_QUERY_VALUE_              0x00000001UL
#define KEY_READ_                     0x00020019UL
#define KEY_ALL_ACCESS_               0x000F003FUL
#define READ_CONTROL_                 0x00020000UL
#define REG_OPTION_OPEN_LINK_         0x00000008UL
#define REG_SZ_                       1UL
#define REG_EXPAND_SZ_                2UL
#define REG_DWORD_                    4UL
#define REG_LINK_                     6UL
#define DACL_SECURITY_INFORMATION_    0x00000004UL
#define SECURITY_DESCRIPTOR_REVISION_ 1UL
#define ACL_REVISION_                 2UL
#define ACCESS_ALLOWED_ACE_TYPE_      0
#define INHERITED_ACE_                0x10
#define CONTAINER_TREE_INHERIT        0x0B          /* OBJECT_INHERIT | CONTAINER_INHERIT | INHERIT_ONLY */

#define TOKEN_DUPLICATE_              0x0002UL
#define TOKEN_IMPERSONATE_            0x0004UL
#define TOKEN_QUERY_                  0x0008UL
#define TOKEN_USER_CLASS              1UL

#define SC_MANAGER_ALL_ACCESS_        0x000F003FUL
#define SERVICE_ALL_ACCESS_           0x000F01FFUL
#define SERVICE_WIN32_OWN_PROCESS_    0x00000010UL
#define SERVICE_DEMAND_START_         0x00000003UL
#define SERVICE_ERROR_NORMAL_         0x00000001UL
#define SERVICE_STOPPED_              1UL
#define SERVICE_RUNNING_              4UL
#define SERVICE_ACCEPT_STOP_          0x00000001UL
#define SERVICE_CONTROL_STOP_         1UL
#define SERVICE_CONTROL_INTERROGATE_  4UL
#define NO_ERROR_                     0UL
#define ERROR_CALL_NOT_IMPLEMENTED_   120UL
#define ERROR_SERVICE_SPECIFIC_ERROR_ 1066UL
#define ERROR_SERVICE_DEPENDENCY_FAIL_ 1068UL
#define ERROR_SERVICE_MARKED_FOR_DELETE_ 1072UL

#define CSIDL_LOCAL_APPDATA_          0x001C
#define SHGFP_TYPE_CURRENT_           0UL

/* How long the driver waits: for the Service Control Manager to accept the
   account (Windows 2000 with ExWrapper converts a service's account to its
   local form as soon as the service is registered), for the service to run
   its checks, and for its process to end before the copy it ran from is
   removed. */
#define START_ATTEMPTS                20
#define START_RETRY_DELAY_MS          500UL
#define SERVICE_RUN_TIMEOUT_MS        120000UL
#define CLEANUP_ATTEMPTS              40
#define CLEANUP_RETRY_DELAY_MS        250UL

#define PATH_CHARS                    520            /* a path and a file name */

/*---------------------------------------------------------------------------
  The two accounts and the fixed SIDs the expected ACLs name.
---------------------------------------------------------------------------*/
typedef struct {
    const char  *reportName;       /* "LocalService" -- in every report line   */
    const WCHAR *sidString;        /* L"S-1-5-19" -- its key under HKEY_USERS   */
    BYTE         sid[12];          /* S-1-5-<rid>                               */
    const WCHAR *serviceAccount;   /* the name a setup gives CreateService      */
} TEST_ACCOUNT;

static const TEST_ACCOUNT kAccounts[2] = {
    { "LocalService",   L"S-1-5-19", { 1, 1, 0, 0, 0, 0, 0, 5, 19, 0, 0, 0 }, L"NT AUTHORITY\\LocalService" },
    { "NetworkService", L"S-1-5-20", { 1, 1, 0, 0, 0, 0, 0, 5, 20, 0, 0, 0 }, L"NT AUTHORITY\\NetworkService" },
};

static const BYTE kSidLocalSystem[]    = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
static const BYTE kSidAdministrators[] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0 };
static const BYTE kSidRestricted[]     = { 1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0 };

/* Who an expected ACE is for. */
typedef enum { ACE_FOR_ACCOUNT, ACE_FOR_LOCAL_SYSTEM, ACE_FOR_ADMINISTRATORS, ACE_FOR_RESTRICTED } ACE_TRUSTEE;

typedef struct {
    BYTE        flags;             /* AceFlags, INHERITED_ACE not counted      */
    DWORD       mask;
    ACE_TRUSTEE trustee;
} EXPECTED_ACE;

/* CreateSecureDirectory's profile folder DACL (Windows XP userenv). */
static const EXPECTED_ACE kProfileFolderAces[] = {
    { 0, FILE_ALL_ACCESS_, ACE_FOR_ACCOUNT },
    { 0, FILE_ALL_ACCESS_, ACE_FOR_LOCAL_SYSTEM },
    { 0, FILE_ALL_ACCESS_, ACE_FOR_ADMINISTRATORS },
    { CONTAINER_TREE_INHERIT, GENERIC_ALL_, ACE_FOR_ACCOUNT },
    { CONTAINER_TREE_INHERIT, GENERIC_ALL_, ACE_FOR_LOCAL_SYSTEM },
    { CONTAINER_TREE_INHERIT, GENERIC_ALL_, ACE_FOR_ADMINISTRATORS },
};

/* What the folder's inheritable ACEs give a file made in it (NTUSER.DAT). */
static const EXPECTED_ACE kProfileFileAces[] = {
    { 0, FILE_ALL_ACCESS_, ACE_FOR_ACCOUNT },
    { 0, FILE_ALL_ACCESS_, ACE_FOR_LOCAL_SYSTEM },
    { 0, FILE_ALL_ACCESS_, ACE_FOR_ADMINISTRATORS },
};

/* SetDefaultUserHiveSecurity's hive DACL (Windows XP userenv). */
static const EXPECTED_ACE kHiveAces[] = {
    { 0, KEY_ALL_ACCESS_, ACE_FOR_ACCOUNT },
    { 0, KEY_ALL_ACCESS_, ACE_FOR_LOCAL_SYSTEM },
    { 0, KEY_ALL_ACCESS_, ACE_FOR_ADMINISTRATORS },
    { 0, KEY_READ_,       ACE_FOR_RESTRICTED },
    { CONTAINER_TREE_INHERIT, GENERIC_ALL_,  ACE_FOR_ACCOUNT },
    { CONTAINER_TREE_INHERIT, GENERIC_ALL_,  ACE_FOR_LOCAL_SYSTEM },
    { CONTAINER_TREE_INHERIT, GENERIC_ALL_,  ACE_FOR_ADMINISTRATORS },
    { CONTAINER_TREE_INHERIT, GENERIC_READ_, ACE_FOR_RESTRICTED },
};

/* SecureUserKey's policy key DACL: the account may only read. */
static const EXPECTED_ACE kPolicyKeyAces[] = {
    { 0, KEY_READ_,       ACE_FOR_ACCOUNT },
    { 0, KEY_ALL_ACCESS_, ACE_FOR_LOCAL_SYSTEM },
    { 0, KEY_ALL_ACCESS_, ACE_FOR_ADMINISTRATORS },
    { 0, KEY_READ_,       ACE_FOR_RESTRICTED },
    { CONTAINER_TREE_INHERIT, GENERIC_READ_, ACE_FOR_ACCOUNT },
    { CONTAINER_TREE_INHERIT, GENERIC_ALL_,  ACE_FOR_LOCAL_SYSTEM },
    { CONTAINER_TREE_INHERIT, GENERIC_ALL_,  ACE_FOR_ADMINISTRATORS },
    { CONTAINER_TREE_INHERIT, GENERIC_READ_, ACE_FOR_RESTRICTED },
};

#define COUNT_OF(array) (sizeof(array) / sizeof((array)[0]))

/* Registry paths and names. */
static const WCHAR kProfileListKey[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\";
static const WCHAR kProfileImagePathValue[] = L"ProfileImagePath";
static const WCHAR kPoliciesSubKey[] = L"\\Software\\Policies";
static const WCHAR kWindowsPoliciesSubKey[] = L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies";
static const WCHAR kClassesHiveSuffix[] = L"_Classes";
static const WCHAR kSoftwareClassesSubKey[] = L"\\Software\\Classes";
static const WCHAR kSymbolicLinkValue[] = L"SymbolicLinkValue";
static const WCHAR kRegistryUserPrefix[] = L"\\Registry\\User\\";
static const WCHAR kUserShellFoldersSubKey[] = L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders";
static const WCHAR kLocalAppDataValue[] = L"Local AppData";
static const WCHAR kUserProfileVariable[] = L"%USERPROFILE%";
static const WCHAR kClassesFileTail[] = L"\\Microsoft\\Windows\\UsrClass.dat";
static const WCHAR kHiveFileName[] = L"\\NTUSER.DAT";

/* What the test makes and removes again. */
static const WCHAR kServiceName[] = L"ExSvcProfTest";
static const WCHAR kServiceDisplayName[] = L"ExWrapper service account profile test";
static const WCHAR kServiceProgramName[] = L"\\ExSvcProfTest.exe";
static const WCHAR kServiceLogName[] = L"\\ExSvcProfTest.log";
static const WCHAR kProbeFileName[] = L"\\ExSvcProfTest.tmp";
static const WCHAR kProbeUserKey[] = L"Software\\ExWrapper Service Profile Test";
static const WCHAR kProbeClassKey[] = L"Software\\Classes\\ExWrapperServiceProfileTest";
static const WCHAR kProbeClassName[] = L"ExWrapperServiceProfileTest";
static const WCHAR kProbeValueName[] = L"Check";
static const WCHAR kServiceSwitch[] = L"/service";

/*---------------------------------------------------------------------------
  Small string helpers (no C runtime).
---------------------------------------------------------------------------*/
static DWORD WideLength(const WCHAR *text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}

/* Appends `tail` to `target` (capacity in characters); FALSE when it does not fit. */
static BOOL WideAppend(WCHAR *target, DWORD capacity, const WCHAR *tail)
{
    DWORD length = WideLength(target), i;
    for (i = 0; tail[i] != 0; i++) {
        if (length + i + 1 >= capacity) { target[length] = 0; return FALSE; }
        target[length + i] = tail[i];
    }
    target[length + i] = 0;
    return TRUE;
}

static WCHAR UpperAscii(WCHAR c) { return (c >= 'a' && c <= 'z') ? (WCHAR)(c - ('a' - 'A')) : c; }

/* Case-insensitive comparison of `count` characters (paths and key names are
   compared as the system compares them; their non-ASCII letters come from the
   same source on both sides, so folding A-Z is enough). */
static BOOL WideEqualCount(const WCHAR *first, const WCHAR *second, DWORD count)
{
    DWORD i;
    for (i = 0; i < count; i++)
        if (UpperAscii(first[i]) != UpperAscii(second[i])) return FALSE;
    return TRUE;
}

static BOOL WideEqual(const WCHAR *first, const WCHAR *second)
{
    DWORD length = WideLength(first);
    return length == WideLength(second) && WideEqualCount(first, second, length);
}

static BOOL IsDirectory(const WCHAR *path)
{
    DWORD attributes = GetFileAttributesW(path);
    return attributes != INVALID_FILE_ATTRIBUTES_ && (attributes & FILE_ATTRIBUTE_DIRECTORY_) != 0;
}

static DWORD SidLength(const BYTE *sid) { return 8 + 4 * (DWORD)sid[1]; }

static BOOL SidsEqual(const BYTE *first, const BYTE *second)
{
    DWORD length = SidLength(first), i;
    if (length != SidLength(second)) return FALSE;
    for (i = 0; i < length; i++) if (first[i] != second[i]) return FALSE;
    return TRUE;
}

/*---------------------------------------------------------------------------
  Output: console + COM1 for the driver (hand-formatted, as the other
  on-target tests), the log file for the service.
---------------------------------------------------------------------------*/
#define OUTPUT_LINE_CAPACITY   400
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_outputLine[OUTPUT_LINE_CAPACITY];
static DWORD g_outputLength;
static int   g_passed, g_failed;
static BOOL  g_runningAsService;
static HANDLE g_serviceLog = INVALID_HANDLE_VALUE_;

static void Put(const char *text)
{
    while (*text != 0 && g_outputLength < OUTPUT_LINE_CAPACITY - 3) g_outputLine[g_outputLength++] = *text++;
}

/* A path or name, its characters outside ASCII shown as '?' (the serial log
   is read as ASCII). */
static void PutWide(const WCHAR *text)
{
    char one[2];
    one[1] = 0;
    while (*text != 0) { one[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?'; Put(one); text++; }
}

static void PutUnsigned(DWORD value)
{
    char digits[11];
    int position = 10;
    digits[position] = 0;
    do { digits[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Put(digits + position);
}

static void PutHex(DWORD value)
{
    static const char hexDigits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = hexDigits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Put(text);
}

/* Ends the line: the driver writes it to the console and COM1, the service to
   its log file. */
static void EndLine(void)
{
    DWORD written;
    Put("\r\n");
    if (g_runningAsService) {
        if (g_serviceLog != INVALID_HANDLE_VALUE_) WriteFile(g_serviceLog, g_outputLine, g_outputLength, &written, NULL);
    } else {
        static const WCHAR serialPort[] = L"COM1";
        HANDLE console = GetStdHandle(STD_OUTPUT_HANDLE_), port = INVALID_HANDLE_VALUE_;
        int attempt;
        if (console != NULL && console != INVALID_HANDLE_VALUE_)
            WriteFile(console, g_outputLine, g_outputLength, &written, NULL);
        for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
            port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
            if (port != INVALID_HANDLE_VALUE_) break;
            Sleep(SERIAL_RETRY_DELAY_MS);
        }
        if (port != INVALID_HANDLE_VALUE_) { WriteFile(port, g_outputLine, g_outputLength, &written, NULL); CloseHandle(port); }
    }
    g_outputLength = 0;
}

/* Starts a verdict line; the caller puts the detail and calls EndLine. In the
   driver: "SVCPROFT: PASS <check> [<account>] "; in the service, read back by
   the driver: "PASS <check> ". */
static void BeginVerdict(BOOL passed, const char *check, const TEST_ACCOUNT *account)
{
    if (passed) g_passed++; else g_failed++;
    if (!g_runningAsService) Put("SVCPROFT: ");
    Put(passed ? "PASS " : "FAIL ");
    Put(check);
    Put(" ");
    if (!g_runningAsService && account != NULL) { Put("["); Put(account->reportName); Put("] "); }
}

/*---------------------------------------------------------------------------
  DACLs.
---------------------------------------------------------------------------*/
typedef struct { BYTE AceType, AceFlags; WORD AceSize; DWORD Mask; BYTE Sid[1]; } TEST_ACCESS_ALLOWED_ACE;

static const BYTE *TrusteeSid(ACE_TRUSTEE trustee, const TEST_ACCOUNT *account)
{
    switch (trustee) {
    case ACE_FOR_ACCOUNT:        return account->sid;
    case ACE_FOR_LOCAL_SYSTEM:   return kSidLocalSystem;
    case ACE_FOR_ADMINISTRATORS: return kSidAdministrators;
    default:                     return kSidRestricted;
    }
}

/* Compares a security descriptor's DACL with the expected ACEs, in order.
   Returns the number of the first ACE that differs (0-based), the expected
   count when the DACL has more ACEs, or -1 when it matches. A missing DACL is
   a difference at ACE 0. */
static int FirstDaclDifference(PVOID securityDescriptor, const EXPECTED_ACE *expected, DWORD expectedCount,
                               const TEST_ACCOUNT *account, DWORD *aceCount)
{
    BOOL present = FALSE, defaulted = FALSE;
    PVOID acl = NULL;
    DWORD i;
    *aceCount = 0;
    if (!GetSecurityDescriptorDacl(securityDescriptor, &present, &acl, &defaulted) || !present || acl == NULL)
        return 0;
    *aceCount = ((const WORD *)acl)[2];                     /* ACL.AceCount */
    for (i = 0; i < expectedCount; i++) {
        TEST_ACCESS_ALLOWED_ACE *ace = NULL;
        if (i >= *aceCount || !GetAce(acl, i, (PVOID *)&ace)) return (int)i;
        if (ace->AceType != ACCESS_ALLOWED_ACE_TYPE_ ||
            (BYTE)(ace->AceFlags & ~INHERITED_ACE_) != expected[i].flags ||
            ace->Mask != expected[i].mask ||
            !SidsEqual(ace->Sid, TrusteeSid(expected[i].trustee, account)))
            return (int)i;
    }
    return *aceCount == expectedCount ? -1 : (int)expectedCount;
}

/* One DACL verdict: "<n> ACEs, as Windows XP's" or where it differs. */
static void ReportDacl(const char *check, const TEST_ACCOUNT *account, PVOID securityDescriptor, BOOL read,
                       DWORD readError, const EXPECTED_ACE *expected, DWORD expectedCount)
{
    DWORD aceCount = 0;
    int difference = read ? FirstDaclDifference(securityDescriptor, expected, expectedCount, account, &aceCount) : 0;
    BeginVerdict(read && difference < 0, check, account);
    if (!read) { Put("could not read the security, error "); PutUnsigned(readError); }
    else if (difference < 0) { PutUnsigned(aceCount); Put(" ACEs, as Windows XP's"); }
    else { PutUnsigned(aceCount); Put(" ACEs, the first difference at ACE "); PutUnsigned((DWORD)difference); }
    EndLine();
}

static BYTE g_securityBuffer[4096];

static void CheckFileDacl(const char *check, const TEST_ACCOUNT *account, const WCHAR *path,
                          const EXPECTED_ACE *expected, DWORD expectedCount)
{
    DWORD needed = 0;
    BOOL read = GetFileSecurityW(path, DACL_SECURITY_INFORMATION_, g_securityBuffer, sizeof(g_securityBuffer), &needed);
    ReportDacl(check, account, g_securityBuffer, read, read ? 0 : GetLastError(), expected, expectedCount);
}

/* `subKey` is relative to HKEY_USERS. */
static void CheckKeyDacl(const char *check, const TEST_ACCOUNT *account, const WCHAR *subKey,
                         const EXPECTED_ACE *expected, DWORD expectedCount)
{
    HANDLE key = NULL;
    DWORD size = sizeof(g_securityBuffer);
    LONG result = RegOpenKeyExW(HKEY_USERS_, subKey, 0, READ_CONTROL_, &key);
    if (result == 0) {
        result = RegGetKeySecurity(key, DACL_SECURITY_INFORMATION_, g_securityBuffer, &size);
        RegCloseKey(key);
    }
    ReportDacl(check, account, g_securityBuffer, result == 0, (DWORD)result, expected, expectedCount);
}

/*---------------------------------------------------------------------------
  The account's profile as the administrator sees it.
---------------------------------------------------------------------------*/

/* The account's profile folder: ProfileList\<SID>\ProfileImagePath, expanded. */
static BOOL ReadProfileFolder(const TEST_ACCOUNT *account, WCHAR *folder, DWORD capacity, LONG *error)
{
    static WCHAR raw[PATH_CHARS];                    /* static: the driver is single-threaded */
    WCHAR keyPath[160];
    HANDLE key = NULL;
    DWORD type = 0, size = sizeof(raw) - sizeof(WCHAR);
    keyPath[0] = 0;
    WideAppend(keyPath, 160, kProfileListKey);
    WideAppend(keyPath, 160, account->sidString);
    *error = RegOpenKeyExW(HKEY_LOCAL_MACHINE_, keyPath, 0, KEY_QUERY_VALUE_, &key);
    if (*error != 0) return FALSE;
    *error = RegQueryValueExW(key, kProfileImagePathValue, NULL, &type, (BYTE *)raw, &size);
    RegCloseKey(key);
    if (*error != 0) return FALSE;
    raw[size / sizeof(WCHAR)] = 0;
    if (type == REG_EXPAND_SZ_) {
        DWORD length = ExpandEnvironmentStringsW(raw, folder, capacity);
        if (length == 0 || length > capacity) { *error = 234; return FALSE; }       /* ERROR_MORE_DATA */
    } else {
        folder[0] = 0;
        if (!WideAppend(folder, capacity, raw)) { *error = 234; return FALSE; }
    }
    return TRUE;
}

/* The account's Local AppData folder, from its own hive's User Shell Folders
   (as the shell reads it), %USERPROFILE% standing for its profile folder. */
static BOOL ReadLocalAppDataFolder(const TEST_ACCOUNT *account, const WCHAR *profileFolder, WCHAR *folder,
                                   DWORD capacity)
{
    static WCHAR raw[PATH_CHARS], substituted[PATH_CHARS];   /* static: the driver is single-threaded */
    WCHAR keyPath[200];
    HANDLE key = NULL;
    DWORD type = 0, size = sizeof(raw) - sizeof(WCHAR), variableLength = WideLength(kUserProfileVariable);
    keyPath[0] = 0;
    WideAppend(keyPath, 200, account->sidString);
    WideAppend(keyPath, 200, kUserShellFoldersSubKey);
    if (RegOpenKeyExW(HKEY_USERS_, keyPath, 0, KEY_QUERY_VALUE_, &key) != 0) return FALSE;
    if (RegQueryValueExW(key, kLocalAppDataValue, NULL, &type, (BYTE *)raw, &size) != 0 ||
        (type != REG_SZ_ && type != REG_EXPAND_SZ_)) {
        RegCloseKey(key);
        return FALSE;
    }
    RegCloseKey(key);
    raw[size / sizeof(WCHAR)] = 0;
    substituted[0] = 0;
    if (WideLength(raw) >= variableLength && WideEqualCount(raw, kUserProfileVariable, variableLength)) {
        if (!WideAppend(substituted, PATH_CHARS, profileFolder) ||
            !WideAppend(substituted, PATH_CHARS, raw + variableLength))
            return FALSE;
    } else if (!WideAppend(substituted, PATH_CHARS, raw)) {
        return FALSE;
    }
    size = ExpandEnvironmentStringsW(substituted, folder, capacity);
    return size != 0 && size <= capacity;
}

/* HKEY_USERS\<SID>\Software\Classes: a link to \Registry\User\<SID>_Classes. */
static void CheckClassesLink(const TEST_ACCOUNT *account)
{
    WCHAR keyPath[120], target[160], expected[120];
    HANDLE key = NULL;
    DWORD type = 0, size = sizeof(target) - sizeof(WCHAR);
    LONG result;
    BOOL linked = FALSE;
    keyPath[0] = 0;
    WideAppend(keyPath, 120, account->sidString);
    WideAppend(keyPath, 120, kSoftwareClassesSubKey);
    expected[0] = 0;
    WideAppend(expected, 120, kRegistryUserPrefix);
    WideAppend(expected, 120, account->sidString);
    WideAppend(expected, 120, kClassesHiveSuffix);
    target[0] = 0;
    result = RegOpenKeyExW(HKEY_USERS_, keyPath, REG_OPTION_OPEN_LINK_, KEY_QUERY_VALUE_, &key);
    if (result == 0) {
        result = RegQueryValueExW(key, kSymbolicLinkValue, NULL, &type, (BYTE *)target, &size);
        RegCloseKey(key);
        if (result == 0) {
            target[size / sizeof(WCHAR)] = 0;                 /* the link's target has no terminator */
            linked = type == REG_LINK_ && WideEqual(target, expected);
        }
    }
    BeginVerdict(linked, "classes-link", account);
    if (result != 0) { Put("no link value, error "); PutUnsigned((DWORD)result); }
    else { Put("type "); PutUnsigned(type); Put(" -> "); PutWide(target); }
    EndLine();
}

static void CheckClassesFile(const TEST_ACCOUNT *account, const WCHAR *profileFolder)
{
    static WCHAR localAppData[PATH_CHARS], classesFile[PATH_CHARS];
    DWORD attributes = INVALID_FILE_ATTRIBUTES_;
    BOOL found = ReadLocalAppDataFolder(account, profileFolder, localAppData, PATH_CHARS);
    if (found) {
        classesFile[0] = 0;
        found = WideAppend(classesFile, PATH_CHARS, localAppData) && WideAppend(classesFile, PATH_CHARS, kClassesFileTail);
        if (found) attributes = GetFileAttributesW(classesFile);
    }
    BeginVerdict(found && attributes != INVALID_FILE_ATTRIBUTES_ && (attributes & FILE_ATTRIBUTE_HIDDEN_) != 0,
                 "classes-file", account);
    if (!found) Put("the account's Local AppData is not set");
    else { PutWide(classesFile); Put(" attributes "); PutHex(attributes); }
    EndLine();
}

static void CheckProfileAsAdministrator(const TEST_ACCOUNT *account, WCHAR *profileFolder, BOOL *profileFound)
{
    static WCHAR path[PATH_CHARS];
    LONG error = 0;

    *profileFound = ReadProfileFolder(account, profileFolder, PATH_CHARS, &error) && IsDirectory(profileFolder);
    BeginVerdict(*profileFound, "profile-path", account);
    if (error != 0) { Put("ProfileImagePath not read, error "); PutUnsigned((DWORD)error); }
    else PutWide(profileFolder);
    EndLine();
    if (!*profileFound) return;

    CheckFileDacl("folder-dacl", account, profileFolder, kProfileFolderAces, COUNT_OF(kProfileFolderAces));
    path[0] = 0;
    WideAppend(path, PATH_CHARS, profileFolder);
    WideAppend(path, PATH_CHARS, kHiveFileName);
    CheckFileDacl("hive-file-dacl", account, path, kProfileFileAces, COUNT_OF(kProfileFileAces));

    CheckKeyDacl("hive-dacl", account, account->sidString, kHiveAces, COUNT_OF(kHiveAces));
    path[0] = 0;
    WideAppend(path, PATH_CHARS, account->sidString);
    WideAppend(path, PATH_CHARS, kPoliciesSubKey);
    CheckKeyDacl("policies-dacl", account, path, kPolicyKeyAces, COUNT_OF(kPolicyKeyAces));
    path[0] = 0;
    WideAppend(path, PATH_CHARS, account->sidString);
    WideAppend(path, PATH_CHARS, kWindowsPoliciesSubKey);
    CheckKeyDacl("windows-policies-dacl", account, path, kPolicyKeyAces, COUNT_OF(kPolicyKeyAces));
    path[0] = 0;
    WideAppend(path, PATH_CHARS, account->sidString);
    WideAppend(path, PATH_CHARS, kClassesHiveSuffix);
    CheckKeyDacl("classes-hive-dacl", account, path, kHiveAces, COUNT_OF(kHiveAces));

    CheckClassesLink(account);
    CheckClassesFile(account, profileFolder);
}

/*===========================================================================
  The service: this program started by the Service Control Manager as the
  account ("/service <account number> <log file>").
===========================================================================*/
static const TEST_ACCOUNT *g_serviceAccount;
static HANDLE g_serviceStatusHandle;

static DWORD WINAPI ServiceControlHandler(DWORD control, DWORD eventType, PVOID eventData, PVOID context)
{
    (void)eventType; (void)eventData; (void)context;
    /* The checks run inside ServiceMain and end the service themselves; a
       stop request meanwhile is accepted and changes nothing. */
    return (control == SERVICE_CONTROL_STOP_ || control == SERVICE_CONTROL_INTERROGATE_)
               ? NO_ERROR_ : ERROR_CALL_NOT_IMPLEMENTED_;
}

static void ServiceCheckTokenUser(HANDLE token)
{
    static BYTE tokenUser[256];
    DWORD returned = 0;
    BOOL read = token != NULL && GetTokenInformation(token, TOKEN_USER_CLASS, tokenUser, sizeof(tokenUser), &returned);
    const BYTE *userSid = read ? *(const BYTE *const *)tokenUser : NULL;       /* TOKEN_USER.User.Sid */
    BeginVerdict(read && SidsEqual(userSid, g_serviceAccount->sid), "token-user", NULL);
    if (!read) { Put("the token could not be read, error "); PutUnsigned(GetLastError()); }
    else { Put("S-1-5-"); PutUnsigned(userSid[1] >= 1 ? *(const DWORD *)(userSid + 8) : 0); }
    EndLine();
}

/* SHGetFolderPath(CSIDL_LOCAL_APPDATA): with `token` (what WPF's setup asks)
   or with none (the calling user). */
static BOOL ServiceCheckLocalAppData(const char *check, PFN_SHGetFolderPathW getFolderPath, HANDLE token,
                                     WCHAR *folder)
{
    LONG result = -1;
    BOOL exists;
    folder[0] = 0;
    if (getFolderPath != NULL) result = getFolderPath(NULL, CSIDL_LOCAL_APPDATA_, token, SHGFP_TYPE_CURRENT_, folder);
    exists = result == 0 && IsDirectory(folder);
    BeginVerdict(exists, check, NULL);
    if (getFolderPath == NULL) Put("shell32 has no SHGetFolderPathW");
    else { PutHex((DWORD)result); Put(" "); PutWide(folder); }
    EndLine();
    return exists;
}

/* The account can make and remove a file in its own profile. */
static void ServiceCheckProfileWrite(const WCHAR *localAppData)
{
    static WCHAR probePath[PATH_CHARS];
    HANDLE file;
    DWORD written = 0, failedStep = 0, error = 0;
    probePath[0] = 0;
    if (!WideAppend(probePath, PATH_CHARS, localAppData) || !WideAppend(probePath, PATH_CHARS, kProbeFileName)) {
        failedStep = 1;
    } else {
        file = CreateFileW(probePath, GENERIC_WRITE_, 0, NULL, CREATE_ALWAYS_, 0, NULL);
        if (file == INVALID_HANDLE_VALUE_) { failedStep = 1; error = GetLastError(); }
        else {
            if (!WriteFile(file, "test", 4, &written, NULL) || written != 4) { failedStep = 2; error = GetLastError(); }
            CloseHandle(file);
            if (!DeleteFileW(probePath) && failedStep == 0) { failedStep = 3; error = GetLastError(); }
        }
    }
    BeginVerdict(failedStep == 0, "profile-write", NULL);
    if (failedStep == 0) Put("a file made and removed in Local AppData");
    else { Put(failedStep == 1 ? "create" : failedStep == 2 ? "write" : "delete"); Put(" failed, error "); PutUnsigned(error); }
    EndLine();
}

/* The account can make and remove a key and a value in its own
   HKEY_CURRENT_USER. */
static void ServiceCheckUserKeyWrite(void)
{
    HANDLE key = NULL;
    DWORD one = 1, disposition = 0;
    LONG created, written = -1, deleted = -1;
    created = RegCreateKeyExW(HKEY_CURRENT_USER_, kProbeUserKey, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &key, &disposition);
    if (created == 0) {
        written = RegSetValueExW(key, kProbeValueName, 0, REG_DWORD_, (const BYTE *)&one, sizeof(one));
        RegCloseKey(key);
        deleted = RegDeleteKeyW(HKEY_CURRENT_USER_, kProbeUserKey);
    }
    BeginVerdict(created == 0 && written == 0 && deleted == 0, "hkcu-write", NULL);
    Put("create "); PutUnsigned((DWORD)created); Put(", value "); PutUnsigned((DWORD)written);
    Put(", delete "); PutUnsigned((DWORD)deleted);
    EndLine();
}

/* A class key made under HKEY_CURRENT_USER\Software\Classes is in the
   account's classes hive. */
static void ServiceCheckClassesWrite(void)
{
    WCHAR classesKeyPath[120];
    HANDLE key = NULL, seen = NULL;
    DWORD disposition = 0;
    LONG created, found = -1, deleted = -1;
    classesKeyPath[0] = 0;
    WideAppend(classesKeyPath, 120, g_serviceAccount->sidString);
    WideAppend(classesKeyPath, 120, kClassesHiveSuffix);
    WideAppend(classesKeyPath, 120, L"\\");
    WideAppend(classesKeyPath, 120, kProbeClassName);
    created = RegCreateKeyExW(HKEY_CURRENT_USER_, kProbeClassKey, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &key, &disposition);
    if (created == 0) {
        RegCloseKey(key);
        found = RegOpenKeyExW(HKEY_USERS_, classesKeyPath, 0, KEY_QUERY_VALUE_, &seen);
        if (found == 0) RegCloseKey(seen);
        deleted = RegDeleteKeyW(HKEY_CURRENT_USER_, kProbeClassKey);
    }
    BeginVerdict(created == 0 && found == 0 && deleted == 0, "classes-write", NULL);
    Put("create "); PutUnsigned((DWORD)created); Put(", in the classes hive "); PutUnsigned((DWORD)found);
    Put(", delete "); PutUnsigned((DWORD)deleted);
    EndLine();
}

static VOID WINAPI ServiceMain(DWORD argumentCount, LPWSTR *arguments)
{
    static WCHAR localAppDataWithToken[PATH_CHARS], localAppData[PATH_CHARS];
    TEST_SERVICE_STATUS status;
    HANDLE token = NULL;
    PFN_SHGetFolderPathW getFolderPath = NULL;
    HMODULE shell32;
    (void)argumentCount; (void)arguments;

    g_serviceStatusHandle = RegisterServiceCtrlHandlerExW(kServiceName, ServiceControlHandler, NULL);
    if (g_serviceStatusHandle == NULL) return;
    status.type = SERVICE_WIN32_OWN_PROCESS_;
    status.state = SERVICE_RUNNING_;
    status.accepted = SERVICE_ACCEPT_STOP_;
    status.win32Exit = NO_ERROR_;
    status.serviceExit = 0;
    status.checkPoint = 0;
    status.waitHint = 0;
    SetServiceStatus(g_serviceStatusHandle, &status);

    shell32 = LoadLibraryW(L"shell32.dll");
    if (shell32 != NULL) getFolderPath = (PFN_SHGetFolderPathW)GetProcAddress(shell32, "SHGetFolderPathW");
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY_ | TOKEN_IMPERSONATE_ | TOKEN_DUPLICATE_, &token))
        token = NULL;

    ServiceCheckTokenUser(token);
    ServiceCheckLocalAppData("local-appdata-token", getFolderPath, token, localAppDataWithToken);
    if (ServiceCheckLocalAppData("local-appdata", getFolderPath, NULL, localAppData))
        ServiceCheckProfileWrite(localAppData);
    else
        ServiceCheckProfileWrite(localAppDataWithToken);
    ServiceCheckUserKeyWrite();
    ServiceCheckClassesWrite();
    if (token != NULL) CloseHandle(token);

    status.state = SERVICE_STOPPED_;
    status.accepted = 0;
    status.win32Exit = g_failed == 0 ? NO_ERROR_ : ERROR_SERVICE_SPECIFIC_ERROR_;
    status.serviceExit = (DWORD)g_failed;
    if (g_serviceLog != INVALID_HANDLE_VALUE_) { CloseHandle(g_serviceLog); g_serviceLog = INVALID_HANDLE_VALUE_; }
    SetServiceStatus(g_serviceStatusHandle, &status);
}

/* Reads "<number> <log file>" after "/service" on the command line (the log
   file may be quoted). */
static BOOL ParseServiceArguments(const WCHAR *arguments, DWORD *accountNumber, WCHAR *logPath, DWORD capacity)
{
    DWORD length = 0;
    while (*arguments == ' ') arguments++;
    if (*arguments < '0' || *arguments > '1') return FALSE;
    *accountNumber = (DWORD)(*arguments - '0');
    arguments++;
    while (*arguments == ' ') arguments++;
    if (*arguments == '"') {
        arguments++;
        while (*arguments != 0 && *arguments != '"' && length + 1 < capacity) logPath[length++] = *arguments++;
    } else {
        while (*arguments != 0 && *arguments != ' ' && length + 1 < capacity) logPath[length++] = *arguments++;
    }
    logPath[length] = 0;
    return length != 0;
}

/* The position of "/service" on the command line, or NULL. */
static const WCHAR *FindServiceSwitch(const WCHAR *commandLine)
{
    DWORD switchLength = WideLength(kServiceSwitch);
    BOOL quoted = FALSE;
    for (; *commandLine != 0; commandLine++) {
        if (*commandLine == '"') quoted = !quoted;
        else if (!quoted && WideEqualCount(commandLine, kServiceSwitch, switchLength) &&
                 (commandLine[switchLength] == ' ' || commandLine[switchLength] == 0))
            return commandLine + switchLength;
    }
    return NULL;
}

static void RunAsService(const WCHAR *serviceArguments)
{
    static WCHAR logPath[PATH_CHARS];
    static WCHAR serviceName[32];
    TEST_SERVICE_TABLE_ENTRY dispatchTable[2];
    DWORD accountNumber = 0;

    g_runningAsService = TRUE;
    if (!ParseServiceArguments(serviceArguments, &accountNumber, logPath, PATH_CHARS)) ExitProcess(2);
    g_serviceAccount = &kAccounts[accountNumber];
    g_serviceLog = CreateFileW(logPath, FILE_APPEND_DATA_, FILE_SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);

    serviceName[0] = 0;
    WideAppend(serviceName, 32, kServiceName);
    dispatchTable[0].name = serviceName;
    dispatchTable[0].main = ServiceMain;
    dispatchTable[1].name = NULL;
    dispatchTable[1].main = NULL;
    StartServiceCtrlDispatcherW(dispatchTable);
    ExitProcess((UINT)g_failed);
}

/*===========================================================================
  The driver: the account's own checks, through a service of the account.
===========================================================================*/

/* Removes a file the service may still hold open for a moment. */
static void DeleteFileWhenFree(const WCHAR *path)
{
    int attempt;
    for (attempt = 0; attempt < CLEANUP_ATTEMPTS; attempt++) {
        if (DeleteFileW(path) || GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES_) return;
        Sleep(CLEANUP_RETRY_DELAY_MS);
    }
}

/* Removes a service left by an earlier run that did not finish. */
static void RemoveLeftoverService(SC_HANDLE_ manager)
{
    TEST_SERVICE_STATUS status;
    SC_HANDLE_ service = OpenServiceW(manager, kServiceName, SERVICE_ALL_ACCESS_);
    if (service == NULL) return;
    ControlService(service, SERVICE_CONTROL_STOP_, &status);
    DeleteService(service);
    CloseServiceHandle(service);
}

/* The log file the service writes its verdicts to: made here, with a DACL
   that lets the account write it whatever its profile folder allows. */
static BOOL CreateServiceLog(const TEST_ACCOUNT *account, const WCHAR *logPath)
{
    static BYTE aclBuffer[256];
    struct { DWORD length; PVOID securityDescriptor; BOOL inheritHandle; } attributes;
    BYTE securityDescriptor[64];                       /* SECURITY_DESCRIPTOR: 20 bytes */
    HANDLE log;
    DeleteFileW(logPath);
    if (!InitializeSecurityDescriptor(securityDescriptor, SECURITY_DESCRIPTOR_REVISION_) ||
        !InitializeAcl(aclBuffer, sizeof(aclBuffer), ACL_REVISION_) ||
        !AddAccessAllowedAce(aclBuffer, ACL_REVISION_, FILE_ALL_ACCESS_, (PVOID)account->sid) ||
        !AddAccessAllowedAce(aclBuffer, ACL_REVISION_, FILE_ALL_ACCESS_, (PVOID)kSidLocalSystem) ||
        !AddAccessAllowedAce(aclBuffer, ACL_REVISION_, FILE_ALL_ACCESS_, (PVOID)kSidAdministrators) ||
        !SetSecurityDescriptorDacl(securityDescriptor, TRUE, aclBuffer, FALSE))
        return FALSE;
    attributes.length = sizeof(attributes);
    attributes.securityDescriptor = securityDescriptor;
    attributes.inheritHandle = FALSE;
    log = CreateFileW(logPath, GENERIC_WRITE_, FILE_SHARE_READ_WRITE_, &attributes, CREATE_ALWAYS_, 0, NULL);
    if (log == INVALID_HANDLE_VALUE_) return FALSE;
    CloseHandle(log);
    return TRUE;
}

/* Reports the service's verdict lines ("PASS <check> <detail>") as
   "SVCPROFT: PASS svc-<check> [<account>] <detail>". Returns how many. */
static int ReportServiceLog(const TEST_ACCOUNT *account, const WCHAR *logPath)
{
    static char content[8192];
    DWORD read = 0, position = 0;
    int reported = 0;
    HANDLE log = CreateFileW(logPath, GENERIC_READ_, FILE_SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
    if (log == INVALID_HANDLE_VALUE_) return 0;
    if (!ReadFile(log, content, sizeof(content) - 1, &read, NULL)) read = 0;
    CloseHandle(log);
    content[read] = 0;
    while (position < read) {
        char check[48], detail[300];
        DWORD checkLength = 0, detailLength = 0;
        BOOL passed;
        if (content[position] == 'P' && content[position + 1] == 'A' && content[position + 2] == 'S' &&
            content[position + 3] == 'S' && content[position + 4] == ' ') {
            passed = TRUE;
        } else if (content[position] == 'F' && content[position + 1] == 'A' && content[position + 2] == 'I' &&
                   content[position + 3] == 'L' && content[position + 4] == ' ') {
            passed = FALSE;
        } else {
            while (position < read && content[position] != '\n') position++;
            position++;
            continue;
        }
        position += 5;
        while (position < read && content[position] != ' ' && content[position] != '\r' && checkLength < 47)
            check[checkLength++] = content[position++];
        check[checkLength] = 0;
        if (position < read && content[position] == ' ') position++;
        while (position < read && content[position] != '\r' && content[position] != '\n' && detailLength < 299)
            detail[detailLength++] = content[position++];
        detail[detailLength] = 0;
        while (position < read && content[position] != '\n') position++;
        position++;
        {
            char reportedCheck[56];
            DWORD i = 0, k;
            reportedCheck[i++] = 's'; reportedCheck[i++] = 'v'; reportedCheck[i++] = 'c'; reportedCheck[i++] = '-';
            for (k = 0; check[k] != 0; k++) reportedCheck[i++] = check[k];
            reportedCheck[i] = 0;
            BeginVerdict(passed, reportedCheck, account);
            Put(detail);
            EndLine();
        }
        reported++;
    }
    return reported;
}

/* Starts the service, retrying while Windows 2000 with ExWrapper has not yet
   converted its account to the local form (the start then fails with
   ERROR_SERVICE_DEPENDENCY_FAIL: Windows 2000's controller adds Net Logon to
   a service of a domain-style account). */
/* Start the service, retrying while the service controller reports a
   dependency failure; *attemptsUsed tells how many StartService calls it
   took (svc-start-first wants one). */
static BOOL StartTestService(SC_HANDLE_ service, DWORD *lastError, int *attemptsUsed)
{
    int attempt;
    for (attempt = 0; attempt < START_ATTEMPTS; attempt++) {
        *attemptsUsed = attempt + 1;
        if (StartServiceW(service, 0, NULL)) { *lastError = 0; return TRUE; }
        *lastError = GetLastError();
        if (*lastError != ERROR_SERVICE_DEPENDENCY_FAIL_) return FALSE;
        Sleep(START_RETRY_DELAY_MS);
    }
    return FALSE;
}

/* A copy of a file from a CD-ROM is read-only: it could neither be deleted nor,
   when a run has left it behind, be copied again. */
static BOOL CopyProgram(const WCHAR *from, const WCHAR *to)
{
    SetFileAttributesW(to, FILE_ATTRIBUTE_NORMAL_);
    return CopyFileW(from, to, FALSE) && SetFileAttributesW(to, FILE_ATTRIBUTE_NORMAL_);
}

static void CheckProfileAsAccount(const TEST_ACCOUNT *account, DWORD accountNumber, const WCHAR *profileFolder)
{
    static WCHAR modulePath[PATH_CHARS], programCopy[PATH_CHARS], logPath[PATH_CHARS], binaryPath[3 * PATH_CHARS];
    TEST_SERVICE_STATUS status;
    SC_HANDLE_ manager = NULL, service = NULL;
    DWORD error = 0, started = GetTickCount(), length;
    WCHAR number[2];
    BOOL running;
    int attempt, startAttempts = 0;

    /* The service runs a copy of this program in the account's profile folder
       (which the account can read wherever this program was started from),
       and writes to a log file there. */
    length = GetModuleFileNameW(NULL, modulePath, PATH_CHARS);
    programCopy[0] = 0;
    logPath[0] = 0;
    if (length == 0 || length >= PATH_CHARS ||
        !WideAppend(programCopy, PATH_CHARS, profileFolder) || !WideAppend(programCopy, PATH_CHARS, kServiceProgramName) ||
        !WideAppend(logPath, PATH_CHARS, profileFolder) || !WideAppend(logPath, PATH_CHARS, kServiceLogName) ||
        !CopyProgram(modulePath, programCopy) || !CreateServiceLog(account, logPath)) {
        error = GetLastError();
        BeginVerdict(FALSE, "svc-setup", account);
        Put("the program copy or the log could not be made, error "); PutUnsigned(error);
        EndLine();
        DeleteFileW(programCopy);
        return;
    }
    number[0] = (WCHAR)('0' + accountNumber);
    number[1] = 0;
    binaryPath[0] = 0;
    WideAppend(binaryPath, 3 * PATH_CHARS, L"\"");
    WideAppend(binaryPath, 3 * PATH_CHARS, programCopy);
    WideAppend(binaryPath, 3 * PATH_CHARS, L"\" ");
    WideAppend(binaryPath, 3 * PATH_CHARS, kServiceSwitch);
    WideAppend(binaryPath, 3 * PATH_CHARS, L" ");
    WideAppend(binaryPath, 3 * PATH_CHARS, number);
    WideAppend(binaryPath, 3 * PATH_CHARS, L" \"");
    WideAppend(binaryPath, 3 * PATH_CHARS, logPath);
    WideAppend(binaryPath, 3 * PATH_CHARS, L"\"");

    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    if (manager != NULL) {
        RemoveLeftoverService(manager);
        for (attempt = 0; attempt < START_ATTEMPTS; attempt++) {
            service = CreateServiceW(manager, kServiceName, kServiceDisplayName, SERVICE_ALL_ACCESS_,
                                     SERVICE_WIN32_OWN_PROCESS_, SERVICE_DEMAND_START_, SERVICE_ERROR_NORMAL_,
                                     binaryPath, NULL, NULL, NULL, account->serviceAccount, NULL);
            if (service != NULL || GetLastError() != ERROR_SERVICE_MARKED_FOR_DELETE_) break;
            Sleep(START_RETRY_DELAY_MS);
        }
    }
    if (service == NULL) {
        error = GetLastError();
        BeginVerdict(FALSE, "svc-create", account);
        Put("CreateService as "); PutWide(account->serviceAccount); Put(" failed, error "); PutUnsigned(error);
        EndLine();
    } else if (!StartTestService(service, &error, &startAttempts)) {
        BeginVerdict(FALSE, "svc-start", account);
        Put("StartService failed, error "); PutUnsigned(error);
        Put(" ("); PutUnsigned((DWORD)startAttempts); Put(" attempts)");
        EndLine();
    } else {
        BOOL queried;
        BeginVerdict(startAttempts == 1, "svc-start-first", account);
        if (startAttempts == 1) Put("the first StartService, right after CreateService, started it");
        else { Put("started only at attempt "); PutUnsigned((DWORD)startAttempts);
               Put(" (the earlier ones: ERROR_SERVICE_DEPENDENCY_FAIL)"); }
        EndLine();
        do {
            Sleep(250);
            queried = QueryServiceStatus(service, &status);
            if (!queried) error = GetLastError();
            running = queried && status.state != SERVICE_STOPPED_;
        } while (running && GetTickCount() - started < SERVICE_RUN_TIMEOUT_MS);
        if (ReportServiceLog(account, logPath) == 0) {
            BeginVerdict(FALSE, "svc-log", account);
            Put("the service wrote no verdict");
            EndLine();
        }
        BeginVerdict(queried && !running && status.win32Exit == NO_ERROR_, "svc-exit", account);
        if (!queried) { Put("QueryServiceStatus failed, error "); PutUnsigned(error); }
        else if (running) Put("the service did not stop");
        else { Put("win32 "); PutUnsigned(status.win32Exit); Put(", service "); PutUnsigned(status.serviceExit); }
        EndLine();
    }

    if (service != NULL) {
        ControlService(service, SERVICE_CONTROL_STOP_, &status);
        DeleteService(service);
        CloseServiceHandle(service);
    }
    if (manager != NULL) CloseServiceHandle(manager);
    DeleteFileWhenFree(logPath);
    DeleteFileWhenFree(programCopy);
}

void start(void)
{
    static WCHAR profileFolders[2][PATH_CHARS];
    BOOL profileFound[2];
    const WCHAR *serviceArguments = FindServiceSwitch(GetCommandLineW());
    DWORD i;

    if (serviceArguments != NULL) RunAsService(serviceArguments);   /* does not return */

    Put("SVCPROFT: the service accounts' profiles (Windows XP userenv's)");
    EndLine();
    for (i = 0; i < 2; i++) CheckProfileAsAdministrator(&kAccounts[i], profileFolders[i], &profileFound[i]);
    for (i = 0; i < 2; i++) if (profileFound[i]) CheckProfileAsAccount(&kAccounts[i], i, profileFolders[i]);

    Put("SVCPROFT: RESULT pass="); PutUnsigned((DWORD)g_passed); Put(" fail="); PutUnsigned((DWORD)g_failed);
    EndLine();
    ExitProcess((UINT)g_failed);
}
