/*===========================================================================
  safertokentest.c -- SAFERTOK.EXE: on-target test of Windows XP's Safer
                      token computation (advapi32's SaferComputeTokenFromLevel
                      and its engine name ComputeAccessTokenFromCodeAuthzLevel)
                      and of Windows XP's NtCompareTokens.

  WHY
  ---
  Windows Installer 4.5 starts every EXE custom action with a token it asks
  Safer for: SaferCreateLevel(SAFER_SCOPEID_MACHINE, SAFER_LEVELID_FULLYTRUSTED),
  SaferComputeTokenFromLevel(level, token, &new, SAFER_TOKEN_MAKE_INERT), then
  CreateProcessAsUser with the new token. Without the function every EXE
  custom action failed (error 1721) -- the .NET Framework 3.0 Workflow
  Foundation's performance counters among them. On Windows 2000 the function
  is ExAdvapi's port of Windows XP's code (modules/exadvapi/
  exadvapi_safertoken.c) and NtCompareTokens ExNtdll's
  (modules/exntdll/exntdll_comparetokens.c); on Windows XP SP3 both are the
  system's own, which give the expected answers.

  WHAT
  ----
  With the process's own token (the test is run by an administrator):
    functions       both names of the function, the same code; NtCompareTokens
                    and ZwCompareTokens, the same code;
    argument checks no level handle and a closed one: ERROR_INVALID_HANDLE;
                    the DISALLOWED level: ERROR_ACCESS_DISABLED_BY_POLICY;
                    SAFER_TOKEN_COMPARE_ONLY with no token: ERROR_GEN_FAILURE;
    FULLYTRUSTED    a primary token with the same user, groups, privileges
                    and owner, no restricting SIDs, and one ACE more in its
                    default DACL (GENERIC_ALL for the user, inheritable);
                    SAFER_TOKEN_NULL_IF_EQUAL: no token; SAFER_TOKEN_MAKE_INERT:
                    a token, Safer flag 0x20000 reported with
                    SAFER_TOKEN_WANT_FLAGS, and TokenSandBoxInert 1 through
                    GetTokenInformation; NtCompareTokens: equal to the token
                    it came from; the token starts a program
                    (CreateProcessAsUser, the road Windows Installer takes);
    NORMALUSER      Administrators, Power Users and the domain administrative
                    groups deny-only, only SeChangeNotifyPrivilege left, the
                    user as owner, one ACE more; not equal to the token it
                    came from (so SAFER_TOKEN_NULL_IF_EQUAL still gives one);
                    SAFER_TOKEN_COMPARE_ONLY: -1 for the administrator's
                    token, 1 for the NORMALUSER token; the token starts a
                    program too;
    CONSTRAINED     restricting SIDs: every group but the administrative ones,
                    plus RESTRICTED (S-1-5-12); Safer flags 0x04000000; two
                    ACEs more (the user, RESTRICTED);
    UNTRUSTED       every group but Everyone, INTERACTIVE, Authenticated Users
                    and Users deny-only; restricting SIDs RESTRICTED,
                    Everyone, INTERACTIVE, Authenticated Users, Users; Safer
                    flags 0x03000000; two ACEs more;
    NtCompareTokens the same handle, a duplicate: equal; a closed handle:
                    STATUS_INVALID_HANDLE; a process handle:
                    STATUS_OBJECT_TYPE_MISMATCH; no Equal pointer:
                    STATUS_ACCESS_VIOLATION.
  Every expected group list is worked out from the running token's own
  groups, by their fixed SIDs, so the test holds for any account and on every
  language edition.

  One "SAFERTOK: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "SAFERTOK: RESULT pass=<n> fail=<m>" at the end; the exit code is
  the number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, DWORD *);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID  WINAPI HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE, DWORD, LPVOID);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_WRITE_              0x40000000UL
#define OPEN_EXISTING_              3UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)

/* Win32 errors and NT statuses the checks expect. */
#define ERROR_INVALID_HANDLE_            6UL
#define ERROR_GEN_FAILURE_               31UL
#define ERROR_ACCESS_DISABLED_BY_POLICY_ 1260UL
#define STATUS_SUCCESS_                  0x00000000UL
#define STATUS_ACCESS_VIOLATION_         0xC0000005UL
#define STATUS_INVALID_HANDLE_           0xC0000008UL
#define STATUS_OBJECT_TYPE_MISMATCH_     0xC0000024UL

/* winsafer.h */
#define SAFER_SCOPEID_MACHINE_      1UL
#define SAFER_LEVEL_OPEN_           1UL
#define SAFER_LEVELID_DISALLOWED_   0x00000UL
#define SAFER_LEVELID_UNTRUSTED_    0x01000UL
#define SAFER_LEVELID_CONSTRAINED_  0x10000UL
#define SAFER_LEVELID_NORMALUSER_   0x20000UL
#define SAFER_LEVELID_FULLYTRUSTED_ 0x40000UL
#define SAFER_TOKEN_NULL_IF_EQUAL_  0x1UL
#define SAFER_TOKEN_COMPARE_ONLY_   0x2UL
#define SAFER_TOKEN_MAKE_INERT_     0x4UL
#define SAFER_TOKEN_WANT_FLAGS_     0x8UL
#define SAFER_FLAG_SANDBOX_INERT    0x20000UL
#define SAFER_FLAGS_CONSTRAINED     0x04000000UL
#define SAFER_FLAGS_UNTRUSTED       0x03000000UL

/* Tokens */
#define TOKEN_ASSIGN_PRIMARY_       0x0001UL
#define TOKEN_DUPLICATE_            0x0002UL
#define TOKEN_QUERY_                0x0008UL
#define READ_CONTROL_               0x00020000UL
#define TOKEN_USER_CLASS            1
#define TOKEN_GROUPS_CLASS          2
#define TOKEN_PRIVILEGES_CLASS      3
#define TOKEN_OWNER_CLASS           4
#define TOKEN_DEFAULT_DACL_CLASS    6
#define TOKEN_TYPE_CLASS            8
#define TOKEN_RESTRICTED_SIDS_CLASS 11
#define TOKEN_SANDBOX_INERT_CLASS   15
#define TOKEN_PRIMARY_              1UL
#define SECURITY_IMPERSONATION_     2UL
#define SE_GROUP_ENABLED_           0x00000004UL
#define SE_GROUP_USE_FOR_DENY_ONLY_ 0x00000010UL
#define SE_CHANGE_NOTIFY_PRIVILEGE_ 23UL
#define ACCESS_ALLOWED_ACE_TYPE_    0
#define INHERITABLE_ACE_FLAGS_      0x03
#define GENERIC_ALL_                0x10000000UL
#define CREATE_NO_WINDOW_           0x08000000UL
#define PROCESS_WAIT_MS             60000UL

typedef struct { PVOID Sid; DWORD Attributes; } TEST_SID_AND_ATTRIBUTES;
typedef struct { DWORD GroupCount; TEST_SID_AND_ATTRIBUTES Groups[1]; } TEST_TOKEN_GROUPS;
typedef struct { DWORD LowPart; LONG HighPart; DWORD Attributes; } TEST_LUID_AND_ATTRIBUTES;
typedef struct { DWORD PrivilegeCount; TEST_LUID_AND_ATTRIBUTES Privileges[1]; } TEST_TOKEN_PRIVILEGES;
typedef struct { BYTE AclRevision, Sbz1; WORD AclSize, AceCount, Sbz2; } TEST_ACL;
typedef struct { BYTE AceType, AceFlags; WORD AceSize; DWORD Mask; DWORD SidStart; } TEST_ACCESS_ALLOWED_ACE;

typedef struct {
    DWORD  cb;
    LPWSTR lpReserved, lpDesktop, lpTitle;
    DWORD  dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD   wShowWindow, cbReserved2;
    BYTE  *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} TEST_STARTUPINFOW;
typedef struct { HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId; } TEST_PROCESS_INFORMATION;

/*---------------------------------------------------------------------------
  The functions under test and the ones the checks use, resolved at run time
  so that the program reports, rather than fails to load, on a system without
  one of them.
---------------------------------------------------------------------------*/
typedef BOOL (WINAPI *PFN_SaferCreateLevel)(DWORD scopeId, DWORD levelId, DWORD openFlags, HANDLE *level, PVOID reserved);
typedef BOOL (WINAPI *PFN_SaferCloseLevel)(HANDLE level);
typedef BOOL (WINAPI *PFN_SaferComputeTokenFromLevel)(HANDLE level, HANDLE inToken, HANDLE *outToken, DWORD flags,
                                                      PVOID reserved);
typedef BOOL (WINAPI *PFN_OpenProcessToken)(HANDLE process, DWORD access, HANDLE *token);
typedef BOOL (WINAPI *PFN_GetTokenInformation)(HANDLE token, DWORD informationClass, PVOID information, DWORD length,
                                               DWORD *returned);
typedef BOOL (WINAPI *PFN_DuplicateTokenEx)(HANDLE token, DWORD access, PVOID attributes, DWORD impersonationLevel,
                                            DWORD tokenType, HANDLE *newToken);
typedef BOOL (WINAPI *PFN_CreateProcessAsUserW)(HANDLE token, LPCWSTR application, LPWSTR commandLine,
                                                PVOID processAttributes, PVOID threadAttributes, BOOL inheritHandles,
                                                DWORD creationFlags, PVOID environment, LPCWSTR directory,
                                                TEST_STARTUPINFOW *startup, TEST_PROCESS_INFORMATION *process);
typedef NTSTATUS (WINAPI *PFN_NtCompareTokens)(HANDLE first, HANDLE second, BOOLEAN *equal);
typedef NTSTATUS (WINAPI *PFN_NtQueryInformationToken)(HANDLE token, ULONG informationClass, PVOID information,
                                                       ULONG length, PULONG returned);

static struct {
    PFN_SaferCreateLevel           SaferCreateLevel;
    PFN_SaferCloseLevel            SaferCloseLevel;
    PFN_SaferComputeTokenFromLevel SaferComputeTokenFromLevel;
    PFN_SaferComputeTokenFromLevel ComputeAccessTokenFromCodeAuthzLevel;
    PFN_OpenProcessToken           OpenProcessToken;
    PFN_GetTokenInformation        GetTokenInformation;
    PFN_DuplicateTokenEx           DuplicateTokenEx;
    PFN_CreateProcessAsUserW       CreateProcessAsUserW;
    PFN_NtCompareTokens            NtCompareTokens;
    PFN_NtCompareTokens            ZwCompareTokens;
    PFN_NtQueryInformationToken    NtQueryInformationToken;
} g_api;

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other on-target tests).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = L"COM1";
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE_) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE_) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    HANDLE console = GetStdHandle(STD_OUTPUT_HANDLE_);
    while (text[length] != 0) length++;
    if (console != NULL && console != INVALID_HANDLE_VALUE_) WriteFile(console, text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitUnsigned(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Emit(text);
}

/* One check: "SAFERTOK: PASS <check> <label><value>". Values below 0x10000
   print in decimal, others (statuses, flags) in hex. */
static void Report(const char *check, BOOL passed, const char *label, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Emit("SAFERTOK: ");
    Emit(passed ? "PASS " : "FAIL ");
    Emit(check);
    Emit(" ");
    Emit(label);
    if (value < 0x10000UL) EmitUnsigned(value); else EmitHex(value);
    Emit("\n");
}

static void Info(const char *check, const char *label, DWORD value)
{
    Emit("SAFERTOK: INFO ");
    Emit(check);
    Emit(" ");
    Emit(label);
    if (value < 0x10000UL) EmitUnsigned(value); else EmitHex(value);
    Emit("\n");
}

/*---------------------------------------------------------------------------
  SIDs and tokens.
---------------------------------------------------------------------------*/
static DWORD SidLength(const BYTE *sid) { return 8 + 4 * (DWORD)sid[1]; }

static BOOL SidsEqual(const void *first, const void *second)
{
    const BYTE *left = (const BYTE *)first, *right = (const BYTE *)second;
    DWORD length, i;
    if (left == NULL || right == NULL) return left == right;
    length = SidLength(left);
    if (length != SidLength(right)) return FALSE;
    for (i = 0; i < length; i++) if (left[i] != right[i]) return FALSE;
    return TRUE;
}

static DWORD SubAuthority(const BYTE *sid, DWORD index)
{
    const BYTE *value = sid + 8 + 4 * index;
    return (DWORD)value[0] | ((DWORD)value[1] << 8) | ((DWORD)value[2] << 16) | ((DWORD)value[3] << 24);
}

/* S-1-<authority>-<sub>... with one or two sub-authorities. */
static BOOL SidIs(const BYTE *sid, BYTE authority, DWORD count, DWORD first, DWORD second)
{
    DWORD i;
    if (sid[0] != 1 || sid[1] != count) return FALSE;
    for (i = 2; i < 7; i++) if (sid[i] != 0) return FALSE;
    if (sid[7] != authority) return FALSE;
    if (SubAuthority(sid, 0) != first) return FALSE;
    return count < 2 || SubAuthority(sid, 1) == second;
}

/* Fixed SIDs as byte arrays, for comparisons and as the expected list. */
static const BYTE kSidRestricted[]  = { 1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0 };
static const BYTE kSidEveryone[]    = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
static const BYTE kSidInteractive[] = { 1, 1, 0, 0, 0, 0, 0, 5, 4, 0, 0, 0 };
static const BYTE kSidAuthUsers[]   = { 1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0 };
static const BYTE kSidUsers[]       = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 0x02, 0, 0 };

/* NORMALUSER's administrative groups: Administrators, Power Users, and in
   any domain Domain Admins, Cert Publishers, Schema Admins, Enterprise
   Admins, Group Policy Creator Owners (S-1-5-21-...-512/517/518/519/520). */
static BOOL IsAdministrativeGroup(const BYTE *sid)
{
    DWORD last;
    if (SidIs(sid, 5, 2, 32, 544) || SidIs(sid, 5, 2, 32, 547)) return TRUE;
    if (sid[0] != 1 || sid[7] != 5 || sid[1] < 2 || SubAuthority(sid, 0) != 21) return FALSE;
    last = SubAuthority(sid, (DWORD)sid[1] - 1);
    return last == 512 || last == 517 || last == 518 || last == 519 || last == 520;
}

/* UNTRUSTED's groups that stay usable. */
static BOOL IsUntrustedKeptGroup(const BYTE *sid)
{
    return SidsEqual(sid, kSidEveryone) || SidsEqual(sid, kSidInteractive) || SidsEqual(sid, kSidAuthUsers) ||
           SidsEqual(sid, kSidUsers) || SidIs(sid, 5, 1, 10, 0);
}

/* One class of a token, in a heap block the caller frees (NULL on failure). */
static PVOID QueryToken(HANDLE token, DWORD informationClass)
{
    DWORD needed = 0;
    PVOID buffer;
    g_api.GetTokenInformation(token, informationClass, NULL, 0, &needed);
    if (needed == 0) return NULL;
    buffer = HeapAlloc(GetProcessHeap(), 0, needed);
    if (buffer == NULL) return NULL;
    if (!g_api.GetTokenInformation(token, informationClass, buffer, needed, &needed)) {
        HeapFree(GetProcessHeap(), 0, buffer);
        return NULL;
    }
    return buffer;
}

static void FreeBlock(PVOID block) { if (block != NULL) HeapFree(GetProcessHeap(), 0, block); }

/* The original token's facts the checks compare against. */
static struct {
    HANDLE                 token;
    PVOID                 *user;          /* TOKEN_USER: its SID first */
    TEST_TOKEN_GROUPS     *groups;
    TEST_TOKEN_PRIVILEGES *privileges;
    PVOID                 *owner;         /* TOKEN_OWNER */
    TEST_ACL             **defaultDacl;   /* TOKEN_DEFAULT_DACL */
    BOOL                   administrator; /* Administrators enabled */
} g_original;

/*---------------------------------------------------------------------------
  The checks of one computed token.
---------------------------------------------------------------------------*/
/* The token is primary and belongs to the original token's user. */
static void CheckTypeAndUser(const char *check, HANDLE token)
{
    DWORD type = 0, returned = 0;
    PVOID *user = (PVOID *)QueryToken(token, TOKEN_USER_CLASS);
    g_api.GetTokenInformation(token, TOKEN_TYPE_CLASS, &type, sizeof(type), &returned);
    Report(check, type == TOKEN_PRIMARY_, "type=", type);
    Report(check, user != NULL && SidsEqual(user[0], g_original.user[0]), "same-user=",
           user != NULL && SidsEqual(user[0], g_original.user[0]));
    FreeBlock(user);
}

/* The groups: the same SIDs in the same order; deny-only (and not enabled)
   exactly those `makesDenyOnly` names, the others' enabled / deny-only state
   unchanged. */
static void CheckGroups(const char *check, HANDLE token, BOOL (*makesDenyOnly)(const BYTE *))
{
    TEST_TOKEN_GROUPS *groups = (TEST_TOKEN_GROUPS *)QueryToken(token, TOKEN_GROUPS_CLASS);
    DWORD i, wrong = 0, denyOnly = 0;
    if (groups == NULL || groups->GroupCount != g_original.groups->GroupCount) {
        Report(check, FALSE, "group-count=", groups != NULL ? groups->GroupCount : 0);
        FreeBlock(groups);
        return;
    }
    for (i = 0; i < groups->GroupCount; i++) {
        const TEST_SID_AND_ATTRIBUTES *now = &groups->Groups[i], *before = &g_original.groups->Groups[i];
        BOOL expectDenyOnly = makesDenyOnly != NULL && makesDenyOnly((const BYTE *)before->Sid);
        if (!SidsEqual(now->Sid, before->Sid)) { wrong++; continue; }
        if (now->Attributes & SE_GROUP_USE_FOR_DENY_ONLY_) denyOnly++;
        if (expectDenyOnly) {
            if ((now->Attributes & SE_GROUP_USE_FOR_DENY_ONLY_) == 0 || (now->Attributes & SE_GROUP_ENABLED_) != 0)
                wrong++;
        } else if (((now->Attributes ^ before->Attributes) & (SE_GROUP_ENABLED_ | SE_GROUP_USE_FOR_DENY_ONLY_)) != 0) {
            wrong++;
        }
    }
    Report(check, wrong == 0, "groups-wrong=", wrong);
    Info(check, "deny-only-groups=", denyOnly);
    FreeBlock(groups);
}

/* The privileges: all of the original's, or SeChangeNotifyPrivilege only. */
static void CheckPrivileges(const char *check, HANDLE token, BOOL changeNotifyOnly)
{
    TEST_TOKEN_PRIVILEGES *privileges = (TEST_TOKEN_PRIVILEGES *)QueryToken(token, TOKEN_PRIVILEGES_CLASS);
    if (privileges == NULL) { Report(check, FALSE, "privileges=", 0); return; }
    if (changeNotifyOnly)
        Report(check, privileges->PrivilegeCount == 1 &&
                      privileges->Privileges[0].LowPart == SE_CHANGE_NOTIFY_PRIVILEGE_ &&
                      privileges->Privileges[0].HighPart == 0,
               "privileges-change-notify-only=", privileges->PrivilegeCount);
    else
        Report(check, privileges->PrivilegeCount == g_original.privileges->PrivilegeCount, "privileges=",
               privileges->PrivilegeCount);
    FreeBlock(privileges);
}

/* The restricting SIDs: none, or exactly `expected` (in any order). */
static void CheckRestrictingSids(const char *check, HANDLE token, const BYTE **expected, DWORD expectedCount)
{
    TEST_TOKEN_GROUPS *restricting = (TEST_TOKEN_GROUPS *)QueryToken(token, TOKEN_RESTRICTED_SIDS_CLASS);
    DWORD i, j, missing = 0;
    if (restricting == NULL) { Report(check, FALSE, "restricting-sids=", 0xFFFFFFFFUL); return; }
    for (i = 0; i < expectedCount; i++) {
        for (j = 0; j < restricting->GroupCount; j++)
            if (SidsEqual(restricting->Groups[j].Sid, expected[i])) break;
        if (j == restricting->GroupCount) missing++;
    }
    Report(check, restricting->GroupCount == expectedCount && missing == 0, "restricting-sids=",
           restricting->GroupCount);
    FreeBlock(restricting);
}

/* The owner: the given SID. */
static void CheckOwner(const char *check, HANDLE token, PVOID expectedOwner)
{
    PVOID *owner = (PVOID *)QueryToken(token, TOKEN_OWNER_CLASS);
    Report(check, owner != NULL && SidsEqual(owner[0], expectedOwner), "owner-expected=",
           owner != NULL && SidsEqual(owner[0], expectedOwner));
    FreeBlock(owner);
}

/* The default DACL: the original's ACEs, then GENERIC_ALL for the user and,
   with `restrictedAce`, for RESTRICTED -- allowed, inheritable. */
static BOOL AceIs(const TEST_ACCESS_ALLOWED_ACE *ace, const void *sid)
{
    return ace->AceType == ACCESS_ALLOWED_ACE_TYPE_ && ace->AceFlags == INHERITABLE_ACE_FLAGS_ &&
           ace->Mask == GENERIC_ALL_ && SidsEqual(&ace->SidStart, sid);
}

static void CheckDefaultDacl(const char *check, HANDLE token, BOOL restrictedAce)
{
    TEST_ACL **dacl = (TEST_ACL **)QueryToken(token, TOKEN_DEFAULT_DACL_CLASS);
    const TEST_ACL *before = *g_original.defaultDacl;
    DWORD added = restrictedAce ? 2 : 1, i;
    const BYTE *ace;
    BOOL acesRight;
    if (dacl == NULL || *dacl == NULL || before == NULL) {
        Report(check, FALSE, "default-dacl=", 0);
        FreeBlock(dacl);
        return;
    }
    Report(check, (*dacl)->AceCount == before->AceCount + added, "default-dacl-aces=", (*dacl)->AceCount);
    /* the ACEs Safer added are the last ones */
    ace = (const BYTE *)(*dacl + 1);
    for (i = 0; i < before->AceCount && i < (*dacl)->AceCount; i++) ace += ((const TEST_ACCESS_ALLOWED_ACE *)ace)->AceSize;
    acesRight = (*dacl)->AceCount == before->AceCount + added &&
                AceIs((const TEST_ACCESS_ALLOWED_ACE *)ace, g_original.user[0]);
    if (acesRight && restrictedAce) {
        ace += ((const TEST_ACCESS_ALLOWED_ACE *)ace)->AceSize;
        acesRight = AceIs((const TEST_ACCESS_ALLOWED_ACE *)ace, kSidRestricted);
    }
    Report(check, acesRight, "default-dacl-safer-aces=", acesRight);
    FreeBlock(dacl);
}

/* The level's token through SaferComputeTokenFromLevel; the Safer flags with
   SAFER_TOKEN_WANT_FLAGS in *saferFlags. */
static BOOL ComputeToken(DWORD levelId, HANDLE inToken, DWORD flags, HANDLE *outToken, DWORD *saferFlags,
                         DWORD *lastError)
{
    HANDLE level = NULL;
    BOOL ok;
    *outToken = INVALID_HANDLE_VALUE_;
    *lastError = 0;
    if (!g_api.SaferCreateLevel(SAFER_SCOPEID_MACHINE_, levelId, SAFER_LEVEL_OPEN_, &level, NULL)) {
        *lastError = GetLastError();
        return FALSE;
    }
    SetLastError(0);
    ok = g_api.SaferComputeTokenFromLevel(level, inToken, outToken, flags, saferFlags);
    *lastError = GetLastError();
    g_api.SaferCloseLevel(level);
    return ok;
}

/* SAFER_TOKEN_COMPARE_ONLY: 1 or -1 in *result. */
static BOOL CompareWithLevel(DWORD levelId, HANDLE token, LONG *result, DWORD *lastError)
{
    HANDLE level = NULL, unused = NULL;
    BOOL ok;
    *result = 0;
    if (!g_api.SaferCreateLevel(SAFER_SCOPEID_MACHINE_, levelId, SAFER_LEVEL_OPEN_, &level, NULL)) {
        *lastError = GetLastError();
        return FALSE;
    }
    SetLastError(0);
    ok = g_api.SaferComputeTokenFromLevel(level, token, &unused, SAFER_TOKEN_COMPARE_ONLY_, result);
    *lastError = GetLastError();
    g_api.SaferCloseLevel(level);
    return ok;
}

/* A program started with the token: the system's command interpreter
   (GetSystemDirectory, no fixed path) exiting with `exitCode`. */
static void CheckStartsProgram(const char *check, HANDLE token, DWORD exitCode)
{
    static const WCHAR tail[] = L"\\cmd.exe /c exit ";
    WCHAR commandLine[MAX_PATH + 40];
    TEST_STARTUPINFOW startup;
    TEST_PROCESS_INFORMATION process;
    DWORD length, i, result = 0xFFFFFFFFUL;
    BYTE *raw = (BYTE *)&startup;

    length = GetSystemDirectoryW(commandLine, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) { Report(check, FALSE, "system-directory=", 0); return; }
    for (i = 0; tail[i] != 0; i++) commandLine[length++] = tail[i];
    commandLine[length++] = (WCHAR)('0' + exitCode % 10);
    commandLine[length] = 0;
    for (i = 0; i < sizeof(startup); i++) raw[i] = 0;
    startup.cb = sizeof(startup);
    SetLastError(0);
    if (!g_api.CreateProcessAsUserW(token, NULL, commandLine, NULL, NULL, FALSE, CREATE_NO_WINDOW_, NULL, NULL,
                                    &startup, &process)) {
        Report(check, FALSE, "create-process-error=", GetLastError());
        return;
    }
    WaitForSingleObject(process.hProcess, PROCESS_WAIT_MS);
    GetExitCodeProcess(process.hProcess, &result);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    Report(check, result == exitCode, "program-exit-code=", result);
}

/*---------------------------------------------------------------------------
  The test.
---------------------------------------------------------------------------*/
static BOOL ResolveFunctions(void)
{
    HMODULE advapi = LoadLibraryW(L"advapi32.dll"), ntdll = GetModuleHandleW(L"ntdll.dll");
    if (advapi == NULL || ntdll == NULL) return FALSE;
    g_api.SaferCreateLevel = (PFN_SaferCreateLevel)GetProcAddress(advapi, "SaferCreateLevel");
    g_api.SaferCloseLevel = (PFN_SaferCloseLevel)GetProcAddress(advapi, "SaferCloseLevel");
    g_api.SaferComputeTokenFromLevel =
        (PFN_SaferComputeTokenFromLevel)GetProcAddress(advapi, "SaferComputeTokenFromLevel");
    g_api.ComputeAccessTokenFromCodeAuthzLevel =
        (PFN_SaferComputeTokenFromLevel)GetProcAddress(advapi, "ComputeAccessTokenFromCodeAuthzLevel");
    g_api.OpenProcessToken = (PFN_OpenProcessToken)GetProcAddress(advapi, "OpenProcessToken");
    g_api.GetTokenInformation = (PFN_GetTokenInformation)GetProcAddress(advapi, "GetTokenInformation");
    g_api.DuplicateTokenEx = (PFN_DuplicateTokenEx)GetProcAddress(advapi, "DuplicateTokenEx");
    g_api.CreateProcessAsUserW = (PFN_CreateProcessAsUserW)GetProcAddress(advapi, "CreateProcessAsUserW");
    g_api.NtCompareTokens = (PFN_NtCompareTokens)GetProcAddress(ntdll, "NtCompareTokens");
    g_api.ZwCompareTokens = (PFN_NtCompareTokens)GetProcAddress(ntdll, "ZwCompareTokens");
    g_api.NtQueryInformationToken = (PFN_NtQueryInformationToken)GetProcAddress(ntdll, "NtQueryInformationToken");
    return g_api.SaferCreateLevel && g_api.SaferCloseLevel && g_api.SaferComputeTokenFromLevel &&
           g_api.ComputeAccessTokenFromCodeAuthzLevel && g_api.OpenProcessToken && g_api.GetTokenInformation &&
           g_api.DuplicateTokenEx && g_api.CreateProcessAsUserW && g_api.NtCompareTokens && g_api.ZwCompareTokens &&
           g_api.NtQueryInformationToken;
}

static BOOL ReadOriginalToken(void)
{
    DWORD i;
    if (!g_api.OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY_ | TOKEN_DUPLICATE_ | TOKEN_ASSIGN_PRIMARY_ | READ_CONTROL_,
                                &g_original.token))
        return FALSE;
    g_original.user = (PVOID *)QueryToken(g_original.token, TOKEN_USER_CLASS);
    g_original.groups = (TEST_TOKEN_GROUPS *)QueryToken(g_original.token, TOKEN_GROUPS_CLASS);
    g_original.privileges = (TEST_TOKEN_PRIVILEGES *)QueryToken(g_original.token, TOKEN_PRIVILEGES_CLASS);
    g_original.owner = (PVOID *)QueryToken(g_original.token, TOKEN_OWNER_CLASS);
    g_original.defaultDacl = (TEST_ACL **)QueryToken(g_original.token, TOKEN_DEFAULT_DACL_CLASS);
    if (g_original.user == NULL || g_original.groups == NULL || g_original.privileges == NULL ||
        g_original.owner == NULL || g_original.defaultDacl == NULL)
        return FALSE;
    for (i = 0; i < g_original.groups->GroupCount; i++)
        if (SidIs((const BYTE *)g_original.groups->Groups[i].Sid, 5, 2, 32, 544) &&
            (g_original.groups->Groups[i].Attributes & SE_GROUP_ENABLED_) != 0)
            g_original.administrator = TRUE;
    return TRUE;
}

static void TestArguments(void)
{
    HANDLE level = NULL, out = NULL;
    DWORD error, flags = 0;
    LONG result = 0;
    BOOL ok;

    SetLastError(0);
    ok = g_api.SaferComputeTokenFromLevel(NULL, g_original.token, &out, 0, NULL);
    error = GetLastError();
    Report("no-level", !ok && error == ERROR_INVALID_HANDLE_, "error=", error);

    if (g_api.SaferCreateLevel(SAFER_SCOPEID_MACHINE_, SAFER_LEVELID_FULLYTRUSTED_, SAFER_LEVEL_OPEN_, &level, NULL)) {
        g_api.SaferCloseLevel(level);
        SetLastError(0);
        ok = g_api.SaferComputeTokenFromLevel(level, g_original.token, &out, 0, NULL);
        error = GetLastError();
        Report("closed-level", !ok && error == ERROR_INVALID_HANDLE_, "error=", error);
    } else {
        Report("closed-level", FALSE, "create-error=", GetLastError());
    }

    ok = ComputeToken(SAFER_LEVELID_DISALLOWED_, g_original.token, 0, &out, &flags, &error);
    Report("disallowed", !ok && error == ERROR_ACCESS_DISABLED_BY_POLICY_, "error=", error);
    ok = ComputeToken(SAFER_LEVELID_DISALLOWED_, g_original.token, SAFER_TOKEN_NULL_IF_EQUAL_, &out, &flags, &error);
    Report("disallowed-null-if-equal", !ok && error == ERROR_ACCESS_DISABLED_BY_POLICY_, "error=", error);

    ok = CompareWithLevel(SAFER_LEVELID_FULLYTRUSTED_, NULL, &result, &error);
    Report("compare-no-token", !ok && error == ERROR_GEN_FAILURE_, "error=", error);
}

static void TestFullyTrusted(void)
{
    HANDLE token = NULL, inert = NULL;
    DWORD error = 0, flags = 0xFFFFFFFFUL, value = 0, returned = 0;
    LONG result = 0;
    BOOLEAN equal = FALSE;
    NTSTATUS status;
    BOOL ok;

    ok = ComputeToken(SAFER_LEVELID_FULLYTRUSTED_, g_original.token, SAFER_TOKEN_WANT_FLAGS_, &token, &flags, &error);
    Report("fullytrusted", ok && token != NULL && token != INVALID_HANDLE_VALUE_, "error=", error);
    if (ok && token != NULL && token != INVALID_HANDLE_VALUE_) {
        Report("fullytrusted-flags", flags == 0, "flags=", flags);
        CheckTypeAndUser("fullytrusted-token", token);
        CheckGroups("fullytrusted-groups", token, NULL);
        CheckPrivileges("fullytrusted-privileges", token, FALSE);
        CheckRestrictingSids("fullytrusted-restricting", token, NULL, 0);
        CheckOwner("fullytrusted-owner", token, g_original.owner[0]);
        CheckDefaultDacl("fullytrusted-dacl", token, FALSE);
        equal = FALSE;
        status = g_api.NtCompareTokens(g_original.token, token, &equal);
        Report("fullytrusted-compare-tokens", status == STATUS_SUCCESS_ && equal, "equal=", equal);
        CloseHandle(token);
    }

    token = NULL;
    ok = ComputeToken(SAFER_LEVELID_FULLYTRUSTED_, g_original.token, SAFER_TOKEN_NULL_IF_EQUAL_, &token, &flags, &error);
    Report("fullytrusted-null-if-equal", ok && token == NULL, "token-null=", token == NULL);
    if (ok && token != NULL && token != INVALID_HANDLE_VALUE_) CloseHandle(token);

    /* Windows Installer's call: an inert token of the fully trusted level. */
    flags = 0xFFFFFFFFUL;
    ok = ComputeToken(SAFER_LEVELID_FULLYTRUSTED_, g_original.token, SAFER_TOKEN_MAKE_INERT_ | SAFER_TOKEN_WANT_FLAGS_,
                      &inert, &flags, &error);
    Report("fullytrusted-inert", ok && inert != NULL && inert != INVALID_HANDLE_VALUE_, "error=", error);
    if (ok && inert != NULL && inert != INVALID_HANDLE_VALUE_) {
        Report("fullytrusted-inert-flags", flags == SAFER_FLAG_SANDBOX_INERT, "flags=", flags);
        value = 0;
        ok = g_api.GetTokenInformation(inert, TOKEN_SANDBOX_INERT_CLASS, &value, sizeof(value), &returned);
        Report("fullytrusted-inert-sandbox-inert", ok && value == 1, "value=", value);
        value = 0;
        status = g_api.NtQueryInformationToken(inert, TOKEN_SANDBOX_INERT_CLASS, &value, sizeof(value), &returned);
        Info("fullytrusted-inert-kernel-mark", "status=", (DWORD)status);
        CheckTypeAndUser("fullytrusted-inert-token", inert);
        CheckDefaultDacl("fullytrusted-inert-dacl", inert, FALSE);
        ok = CompareWithLevel(SAFER_LEVELID_FULLYTRUSTED_, inert, &result, &error);
        Report("fullytrusted-inert-compare-only", ok && result == 1, "result=", (DWORD)result);
        CheckStartsProgram("fullytrusted-inert-starts-program", inert, 5);
        CloseHandle(inert);
    }

    /* An inert token is asked for: no comparison, a token even when equal. */
    token = NULL;
    ok = ComputeToken(SAFER_LEVELID_FULLYTRUSTED_, g_original.token,
                      SAFER_TOKEN_MAKE_INERT_ | SAFER_TOKEN_NULL_IF_EQUAL_, &token, &flags, &error);
    Report("fullytrusted-inert-null-if-equal", ok && token != NULL && token != INVALID_HANDLE_VALUE_, "token=",
           ok && token != NULL && token != INVALID_HANDLE_VALUE_);
    if (ok && token != NULL && token != INVALID_HANDLE_VALUE_) CloseHandle(token);

    ok = CompareWithLevel(SAFER_LEVELID_FULLYTRUSTED_, g_original.token, &result, &error);
    Report("fullytrusted-compare-only", ok && result == 1, "result=", (DWORD)result);
}

static void TestNormalUser(void)
{
    HANDLE token = NULL;
    DWORD error = 0, flags = 0xFFFFFFFFUL;
    LONG result = 0;
    BOOLEAN equal = TRUE;
    NTSTATUS status;
    BOOL ok;

    ok = ComputeToken(SAFER_LEVELID_NORMALUSER_, g_original.token, SAFER_TOKEN_WANT_FLAGS_, &token, &flags, &error);
    Report("normaluser", ok && token != NULL && token != INVALID_HANDLE_VALUE_, "error=", error);
    if (ok && token != NULL && token != INVALID_HANDLE_VALUE_) {
        Report("normaluser-flags", flags == 0, "flags=", flags);
        CheckTypeAndUser("normaluser-token", token);
        CheckGroups("normaluser-groups", token, IsAdministrativeGroup);
        CheckPrivileges("normaluser-privileges", token, TRUE);
        CheckRestrictingSids("normaluser-restricting", token, NULL, 0);
        CheckOwner("normaluser-owner", token, g_original.user[0]);
        CheckDefaultDacl("normaluser-dacl", token, FALSE);
        status = g_api.NtCompareTokens(g_original.token, token, &equal);
        Report("normaluser-compare-tokens", status == STATUS_SUCCESS_ && !equal, "equal=", equal);
        ok = CompareWithLevel(SAFER_LEVELID_NORMALUSER_, token, &result, &error);
        Report("normaluser-compare-only-own", ok && result == 1, "result=", (DWORD)result);
        CheckStartsProgram("normaluser-starts-program", token, 6);
        CloseHandle(token);
    }

    if (g_original.administrator) {
        token = NULL;
        ok = ComputeToken(SAFER_LEVELID_NORMALUSER_, g_original.token, SAFER_TOKEN_NULL_IF_EQUAL_, &token, &flags, &error);
        Report("normaluser-null-if-equal", ok && token != NULL && token != INVALID_HANDLE_VALUE_, "token=",
               ok && token != NULL && token != INVALID_HANDLE_VALUE_);
        if (ok && token != NULL && token != INVALID_HANDLE_VALUE_) CloseHandle(token);
        ok = CompareWithLevel(SAFER_LEVELID_NORMALUSER_, g_original.token, &result, &error);
        Report("normaluser-compare-only-administrator", ok && result == -1, "result=", (DWORD)result);
    } else {
        Info("normaluser-administrator-checks", "skipped-not-administrator=", 1);
    }

    /* No token given: the process's own. */
    token = NULL;
    ok = ComputeToken(SAFER_LEVELID_NORMALUSER_, NULL, 0, &token, &flags, &error);
    Report("normaluser-own-token", ok && token != NULL && token != INVALID_HANDLE_VALUE_, "error=", error);
    if (ok && token != NULL && token != INVALID_HANDLE_VALUE_) {
        CheckTypeAndUser("normaluser-own-token", token);
        CloseHandle(token);
    }
}

static void TestConstrained(void)
{
    const BYTE *expected[64];
    DWORD expectedCount = 0, i, error = 0, flags = 0xFFFFFFFFUL;
    HANDLE token = NULL;
    BOOL ok;

    /* every group but the administrative ones, then RESTRICTED */
    for (i = 0; i < g_original.groups->GroupCount && expectedCount < 63; i++) {
        const BYTE *sid = (const BYTE *)g_original.groups->Groups[i].Sid;
        if (!IsAdministrativeGroup(sid) && !SidIs(sid, 5, 1, 10, 0)) expected[expectedCount++] = sid;
    }
    expected[expectedCount++] = kSidRestricted;

    ok = ComputeToken(SAFER_LEVELID_CONSTRAINED_, g_original.token, SAFER_TOKEN_WANT_FLAGS_, &token, &flags, &error);
    Report("constrained", ok && token != NULL && token != INVALID_HANDLE_VALUE_, "error=", error);
    if (!ok || token == NULL || token == INVALID_HANDLE_VALUE_) return;
    Report("constrained-flags", flags == SAFER_FLAGS_CONSTRAINED, "flags=", flags);
    CheckTypeAndUser("constrained-token", token);
    CheckGroups("constrained-groups", token, IsAdministrativeGroup);
    CheckPrivileges("constrained-privileges", token, TRUE);
    CheckRestrictingSids("constrained-restricting", token, expected, expectedCount);
    CheckOwner("constrained-owner", token, g_original.user[0]);
    CheckDefaultDacl("constrained-dacl", token, TRUE);
    CloseHandle(token);
}

static BOOL IsNotUntrustedKeptGroup(const BYTE *sid) { return !IsUntrustedKeptGroup(sid); }

static void TestUntrusted(void)
{
    const BYTE *expected[5];
    DWORD error = 0, flags = 0xFFFFFFFFUL;
    HANDLE token = NULL;
    BOOL ok;

    expected[0] = kSidRestricted;
    expected[1] = kSidEveryone;
    expected[2] = kSidInteractive;
    expected[3] = kSidAuthUsers;
    expected[4] = kSidUsers;
    ok = ComputeToken(SAFER_LEVELID_UNTRUSTED_, g_original.token, SAFER_TOKEN_WANT_FLAGS_, &token, &flags, &error);
    Report("untrusted", ok && token != NULL && token != INVALID_HANDLE_VALUE_, "error=", error);
    if (!ok || token == NULL || token == INVALID_HANDLE_VALUE_) return;
    Report("untrusted-flags", flags == SAFER_FLAGS_UNTRUSTED, "flags=", flags);
    CheckTypeAndUser("untrusted-token", token);
    CheckGroups("untrusted-groups", token, IsNotUntrustedKeptGroup);
    CheckPrivileges("untrusted-privileges", token, TRUE);
    CheckRestrictingSids("untrusted-restricting", token, expected, 5);
    CheckOwner("untrusted-owner", token, g_original.user[0]);
    CheckDefaultDacl("untrusted-dacl", token, TRUE);
    CloseHandle(token);
}

static void TestCompareTokens(void)
{
    HANDLE duplicate = NULL, closed;
    BOOLEAN equal;
    NTSTATUS status;

    Report("zw-compare-tokens-same-code", g_api.NtCompareTokens == g_api.ZwCompareTokens, "same=",
           g_api.NtCompareTokens == g_api.ZwCompareTokens);
    equal = FALSE;
    status = g_api.NtCompareTokens(g_original.token, g_original.token, &equal);
    Report("compare-same-handle", status == STATUS_SUCCESS_ && equal, "status=", (DWORD)status);
    if (!g_api.DuplicateTokenEx(g_original.token, TOKEN_QUERY_ | TOKEN_DUPLICATE_, NULL, SECURITY_IMPERSONATION_,
                                TOKEN_PRIMARY_, &duplicate)) {
        Report("compare-duplicate", FALSE, "duplicate-error=", GetLastError());
        return;
    }
    equal = FALSE;
    status = g_api.NtCompareTokens(g_original.token, duplicate, &equal);
    Report("compare-duplicate", status == STATUS_SUCCESS_ && equal, "status=", (DWORD)status);
    status = g_api.NtCompareTokens(g_original.token, duplicate, NULL);
    Report("compare-no-result-pointer", (DWORD)status == STATUS_ACCESS_VIOLATION_, "status=", (DWORD)status);
    status = g_api.NtCompareTokens(g_original.token, GetCurrentProcess(), &equal);
    Report("compare-process-handle", (DWORD)status == STATUS_OBJECT_TYPE_MISMATCH_, "status=", (DWORD)status);
    closed = duplicate;
    CloseHandle(duplicate);
    status = g_api.NtCompareTokens(g_original.token, closed, &equal);
    Report("compare-closed-handle", (DWORD)status == STATUS_INVALID_HANDLE_, "status=", (DWORD)status);
}

void start(void)
{
    if (!ResolveFunctions()) {
        Report("functions", FALSE, "found=", 0);
        goto finish;
    }
    Report("functions", TRUE, "found=", 1);
    Report("engine-name-same-code", g_api.SaferComputeTokenFromLevel == g_api.ComputeAccessTokenFromCodeAuthzLevel,
           "same=", g_api.SaferComputeTokenFromLevel == g_api.ComputeAccessTokenFromCodeAuthzLevel);
    if (!ReadOriginalToken()) {
        Report("process-token", FALSE, "error=", GetLastError());
        goto finish;
    }
    Info("process-token", "administrator=", g_original.administrator);
    Info("process-token", "groups=", g_original.groups->GroupCount);

    TestArguments();
    TestFullyTrusted();
    TestNormalUser();
    TestConstrained();
    TestUntrusted();
    TestCompareTokens();

finish:
    Emit("SAFERTOK: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
