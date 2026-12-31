/*===========================================================================
  acctnametest.c -- ACCTNAME.EXE: on-target test of Windows XP's account
                    name <-> SID answers for the two service accounts
                    LocalService (S-1-5-19) and NetworkService (S-1-5-20),
                    through every public road a program takes to them:

    1. LookupAccountNameW / LookupAccountNameA -- by the display names
       ("LOCAL SERVICE"), the qualified display names ("NT AUTHORITY\LOCAL
       SERVICE") and the isolated short names Windows XP's LSA keeps in its
       hard-coded lookup list (lsasrv!LsapHardcodedNameLookupList:
       "LocalService", "NetworkService", "SYSTEM");
    2. LookupAccountSidW / LookupAccountSidA -- S-1-5-19 and S-1-5-20 back to
       their names;
    3. LsaLookupNames / LsaLookupSids -- the LSA policy interface;
    4. LsaLookupNames2, which Windows XP added: whole SIDs (ExAdvapi's
       exadvapi_lookupnames.c). For the system's own accounts of several kinds --
       built-in groups, well-known groups, the computer's administrator, the
       computer itself --, whose names the system gives in its language: each
       name gives the SID it came from, alone and in one batch with an unknown
       one; .NET programs that see Windows XP call it;
    5. the RPC runtime's own use of it: a client that asks for mutual
       authentication of a local (ncalrpc) server names the server's account
       in RpcBindingSetAuthInfoEx, and the runtime turns that name into the
       SID the kernel must find in the server's token (LookupAccountNameW,
       then NtSecureConnectPort with RequiredServerSid). WPF 4's font cache
       client (wpftxt_v0400.dll) names "LocalService" this way; Windows 2000's
       LSA did not know the name, the connection failed with
       ERROR_NONE_MAPPED and every WPF 4 program stopped with COMException
       0x80070534 in MediaSystem.ConnectTransport.

  On Windows 2000 the answers come from the augmented advapi32, which hands
  the four LookupAccount* functions to ExAdvapi (modules/exadvapi/
  exadvapi_sid.c); on Windows XP SP3 from its own LSA. Both must give Windows
  XP's answers. The account domain is compared with the running system's own
  spelling of "NT AUTHORITY" (the domain of S-1-5-18, which every Windows
  2000 language resolves), so the test holds on every language edition.

      ACCTNAME.EXE /server \\COMPUTER NAME ...
  only shows what LsaLookupNames2 says about names on another computer: with a
  Windows XP there, Windows 2000 asks it with Windows XP's own procedure.

  One "ACCTNAME: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "ACCTNAME: RESULT pass=<n> fail=<m>" at the end; the exit code is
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
__declspec(dllimport) BOOL    WINAPI GetComputerNameW(LPWSTR, DWORD *);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_WRITE_              0x40000000UL
#define OPEN_EXISTING_              3UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)

#define ERROR_INSUFFICIENT_BUFFER_  122UL
#define ERROR_NONE_MAPPED_          1332UL
#define RPC_S_NOT_LISTENING_        1715UL

#define SID_TYPE_WELL_KNOWN_GROUP_  5UL       /* SidTypeWellKnownGroup          */
#define SID_TYPE_DOMAIN_            3UL       /* SidTypeDomain                  */
#define POLICY_LOOKUP_NAMES_        0x00000800UL
#define STATUS_SUCCESS_             0x00000000L

/* RPC constants (rpcdce.h). */
#define RPC_C_AUTHN_LEVEL_PKT_PRIVACY_      6UL
#define RPC_C_AUTHN_WINNT_                  10UL
#define RPC_C_QOS_CAPABILITIES_MUTUAL_AUTH_ 1UL
#define RPC_C_QOS_IDENTITY_DYNAMIC_         1UL
#define RPC_C_IMP_LEVEL_IDENTIFY_           2UL

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } TEST_LSA_STRING;
typedef struct { ULONG Length; HANDLE RootDirectory; TEST_LSA_STRING *ObjectName; ULONG Attributes;
                 PVOID SecurityDescriptor, SecurityQualityOfService; } TEST_LSA_OBJECT_ATTRIBUTES;
typedef struct { TEST_LSA_STRING Name; PVOID Sid; } TEST_LSA_TRUST_INFORMATION;
typedef struct { ULONG Entries; TEST_LSA_TRUST_INFORMATION *Domains; } TEST_LSA_REFERENCED_DOMAIN_LIST;
typedef struct { ULONG Use; ULONG RelativeId; LONG DomainIndex; } TEST_LSA_TRANSLATED_SID;
typedef struct { ULONG Use; TEST_LSA_STRING Name; LONG DomainIndex; } TEST_LSA_TRANSLATED_NAME;
typedef struct { ULONG Use; PVOID Sid; LONG DomainIndex; ULONG Flags; } TEST_LSA_TRANSLATED_SID2;
typedef struct { ULONG Version, Capabilities, IdentityTracking, ImpersonationType; } TEST_RPC_SECURITY_QOS;

typedef BOOL (WINAPI *PFN_LookupAccountNameW)(LPCWSTR, LPCWSTR, PVOID, DWORD *, LPWSTR, DWORD *, DWORD *);
typedef BOOL (WINAPI *PFN_LookupAccountNameA)(LPCSTR, LPCSTR, PVOID, DWORD *, LPSTR, DWORD *, DWORD *);
typedef BOOL (WINAPI *PFN_LookupAccountSidW)(LPCWSTR, PVOID, LPWSTR, DWORD *, LPWSTR, DWORD *, DWORD *);
typedef BOOL (WINAPI *PFN_LookupAccountSidA)(LPCSTR, PVOID, LPSTR, DWORD *, LPSTR, DWORD *, DWORD *);
typedef NTSTATUS (WINAPI *PFN_LsaOpenPolicy)(TEST_LSA_STRING *, TEST_LSA_OBJECT_ATTRIBUTES *, DWORD, HANDLE *);
typedef NTSTATUS (WINAPI *PFN_LsaLookupNames)(HANDLE, ULONG, TEST_LSA_STRING *, TEST_LSA_REFERENCED_DOMAIN_LIST **,
                                              TEST_LSA_TRANSLATED_SID **);
typedef NTSTATUS (WINAPI *PFN_LsaLookupNames2)(HANDLE, ULONG, ULONG, TEST_LSA_STRING *, TEST_LSA_REFERENCED_DOMAIN_LIST **,
                                               TEST_LSA_TRANSLATED_SID2 **);
typedef NTSTATUS (WINAPI *PFN_LsaLookupSids)(HANDLE, ULONG, PVOID *, TEST_LSA_REFERENCED_DOMAIN_LIST **,
                                             TEST_LSA_TRANSLATED_NAME **);
typedef NTSTATUS (WINAPI *PFN_LsaFreeMemory)(PVOID);
typedef NTSTATUS (WINAPI *PFN_LsaClose)(HANDLE);
typedef LONG (WINAPI *PFN_RpcStringBindingComposeW)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, WCHAR **);
typedef LONG (WINAPI *PFN_RpcBindingFromStringBindingW)(LPCWSTR, PVOID *);
typedef LONG (WINAPI *PFN_RpcBindingSetAuthInfoExW)(PVOID, LPCWSTR, ULONG, ULONG, PVOID, ULONG,
                                                    TEST_RPC_SECURITY_QOS *);
typedef LONG (WINAPI *PFN_RpcMgmtIsServerListening)(PVOID);
typedef LONG (WINAPI *PFN_RpcBindingFree)(PVOID *);
typedef LONG (WINAPI *PFN_RpcStringFreeW)(WCHAR **);

static PFN_LookupAccountNameW pLookupAccountNameW;
static PFN_LookupAccountNameA pLookupAccountNameA;
static PFN_LookupAccountSidW  pLookupAccountSidW;
static PFN_LookupAccountSidA  pLookupAccountSidA;
static PFN_LsaOpenPolicy      pLsaOpenPolicy;
static PFN_LsaLookupNames     pLsaLookupNames;
static PFN_LsaLookupNames2    pLsaLookupNames2;
static PFN_LsaLookupSids      pLsaLookupSids;
static PFN_LsaFreeMemory      pLsaFreeMemory;
static PFN_LsaClose           pLsaClose;
static PFN_RpcStringBindingComposeW     pRpcStringBindingComposeW;
static PFN_RpcBindingFromStringBindingW pRpcBindingFromStringBindingW;
static PFN_RpcBindingSetAuthInfoExW     pRpcBindingSetAuthInfoExW;
static PFN_RpcMgmtIsServerListening     pRpcMgmtIsServerListening;
static PFN_RpcBindingFree               pRpcBindingFree;
static PFN_RpcStringFreeW               pRpcStringFreeW;

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other on-target tests).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;
static const char *g_prefix = "ACCTNAME: ";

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

/* A wide string as 7-bit text (the account names and domains are short; a
   character outside ASCII -- a localized domain -- is shown as '?'). */
static void EmitWide(const WCHAR *text)
{
    char narrow[2];
    narrow[1] = 0;
    if (text == NULL) { Emit("(null)"); return; }
    while (*text != 0) {
        narrow[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(narrow);
        text++;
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

/* S-R-I-S1-S2... for a SID (revision, 48-bit authority, sub-authorities). */
static void EmitSid(const BYTE *sid)
{
    DWORD authority, i;
    if (sid == NULL) { Emit("(none)"); return; }
    authority = ((DWORD)sid[4] << 24) | ((DWORD)sid[5] << 16) | ((DWORD)sid[6] << 8) | sid[7];
    Emit("S-"); EmitUnsigned(sid[0]); Emit("-"); EmitUnsigned(authority);
    for (i = 0; i < sid[1]; i++) {
        const BYTE *subAuthority = sid + 8 + 4 * i;
        Emit("-");
        EmitUnsigned((DWORD)subAuthority[0] | ((DWORD)subAuthority[1] << 8) |
                     ((DWORD)subAuthority[2] << 16) | ((DWORD)subAuthority[3] << 24));
    }
}

static void Check(BOOL passed, const char *check, const char *subject, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Emit(g_prefix);
    Emit(passed ? "PASS " : "FAIL ");
    Emit(check);
    if (subject != NULL) { Emit(" ["); Emit(subject); Emit("]"); }
    Emit(" ");
    EmitUnsigned(value);
    Emit("\n");
}

/*---------------------------------------------------------------------------
  Small helpers: wide/narrow compare, the service SIDs, the authority's name.
---------------------------------------------------------------------------*/
static BOOL WideEqual(const WCHAR *left, const WCHAR *right)
{
    while (*left != 0 && *left == *right) { left++; right++; }
    return *left == *right;
}

static DWORD WideLength(const WCHAR *text) { DWORD n = 0; while (text[n] != 0) n++; return n; }

/* The ANSI form of a 7-bit wide name (the test names are all ASCII). */
static void NarrowCopy(char *target, const WCHAR *source)
{
    while (*source != 0) *target++ = (char)*source++;
    *target = 0;
}

/* The narrow string equals the wide one, character for character in 7-bit
   range (enough for the English account names). */
static BOOL NarrowEqualsWide(const char *narrow, const WCHAR *wide)
{
    while (*narrow != 0 && (WCHAR)(BYTE)*narrow == *wide) { narrow++; wide++; }
    return *narrow == 0 && *wide == 0;
}

/* S-1-5-<rid> */
static void BuildServiceSid(BYTE *sid, DWORD relativeId)
{
    DWORD i;
    for (i = 0; i < 12; i++) sid[i] = 0;
    sid[0] = 1; sid[1] = 1; sid[7] = 5;                    /* SECURITY_NT_AUTHORITY */
    sid[8]  = (BYTE)relativeId;        sid[9]  = (BYTE)(relativeId >> 8);
    sid[10] = (BYTE)(relativeId >> 16); sid[11] = (BYTE)(relativeId >> 24);
}

static BOOL SidIsServiceAccount(const BYTE *sid, DWORD relativeId)
{
    BYTE expected[12];
    DWORD i;
    BuildServiceSid(expected, relativeId);
    for (i = 0; i < 12; i++) if (sid[i] != expected[i]) return FALSE;
    return TRUE;
}

/* The running system's own spelling of "NT AUTHORITY": the domain of
   S-1-5-18 (SYSTEM), which Windows 2000 and XP resolve in every language. */
static WCHAR g_authorityW[64];
static char  g_authorityA[64];

static void LearnAuthorityName(void)
{
    BYTE systemSid[12];
    WCHAR nameW[64];
    char  nameA[64];
    DWORD nameLength = 64, domainLength = 64, use = 0;
    BuildServiceSid(systemSid, 18);
    if (!pLookupAccountSidW(NULL, systemSid, nameW, &nameLength, g_authorityW, &domainLength, &use))
        g_authorityW[0] = 0;
    nameLength = 64; domainLength = 64;
    if (!pLookupAccountSidA(NULL, systemSid, nameA, &nameLength, g_authorityA, &domainLength, &use))
        g_authorityA[0] = 0;
    Emit(g_prefix); Emit("INFO authority "); EmitWide(g_authorityW); Emit("\n");
}

/*---------------------------------------------------------------------------
  1. LookupAccountNameW / A.
  Each name: the size query (no buffers: ERROR_INSUFFICIENT_BUFFER with the
  SID's 12 bytes and the domain's length plus its terminator), then the
  lookup itself: the SID, the domain with its length (terminator not
  counted), SidTypeWellKnownGroup -- and the caller's SID buffer size left as
  it was, as Windows XP leaves it (measured: 64 in, 64 out).
---------------------------------------------------------------------------*/
typedef struct {
    const WCHAR *Name;
    DWORD        RelativeId;     /* 19, 20, 18 (SYSTEM), or 0: no mapping on XP */
} ACCOUNT_NAME_CASE;

static const ACCOUNT_NAME_CASE kNameCases[] = {
    { L"LocalService",                   19 },   /* lsasrv's hard-coded list     */
    { L"NetworkService",                 20 },
    { L"localservice",                   19 },   /* compared case-insensitively  */
    { L"NETWORKSERVICE",                 20 },
    { L"LOCAL SERVICE",                  19 },   /* the display names            */
    { L"NETWORK SERVICE",                20 },
    { L"Local Service",                  19 },
    { L"NT AUTHORITY\\LOCAL SERVICE",     19 },   /* qualified display names      */
    { L"NT AUTHORITY\\NETWORK SERVICE",   20 },
    { L"NT AUTHORITY\\LocalService",      19 },   /* qualified short names        */
    { L"NT AUTHORITY\\NetworkService",    20 },
    { L"SYSTEM",                         18 },
    { L"ExNoSuchServiceAccount",         0  },
};
#define NAME_CASE_COUNT (sizeof(kNameCases) / sizeof(kNameCases[0]))

static void TestLookupAccountName(void)
{
    DWORD index;
    for (index = 0; index < NAME_CASE_COUNT; index++) {
        const ACCOUNT_NAME_CASE *test = &kNameCases[index];
        BYTE  sid[64];
        WCHAR domainW[64];
        char  domainA[64], nameA[64], subject[64];
        DWORD sidLength, domainLength, use, error;
        BOOL  found;

        NarrowCopy(nameA, test->Name);
        NarrowCopy(subject, test->Name);

        /* --- wide: size query --- */
        sidLength = 0; domainLength = 0; use = 0xFFFF;
        SetLastError(0);
        found = pLookupAccountNameW(NULL, test->Name, NULL, &sidLength, NULL, &domainLength, &use);
        error = GetLastError();
        Emit(g_prefix); Emit("INFO name-size-W ["); Emit(subject); Emit("] found="); EmitUnsigned(found);
        Emit(" error="); EmitUnsigned(error); Emit(" sid="); EmitUnsigned(sidLength);
        Emit(" domain="); EmitUnsigned(domainLength); Emit("\n");
        if (test->RelativeId != 0)
            Check(!found && error == ERROR_INSUFFICIENT_BUFFER_ && sidLength == 12 &&
                  domainLength == WideLength(g_authorityW) + 1, "name-size-W", subject, domainLength);
        else
            Check(!found && error == ERROR_NONE_MAPPED_, "name-size-W", subject, error);

        /* --- wide: lookup --- */
        sidLength = sizeof(sid); domainLength = 64; use = 0xFFFF; domainW[0] = 0;
        SetLastError(0);
        found = pLookupAccountNameW(NULL, test->Name, sid, &sidLength, domainW, &domainLength, &use);
        error = GetLastError();
        Emit(g_prefix); Emit("INFO name-W ["); Emit(subject); Emit("] found="); EmitUnsigned(found);
        Emit(" error="); EmitUnsigned(error);
        if (found) {
            Emit(" sid="); EmitSid(sid); Emit(" sid-length="); EmitUnsigned(sidLength);
            Emit(" domain="); EmitWide(domainW);
            Emit(" length="); EmitUnsigned(domainLength); Emit(" use="); EmitUnsigned(use);
        }
        Emit("\n");
        if (test->RelativeId != 0)
            Check(found && sidLength == sizeof(sid) && SidIsServiceAccount(sid, test->RelativeId) &&
                  WideEqual(domainW, g_authorityW) && domainLength == WideLength(g_authorityW) &&
                  use == SID_TYPE_WELL_KNOWN_GROUP_, "name-W", subject, use);
        else
            Check(!found && error == ERROR_NONE_MAPPED_, "name-W", subject, error);

        /* --- ANSI: lookup --- */
        sidLength = sizeof(sid); domainLength = 64; use = 0xFFFF; domainA[0] = 0;
        SetLastError(0);
        found = pLookupAccountNameA(NULL, nameA, sid, &sidLength, domainA, &domainLength, &use);
        error = GetLastError();
        if (test->RelativeId != 0) {
            DWORD i = 0, same = 1;
            while (g_authorityA[i] != 0 || domainA[i] != 0) {
                if (g_authorityA[i] != domainA[i]) { same = 0; break; }
                i++;
            }
            Check(found && sidLength == sizeof(sid) && SidIsServiceAccount(sid, test->RelativeId) && same &&
                  use == SID_TYPE_WELL_KNOWN_GROUP_, "name-A", subject, found ? use : error);
        } else {
            Check(!found && error == ERROR_NONE_MAPPED_, "name-A", subject, error);
        }
    }
}

/*---------------------------------------------------------------------------
  2. LookupAccountSidW / A: S-1-5-19 and S-1-5-20 to their names.
---------------------------------------------------------------------------*/
static void TestLookupAccountSid(void)
{
    static const WCHAR localServiceName[]   = L"LOCAL SERVICE";
    static const WCHAR networkServiceName[] = L"NETWORK SERVICE";
    DWORD relativeId;
    for (relativeId = 19; relativeId <= 20; relativeId++) {
        const WCHAR *expected = (relativeId == 19) ? localServiceName : networkServiceName;
        const char *subject = (relativeId == 19) ? "S-1-5-19" : "S-1-5-20";
        BYTE  sid[12];
        WCHAR nameW[64], domainW[64];
        char  nameA[64], domainA[64];
        DWORD nameLength, domainLength, use, error;
        BOOL  found;
        BuildServiceSid(sid, relativeId);

        /* size query */
        nameLength = 0; domainLength = 0; use = 0xFFFF;
        SetLastError(0);
        found = pLookupAccountSidW(NULL, sid, NULL, &nameLength, NULL, &domainLength, &use);
        error = GetLastError();
        Emit(g_prefix); Emit("INFO sid-size-W ["); Emit(subject); Emit("] found="); EmitUnsigned(found);
        Emit(" error="); EmitUnsigned(error); Emit(" name="); EmitUnsigned(nameLength);
        Emit(" domain="); EmitUnsigned(domainLength); Emit("\n");
        Check(!found && error == ERROR_INSUFFICIENT_BUFFER_ && nameLength == WideLength(expected) + 1 &&
              domainLength == WideLength(g_authorityW) + 1, "sid-size-W", subject, nameLength);

        /* wide */
        nameLength = 64; domainLength = 64; use = 0xFFFF; nameW[0] = domainW[0] = 0;
        found = pLookupAccountSidW(NULL, sid, nameW, &nameLength, domainW, &domainLength, &use);
        Emit(g_prefix); Emit("INFO sid-W ["); Emit(subject); Emit("] found="); EmitUnsigned(found);
        Emit(" name="); EmitWide(nameW); Emit(" domain="); EmitWide(domainW);
        Emit(" use="); EmitUnsigned(use); Emit("\n");
        Check(found && WideEqual(nameW, expected) && nameLength == WideLength(expected) &&
              WideEqual(domainW, g_authorityW) && use == SID_TYPE_WELL_KNOWN_GROUP_,
              "sid-W", subject, use);

        /* ANSI */
        nameLength = 64; domainLength = 64; use = 0xFFFF; nameA[0] = domainA[0] = 0;
        found = pLookupAccountSidA(NULL, sid, nameA, &nameLength, domainA, &domainLength, &use);
        Check(found && NarrowEqualsWide(nameA, expected) && use == SID_TYPE_WELL_KNOWN_GROUP_,
              "sid-A", subject, use);
    }
}

/*---------------------------------------------------------------------------
  3. LsaLookupNames / LsaLookupSids.
---------------------------------------------------------------------------*/
#define STATUS_SOME_NOT_MAPPED_     0x00000107L
#define SID_TYPE_ALIAS_             4UL       /* SidTypeAlias                   */
#define SID_TYPE_UNKNOWN_           8UL       /* SidTypeUnknown                 */

/* The domain SID of a referenced domain is S-1-5 (NT AUTHORITY) /
   S-1-5-32 (BUILTIN). */
static BOOL DomainSidIs(const TEST_LSA_REFERENCED_DOMAIN_LIST *domains, LONG index, DWORD subAuthorityCount,
                        DWORD firstSubAuthority)
{
    const BYTE *sid;
    if (domains == NULL || index < 0 || (ULONG)index >= domains->Entries) return FALSE;
    sid = (const BYTE *)domains->Domains[index].Sid;
    if (sid == NULL || sid[1] != subAuthorityCount || sid[7] != 5) return FALSE;
    return subAuthorityCount == 0 || *(const DWORD *)(sid + 8) == firstSubAuthority;
}

/*
 * Batches that mix the service accounts with accounts Windows 2000's LSA
 * knows and with an unknown one: every account resolved, the status counting
 * them all, the service accounts and SYSTEM sharing one "NT AUTHORITY" entry
 * of the referenced-domain list -- Windows XP's answers.
 */
static void TestLsaMixedBatches(HANDLE policy)
{
    static const WCHAR *names[] = { L"LocalService", L"SYSTEM", L"ExNoSuchServiceAccount", L"NETWORK SERVICE" };
    static const DWORD  nameRids[] = { 19, 18, 0, 20 };
    TEST_LSA_STRING strings[4];
    TEST_LSA_REFERENCED_DOMAIN_LIST *domains = NULL;
    TEST_LSA_TRANSLATED_SID *translatedSids = NULL;
    TEST_LSA_TRANSLATED_NAME *translatedNames = NULL;
    BYTE serviceSid19[12], systemSid[12], serviceSid20[12];
    BYTE administratorsSid[16] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0 }; /* S-1-5-32-544 */
    PVOID sidList[4];
    NTSTATUS status;
    DWORD i;
    BOOL good;

    for (i = 0; i < 4; i++) {
        strings[i].Buffer = (WCHAR *)names[i];
        strings[i].Length = (USHORT)(WideLength(names[i]) * sizeof(WCHAR));
        strings[i].MaximumLength = strings[i].Length;
    }
    status = pLsaLookupNames(policy, 4, strings, &domains, &translatedSids);
    Emit(g_prefix); Emit("INFO lsa-names-batch status="); EmitHex((DWORD)status);
    Emit(" domains="); EmitUnsigned(domains != NULL ? domains->Entries : 0); Emit("\n");
    good = (status == STATUS_SOME_NOT_MAPPED_ && translatedSids != NULL);
    for (i = 0; good && i < 4; i++) {
        Emit(g_prefix); Emit("INFO lsa-names-batch entry="); EmitUnsigned(i);
        Emit(" use="); EmitUnsigned(translatedSids[i].Use); Emit(" rid="); EmitUnsigned(translatedSids[i].RelativeId);
        Emit(" index="); EmitUnsigned((DWORD)translatedSids[i].DomainIndex); Emit("\n");
        if (nameRids[i] == 0)
            good = translatedSids[i].Use == SID_TYPE_UNKNOWN_ && translatedSids[i].DomainIndex == -1;
        else
            good = translatedSids[i].Use == SID_TYPE_WELL_KNOWN_GROUP_ && translatedSids[i].RelativeId == nameRids[i] &&
                   DomainSidIs(domains, translatedSids[i].DomainIndex, 0, 0) &&
                   translatedSids[i].DomainIndex == translatedSids[0].DomainIndex;
    }
    Check(good, "lsa-names-batch", NULL, (DWORD)status);
    if (domains != NULL) pLsaFreeMemory(domains);
    if (translatedSids != NULL) pLsaFreeMemory(translatedSids);

    BuildServiceSid(serviceSid19, 19);
    BuildServiceSid(systemSid, 18);
    BuildServiceSid(serviceSid20, 20);
    sidList[0] = serviceSid19; sidList[1] = systemSid; sidList[2] = administratorsSid; sidList[3] = serviceSid20;
    domains = NULL;
    status = pLsaLookupSids(policy, 4, sidList, &domains, &translatedNames);
    Emit(g_prefix); Emit("INFO lsa-sids-batch status="); EmitHex((DWORD)status);
    Emit(" domains="); EmitUnsigned(domains != NULL ? domains->Entries : 0); Emit("\n");
    good = (status == STATUS_SUCCESS_ && translatedNames != NULL);
    for (i = 0; good && i < 4; i++) {
        WCHAR name[64];
        DWORD length = translatedNames[i].Name.Length / sizeof(WCHAR), k;
        if (length > 63) length = 63;
        for (k = 0; k < length; k++) name[k] = translatedNames[i].Name.Buffer[k];
        name[length] = 0;
        Emit(g_prefix); Emit("INFO lsa-sids-batch entry="); EmitUnsigned(i);
        Emit(" use="); EmitUnsigned(translatedNames[i].Use); Emit(" name="); EmitWide(name);
        Emit(" index="); EmitUnsigned((DWORD)translatedNames[i].DomainIndex); Emit("\n");
        if (i == 2)       /* BUILTIN\Administrators: its name is localized */
            good = translatedNames[i].Use == SID_TYPE_ALIAS_ && DomainSidIs(domains, translatedNames[i].DomainIndex, 1, 32);
        else
            good = translatedNames[i].Use == SID_TYPE_WELL_KNOWN_GROUP_ &&
                   DomainSidIs(domains, translatedNames[i].DomainIndex, 0, 0) &&
                   translatedNames[i].DomainIndex == translatedNames[0].DomainIndex &&
                   (i == 1 || WideEqual(name, i == 0 ? L"LOCAL SERVICE" : L"NETWORK SERVICE"));
    }
    Check(good, "lsa-sids-batch", NULL, (DWORD)status);
    if (domains != NULL) pLsaFreeMemory(domains);
    if (translatedNames != NULL) pLsaFreeMemory(translatedNames);
}

/*---------------------------------------------------------------------------
  4. LsaLookupNames2.
---------------------------------------------------------------------------*/
#define STATUS_NONE_MAPPED_         ((NTSTATUS)0xC0000073L)
#define STATUS_INVALID_PARAMETER_   ((NTSTATUS)0xC000000DL)
#define STATUS_TOO_MANY_NAMES_      ((NTSTATUS)0xC00000CDL)
#define ISOLATED_AS_LOCAL_          0x80000000UL      /* LSA_LOOKUP_ISOLATED_AS_LOCAL */
#define ADMINISTRATOR_RID_          500UL
#define SID_ROOM_                   68u
#define KNOWN_ACCOUNTS_             10u

typedef struct {
    BYTE  Sid[SID_ROOM_];
    DWORD Use;
    WCHAR Name[160];                                  /* "DOMAIN\\name" */
} KNOWN_ACCOUNT;
static KNOWN_ACCOUNT g_known[KNOWN_ACCOUNTS_];
static DWORD         g_knownCount;

static BOOL SidsAreEqual(const BYTE *left, const BYTE *right)
{
    DWORD i, bytes;
    if (left == NULL || right == NULL) return left == right;
    bytes = 8 + 4u * left[1];
    for (i = 0; i < bytes; i++) if (left[i] != right[i]) return FALSE;
    return TRUE;
}

static void SetString(TEST_LSA_STRING *string, WCHAR *text)
{
    string->Buffer = text;
    string->Length = (USHORT)(WideLength(text) * sizeof(WCHAR));
    string->MaximumLength = (USHORT)(string->Length + sizeof(WCHAR));
}

/* One more account for the test, by its SID: the system says its name, its domain and what it is. */
static void LearnAccount(const BYTE *sid)
{
    KNOWN_ACCOUNT *account = &g_known[g_knownCount];
    WCHAR name[80], domain[80];
    DWORD nameLength = 80, domainLength = 80, i, length = 0;

    for (i = 0; i < 8 + 4u * sid[1]; i++) account->Sid[i] = sid[i];
    if (!pLookupAccountSidW(NULL, account->Sid, name, &nameLength, domain, &domainLength, &account->Use)) return;
    for (i = 0; domain[i] != 0; i++) account->Name[length++] = domain[i];
    if (length != 0) account->Name[length++] = '\\';
    for (i = 0; name[i] != 0; i++) account->Name[length++] = name[i];
    account->Name[length] = 0;
    g_knownCount++;
}

static void LearnAccounts(void)
{
    static const BYTE kSids[][16] = {
        { 1, 1, 0, 0, 0, 0, 0, 1,  0, 0, 0, 0 },                       /* everyone */
        { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 },                       /* the system */
        { 1, 1, 0, 0, 0, 0, 0, 5, 19, 0, 0, 0 },                       /* LocalService */
        { 1, 1, 0, 0, 0, 0, 0, 5, 20, 0, 0, 0 },                       /* NetworkService */
        { 1, 1, 0, 0, 0, 0, 0, 5,  4, 0, 0, 0 },                       /* interactive */
        { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0 },     /* the administrators */
        { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 0x02, 0, 0 }      /* the users */
    };
    KNOWN_ACCOUNT *computer;
    BYTE  administrator[SID_ROOM_];
    WCHAR domain[80];
    DWORD sidLength = SID_ROOM_, domainLength = 80, computerLength = 80, i;

    for (i = 0; i < sizeof(kSids) / sizeof(kSids[0]); i++) LearnAccount(kSids[i]);
    computer = &g_known[g_knownCount];
    if (!GetComputerNameW(computer->Name, &computerLength) ||
        !pLookupAccountNameW(NULL, computer->Name, computer->Sid, &sidLength, domain, &domainLength, &computer->Use)) return;
    g_knownCount++;
    for (i = 0; i < 8 + 4u * computer->Sid[1]; i++) administrator[i] = computer->Sid[i];
    *(DWORD *)(administrator + i) = ADMINISTRATOR_RID_;
    administrator[1]++;
    LearnAccount(administrator);
}

static void ShowLookup(const char *what, NTSTATUS status, ULONG count, const TEST_LSA_STRING *names,
                       const TEST_LSA_REFERENCED_DOMAIN_LIST *domains, const TEST_LSA_TRANSLATED_SID2 *sids)
{
    ULONG i;
    Emit(g_prefix); Emit("INFO "); Emit(what); Emit(" status="); EmitHex((DWORD)status);
    Emit(" domains="); EmitUnsigned(domains != NULL ? domains->Entries : 0); Emit("\n");
    for (i = 0; sids != NULL && i < count; i++) {
        Emit(g_prefix); Emit("INFO "); Emit(what); Emit(" ["); EmitWide(names[i].Buffer); Emit("] use="); EmitUnsigned(sids[i].Use);
        Emit(" sid="); if (sids[i].Sid != NULL) EmitSid((const BYTE *)sids[i].Sid); else Emit("none");
        Emit(" index="); EmitHex((DWORD)sids[i].DomainIndex); Emit(" flags="); EmitUnsigned(sids[i].Flags); Emit("\n");
    }
}

/* Is the SID that of its domain, or the domain's with one number more? */
static BOOL BelongsToItsDomain(const TEST_LSA_TRANSLATED_SID2 *account, const TEST_LSA_REFERENCED_DOMAIN_LIST *domains)
{
    const BYTE *sid = (const BYTE *)account->Sid, *domain;
    DWORD i;
    if (domains == NULL || account->DomainIndex < 0 || (ULONG)account->DomainIndex >= domains->Entries) return FALSE;
    domain = (const BYTE *)domains->Domains[account->DomainIndex].Sid;
    if (domain == NULL || (sid[1] != domain[1] && sid[1] != domain[1] + 1)) return FALSE;
    for (i = 2; i < 8 + 4u * domain[1]; i++) if (sid[i] != domain[i]) return FALSE;
    return TRUE;
}

static void TestLookupNames2(HANDLE policy)
{
    static WCHAR unknown[] = L"ExNoSuchServiceAccount";
    TEST_LSA_STRING names[KNOWN_ACCOUNTS_ + 1];
    TEST_LSA_REFERENCED_DOMAIN_LIST *domains;
    TEST_LSA_TRANSLATED_SID2 *sids;
    TEST_LSA_TRANSLATED_SID  *olderSids;
    NTSTATUS status, olderStatus;
    DWORD i, flags;
    BOOL  good;

    LearnAccounts();
    Check(g_knownCount == 9, "names2-accounts", NULL, g_knownCount);
    for (i = 0; i < g_knownCount; i++) SetString(&names[i], g_known[i].Name);
    SetString(&names[g_knownCount], unknown);

    for (i = 0; i < g_knownCount; i++) {              /* each alone */
        char subject[2] = { (char)('a' + i), 0 };
        domains = NULL; sids = NULL;
        flags = (i & 1) ? ISOLATED_AS_LOCAL_ : 0;
        status = pLsaLookupNames2(policy, flags, 1, &names[i], &domains, &sids);
        ShowLookup("names2", status, 1, &names[i], domains, sids);
        Check(status == STATUS_SUCCESS_ && sids != NULL && sids[0].Use == g_known[i].Use && SidsAreEqual((const BYTE *)sids[0].Sid, g_known[i].Sid) &&
              BelongsToItsDomain(&sids[0], domains) && sids[0].Flags == 0, "names2-one", subject, (DWORD)status);
        if (domains != NULL) pLsaFreeMemory(domains);
        if (sids != NULL) pLsaFreeMemory(sids);
    }

    domains = NULL; sids = NULL;                      /* all of them */
    status = pLsaLookupNames2(policy, 0, g_knownCount, names, &domains, &sids);
    good = status == STATUS_SUCCESS_ && sids != NULL;
    for (i = 0; good && i < g_knownCount; i++)
        good = sids[i].Use == g_known[i].Use && SidsAreEqual((const BYTE *)sids[i].Sid, g_known[i].Sid) && BelongsToItsDomain(&sids[i], domains);
    Check(good, "names2-all", NULL, (DWORD)status);
    if (domains != NULL) pLsaFreeMemory(domains);
    if (sids != NULL) pLsaFreeMemory(sids);

    domains = NULL; sids = NULL;                      /* and one that nobody knows */
    status = pLsaLookupNames2(policy, 0, g_knownCount + 1, names, &domains, &sids);
    good = status == STATUS_SOME_NOT_MAPPED_ && sids != NULL && sids[g_knownCount].Use == SID_TYPE_UNKNOWN_ && sids[g_knownCount].Sid == NULL &&
           sids[g_knownCount].DomainIndex == -1;
    for (i = 0; good && i < g_knownCount; i++) good = SidsAreEqual((const BYTE *)sids[i].Sid, g_known[i].Sid);
    Check(good, "names2-one-unknown", NULL, (DWORD)status);
    if (domains != NULL) pLsaFreeMemory(domains);
    if (sids != NULL) pLsaFreeMemory(sids);

    domains = NULL; sids = NULL;
    status = pLsaLookupNames2(policy, 0, 1, &names[g_knownCount], &domains, &sids);
    ShowLookup("names2-unknown", status, 1, &names[g_knownCount], domains, sids);
    Check(status == STATUS_NONE_MAPPED_ && sids != NULL && sids[0].Use == SID_TYPE_UNKNOWN_ && sids[0].Sid == NULL && sids[0].DomainIndex == -1,
          "names2-unknown", NULL, (DWORD)status);
    if (domains != NULL) pLsaFreeMemory(domains);
    if (sids != NULL) pLsaFreeMemory(sids);

    domains = NULL; sids = NULL;
    status = pLsaLookupNames2(policy, 0, 0, names, &domains, &sids);
    Check(status == STATUS_SUCCESS_ && sids == NULL, "names2-none-asked", NULL, (DWORD)status);
    if (domains != NULL) pLsaFreeMemory(domains);
    if (sids != NULL) pLsaFreeMemory(sids);

    status = pLsaLookupNames2(policy, 0, 1, names, &domains, NULL);
    Check(status == STATUS_INVALID_PARAMETER_, "names2-no-sids", NULL, (DWORD)status);
    status = pLsaLookupNames2(policy, 0, 1, names, NULL, &sids);
    Check(status == STATUS_INVALID_PARAMETER_, "names2-no-domains", NULL, (DWORD)status);
    status = pLsaLookupNames2(policy, 0, 0x5001, names, &domains, &sids);
    Check(status == STATUS_TOO_MANY_NAMES_ && domains == NULL && sids == NULL, "names2-too-many", NULL, (DWORD)status);

    domains = NULL; sids = NULL; olderSids = NULL;    /* no policy: as LsaLookupNames */
    status = pLsaLookupNames2(NULL, 0, 1, names, &domains, &sids);
    olderStatus = pLsaLookupNames(NULL, 1, names, &domains, &olderSids);
    Emit(g_prefix); Emit("INFO names2-no-policy status="); EmitHex((DWORD)status); Emit(" LsaLookupNames="); EmitHex((DWORD)olderStatus); Emit("\n");
    Check(status < 0 && status == olderStatus && sids == NULL, "names2-no-policy", NULL, (DWORD)status);
}

/* "/server \\COMPUTER NAME ...": `rest` begins with the computer. */
static void ShowServersAnswer(WCHAR *rest)
{
    TEST_LSA_OBJECT_ATTRIBUTES attributes;
    TEST_LSA_STRING server, names[16];
    TEST_LSA_REFERENCED_DOMAIN_LIST *domains = NULL;
    TEST_LSA_TRANSLATED_SID2 *sids = NULL;
    HANDLE policy = NULL;
    NTSTATUS status;
    DWORD i, count = 0;
    WCHAR *word[17];

    while (count < 17 && *rest != 0) {
        while (*rest == ' ') *rest++ = 0;
        if (*rest != 0) word[count++] = rest;
        while (*rest != 0 && *rest != ' ') rest++;
    }
    if (count < 2) return;
    for (i = 0; i < sizeof(attributes); i++) ((BYTE *)&attributes)[i] = 0;
    attributes.Length = sizeof(attributes);
    SetString(&server, word[0]);
    for (i = 1; i < count; i++) SetString(&names[i - 1], word[i]);
    status = pLsaOpenPolicy(&server, &attributes, POLICY_LOOKUP_NAMES_, &policy);
    Emit(g_prefix); Emit("INFO server ["); EmitWide(word[0]); Emit("] policy="); EmitHex((DWORD)status); Emit("\n");
    if (status != STATUS_SUCCESS_) return;
    status = pLsaLookupNames2(policy, 0, count - 1, names, &domains, &sids);
    ShowLookup("server", status, count - 1, names, domains, sids);
    if (domains != NULL) pLsaFreeMemory(domains);
    if (sids != NULL) pLsaFreeMemory(sids);
    pLsaClose(policy);
}

static void TestLsaLookups(void)
{
    static const WCHAR *names[] = { L"LocalService", L"NetworkService", L"NT AUTHORITY\\LOCAL SERVICE" };
    static const DWORD  relativeIds[] = { 19, 20, 19 };
    TEST_LSA_OBJECT_ATTRIBUTES attributes;
    HANDLE policy = NULL;
    NTSTATUS status;
    DWORD i;
    BYTE *bytes = (BYTE *)&attributes;
    for (i = 0; i < sizeof(attributes); i++) bytes[i] = 0;
    attributes.Length = sizeof(attributes);
    status = pLsaOpenPolicy(NULL, &attributes, POLICY_LOOKUP_NAMES_, &policy);
    Check(status == STATUS_SUCCESS_, "lsa-open-policy", NULL, (DWORD)status);
    if (status != STATUS_SUCCESS_) return;

    for (i = 0; i < 3; i++) {
        TEST_LSA_STRING name;
        TEST_LSA_REFERENCED_DOMAIN_LIST *domains = NULL;
        TEST_LSA_TRANSLATED_SID *translated = NULL;
        char subject[64];
        BOOL good = FALSE;
        NarrowCopy(subject, names[i]);
        name.Buffer = (WCHAR *)names[i];
        name.Length = (USHORT)(WideLength(names[i]) * sizeof(WCHAR));
        name.MaximumLength = name.Length;
        status = pLsaLookupNames(policy, 1, &name, &domains, &translated);
        Emit(g_prefix); Emit("INFO lsa-names ["); Emit(subject); Emit("] status="); EmitHex((DWORD)status);
        if (status == STATUS_SUCCESS_ && translated != NULL && domains != NULL) {
            Emit(" use="); EmitUnsigned(translated[0].Use); Emit(" rid="); EmitUnsigned(translated[0].RelativeId);
            Emit(" index="); EmitUnsigned((DWORD)translated[0].DomainIndex);
            if (translated[0].DomainIndex >= 0 && (ULONG)translated[0].DomainIndex < domains->Entries) {
                TEST_LSA_TRUST_INFORMATION *domain = &domains->Domains[translated[0].DomainIndex];
                Emit(" domain-sid="); EmitSid((const BYTE *)domain->Sid);
                good = translated[0].Use == SID_TYPE_WELL_KNOWN_GROUP_ &&
                       translated[0].RelativeId == relativeIds[i] &&
                       ((const BYTE *)domain->Sid)[1] == 0 && ((const BYTE *)domain->Sid)[7] == 5;
            }
        }
        Emit("\n");
        Check(good, "lsa-names", subject, (DWORD)status);
        if (domains != NULL) pLsaFreeMemory(domains);
        if (translated != NULL) pLsaFreeMemory(translated);
    }

    for (i = 19; i <= 20; i++) {
        BYTE sid[12];
        PVOID sidList[1];
        TEST_LSA_REFERENCED_DOMAIN_LIST *domains = NULL;
        TEST_LSA_TRANSLATED_NAME *translated = NULL;
        const char *subject = (i == 19) ? "S-1-5-19" : "S-1-5-20";
        BOOL good = FALSE;
        BuildServiceSid(sid, i);
        sidList[0] = sid;
        status = pLsaLookupSids(policy, 1, sidList, &domains, &translated);
        Emit(g_prefix); Emit("INFO lsa-sids ["); Emit(subject); Emit("] status="); EmitHex((DWORD)status);
        if (status == STATUS_SUCCESS_ && translated != NULL) {
            WCHAR name[64];
            DWORD length = translated[0].Name.Length / sizeof(WCHAR), k;
            if (length > 63) length = 63;
            for (k = 0; k < length; k++) name[k] = translated[0].Name.Buffer[k];
            name[length] = 0;
            Emit(" use="); EmitUnsigned(translated[0].Use); Emit(" name="); EmitWide(name);
            good = translated[0].Use == SID_TYPE_WELL_KNOWN_GROUP_ &&
                   WideEqual(name, i == 19 ? L"LOCAL SERVICE" : L"NETWORK SERVICE");
        }
        Emit("\n");
        Check(good, "lsa-sids", subject, (DWORD)status);
        if (domains != NULL) pLsaFreeMemory(domains);
        if (translated != NULL) pLsaFreeMemory(translated);
    }
    TestLsaMixedBatches(policy);
    TestLookupNames2(policy);
    pLsaClose(policy);
}

/*---------------------------------------------------------------------------
  5. The RPC runtime resolving a server account for mutual authentication.
  A local binding to an endpoint nobody listens on, set up exactly as WPF 4's
  font cache client sets up its binding: the call must get as far as the
  connection attempt -- Windows XP answers RPC_S_NOT_LISTENING for the
  missing endpoint -- not stop at the account name (ERROR_NONE_MAPPED). An
  unknown account stops at the name on Windows XP too.
---------------------------------------------------------------------------*/
static void TestRpcServerPrincipal(const WCHAR *principal, DWORD expected)
{
    static const WCHAR protocolSequence[] = L"ncalrpc";
    static const WCHAR endpoint[] = L"ExAcctNameTestNoSuchEndpoint";
    WCHAR *stringBinding = NULL;
    PVOID binding = NULL;
    TEST_RPC_SECURITY_QOS qualityOfService;
    LONG status, listening = -1;
    char subject[64];
    NarrowCopy(subject, principal);

    status = pRpcStringBindingComposeW(NULL, protocolSequence, NULL, endpoint, NULL, &stringBinding);
    if (status == 0) status = pRpcBindingFromStringBindingW(stringBinding, &binding);
    if (status == 0) {
        qualityOfService.Version           = 1;
        qualityOfService.Capabilities      = RPC_C_QOS_CAPABILITIES_MUTUAL_AUTH_;
        qualityOfService.IdentityTracking  = RPC_C_QOS_IDENTITY_DYNAMIC_;
        qualityOfService.ImpersonationType = RPC_C_IMP_LEVEL_IDENTIFY_;
        status = pRpcBindingSetAuthInfoExW(binding, principal, RPC_C_AUTHN_LEVEL_PKT_PRIVACY_,
                                           RPC_C_AUTHN_WINNT_, NULL, 0, &qualityOfService);
        if (status == 0) listening = pRpcMgmtIsServerListening(binding);
    }
    Emit(g_prefix); Emit("INFO rpc-principal ["); Emit(subject); Emit("] setauth=");
    EmitUnsigned((DWORD)status); Emit(" listening="); EmitUnsigned((DWORD)listening); Emit("\n");
    Check(status == 0 && (DWORD)listening == expected, "rpc-principal", subject, (DWORD)listening);
    if (binding != NULL) pRpcBindingFree(&binding);
    if (stringBinding != NULL) pRpcStringFreeW(&stringBinding);
}

/*---------------------------------------------------------------------------
  Entry point.
---------------------------------------------------------------------------*/
/* What follows "/server " on the command line, or NULL. */
static WCHAR *AfterServerOption(WCHAR *commandLine)
{
    static const WCHAR option[] = L" /server ";
    DWORD i;
    for (; *commandLine != 0; commandLine++) {
        for (i = 0; option[i] != 0 && commandLine[i] == option[i]; i++) { }
        if (option[i] == 0) return commandLine + i;
    }
    return NULL;
}

void start(void)
{
    WCHAR *serverName;
    static const WCHAR advapiName[] = L"advapi32.dll";
    static const WCHAR rpcName[]    = L"rpcrt4.dll";
    HMODULE advapi = LoadLibraryW(advapiName);
    HMODULE rpc    = LoadLibraryW(rpcName);

    pLookupAccountNameW = (PFN_LookupAccountNameW)GetProcAddress(advapi, "LookupAccountNameW");
    pLookupAccountNameA = (PFN_LookupAccountNameA)GetProcAddress(advapi, "LookupAccountNameA");
    pLookupAccountSidW  = (PFN_LookupAccountSidW)GetProcAddress(advapi, "LookupAccountSidW");
    pLookupAccountSidA  = (PFN_LookupAccountSidA)GetProcAddress(advapi, "LookupAccountSidA");
    pLsaOpenPolicy      = (PFN_LsaOpenPolicy)GetProcAddress(advapi, "LsaOpenPolicy");
    pLsaLookupNames     = (PFN_LsaLookupNames)GetProcAddress(advapi, "LsaLookupNames");
    pLsaLookupNames2    = (PFN_LsaLookupNames2)GetProcAddress(advapi, "LsaLookupNames2");
    pLsaLookupSids      = (PFN_LsaLookupSids)GetProcAddress(advapi, "LsaLookupSids");
    pLsaFreeMemory      = (PFN_LsaFreeMemory)GetProcAddress(advapi, "LsaFreeMemory");
    pLsaClose           = (PFN_LsaClose)GetProcAddress(advapi, "LsaClose");
    pRpcStringBindingComposeW     = (PFN_RpcStringBindingComposeW)GetProcAddress(rpc, "RpcStringBindingComposeW");
    pRpcBindingFromStringBindingW = (PFN_RpcBindingFromStringBindingW)GetProcAddress(rpc, "RpcBindingFromStringBindingW");
    pRpcBindingSetAuthInfoExW     = (PFN_RpcBindingSetAuthInfoExW)GetProcAddress(rpc, "RpcBindingSetAuthInfoExW");
    pRpcMgmtIsServerListening     = (PFN_RpcMgmtIsServerListening)GetProcAddress(rpc, "RpcMgmtIsServerListening");
    pRpcBindingFree               = (PFN_RpcBindingFree)GetProcAddress(rpc, "RpcBindingFree");
    pRpcStringFreeW               = (PFN_RpcStringFreeW)GetProcAddress(rpc, "RpcStringFreeW");

    if (pLookupAccountNameW == NULL || pLookupAccountNameA == NULL || pLookupAccountSidW == NULL ||
        pLookupAccountSidA == NULL || pLsaOpenPolicy == NULL || pLsaLookupNames == NULL ||
        pLsaLookupNames2 == NULL || pLsaLookupSids == NULL || pLsaFreeMemory == NULL || pLsaClose == NULL ||
        pRpcStringBindingComposeW == NULL || pRpcBindingFromStringBindingW == NULL ||
        pRpcBindingSetAuthInfoExW == NULL || pRpcMgmtIsServerListening == NULL ||
        pRpcBindingFree == NULL || pRpcStringFreeW == NULL) {
        Check(FALSE, "imports", NULL, 0);
    } else if ((serverName = AfterServerOption(GetCommandLineW())) != NULL) {
        ShowServersAnswer(serverName);
    } else {
        LearnAuthorityName();
        TestLookupAccountName();
        TestLookupAccountSid();
        TestLsaLookups();
        TestRpcServerPrincipal(L"LocalService",   RPC_S_NOT_LISTENING_);
        TestRpcServerPrincipal(L"NetworkService", RPC_S_NOT_LISTENING_);
        TestRpcServerPrincipal(L"ExNoSuchServiceAccount", ERROR_NONE_MAPPED_);
    }

    Emit(g_prefix); Emit("RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
