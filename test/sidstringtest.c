/*===========================================================================
  sidstringtest.c -- SIDSTR.EXE: on-target test of ConvertStringSidToSidW and
                     ConvertStringSidToSidA as Windows XP's advapi32 answers
                     them (ExAdvapi's exadvapi_sidstring.c through the
                     augmented advapi32 on Windows 2000).

  Windows XP reads the SDDL two-letter SID strings ("WD", "BA", "SY", ... 38
  of them, LS / NS / RD / NO among them) as well as the numeric form
  ("S-1-5-32-544"); Windows 2000's conversion reads the numeric form only.
  Supermium 150 converts "WD" at start-up and stopped on its check that the
  conversion worked. The answers below are Windows XP SP3's, taken on XP
  (the same program run there passes every check):

    well-known      every alias whose SID is fixed (WD, BA, SY, LS, NS, RD,
                    NO, RU, ED, ...): its SID; the two letters in any case;
    machine         LA / LG: this machine's account domain SID + 500 / 501
                    (LsaQueryInformationPolicy, PolicyAccountDomainInformation);
    domain          DA, DG, DU, DD, DC, CA, RS, PA: the primary domain's SID +
                    its relative ID when the machine is in a domain, else
                    ERROR_INVALID_SID; SA / EA (the forest root's) likewise;
    refused         letters XP does not know (WR, OW, AC, the integrity
                    labels, ...), more than the two letters ("WDX", "WD "),
                    a leading space: ERROR_INVALID_SID, *Sid untouched;
    numeric         the numeric form's answers, quirks included (a hex
                    authority, leading zeros, "S-1-5-18 " refused with *Sid
                    set to NULL);
    contract        the last error 0 on success, ERROR_INVALID_PARAMETER for a
                    NULL argument, the SID a LocalAlloc block of its length;
                    the A form; four threads converting at once.

  "SIDSTR: RESULT pass=<n> fail=<m>" ends the output (exit code: failures).
  Console and COM1.
===========================================================================*/
#include "excore.h"

typedef PVOID PSID;
typedef BOOL (WINAPI *PFN_ConvertStringSidToSidW)(LPCWSTR stringSid, PSID *sid);
typedef BOOL (WINAPI *PFN_ConvertStringSidToSidA)(LPCSTR stringSid, PSID *sid);
typedef BOOL (WINAPI *PFN_ConvertSidToStringSidW)(PSID sid, LPWSTR *stringSid);
typedef LONG (WINAPI *PFN_LsaOpenPolicy)(PVOID system, PVOID attributes, ULONG access, PVOID *policy);
typedef LONG (WINAPI *PFN_LsaQueryInformationPolicy)(PVOID policy, ULONG informationClass, PVOID *buffer);
typedef LONG (WINAPI *PFN_LsaFreeMemory)(PVOID buffer);
typedef LONG (WINAPI *PFN_LsaClose)(PVOID policy);

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID);
__declspec(dllimport) SIZE_T  WINAPI LocalSize(PVOID);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, DWORD (WINAPI *)(PVOID), PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD, const HANDLE *, BOOL, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeThread(HANDLE, PDWORD);
__declspec(dllimport) BOOL    WINAPI IsValidSid(PSID);
__declspec(dllimport) DWORD   WINAPI GetLengthSid(PSID);
__declspec(dllimport) BOOL    WINAPI EqualSid(PSID, PSID);

#define ERROR_INVALID_PARAMETER_  87UL
#define ERROR_INVALID_SID_        1337UL
#define LAST_ERROR_SENTINEL       0xDEADBEEFUL
#define UNTOUCHED_SID             ((PSID)(ULONG_PTR)0x12345678)
#define POLICY_VIEW_LOCAL_INFORMATION_   1UL
#define POLICY_ACCOUNT_DOMAIN_INFORMATION_ 5UL
#define POLICY_DNS_DOMAIN_INFORMATION_   12UL
#define THREAD_COUNT              4
#define CONVERSIONS_PER_THREAD    150

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime).
---------------------------------------------------------------------------*/
static char  g_line[400];
static DWORD g_lineLength;
static int   g_passed, g_failed;

static void FlushLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), g_line, g_lineLength, &written, NULL);
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(serialPort, 0x40000000 /* GENERIC_WRITE */, 0, NULL, 3 /* OPEN_EXISTING */, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_line, g_lineLength, &written, NULL);
        CloseHandle(port);
    }
    g_lineLength = 0;
}

static void Put(const char *text)
{
    while (*text && g_lineLength < sizeof(g_line) - 3) g_line[g_lineLength++] = *text++;
}

static void PutWide(const WCHAR *text)
{
    while (text != NULL && *text && g_lineLength < sizeof(g_line) - 3) {
        g_line[g_lineLength++] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        text++;
    }
}

static void PutDecimal(DWORD value)
{
    char digits[12]; int k = 11;
    digits[k] = 0;
    do { digits[--k] = (char)('0' + value % 10); value /= 10; } while (value);
    Put(digits + k);
}

static void EndLine(void) { Put("\r\n"); FlushLine(); }

static void Report(BOOL ok, const char *what, const WCHAR *input, const char *detail)
{
    if (ok) g_passed++; else g_failed++;
    Put(ok ? "SIDSTR: PASS " : "SIDSTR: FAIL ");
    Put(what);
    if (input != NULL) { Put(" \""); PutWide(input); Put("\""); }
    if (detail != NULL && *detail) { Put(" "); Put(detail); }
    EndLine();
}

/*---------------------------------------------------------------------------
  The functions under test and the references.
---------------------------------------------------------------------------*/
static PFN_ConvertStringSidToSidW g_toSidW;
static PFN_ConvertStringSidToSidA g_toSidA;
static PFN_ConvertSidToStringSidW g_toStringW;
static BYTE g_accountDomainSid[68], g_primaryDomainSid[68];
static BOOL g_haveAccountDomain, g_havePrimaryDomain;

static BOOL WideEqual(const WCHAR *left, const WCHAR *right)
{
    while (*left && *left == *right) { left++; right++; }
    return *left == *right;
}

static void CopySidBytes(BYTE *destination, PSID source)
{
    DWORD bytes = GetLengthSid(source), index;
    for (index = 0; index < bytes && index < 68; index++) destination[index] = ((BYTE *)source)[index];
}

/* This machine's account domain and primary domain, as LSA knows them. */
static void ReadDomainSids(void)
{
    static const WCHAR advapiName[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    HMODULE advapi = LoadLibraryW(advapiName);
    PFN_LsaOpenPolicy openPolicy = (PFN_LsaOpenPolicy)GetProcAddress(advapi, "LsaOpenPolicy");
    PFN_LsaQueryInformationPolicy query = (PFN_LsaQueryInformationPolicy)GetProcAddress(advapi,
                                                                                       "LsaQueryInformationPolicy");
    PFN_LsaFreeMemory freeMemory = (PFN_LsaFreeMemory)GetProcAddress(advapi, "LsaFreeMemory");
    PFN_LsaClose closePolicy = (PFN_LsaClose)GetProcAddress(advapi, "LsaClose");
    ULONG attributes[6];                                               /* LSA_OBJECT_ATTRIBUTES */
    PVOID policy, information;
    int field;

    for (field = 0; field < 6; field++) attributes[field] = 0;
    attributes[0] = sizeof(attributes);

    if (openPolicy == NULL || query == NULL || openPolicy(NULL, attributes, POLICY_VIEW_LOCAL_INFORMATION_,
                                                          &policy) < 0)
        return;
    if (query(policy, POLICY_ACCOUNT_DOMAIN_INFORMATION_, &information) >= 0) {
        PSID domainSid = *(PSID *)((BYTE *)information + 8);                /* DomainSid */
        if (domainSid != NULL && IsValidSid(domainSid)) { CopySidBytes(g_accountDomainSid, domainSid); g_haveAccountDomain = TRUE; }
        freeMemory(information);
    }
    if (query(policy, POLICY_DNS_DOMAIN_INFORMATION_, &information) >= 0) {
        PSID domainSid = *(PSID *)((BYTE *)information + 0x28);             /* Sid */
        if (domainSid != NULL && IsValidSid(domainSid)) { CopySidBytes(g_primaryDomainSid, domainSid); g_havePrimaryDomain = TRUE; }
        freeMemory(information);
    }
    closePolicy(policy);
}

/* A domain SID with one more sub-authority, as text. */
static BOOL RelativeSidText(const BYTE *domainSid, DWORD relativeId, WCHAR *text, int capacity)
{
    BYTE sid[72];
    DWORD bytes = GetLengthSid((PSID)domainSid), index;
    LPWSTR converted = NULL;
    int length = 0;
    for (index = 0; index < bytes; index++) sid[index] = domainSid[index];
    *(DWORD *)(sid + 8 + 4 * sid[1]) = relativeId;
    sid[1]++;
    if (!g_toStringW(sid, &converted)) return FALSE;
    while (converted[length] && length < capacity - 1) { text[length] = converted[length]; length++; }
    text[length] = 0;
    LocalFree(converted);
    return TRUE;
}

/*---------------------------------------------------------------------------
  One conversion and its expected answer: expected == NULL means refused with
  expectedError and *Sid left as it was (or set to NULL when nullOnFailure).
---------------------------------------------------------------------------*/
static void ExpectW(const WCHAR *input, const WCHAR *expected, DWORD expectedError, BOOL nullOnFailure,
                    const char *what)
{
    PSID sid = UNTOUCHED_SID;
    LPWSTR text = NULL;
    BOOL converted, ok;
    DWORD error;

    SetLastError(LAST_ERROR_SENTINEL);
    converted = g_toSidW(input, &sid);
    error = GetLastError();
    if (converted && sid != NULL && sid != UNTOUCHED_SID && IsValidSid(sid)) g_toStringW(sid, &text);
    if (expected != NULL)
        ok = converted && text != NULL && WideEqual(text, expected) && error == 0 &&
             LocalSize(sid) >= GetLengthSid(sid);
    else
        ok = !converted && error == expectedError && (nullOnFailure ? sid == NULL : sid == UNTOUCHED_SID);

    if (ok) g_passed++; else g_failed++;
    Put(ok ? "SIDSTR: PASS " : "SIDSTR: FAIL "); Put(what); Put(" \""); PutWide(input); Put("\"");
    if (!ok) {
        Put(" -> ");
        if (converted) { Put("converted to "); PutWide(text); }
        else { Put("refused, error "); PutDecimal(error); }
        Put(sid == UNTOUCHED_SID ? " (sid untouched)" : sid == NULL ? " (sid NULL)" : "");
        Put(" last error "); PutDecimal(error);
    }
    EndLine();
    if (text != NULL) LocalFree(text);
    if (converted && sid != NULL && sid != UNTOUCHED_SID && LocalFree(sid) != NULL)
        Report(FALSE, "the SID is a LocalAlloc block", input, NULL);
}

/*---------------------------------------------------------------------------
  Threads converting at once.
---------------------------------------------------------------------------*/
static DWORD WINAPI ConvertMany(PVOID parameter)
{
    static const WCHAR *const inputs[] = { L"WD", L"LA", L"SY", L"NS", L"BA", L"S-1-5-32-555" };
    DWORD failures = 0, round;
    (void)parameter;
    for (round = 0; round < CONVERSIONS_PER_THREAD; round++) {
        const WCHAR *input = inputs[round % (sizeof(inputs) / sizeof(inputs[0]))];
        PSID sid = NULL;
        if (input[0] == 'L' && !g_haveAccountDomain) continue;
        if (!g_toSidW(input, &sid) || sid == NULL || !IsValidSid(sid)) failures++;
        if (sid != NULL) LocalFree(sid);
    }
    return failures;
}

void __stdcall start(void)
{
    static const WCHAR advapiName[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    static const struct { const WCHAR *letters; const WCHAR *sid; } wellKnown[] = {
        { L"WD", L"S-1-1-0" },        { L"BA", L"S-1-5-32-544" },   { L"SY", L"S-1-5-18" },
        { L"AU", L"S-1-5-11" },       { L"BU", L"S-1-5-32-545" },   { L"BG", L"S-1-5-32-546" },
        { L"PU", L"S-1-5-32-547" },   { L"CO", L"S-1-3-0" },        { L"CG", L"S-1-3-1" },
        { L"PS", L"S-1-5-10" },       { L"IU", L"S-1-5-4" },        { L"NU", L"S-1-5-2" },
        { L"SU", L"S-1-5-6" },        { L"RC", L"S-1-5-12" },       { L"AN", L"S-1-5-7" },
        { L"LS", L"S-1-5-19" },       { L"NS", L"S-1-5-20" },       { L"RD", L"S-1-5-32-555" },
        { L"NO", L"S-1-5-32-556" },   { L"RU", L"S-1-5-32-554" },   { L"RE", L"S-1-5-32-552" },
        { L"AO", L"S-1-5-32-548" },   { L"BO", L"S-1-5-32-551" },   { L"PO", L"S-1-5-32-550" },
        { L"SO", L"S-1-5-32-549" },   { L"ED", L"S-1-5-9" },
        { L"wd", L"S-1-1-0" },        { L"Wd", L"S-1-1-0" },        { L"bA", L"S-1-5-32-544" },
        { L"ls", L"S-1-5-19" },
    };
    static const struct { const WCHAR *letters; DWORD relativeId; } domainRelative[] = {
        { L"DA", 512 }, { L"DG", 514 }, { L"DU", 513 }, { L"DD", 516 }, { L"DC", 515 }, { L"CA", 517 },
        { L"RS", 553 }, { L"PA", 520 },
    };
    static const WCHAR *const refused[] = {
        L"WR", L"OW", L"AC", L"LW", L"ME", L"HI", L"SI", L"ER", L"IS", L"CY", L"MU", L"LU", L"RO", L"CD",
        L"XX", L"WDX", L"WD ", L" WD", L"BA1", L"W", L"", L"S", L"S-", L"S-1", L"S-1-", L"S-1-5",
        L"S-1-5-18-", L"S-1-5--18", L"S-1-5-+18", L"S-1-5- 18",
    };
    static const struct { const WCHAR *input; const WCHAR *sid; } numeric[] = {
        { L"S-1-1-0", L"S-1-1-0" },              { L"S-1-5-32-544", L"S-1-5-32-544" },
        { L"s-1-5-18", L"S-1-5-18" },            { L"S-1-0x5-18", L"S-1-5-18" },
        { L"S-1-0X000000000005-18", L"S-1-5-18" }, { L"S-1-5-21-1-2-3-500", L"S-1-5-21-1-2-3-500" },
        { L"S-01-5-18", L"S-1-5-18" },           { L"S-1-05-018", L"S-1-5-18" },
        { L"S-1-5-0x12", L"S-1-5-18" },          { L"S-1-16-4096", L"S-1-16-4096" },
        { L"S-1-15-2-1", L"S-1-15-2-1" },
    };
    HMODULE advapi = LoadLibraryW(advapiName);
    WCHAR expected[160];
    HANDLE threads[THREAD_COUNT];
    DWORD index;

    g_toSidW = (PFN_ConvertStringSidToSidW)GetProcAddress(advapi, "ConvertStringSidToSidW");
    g_toSidA = (PFN_ConvertStringSidToSidA)GetProcAddress(advapi, "ConvertStringSidToSidA");
    g_toStringW = (PFN_ConvertSidToStringSidW)GetProcAddress(advapi, "ConvertSidToStringSidW");
    Put("SIDSTR: START"); EndLine();
    if (g_toSidW == NULL || g_toSidA == NULL || g_toStringW == NULL) {
        Report(FALSE, "advapi32 exports the conversions", NULL, NULL);
        ExitProcess(1);
    }
    ReadDomainSids();
    Put("SIDSTR: account domain "); Put(g_haveAccountDomain ? "known" : "unknown");
    Put(", primary domain "); Put(g_havePrimaryDomain ? "known" : "none (not in a domain)"); EndLine();

    for (index = 0; index < sizeof(wellKnown) / sizeof(wellKnown[0]); index++)
        ExpectW(wellKnown[index].letters, wellKnown[index].sid, 0, FALSE, "well-known");

    if (g_haveAccountDomain) {
        RelativeSidText(g_accountDomainSid, 500, expected, 160);
        ExpectW(L"LA", expected, 0, FALSE, "machine");
        RelativeSidText(g_accountDomainSid, 501, expected, 160);
        ExpectW(L"lg", expected, 0, FALSE, "machine");
    } else {
        Report(FALSE, "this machine's account domain SID is known", NULL, NULL);
    }

    for (index = 0; index < sizeof(domainRelative) / sizeof(domainRelative[0]); index++) {
        if (g_havePrimaryDomain) {
            RelativeSidText(g_primaryDomainSid, domainRelative[index].relativeId, expected, 160);
            ExpectW(domainRelative[index].letters, expected, 0, FALSE, "domain");
        } else {
            ExpectW(domainRelative[index].letters, NULL, ERROR_INVALID_SID_, FALSE, "domain (none)");
        }
    }
    if (!g_havePrimaryDomain) {
        ExpectW(L"SA", NULL, ERROR_INVALID_SID_, FALSE, "forest root (none)");
        ExpectW(L"EA", NULL, ERROR_INVALID_SID_, FALSE, "forest root (none)");
    }

    for (index = 0; index < sizeof(refused) / sizeof(refused[0]); index++)
        ExpectW(refused[index], NULL, ERROR_INVALID_SID_, FALSE, "refused");
    ExpectW(L"S-1-5-18 ", NULL, ERROR_INVALID_SID_, TRUE, "refused, the SID freed");

    for (index = 0; index < sizeof(numeric) / sizeof(numeric[0]); index++)
        ExpectW(numeric[index].input, numeric[index].sid, 0, FALSE, "numeric");

    {   /* NULL arguments */
        PSID sid = UNTOUCHED_SID;
        BOOL converted;
        SetLastError(LAST_ERROR_SENTINEL);
        converted = g_toSidW(NULL, &sid);
        Report(!converted && GetLastError() == ERROR_INVALID_PARAMETER_ && sid == UNTOUCHED_SID,
               "a NULL string: ERROR_INVALID_PARAMETER", NULL, NULL);
        SetLastError(LAST_ERROR_SENTINEL);
        converted = g_toSidW(L"WD", NULL);
        Report(!converted && GetLastError() == ERROR_INVALID_PARAMETER_, "a NULL out pointer: ERROR_INVALID_PARAMETER",
               NULL, NULL);
        SetLastError(LAST_ERROR_SENTINEL);
        converted = g_toSidA(NULL, &sid);
        Report(!converted && GetLastError() == ERROR_INVALID_PARAMETER_, "A: a NULL string: ERROR_INVALID_PARAMETER",
               NULL, NULL);
    }
    {   /* the A form */
        PSID sid = NULL;
        LPWSTR text = NULL;
        BOOL converted;
        SetLastError(LAST_ERROR_SENTINEL);
        converted = g_toSidA("Wd", &sid);
        Report(converted && GetLastError() == 0 && g_toStringW(sid, &text) && WideEqual(text, L"S-1-1-0"),
               "A: \"Wd\" is S-1-1-0, last error 0", NULL, NULL);
        if (text) LocalFree(text);
        if (sid) LocalFree(sid);
        sid = NULL; text = NULL;
        converted = g_toSidA("S-1-5-19", &sid);
        Report(converted && g_toStringW(sid, &text) && WideEqual(text, L"S-1-5-19"), "A: \"S-1-5-19\"", NULL, NULL);
        if (text) LocalFree(text);
        if (sid) LocalFree(sid);
        sid = UNTOUCHED_SID;
        SetLastError(LAST_ERROR_SENTINEL);
        converted = g_toSidA("WDX", &sid);
        Report(!converted && GetLastError() == ERROR_INVALID_SID_ && sid == UNTOUCHED_SID,
               "A: \"WDX\" refused, ERROR_INVALID_SID", NULL, NULL);
    }
    {   /* threads at once */
        DWORD threadId, totalFailures = 0;
        for (index = 0; index < THREAD_COUNT; index++)
            threads[index] = CreateThread(NULL, 0, ConvertMany, NULL, 0, &threadId);
        WaitForMultipleObjects(THREAD_COUNT, threads, TRUE, 120000);
        for (index = 0; index < THREAD_COUNT; index++) {
            DWORD failures = 1;
            GetExitCodeThread(threads[index], &failures);
            totalFailures += failures;
            CloseHandle(threads[index]);
        }
        Report(totalFailures == 0, "four threads converting at once", NULL, NULL);
    }

    Put("SIDSTR: RESULT pass="); PutDecimal((DWORD)g_passed);
    Put(" fail="); PutDecimal((DWORD)g_failed); EndLine();
    ExitProcess((UINT)g_failed);
}
