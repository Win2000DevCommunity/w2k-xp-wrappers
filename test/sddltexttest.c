/*===========================================================================
  sddltexttest.c -- SDDLTXT.EXE: on-target test of the text form of security
                    descriptors, as Windows XP's advapi32 converts it
                    (ExAdvapi's exadvapi_sddl.c through the augmented advapi32
                    on Windows 2000).

      ConvertStringSecurityDescriptorToSecurityDescriptorW / A
      ConvertSecurityDescriptorToStringSecurityDescriptorW / A

  Every text of the table is converted to a descriptor and the descriptor back
  to text; the error, the bytes of the descriptor, the text and its length are
  compared with Windows XP SP3's, which are in sddltexttest_answers.h: the same
  program, started with the argument "answers", wrote them on Windows XP. So the
  table holds no opinion about what is right, and the program passes on Windows
  XP by construction.

  Besides the table:
    parts       only the parts that are asked for are written;
    lists       a list that is there but NULL, an entry no text has;
    arguments   NULL pointers, another revision, no part asked for;
    ANSI        the same answers in ANSI, and the length XP gives there;
    threads     four threads converting at once.

  "SDDLTXT: RESULT pass=<n> fail=<m>" ends the output (exit code: failures).
  Console and COM1.
===========================================================================*/
#include "excore.h"

typedef PVOID PSID;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, DWORD (WINAPI *)(PVOID), PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD, const HANDLE *, BOOL, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeThread(HANDLE, PDWORD);
__declspec(dllimport) BOOL    WINAPI InitializeSecurityDescriptor(PVOID, DWORD);
__declspec(dllimport) BOOL    WINAPI SetSecurityDescriptorDacl(PVOID, BOOL, PVOID, BOOL);

typedef BOOL (WINAPI *PFN_TEXT_TO_DESCRIPTOR_W)(LPCWSTR text, DWORD revision, PVOID *descriptor, DWORD *bytes);
typedef BOOL (WINAPI *PFN_TEXT_TO_DESCRIPTOR_A)(LPCSTR text, DWORD revision, PVOID *descriptor, DWORD *bytes);
typedef BOOL (WINAPI *PFN_DESCRIPTOR_TO_TEXT_W)(PVOID descriptor, DWORD revision, DWORD information, LPWSTR *text, DWORD *length);
typedef BOOL (WINAPI *PFN_DESCRIPTOR_TO_TEXT_A)(PVOID descriptor, DWORD revision, DWORD information, LPSTR *text, DWORD *length);

#define REVISION_1              1UL
#define OWNER_PART              1UL
#define GROUP_PART              2UL
#define DACL_PART               4UL
#define SACL_PART               8UL
#define ALL_PARTS               15UL
#define ERROR_UNKNOWN_REVISION_ 1305UL
#define ERROR_INVALID_ACL_      1336UL
#define LAST_ERROR_SENTINEL     0xDEADBEEFUL
#define THREAD_COUNT            4
#define ROUNDS_PER_THREAD       25

/*---------------------------------------------------------------------------
  The texts. Blanks, letters in either case and the mistakes are on purpose.
---------------------------------------------------------------------------*/
static const char *const kTexts[] = {
    /* whole descriptors, among them those of programs made for Windows XP */
    "O:BAG:SYD:(A;;GA;;;WD)",
    "D:P(A;;GA;;;LS)(A;;GR;;;NS)",
    "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGWGXSD;;;LS)",
    "D:PAI(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)(A;OICI;KA;;;S-1-5-20)(A;OICI;KR;;;WD)",
    "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;SDGRGW;;;S-1-5-20)(A;OICI;GR;;;WD)",
    "O:S-1-5-32-544G:S-1-5-18D:(D;;GA;;;AN)S:(AU;SAFA;GW;;;WD)",
    "O:LSG:NSD:AR(A;;RC;;;RD)S:ARAIP(AU;FA;0xf0000;;;NO)",
    "S:(AU;FA;WD;;;WD)D:(A;;GA;;;BA)G:BAO:SY",
    /* lists without entries, and nothing at all */
    "", " ", "D:", "S:", "D:P", "D:AI", "D:ARAI", "D:PARAI", "S:P", "S:AIAR", "D:S:", "D:PS:AI", "O:BA", "G:BA", "O:BAG:BA", "D:P   ",
    /* flags of an entry, rights by name */
    "D:(A;CI;GA;;;WD)(A;OI;GA;;;WD)(A;NP;GA;;;WD)(A;IO;GA;;;WD)(A;ID;GA;;;WD)(A;CIOINPIOID;GA;;;WD)",
    "S:(AU;SA;GA;;;WD)(AU;FA;GA;;;WD)(AU;CIOISAFA;GA;;;WD)(AU;;GA;;;WD)",
    "D:(A;;FA;;;BA)(A;;FR;;;BA)(A;;FW;;;BA)(A;;FX;;;BA)(A;;KA;;;BA)(A;;KR;;;BA)(A;;KW;;;BA)(A;;KX;;;BA)",
    "D:(A;;RPWPCCDCLCSWLODTCR;;;AU)(A;;RCWDWOSD;;;AU)(A;;GAGRGWGX;;;AU)(A;;FAKA;;;AU)(A;;SDRC;;;AU)",
    /* rights as a number */
    "D:(A;;0x1F01FF;;;WD)(A;;2032127;;;WD)(A;;017;;;WD)(A;;0x1200a9;;;WD)(A;;0x200;;;WD)(A;;0x80000000;;;WD)",
    "D:(A;;0;;;WD)", "D:(A;;;;;WD)", "D:(A;;0x0;;;WD)", "D:(A;;-1;;;WD)", "D:(A;;+5;;;WD)", "D:(A;;0x123456789;;;WD)", "D:(A;;4294967296;;;WD)",
    "D:(A;;0x;;;WD)", "D:(A;;09;;;WD)", "D:(A;;RP0x10;;;WD)", "D:(A;;0x200RP;;;WD)", "D:(A;;0x10 RP;;;WD)", "D:(A;;0xGA;;;WD)",
    /* entries for object types */
    "D:(OA;;RPWP;bf967aba-0de6-11d0-a285-00aa003049e2;;S-1-5-32-548)(OD;CI;CR;;bf967a86-0de6-11d0-a285-00aa003049e2;WD)",
    "D:(OA;;CC;BF967ABA-0DE6-11D0-A285-00AA003049E2;bf967a86-0de6-11d0-a285-00aa003049e2;AU)(OA;;CC;;;AU)(A;;GA;;;SY)",
    "S:(OU;CIIOSA;WP;f30e3bbe-9ff0-11d1-b603-0000f80367c1;bf967aa5-0de6-11d0-a285-00aa003049e2;WD)(OU;FA;WP;;;WD)",
    "D:(A;;GA;bf967aba-0de6-11d0-a285-00aa003049e2;;WD)",
    /* blanks and letters in either case */
    "D: ( a ; oici ; ga ; ; ; wd )", "D:(a;oici;ga;;;wd)", "D:(A; OI CI;GA;;;WD)", "D:(A;OICI;GR GW;;;WD)", "  O:BA  G:SY  D:(A;;GA;;;WD)  ",
    "D:p ai (A;;GA;;;WD) (A;;GR;;;BU) S:(AU;SA;GA;;;WD)", "o:BA", "d:(A;;GA;;;WD)", "O:ba", "O: BA", "D:(A;;GA;;; WD)", "D:(A;;GA;;;WD )",
    "D:(A;;GA; bf967aba-0de6-11d0-a285-00aa003049e2;;WD)", "D:(OA;;GA;bf967aba-0de6-11d0-a285-00aa003049e2 ;;WD)",
    /* users and groups in letters */
    "O:AOG:BO", "O:POG:SO", "O:REG:AU", "O:PSG:CO", "O:CGG:SY", "O:IUG:NU", "O:SUG:ED", "O:RCG:AN", "O:BAG:BG", "O:BUG:PU", "O:WDG:RU", "O:LSG:NS",
    "O:RDG:NO", "O:LAG:LG", "O:XXG:BA", "O:OWG:BA",
    /* ... and in numbers */
    "O:S-1-1-0", "O:S-1-5-19G:S-1-5-20", "O:S-1-5-32-555G:S-1-5-32-556", "O:S-1-5-21-1-2-3-500G:S-1-5-21-1-2-3-1001", "O:s-1-5-18", "O:S-1-5-18 G:S-1-5-18 ",
    "O:S-1-5-18D:", "O:S-1-0x5-32-544", "O:S-1-5-0x20-0x220", "O:S-1-5", "O:S-1-5-", "O:S-1-5-18x", "O:S-2-5-18", "O:S-1-5-18-", "O:S1-5-18", "O:S-1-3-2-1",
    "D:(A;;GA;;;S-1-5-80-1-2-3-4-5)(A;;GA;;;S-1-16-4096)",
    /* mistakes */
    "X", "X:BA", "OBA", "O", "O:", "O:B", "O:BAO:BA", "G:BAG:BA", "D:(A;;GA;;;WD)D:(A;;GA;;;WD)", "S:S:", "D::", ":", "D:(A;;GA;;;XX)", "D:(A;;GA;;;S-1-5-)",
    "D:(Z;;GA;;;WD)", "D:(A;ZZ;GA;;;WD)", "D:(A;;ZZ;;;WD)", "D:(A;;GA;;WD)", "D:(A;;GA;;;;WD)", "D:(A;;GA;xyz;;WD)", "D:(A;;GA;;xyz;WD)",
    "D:(OA;;GA;bf967aba-0de6-11d0-a285-00aa003049e;;WD)", "D:(OA;;GA;bf967aba-0de6-11d0-a285-00aa003049e22;;WD)", "D:(OA;;GA;bf967aba_0de6-11d0-a285-00aa003049e2;;WD)",
    "D:(AU;FA;GA;;;WD)", "S:(A;;GA;;;WD)", "D:(A;FA;GA;;;WD)", "S:(AL;FA;GA;;;WD)", "S:(OL;FA;GA;;;WD)", "D:(A;;GA;;;WD", "D:(A;;GA;;;WD)x", "D:x(A;;GA;;;WD)",
    "D:()", "D:(A)", "D:A;;GA;;;WD)", "D:((A;;GA;;;WD)", "D:(A;;GA;;;WD)(", "D:(A;;GA;;;WD))", "D:(A;;GA;;;WD)S", "D:(A;;GA;;;WD)S:P:", "D:(A;;GA;;;)",
};
#define TEXT_COUNT (sizeof(kTexts) / sizeof(kTexts[0]))

/* What Windows XP SP3 answers, text by text. */
typedef struct _ANSWER {
    DWORD       error;              /* of the conversion to a descriptor; 0: it worked    */
    DWORD       descriptorBytes;
    DWORD       textLength;         /* what the conversion back says                      */
    const char *text;               /* "": it did not work                                */
} ANSWER;
#include "sddltexttest_answers.h"

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime).
---------------------------------------------------------------------------*/
static char  g_line[1400];
static DWORD g_lineLength;
static int   g_passed, g_failed;

static void FlushLine(void)
{
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD  written;
    int    attempt;

    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), g_line, g_lineLength, &written, NULL);
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(L"COM1", 0x40000000 /* GENERIC_WRITE */, 0, NULL, 3 /* OPEN_EXISTING */, 0, NULL);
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

/* One check; a failed one says what came. */
static void Check(BOOL ok, const char *group, const char *what, DWORD got)
{
    if (ok) { g_passed++; return; }
    g_failed++;
    Put("SDDLTXT: FAIL "); Put(group); Put(" \""); Put(what); Put("\" got "); PutDecimal(got);
    EndLine();
}

/*---------------------------------------------------------------------------
  The functions under test.
---------------------------------------------------------------------------*/
static PFN_TEXT_TO_DESCRIPTOR_W g_toDescriptorW;
static PFN_TEXT_TO_DESCRIPTOR_A g_toDescriptorA;
static PFN_DESCRIPTOR_TO_TEXT_W g_toTextW;
static PFN_DESCRIPTOR_TO_TEXT_A g_toTextA;

static void Widen(const char *text, WCHAR *wide, DWORD capacity)
{
    DWORD index;
    for (index = 0; text[index] != 0 && index < capacity - 1; index++) wide[index] = (WCHAR)(BYTE)text[index];
    wide[index] = 0;
}

static BOOL SameText(const WCHAR *wide, const char *text)
{
    while (*text != 0 && *wide == (WCHAR)(BYTE)*text) { wide++; text++; }
    return *wide == (WCHAR)(BYTE)*text;
}

static BOOL SameNarrowText(const char *first, const char *second)
{
    while (*second != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

/* One text both ways. Returns the first error; the text comes from LocalAlloc. */
typedef struct _OUTCOME {
    DWORD  error;
    DWORD  descriptorBytes;
    DWORD  textLength;
    LPWSTR text;
} OUTCOME;

static void Convert(const char *text, OUTCOME *outcome)
{
    WCHAR wide[400];
    PVOID descriptor = NULL;

    Widen(text, wide, sizeof(wide) / sizeof(wide[0]));
    outcome->error = outcome->descriptorBytes = outcome->textLength = 0;
    outcome->text = NULL;
    SetLastError(LAST_ERROR_SENTINEL);
    if (!g_toDescriptorW(wide, REVISION_1, &descriptor, &outcome->descriptorBytes)) {
        outcome->error = GetLastError();
        if (outcome->error == 0) outcome->error = LAST_ERROR_SENTINEL;      /* failed without an error */
        outcome->descriptorBytes = 0;
        return;
    }
    if (GetLastError() != 0) outcome->error = GetLastError();               /* worked, with an error */
    SetLastError(LAST_ERROR_SENTINEL);
    if (!g_toTextW(descriptor, REVISION_1, ALL_PARTS, &outcome->text, &outcome->textLength)) {
        outcome->error = GetLastError();
        outcome->text = NULL;
    }
    LocalFree(descriptor);
}

/* "answers": write the table of this system's answers, as C source. */
static void WriteAnswers(void)
{
    DWORD index;

    Put("static const ANSWER kAnswers[] = {"); EndLine();
    for (index = 0; index < TEXT_COUNT; index++) {
        OUTCOME outcome;
        Convert(kTexts[index], &outcome);
        Put("    { "); PutDecimal(outcome.error); Put(", "); PutDecimal(outcome.descriptorBytes); Put(", ");
        PutDecimal(outcome.textLength); Put(", \""); PutWide(outcome.text); Put("\" },");
        EndLine();
        if (outcome.text != NULL) LocalFree(outcome.text);
    }
    Put("};"); EndLine();
}

static BOOL SameOutcome(const OUTCOME *outcome, const ANSWER *answer)
{
    if (outcome->error != answer->error || outcome->descriptorBytes != answer->descriptorBytes ||
        outcome->textLength != answer->textLength)
        return FALSE;
    return outcome->text == NULL ? answer->text[0] == 0 : SameText(outcome->text, answer->text);
}

static void CompareWithAnswers(void)
{
    DWORD index;

    for (index = 0; index < TEXT_COUNT; index++) {
        OUTCOME outcome;
        BOOL    same;
        Convert(kTexts[index], &outcome);
        same = SameOutcome(&outcome, &kAnswers[index]);
        Check(same, "table", kTexts[index], outcome.error);
        if (!same) {
            Put("SDDLTXT:      bytes "); PutDecimal(outcome.descriptorBytes); Put(" length "); PutDecimal(outcome.textLength);
            Put(" text \""); PutWide(outcome.text); Put("\", Windows XP: error "); PutDecimal(kAnswers[index].error);
            Put(" bytes "); PutDecimal(kAnswers[index].descriptorBytes); Put(" length "); PutDecimal(kAnswers[index].textLength);
            Put(" text \""); Put(kAnswers[index].text); Put("\"");
            EndLine();
        }
        if (outcome.text != NULL) LocalFree(outcome.text);
    }
}

/* Only the parts that are asked for. */
static void TestParts(void)
{
    static const struct { DWORD information; const char *text; } kParts[] = {
        { OWNER_PART, "O:BA" }, { GROUP_PART, "G:SY" }, { DACL_PART, "D:P(A;;GA;;;LS)" }, { SACL_PART, "S:AI(AU;FA;GW;;;WD)" },
        { OWNER_PART | SACL_PART, "O:BAS:AI(AU;FA;GW;;;WD)" }, { GROUP_PART | DACL_PART, "G:SYD:P(A;;GA;;;LS)" },
        { ALL_PARTS, "O:BAG:SYD:P(A;;GA;;;LS)S:AI(AU;FA;GW;;;WD)" }, { 0x80000000UL, "" },
    };
    PVOID  descriptor = NULL;
    LPWSTR text;
    DWORD  index, length;

    if (!g_toDescriptorW(L"O:BAG:SYD:P(A;;GA;;;LS)S:AI(AU;FA;GW;;;WD)", REVISION_1, &descriptor, NULL)) {
        Check(FALSE, "parts", "the descriptor", GetLastError());
        return;
    }
    for (index = 0; index < sizeof(kParts) / sizeof(kParts[0]); index++) {
        text = NULL;
        SetLastError(LAST_ERROR_SENTINEL);
        Check(g_toTextW(descriptor, REVISION_1, kParts[index].information, &text, &length) && GetLastError() == 0 &&
              SameText(text, kParts[index].text), "parts", kParts[index].text, GetLastError());
        LocalFree(text);
    }
    LocalFree(descriptor);
}

/* A list that admits everybody (there, but NULL), and an entry no text has. */
static void TestLists(void)
{
    DWORD  descriptor[5];
    static BYTE list[8 + 20] = { 2, 0, 28, 0, 1, 0, 0, 0,               /* ACL: one entry            */
                            4, 0, 20, 0, 0, 0, 0, 0x10,                 /* type 4, GENERIC_ALL ...   */
                            1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };       /* ... Everyone              */
    LPWSTR text = NULL;
    DWORD  length = 99;

    InitializeSecurityDescriptor(descriptor, 1);
    SetSecurityDescriptorDacl(descriptor, TRUE, NULL, FALSE);
    Check(g_toTextW(descriptor, REVISION_1, ALL_PARTS, &text, &length) && SameText(text, "D:") && length == 2, "lists", "a NULL list", length);
    LocalFree(text);

    SetSecurityDescriptorDacl(descriptor, TRUE, list, FALSE);
    SetLastError(LAST_ERROR_SENTINEL);
    Check(!g_toTextW(descriptor, REVISION_1, ALL_PARTS, &text, &length) && GetLastError() == ERROR_INVALID_ACL_, "lists",
          "an entry of type 4", GetLastError());
    list[8] = 0;                                                        /* the same entry, of a known type */
    text = NULL;
    Check(g_toTextW(descriptor, REVISION_1, ALL_PARTS, &text, &length) && SameText(text, "D:(A;;GA;;;WD)"), "lists",
          "an entry of type 0", GetLastError());
    LocalFree(text);
}

static void TestArguments(void)
{
    PVOID  descriptor = NULL;
    LPWSTR text = NULL;
    DWORD  length = 99;

#define REFUSED(call, error)  (SetLastError(LAST_ERROR_SENTINEL), !(call) && GetLastError() == (error))
    Check(REFUSED(g_toDescriptorW(NULL, REVISION_1, &descriptor, NULL), ERROR_INVALID_PARAMETER), "arguments", "no text", GetLastError());
    Check(REFUSED(g_toDescriptorW(L"D:", REVISION_1, NULL, NULL), ERROR_INVALID_PARAMETER), "arguments", "nowhere to put it", GetLastError());
    Check(REFUSED(g_toDescriptorW(L"D:", 2, &descriptor, NULL), ERROR_UNKNOWN_REVISION_), "arguments", "revision 2", GetLastError());
    Check(REFUSED(g_toDescriptorA(NULL, REVISION_1, &descriptor, NULL), ERROR_INVALID_PARAMETER), "arguments", "no ANSI text", GetLastError());
    Check(REFUSED(g_toDescriptorA("D:", 0, &descriptor, NULL), ERROR_UNKNOWN_REVISION_), "arguments", "ANSI, revision 0", GetLastError());

    if (!g_toDescriptorW(L"D:", REVISION_1, &descriptor, NULL)) return;
    Check(REFUSED(g_toTextW(descriptor, REVISION_1, ALL_PARTS, NULL, NULL), ERROR_INVALID_PARAMETER), "arguments", "no place for the text", GetLastError());
    Check(REFUSED(g_toTextW(descriptor, 2, ALL_PARTS, &text, NULL), ERROR_UNKNOWN_REVISION_), "arguments", "text, revision 2", GetLastError());
    Check(REFUSED(g_toTextA(descriptor, REVISION_1, ALL_PARTS, NULL, NULL), ERROR_INVALID_PARAMETER), "arguments", "no place for the ANSI text", GetLastError());
#undef REFUSED
    text = NULL;
    Check(g_toTextW(NULL, REVISION_1, ALL_PARTS, &text, &length) && text != NULL && text[0] == 0 && length == 0, "arguments", "no descriptor", length);
    LocalFree(text);
    text = NULL; length = 99;
    Check(g_toTextW(descriptor, REVISION_1, 0, &text, &length) && text != NULL && text[0] == 0 && length == 0, "arguments", "no part", length);
    LocalFree(text);
    LocalFree(descriptor);
}

/* The ANSI functions: the same descriptors and texts; the length they give is the
   room's, which Windows XP converts as a whole. */
static void TestAnsi(void)
{
    DWORD index;

    for (index = 0; index < TEXT_COUNT; index += 7) {
        const ANSWER *answer = &kAnswers[index];
        PVOID descriptor = NULL;
        LPSTR text = NULL;
        DWORD bytes = 0, length = 0;
        BOOL  converted = g_toDescriptorA(kTexts[index], REVISION_1, &descriptor, &bytes);

        if (answer->error != 0) {
            Check(!converted && GetLastError() == answer->error, "ANSI", kTexts[index], GetLastError());
            continue;
        }
        Check(converted && bytes == answer->descriptorBytes, "ANSI", kTexts[index], bytes);
        if (!converted) continue;
        Check(g_toTextA(descriptor, REVISION_1, ALL_PARTS, &text, &length) && SameNarrowText(text, answer->text) &&
              length == answer->textLength + 1, "ANSI text", kTexts[index], length);
        LocalFree(text);
        LocalFree(descriptor);
    }
}

static DWORD WINAPI ConvertAgainAndAgain(PVOID parameter)
{
    DWORD round, index, wrong = 0;

    (void)parameter;
    for (round = 0; round < ROUNDS_PER_THREAD; round++)
        for (index = 0; index < TEXT_COUNT; index += 3) {
            OUTCOME outcome;
            Convert(kTexts[index], &outcome);
            if (!SameOutcome(&outcome, &kAnswers[index])) wrong++;
            if (outcome.text != NULL) LocalFree(outcome.text);
        }
    return wrong;
}

static void TestThreads(void)
{
    HANDLE threads[THREAD_COUNT];
    DWORD  index, wrong, all = 0;

    for (index = 0; index < THREAD_COUNT; index++) threads[index] = CreateThread(NULL, 0, ConvertAgainAndAgain, NULL, 0, NULL);
    WaitForMultipleObjects(THREAD_COUNT, threads, TRUE, 0xFFFFFFFFUL);
    for (index = 0; index < THREAD_COUNT; index++) {
        GetExitCodeThread(threads[index], &wrong);
        all += wrong;
        CloseHandle(threads[index]);
    }
    Check(all == 0, "threads", "wrong answers", all);
}

/* TRUE when the command line ends with the word "answers". */
static BOOL AnswersAreWanted(void)
{
    static const WCHAR kWord[] = { 'a','n','s','w','e','r','s', 0 };
    const WCHAR *commandLine = GetCommandLineW(), *end = commandLine;
    int          index;

    while (*end != 0) end++;
    if (end - commandLine < 7) return FALSE;
    for (index = 0; index < 7; index++)
        if (end[index - 7] != kWord[index]) return FALSE;
    return TRUE;
}

void start(void)
{
    HMODULE advapi32 = LoadLibraryW(L"advapi32.dll");

    g_toDescriptorW = (PFN_TEXT_TO_DESCRIPTOR_W)GetProcAddress(advapi32, "ConvertStringSecurityDescriptorToSecurityDescriptorW");
    g_toDescriptorA = (PFN_TEXT_TO_DESCRIPTOR_A)GetProcAddress(advapi32, "ConvertStringSecurityDescriptorToSecurityDescriptorA");
    g_toTextW = (PFN_DESCRIPTOR_TO_TEXT_W)GetProcAddress(advapi32, "ConvertSecurityDescriptorToStringSecurityDescriptorW");
    g_toTextA = (PFN_DESCRIPTOR_TO_TEXT_A)GetProcAddress(advapi32, "ConvertSecurityDescriptorToStringSecurityDescriptorA");
    if (AnswersAreWanted()) {
        WriteAnswers();
        ExitProcess(0);
    }
    Put("SDDLTXT: start"); EndLine();
    CompareWithAnswers();
    TestParts();
    TestLists();
    TestArguments();
    TestAnsi();
    TestThreads();
    Put("SDDLTXT: RESULT pass="); PutDecimal((DWORD)g_passed); Put(" fail="); PutDecimal((DWORD)g_failed);
    EndLine();
    ExitProcess((UINT)g_failed);
}
