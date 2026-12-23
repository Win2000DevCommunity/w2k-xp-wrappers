/*===========================================================================
  kavusertest.c -- KAVUTEST.EXE: on-target test of the Windows XP user-mode
                   functions Kaspersky Anti-Virus 2019 imports and Windows
                   2000 lacks (DEFERRED_LOWLEVEL.md B32), run on Windows XP
                   SP3 (the reference) and on Windows 2000 with ExWrapper.

  Every function is taken from the system DLL that exports it on Windows XP
  (LoadLibrary / GetProcAddress), as an importing module binds to it:
    psapi     EnumPageFilesW / EnumPageFilesA: TRUE; each page file named
              from its drive letter on ("C:\pagefile.sys"), its total size,
              use and peak use in pages (use and peak within the size), cb =
              20; the A names the W names; a callback answering FALSE does
              not end the walk (Windows XP's walk does not look at it).
    crypt32   CryptSIPRetrieveSubjectGuidForCatalogFile: the PE package for
              this program (by name and by handle), the cabinet package for a
              file starting "MSCF", the flat package for text, for "MZ"
              without a PE image and for a file of fewer than 4 bytes;
              ERROR_INVALID_PARAMETER without a GUID or without a file,
              ERROR_FILE_NOT_FOUND for a missing one.
    rpcrt4    RpcServerInqCallAttributesA outside any call:
              RPC_S_NO_CALL_ACTIVE.
    setupapi  SetupVerifyInfFileW: ERROR_INVALID_PARAMETER for a wrong
              cbSize or no name; Windows's own machine.inf verified (TRUE,
              its catalog and signer given); a missing INF:
              ERROR_FILE_NOT_FOUND; an unreadable signer block:
              ERROR_INVALID_DATA. SetupVerifyInfFileA as Windows XP SP3
              answers -- it keeps the W form's BOOL in its error variable:
              machine.inf gives FALSE with last error 1 and the caller's
              block untouched, a wrong cbSize TRUE with last error 0, an
              unreadable block ERROR_INVALID_PARAMETER.
              SetupUninstallOEMInfW / A: ERROR_INVALID_FLAGS,
              ERROR_INVALID_PARAMETER (Reserved, a path), ERROR_FILE_NOT_FOUND
              (no such OEM INF); a test INF copied in with SetupCopyOEMInfW
              (as oem<N>.inf) is removed -- TRUE, the .inf and the .pnf gone.
              SetupVerifyInfFileW on that unsigned OEM INF: FALSE,
              ERROR_NOT_FOUND (no catalog holds it; the file's own
              signature not tried), no catalog given back.
              SetupInstallFromInfSectionW / A with Windows XP's flags (the
              way Kaspersky's driver installer installs klif.inf): an INF in
              the temporary folder whose DefaultInstall section adds a
              registry value and names a second INF in a CopyINF directive,
              installed with SPINST_ALL as Windows XP's headers define it
              (0x3FF): TRUE, the value written, the second INF copied into
              the INF folder (SetupCopyOEMInfW with SP_COPY_NOOVERWRITE then
              answers ERROR_FILE_EXISTS and names its oem<N>.inf, which is
              removed again); the A form the same; ERROR_INVALID_FLAGS for a
              flag Windows XP does not know (0x400) and for
              SPINST_SINGLESECTION without SPINST_LOGCONFIG;
              SPINST_REGISTERCALLBACKAWARE with the registry alone accepted;
              (INFO) with SPINST_REGSVR: Windows XP's callback-aware
              registration, not ported (DEFERRED_LOWLEVEL.md B34).
    ntdll     NtCreateKeyedEvent: a keyed event made; a release with a zero
              time-out finds no waiter: STATUS_TIMEOUT.

  One "KAVUTEST: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "KAVUTEST: RESULT pass=<n> fail=<m>" at the end; the exit code is
  the number of failures. The temporary files live in the temporary folder
  and are removed again.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) INT     WINAPI lstrlenW(LPCWSTR);
__declspec(dllimport) INT     WINAPI lstrcmpiW(LPCWSTR, LPCWSTR);
__declspec(dllimport) LPWSTR  WINAPI lstrcpynW(LPWSTR, LPCWSTR, INT);
__declspec(dllimport) INT     WINAPI WideCharToMultiByte(UINT, DWORD, LPCWSTR, INT, LPSTR, INT, LPCSTR, PBOOL);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define GENERIC_READ_               0x80000000UL
#define GENERIC_WRITE_              0x40000000UL
#define FILE_SHARE_READ_            0x00000001UL
#define CREATE_ALWAYS_              2UL
#define OPEN_EXISTING_              3UL
#define INVALID_FILE_ATTRIBUTES_    0xFFFFFFFFUL
#define TEST_PATH_CHARACTERS        300

#define ERROR_FILE_NOT_FOUND_       2UL
#define ERROR_INVALID_PARAMETER_    87UL
#define ERROR_INVALID_FUNCTION_     1UL
#define ERROR_INVALID_DATA_         13UL
#define ERROR_NOT_FOUND_            1168UL
#define ERROR_INVALID_FLAGS_        1004UL
#define ERROR_FILE_EXISTS_          80UL
#define RPC_S_NO_CALL_ACTIVE_       1725L
#define STATUS_TIMEOUT_             0x00000102L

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
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), text, length, &written, NULL);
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
    static const char kDigits[] = "0123456789abcdef";
    char text[9];
    int position = 8;
    text[position] = 0;
    do { text[--position] = kDigits[value & 0xF]; value >>= 4; } while (value != 0);
    Emit("0x");
    Emit(text + position);
}

/* A wide string, each character as its low byte (the names here are ASCII). */
static void EmitWide(LPCWSTR text)
{
    char narrow[TEST_PATH_CHARACTERS];
    int index = 0;
    if (text == NULL) text = L"(null)";
    while (text[index] != 0 && index + 1 < TEST_PATH_CHARACTERS) {
        narrow[index] = (text[index] < 0x80) ? (char)text[index] : '?';
        index++;
    }
    narrow[index] = 0;
    Emit(narrow);
}

static void Verdict(BOOL passed, const char *check, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "KAVUTEST: PASS " : "KAVUTEST: FAIL ");
    Emit(check);
    Emit(" ");
    EmitHex(value);
    Emit("\n");
}

static void Info(const char *check, LPCWSTR text, DWORD value)
{
    Emit("KAVUTEST: INFO ");
    Emit(check);
    Emit(" ");
    if (text != NULL) { EmitWide(text); Emit(" "); }
    EmitHex(value);
    Emit("\n");
}

static FARPROC Resolve(LPCWSTR dllName, LPCSTR routineName)
{
    HMODULE module = LoadLibraryW(dllName);
    return module != NULL ? GetProcAddress(module, routineName) : NULL;
}

/* A file in the temporary folder, written whole; its path in `path`. */
static BOOL WriteTempFile(LPCWSTR name, const void *bytes, DWORD length, LPWSTR path)
{
    DWORD folderLength = GetTempPathW(TEST_PATH_CHARACTERS, path), written = 0;
    INT nameLength = lstrlenW(name), index;
    HANDLE file;
    if (folderLength == 0 || folderLength + nameLength + 1 >= TEST_PATH_CHARACTERS) return FALSE;
    for (index = 0; index <= nameLength; index++) path[folderLength + index] = name[index];
    file = CreateFileW(path, GENERIC_WRITE_, 0, NULL, CREATE_ALWAYS_, 0, NULL);
    if (file == INVALID_HANDLE_VALUE_) return FALSE;
    WriteFile(file, bytes, length, &written, NULL);
    CloseHandle(file);
    return written == length;
}

/*---------------------------------------------------------------------------
  psapi: EnumPageFilesW / EnumPageFilesA.
---------------------------------------------------------------------------*/
typedef struct {
    DWORD  cb;
    DWORD  Reserved;
    SIZE_T TotalSize;
    SIZE_T TotalInUse;
    SIZE_T PeakUsage;
} TEST_PAGE_FILE_INFORMATION;

typedef BOOL (WINAPI *PAGE_FILE_CALLBACK_W)(LPVOID, TEST_PAGE_FILE_INFORMATION *, LPCWSTR);
typedef BOOL (WINAPI *PAGE_FILE_CALLBACK_A)(LPVOID, TEST_PAGE_FILE_INFORMATION *, LPCSTR);
typedef BOOL (WINAPI *ENUM_PAGE_FILES_W)(PAGE_FILE_CALLBACK_W, LPVOID);
typedef BOOL (WINAPI *ENUM_PAGE_FILES_A)(PAGE_FILE_CALLBACK_A, LPVOID);

#define PAGE_FILES_MAXIMUM 16
typedef struct {
    DWORD Count;
    BOOL  Sane;                     /* every entry well formed */
    BOOL  Answer;                   /* what the callback answers */
    WCHAR Names[PAGE_FILES_MAXIMUM][TEST_PATH_CHARACTERS];
} PAGE_FILE_WALK;

static BOOL WINAPI CollectPageFileW(LPVOID context, TEST_PAGE_FILE_INFORMATION *information, LPCWSTR fileName)
{
    PAGE_FILE_WALK *walk = (PAGE_FILE_WALK *)context;
    if (information->cb != sizeof(*information) || information->TotalSize == 0 ||
        information->TotalInUse > information->TotalSize || information->PeakUsage > information->TotalSize ||
        fileName == NULL || fileName[0] == 0 || fileName[1] != L':')
        walk->Sane = FALSE;
    if (walk->Count < PAGE_FILES_MAXIMUM && fileName != NULL)
        lstrcpynW(walk->Names[walk->Count], fileName, TEST_PATH_CHARACTERS);
    if (walk->Count == 0) {
        Info("pagefile-name", fileName, 0);
        Info("pagefile-total-pages", NULL, (DWORD)information->TotalSize);
        Info("pagefile-in-use-pages", NULL, (DWORD)information->TotalInUse);
    }
    walk->Count++;
    return walk->Answer;
}

static BOOL WINAPI CollectPageFileA(LPVOID context, TEST_PAGE_FILE_INFORMATION *information, LPCSTR fileName)
{
    PAGE_FILE_WALK *walk = (PAGE_FILE_WALK *)context;
    if (information->cb != sizeof(*information) || fileName == NULL || fileName[0] == 0 || fileName[1] != ':')
        walk->Sane = FALSE;
    if (walk->Count < PAGE_FILES_MAXIMUM && fileName != NULL) {
        int index = 0;
        while (fileName[index] != 0 && index + 1 < TEST_PATH_CHARACTERS) {
            walk->Names[walk->Count][index] = (WCHAR)(BYTE)fileName[index];
            index++;
        }
        walk->Names[walk->Count][index] = 0;
    }
    walk->Count++;
    return TRUE;
}

static PAGE_FILE_WALK g_wideWalk, g_ansiWalk, g_falseWalk;

static void TestPageFiles(void)
{
    ENUM_PAGE_FILES_W enumerateW = (ENUM_PAGE_FILES_W)Resolve(L"psapi.dll", "EnumPageFilesW");
    ENUM_PAGE_FILES_A enumerateA = (ENUM_PAGE_FILES_A)Resolve(L"psapi.dll", "EnumPageFilesA");
    BOOL answer, namesMatch = TRUE;
    DWORD index;

    Verdict(enumerateW != NULL && enumerateA != NULL, "pagefile-exports", 0);
    if (enumerateW == NULL || enumerateA == NULL) return;

    g_wideWalk.Sane = TRUE;
    g_wideWalk.Answer = TRUE;
    answer = enumerateW(CollectPageFileW, &g_wideWalk);
    Verdict(answer, "pagefile-w-answer", answer ? 0 : GetLastError());
    Verdict(g_wideWalk.Count >= 1, "pagefile-w-count", g_wideWalk.Count);
    Verdict(g_wideWalk.Sane, "pagefile-w-entries", 0);

    g_ansiWalk.Sane = TRUE;
    answer = enumerateA(CollectPageFileA, &g_ansiWalk);
    Verdict(answer, "pagefile-a-answer", answer ? 0 : GetLastError());
    Verdict(g_ansiWalk.Count == g_wideWalk.Count && g_ansiWalk.Sane, "pagefile-a-count", g_ansiWalk.Count);
    for (index = 0; index < g_wideWalk.Count && index < PAGE_FILES_MAXIMUM; index++)
        if (lstrcmpiW(g_wideWalk.Names[index], g_ansiWalk.Names[index]) != 0) namesMatch = FALSE;
    Verdict(namesMatch, "pagefile-a-names", 0);

    g_falseWalk.Sane = TRUE;
    g_falseWalk.Answer = FALSE;
    answer = enumerateW(CollectPageFileW, &g_falseWalk);
    Verdict(answer && g_falseWalk.Count == g_wideWalk.Count, "pagefile-callback-false-continues",
            g_falseWalk.Count);
}

/*---------------------------------------------------------------------------
  crypt32: CryptSIPRetrieveSubjectGuidForCatalogFile.
---------------------------------------------------------------------------*/
typedef struct { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; } TEST_GUID;
typedef BOOL (WINAPI *SIP_SUBJECT_FOR_CATALOG_FILE)(LPCWSTR, HANDLE, TEST_GUID *);

static const TEST_GUID kFlat    = { 0xDE351A42, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
static const TEST_GUID kPe      = { 0xC689AAB8, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
static const TEST_GUID kCabinet = { 0xC689AABA, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };

static BOOL SameGuid(const TEST_GUID *left, const TEST_GUID *right)
{
    const BYTE *a = (const BYTE *)left, *b = (const BYTE *)right;
    int index;
    for (index = 0; index < (int)sizeof(TEST_GUID); index++)
        if (a[index] != b[index]) return FALSE;
    return TRUE;
}

static void CheckSubject(SIP_SUBJECT_FOR_CATALOG_FILE subjectFor, const char *check, LPCWSTR path,
                         const TEST_GUID *expected)
{
    TEST_GUID subject;
    BOOL answer = subjectFor(path, NULL, &subject);
    Verdict(answer && SameGuid(&subject, expected), check, answer ? subject.Data1 : GetLastError());
}

static void TestSubjectPackages(void)
{
    static BYTE cabinet[64] = { 'M', 'S', 'C', 'F' };
    static BYTE mzOnly[128] = { 'M', 'Z' };
    static const char text[] = "a plain text file, as a flat catalog member";
    SIP_SUBJECT_FOR_CATALOG_FILE subjectFor =
        (SIP_SUBJECT_FOR_CATALOG_FILE)Resolve(L"crypt32.dll", "CryptSIPRetrieveSubjectGuidForCatalogFile");
    WCHAR program[TEST_PATH_CHARACTERS], path[TEST_PATH_CHARACTERS];
    TEST_GUID subject;
    HANDLE file;
    BOOL answer;

    Verdict(subjectFor != NULL, "sip-export", 0);
    if (subjectFor == NULL) return;

    SetLastError(0);
    answer = subjectFor(L"x", NULL, NULL);
    Verdict(!answer && GetLastError() == ERROR_INVALID_PARAMETER_, "sip-no-guid", GetLastError());
    SetLastError(0);
    answer = subjectFor(NULL, NULL, &subject);
    Verdict(!answer && GetLastError() == ERROR_INVALID_PARAMETER_, "sip-no-file", GetLastError());

    GetModuleFileNameW(NULL, program, TEST_PATH_CHARACTERS);
    CheckSubject(subjectFor, "sip-pe-by-name", program, &kPe);
    file = CreateFileW(program, GENERIC_READ_, FILE_SHARE_READ_, NULL, OPEN_EXISTING_, 0, NULL);
    answer = file != INVALID_HANDLE_VALUE_ && subjectFor(NULL, file, &subject);
    Verdict(answer && SameGuid(&subject, &kPe), "sip-pe-by-handle", answer ? subject.Data1 : GetLastError());
    if (file != INVALID_HANDLE_VALUE_) CloseHandle(file);

    if (WriteTempFile(L"kavut-cab.bin", cabinet, sizeof(cabinet), path)) {
        CheckSubject(subjectFor, "sip-cabinet", path, &kCabinet);
        DeleteFileW(path);
    }
    if (WriteTempFile(L"kavut-text.txt", text, sizeof(text) - 1, path)) {
        CheckSubject(subjectFor, "sip-flat-text", path, &kFlat);
        DeleteFileW(path);
    }
    if (WriteTempFile(L"kavut-mz.bin", mzOnly, sizeof(mzOnly), path)) {
        CheckSubject(subjectFor, "sip-flat-mz-without-pe", path, &kFlat);
        DeleteFileW(path);
    }
    if (WriteTempFile(L"kavut-short.bin", mzOnly, 2, path)) {
        CheckSubject(subjectFor, "sip-flat-short", path, &kFlat);
        DeleteFileW(path);
    }
    SetLastError(0);
    answer = subjectFor(L"C:\\kavut-no-such-file.bin", NULL, &subject);
    Verdict(!answer && GetLastError() == ERROR_FILE_NOT_FOUND_, "sip-missing-file", GetLastError());
}

/*---------------------------------------------------------------------------
  rpcrt4: RpcServerInqCallAttributesA outside any call.
---------------------------------------------------------------------------*/
typedef struct {
    unsigned int   Version;
    DWORD          Flags;
    DWORD          ServerPrincipalNameBufferLength;
    unsigned char *ServerPrincipalName;
    DWORD          ClientPrincipalNameBufferLength;
    unsigned char *ClientPrincipalName;
    DWORD          AuthenticationLevel;
    DWORD          AuthenticationService;
    LONG           NullSession;
} TEST_CALL_ATTRIBUTES_A;
typedef LONG (WINAPI *INQ_CALL_ATTRIBUTES_A)(PVOID, TEST_CALL_ATTRIBUTES_A *);

static void TestCallAttributes(void)
{
    INQ_CALL_ATTRIBUTES_A inquire = (INQ_CALL_ATTRIBUTES_A)Resolve(L"rpcrt4.dll", "RpcServerInqCallAttributesA");
    TEST_CALL_ATTRIBUTES_A attributes;
    BYTE *clear = (BYTE *)&attributes;
    LONG status;
    int index;

    Verdict(inquire != NULL, "rpc-attributes-export", 0);
    if (inquire == NULL) return;
    for (index = 0; index < (int)sizeof(attributes); index++) clear[index] = 0;
    attributes.Version = 1;
    status = inquire(NULL, &attributes);
    Verdict(status == RPC_S_NO_CALL_ACTIVE_, "rpc-attributes-no-call", (DWORD)status);
}

/*---------------------------------------------------------------------------
  setupapi: SetupVerifyInfFileW / A, SetupUninstallOEMInfW / A.
---------------------------------------------------------------------------*/
typedef struct {
    DWORD cbSize;
    WCHAR CatalogFile[260];
    WCHAR DigitalSigner[260];
    WCHAR DigitalSignerVersion[260];
} TEST_INF_SIGNER_INFO_W;
typedef struct {
    DWORD cbSize;
    char  CatalogFile[260];
    char  DigitalSigner[260];
    char  DigitalSignerVersion[260];
} TEST_INF_SIGNER_INFO_A;
typedef BOOL (WINAPI *VERIFY_INF_FILE_W)(LPCWSTR, PVOID, TEST_INF_SIGNER_INFO_W *);
typedef BOOL (WINAPI *VERIFY_INF_FILE_A)(LPCSTR, PVOID, TEST_INF_SIGNER_INFO_A *);
typedef BOOL (WINAPI *UNINSTALL_OEM_INF_W)(LPCWSTR, DWORD, PVOID);
typedef BOOL (WINAPI *UNINSTALL_OEM_INF_A)(LPCSTR, DWORD, PVOID);
typedef BOOL (WINAPI *COPY_OEM_INF_W)(LPCWSTR, LPCWSTR, DWORD, DWORD, LPWSTR, DWORD, PDWORD, LPWSTR *);

static TEST_INF_SIGNER_INFO_W g_signerW;
static TEST_INF_SIGNER_INFO_A g_signerA;

static void TestInfFunctions(void)
{
    static const char kTestInf[] =
        "[Version]\r\n"
        "Signature=\"$Windows NT$\"\r\n"
        "Class=System\r\n"
        "ClassGuid={4D36E97D-E325-11CE-BFC1-08002BE10318}\r\n"
        "Provider=%Provider%\r\n"
        "DriverVer=12/23/2026,1.0.0.0\r\n"
        "[Strings]\r\n"
        "Provider=\"ExWrapper test\"\r\n";
    VERIFY_INF_FILE_W verifyW = (VERIFY_INF_FILE_W)Resolve(L"setupapi.dll", "SetupVerifyInfFileW");
    VERIFY_INF_FILE_A verifyA = (VERIFY_INF_FILE_A)Resolve(L"setupapi.dll", "SetupVerifyInfFileA");
    UNINSTALL_OEM_INF_W uninstallW = (UNINSTALL_OEM_INF_W)Resolve(L"setupapi.dll", "SetupUninstallOEMInfW");
    UNINSTALL_OEM_INF_A uninstallA = (UNINSTALL_OEM_INF_A)Resolve(L"setupapi.dll", "SetupUninstallOEMInfA");
    COPY_OEM_INF_W copyOemInf = (COPY_OEM_INF_W)Resolve(L"setupapi.dll", "SetupCopyOEMInfW");
    WCHAR source[TEST_PATH_CHARACTERS], installed[TEST_PATH_CHARACTERS], pnf[TEST_PATH_CHARACTERS];
    LPWSTR installedTitle = NULL;
    DWORD required = 0;
    BOOL answer;
    INT length;

    Verdict(verifyW != NULL && verifyA != NULL && uninstallW != NULL && uninstallA != NULL, "inf-exports", 0);
    if (verifyW == NULL || verifyA == NULL || uninstallW == NULL || uninstallA == NULL) return;

    /* SetupVerifyInfFile. */
    g_signerW.cbSize = sizeof(g_signerW) + 4;
    SetLastError(0);
    answer = verifyW(L"machine.inf", NULL, &g_signerW);
    Verdict(!answer && GetLastError() == ERROR_INVALID_PARAMETER_, "verifyinf-bad-size", GetLastError());
    g_signerW.cbSize = sizeof(g_signerW);
    SetLastError(0);
    answer = verifyW(NULL, NULL, &g_signerW);
    Verdict(!answer && GetLastError() == ERROR_INVALID_PARAMETER_, "verifyinf-no-name", GetLastError());
    answer = verifyW(L"machine.inf", NULL, &g_signerW);
    Verdict(answer && g_signerW.CatalogFile[0] != 0 && g_signerW.DigitalSigner[0] != 0, "verifyinf-machine-inf",
            answer ? 0 : GetLastError());
    Info("verifyinf-catalog", g_signerW.CatalogFile, 0);
    Info("verifyinf-signer", g_signerW.DigitalSigner, 0);
    Info("verifyinf-signer-version", g_signerW.DigitalSignerVersion, 0);
    /* Windows XP SP3's A form keeps the W form's BOOL in its error
       variable: an INF the W form verifies answers FALSE, last error 1, the
       caller's block untouched (measured on Windows XP SP3). */
    g_signerA.cbSize = sizeof(g_signerA);
    g_signerA.CatalogFile[0] = 'k';
    g_signerA.CatalogFile[1] = 0;
    SetLastError(0);
    answer = verifyA("machine.inf", NULL, &g_signerA);
    Verdict(!answer && GetLastError() == ERROR_INVALID_FUNCTION_ && g_signerA.CatalogFile[0] == 'k' &&
            g_signerA.CatalogFile[1] == 0, "verifyinf-a-machine-inf", GetLastError());
    /* ... and its parameter check sets ERROR_INVALID_PARAMETER, then the
       variable it never changed: TRUE, last error 0. */
    g_signerA.cbSize = sizeof(g_signerA) + 4;
    SetLastError(ERROR_INVALID_DATA_);
    answer = verifyA("machine.inf", NULL, &g_signerA);
    Verdict(answer && GetLastError() == 0, "verifyinf-a-bad-size", GetLastError());
    /* An exception within the frame: the W form answers ERROR_INVALID_DATA,
       the A form ERROR_INVALID_PARAMETER. */
    SetLastError(0);
    answer = verifyW(L"machine.inf", NULL, (void *)(ULONG_PTR)16);
    Verdict(!answer && GetLastError() == ERROR_INVALID_DATA_, "verifyinf-bad-pointer", GetLastError());
    SetLastError(0);
    answer = verifyA("machine.inf", NULL, (void *)(ULONG_PTR)16);
    Verdict(!answer && GetLastError() == ERROR_INVALID_PARAMETER_, "verifyinf-a-bad-pointer", GetLastError());
    SetLastError(0);
    answer = verifyW(L"kavut-no-such.inf", NULL, &g_signerW);
    Verdict(!answer && GetLastError() == ERROR_FILE_NOT_FOUND_, "verifyinf-missing", GetLastError());

    /* SetupUninstallOEMInf's checks. */
    SetLastError(0);
    answer = uninstallW(L"oem1.inf", 2, NULL);
    Verdict(!answer && GetLastError() == ERROR_INVALID_FLAGS_, "uninstalloem-bad-flags", GetLastError());
    SetLastError(0);
    answer = uninstallW(L"oem1.inf", 0, (PVOID)1);
    Verdict(!answer && GetLastError() == ERROR_INVALID_PARAMETER_, "uninstalloem-reserved", GetLastError());
    SetLastError(0);
    answer = uninstallW(L"C:\\kavut\\oem1.inf", 0, NULL);
    Verdict(!answer && GetLastError() == ERROR_INVALID_PARAMETER_, "uninstalloem-path", GetLastError());
    SetLastError(0);
    answer = uninstallW(L"oemkavut999.inf", 0, NULL);
    Verdict(!answer && GetLastError() == ERROR_FILE_NOT_FOUND_, "uninstalloem-missing", GetLastError());
    SetLastError(0);
    answer = uninstallA("oemkavut999.inf", 0, NULL);
    Verdict(!answer && GetLastError() == ERROR_FILE_NOT_FOUND_, "uninstalloem-a-missing", GetLastError());

    /* A test INF copied in and removed again. */
    if (copyOemInf == NULL || !WriteTempFile(L"kavutest.inf", kTestInf, sizeof(kTestInf) - 1, source)) {
        Verdict(FALSE, "uninstalloem-copy", GetLastError());
        return;
    }
    answer = copyOemInf(source, NULL, 0 /* SPOST_NONE */, 0, installed, TEST_PATH_CHARACTERS, &required,
                        &installedTitle);
    DeleteFileW(source);
    Verdict(answer && installedTitle != NULL, "uninstalloem-copy", answer ? 0 : GetLastError());
    if (!answer || installedTitle == NULL) return;
    Info("uninstalloem-installed", installedTitle, 0);
    /* An OEM INF in the INF folder is looked up in the catalog installed
       with it (oem<N>.CAT); no catalog holds this one: the catalog
       database's ERROR_NOT_FOUND, and no try of the file's own signature
       (Windows XP's VERIFY_FILE_IGNORE_SELFSIGNED). */
    SetLastError(0);
    answer = verifyW(installedTitle, NULL, &g_signerW);
    Verdict(!answer && GetLastError() == ERROR_NOT_FOUND_ && g_signerW.CatalogFile[0] == 0,
            "verifyinf-unsigned-oem", answer ? 0 : GetLastError());
    lstrcpynW(pnf, installed, TEST_PATH_CHARACTERS);
    length = lstrlenW(pnf);
    if (length > 4) { pnf[length - 3] = L'P'; pnf[length - 2] = L'N'; pnf[length - 1] = L'F'; }
    answer = uninstallW(installedTitle, 0, NULL);
    Verdict(answer, "uninstalloem-remove", answer ? 0 : GetLastError());
    Verdict(GetFileAttributesW(installed) == INVALID_FILE_ATTRIBUTES_, "uninstalloem-inf-gone", 0);
    Verdict(GetFileAttributesW(pnf) == INVALID_FILE_ATTRIBUTES_, "uninstalloem-pnf-gone", 0);
}

/*---------------------------------------------------------------------------
  setupapi: SetupInstallFromInfSectionW / A with Windows XP's flags.
---------------------------------------------------------------------------*/
#define SPINST_LOGCONFIG_               0x00000001u
#define SPINST_REGISTRY_                0x00000004u
#define SPINST_REGSVR_                  0x00000040u
#define SPINST_ALL_XP_                  0x000003FFu     /* Windows XP's headers' SPINST_ALL */
#define SPINST_VISTA_PROPERTIES_        0x00000400u     /* a flag Windows XP does not know */
#define SPINST_SINGLESECTION_           0x00010000u
#define SPINST_REGISTERCALLBACKAWARE_   0x00080000u
#define INF_STYLE_WIN4_                 0x00000002u
#define SPOST_PATH_                     1u
#define SP_COPY_NOOVERWRITE_            0x00000008u
#define HKEY_CURRENT_USER_              ((HANDLE)(ULONG_PTR)0x80000001UL)
#define KEY_QUERY_VALUE_                0x0001UL

typedef HANDLE (WINAPI *OPEN_INF_FILE_W)(LPCWSTR, LPCWSTR, DWORD, UINT *);
typedef VOID   (WINAPI *CLOSE_INF_FILE)(HANDLE);
typedef BOOL   (WINAPI *INSTALL_FROM_INF_SECTION_W)(HANDLE, HANDLE, LPCWSTR, UINT, HANDLE, LPCWSTR, UINT, PVOID,
                                                    PVOID, HANDLE, PVOID);
typedef BOOL   (WINAPI *INSTALL_FROM_INF_SECTION_A)(HANDLE, HANDLE, LPCSTR, UINT, HANDLE, LPCSTR, UINT, PVOID,
                                                    PVOID, HANDLE, PVOID);
typedef PVOID  (WINAPI *INIT_DEFAULT_QUEUE_CALLBACK_EX)(HANDLE, HANDLE, UINT, DWORD, PVOID);
typedef VOID   (WINAPI *TERM_DEFAULT_QUEUE_CALLBACK)(PVOID);
typedef LONG   (WINAPI *REG_OPEN_KEY_EX_W)(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
typedef LONG   (WINAPI *REG_QUERY_VALUE_EX_W)(HANDLE, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
typedef LONG   (WINAPI *REG_CLOSE_KEY)(HANDLE);
typedef LONG   (WINAPI *REG_DELETE_KEY_W)(HANDLE, LPCWSTR);

/* The registry value the section adds, and the key it lives in. */
static const WCHAR kSectionKey[] = L"Software\\ExWrapperTest\\InfSection";
static const WCHAR kSectionKeyParent[] = L"Software\\ExWrapperTest";

static DWORD ReadSectionValue(void)
{
    REG_OPEN_KEY_EX_W openKey = (REG_OPEN_KEY_EX_W)Resolve(L"advapi32.dll", "RegOpenKeyExW");
    REG_QUERY_VALUE_EX_W queryValue = (REG_QUERY_VALUE_EX_W)Resolve(L"advapi32.dll", "RegQueryValueExW");
    REG_CLOSE_KEY closeKey = (REG_CLOSE_KEY)Resolve(L"advapi32.dll", "RegCloseKey");
    HANDLE key;
    DWORD type = 0, value = 0, size = sizeof(value);
    if (openKey == NULL || queryValue == NULL || closeKey == NULL) return 0;
    if (openKey(HKEY_CURRENT_USER_, kSectionKey, 0, KEY_QUERY_VALUE_, &key) != 0) return 0;
    if (queryValue(key, L"Installed", NULL, &type, (BYTE *)&value, &size) != 0 || type != 4) value = 0;
    closeKey(key);
    return value;
}

static void RemoveSectionKey(void)
{
    REG_DELETE_KEY_W deleteKey = (REG_DELETE_KEY_W)Resolve(L"advapi32.dll", "RegDeleteKeyW");
    if (deleteKey == NULL) return;
    deleteKey(HKEY_CURRENT_USER_, kSectionKey);
    deleteKey(HKEY_CURRENT_USER_, kSectionKeyParent);
}

static void TestInfSection(void)
{
    static const char kMainInf[] =
        "[Version]\r\n"
        "Signature=\"$Windows NT$\"\r\n"
        "[DefaultInstall]\r\n"
        "AddReg=KavSect.AddReg\r\n"
        "CopyINF=kavrel.inf\r\n"
        "[KavSect.AddReg]\r\n"
        "HKCU,\"Software\\ExWrapperTest\\InfSection\",Installed,0x00010001,1\r\n";
    static const char kRelatedInf[] =
        "[Version]\r\n"
        "Signature=\"$Windows NT$\"\r\n"
        "Class=System\r\n"
        "ClassGuid={4D36E97D-E325-11CE-BFC1-08002BE10318}\r\n"
        "Provider=%Provider%\r\n"
        "DriverVer=12/23/2026,1.0.0.1\r\n"
        "[Strings]\r\n"
        "Provider=\"ExWrapper section test\"\r\n";
    OPEN_INF_FILE_W openInf = (OPEN_INF_FILE_W)Resolve(L"setupapi.dll", "SetupOpenInfFileW");
    CLOSE_INF_FILE closeInf = (CLOSE_INF_FILE)Resolve(L"setupapi.dll", "SetupCloseInfFile");
    INSTALL_FROM_INF_SECTION_W installW =
        (INSTALL_FROM_INF_SECTION_W)Resolve(L"setupapi.dll", "SetupInstallFromInfSectionW");
    INSTALL_FROM_INF_SECTION_A installA =
        (INSTALL_FROM_INF_SECTION_A)Resolve(L"setupapi.dll", "SetupInstallFromInfSectionA");
    INIT_DEFAULT_QUEUE_CALLBACK_EX initCallback =
        (INIT_DEFAULT_QUEUE_CALLBACK_EX)Resolve(L"setupapi.dll", "SetupInitDefaultQueueCallbackEx");
    TERM_DEFAULT_QUEUE_CALLBACK termCallback =
        (TERM_DEFAULT_QUEUE_CALLBACK)Resolve(L"setupapi.dll", "SetupTermDefaultQueueCallback");
    PVOID callbackW = (PVOID)Resolve(L"setupapi.dll", "SetupDefaultQueueCallbackW");
    PVOID callbackA = (PVOID)Resolve(L"setupapi.dll", "SetupDefaultQueueCallbackA");
    COPY_OEM_INF_W copyOemInf = (COPY_OEM_INF_W)Resolve(L"setupapi.dll", "SetupCopyOEMInfW");
    UNINSTALL_OEM_INF_W uninstallW = (UNINSTALL_OEM_INF_W)Resolve(L"setupapi.dll", "SetupUninstallOEMInfW");
    WCHAR mainPath[TEST_PATH_CHARACTERS], relatedPath[TEST_PATH_CHARACTERS], installed[TEST_PATH_CHARACTERS];
    LPWSTR installedTitle = NULL;
    HANDLE inf;
    PVOID context;
    DWORD required = 0, error, value;
    BOOL answer, copiedIn;

    Verdict(openInf != NULL && closeInf != NULL && installW != NULL && installA != NULL && initCallback != NULL &&
            termCallback != NULL && callbackW != NULL && callbackA != NULL && copyOemInf != NULL &&
            uninstallW != NULL, "infsection-exports", 0);
    if (openInf == NULL || closeInf == NULL || installW == NULL || installA == NULL || initCallback == NULL ||
        termCallback == NULL || callbackW == NULL || callbackA == NULL || copyOemInf == NULL || uninstallW == NULL)
        return;
    if (!WriteTempFile(L"kavsect.inf", kMainInf, sizeof(kMainInf) - 1, mainPath) ||
        !WriteTempFile(L"kavrel.inf", kRelatedInf, sizeof(kRelatedInf) - 1, relatedPath)) {
        Verdict(FALSE, "infsection-files", GetLastError());
        return;
    }
    RemoveSectionKey();
    inf = openInf(mainPath, NULL, INF_STYLE_WIN4_, NULL);
    if (inf == INVALID_HANDLE_VALUE_) {
        Verdict(FALSE, "infsection-open", GetLastError());
        DeleteFileW(mainPath);
        DeleteFileW(relatedPath);
        return;
    }
    /* No progress window (INVALID_HANDLE_VALUE as the alternate one). */
    context = initCallback(NULL, INVALID_HANDLE_VALUE_, 0, 0, NULL);

    /* SPINST_ALL as Windows XP's headers define it. */
    SetLastError(0);
    answer = installW(NULL, inf, L"DefaultInstall", SPINST_ALL_XP_, NULL, NULL, 0, callbackW, context, NULL, NULL);
    error = answer ? 0 : GetLastError();
    Verdict(answer, "infsection-xp-all", error);
    value = ReadSectionValue();
    Verdict(value == 1, "infsection-addreg", value);
    installed[0] = 0;
    SetLastError(0);
    answer = copyOemInf(relatedPath, NULL, SPOST_PATH_, SP_COPY_NOOVERWRITE_, installed, TEST_PATH_CHARACTERS,
                        &required, &installedTitle);
    error = answer ? 0 : GetLastError();
    copiedIn = !answer && error == ERROR_FILE_EXISTS_ && installedTitle != NULL &&
               (installedTitle[0] | 0x20) == 'o' && (installedTitle[1] | 0x20) == 'e' &&
               (installedTitle[2] | 0x20) == 'm';
    Verdict(copiedIn, "infsection-copyinf", error);
    if (copiedIn) Info("infsection-copyinf-name", installedTitle, 0);

    /* The A form, the same section (its CopyINF finds the INF already in). */
    RemoveSectionKey();
    SetLastError(0);
    answer = installA(NULL, inf, "DefaultInstall", SPINST_ALL_XP_, NULL, NULL, 0, callbackA, context, NULL, NULL);
    error = answer ? 0 : GetLastError();
    Verdict(answer, "infsection-a-xp-all", error);
    value = ReadSectionValue();
    Verdict(value == 1, "infsection-a-addreg", value);

    /* Windows XP's refusals. */
    SetLastError(0);
    answer = installW(NULL, inf, L"DefaultInstall", SPINST_REGISTRY_ | SPINST_VISTA_PROPERTIES_, NULL, NULL, 0,
                      callbackW, context, NULL, NULL);
    error = GetLastError();
    Verdict(!answer && error == ERROR_INVALID_FLAGS_, "infsection-unknown-flag", error);
    SetLastError(0);
    answer = installW(NULL, inf, L"DefaultInstall", SPINST_SINGLESECTION_ | SPINST_REGISTRY_, NULL, NULL, 0,
                      callbackW, context, NULL, NULL);
    error = GetLastError();
    Verdict(!answer && error == ERROR_INVALID_FLAGS_, "infsection-singlesection", error);
    /* SPINST_REGISTERCALLBACKAWARE: nothing to tell without the DLL
       registration; with it, Windows XP's callback-aware registration. */
    SetLastError(0);
    answer = installW(NULL, inf, L"DefaultInstall", SPINST_REGISTRY_ | SPINST_REGISTERCALLBACKAWARE_, NULL, NULL,
                      0, callbackW, context, NULL, NULL);
    error = answer ? 0 : GetLastError();
    Verdict(answer, "infsection-callbackaware-registry", error);
    SetLastError(0);
    answer = installW(NULL, inf, L"DefaultInstall", SPINST_REGSVR_ | SPINST_REGISTERCALLBACKAWARE_, NULL, NULL, 0,
                      callbackW, context, NULL, NULL);
    Info("infsection-callbackaware-regsvr", answer ? L"TRUE" : L"FALSE", answer ? 0 : GetLastError());

    if (context != NULL) termCallback(context);
    closeInf(inf);
    if (copiedIn) uninstallW(installedTitle, 0, NULL);
    RemoveSectionKey();
    DeleteFileW(mainPath);
    DeleteFileW(relatedPath);
}

/*---------------------------------------------------------------------------
  ntdll: NtCreateKeyedEvent.
---------------------------------------------------------------------------*/
typedef LONG (WINAPI *NT_CREATE_KEYED_EVENT)(HANDLE *, DWORD, PVOID, DWORD);
typedef LONG (WINAPI *NT_RELEASE_KEYED_EVENT)(HANDLE, PVOID, BOOLEAN, LONGLONG *);

static void TestKeyedEvent(void)
{
    NT_CREATE_KEYED_EVENT create = (NT_CREATE_KEYED_EVENT)Resolve(L"ntdll.dll", "NtCreateKeyedEvent");
    NT_RELEASE_KEYED_EVENT release = (NT_RELEASE_KEYED_EVENT)Resolve(L"ntdll.dll", "NtReleaseKeyedEvent");
    static LONG keyWord;
    LONGLONG noWait = 0;
    HANDLE keyedEvent = NULL;
    LONG status;

    Verdict(create != NULL && release != NULL, "keyedevent-exports", 0);
    if (create == NULL || release == NULL) return;
    status = create(&keyedEvent, 0x001F0003UL /* EVENT_ALL_ACCESS */, NULL, 0);
    Verdict(status == 0 && keyedEvent != NULL, "keyedevent-create", (DWORD)status);
    if (status != 0) return;
    status = release(keyedEvent, (PVOID)&keyWord, FALSE, &noWait);
    Verdict(status == STATUS_TIMEOUT_, "keyedevent-release-no-waiter", (DWORD)status);
    CloseHandle(keyedEvent);
}

void start(void)
{
    TestPageFiles();
    TestSubjectPackages();
    TestCallAttributes();
    TestInfFunctions();
    TestInfSection();
    TestKeyedEvent();
    Emit("KAVUTEST: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
