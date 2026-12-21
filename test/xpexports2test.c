/*===========================================================================
  xpexports2test.c -- XPEXP2T.EXE: on-target test of the Windows XP functions
                      the augmented advapi32, gdi32 and shell32 publish from
                      ExAdvapi, ExGdi and ExShell in the second round of
                      DEFERRED_LOWLEVEL.md E (E2).

  The advapi32 and gdi32 functions are IMPORTED by name, as a program written
  for Windows XP imports them: on a Windows 2000 without them the program does
  not start. shell32's is looked up by name. Each check gives Windows XP's own
  answer, so the same verdicts print on Windows XP SP3 (the functions are its
  own) and on Windows 2000 + ExWrapper:

    hash-*      MD4Init / MD4Update / MD4Final, MD5Init / MD5Update / MD5Final,
                A_SHAInit / A_SHAUpdate / A_SHAFinal: the digests of "abc" and
                of a message given in pieces, and EVERY byte of the context a
                program can look into after each scenario -- XP's layouts (the
                MD4 state before its count, the MD5 count before its state,
                SHA-1's byte count), the block XP's update loop leaves behind
                for an aligned and a misaligned buffer, MD5Final and MD4Final
                clearing the block, A_SHAFinal starting the context again, an
                update after the final call. The expected values are Windows XP
                SP3's advapi32 run in the CPU emulator over the same scenarios
                (an FNV-1a checksum of the context bytes and the digest);
    savekey-*   RegSaveKeyExW / RegSaveKeyExA with each format: a key saved as
                a hive file ("regf"), an existing file (ERROR_ALREADY_EXISTS),
                HKEY_PERFORMANCE_DATA, a NULL name, a format XP's kernel
                refuses, REG_NO_COMPRESSION for a key that is not the root of
                its hive, for HKEY_LOCAL_MACHINE (the master hive) and for the
                root of the user's hive, the merged HKEY_CLASSES_ROOT, all of it
                without SeBackupPrivilege; the file each refusal leaves; the
                hive version each format writes is reported (Windows XP writes
                REG_LATEST_FORMAT as 1.5, Windows 2000 has 1.3 only);
    untrusted-* IsTokenUntrusted: the process token, and a restricted copy
                whose user SID is deny-only;
    codeauthz-* CreateCodeAuthzLevel / CloseCodeAuthzLevel /
                GetInformationCodeAuthzLevelW: the same functions as
                SaferCreateLevel / SaferCloseLevel / SaferGetLevelInformation
                (one address each), a level created, read and closed;
    member-*    shell32's SHTestTokenMembership: Administrators and Guests;
    bits-*      gdi32's GdiGetBitmapBitsSize: core and info headers, the
                compressions XP computes and the ones it takes biSizeImage for,
                top-down, zero planes, a negative width, an overflowing product
                (the expected values are Windows XP SP3's gdi32's).

  The test runs as an administrator (SeBackupPrivilege is in the token,
  enabled and disabled by the test itself). Its files are made in %TEMP% and
  removed; its registry key is HKEY_CURRENT_USER\Software\ExWrapperTest\
  SaveKey, removed at the end.

  Results go to the console and to COM1, one "XPEXP2: PASS|FAIL <check>" line
  each, "XPEXP2: INFO" lines with values that may differ between systems,
  then "XPEXP2: RESULT pass=<n> fail=<m>"; the exit code is the number of
  failures. Everything is language-neutral (numbers, ASCII names, the
  well-known SIDs by their numbers).
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  kernel32: the harness's own needs.
---------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetFileSize(HANDLE, PDWORD);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);

/*---------------------------------------------------------------------------
  advapi32: the harness's own needs.
---------------------------------------------------------------------------*/
typedef HANDLE HKEY;
__declspec(dllimport) BOOL WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
__declspec(dllimport) BOOL WINAPI AdjustTokenPrivileges(HANDLE, BOOL, PVOID, DWORD, PVOID, PDWORD);
__declspec(dllimport) BOOL WINAPI GetTokenInformation(HANDLE, int, PVOID, DWORD, PDWORD);
__declspec(dllimport) BOOL WINAPI CreateRestrictedToken(HANDLE, DWORD, DWORD, PVOID, DWORD, PVOID, DWORD, PVOID,
                                                        HANDLE *);
__declspec(dllimport) LONG WINAPI RegCreateKeyExW(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HKEY *, PDWORD);
__declspec(dllimport) LONG WINAPI RegSetValueExW(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG WINAPI RegDeleteKeyW(HKEY, LPCWSTR);
__declspec(dllimport) LONG WINAPI RegCloseKey(HKEY);

/*---------------------------------------------------------------------------
  The functions under test (advapi32 and gdi32 by import; shell32 by name).
---------------------------------------------------------------------------*/
__declspec(dllimport) VOID WINAPI MD4Init(PVOID);
__declspec(dllimport) VOID WINAPI MD4Update(PVOID, const BYTE *, unsigned int);
__declspec(dllimport) VOID WINAPI MD4Final(PVOID);
__declspec(dllimport) VOID WINAPI MD5Init(PVOID);
__declspec(dllimport) VOID WINAPI MD5Update(PVOID, const BYTE *, unsigned int);
__declspec(dllimport) VOID WINAPI MD5Final(PVOID);
__declspec(dllimport) VOID WINAPI A_SHAInit(PVOID);
__declspec(dllimport) VOID WINAPI A_SHAUpdate(PVOID, const BYTE *, unsigned int);
__declspec(dllimport) VOID WINAPI A_SHAFinal(PVOID, BYTE *);
__declspec(dllimport) LONG WINAPI RegSaveKeyExW(HKEY, LPCWSTR, PVOID, DWORD);
__declspec(dllimport) LONG WINAPI RegSaveKeyExA(HKEY, LPCSTR, PVOID, DWORD);
__declspec(dllimport) BOOL WINAPI IsTokenUntrusted(HANDLE);
__declspec(dllimport) BOOL WINAPI CreateCodeAuthzLevel(DWORD, DWORD, DWORD, HANDLE *, PVOID);
__declspec(dllimport) BOOL WINAPI CloseCodeAuthzLevel(HANDLE);
__declspec(dllimport) BOOL WINAPI GetInformationCodeAuthzLevelW(HANDLE, DWORD, PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD WINAPI GdiGetBitmapBitsSize(PVOID);

typedef BOOL (WINAPI *PFN_SHTestTokenMembership)(HANDLE token, ULONG relativeId);

/*---------------------------------------------------------------------------
  Constants (winnt.h, winbase.h, winreg.h, winsafer.h, winerror.h)
---------------------------------------------------------------------------*/
#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_READ_               0x80000000UL
#define GENERIC_WRITE_              0x40000000UL
#define OPEN_EXISTING_              3UL
#define FILE_SHARE_READ_            1UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define INVALID_FILE_ATTRIBUTES_    0xFFFFFFFFUL

#define HKEY_CLASSES_ROOT_          ((HKEY)(ULONG_PTR)0x80000000UL)
#define HKEY_CURRENT_USER_          ((HKEY)(ULONG_PTR)0x80000001UL)
#define HKEY_LOCAL_MACHINE_         ((HKEY)(ULONG_PTR)0x80000002UL)
#define HKEY_PERFORMANCE_DATA_      ((HKEY)(ULONG_PTR)0x80000004UL)
#define KEY_ALL_ACCESS_             0xF003FUL
#define REG_SZ_                     1UL
#define REG_STANDARD_FORMAT_        1UL
#define REG_LATEST_FORMAT_          2UL
#define REG_NO_COMPRESSION_         4UL

#define TOKEN_ADJUST_PRIVILEGES_    0x0020UL
#define TOKEN_QUERY_                0x0008UL
#define TOKEN_DUPLICATE_            0x0002UL
#define TOKEN_IMPERSONATE_          0x0004UL
#define TOKEN_ASSIGN_PRIMARY_       0x0001UL
#define SE_PRIVILEGE_ENABLED_       0x00000002UL
#define SE_BACKUP_PRIVILEGE_        17UL
#define TOKEN_USER_CLASS            1

#define SAFER_SCOPEID_MACHINE_      1UL
#define SAFER_LEVELID_FULLYTRUSTED_ 0x40000UL
#define SAFER_LEVEL_OPEN_           1UL
#define SAFER_OBJECT_LEVEL_ID_      1UL

#define DOMAIN_ALIAS_RID_ADMINS_    0x220UL
#define DOMAIN_ALIAS_RID_GUESTS_    0x222UL

#define ERROR_SUCCESS_              0UL
#define ERROR_ACCESS_DENIED_        5UL
#define ERROR_INVALID_HANDLE_       6UL
#define ERROR_INVALID_PARAMETER_    87UL
#define ERROR_ALREADY_EXISTS_       183UL
#define ERROR_MORE_DATA_            234UL
#define ERROR_PRIVILEGE_NOT_HELD_   1314UL

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as xpkernel32test.c).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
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
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int index;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (index = 9; index >= 2; index--) { text[index] = digits[value & 15u]; value >>= 4; }
    Emit(text);
}

static void Verdict(BOOL passed, const char *check)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "XPEXP2: PASS " : "XPEXP2: FAIL ");
    Emit(check);
}

static void VerdictValue(BOOL passed, const char *check, const char *name, DWORD value)
{
    Verdict(passed, check);
    Emit(" "); Emit(name); Emit("="); EmitHex(value); Emit("\n");
}

static void Info(const char *what, DWORD value)
{
    Emit("XPEXP2: INFO "); Emit(what); Emit("="); EmitHex(value); Emit("\n");
}

/*---------------------------------------------------------------------------
  hash-*: scenarios over each algorithm, every context byte checked.
---------------------------------------------------------------------------*/
#define MD_CONTEXT_BYTES    0x68        /* MD4_CTX, MD5_CTX                         */
#define SHA_CONTEXT_BYTES   0x74        /* A_SHA_CTX                                */
#define CONTEXT_FILL        0xCC
#define HASH_DATA_BYTES     512

enum { HASH_MD4, HASH_MD5, HASH_SHA };

/* one step of a scenario: 'I'nit, 'A' an update with "abc", 'U'pdate with
   `length` bytes of the data pattern starting `misalignment` bytes past a
   16-byte boundary, 'F'inal */
typedef struct _HASH_STEP {
    char  operation;
    WORD  length;
    BYTE  misalignment;
} HASH_STEP;

typedef struct _HASH_SCENARIO {
    const char      *name;
    int              algorithm;
    const HASH_STEP *steps;
    int              stepCount;
    DWORD            expectedChecksum;      /* Windows XP SP3's advapi32, in the CPU emulator */
} HASH_SCENARIO;

static const HASH_STEP g_stepsAbc[] = { {'I'}, {'A'}, {'F'} };
static const HASH_STEP g_stepsPieces[] = { {'I'}, {'U', 7, 0}, {'U', 64, 0}, {'U', 129, 1}, {'U', 0, 3}, {'F'} };
static const HASH_STEP g_stepsAligned130[] = { {'I'}, {'U', 130, 0} };
static const HASH_STEP g_stepsMisaligned130By2[] = { {'I'}, {'U', 130, 2} };
static const HASH_STEP g_stepsMisaligned130By3[] = { {'I'}, {'U', 130, 3} };
static const HASH_STEP g_stepsMd5AfterFinal[] = { {'I'}, {'A'}, {'F'}, {'U', 70, 2}, {'F'} };
static const HASH_STEP g_stepsMd4AfterFinal[] = { {'I'}, {'A'}, {'F'}, {'U', 130, 0}, {'F'} };
static const HASH_STEP g_stepsShaAfterFinal[] = { {'I'}, {'A'}, {'F'}, {'A'}, {'F'} };
static const HASH_STEP g_stepsMd5FinalTwice[] = { {'I'}, {'U', 55, 0}, {'F'}, {'F'} };
static const HASH_STEP g_stepsShaFinalTwice[] = { {'I'}, {'U', 56, 1}, {'F'}, {'F'} };

#define STEPS(table) table, (int)(sizeof(table) / sizeof(table[0]))
static const HASH_SCENARIO g_hashScenarios[] = {
    { "hash-md5-abc",            HASH_MD5, STEPS(g_stepsAbc),               0xCEFBC26F },
    { "hash-md4-abc",            HASH_MD4, STEPS(g_stepsAbc),               0xA1F32CDF },
    { "hash-sha-abc",            HASH_SHA, STEPS(g_stepsAbc),               0x232D069E },
    { "hash-md5-pieces",         HASH_MD5, STEPS(g_stepsPieces),            0x9F59B2ED },
    { "hash-md4-pieces",         HASH_MD4, STEPS(g_stepsPieces),            0x4D92FE3D },
    { "hash-sha-pieces",         HASH_SHA, STEPS(g_stepsPieces),            0xB64EA5D7 },
    { "hash-md5-aligned-130",    HASH_MD5, STEPS(g_stepsAligned130),        0x924EE259 },
    { "hash-md5-misaligned-130", HASH_MD5, STEPS(g_stepsMisaligned130By2),  0x80E077C8 },
    { "hash-sha-misaligned-130", HASH_SHA, STEPS(g_stepsMisaligned130By3),  0x37A3E5FB },
    { "hash-md5-after-final",    HASH_MD5, STEPS(g_stepsMd5AfterFinal),     0x5E06AE13 },
    { "hash-md4-after-final",    HASH_MD4, STEPS(g_stepsMd4AfterFinal),     0x0FE5C549 },
    { "hash-sha-after-final",    HASH_SHA, STEPS(g_stepsShaAfterFinal),     0x232D069E },
    { "hash-md5-final-twice",    HASH_MD5, STEPS(g_stepsMd5FinalTwice),     0xF31221B9 },
    { "hash-sha-final-twice",    HASH_SHA, STEPS(g_stepsShaFinalTwice),     0x9F215CEF },
};

__declspec(align(16)) static BYTE g_hashData[HASH_DATA_BYTES + 16];
static BYTE g_context[SHA_CONTEXT_BYTES];
static BYTE g_digest[32];

static DWORD Fnv1a(DWORD value, const BYTE *bytes, DWORD count)
{
    DWORD index;
    for (index = 0; index < count; index++) value = (value ^ bytes[index]) * 0x01000193UL;
    return value;
}

static void RunHashScenario(const HASH_SCENARIO *scenario)
{
    static const BYTE abc[4] = { 'a', 'b', 'c', 0 };
    DWORD contextBytes = scenario->algorithm == HASH_SHA ? SHA_CONTEXT_BYTES : MD_CONTEXT_BYTES;
    DWORD checksum = 0x811C9DC5UL, index;
    int step;

    for (index = 0; index < sizeof(g_context); index++) g_context[index] = CONTEXT_FILL;
    for (index = 0; index < sizeof(g_digest); index++) g_digest[index] = CONTEXT_FILL;
    for (step = 0; step < scenario->stepCount; step++) {
        const HASH_STEP *current = &scenario->steps[step];
        const BYTE *data = current->operation == 'A' ? abc : g_hashData + current->misalignment;
        unsigned int length = current->operation == 'A' ? 3 : current->length;
        switch (current->operation) {
        case 'I':
            if (scenario->algorithm == HASH_MD4) MD4Init(g_context);
            else if (scenario->algorithm == HASH_MD5) MD5Init(g_context);
            else A_SHAInit(g_context);
            break;
        case 'A':
        case 'U':
            if (scenario->algorithm == HASH_MD4) MD4Update(g_context, data, length);
            else if (scenario->algorithm == HASH_MD5) MD5Update(g_context, data, length);
            else A_SHAUpdate(g_context, data, length);
            break;
        default:
            if (scenario->algorithm == HASH_MD4) MD4Final(g_context);
            else if (scenario->algorithm == HASH_MD5) MD5Final(g_context);
            else A_SHAFinal(g_context, g_digest);
            break;
        }
    }
    checksum = Fnv1a(checksum, g_context, contextBytes);
    if (scenario->algorithm == HASH_SHA) checksum = Fnv1a(checksum, g_digest, 20);
    VerdictValue(checksum == scenario->expectedChecksum, scenario->name, "checksum", checksum);
}

static void CheckHashes(void)
{
    DWORD index;
    /* the data pattern, 16-aligned (the scenarios add their misalignment) */
    BYTE *aligned = (BYTE *)(((ULONG_PTR)g_hashData + 15) & ~(ULONG_PTR)15);
    if (aligned != g_hashData) {
        Verdict(FALSE, "hash-data-alignment (the static buffer is not 16-byte aligned)\n");
        return;
    }
    for (index = 0; index < HASH_DATA_BYTES; index++) g_hashData[index] = (BYTE)((index * 7 + 3) & 0xFF);
    for (index = 0; index < sizeof(g_hashScenarios) / sizeof(g_hashScenarios[0]); index++)
        RunHashScenario(&g_hashScenarios[index]);
}

/*---------------------------------------------------------------------------
  savekey-*: RegSaveKeyExW / RegSaveKeyExA.
---------------------------------------------------------------------------*/
static WCHAR g_tempDirectory[260];
static WCHAR g_hivePath[300];
static char  g_hivePathNarrow[300];
static HANDLE g_processToken;

static const WCHAR g_testKeyPath[] = { 'S','o','f','t','w','a','r','e','\\','E','x','W','r','a','p','p','e','r',
                                       'T','e','s','t','\\','S','a','v','e','K','e','y', 0 };
static const WCHAR g_testParentPath[] = { 'S','o','f','t','w','a','r','e','\\','E','x','W','r','a','p','p','e','r',
                                          'T','e','s','t', 0 };

/* The test's hive file: %TEMP%XPEXP2-<n>.HIV, wide and narrow. */
static void MakeHivePath(int number)
{
    static const char prefix[] = "XPEXP2-";
    static const char suffix[] = ".HIV";
    DWORD position = 0, index;
    for (index = 0; g_tempDirectory[index] != 0 && position < 250; index++) g_hivePath[position++] = g_tempDirectory[index];
    for (index = 0; prefix[index] != 0; index++) g_hivePath[position++] = (WCHAR)prefix[index];
    if (number >= 10) g_hivePath[position++] = (WCHAR)('0' + number / 10);
    g_hivePath[position++] = (WCHAR)('0' + number % 10);
    for (index = 0; suffix[index] != 0; index++) g_hivePath[position++] = (WCHAR)suffix[index];
    g_hivePath[position] = 0;
    for (index = 0; index <= position; index++) g_hivePathNarrow[index] = (char)g_hivePath[index];
    DeleteFileW(g_hivePath);
}

static BOOL HiveFileExists(void)
{
    return GetFileAttributesW(g_hivePath) != INVALID_FILE_ATTRIBUTES_;
}

/* The saved file: its size, and the hive version when it is one ("regf",
   major at offset 14h, minor at 18h); 0xFFFFFFFF when it is not. */
static DWORD HiveFileVersion(DWORD *size)
{
    BYTE header[0x20];
    DWORD read = 0, version = 0xFFFFFFFFUL;
    HANDLE file = CreateFileW(g_hivePath, GENERIC_READ_, FILE_SHARE_READ_, NULL, OPEN_EXISTING_, 0, NULL);
    *size = 0;
    if (file == INVALID_HANDLE_VALUE_) return version;
    *size = GetFileSize(file, NULL);
    if (ReadFile(file, header, sizeof(header), &read, NULL) && read == sizeof(header) &&
        header[0] == 'r' && header[1] == 'e' && header[2] == 'g' && header[3] == 'f')
        version = ((DWORD)header[0x14] << 16) | header[0x18];
    CloseHandle(file);
    return version;
}

static void SetBackupPrivilege(BOOL enable)
{
    struct { DWORD Count; DWORD LowPart; LONG HighPart; DWORD Attributes; } privileges;
    privileges.Count = 1;
    privileges.LowPart = SE_BACKUP_PRIVILEGE_;
    privileges.HighPart = 0;
    privileges.Attributes = enable ? SE_PRIVILEGE_ENABLED_ : 0;
    AdjustTokenPrivileges(g_processToken, FALSE, &privileges, 0, NULL, NULL);
}

/* One save: the result and, with `fileStays`, whether the file is there after. */
static void SaveCase(const char *check, int number, BOOL narrow, HKEY key, BOOL nullName, DWORD format,
                     LONG expected, int fileExpectation /* 1 there, 0 not there, -1 not checked */)
{
    LONG result;
    BOOL there;
    MakeHivePath(number);
    if (narrow) result = RegSaveKeyExA(key, nullName ? NULL : g_hivePathNarrow, NULL, format);
    else result = RegSaveKeyExW(key, nullName ? NULL : g_hivePath, NULL, format);
    there = HiveFileExists();
    Verdict(result == expected && (fileExpectation < 0 || there == (fileExpectation == 1)), check);
    Emit(" result="); EmitUnsigned((DWORD)result); Emit(" file="); EmitUnsigned(there); Emit("\n");
}

static void CheckSaveKey(void)
{
    HKEY testKey = NULL;
    DWORD disposition, size, version;
    LONG result;
    static const WCHAR valueName[] = { 'V','a','l','u','e', 0 };
    static const WCHAR valueData[] = { 'E','x','W','r','a','p','p','e','r', 0 };
    char longNarrow[300];
    DWORD index;

    if (RegCreateKeyExW(HKEY_CURRENT_USER_, g_testKeyPath, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &testKey,
                        &disposition) != 0) {
        Verdict(FALSE, "savekey-setup (the test key could not be created)\n");
        return;
    }
    RegSetValueExW(testKey, valueName, 0, REG_SZ_, (const BYTE *)valueData, sizeof(valueData));

    SetBackupPrivilege(TRUE);
    /* a key saved in each format Windows 2000 and XP both write */
    MakeHivePath(1);
    result = RegSaveKeyExW(testKey, g_hivePath, NULL, REG_STANDARD_FORMAT_);
    version = HiveFileVersion(&size);
    Verdict(result == ERROR_SUCCESS_ && version == 0x00010003UL, "savekey-standard");
    Emit(" result="); EmitUnsigned((DWORD)result); Emit(" version="); EmitHex(version); Emit("\n");
    result = RegSaveKeyExW(testKey, g_hivePath, NULL, REG_STANDARD_FORMAT_);
    VerdictValue(result == ERROR_ALREADY_EXISTS_, "savekey-existing-file", "result", (DWORD)result);

    MakeHivePath(2);
    result = RegSaveKeyExW(testKey, g_hivePath, NULL, REG_LATEST_FORMAT_);
    version = HiveFileVersion(&size);
    Verdict(result == ERROR_SUCCESS_ && (version >> 16) == 1, "savekey-latest");
    Emit(" result="); EmitUnsigned((DWORD)result); Emit("\n");
    Info("savekey-latest-hive-minor-version", version & 0xFFFF);   /* XP 5, Windows 2000 3 */

    MakeHivePath(3);
    result = RegSaveKeyExA(testKey, g_hivePathNarrow, NULL, REG_STANDARD_FORMAT_);
    version = HiveFileVersion(&size);
    Verdict(result == ERROR_SUCCESS_ && version == 0x00010003UL, "savekey-standard-ansi");
    Emit(" result="); EmitUnsigned((DWORD)result); Emit(" version="); EmitHex(version); Emit("\n");

    /* the refusals, and the file each leaves */
    SaveCase("savekey-performance-data", 4, FALSE, HKEY_PERFORMANCE_DATA_, FALSE, REG_STANDARD_FORMAT_,
             ERROR_INVALID_HANDLE_, 0);
    SaveCase("savekey-null-name", 5, FALSE, testKey, TRUE, REG_STANDARD_FORMAT_, ERROR_INVALID_PARAMETER_, -1);
    SaveCase("savekey-null-name-format-0", 5, FALSE, testKey, TRUE, 0, ERROR_INVALID_PARAMETER_, -1);
    SaveCase("savekey-format-0", 6, FALSE, testKey, FALSE, 0, ERROR_INVALID_PARAMETER_, 1);
    SaveCase("savekey-format-3", 7, FALSE, testKey, FALSE, 3, ERROR_INVALID_PARAMETER_, 1);
    SaveCase("savekey-format-8", 8, FALSE, testKey, FALSE, 8, ERROR_INVALID_PARAMETER_, 1);
    SaveCase("savekey-no-compression-not-root", 9, FALSE, testKey, FALSE, REG_NO_COMPRESSION_,
             ERROR_INVALID_PARAMETER_, 1);
    SaveCase("savekey-no-compression-master-hive", 10, FALSE, HKEY_LOCAL_MACHINE_, FALSE, REG_NO_COMPRESSION_,
             ERROR_ACCESS_DENIED_, 1);
    SaveCase("savekey-standard-master-hive", 11, FALSE, HKEY_LOCAL_MACHINE_, FALSE, REG_STANDARD_FORMAT_,
             ERROR_ACCESS_DENIED_, 1);
    SaveCase("savekey-classes-root", 12, FALSE, HKEY_CLASSES_ROOT_, FALSE, REG_STANDARD_FORMAT_,
             ERROR_INVALID_PARAMETER_, 1);
    SaveCase("savekey-classes-root-no-compression", 13, FALSE, HKEY_CLASSES_ROOT_, FALSE, REG_NO_COMPRESSION_,
             ERROR_INVALID_PARAMETER_, 1);
    SaveCase("savekey-no-compression-not-root-ansi", 14, TRUE, testKey, FALSE, REG_NO_COMPRESSION_,
             ERROR_INVALID_PARAMETER_, 1);
    SaveCase("savekey-format-0-ansi", 15, TRUE, testKey, FALSE, 0, ERROR_INVALID_PARAMETER_, 1);

    /* the root of the user's own hive, uncompressed on XP (compacted here) */
    MakeHivePath(16);
    result = RegSaveKeyExW(HKEY_CURRENT_USER_, g_hivePath, NULL, REG_NO_COMPRESSION_);
    version = HiveFileVersion(&size);
    Verdict(result == ERROR_SUCCESS_ && (version >> 16) == 1, "savekey-no-compression-hive-root");
    Emit(" result="); EmitUnsigned((DWORD)result); Emit("\n");
    Info("savekey-no-compression-hive-root-bytes", size);

    /* a name longer than the thread's static string (the ANSI form) */
    for (index = 0; index < 280; index++) longNarrow[index] = 'x';
    longNarrow[280] = 0;
    result = RegSaveKeyExA(testKey, longNarrow, NULL, REG_NO_COMPRESSION_);
    VerdictValue(result == ERROR_MORE_DATA_, "savekey-long-name-ansi", "result", (DWORD)result);
    result = RegSaveKeyExA(testKey, longNarrow, NULL, REG_STANDARD_FORMAT_);
    VerdictValue(result == ERROR_MORE_DATA_, "savekey-long-name-ansi-standard", "result", (DWORD)result);

    /* without SeBackupPrivilege: the file is made, then the kernel refuses */
    SetBackupPrivilege(FALSE);
    SaveCase("savekey-no-privilege-standard", 17, FALSE, testKey, FALSE, REG_STANDARD_FORMAT_,
             ERROR_PRIVILEGE_NOT_HELD_, 1);
    SaveCase("savekey-no-privilege-format-0", 18, FALSE, testKey, FALSE, 0, ERROR_PRIVILEGE_NOT_HELD_, 1);
    SaveCase("savekey-no-privilege-no-compression", 19, FALSE, testKey, FALSE, REG_NO_COMPRESSION_,
             ERROR_PRIVILEGE_NOT_HELD_, 1);
    SaveCase("savekey-no-privilege-classes-root", 20, FALSE, HKEY_CLASSES_ROOT_, FALSE, REG_NO_COMPRESSION_,
             ERROR_INVALID_PARAMETER_, 1);

    for (index = 1; index <= 20; index++) MakeHivePath((int)index);   /* removes each */
    RegCloseKey(testKey);
    RegDeleteKeyW(HKEY_CURRENT_USER_, g_testKeyPath);
    RegDeleteKeyW(HKEY_CURRENT_USER_, g_testParentPath);
}

/*---------------------------------------------------------------------------
  untrusted-*, codeauthz-*, member-*
---------------------------------------------------------------------------*/
static void CheckTokens(void)
{
    BYTE userBuffer[256];
    DWORD returned = 0;
    HANDLE restricted = NULL;
    BOOL result;
    struct { PVOID Sid; DWORD Attributes; } denyOnly;
    HMODULE shell32;
    PFN_SHTestTokenMembership testTokenMembership;

    result = IsTokenUntrusted(g_processToken);
    VerdictValue(result == FALSE, "untrusted-process-token", "result", (DWORD)result);
    if (GetTokenInformation(g_processToken, TOKEN_USER_CLASS, userBuffer, sizeof(userBuffer), &returned)) {
        denyOnly.Sid = *(PVOID *)userBuffer;
        denyOnly.Attributes = 0;
        if (CreateRestrictedToken(g_processToken, 0, 1, &denyOnly, 0, NULL, 0, NULL, &restricted)) {
            result = IsTokenUntrusted(restricted);
            VerdictValue(result == TRUE, "untrusted-user-deny-only", "result", (DWORD)result);
            CloseHandle(restricted);
        } else {
            Verdict(FALSE, "untrusted-user-deny-only (no restricted token)\n");
        }
    } else {
        Verdict(FALSE, "untrusted-user-deny-only (no TokenUser)\n");
    }

    {
        static const WCHAR advapiName[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
        HMODULE advapi32 = GetModuleHandleW(advapiName);
        HANDLE level = NULL;
        DWORD levelId = 0;
        Verdict(advapi32 != NULL &&
                GetProcAddress(advapi32, "CreateCodeAuthzLevel") == GetProcAddress(advapi32, "SaferCreateLevel") &&
                GetProcAddress(advapi32, "CloseCodeAuthzLevel") == GetProcAddress(advapi32, "SaferCloseLevel") &&
                GetProcAddress(advapi32, "GetInformationCodeAuthzLevelW") ==
                    GetProcAddress(advapi32, "SaferGetLevelInformation") &&
                GetProcAddress(advapi32, "SaferCreateLevel") != NULL,
                "codeauthz-same-functions-as-safer\n");
        result = CreateCodeAuthzLevel(SAFER_SCOPEID_MACHINE_, SAFER_LEVELID_FULLYTRUSTED_, SAFER_LEVEL_OPEN_, &level,
                                      NULL);
        VerdictValue(result == TRUE && level != NULL, "codeauthz-create", "result", (DWORD)result);
        if (result) {
            result = GetInformationCodeAuthzLevelW(level, SAFER_OBJECT_LEVEL_ID_, &levelId, sizeof(levelId),
                                                   &returned);
            Verdict(result == TRUE && levelId == SAFER_LEVELID_FULLYTRUSTED_ && returned == sizeof(levelId),
                    "codeauthz-level-id");
            Emit(" result="); EmitUnsigned((DWORD)result); Emit(" level="); EmitHex(levelId); Emit("\n");
            result = CloseCodeAuthzLevel(level);
            VerdictValue(result == TRUE, "codeauthz-close", "result", (DWORD)result);
        }
    }

    {
        static const WCHAR shellName[] = { 's','h','e','l','l','3','2','.','d','l','l', 0 };
        shell32 = LoadLibraryW(shellName);
        testTokenMembership = shell32 != NULL ?
            (PFN_SHTestTokenMembership)GetProcAddress(shell32, "SHTestTokenMembership") : NULL;
        Verdict(testTokenMembership != NULL, "member-export\n");
        if (testTokenMembership != NULL) {
            result = testTokenMembership(NULL, DOMAIN_ALIAS_RID_ADMINS_);
            VerdictValue(result == TRUE, "member-administrators", "result", (DWORD)result);
            result = testTokenMembership(NULL, DOMAIN_ALIAS_RID_GUESTS_);
            VerdictValue(result == FALSE, "member-guests", "result", (DWORD)result);
        }
    }
}

/*---------------------------------------------------------------------------
  bits-*: GdiGetBitmapBitsSize (expected values: Windows XP SP3's gdi32).
---------------------------------------------------------------------------*/
typedef struct _BITS_CASE {
    const char *name;
    BOOL        core;
    LONG        width, height;
    WORD        planes, bitCount;
    DWORD       headerSize, compression, sizeImage;
    DWORD       expected;
} BITS_CASE;

static const BITS_CASE g_bitsCases[] = {
    { "bits-core-3x5-24",          TRUE,  3, 5,           1, 24, 12,  0,  0,        0x0000003C },
    { "bits-core-zero-planes",     TRUE,  9, 9,           0, 8,  12,  0,  0,        0x00000000 },
    { "bits-640x480-32",           FALSE, 640, 480,       1, 32, 40,  0,  0,        0x0012C000 },
    { "bits-top-down-17x3-8",      FALSE, 17, -3,         1, 8,  40,  0,  0,        0x0000003C },
    { "bits-rle8-size-image",      FALSE, 100, 100,       1, 8,  40,  1,  0x12345,  0x00012345 },
    { "bits-rle4-zero-size-image", FALSE, 100, 100,       1, 4,  40,  2,  0,        0x00000000 },
    { "bits-bitfields-10x2-16",    FALSE, 10, 2,          1, 16, 40,  3,  0x777,    0x00000028 },
    { "bits-compression-10",       FALSE, 33, 4,          1, 1,  40,  10, 0x777,    0x00000020 },
    { "bits-jpeg-size-image",      FALSE, 33, 4,          1, 24, 40,  4,  0x4242,   0x00004242 },
    { "bits-v5-header",            FALSE, 5, 5,           1, 24, 124, 0,  0,        0x00000050 },
    { "bits-negative-width",       FALSE, -17, 3,         1, 8,  40,  0,  0,        0xFFFFFFD0 },
    { "bits-zero-planes",          FALSE, 17, 3,          0, 8,  40,  0,  0,        0x00000000 },
    { "bits-overflowing-product",  FALSE, 0x7FFFFFFF, 2,  1, 32, 40,  0,  0,        0xFFFFFFF8 },
};

static void CheckBitmapBitsSize(void)
{
    DWORD header[16], index, answer;
    for (index = 0; index < sizeof(g_bitsCases) / sizeof(g_bitsCases[0]); index++) {
        const BITS_CASE *bitsCase = &g_bitsCases[index];
        DWORD word;
        for (word = 0; word < 16; word++) header[word] = 0;
        header[0] = bitsCase->headerSize;
        if (bitsCase->core) {
            header[1] = ((DWORD)(WORD)bitsCase->height << 16) | (WORD)bitsCase->width;
            header[2] = ((DWORD)bitsCase->bitCount << 16) | bitsCase->planes;
        } else {
            header[1] = (DWORD)bitsCase->width;
            header[2] = (DWORD)bitsCase->height;
            header[3] = ((DWORD)bitsCase->bitCount << 16) | bitsCase->planes;
            header[4] = bitsCase->compression;
            header[5] = bitsCase->sizeImage;
        }
        answer = GdiGetBitmapBitsSize(header);
        VerdictValue(answer == bitsCase->expected, bitsCase->name, "size", answer);
    }
}

/*---------------------------------------------------------------------------
  Entry point
---------------------------------------------------------------------------*/
void __stdcall start(void)
{
    DWORD length = GetTempPathW(250, g_tempDirectory);
    if (length == 0 || length >= 250) g_tempDirectory[0] = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES_ | TOKEN_QUERY_ | TOKEN_DUPLICATE_ |
                          TOKEN_IMPERSONATE_ | TOKEN_ASSIGN_PRIMARY_, &g_processToken))
        g_processToken = NULL;

    CheckHashes();
    CheckSaveKey();
    CheckTokens();
    CheckBitmapBitsSize();

    if (g_processToken != NULL) CloseHandle(g_processToken);
    Emit("XPEXP2: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
