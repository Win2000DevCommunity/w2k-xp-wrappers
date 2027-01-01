/*===========================================================================
  driverpolicytest.c -- DRVPOLCY.EXE: packages signed for another Windows, in a
                        setup program that was given it, and afterwards
                        (modules/extrust/extrust_driverpolicy.c,
                        extrust_catalogversion.c).

  The program makes a catalog signed for Windows XP alone ("2:5.1") that lists
  its own file, with the code of ExWrapper's installer (modules/exsetupgui/
  excatalog.c, exlocaltrust.c), and has this machine trust its root as long as
  it runs. Then it asks WinVerifyTrust about the file with the policy for
  drivers, as setupapi and Windows File Protection do. It is "given" a version
  as ExCompat and ExSpoof give one: in its process environment block.

    hash             Windows' hash of the file is the one in the catalog
    plain            the program sees Windows 2000: ERROR_APP_WRONG_OS
    given            it sees Windows XP: accepted
    given-other      it sees Windows Vista: ERROR_APP_WRONG_OS
    given-unknown    it sees Windows XP, and the catalog does not list the file:
                     not accepted
    windows-plain,   a file of Windows 2000's own, in its own catalog, is accepted
    windows-given    by a program that sees either
    named-*          a caller that names a version (DRIVER_VER_INFO) gets the
                     answer for that one, whatever the program sees
    added-given      the catalog added by the program while it sees Windows XP is
                     accepted in the catalog store by one that sees Windows 2000
    added-plain      added again while it sees Windows 2000, it is refused
    removed          the removal of the catalog takes the note with it

  For Windows 2000 with ExWrapper; an administrator runs it. Output: "DRVPOLCY:
  PASS|FAIL <check>" on the console and COM1, the last line "DRVPOLCY: RESULT
  pass=... fail=...". Exit code: the number of failed checks.
===========================================================================*/
#include "excore.h"
#include "excatalog.h"
#include "exlocaltrust.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) DWORD   WINAPI GetFileSize(HANDLE, PDWORD);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) PVOID   WINAPI VirtualAlloc(PVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, DWORD *, DWORD *, PVOID, DWORD *);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);

#define ERROR_APP_WRONG_OS_     1151
#define HASH_BYTES              20u
#define CATALOG_NAME            L"EXWPOLCY.CAT"
#define NOTES_KEY               L"SOFTWARE\\ExWrapper\\CatalogVersions"
#define NOTE_NAME               L"{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\\EXWPOLCY.CAT"

/*---------------------------------------------------------------------------
  wintrust and crypt32 (wintrust.h, softpub.h, mscat.h, wincrypt.h).
---------------------------------------------------------------------------*/
typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } GUID_;
static GUID_ g_driverPolicy = { 0xF750E6C3, 0x38EE, 0x11D1, { 0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };

typedef struct { DWORD Size, Version; LPCWSTR Catalog, Tag, MemberFile; HANDLE Member; BYTE *Hash; DWORD HashBytes; PVOID Context; } MEMBER_;
typedef struct { DWORD Size; PVOID Policy, Sip; DWORD Ui, Revocation, Choice; MEMBER_ *Member; DWORD State; HANDLE Data; LPCWSTR Url; DWORD Flags; } TRUST_;
typedef struct { DWORD Major, Minor; } VERSION_;
typedef struct {                                            /* DRIVER_VER_INFO */
    DWORD Size; ULONG_PTR Reserved1, Reserved2; DWORD Platform, Version; WCHAR Versions[MAX_PATH], SignedBy[MAX_PATH];
    PVOID Signer; VERSION_ Low, High;
} VERSION_REQUEST;
typedef struct { DWORD Size; WCHAR Path[MAX_PATH]; } CATALOG_INFO_;

static LONG   (WINAPI *g_verify)(HANDLE, GUID_ *, TRUST_ *);
static BOOL   (WINAPI *g_acquire)(HANDLE *, const GUID_ *, DWORD);
static BOOL   (WINAPI *g_release)(HANDLE, DWORD);
static HANDLE (WINAPI *g_add)(HANDLE, LPWSTR, LPWSTR, DWORD);
static BOOL   (WINAPI *g_remove)(HANDLE, LPCWSTR, DWORD);
static BOOL   (WINAPI *g_releaseCatalog)(HANDLE, HANDLE, DWORD);
static HANDLE (WINAPI *g_find)(HANDLE, BYTE *, DWORD, DWORD, HANDLE *);
static BOOL   (WINAPI *g_pathOf)(HANDLE, CATALOG_INFO_ *, DWORD);
static BOOL   (WINAPI *g_hashOf)(HANDLE, DWORD *, BYTE *, DWORD);
static HANDLE (WINAPI *g_openStore)(LPCSTR, DWORD, HANDLE, DWORD, LPCWSTR);
static BOOL   (WINAPI *g_addCertificate)(HANDLE, DWORD, const BYTE *, DWORD, DWORD, PVOID *);
static BOOL   (WINAPI *g_deleteCertificate)(PVOID);
static BOOL   (WINAPI *g_freeCertificate)(PVOID);
static BOOL   (WINAPI *g_closeStore)(HANDLE, DWORD);

static BOOL FindFunctions(void)
{
    HMODULE wintrust = LoadLibraryW(L"wintrust.dll"), crypt32 = LoadLibraryW(L"crypt32.dll");
    *(FARPROC *)&g_verify = GetProcAddress(wintrust, "WinVerifyTrust");
    *(FARPROC *)&g_acquire = GetProcAddress(wintrust, "CryptCATAdminAcquireContext");
    *(FARPROC *)&g_release = GetProcAddress(wintrust, "CryptCATAdminReleaseContext");
    *(FARPROC *)&g_add = GetProcAddress(wintrust, "CryptCATAdminAddCatalog");
    *(FARPROC *)&g_remove = GetProcAddress(wintrust, "CryptCATAdminRemoveCatalog");
    *(FARPROC *)&g_releaseCatalog = GetProcAddress(wintrust, "CryptCATAdminReleaseCatalogContext");
    *(FARPROC *)&g_find = GetProcAddress(wintrust, "CryptCATAdminEnumCatalogFromHash");
    *(FARPROC *)&g_pathOf = GetProcAddress(wintrust, "CryptCATCatalogInfoFromContext");
    *(FARPROC *)&g_hashOf = GetProcAddress(wintrust, "CryptCATAdminCalcHashFromFileHandle");
    *(FARPROC *)&g_openStore = GetProcAddress(crypt32, "CertOpenStore");
    *(FARPROC *)&g_addCertificate = GetProcAddress(crypt32, "CertAddEncodedCertificateToStore");
    *(FARPROC *)&g_deleteCertificate = GetProcAddress(crypt32, "CertDeleteCertificateFromStore");
    *(FARPROC *)&g_freeCertificate = GetProcAddress(crypt32, "CertFreeCertificateContext");
    *(FARPROC *)&g_closeStore = GetProcAddress(crypt32, "CertCloseStore");
    return g_verify && g_acquire && g_release && g_add && g_remove && g_releaseCatalog && g_find && g_pathOf && g_hashOf &&
           g_openStore && g_addCertificate && g_deleteCertificate && g_freeCertificate && g_closeStore;
}

/*---------------------------------------------------------------------------
  Output.
---------------------------------------------------------------------------*/
static int g_passed, g_failed;

static void Emit(const char *text)
{
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD length = 0, written;
    int attempt;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11), text, length, &written, NULL);
    for (attempt = 0; attempt < 25 && port == INVALID_HANDLE_VALUE; attempt++) {
        port = CreateFileW(L"COM1", 0x40000000UL, 0, NULL, 3, 0, NULL);
        if (port == INVALID_HANDLE_VALUE) Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) { WriteFile(port, text, length, &written, NULL); CloseHandle(port); }
}

static void Line(const char *verdict, const char *check, DWORD value)
{
    char line[200];
    DWORD length = 0;
    int i;
    const char *parts[3];
    parts[0] = "DRVPOLCY: "; parts[1] = verdict; parts[2] = check;
    for (i = 0; i < 3; i++) { const char *text = parts[i]; while (*text != 0 && length < 160) line[length++] = *text++; }
    line[length++] = ' ';
    for (i = 28; i >= 0; i -= 4) line[length++] = "0123456789abcdef"[(value >> i) & 15];
    line[length++] = '\r'; line[length++] = '\n'; line[length] = 0;
    Emit(line);
}

static void Check(const char *check, BOOL isRight, DWORD value)
{
    if (isRight) g_passed++; else g_failed++;
    Line(isRight ? "PASS " : "FAIL ", check, value);
}

static void Number(char *target, DWORD value)
{
    char digits[11];
    int i = 10;
    digits[10] = 0;
    do digits[--i] = (char)('0' + value % 10); while ((value /= 10) != 0);
    while ((*target++ = digits[i++]) != 0) { }
}

/*---------------------------------------------------------------------------
  The version this program sees.
---------------------------------------------------------------------------*/
static VERSION_ g_running;

static void See(DWORD major, DWORD minor)
{
    BYTE *processEnvironmentBlock;
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(processEnvironmentBlock));
    *(volatile DWORD *)(processEnvironmentBlock + 0xA4) = major;
    *(volatile DWORD *)(processEnvironmentBlock + 0xA8) = minor;
}

/*---------------------------------------------------------------------------
  The question.
---------------------------------------------------------------------------*/
static LONG Ask(LPCWSTR catalog, LPCWSTR file, const BYTE *hash, VERSION_REQUEST *request)
{
    static WCHAR tag[2 * HASH_BYTES + 1];
    BYTE copy[HASH_BYTES];
    MEMBER_ member;
    TRUST_ trust;
    DWORD i;

    for (i = 0; i < HASH_BYTES; i++) {
        copy[i] = hash[i];
        tag[2 * i] = (WCHAR)(BYTE)"0123456789ABCDEF"[hash[i] >> 4];
        tag[2 * i + 1] = (WCHAR)(BYTE)"0123456789ABCDEF"[hash[i] & 15];
    }
    for (i = 0; i < sizeof(member); i++) ((volatile BYTE *)&member)[i] = 0;
    for (i = 0; i < sizeof(trust); i++) ((volatile BYTE *)&trust)[i] = 0;
    member.Size = sizeof(member);
    member.Catalog = catalog;
    member.Tag = tag;
    member.MemberFile = file;
    member.Hash = copy;
    member.HashBytes = HASH_BYTES;
    trust.Size = sizeof(trust);
    trust.Policy = request;
    trust.Ui = 2;                                   /* WTD_UI_NONE */
    trust.Choice = 2;                               /* WTD_CHOICE_CATALOG */
    trust.Member = &member;
    trust.Flags = 0x10;                             /* WTD_REVOCATION_CHECK_NONE */
    return g_verify(NULL, &g_driverPolicy, &trust);
}

static LONG AskNaming(LPCWSTR catalog, LPCWSTR file, const BYTE *hash, DWORD major, DWORD minor, BOOL *hasSigner)
{
    static VERSION_REQUEST request;
    DWORD i;
    LONG answer;

    for (i = 0; i < sizeof(request); i++) ((volatile BYTE *)&request)[i] = 0;
    request.Size = sizeof(request);
    request.Platform = 2;
    request.Low.Major = request.High.Major = major;
    request.Low.Minor = request.High.Minor = minor;
    answer = Ask(catalog, file, hash, &request);
    *hasSigner = request.SignedBy[0] != 0;
    if (request.Signer != NULL) g_freeCertificate(request.Signer);
    return answer;
}

/* The note kept with the catalog; 0: none. */
static DWORD Note(void)
{
    DWORD number = 0, bytes = sizeof(number), type = 0;
    HANDLE key;
    if (RegOpenKeyExW((HANDLE)(ULONG_PTR)0x80000002u, NOTES_KEY, 0, 1, &key) != 0) return 0;
    if (RegQueryValueExW(key, NOTE_NAME, NULL, &type, &number, &bytes) != 0) number = 0;
    RegCloseKey(key);
    return number;
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static BYTE g_hash[HASH_BYTES];
static WCHAR g_ownPath[MAX_PATH], g_catalogPath[MAX_PATH];

static void CheckCatalogAlone(void)
{
    BYTE otherHash[HASH_BYTES];
    BOOL hasSigner;
    LONG answer;
    DWORD i;

    answer = Ask(g_catalogPath, g_ownPath, g_hash, NULL);
    Check("plain", answer == ERROR_APP_WRONG_OS_, (DWORD)answer);
    See(5, 1);
    answer = Ask(g_catalogPath, g_ownPath, g_hash, NULL);
    Check("given", answer == 0, (DWORD)answer);
    for (i = 0; i < HASH_BYTES; i++) otherHash[i] = (BYTE)~g_hash[i];
    answer = Ask(g_catalogPath, g_ownPath, otherHash, NULL);
    Check("given-unknown", answer != 0 && answer != ERROR_APP_WRONG_OS_, (DWORD)answer);
    answer = AskNaming(g_catalogPath, g_ownPath, g_hash, 5, 0, &hasSigner);
    Check("named-2000-given", answer == ERROR_APP_WRONG_OS_, (DWORD)answer);
    See(6, 0);
    answer = Ask(g_catalogPath, g_ownPath, g_hash, NULL);
    Check("given-other", answer == ERROR_APP_WRONG_OS_, (DWORD)answer);
    See(g_running.Major, g_running.Minor);
    answer = AskNaming(g_catalogPath, g_ownPath, g_hash, 5, 1, &hasSigner);
    Check("named-xp-plain", answer == 0 && hasSigner, (DWORD)answer);
}

/* A file Windows protects, in the catalog Windows has it in. */
static void CheckWindowsOwnFile(void)
{
    static const WCHAR kName[] = L"\\lz32.dll";
    WCHAR path[MAX_PATH];
    CATALOG_INFO_ information;
    BYTE hash[HASH_BYTES];
    DWORD bytes = sizeof(hash), length = GetSystemDirectoryW(path, MAX_PATH - 16), i;
    HANDLE admin = NULL, catalog = NULL, file;
    LONG answer = -1;

    for (i = 0; i < sizeof(kName) / sizeof(WCHAR); i++) path[length + i] = kName[i];
    file = CreateFileW(path, 0x80000000UL, 1, NULL, 3, 0, NULL);
    if (file != INVALID_HANDLE_VALUE && g_hashOf(file, &bytes, hash, 0) && g_acquire(&admin, &g_driverPolicy, 0))
        catalog = g_find(admin, hash, bytes, 0, NULL);
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    information.Size = sizeof(information);
    if (catalog != NULL && g_pathOf(catalog, &information, 0)) {
        answer = Ask(information.Path, path, hash, NULL);
        Check("windows-plain", answer == 0, (DWORD)answer);
        See(5, 1);
        answer = Ask(information.Path, path, hash, NULL);
        See(g_running.Major, g_running.Minor);
        Check("windows-given", answer == 0, (DWORD)answer);
    } else {
        Check("windows-file-in-a-catalog", FALSE, GetLastError());
    }
    if (catalog != NULL) g_releaseCatalog(admin, catalog, 0);
    if (admin != NULL) g_release(admin, 0);
}

static void CheckStore(void)
{
    static WCHAR name[] = CATALOG_NAME;
    CATALOG_INFO_ information;
    HANDLE admin = NULL, catalog;
    LONG answer = -1;
    BOOL removed;
    int round;

    if (!g_acquire(&admin, &g_driverPolicy, 0)) { Check("store", FALSE, GetLastError()); return; }
    for (round = 0; round < 2; round++) {
        if (round == 0) See(5, 1);
        catalog = g_add(admin, g_catalogPath, name, 0);
        See(g_running.Major, g_running.Minor);
        information.Size = sizeof(information);
        if (catalog == NULL || !g_pathOf(catalog, &information, 0)) { Check("added", FALSE, GetLastError()); break; }
        answer = Ask(information.Path, g_ownPath, g_hash, NULL);
        if (round == 0) Check("added-given", answer == 0 && Note() == 0x00050001u, (DWORD)answer);
        else            Check("added-plain", answer == ERROR_APP_WRONG_OS_ && Note() == 0, (DWORD)answer);
        g_releaseCatalog(admin, catalog, 0);
    }
    See(5, 1);                                      /* with a note once more, for the removal */
    catalog = g_add(admin, g_catalogPath, name, 0);
    See(g_running.Major, g_running.Minor);
    if (catalog != NULL) g_releaseCatalog(admin, catalog, 0);
    Check("noted-again", Note() == 0x00050001u, Note());
    removed = g_remove(admin, name, 0);
    Check("removed", removed && Note() == 0, Note());
    g_release(admin, 0);
}

void start(void)
{
    static EXLT_TRUST trust;
    static BYTE catalog[32768];
    static const WCHAR kCatalogName[] = CATALOG_NAME;
    BYTE windowsHash[HASH_BYTES];
    HANDLE file, store = NULL;
    PVOID certificate = NULL;
    BYTE *image = NULL;
    DWORD size = 0, read = 0, bytes = sizeof(windowsHash), length, i;
    BOOL isReady, isSame = TRUE;
    char result[100], *end = result;
    const char *text;

    g_running.Major = *(const volatile DWORD *)0x7FFE026Cu;
    g_running.Minor = *(const volatile DWORD *)0x7FFE0270u;
    isReady = FindFunctions();

    /* This program's file, its hash, the catalog. */
    GetModuleFileNameW(NULL, g_ownPath, MAX_PATH);
    file = CreateFileW(g_ownPath, 0x80000000UL, 1, NULL, 3, 0, NULL);
    if (isReady && file != INVALID_HANDLE_VALUE) {
        size = GetFileSize(file, NULL);
        image = (BYTE *)VirtualAlloc(NULL, size, 0x3000, 4);
        isReady = image != NULL && ReadFile(file, image, size, &read, NULL) && read == size &&
                  ExCatAuthenticodeSha1(image, size, g_hash) && g_hashOf(file, &bytes, windowsHash, 0);
        for (i = 0; i < HASH_BYTES; i++) isSame = isSame && windowsHash[i] == g_hash[i];
        Check("hash", isReady && isSame, GetLastError());
        CloseHandle(file);
    }
    isReady = isReady && ExLocalTrustBuild(g_hash, 1, catalog, sizeof(catalog), &trust);
    length = GetTempPathW(MAX_PATH - 16, g_catalogPath);
    for (i = 0; i < sizeof(kCatalogName) / sizeof(WCHAR); i++) g_catalogPath[length + i] = kCatalogName[i];
    file = CreateFileW(g_catalogPath, 0x40000000UL, 0, NULL, 2, 0x80, NULL);
    isReady = isReady && file != INVALID_HANDLE_VALUE && WriteFile(file, catalog, trust.catalogBytes, &read, NULL);
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);

    /* The machine's own store: no question on the screen. */
    if (isReady) store = g_openStore((LPCSTR)10, 0, NULL, 0x00020000, L"ROOT");
    isReady = isReady && store != NULL &&
              g_addCertificate(store, 0x00010001, trust.rootCertificate, trust.rootCertificateBytes, 3, &certificate);
    Check("prepared", isReady, GetLastError());
    if (isReady) {
        CheckCatalogAlone();
        CheckWindowsOwnFile();
        CheckStore();
    }
    if (certificate != NULL) g_deleteCertificate(certificate);
    if (store != NULL) g_closeStore(store, 0);
    DeleteFileW(g_catalogPath);

    for (text = "DRVPOLCY: RESULT pass="; *text != 0; text++) *end++ = *text;
    Number(end, (DWORD)g_passed);
    while (*end != 0) end++;
    for (text = " fail="; *text != 0; text++) *end++ = *text;
    Number(end, (DWORD)g_failed);
    while (*end != 0) end++;
    end[0] = '\r'; end[1] = '\n'; end[2] = 0;
    Emit(result);
    ExitProcess((UINT)g_failed);
}
