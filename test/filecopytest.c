/*===========================================================================
  filecopytest.c -- on-target test of Windows XP's CopyFileEx flags on
                    Windows 2000 + ExWrapper (modules/exkernel/exkernel_filecopy.c).

  Office 2010's document cache CSI.DLL fills its cache with
      CopyFileExW(source, "<cache>\{GUID}", NULL, NULL, NULL,
                  COPY_FILE_ALLOW_DECRYPTED_DESTINATION [| COPY_FILE_FAIL_IF_EXISTS])
  and retries with a new GUID name while the answer is ERROR_FILE_EXISTS.
  Windows 2000's copy engine refuses the XP flag (ERROR_INVALID_PARAMETER),
  and SharePoint Workspace then ends with exit code -5. The augmented kernel32
  forwards CopyFileExW/CopyFileExA to ExKernel, which honours the flag and
  hands the copy to the genuine routines, kept at kernel32 ordinals 1100/1101.

  This program checks, on the installed system:
    * routing: kernel32's CopyFileExW/CopyFileExA lead to ExKernel, and the
      genuine Windows 2000 routines are still there at the aliases (and still
      refuse the XP flag on their own -- the reason for the redirect);
    * XP's contract through kernel32 by name, as a program sees it: the copy
      succeeds with COPY_FILE_ALLOW_DECRYPTED_DESTINATION and the bytes
      arrive intact; FAIL_IF_EXISTS still answers ERROR_FILE_EXISTS (CSI.DLL's
      retry condition); RESTARTABLE keeps working; bits Windows XP refuses
      (0x10, Vista's COPY_FILE_COPY_SYMLINK 0x800) are refused with
      ERROR_INVALID_PARAMETER; the progress routine is called and can cancel
      (ERROR_REQUEST_ABORTED, no destination left behind); a cancel flag set
      beforehand cancels; the ANSI form behaves the same.

  Every file lives in the user's temporary folder (GetTempPath), so no path
  is assumed and every language edition of Windows 2000 is covered.

  Results go to the console and to COM1, one "FILECOPY: PASS|FAIL <check>"
  line each, then "FILECOPY: RESULT pass=<n> fail=<m>". The exit code is the
  number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI DeleteFileA(LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) DWORD   WINAPI GetTempPathA(DWORD, LPSTR);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);

/* Windows XP's COPY_FILE_* flags, progress-routine verdicts and the errors
   the checks expect (winbase.h, winerror.h). */
#define COPY_FILE_FAIL_IF_EXISTS               0x00000001UL
#define COPY_FILE_RESTARTABLE                  0x00000002UL
#define COPY_FILE_ALLOW_DECRYPTED_DESTINATION  0x00000008UL
#define COPY_FILE_UNKNOWN_TO_XP                0x00000010UL
#define COPY_FILE_COPY_SYMLINK                 0x00000800UL   /* Windows Vista */
#define PROGRESS_CONTINUE                      0UL
#define PROGRESS_CANCEL                        1UL
#define ERROR_FILE_EXISTS                      80UL
#define ERROR_REQUEST_ABORTED                  1235UL
#define INVALID_FILE_ATTRIBUTES                0xFFFFFFFFUL

#define GENERIC_READ                           0x80000000UL
#define GENERIC_WRITE                          0x40000000UL
#define CREATE_ALWAYS                          2UL
#define OPEN_EXISTING                          3UL

/* Kernel32 ordinals of the genuine routines (tools/augment_sysrepl_office.py). */
#define NATIVE_COPYFILEEXW_ORDINAL             1100
#define NATIVE_COPYFILEEXA_ORDINAL             1101

/* Larger than one 64 KB copy chunk, so the progress routine sees several. */
#define TEST_FILE_BYTES                        (150 * 1024)
#define TEMP_PATH_CHARACTERS                   (MAX_PATH + 1)

typedef DWORD (WINAPI *LPPROGRESS_ROUTINE)(LARGE_INTEGER totalFileSize, LARGE_INTEGER totalBytesTransferred,
                                           LARGE_INTEGER streamSize, LARGE_INTEGER streamBytesTransferred,
                                           DWORD streamNumber, DWORD callbackReason, HANDLE sourceFile,
                                           HANDLE destinationFile, LPVOID data);
typedef BOOL (WINAPI *PFN_CopyFileExW)(LPCWSTR, LPCWSTR, LPPROGRESS_ROUTINE, LPVOID, BOOL *, DWORD);
typedef BOOL (WINAPI *PFN_CopyFileExA)(LPCSTR, LPCSTR, LPPROGRESS_ROUTINE, LPVOID, BOOL *, DWORD);

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held (see aesprovtest.c).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   200
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitDecimal(DWORD value)
{
    char text[12];
    int position = 11;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void Report(BOOL passed, const char *check, DWORD lastError)
{
    Emit(passed ? "FILECOPY: PASS " : "FILECOPY: FAIL ");
    Emit(check);
    if (!passed) { Emit(" lasterror="); EmitDecimal(lastError); }
    Emit("\r\n");
    if (passed) g_passed++; else g_failed++;
}

/*---------------------------------------------------------------------------
  Test files: <temp>\exwfct-src.bin (a known byte pattern) and the copies
  exwfct-dst*.bin, all in the user's temporary folder.
---------------------------------------------------------------------------*/
static WCHAR g_sourcePath[TEMP_PATH_CHARACTERS + 16];
static WCHAR g_destinationPath[TEMP_PATH_CHARACTERS + 16];
static WCHAR g_secondDestinationPath[TEMP_PATH_CHARACTERS + 16];
static char  g_sourcePathAnsi[TEMP_PATH_CHARACTERS + 16];
static char  g_ansiDestinationPath[TEMP_PATH_CHARACTERS + 16];
static BYTE  g_pattern[TEST_FILE_BYTES];
static BYTE  g_readBack[TEST_FILE_BYTES + 1];

/* folder + an ASCII file name (the test's own constant names). */
static void JoinWide(WCHAR *target, const WCHAR *folder, const char *fileName)
{
    DWORD position = 0, i;
    while (folder[position] != 0) { target[position] = folder[position]; position++; }
    for (i = 0; fileName[i] != 0; i++) target[position++] = (WCHAR)(BYTE)fileName[i];
    target[position] = 0;
}

static void JoinAnsi(char *target, const char *folder, const char *fileName)
{
    DWORD position = 0, i;
    while (folder[position] != 0) { target[position] = folder[position]; position++; }
    for (i = 0; fileName[i] != 0; i++) target[position++] = fileName[i];
    target[position] = 0;
}

static BOOL PrepareFiles(void)
{
    WCHAR temporaryFolder[TEMP_PATH_CHARACTERS];
    char temporaryFolderAnsi[TEMP_PATH_CHARACTERS];
    DWORD length, written, i;
    HANDLE file;
    BOOL ok;

    length = GetTempPathW(TEMP_PATH_CHARACTERS, temporaryFolder);
    if (length == 0 || length >= TEMP_PATH_CHARACTERS) return FALSE;
    length = GetTempPathA(TEMP_PATH_CHARACTERS, temporaryFolderAnsi);
    if (length == 0 || length >= TEMP_PATH_CHARACTERS) return FALSE;

    JoinWide(g_sourcePath, temporaryFolder, "exwfct-src.bin");
    JoinWide(g_destinationPath, temporaryFolder, "exwfct-dst.bin");
    JoinWide(g_secondDestinationPath, temporaryFolder, "exwfct-dst2.bin");
    JoinAnsi(g_sourcePathAnsi, temporaryFolderAnsi, "exwfct-src.bin");
    JoinAnsi(g_ansiDestinationPath, temporaryFolderAnsi, "exwfct-dsta.bin");

    for (i = 0; i < TEST_FILE_BYTES; i++) g_pattern[i] = (BYTE)((i * 131u + (i >> 9)) & 0xFF);
    file = CreateFileW(g_sourcePath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    ok = WriteFile(file, g_pattern, TEST_FILE_BYTES, &written, NULL) && written == TEST_FILE_BYTES;
    CloseHandle(file);
    DeleteFileW(g_destinationPath);
    DeleteFileW(g_secondDestinationPath);
    DeleteFileA(g_ansiDestinationPath);
    return ok;
}

/* TRUE when the file holds exactly the test pattern. */
static BOOL HoldsPattern(const WCHAR *path)
{
    HANDLE file = CreateFileW(path, GENERIC_READ, 1 /* FILE_SHARE_READ */, NULL, OPEN_EXISTING, 0, NULL);
    DWORD read = 0, i;
    BOOL ok;
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    ok = ReadFile(file, g_readBack, TEST_FILE_BYTES + 1, &read, NULL) && read == TEST_FILE_BYTES;
    CloseHandle(file);
    for (i = 0; ok && i < TEST_FILE_BYTES; i++) if (g_readBack[i] != g_pattern[i]) ok = FALSE;
    return ok;
}

static BOOL FileExists(const WCHAR *path)
{
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

/*---------------------------------------------------------------------------
  Progress routine: counts its calls, checks it gets the caller's data back,
  and cancels when asked to.
---------------------------------------------------------------------------*/
typedef struct _PROGRESS_STATE {
    DWORD calls;
    BOOL  dataSeen;
    DWORD verdict;           /* PROGRESS_CONTINUE or PROGRESS_CANCEL */
} PROGRESS_STATE;

static DWORD WINAPI CountProgress(LARGE_INTEGER totalFileSize, LARGE_INTEGER totalBytesTransferred,
                                  LARGE_INTEGER streamSize, LARGE_INTEGER streamBytesTransferred,
                                  DWORD streamNumber, DWORD callbackReason, HANDLE sourceFile,
                                  HANDLE destinationFile, LPVOID data)
{
    PROGRESS_STATE *state = (PROGRESS_STATE *)data;
    (void)totalBytesTransferred; (void)streamSize; (void)streamBytesTransferred;
    (void)streamNumber; (void)callbackReason; (void)sourceFile; (void)destinationFile;
    state->calls++;
    if (totalFileSize.QuadPart == TEST_FILE_BYTES) state->dataSeen = TRUE;
    return state->verdict;
}

/*---------------------------------------------------------------------------
  Checks.
---------------------------------------------------------------------------*/
static void CheckRouting(PFN_CopyFileExW *copyW, PFN_CopyFileExA *copyA)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    static const WCHAR exKernelName[] = { 'E','x','K','e','r','n','e','l','.','d','l','l', 0 };
    HMODULE kernel32 = GetModuleHandleW(kernel32Name);
    HMODULE exKernel;
    PFN_CopyFileExW nativeW;
    PFN_CopyFileExA nativeA;
    BOOL copied;
    DWORD error;

    *copyW = (PFN_CopyFileExW)GetProcAddress(kernel32, "CopyFileExW");
    *copyA = (PFN_CopyFileExA)GetProcAddress(kernel32, "CopyFileExA");
    exKernel = GetModuleHandleW(exKernelName);       /* loaded by the forwarder lookups above */
    Report(*copyW != NULL && exKernel != NULL &&
           (FARPROC)*copyW == GetProcAddress(exKernel, "CopyFileExW"), "kernel32-CopyFileExW-is-ExKernel's",
           GetLastError());
    Report(*copyA != NULL && exKernel != NULL &&
           (FARPROC)*copyA == GetProcAddress(exKernel, "CopyFileExA"), "kernel32-CopyFileExA-is-ExKernel's",
           GetLastError());

    nativeW = (PFN_CopyFileExW)GetProcAddress(kernel32, (LPCSTR)(ULONG_PTR)NATIVE_COPYFILEEXW_ORDINAL);
    nativeA = (PFN_CopyFileExA)GetProcAddress(kernel32, (LPCSTR)(ULONG_PTR)NATIVE_COPYFILEEXA_ORDINAL);
    Report(nativeW != NULL && nativeW != *copyW && nativeA != NULL && nativeA != *copyA,
           "genuine-routines-kept-at-ordinals-1100-1101", GetLastError());

    /* The genuine Windows 2000 engine on its own still refuses the XP flag:
       the redirect, not a change to the engine, is what makes it work. */
    if (nativeW != NULL) {
        SetLastError(0);
        copied = nativeW(g_sourcePath, g_destinationPath, NULL, NULL, NULL, COPY_FILE_ALLOW_DECRYPTED_DESTINATION);
        error = GetLastError();
        Report(!copied && error == ERROR_INVALID_PARAMETER && !FileExists(g_destinationPath),
               "genuine-w2k-engine-refuses-xp-flag", error);
    }
}

static void CheckXpContract(PFN_CopyFileExW copyW, PFN_CopyFileExA copyA)
{
    PROGRESS_STATE progress;
    BOOL copied, cancelFlag;
    DWORD error;

    /* CSI.DLL's call: the copy succeeds and the bytes arrive intact. */
    copied = copyW(g_sourcePath, g_destinationPath, NULL, NULL, NULL,
                   COPY_FILE_ALLOW_DECRYPTED_DESTINATION | COPY_FILE_FAIL_IF_EXISTS);
    error = GetLastError();
    Report(copied && HoldsPattern(g_destinationPath), "allow-decrypted-destination-copies", error);

    /* ...and its retry condition: the name is taken -> ERROR_FILE_EXISTS. */
    SetLastError(0);
    copied = copyW(g_sourcePath, g_destinationPath, NULL, NULL, NULL,
                   COPY_FILE_ALLOW_DECRYPTED_DESTINATION | COPY_FILE_FAIL_IF_EXISTS);
    error = GetLastError();
    Report(!copied && error == ERROR_FILE_EXISTS, "fail-if-exists-answers-error-file-exists", error);

    /* Without FAIL_IF_EXISTS the existing copy is replaced. */
    copied = copyW(g_sourcePath, g_destinationPath, NULL, NULL, NULL, COPY_FILE_ALLOW_DECRYPTED_DESTINATION);
    error = GetLastError();
    Report(copied && HoldsPattern(g_destinationPath), "allow-decrypted-destination-overwrites", error);

    /* RESTARTABLE keeps its Windows 2000 meaning alongside the XP flag. */
    DeleteFileW(g_secondDestinationPath);
    copied = copyW(g_sourcePath, g_secondDestinationPath, NULL, NULL, NULL,
                   COPY_FILE_ALLOW_DECRYPTED_DESTINATION | COPY_FILE_RESTARTABLE);
    error = GetLastError();
    Report(copied && HoldsPattern(g_secondDestinationPath), "restartable-with-xp-flag", error);
    DeleteFileW(g_secondDestinationPath);

    /* Bits Windows XP refuses are refused, before anything is touched. */
    SetLastError(0);
    copied = copyW(g_sourcePath, g_secondDestinationPath, NULL, NULL, NULL, COPY_FILE_UNKNOWN_TO_XP);
    error = GetLastError();
    Report(!copied && error == ERROR_INVALID_PARAMETER && !FileExists(g_secondDestinationPath),
           "flag-0x10-refused-as-on-xp", error);
    SetLastError(0);
    copied = copyW(g_sourcePath, g_secondDestinationPath, NULL, NULL, NULL, COPY_FILE_COPY_SYMLINK);
    error = GetLastError();
    Report(!copied && error == ERROR_INVALID_PARAMETER && !FileExists(g_secondDestinationPath),
           "vista-copy-symlink-flag-refused-as-on-xp", error);

    /* The progress routine runs with the caller's data... */
    progress.calls = 0; progress.dataSeen = FALSE; progress.verdict = PROGRESS_CONTINUE;
    copied = copyW(g_sourcePath, g_secondDestinationPath, CountProgress, &progress, NULL,
                   COPY_FILE_ALLOW_DECRYPTED_DESTINATION);
    error = GetLastError();
    Report(copied && progress.calls >= 2 && progress.dataSeen && HoldsPattern(g_secondDestinationPath),
           "progress-routine-called-with-caller-data", error);
    DeleteFileW(g_secondDestinationPath);

    /* ...and can cancel: no destination is left behind. */
    progress.calls = 0; progress.dataSeen = FALSE; progress.verdict = PROGRESS_CANCEL;
    SetLastError(0);
    copied = copyW(g_sourcePath, g_secondDestinationPath, CountProgress, &progress, NULL,
                   COPY_FILE_ALLOW_DECRYPTED_DESTINATION);
    error = GetLastError();
    Report(!copied && error == ERROR_REQUEST_ABORTED && progress.calls >= 1 && !FileExists(g_secondDestinationPath),
           "progress-cancel-aborts-and-removes-destination", error);

    /* A cancel flag already set cancels the copy. */
    cancelFlag = TRUE;
    SetLastError(0);
    copied = copyW(g_sourcePath, g_secondDestinationPath, NULL, NULL, &cancelFlag,
                   COPY_FILE_ALLOW_DECRYPTED_DESTINATION);
    error = GetLastError();
    Report(!copied && error == ERROR_REQUEST_ABORTED && !FileExists(g_secondDestinationPath),
           "cancel-flag-aborts", error);

    /* The ANSI form: names in the file-API code page, same contract. */
    copied = copyA(g_sourcePathAnsi, g_ansiDestinationPath, NULL, NULL, NULL,
                   COPY_FILE_ALLOW_DECRYPTED_DESTINATION | COPY_FILE_FAIL_IF_EXISTS);
    error = GetLastError();
    Report(copied, "ansi-allow-decrypted-destination-copies", error);
    SetLastError(0);
    copied = copyA(g_sourcePathAnsi, g_ansiDestinationPath, NULL, NULL, NULL, COPY_FILE_UNKNOWN_TO_XP);
    error = GetLastError();
    Report(!copied && error == ERROR_INVALID_PARAMETER, "ansi-flag-0x10-refused-as-on-xp", error);
}

void start(void)
{
    PFN_CopyFileExW copyW = NULL;
    PFN_CopyFileExA copyA = NULL;

    Emit("FILECOPY: START Windows XP CopyFileEx flags through kernel32\r\n");
    if (!PrepareFiles()) {
        Report(FALSE, "prepare-test-files-in-temp-folder", GetLastError());
    } else {
        CheckRouting(&copyW, &copyA);
        if (copyW != NULL && copyA != NULL) CheckXpContract(copyW, copyA);
    }
    DeleteFileW(g_destinationPath);
    DeleteFileW(g_secondDestinationPath);
    DeleteFileA(g_ansiDestinationPath);
    DeleteFileW(g_sourcePath);

    Emit("FILECOPY: RESULT pass=");
    EmitDecimal((DWORD)g_passed);
    Emit(" fail=");
    EmitDecimal((DWORD)g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
