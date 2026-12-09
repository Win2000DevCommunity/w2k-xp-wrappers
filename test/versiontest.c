/*===========================================================================
  versiontest.c -- on-target test of ExVersion (VERSIONT.EXE): kernel32's
                   version functions, answered by the module that asks.

  On Windows 2000 with ExWrapper, the augmented kernel32 forwards GetVersion,
  GetVersionExA, GetVersionExW, VerifyVersionInfoA and VerifyVersionInfoW to
  ExVersion.dll and keeps Windows 2000's own at the ordinal-only aliases
  1132..1136. ExVersion answers a module of the product the module policy
  names (the AppCompat entry "*", "5.1.2600.3 product=14": the Office 2010
  family) Windows XP SP3 with Windows XP's rules, answers every module of a
  program that was given another version with Windows XP's rules, and passes
  every other call to Windows 2000's own function.

  The same measurement (versionprobe_measure.c: GetVersion, GetVersionExW/A
  for each structure size and a size they refuse, and VerifyVersionInfoW/A
  for thirteen requests) is made from three modules: this program (no version
  resource), VERPRB11.DLL (product 11) and VERPRB14.DLL (product 14, whose
  DllMain -- like SharePoint Workspace's GROOVEEX.DLL -- refuses to load below
  Windows XP SP3). It is also made, from this program, through Windows 2000's
  own functions (the aliases): "Windows 2000's answer". Windows XP SP3's
  answer is derived from it: the version 5.1.2600, "Service Pack 3", service
  pack 3.0, the machine's suite mask without the Terminal Server suite on a
  workstation, the machine's product type, and Windows XP's verdict for each
  request (versionprobe_measure.c).

  The checks:
    * exports (Windows 2000 + ExWrapper only): kernel32's five names lead to
      ExVersion.dll, the five aliases to kernel32's own code;
    * policy (idem): the module entry "*" holds "5.1.2600.3 product=14";
    * exe, probe11: everything this program and VERPRB11.DLL are answered is,
      byte for byte, Windows 2000's own answer;
    * probe14-load, probe14-dllmain, probe14-*: VERPRB14.DLL loads, its
      DllMain saw Windows XP SP3, and it gets Windows XP SP3's answers;
    * office-mso-load, office-grooveex-load, office-mapi (with /office
      <Office14 folder>, when Office 2010 is installed): MSO.DLL and
      GROOVEEX.DLL load in this program, which is not Office, and Simple MAPI
      (mapi32.dll's MAPILogon, which loads Outlook's OLMAPI32.DLL and MSO.DLL)
      returns instead of ending the program with the delay-load exception
      0xC06D007E. Each runs in a child process of this program, bounded in
      time, so a failure cannot take the test down.
  With /given -- the run after "ExCompatCfg /set VERSIONT.EXE xpsp3", when
  ExCompat (loaded through AppInit_DLLs: this program links user32 for that,
  as every Office program does) has given the program Windows XP SP3 -- every
  module, the product-11 one and the program itself included, must get Windows
  XP SP3's answers (exe-*, probe11-*, probe14-*), the program must indeed see
  Windows XP SP3 (given-program), and ExCompat must have left kernel32's
  forwarded VerifyVersionInfoW alone (given-verify-untouched).

  On Windows XP every module gets Windows XP's answers natively; the verdicts
  are the same, without the Windows 2000-only lines.

  Results go to the console and to COM1, one "VERSION: PASS|FAIL <check>"
  line each, then "VERSION: RESULT pass=<n> fail=<m>". The exit code is the
  number of failures.
===========================================================================*/
#include "versionprobe.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID, MEMORY_BASIC_INFORMATION *, SIZE_T);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) UINT    WINAPI SetErrorMode(UINT);
__declspec(dllimport) PVOID   WINAPI SetUnhandledExceptionFilter(PVOID);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR,
                                                    PVOID, PVOID);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, DWORD *);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);

__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);

/* user32: linked so that AppInit_DLLs loads ExCompat into this program, as it
   does into every Office program (the /given run depends on it). */
__declspec(dllimport) int     WINAPI GetSystemMetrics(int);

#define GENERIC_WRITE_            0x40000000UL
#define OPEN_EXISTING_            3UL
#define HKEY_LOCAL_MACHINE_       ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_          0x0001UL
#define REG_SZ_                   1UL
#define INVALID_FILE_ATTRIBUTES_  0xFFFFFFFFUL
#define FILE_ATTRIBUTE_DIRECTORY_ 0x10UL
#define WAIT_OBJECT_0_            0UL
#define SM_CLEANBOOT_             67
#define SEM_FAILCRITICALERRORS_   0x0001U
#define SEM_NOGPFAULTERRORBOX_    0x0002U
#define SEM_NOOPENFILEERRORBOX_   0x8000U
#define MEM_IMAGE_                0x01000000UL
#define ERROR_INSUFFICIENT_BUFFER_ 122UL

#define ALIAS_FIRST_ORDINAL       1132
#define ORDINAL_NAME(ordinal)     ((LPCSTR)(ULONG_PTR)(WORD)(ordinal))
#define CHILD_TIMEOUT_MS          120000UL
#define XP_SP3_PACKED_VERSION     0x0A280105UL

/* Exit codes of the child modes. */
#define CHILD_MAPI_MSO_LOADED     0x10000UL   /* or-ed into MAPILogon's result */
#define CHILD_BAD_ARGUMENTS       0xBAD0UL

static const char *const kFunctionNames[5] = {
    "GetVersion", "GetVersionExA", "GetVersionExW", "VerifyVersionInfoA", "VerifyVersionInfoW",
};

/*---------------------------------------------------------------------------
  Output: the console and COM1, one line at a time (see xpnamestest.c).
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
    DWORD  written;
    int    attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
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
    char text[11];
    int  position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int  index;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (index = 9; index >= 2; index--) { text[index] = digits[value & 15]; value >>= 4; }
    Emit(text);
}

static void EmitWide(const WCHAR *text)
{
    char unit[2] = { 0, 0 };
    for (; *text != 0; text++) {
        unit[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(unit);
    }
}

static void Verdict(BOOL passed, const char *who, const char *check)
{
    Emit(passed ? "VERSION: PASS " : "VERSION: FAIL ");
    Emit(who);
    if (check[0] != 0) { Emit("-"); Emit(check); }
    if (passed) g_passed++; else g_failed++;
}

static void EndLine(void)
{
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static BOOL BytesEqual(const void *left, const void *right, ULONG size)
{
    const BYTE *a = (const BYTE *)left, *b = (const BYTE *)right;
    ULONG i;
    for (i = 0; i < size; i++) if (a[i] != b[i]) return FALSE;
    return TRUE;
}

static BOOL WideEqualsAscii(const WCHAR *wide, const char *ascii)
{
    for (; *ascii != 0; wide++, ascii++) if (*wide != (WCHAR)*ascii) return FALSE;
    return *wide == 0;
}

static BOOL AnsiEqualsAscii(const CHAR *ansi, const char *ascii)
{
    for (; *ascii != 0; ansi++, ascii++) if (*ansi != *ascii) return FALSE;
    return *ansi == 0;
}

static BOOL WideEqualsWideI(const WCHAR *a, const WCHAR *b)
{
    for (;; a++, b++) {
        WCHAR x = (*a >= 'A' && *a <= 'Z') ? (WCHAR)(*a + 32) : *a;
        WCHAR y = (*b >= 'A' && *b <= 'Z') ? (WCHAR)(*b + 32) : *b;
        if (x != y) return FALSE;
        if (x == 0) return TRUE;
    }
}

/* dst = a + b (both NUL-terminated); FALSE when it does not fit. */
static BOOL WideJoin(WCHAR *destination, ULONG capacity, const WCHAR *first, const WCHAR *second)
{
    ULONG position = 0, i;
    for (i = 0; first[i] != 0; i++) { if (position + 1 >= capacity) return FALSE; destination[position++] = first[i]; }
    for (i = 0; second[i] != 0; i++) { if (position + 1 >= capacity) return FALSE; destination[position++] = second[i]; }
    destination[position] = 0;
    return TRUE;
}

static BOOL FileExists(const WCHAR *path)
{
    DWORD attributes = GetFileAttributesW(path);
    return attributes != INVALID_FILE_ATTRIBUTES_ && (attributes & FILE_ATTRIBUTE_DIRECTORY_) == 0;
}

/* The base of the image holding `address` (NULL when it is not in one). */
static HMODULE ModuleOf(const void *address)
{
    MEMORY_BASIC_INFORMATION region;
    if (address == NULL || VirtualQuery(address, &region, sizeof(region)) != sizeof(region)) return NULL;
    if (region.Type != MEM_IMAGE_) return NULL;
    return (HMODULE)region.AllocationBase;
}

/*---------------------------------------------------------------------------
  The command line: tokens separated by blanks, a token in quotes may hold
  blanks (a path under "Program Files").
---------------------------------------------------------------------------*/
#define MAX_TOKENS 8
static WCHAR  g_tokenStorage[2048];
static WCHAR *g_tokens[MAX_TOKENS];
static int    g_tokenCount;

static void SplitCommandLine(void)
{
    const WCHAR *line = GetCommandLineW();
    ULONG position = 0;
    while (*line != 0 && g_tokenCount < MAX_TOKENS && position < 2000) {
        BOOL quoted = FALSE;
        while (*line == ' ' || *line == '\t') line++;
        if (*line == 0) break;
        g_tokens[g_tokenCount++] = &g_tokenStorage[position];
        while (*line != 0 && (quoted || (*line != ' ' && *line != '\t')) && position < 2000) {
            if (*line == '"') quoted = !quoted;
            else g_tokenStorage[position++] = *line;
            line++;
        }
        g_tokenStorage[position++] = 0;
    }
}

static BOOL TokenIs(int index, const char *text)
{
    static WCHAR wide[32];
    int i;
    for (i = 0; text[i] != 0 && i < 31; i++) wide[i] = (WCHAR)text[i];
    wide[i] = 0;
    return index < g_tokenCount && WideEqualsWideI(g_tokens[index], wide);
}

/*===========================================================================
  The child modes: load one DLL, or log on through Simple MAPI, and report by
  the exit code. An exception (the delay-load exception 0xC06D007E among
  them) ends the child with its code, through this filter -- no error box.
===========================================================================*/
typedef struct { DWORD *ExceptionRecord; PVOID ContextRecord; } EXCEPTION_POINTERS_;

static LONG WINAPI EndChildWithExceptionCode(EXCEPTION_POINTERS_ *pointers)
{
    ExitProcess((UINT)pointers->ExceptionRecord[0]);
    return 1;
}

static void PrepareChild(void)
{
    SetErrorMode(SEM_FAILCRITICALERRORS_ | SEM_NOGPFAULTERRORBOX_ | SEM_NOOPENFILEERRORBOX_);
    SetUnhandledExceptionFilter((PVOID)EndChildWithExceptionCode);
}

static void ChildLoad(const WCHAR *path)
{
    PrepareChild();
    ExitProcess(LoadLibraryW(path) != NULL ? 0 : (UINT)GetLastError());
}

typedef ULONG (WINAPI *MAPILOGON_)(ULONG_PTR, LPSTR, LPSTR, DWORD, ULONG, ULONG_PTR *);
typedef ULONG (WINAPI *MAPILOGOFF_)(ULONG_PTR, ULONG_PTR, DWORD, ULONG);

static void ChildMapi(void)
{
    static const WCHAR mapi32[] = { 'm','a','p','i','3','2','.','d','l','l', 0 };
    static const WCHAR mso[]    = { 'm','s','o','.','d','l','l', 0 };
    HMODULE    library;
    MAPILOGON_ logon;
    ULONG_PTR  session = 0;
    ULONG      result;

    PrepareChild();
    library = LoadLibraryW(mapi32);
    if (library == NULL) ExitProcess(CHILD_BAD_ARGUMENTS);
    logon = (MAPILOGON_)GetProcAddress(library, "MAPILogon");
    if (logon == NULL) ExitProcess(CHILD_BAD_ARGUMENTS);
    result = logon(0, NULL, NULL, 0 /* no logon interface */, 0, &session);
    if (result == 0) {
        MAPILOGOFF_ logoff = (MAPILOGOFF_)GetProcAddress(library, "MAPILogoff");
        if (logoff != NULL) logoff(session, 0, 0, 0);
    }
    ExitProcess((UINT)(result | (GetModuleHandleW(mso) != NULL ? CHILD_MAPI_MSO_LOADED : 0)));
}

/* Run this program in a child mode; its exit code, or FALSE on a timeout. */
static BOOL RunChild(const char *mode, const WCHAR *argument, DWORD *exitCode)
{
    static WCHAR selfPath[MAX_PATH], commandLine[1200];
    struct { DWORD cb; PVOID reserved, desktop, title; DWORD x, y, xSize, ySize, xChars, yChars, fill, flags;
             WORD showWindow, reserved2; PVOID reserved3, input, output, error; } startup;
    struct { HANDLE process, thread; DWORD processId, threadId; } information;
    ULONG position = 0, i;
    BYTE *clear;

    if (GetModuleFileNameW(NULL, selfPath, MAX_PATH) == 0) return FALSE;
    commandLine[position++] = '"';
    for (i = 0; selfPath[i] != 0; i++) commandLine[position++] = selfPath[i];
    commandLine[position++] = '"';
    commandLine[position++] = ' ';
    for (i = 0; mode[i] != 0; i++) commandLine[position++] = (WCHAR)mode[i];
    if (argument != NULL) {
        commandLine[position++] = ' ';
        commandLine[position++] = '"';
        for (i = 0; argument[i] != 0 && position < 1190; i++) commandLine[position++] = argument[i];
        commandLine[position++] = '"';
    }
    commandLine[position] = 0;

    clear = (BYTE *)&startup;
    for (i = 0; i < sizeof(startup); i++) clear[i] = 0;
    startup.cb = sizeof(startup);
    if (!CreateProcessW(selfPath, commandLine, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &information))
        return FALSE;
    CloseHandle(information.thread);
    if (WaitForSingleObject(information.process, CHILD_TIMEOUT_MS) != WAIT_OBJECT_0_) {
        TerminateProcess(information.process, 1);
        CloseHandle(information.process);
        return FALSE;
    }
    GetExitCodeProcess(information.process, exitCode);
    CloseHandle(information.process);
    return TRUE;
}

/*===========================================================================
  The functions: kernel32's (from this program's imports) and Windows 2000's
  own (the aliases), or -- where kernel32 does not forward them, on Windows
  XP -- kernel32's own exports.
===========================================================================*/
static HMODULE g_kernel32;

static void ImportedFunctions(VP_FUNCTIONS *functions)
{
    functions->GetVersion         = GetVersion;
    functions->GetVersionExA      = GetVersionExA;
    functions->GetVersionExW      = GetVersionExW;
    functions->VerifyVersionInfoA = VerifyVersionInfoA;
    functions->VerifyVersionInfoW = VerifyVersionInfoW;
}

/* TRUE when kernel32 keeps all five originals at the aliases (Windows 2000 +
   ExWrapper); `native` is then those, else kernel32's named exports. */
static BOOL NativeFunctions(VP_FUNCTIONS *native)
{
    FARPROC routine[5];
    BOOL    augmented = TRUE;
    int     i;
    for (i = 0; i < 5; i++) {
        routine[i] = GetProcAddress(g_kernel32, ORDINAL_NAME(ALIAS_FIRST_ORDINAL + i));
        if (routine[i] == NULL || ModuleOf((const void *)routine[i]) != g_kernel32) augmented = FALSE;
    }
    if (!augmented)
        for (i = 0; i < 5; i++) routine[i] = GetProcAddress(g_kernel32, kFunctionNames[i]);
    *(FARPROC *)&native->GetVersion         = routine[0];
    *(FARPROC *)&native->GetVersionExA      = routine[1];
    *(FARPROC *)&native->GetVersionExW      = routine[2];
    *(FARPROC *)&native->VerifyVersionInfoA = routine[3];
    *(FARPROC *)&native->VerifyVersionInfoW = routine[4];
    return augmented;
}

/*===========================================================================
  The checks.
===========================================================================*/

/* kernel32's five names lead to ExVersion.dll; the aliases to kernel32. */
static void CheckExports(void)
{
    static const WCHAR exversion[] = { 'E','x','V','e','r','s','i','o','n','.','d','l','l', 0 };
    HMODULE exversionModule = GetModuleHandleW(exversion);
    BOOL    namesForwarded = exversionModule != NULL, aliasesNative = TRUE;
    int     i;
    for (i = 0; i < 5; i++) {
        FARPROC named = GetProcAddress(g_kernel32, kFunctionNames[i]);
        FARPROC alias = GetProcAddress(g_kernel32, ORDINAL_NAME(ALIAS_FIRST_ORDINAL + i));
        if (ModuleOf((const void *)named) != exversionModule) namesForwarded = FALSE;
        if (ModuleOf((const void *)alias) != g_kernel32) aliasesNative = FALSE;
    }
    Verdict(namesForwarded && aliasesNative, "exports", "");
    Emit(namesForwarded ? " kernel32's five version functions lead to ExVersion.dll"
                        : " kernel32's version functions do not all lead to ExVersion.dll");
    Emit(aliasesNative ? ", Windows 2000's own at kernel32 #1132..#1136"
                       : ", the aliases #1132..#1136 are not all kernel32's");
    EndLine();
}

/* The module entry the installer's preset writes. */
static void CheckPolicy(void)
{
    static const WCHAR key[] = { 'S','O','F','T','W','A','R','E','\\','E','x','W','r','a','p','p','e','r','\\',
                                 'A','p','p','C','o','m','p','a','t', 0 };
    static const WCHAR name[] = { '*', 0 };
    HANDLE handle = NULL;
    WCHAR  value[80];
    DWORD  type = 0, size = sizeof(value) - sizeof(WCHAR);
    BOOL   present = FALSE;

    value[0] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, key, 0, KEY_QUERY_VALUE_, &handle) == 0) {
        if (RegQueryValueExW(handle, name, NULL, &type, (BYTE *)value, &size) == 0 && type == REG_SZ_) {
            value[size / sizeof(WCHAR)] = 0;
            present = TRUE;
        }
        RegCloseKey(handle);
    }
    Verdict(present && WideEqualsAscii(value, "5.1.2600.3 product=14"), "policy", "");
    Emit(" AppCompat * = ");
    if (present) EmitWide(value); else Emit("(none)");
    EndLine();
}

/* Every answer byte for byte Windows 2000's (or, on Windows XP, the system's). */
static void CheckSameAsNative(const char *who, const VP_REPORT *report, const VP_REPORT *native)
{
    BOOL same = BytesEqual(report, native, sizeof(*report));
    Verdict(same, who, "native");
    Emit(same ? " every answer is the system's own: " : " differs from the system's own answers, which are: ");
    EmitDecimal(native->wideEx.dwMajorVersion); Emit(".");
    EmitDecimal(native->wideEx.dwMinorVersion); Emit(".");
    EmitDecimal(native->wideEx.dwBuildNumber); Emit(" \"");
    EmitWide(native->wideEx.szCSDVersion); Emit("\"");
    if (!same) {
        Emit("; got "); EmitDecimal(report->wideEx.dwMajorVersion); Emit(".");
        EmitDecimal(report->wideEx.dwMinorVersion); Emit(".");
        EmitDecimal(report->wideEx.dwBuildNumber); Emit(" \"");
        EmitWide(report->wideEx.szCSDVersion); Emit("\"");
    }
    EndLine();
}

/* The suite mask Windows XP reports for the machine: no Terminal Server suite
   on a workstation. */
static WORD XpSuiteMask(const VP_REPORT *native)
{
    WORD suite = native->wideEx.wSuiteMask;
    if (native->wideEx.wProductType == 1) suite = (WORD)(suite & ~0x0010u);
    return suite;
}

static BOOL TailUntouched(const void *structure, ULONG from, ULONG to)
{
    const BYTE *bytes = (const BYTE *)structure;
    ULONG i;
    for (i = from; i < to; i++) if (bytes[i] != 0xCC) return FALSE;
    return TRUE;
}

/* Windows XP SP3's answers, derived from the machine's own. */
static void CheckXpAnswers(const char *who, const VP_REPORT *report, const VP_REPORT *native)
{
    const VP_OSVERSIONINFOEXW *w = &report->wideEx, *wb = &report->wideBase;
    const VP_OSVERSIONINFOEXA *a = &report->ansiEx, *ab = &report->ansiBase;
    BOOL ok;
    int  i;

    Verdict(report->packedVersion == XP_SP3_PACKED_VERSION, who, "getversion");
    Emit(" "); EmitHex(report->packedVersion); EndLine();

    ok = report->wideExResult && report->wideExError == VP_UNTOUCHED_ERROR &&
         w->dwMajorVersion == 5 && w->dwMinorVersion == 1 && w->dwBuildNumber == 2600 && w->dwPlatformId == 2 &&
         WideEqualsAscii(w->szCSDVersion, "Service Pack 3") &&
         w->wServicePackMajor == 3 && w->wServicePackMinor == 0 && w->wSuiteMask == XpSuiteMask(native) &&
         w->wProductType == native->wideEx.wProductType && w->wReserved == native->wideEx.wReserved &&
         report->wideBaseResult && report->wideBaseError == VP_UNTOUCHED_ERROR &&
         wb->dwMajorVersion == 5 && wb->dwMinorVersion == 1 && wb->dwBuildNumber == 2600 &&
         WideEqualsAscii(wb->szCSDVersion, "Service Pack 3") &&
         TailUntouched(wb, VP_OSVERSIONINFOW_SIZE, VP_OSVERSIONINFOEXW_SIZE) &&
         !report->wideBadSizeResult && report->wideBadSizeError == ERROR_INSUFFICIENT_BUFFER_;
    Verdict(ok, who, "getversionexw");
    Emit(" "); EmitDecimal(w->dwMajorVersion); Emit("."); EmitDecimal(w->dwMinorVersion); Emit(".");
    EmitDecimal(w->dwBuildNumber); Emit(" platform "); EmitDecimal(w->dwPlatformId);
    Emit(" \""); EmitWide(w->szCSDVersion); Emit("\" sp "); EmitDecimal(w->wServicePackMajor); Emit(".");
    EmitDecimal(w->wServicePackMinor); Emit(" suite "); EmitHex(w->wSuiteMask);
    Emit(" type "); EmitDecimal(w->wProductType); EndLine();

    ok = report->ansiExResult && report->ansiExError == VP_UNTOUCHED_ERROR &&
         a->dwMajorVersion == 5 && a->dwMinorVersion == 1 && a->dwBuildNumber == 2600 && a->dwPlatformId == 2 &&
         AnsiEqualsAscii(a->szCSDVersion, "Service Pack 3") &&
         a->wServicePackMajor == 3 && a->wServicePackMinor == 0 && a->wSuiteMask == XpSuiteMask(native) &&
         a->wProductType == native->wideEx.wProductType &&
         report->ansiBaseResult && report->ansiBaseError == VP_UNTOUCHED_ERROR &&
         ab->dwMajorVersion == 5 && ab->dwMinorVersion == 1 && ab->dwBuildNumber == 2600 &&
         AnsiEqualsAscii(ab->szCSDVersion, "Service Pack 3") &&
         TailUntouched(ab, VP_OSVERSIONINFOA_SIZE, VP_OSVERSIONINFOEXA_SIZE) &&
         !report->ansiBadSizeResult && report->ansiBadSizeError == ERROR_INSUFFICIENT_BUFFER_;
    Verdict(ok, who, "getversionexa");
    {
        char text[sizeof(a->szCSDVersion)];          /* the text, bounded and terminated */
        ULONG i;
        for (i = 0; i + 1 < sizeof(text) && a->szCSDVersion[i] != 0; i++)
            text[i] = (a->szCSDVersion[i] >= 0x20 && a->szCSDVersion[i] < 0x7F) ? a->szCSDVersion[i] : '?';
        text[i] = 0;
        Emit(" "); EmitDecimal(a->dwMajorVersion); Emit("."); EmitDecimal(a->dwMinorVersion); Emit(".");
        EmitDecimal(a->dwBuildNumber); Emit(" \""); Emit(text); Emit("\"");
    }
    EndLine();

    for (i = 0; i < VP_REQUEST_COUNT; i++) {
        DWORD expectedError;
        BOOL  expected = VpXpAnswer(i, native->wideEx.wProductType, &expectedError);
        DWORD wantError = expected ? VP_UNTOUCHED_ERROR : expectedError;
        ok = report->verifyWideResult[i] == expected && report->verifyWideError[i] == wantError &&
             report->verifyAnsiResult[i] == expected && report->verifyAnsiError[i] == wantError;
        Verdict(ok, who, "verify-");
        Emit(VpRequestName(i));
        Emit(" W="); Emit(report->verifyWideResult[i] ? "TRUE" : "FALSE");
        if (!report->verifyWideResult[i]) { Emit("/"); EmitDecimal(report->verifyWideError[i]); }
        Emit(" A="); Emit(report->verifyAnsiResult[i] ? "TRUE" : "FALSE");
        if (!report->verifyAnsiResult[i]) { Emit("/"); EmitDecimal(report->verifyAnsiError[i]); }
        if (!ok) {
            Emit(" (Windows XP: "); Emit(expected ? "TRUE" : "FALSE");
            if (!expected) { Emit("/"); EmitDecimal(expectedError); }
            Emit(")");
        }
        EndLine();
    }
}

/* Load one of the probes from this program's folder; NULL (reported) when it
   cannot be loaded. */
static HMODULE LoadProbe(const char *who, const char *fileName, BOOL reportLoad)
{
    static WCHAR path[MAX_PATH];
    DWORD length = GetModuleFileNameW(NULL, path, MAX_PATH), i, error;
    HMODULE probe;
    while (length > 0 && path[length - 1] != '\\') length--;
    for (i = 0; fileName[i] != 0 && length < MAX_PATH - 1; i++) path[length++] = (WCHAR)fileName[i];
    path[length] = 0;
    probe = LoadLibraryW(path);
    error = probe == NULL ? GetLastError() : 0;
    if (reportLoad || probe == NULL) {
        Verdict(probe != NULL, who, "load");
        if (probe != NULL) Emit(" loaded: its DllMain accepted the version it was told");
        else { Emit(" LoadLibrary failed, error "); EmitDecimal(error); }
        EndLine();
    }
    return probe;
}

static BOOL MeasureProbe(HMODULE probe, VP_REPORT *report)
{
    VP_PROBE_VERSION probeVersion = (VP_PROBE_VERSION)GetProcAddress(probe, "ProbeVersion");
    if (probeVersion == NULL) return FALSE;
    probeVersion(report);
    return TRUE;
}

/* Office's modules in this program, which is not Office (each in a child). */
static void CheckOffice(const WCHAR *office14Folder)
{
    static const WCHAR currentVersionKey[] = {
        'S','O','F','T','W','A','R','E','\\','M','i','c','r','o','s','o','f','t','\\','W','i','n','d','o','w','s',
        '\\','C','u','r','r','e','n','t','V','e','r','s','i','o','n', 0 };
    static const WCHAR commonFilesDir[] = { 'C','o','m','m','o','n','F','i','l','e','s','D','i','r', 0 };
    static const WCHAR msoTail[] = { '\\','M','i','c','r','o','s','o','f','t',' ','S','h','a','r','e','d','\\',
                                     'O','F','F','I','C','E','1','4','\\','M','S','O','.','D','L','L', 0 };
    static const WCHAR grooveexTail[] = { '\\','G','R','O','O','V','E','E','X','.','D','L','L', 0 };
    static WCHAR common[MAX_PATH], msoPath[MAX_PATH + 40], grooveexPath[MAX_PATH + 20];
    HANDLE key;
    DWORD  type = 0, size = sizeof(common) - sizeof(WCHAR), exitCode = 0;
    BOOL   finished;

    common[0] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, currentVersionKey, 0, KEY_QUERY_VALUE_, &key) == 0) {
        if (RegQueryValueExW(key, commonFilesDir, NULL, &type, (BYTE *)common, &size) == 0)
            common[size / sizeof(WCHAR)] = 0;
        else
            common[0] = 0;
        RegCloseKey(key);
    }

    /* MSO.DLL: its DllMain refuses anything older than Windows XP */
    if (common[0] != 0 && WideJoin(msoPath, MAX_PATH + 40, common, msoTail) && FileExists(msoPath)) {
        finished = RunChild("/child-load", msoPath, &exitCode);
        Verdict(finished && exitCode == 0, "office", "mso-load");
        Emit(finished ? (exitCode == 0 ? " MSO.DLL loads in a program that is not Office"
                                       : " MSO.DLL does not load, exit code ")
                      : " the child did not finish");
        if (finished && exitCode != 0) EmitHex(exitCode);
        EndLine();
    } else {
        Emit("VERSION: (no MSO.DLL of Office 2010: office-mso-load not run)\r\n");
    }

    /* GROOVEEX.DLL: its DllMain refuses anything older than Windows XP SP3 */
    if (office14Folder != NULL && WideJoin(grooveexPath, MAX_PATH + 20, office14Folder, grooveexTail) &&
        FileExists(grooveexPath)) {
        finished = RunChild("/child-load", grooveexPath, &exitCode);
        Verdict(finished && exitCode == 0, "office", "grooveex-load");
        Emit(finished ? (exitCode == 0 ? " GROOVEEX.DLL loads in a program that is not Office"
                                       : " GROOVEEX.DLL does not load, exit code ")
                      : " the child did not finish");
        if (finished && exitCode != 0) EmitHex(exitCode);
        EndLine();
    } else {
        Emit("VERSION: (no GROOVEEX.DLL in the Office 2010 folder: office-grooveex-load not run)\r\n");
    }

    /* Simple MAPI: Outlook's OLMAPI32.DLL delay-loads MSO.DLL */
    if (common[0] != 0 && FileExists(msoPath)) {
        finished = RunChild("/child-mapi", NULL, &exitCode);
        /* an exception code (0xC.......) or no end at all is the failure; any
           MAPI result -- with no mail profile, a logon failure -- is an answer */
        Verdict(finished && (exitCode & 0xC0000000UL) != 0xC0000000UL && exitCode != CHILD_BAD_ARGUMENTS,
                "office", "mapi");
        if (!finished) Emit(" MAPILogon did not return");
        else if ((exitCode & 0xC0000000UL) == 0xC0000000UL) { Emit(" the program ended with exception "); EmitHex(exitCode); }
        else if (exitCode == CHILD_BAD_ARGUMENTS) Emit(" mapi32.dll or MAPILogon missing");
        else {
            Emit(" MAPILogon returned "); EmitDecimal(exitCode & 0xFFFF);
            Emit((exitCode & CHILD_MAPI_MSO_LOADED) ? ", MSO.DLL loaded" : ", MSO.DLL not loaded");
        }
        EndLine();
    }
}

/*===========================================================================
  Entry point.
===========================================================================*/
void __stdcall start(void)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    static VP_REPORT native, exe, probe11Report, probe14Report;
    VP_FUNCTIONS imported, nativeFunctions;
    const WCHAR *office14Folder = NULL;
    BOOL  augmented, given = FALSE;
    HMODULE probe11, probe14;
    int   t;

    SplitCommandLine();
    if (TokenIs(1, "/child-load") && g_tokenCount == 3) ChildLoad(g_tokens[2]);
    if (TokenIs(1, "/child-mapi")) ChildMapi();
    for (t = 1; t < g_tokenCount; t++) {
        if (TokenIs(t, "/given")) given = TRUE;
        else if (TokenIs(t, "/office") && t + 1 < g_tokenCount) office14Folder = g_tokens[++t];
    }

    g_kernel32 = GetModuleHandleW(kernel32Name);
    Emit("VERSION: START");
    Emit(given ? " (a program given Windows XP SP3)" : "");
    Emit(GetSystemMetrics(SM_CLEANBOOT_) == 0 ? " normal boot" : " safe-mode boot");
    EndLine();

    augmented = NativeFunctions(&nativeFunctions);
    ImportedFunctions(&imported);
    if (augmented) {
        CheckExports();
        CheckPolicy();
    } else {
        Emit("VERSION: (kernel32 does not forward its version functions: the system's own answer everywhere)\r\n");
    }

    VpMeasure(&nativeFunctions, &native);
    VpMeasure(&imported, &exe);
    probe11 = LoadProbe("probe11", "VERPRB11.DLL", FALSE);
    probe14 = LoadProbe("probe14", "VERPRB14.DLL", TRUE);

    if (given) {
        /* ExCompat gave this program Windows XP SP3: every module sees it, with
           Windows XP's rules, and kernel32's forwarded VerifyVersionInfoW is
           ExVersion's own code, untouched */
        FARPROC verify = GetProcAddress(g_kernel32, "VerifyVersionInfoW");
        Verdict(native.packedVersion == XP_SP3_PACKED_VERSION, "given", "program");
        Emit(" the program's own version: "); EmitHex(native.packedVersion); EndLine();
        if (augmented) {
            Verdict(verify != NULL && ModuleOf((const void *)verify) != g_kernel32 &&
                    *(const BYTE *)verify != 0xE9, "given", "verify-untouched");
            Emit(" kernel32's VerifyVersionInfoW is ExVersion's, not redirected again by ExCompat");
            EndLine();
        }
        CheckXpAnswers("exe", &exe, &native);
        if (probe11 != NULL && MeasureProbe(probe11, &probe11Report)) CheckXpAnswers("probe11", &probe11Report, &native);
    } else {
        CheckSameAsNative("exe", &exe, &native);
        if (probe11 != NULL && MeasureProbe(probe11, &probe11Report))
            CheckSameAsNative("probe11", &probe11Report, &native);
    }

    if (probe14 != NULL) {
        VP_PROBE_DLLMAIN_VERSION dllMainVersion =
            (VP_PROBE_DLLMAIN_VERSION)GetProcAddress(probe14, "ProbeDllMainVersion");
        const VP_OSVERSIONINFOEXW *seen = dllMainVersion != NULL ? dllMainVersion() : NULL;
        Verdict(seen != NULL && seen->dwMajorVersion == 5 && seen->dwMinorVersion == 1 &&
                seen->wServicePackMajor == 3, "probe14", "dllmain");
        if (seen != NULL) {
            Emit(" its DllMain saw "); EmitDecimal(seen->dwMajorVersion); Emit(".");
            EmitDecimal(seen->dwMinorVersion); Emit("."); EmitDecimal(seen->dwBuildNumber); Emit(" \"");
            EmitWide(seen->szCSDVersion); Emit("\"");
        }
        EndLine();
        if (MeasureProbe(probe14, &probe14Report)) CheckXpAnswers("probe14", &probe14Report, &native);
    }

    if (!given && office14Folder != NULL) CheckOffice(office14Folder);

    Emit("VERSION: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed);
    EndLine();
    ExitProcess((UINT)g_failed);
}
