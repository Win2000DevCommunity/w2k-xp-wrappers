/*===========================================================================
  versiontest.c -- on-target test of ExVersion (VERSIONT.EXE): kernel32's
                   version functions, answered by the module that asks.

  On Windows 2000 with ExWrapper, the augmented kernel32 forwards GetVersion,
  GetVersionExA, GetVersionExW, VerifyVersionInfoA and VerifyVersionInfoW to
  ExVersion.dll and keeps Windows 2000's own at the ordinal-only aliases
  1132..1136. ExVersion answers a module of the product the module policy
  names (the AppCompat entry "*", "5.1.2600.3 product=14,49,6.0.5824": the
  Office 2010 family, Google Chrome 49 and the XPS Essentials Pack, the
  installer's three presets) Windows XP SP3 with Windows XP's rules, answers
  every module of a program that was given another version with Windows XP's
  rules, and passes every other call to Windows 2000's own function.

  The same measurement (versionprobe_measure.c: GetVersion, GetVersionExW/A
  for each structure size and a size they refuse, and VerifyVersionInfoW/A
  for thirteen requests) is made from six modules: this program (no version
  resource), VERPRB11.DLL (product 11), VERPRB14.DLL (product 14, whose
  DllMain -- like SharePoint Workspace's GROOVEEX.DLL -- refuses to load below
  Windows XP SP3), VERPRBD3.DLL (product 5, whose export directory names it
  d3d9.dll: to ExVersion it is the Direct3D runtime), VERPRBXS.DLL (product
  6.0.5824.16384, whose DllMain -- like the XPS Document Writer's
  mxdwdrv.dll -- refuses to load unless VerifyVersionInfoW confirms Windows
  XP SP2) and VERPRBI6.DLL (product 6.0.2800.1106, Internet Explorer 6's:
  the same major and minor, another build). It is also made, from
  this program, through Windows 2000's own functions (the aliases): "Windows
  2000's answer". Windows XP SP3's answer is derived from it: the version
  5.1.2600, "Service Pack 3", service pack 3.0, the machine's suite mask
  without the Terminal Server suite on a workstation, the machine's product
  type, and Windows XP's verdict for each request (versionprobe_measure.c).

  The running system's own version is read here independently of ExVersion
  and of the PEB a program can be given another version through: major and
  minor from the shared user data the kernel fills (KUSER_SHARED_DATA), the
  same two and the build from the file version of the ntdll.dll mapped in
  this process (read with the resource functions), the service pack from the
  DWORD the kernel reads at boot (the value CSDVersion of the key
  HKLM\SYSTEM\CurrentControlSet\Control\Windows; without such a DWORD the
  system has no service pack).

  The checks:
    * exports (Windows 2000 + ExWrapper only): kernel32's five names lead to
      ExVersion.dll, the five aliases to kernel32's own code;
    * policy (idem): the module entry "*" holds "5.1.2600.3 product=" and the
      products of the installer's presets in their order: 14 (ExCompatCfg
      /preset office2010), 49 (chrome49), 6.0.5824 (xpsep), 6.1.7600, 6.0.6001
      and 6.0.6000 (umdf) and 10.0.0 (wmp10);
    * presets (idem): the installer's /preset adobecs4 gave Photoshop.exe
      "5.1.2600.3 product=11", Bridge.exe "5.1.2600.3 product=3",
      AfterFX.exe "5.1.2600.3 product=9" and Adobe Media Encoder.exe
      "5.1.2600.3 product=4" -- each Creative Suite 4 program its own product
      version;
    * system: the running system's version could be read (ntdll.dll's major
      and minor are the shared user data's) and -- without /given -- is what
      Windows answers this program;
    * exe, probe11: everything this program and VERPRB11.DLL are answered is,
      byte for byte, Windows 2000's own answer;
    * probe14-load, probe14-dllmain, probe14-*: VERPRB14.DLL loads, its
      DllMain saw Windows XP SP3, and it gets Windows XP SP3's answers;
    * probexps-load, probexps-dllmain, probexps-*: VERPRBXS.DLL loads past
      its VerifyVersionInfoW check, its DllMain saw Windows XP SP3, and it
      gets Windows XP SP3's answers -- the module policy names a product by
      its build;
    * probeie6-*: everything VERPRBI6.DLL is answered is, byte for byte,
      Windows 2000's own answer -- a product of the same major and minor but
      another build is not the policy's;
    * probed3-name, probed3-dllmain, probed3-native: VERPRBD3.DLL's export
      directory names it d3d9.dll, and it is answered -- DllMain included --
      byte for byte as this program is (a program not given another version
      raises no question of which version the Direct3D runtime must see);
    * probesys-*: a copy of VERPRB11.DLL put into the system directory for
      the test (EXVPRBSY.DLL, removed again) is one of Windows' own modules:
      everything it is answered is, byte for byte, Windows 2000's own answer
      -- and, with /given, the running system's own version with Windows
      XP's rules, its DllMain included: Windows' compatibility layers give
      their version only to the program's own modules, never to a module in
      the system directory or the side-by-side store;
    * shell-isos, shell-association: Windows' own shlwapi.dll answers by the
      running system -- IsOS(OS_WHISTLERORGREATER) is TRUE exactly on
      Windows XP or later -- and AssocQueryStringW gives .txt files their
      document name. With /given these are the checks of what a program
      given Windows XP SP3 met before: told Windows XP, Internet Explorer 6's
      shlwapi handed every association query to a class only Windows XP's
      shell32 has, and every query failed (the file dialogs showed "My
      Documents" without a name);
    * package-* (with MSIUI1.MSI, the small package of msiuitest.c, beside
      this program): Windows Installer's engine lies in the system directory,
      too, but it asks for the packages it installs: what a package reads in
      its properties VersionNT, WindowsBuild and ServicePackLevel is what
      this program sees -- with /given, Windows XP SP3;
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
  XP SP3's answers (exe-*, probe11-*, probe14-*, probexps-*, probeie6-*),
  the program must indeed see
  Windows XP SP3 (given-program), and ExCompat must have left kernel32's
  forwarded VerifyVersionInfoW alone (given-verify-untouched). The one
  exception is the Direct3D runtime, which drives the kernel by the version
  it is told: VERPRBD3.DLL -- its DllMain too -- must get the running
  system's own version with Windows XP's rules (probed3-dllmain, probed3-*),
  the verdicts being those of the shared verify unit
  (modules/exversion/exversion_verify.c, which the host test holds to Windows
  XP's own ntdll.dll) for the running system's numbers. Windows' own modules
  are the other: the copy in the system directory -- its DllMain too -- must
  get the running system's own version with Windows XP's rules (probesys-*),
  and shlwapi.dll must answer by the running system (shell-*). Windows
  Installer's engine is the exception to that exception (package-*).

  On Windows XP every module gets Windows XP's answers natively; the verdicts
  are the same, without the Windows 2000-only lines.

  Results go to the console and to COM1, one "VERSION: PASS|FAIL <check>"
  line each, then "VERSION: RESULT pass=<n> fail=<m>". The exit code is the
  number of failures.
===========================================================================*/
#include "versionprobe.h"
#include "exversion_verify.h"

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
__declspec(dllimport) HANDLE  WINAPI FindResourceW(HMODULE, LPCWSTR, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI LoadResource(HMODULE, HANDLE);
__declspec(dllimport) PVOID   WINAPI LockResource(HANDLE);
__declspec(dllimport) DWORD   WINAPI SizeofResource(HMODULE, HANDLE);

__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);

/* user32: linked so that AppInit_DLLs loads ExCompat into this program, as it
   does into every Office program (the /given run depends on it). */
__declspec(dllimport) int     WINAPI GetSystemMetrics(int);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD, BOOL, DWORD);
__declspec(dllimport) BOOL    WINAPI ReadProcessMemory(HANDLE, LPCVOID, PVOID, SIZE_T, SIZE_T *);

#define GENERIC_WRITE_            0x40000000UL
#define OPEN_EXISTING_            3UL
#define HKEY_LOCAL_MACHINE_       ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_          0x0001UL
#define REG_SZ_                   1UL
#define REG_DWORD_                4UL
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

/* KUSER_SHARED_DATA, mapped read-only at the same address in every process:
   the running system's major and minor version, as the kernel fills them. */
#define SHARED_NT_MAJOR_VERSION   ((const volatile ULONG *)0x7FFE026CUL)
#define SHARED_NT_MINOR_VERSION   ((const volatile ULONG *)0x7FFE0270UL)

/* A version resource: RT_VERSION, resource id 1, and the signature that opens
   its VS_FIXEDFILEINFO. */
#define RT_VERSION_ID             16
#define VERSION_RESOURCE_ID       1
#define VS_FIXEDFILEINFO_SIGNATURE 0xFEEF04BDUL

/* The name the Direct3D probe's export directory must carry. */
#define DIRECT3D_EXPORT_NAME      "d3d9.dll"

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
  The running system's version, read without ExVersion and without the PEB.
===========================================================================*/

/* A version a module is to be answered with Windows XP's rules: its numbers
   (the platform, suite mask and product type stay the machine's), and where
   the verdicts on the thirteen requests come from. */
typedef struct _GIVEN_VERSION {
    DWORD major, minor, build;
    WORD  servicePackMajor;
    BOOL  verdictsFromXpTable;  /* TRUE: Windows XP SP3's answers, versionprobe_measure.c's
                                   table (measured on Windows XP itself); FALSE: the shared
                                   verify unit's verdicts for these numbers */
} GIVEN_VERSION;

static const GIVEN_VERSION kWindowsXpSp3 = { 5, 1, 2600, 3, TRUE };

/* The file version of a loaded module, through the resource functions:
   VS_VERSIONINFO's header (three WORDs and the key "VS_VERSION_INFO", 16
   WCHARs with its terminator) is followed, on the next DWORD boundary, by
   VS_FIXEDFILEINFO -- its signature, its structure version, then the file
   version's two DWORDs. */
static BOOL ModuleFileVersion(HMODULE module, DWORD *versionMS, DWORD *versionLS)
{
    enum { HEADER_BYTES = 6, KEY_BYTES = 16 * sizeof(WCHAR), FIXED_INFO_BYTES = 52 };
    const ULONG fixedOffset = (HEADER_BYTES + KEY_BYTES + 3u) & ~3u;
    HANDLE       found, loaded;
    const BYTE  *resource;
    const DWORD *fixed;
    DWORD        size;

    found = FindResourceW(module, (LPCWSTR)(ULONG_PTR)VERSION_RESOURCE_ID, (LPCWSTR)(ULONG_PTR)RT_VERSION_ID);
    if (found == NULL) return FALSE;
    size   = SizeofResource(module, found);
    loaded = LoadResource(module, found);
    resource = loaded != NULL ? (const BYTE *)LockResource(loaded) : NULL;
    if (resource == NULL || size < fixedOffset + FIXED_INFO_BYTES) return FALSE;
    if (*(const WORD *)(resource + 2) < FIXED_INFO_BYTES) return FALSE;    /* wValueLength */
    fixed = (const DWORD *)(resource + fixedOffset);
    if (fixed[0] != VS_FIXEDFILEINFO_SIGNATURE) return FALSE;
    *versionMS = fixed[2];
    *versionLS = fixed[3];
    return TRUE;
}

/* The service pack the kernel read at boot: the REG_DWORD CSDVersion
   ((major << 8) | minor); without such a DWORD the kernel reports none.
   FALSE when the key cannot be opened. */
static BOOL KernelServicePack(WORD *servicePackMajor)
{
    static const WCHAR key[] = {
        'S','Y','S','T','E','M','\\','C','u','r','r','e','n','t','C','o','n','t','r','o','l','S','e','t','\\',
        'C','o','n','t','r','o','l','\\','W','i','n','d','o','w','s', 0 };
    static const WCHAR name[] = { 'C','S','D','V','e','r','s','i','o','n', 0 };
    HANDLE handle = NULL;
    DWORD  type = 0, value = 0, size = sizeof(value);

    *servicePackMajor = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, key, 0, KEY_QUERY_VALUE_, &handle) != 0) return FALSE;
    if (RegQueryValueExW(handle, name, NULL, &type, (BYTE *)&value, &size) == 0 &&
        type == REG_DWORD_ && size == sizeof(value))
        *servicePackMajor = (WORD)((value >> 8) & 0xFF);
    RegCloseKey(handle);
    return TRUE;
}

/* The service pack in the PEB of this program's parent -- the copy the
   kernel filled from its own record when it created that process -- when
   the parent sees the running system (its PEB's major and minor are the
   shared user data's). In a program given another version the registry's
   record reads as the presented Windows keeps it (ExCompat, exc_registry
   version.c), so this is the running system's own service pack, read where
   no presentation reaches. The parent is the batch's command interpreter. */
#define PROCESS_BASIC_INFORMATION_CLASS   0
#define PROCESS_QUERY_INFORMATION_ACCESS  0x0400UL
#define PROCESS_VM_READ_ACCESS            0x0010UL
#define PEB_OS_MAJOR_VERSION_OFFSET       0xA4u
#define PEB_OS_SERVICE_PACK_MAJOR_OFFSET  0xAFu      /* OSCSDVersion's high byte */

typedef struct TEST_PROCESS_BASIC_INFORMATION {
    LONG      ExitStatus;
    PVOID     PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG      BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} TEST_PROCESS_BASIC_INFORMATION;
/* PFN_NtQueryInformationProcess: excore.h */

static BOOL ParentServicePack(WORD *servicePackMajor)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    PFN_NtQueryInformationProcess queryInformation = (PFN_NtQueryInformationProcess)
        GetProcAddress(GetModuleHandleW(ntdllName), "NtQueryInformationProcess");
    TEST_PROCESS_BASIC_INFORMATION own, parentInformation;
    HANDLE parent;
    ULONG  versions[2] = { 0, 0 };
    BYTE   servicePack = 0;
    SIZE_T copied = 0;
    BOOL   read = FALSE;

    if (queryInformation == NULL ||
        queryInformation((HANDLE)(LONG_PTR)-1, PROCESS_BASIC_INFORMATION_CLASS, &own, sizeof(own), NULL) != 0)
        return FALSE;
    parent = OpenProcess(PROCESS_QUERY_INFORMATION_ACCESS | PROCESS_VM_READ_ACCESS, FALSE,
                         (DWORD)own.InheritedFromUniqueProcessId);
    if (parent == NULL) return FALSE;
    if (queryInformation(parent, PROCESS_BASIC_INFORMATION_CLASS, &parentInformation, sizeof(parentInformation),
                         NULL) == 0 &&
        ReadProcessMemory(parent, (const BYTE *)parentInformation.PebBaseAddress + PEB_OS_MAJOR_VERSION_OFFSET,
                          versions, sizeof(versions), &copied) && copied == sizeof(versions) &&
        versions[0] == *SHARED_NT_MAJOR_VERSION && versions[1] == *SHARED_NT_MINOR_VERSION &&
        ReadProcessMemory(parent, (const BYTE *)parentInformation.PebBaseAddress + PEB_OS_SERVICE_PACK_MAJOR_OFFSET,
                          &servicePack, sizeof(servicePack), &copied) && copied == sizeof(servicePack)) {
        *servicePackMajor = servicePack;
        read = TRUE;
    }
    CloseHandle(parent);
    return read;
}

/* The running system's version: major and minor from the shared user data,
   which ntdll.dll's file version must repeat; the build from that file
   version; the service pack from the kernel's DWORD -- in a program given
   another version, from the parent's PEB (ParentServicePack). FALSE when a
   part cannot be read or the two sources disagree. */
static BOOL ReadRunningSystem(GIVEN_VERSION *system, BOOL given)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    HMODULE ntdll = GetModuleHandleW(ntdllName);
    DWORD   versionMS = 0, versionLS = 0;

    system->major = *SHARED_NT_MAJOR_VERSION;
    system->minor = *SHARED_NT_MINOR_VERSION;
    system->build = 0;
    system->servicePackMajor = 0;
    system->verdictsFromXpTable = FALSE;
    if (ntdll == NULL || !ModuleFileVersion(ntdll, &versionMS, &versionLS)) return FALSE;
    system->build = versionLS >> 16;
    if ((versionMS >> 16) != system->major || (versionMS & 0xFFFF) != system->minor) return FALSE;
    if (given && ParentServicePack(&system->servicePackMajor)) return TRUE;
    return KernelServicePack(&system->servicePackMajor);
}

static void EmitVersionNumbers(DWORD major, DWORD minor, DWORD build, WORD servicePackMajor)
{
    EmitDecimal(major); Emit("."); EmitDecimal(minor); Emit("."); EmitDecimal(build);
    Emit(" service pack "); EmitDecimal(servicePackMajor);
}

/*===========================================================================
  The checks.
===========================================================================*/

/* The running system's version could be read; without /given it is also what
   Windows answers this program (whose PEB then holds the system's own). */
static void CheckRunningSystem(BOOL read, const GIVEN_VERSION *system, const VP_REPORT *native, BOOL given)
{
    BOOL same = native->wideEx.dwMajorVersion == system->major &&
                native->wideEx.dwMinorVersion == system->minor &&
                native->wideEx.dwBuildNumber  == system->build &&
                native->wideEx.wServicePackMajor == system->servicePackMajor;
    Verdict(read && (given || same), "system", "");
    if (!read) {
        Emit(" the running system's version could not be read (ntdll.dll's version resource, the shared"
             " user data or the CSDVersion key)");
    } else {
        Emit(" the running system: "); EmitVersionNumbers(system->major, system->minor, system->build,
                                                          system->servicePackMajor);
        if (!given) Emit(same ? ", as Windows answers this program" : ", but Windows answers this program ");
        if (!given && !same)
            EmitVersionNumbers(native->wideEx.dwMajorVersion, native->wideEx.dwMinorVersion,
                               native->wideEx.dwBuildNumber, native->wideEx.wServicePackMajor);
    }
    EndLine();
}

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

/* The module entry the installer's presets write: office2010 puts product
   14 in it, chrome49 then adds product 49 to the list, xpsep then 6.0.5824,
   umdf the builds of Microsoft's driver kits and wmp10 Windows Media Player
   10's. */
static void CheckPolicy(void)
{
    static const WCHAR key[] = { 'S','O','F','T','W','A','R','E','\\','E','x','W','r','a','p','p','e','r','\\',
                                 'A','p','p','C','o','m','p','a','t', 0 };
    static const WCHAR name[] = { '*', 0 };
    HANDLE handle = NULL;
    WCHAR  value[128];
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
    Verdict(present && WideEqualsAscii(value, "5.1.2600.3 product=14,49,6.0.5824,6.1.7600,6.0.6001,6.0.6000,10.0.0"), "policy", "");
    Emit(" AppCompat * = ");
    if (present) EmitWide(value); else Emit("(none)");
    EndLine();
}

/* The per-program entries the installer's adobecs4 preset writes: each
   Creative Suite 4 program built on Adobe's OWL is given Windows XP SP3 for
   its own CS4 product version -- Photoshop CS4's 11, Bridge CS4's 3, After
   Effects CS4's 9, Adobe Media Encoder CS4's 4. */
static void CheckPresetEntries(void)
{
    static const WCHAR key[] = { 'S','O','F','T','W','A','R','E','\\','E','x','W','r','a','p','p','e','r','\\',
                                 'A','p','p','C','o','m','p','a','t', 0 };
    static const struct { const char *program; const char *value; } kExpected[] = {
        { "Photoshop.exe",           "5.1.2600.3 product=11" },
        { "Bridge.exe",              "5.1.2600.3 product=3"  },
        { "AfterFX.exe",             "5.1.2600.3 product=9"  },
        { "Adobe Media Encoder.exe", "5.1.2600.3 product=4"  },
    };
    HANDLE handle = NULL;
    WCHAR  values[sizeof(kExpected) / sizeof(kExpected[0])][64];
    BOOL   present[sizeof(kExpected) / sizeof(kExpected[0])];
    BOOL   allExpected = TRUE;
    ULONG  i, k;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, key, 0, KEY_QUERY_VALUE_, &handle) != 0) handle = NULL;
    for (i = 0; i < sizeof(kExpected) / sizeof(kExpected[0]); i++) {
        WCHAR name[32];
        DWORD type = 0, size = sizeof(values[i]) - sizeof(WCHAR);
        for (k = 0; kExpected[i].program[k] != 0 && k < 31; k++) name[k] = (WCHAR)kExpected[i].program[k];
        name[k] = 0;
        values[i][0] = 0;
        present[i] = handle != NULL &&
                     RegQueryValueExW(handle, name, NULL, &type, (BYTE *)values[i], &size) == 0 && type == REG_SZ_;
        if (present[i]) values[i][size / sizeof(WCHAR)] = 0;
        if (!present[i] || !WideEqualsAscii(values[i], kExpected[i].value)) allExpected = FALSE;
    }
    if (handle != NULL) RegCloseKey(handle);

    Verdict(allExpected, "presets", "");
    Emit(" AppCompat");
    for (i = 0; i < sizeof(kExpected) / sizeof(kExpected[0]); i++) {
        Emit(i == 0 ? " " : ", ");
        Emit(kExpected[i].program);
        Emit(" = ");
        if (present[i]) EmitWide(values[i]); else Emit("(none)");
    }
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

/* GetVersion's packed answer on Windows NT: the major version in bits 0-7,
   the minor in bits 8-15, the build in bits 16-29, and 0 in bits 30-31 (the
   platform VER_PLATFORM_WIN32_NT). */
static DWORD PackedVersionOf(const GIVEN_VERSION *version)
{
    return (version->major & 0xFF) | ((version->minor & 0xFF) << 8) | ((version->build & 0x3FFF) << 16);
}

/* The service-pack text Windows reports, untranslated on every language:
   "Service Pack <n>", or an empty text for none. */
static void ServicePackText(WORD servicePackMajor, char text[24])
{
    static const char prefix[] = "Service Pack ";
    char  reversed[6];
    int   position = 0, digits = 0;
    DWORD value = servicePackMajor;

    text[0] = 0;
    if (servicePackMajor == 0) return;
    while (prefix[position] != 0) { text[position] = prefix[position]; position++; }
    do { reversed[digits++] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    while (digits > 0) text[position++] = reversed[--digits];
    text[position] = 0;
}

/* Windows XP's verdict on request `request` for a machine running `version`:
   for Windows XP SP3 the measured table, otherwise the shared verify unit
   (Windows XP's RtlVerifyVersionInfo and kernel32's mapping of its status)
   judging the request against the numbers of `version`, the machine's suite
   mask -- without the Terminal Server suite on a workstation, as Windows
   XP's RtlGetVersion reports it -- and the machine's product type. */
static BOOL ExpectedVerdict(int request, const GIVEN_VERSION *version, const VP_REPORT *native, DWORD *error)
{
    VP_OSVERSIONINFOEXW  measured;
    EXV_OSVERSIONINFOEXW requested, current;
    DWORD                typeMask;
    ULONGLONG            conditionMask;
    BYTE                *clear;
    ULONG                i;

    if (version->verdictsFromXpTable) return VpXpAnswer(request, native->wideEx.wProductType, error);

    /* the request exactly as the measurement made it */
    VpRequest(request, &measured, &typeMask, &conditionMask);
    clear = (BYTE *)&requested;
    for (i = 0; i < sizeof(requested); i++) clear[i] = 0;
    requested.dwOSVersionInfoSize = measured.dwOSVersionInfoSize;
    requested.dwMajorVersion      = measured.dwMajorVersion;
    requested.dwMinorVersion      = measured.dwMinorVersion;
    requested.dwBuildNumber       = measured.dwBuildNumber;
    requested.dwPlatformId        = measured.dwPlatformId;
    requested.wServicePackMajor   = measured.wServicePackMajor;
    requested.wServicePackMinor   = measured.wServicePackMinor;
    requested.wSuiteMask          = measured.wSuiteMask;
    requested.wProductType        = measured.wProductType;

    /* the version the request is judged against */
    clear = (BYTE *)&current;
    for (i = 0; i < sizeof(current); i++) clear[i] = 0;
    current.dwOSVersionInfoSize = EXV_OSVERSIONINFOEXW_SIZE;
    current.dwMajorVersion      = version->major;
    current.dwMinorVersion      = version->minor;
    current.dwBuildNumber       = version->build;
    current.dwPlatformId        = EXV_VER_PLATFORM_WIN32_NT;
    current.wServicePackMajor   = version->servicePackMajor;
    current.wServicePackMinor   = 0;
    current.wSuiteMask          = native->wideEx.wSuiteMask;
    current.wProductType        = native->wideEx.wProductType;
    ExvHideTerminalSuiteOnWorkstation(&current);

    return ExvVerifyResult(ExvVerifyVersionInfo(&requested, typeMask, conditionMask, &current), error);
}

/* The answers of `version` with Windows XP's rules -- the numbers and the
   service-pack text of `version`, the platform, suite mask (without the
   Terminal Server suite on a workstation), product type and reserved byte of
   the machine -- derived from the machine's own answers `native`. */
static void CheckGivenAnswers(const char *who, const VP_REPORT *report, const VP_REPORT *native,
                              const GIVEN_VERSION *version)
{
    const VP_OSVERSIONINFOEXW *w = &report->wideEx, *wb = &report->wideBase;
    const VP_OSVERSIONINFOEXA *a = &report->ansiEx, *ab = &report->ansiBase;
    char servicePackText[24];
    BOOL ok;
    int  i;

    ServicePackText(version->servicePackMajor, servicePackText);

    Verdict(report->packedVersion == PackedVersionOf(version), who, "getversion");
    Emit(" "); EmitHex(report->packedVersion);
    if (report->packedVersion != PackedVersionOf(version)) { Emit(" (expected "); EmitHex(PackedVersionOf(version)); Emit(")"); }
    EndLine();

    ok = report->wideExResult && report->wideExError == VP_UNTOUCHED_ERROR &&
         w->dwMajorVersion == version->major && w->dwMinorVersion == version->minor &&
         w->dwBuildNumber == version->build && w->dwPlatformId == 2 &&
         WideEqualsAscii(w->szCSDVersion, servicePackText) &&
         w->wServicePackMajor == version->servicePackMajor && w->wServicePackMinor == 0 &&
         w->wSuiteMask == XpSuiteMask(native) &&
         w->wProductType == native->wideEx.wProductType && w->wReserved == native->wideEx.wReserved &&
         report->wideBaseResult && report->wideBaseError == VP_UNTOUCHED_ERROR &&
         wb->dwMajorVersion == version->major && wb->dwMinorVersion == version->minor &&
         wb->dwBuildNumber == version->build &&
         WideEqualsAscii(wb->szCSDVersion, servicePackText) &&
         TailUntouched(wb, VP_OSVERSIONINFOW_SIZE, VP_OSVERSIONINFOEXW_SIZE) &&
         !report->wideBadSizeResult && report->wideBadSizeError == ERROR_INSUFFICIENT_BUFFER_;
    Verdict(ok, who, "getversionexw");
    Emit(" "); EmitDecimal(w->dwMajorVersion); Emit("."); EmitDecimal(w->dwMinorVersion); Emit(".");
    EmitDecimal(w->dwBuildNumber); Emit(" platform "); EmitDecimal(w->dwPlatformId);
    Emit(" \""); EmitWide(w->szCSDVersion); Emit("\" sp "); EmitDecimal(w->wServicePackMajor); Emit(".");
    EmitDecimal(w->wServicePackMinor); Emit(" suite "); EmitHex(w->wSuiteMask);
    Emit(" type "); EmitDecimal(w->wProductType); EndLine();

    ok = report->ansiExResult && report->ansiExError == VP_UNTOUCHED_ERROR &&
         a->dwMajorVersion == version->major && a->dwMinorVersion == version->minor &&
         a->dwBuildNumber == version->build && a->dwPlatformId == 2 &&
         AnsiEqualsAscii(a->szCSDVersion, servicePackText) &&
         a->wServicePackMajor == version->servicePackMajor && a->wServicePackMinor == 0 &&
         a->wSuiteMask == XpSuiteMask(native) &&
         a->wProductType == native->wideEx.wProductType &&
         report->ansiBaseResult && report->ansiBaseError == VP_UNTOUCHED_ERROR &&
         ab->dwMajorVersion == version->major && ab->dwMinorVersion == version->minor &&
         ab->dwBuildNumber == version->build &&
         AnsiEqualsAscii(ab->szCSDVersion, servicePackText) &&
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
        DWORD expectedError = 0;
        BOOL  expected = ExpectedVerdict(i, version, native, &expectedError);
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
            Emit(" (Windows XP's rules: "); Emit(expected ? "TRUE" : "FALSE");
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

/* The name a loaded module's export directory gives it (ASCII, up to
   `capacity` - 1 characters); FALSE when it has none. The image is mapped,
   so its headers and directories are at their RVAs. */
static BOOL ExportDirectoryName(HMODULE module, char *name, ULONG capacity)
{
    const BYTE *image = (const BYTE *)module;
    const BYTE *ntHeaders = image + *(const LONG *)(image + 0x3C);       /* e_lfanew */
    DWORD exportRva = *(const DWORD *)(ntHeaders + 0x78);                 /* DataDirectory[0], PE32 */
    const char *exportName;
    ULONG i;

    name[0] = 0;
    if (*(const DWORD *)ntHeaders != 0x00004550UL || exportRva == 0) return FALSE;     /* "PE\0\0" */
    exportName = (const char *)(image + *(const DWORD *)(image + exportRva + 12));    /* Name */
    for (i = 0; i + 1 < capacity && exportName[i] != 0; i++) name[i] = exportName[i];
    name[i] = 0;
    return exportName[i] == 0;
}

static BOOL AsciiEqualsIgnoringCase(const char *left, const char *right)
{
    for (;; left++, right++) {
        char x = (*left >= 'A' && *left <= 'Z') ? (char)(*left + 32) : *left;
        char y = (*right >= 'A' && *right <= 'Z') ? (char)(*right + 32) : *right;
        if (x != y) return FALSE;
        if (x == 0) return TRUE;
    }
}

/* VERPRBD3.DLL is the Direct3D runtime to ExVersion only through its export
   directory's name: a build that lost it would test nothing. */
static void CheckDirect3DProbeName(HMODULE probe)
{
    char name[32];
    BOOL named = ExportDirectoryName(probe, name, sizeof(name)) && AsciiEqualsIgnoringCase(name, DIRECT3D_EXPORT_NAME);
    Verdict(named, "probed3", "name");
    Emit(" its export directory names it \""); Emit(name); Emit("\"");
    EndLine();
}

/* What GetVersionExW told a probe's DllMain, against `expected`. */
static void CheckDllMainSaw(const char *who, HMODULE probe, const GIVEN_VERSION *expected)
{
    VP_PROBE_DLLMAIN_VERSION dllMainVersion =
        (VP_PROBE_DLLMAIN_VERSION)GetProcAddress(probe, "ProbeDllMainVersion");
    const VP_OSVERSIONINFOEXW *seen = dllMainVersion != NULL ? dllMainVersion() : NULL;
    Verdict(seen != NULL && seen->dwMajorVersion == expected->major && seen->dwMinorVersion == expected->minor &&
            seen->dwBuildNumber == expected->build && seen->wServicePackMajor == expected->servicePackMajor,
            who, "dllmain");
    if (seen != NULL) {
        Emit(" its DllMain saw "); EmitDecimal(seen->dwMajorVersion); Emit(".");
        EmitDecimal(seen->dwMinorVersion); Emit("."); EmitDecimal(seen->dwBuildNumber); Emit(" \"");
        EmitWide(seen->szCSDVersion); Emit("\"");
    }
    EndLine();
}

static BOOL MeasureProbe(HMODULE probe, VP_REPORT *report)
{
    VP_PROBE_VERSION probeVersion = (VP_PROBE_VERSION)GetProcAddress(probe, "ProbeVersion");
    if (probeVersion == NULL) return FALSE;
    probeVersion(report);
    return TRUE;
}

/*---------------------------------------------------------------------------
  Windows' own modules in a program given another version.
---------------------------------------------------------------------------*/
#define SHLWAPI_IS_OS_ORDINAL        437      /* shlwapi!IsOS, exported by ordinal */
#define OS_WHISTLERORGREATER_VALUE   18       /* IsOS: Windows XP or later         */
#define ASSOCSTR_FRIENDLYDOCNAME_ID  3        /* AssocQueryStringW: a type's name  */

typedef BOOL    (WINAPI *PFN_IsOS)(DWORD os);
typedef LONG    (WINAPI *PFN_AssocQueryStringW)(DWORD flags, DWORD what, LPCWSTR association, LPCWSTR extra,
                                                LPWSTR out, DWORD *outCharacters);
typedef LONG    (WINAPI *PFN_CoInitialize)(PVOID reserved);

/* The version this program is answered by Windows 2000's own functions (the
   numbers the system itself gives a program it was not told about). */
static void ProgramVersionOf(const VP_REPORT *native, GIVEN_VERSION *version)
{
    version->major               = native->wideEx.dwMajorVersion;
    version->minor               = native->wideEx.dwMinorVersion;
    version->build               = native->wideEx.dwBuildNumber;
    version->servicePackMajor    = native->wideEx.wServicePackMajor;
    version->verdictsFromXpTable = FALSE;
}

/* A copy of VERPRB11.DLL in the system directory: one of Windows' own
   modules by where its file lies (as Windows' shim engine decides), whatever
   its product. It is put there for this check only and removed again. */
static void CheckWindowsComponentProbe(BOOL given, BOOL systemRead, const GIVEN_VERSION *runningSystem,
                                       const VP_REPORT *native)
{
    static const char kProbeFile[] = "VERPRB11.DLL";
    static const char kCopyName[]  = "\\EXVPRBSY.DLL";
    static WCHAR source[MAX_PATH], target[MAX_PATH];
    static VP_REPORT report;
    DWORD   length, i, error;
    HMODULE probe;

    length = GetModuleFileNameW(NULL, source, MAX_PATH);
    while (length > 0 && source[length - 1] != '\\') length--;
    for (i = 0; kProbeFile[i] != 0 && length < MAX_PATH - 1; i++) source[length++] = (WCHAR)kProbeFile[i];
    source[length] = 0;
    length = GetSystemDirectoryW(target, MAX_PATH);
    if (length == 0 || length + sizeof(kCopyName) >= MAX_PATH) return;
    for (i = 0; kCopyName[i] != 0; i++) target[length++] = (WCHAR)kCopyName[i];
    target[length] = 0;

    if (!CopyFileW(source, target, FALSE)) {
        error = GetLastError();
        Emit("VERSION: INFO probesys the probe could not be put into the system directory, error ");
        EmitDecimal(error);
        EndLine();
        return;
    }
    probe = LoadLibraryW(target);
    if (probe == NULL) {
        error = GetLastError();
        Verdict(FALSE, "probesys", "load");
        Emit(" LoadLibrary of the copy in the system directory failed, error "); EmitDecimal(error);
        EndLine();
        DeleteFileW(target);
        return;
    }
    if (given) {
        /* the running system's own version, with Windows XP's rules */
        if (systemRead) {
            CheckDllMainSaw("probesys", probe, runningSystem);
            if (MeasureProbe(probe, &report)) CheckGivenAnswers("probesys", &report, native, runningSystem);
        }
    } else {
        GIVEN_VERSION programVersion;
        ProgramVersionOf(native, &programVersion);
        CheckDllMainSaw("probesys", probe, &programVersion);
        if (MeasureProbe(probe, &report)) CheckSameAsNative("probesys", &report, native);
    }
    FreeLibrary(probe);
    DeleteFileW(target);
}

/* Windows' own shlwapi.dll answers by the running system: its IsOS, and the
   association query whose implementation it chooses by the version. */
static void CheckShellAnswers(BOOL systemRead, const GIVEN_VERSION *runningSystem)
{
    static const WCHAR kShlwapi[] = { 's','h','l','w','a','p','i','.','d','l','l', 0 };
    static const WCHAR kOle32[]   = { 'o','l','e','3','2','.','d','l','l', 0 };
    static const WCHAR kTextType[] = { '.','t','x','t', 0 };
    HMODULE shlwapi = LoadLibraryW(kShlwapi), ole32 = LoadLibraryW(kOle32);
    PFN_IsOS              isOs = NULL;
    PFN_AssocQueryStringW assocQueryString = NULL;
    PFN_CoInitialize      coInitialize = NULL;
    WCHAR name[128];
    DWORD characters = sizeof(name) / sizeof(name[0]);
    LONG  result;

    if (shlwapi != NULL) {
        isOs = (PFN_IsOS)GetProcAddress(shlwapi, (LPCSTR)(ULONG_PTR)SHLWAPI_IS_OS_ORDINAL);
        assocQueryString = (PFN_AssocQueryStringW)GetProcAddress(shlwapi, "AssocQueryStringW");
    }
    if (ole32 != NULL) coInitialize = (PFN_CoInitialize)GetProcAddress(ole32, "CoInitialize");
    if (coInitialize != NULL) coInitialize(NULL);      /* as a program that shows a file dialog has done */

    if (isOs != NULL && systemRead) {
        BOOL expected = runningSystem->major > 5 || (runningSystem->major == 5 && runningSystem->minor >= 1);
        BOOL answered = isOs(OS_WHISTLERORGREATER_VALUE) ? TRUE : FALSE;
        Verdict(answered == expected, "shell", "isos");
        Emit(" shlwapi's IsOS(OS_WHISTLERORGREATER) is ");
        Emit(answered ? "TRUE" : "FALSE");
        Emit(expected ? " (the running system is Windows XP or later)" : " (the running system is older than Windows XP)");
        EndLine();
    }
    if (assocQueryString != NULL) {
        name[0] = 0;
        result = assocQueryString(0, ASSOCSTR_FRIENDLYDOCNAME_ID, kTextType, NULL, name, &characters);
        Verdict(result == 0 && name[0] != 0, "shell", "association");
        Emit(" AssocQueryStringW(ASSOCSTR_FRIENDLYDOCNAME, .txt) = "); EmitHex((DWORD)result);
        Emit(" ""); EmitWide(name); Emit(""");
        EndLine();
    }
}

/*---------------------------------------------------------------------------
  Windows Installer's engine: what does a package see?
---------------------------------------------------------------------------*/
#define INSTALLUILEVEL_NONE_                       2
#define MSIOPENPACKAGEFLAGS_IGNOREMACHINESTATE_    1UL
#define ERROR_SUCCESS_                             0UL

typedef int  (WINAPI *PFN_MsiSetInternalUI)(int level, PVOID window);
typedef UINT (WINAPI *PFN_MsiOpenPackageExW)(LPCWSTR package, DWORD options, DWORD *installation);
typedef UINT (WINAPI *PFN_MsiGetPropertyW)(DWORD installation, LPCWSTR name, LPWSTR value, DWORD *characters);
typedef UINT (WINAPI *PFN_MsiCloseHandle)(DWORD handle);

/* One property of the open package is this number. */
static void CheckPackageProperty(PFN_MsiGetPropertyW getProperty, DWORD installation, const char *name, DWORD expected)
{
    WCHAR wideName[32], value[32];
    DWORD characters = sizeof(value) / sizeof(value[0]), number = 0, i;
    UINT  result;

    for (i = 0; name[i] != 0 && i < 31; i++) wideName[i] = (WCHAR)name[i];
    wideName[i] = 0;
    value[0] = 0;
    result = getProperty(installation, wideName, value, &characters);
    for (i = 0; result == ERROR_SUCCESS_ && value[i] >= '0' && value[i] <= '9'; i++) number = number * 10 + (value[i] - '0');
    Verdict(result == ERROR_SUCCESS_ && i != 0 && number == expected, "package", name);
    Emit(" = \""); EmitWide(value); Emit("\", this program sees "); EmitDecimal(expected);
    EndLine();
}

/* The package is only opened, nothing is installed. */
static void CheckPackageProperties(const VP_REPORT *native)
{
    static const WCHAR kEngine[]  = { 'm','s','i','.','d','l','l', 0 };
    static const char  kPackage[] = "MSIUI1.MSI";
    static WCHAR package[MAX_PATH];
    PFN_MsiSetInternalUI  setInternalUi;
    PFN_MsiOpenPackageExW openPackage;
    PFN_MsiGetPropertyW   getProperty;
    PFN_MsiCloseHandle    closeHandle;
    HMODULE engine;
    DWORD   length, installation = 0, i;
    UINT    result;

    length = GetModuleFileNameW(NULL, package, MAX_PATH);
    while (length > 0 && package[length - 1] != '\\') length--;
    for (i = 0; kPackage[i] != 0 && length < MAX_PATH - 1; i++) package[length++] = (WCHAR)kPackage[i];
    package[length] = 0;
    if (!FileExists(package)) return;

    engine = LoadLibraryW(kEngine);
    if (engine == NULL) return;
    setInternalUi = (PFN_MsiSetInternalUI)GetProcAddress(engine, "MsiSetInternalUI");
    openPackage   = (PFN_MsiOpenPackageExW)GetProcAddress(engine, "MsiOpenPackageExW");
    getProperty   = (PFN_MsiGetPropertyW)GetProcAddress(engine, "MsiGetPropertyW");
    closeHandle   = (PFN_MsiCloseHandle)GetProcAddress(engine, "MsiCloseHandle");
    if (setInternalUi == NULL || openPackage == NULL || getProperty == NULL || closeHandle == NULL) return;
    setInternalUi(INSTALLUILEVEL_NONE_, NULL);

    result = openPackage(package, MSIOPENPACKAGEFLAGS_IGNOREMACHINESTATE_, &installation);
    Verdict(result == ERROR_SUCCESS_, "package", "open");
    Emit(" MsiOpenPackageExW = "); EmitDecimal(result);
    EndLine();
    if (result != ERROR_SUCCESS_) return;
    CheckPackageProperty(getProperty, installation, "VersionNT",
                         native->wideEx.dwMajorVersion * 100 + native->wideEx.dwMinorVersion);
    CheckPackageProperty(getProperty, installation, "WindowsBuild", native->wideEx.dwBuildNumber & 0xFFFF);
    CheckPackageProperty(getProperty, installation, "ServicePackLevel", native->wideEx.wServicePackMajor);
    closeHandle(installation);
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
    static VP_REPORT native, exe, probe11Report, probe14Report, probeD3Report;
    static VP_REPORT probeXpsReport, probeIe6Report;
    VP_FUNCTIONS  imported, nativeFunctions;
    GIVEN_VERSION runningSystem;
    const WCHAR  *office14Folder = NULL;
    BOOL    augmented, given = FALSE, systemRead;
    HMODULE probe11, probe14, probeD3, probeXps, probeIe6;
    int     t;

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
        CheckPresetEntries();
    } else {
        Emit("VERSION: (kernel32 does not forward its version functions: the system's own answer everywhere)\r\n");
    }

    VpMeasure(&nativeFunctions, &native);
    VpMeasure(&imported, &exe);
    probe11 = LoadProbe("probe11", "VERPRB11.DLL", FALSE);
    probe14 = LoadProbe("probe14", "VERPRB14.DLL", TRUE);
    probeD3 = LoadProbe("probed3", "VERPRBD3.DLL", FALSE);
    probeXps = LoadProbe("probexps", "VERPRBXS.DLL", TRUE);
    probeIe6 = LoadProbe("probeie6", "VERPRBI6.DLL", FALSE);

    systemRead = ReadRunningSystem(&runningSystem, given);
    CheckRunningSystem(systemRead, &runningSystem, &native, given);

    if (given) {
        /* ExCompat gave this program Windows XP SP3: every module but the
           Direct3D runtime (below) sees it, with Windows XP's rules, and
           kernel32's forwarded VerifyVersionInfoW is ExVersion's own code,
           untouched */
        FARPROC verify = GetProcAddress(g_kernel32, "VerifyVersionInfoW");
        Verdict(native.packedVersion == XP_SP3_PACKED_VERSION, "given", "program");
        Emit(" the program's own version: "); EmitHex(native.packedVersion); EndLine();
        if (augmented) {
            Verdict(verify != NULL && ModuleOf((const void *)verify) != g_kernel32 &&
                    *(const BYTE *)verify != 0xE9, "given", "verify-untouched");
            Emit(" kernel32's VerifyVersionInfoW is ExVersion's, not redirected again by ExCompat");
            EndLine();
        }
        CheckGivenAnswers("exe", &exe, &native, &kWindowsXpSp3);
        if (probe11 != NULL && MeasureProbe(probe11, &probe11Report))
            CheckGivenAnswers("probe11", &probe11Report, &native, &kWindowsXpSp3);
        if (probeIe6 != NULL && MeasureProbe(probeIe6, &probeIe6Report))
            CheckGivenAnswers("probeie6", &probeIe6Report, &native, &kWindowsXpSp3);
    } else {
        CheckSameAsNative("exe", &exe, &native);
        if (probe11 != NULL && MeasureProbe(probe11, &probe11Report))
            CheckSameAsNative("probe11", &probe11Report, &native);
        /* Internet Explorer 6's product, 6.0.2800: not the XPS pack's 6.0.5824 */
        if (probeIe6 != NULL && MeasureProbe(probeIe6, &probeIe6Report))
            CheckSameAsNative("probeie6", &probeIe6Report, &native);
    }

    if (probe14 != NULL) {
        CheckDllMainSaw("probe14", probe14, &kWindowsXpSp3);
        if (MeasureProbe(probe14, &probe14Report)) CheckGivenAnswers("probe14", &probe14Report, &native, &kWindowsXpSp3);
    }

    /* The XPS Essentials Pack's product, named by its build (6.0.5824) */
    if (probeXps != NULL) {
        CheckDllMainSaw("probexps", probeXps, &kWindowsXpSp3);
        if (MeasureProbe(probeXps, &probeXpsReport))
            CheckGivenAnswers("probexps", &probeXpsReport, &native, &kWindowsXpSp3);
    }

    /* The Direct3D runtime: in a program given another version, the running
       system's own version with Windows XP's rules; otherwise this program's
       answers, which are the system's own */
    if (probeD3 != NULL) {
        CheckDirect3DProbeName(probeD3);
        if (given) {
            if (systemRead) {
                CheckDllMainSaw("probed3", probeD3, &runningSystem);
                if (MeasureProbe(probeD3, &probeD3Report))
                    CheckGivenAnswers("probed3", &probeD3Report, &native, &runningSystem);
            }
        } else {
            GIVEN_VERSION programVersion;
            ProgramVersionOf(&native, &programVersion);
            CheckDllMainSaw("probed3", probeD3, &programVersion);
            if (MeasureProbe(probeD3, &probeD3Report)) CheckSameAsNative("probed3", &probeD3Report, &native);
        }
    }

    /* Windows' own modules: a module in the system directory, and shlwapi */
    CheckWindowsComponentProbe(given, systemRead, &runningSystem, &native);
    CheckShellAnswers(systemRead, &runningSystem);
    CheckPackageProperties(&native);

    if (!given && office14Folder != NULL) CheckOffice(office14Folder);

    Emit("VERSION: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed);
    EndLine();
    ExitProcess((UINT)g_failed);
}
