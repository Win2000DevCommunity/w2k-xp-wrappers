/*===========================================================================
  faultreptest.c -- on-target test of what Windows XP's error reporting
                    (faultrep.dll) needs on Windows 2000 + ExWrapper.

  Office 2010's ink analysis (Common Files\Microsoft Shared\OFFICE14\
  IACOM2.DLL) imports faultrep.dll!ReportFault, so that DLL cannot load on a
  Windows 2000 without faultrep.dll. The installer puts Windows XP SP3's own
  faultrep.dll, dwwin.exe and dumprep.exe into system32 (its xpsys\ payload,
  taken from the user's XP media), registers the event sources Windows XP
  registers for faultrep.dll, and the augmented ntdll.dll forwards the three
  ntdll functions faultrep.dll imports and Windows 2000 lacks to ExNtdll.

  This program checks, on the installed system (and gives the same verdicts
  on Windows XP, where everything is native):
    * ntdll-exports: ntdll.dll exports LdrLockLoaderLock, LdrUnlockLoaderLock
      and _vsnwprintf by name, as a program's imports need them; the line
      names the module that implements each (ExNtdll on Windows 2000, ntdll
      on Windows XP);
    * loader-lock: XP's contract of the two loader-lock functions, run through
      ntdll (test/loaderlock_checks.h, shared with comptest check 100);
    * vsnwprintf: known answers of ntdll's _vsnwprintf, the C runtime's
      contract, through ntdll -- a faultrep.dll format, an exact fill (no
      terminator, the length returned), a truncation (-1), a NULL buffer that
      measures, a 64-bit integer, U+FFFF (the wide end-of-file value, which
      ends the output with -1);
    * faultrep-loads: faultrep.dll loads from the system folder and exports
      ReportFault; dwwin.exe and dumprep.exe are beside it;
    * event-sources: "Application Error" and "Application Hang" (Application
      log) and "System Error" (System log) exist, each naming faultrep.dll as
      its message file and supporting error, warning and information events.

  Every path comes from the running system (GetSystemDirectory), so every
  language edition of Windows 2000 is covered.

  Results go to the console and to COM1, one "FAULTREP: PASS|FAIL <check>"
  line each, then "FAULTREP: RESULT pass=<n> fail=<m>". The exit code is the
  number of failures.
===========================================================================*/
#include "excore.h"

typedef HANDLE HKEY;                     /* a registry key handle (winreg.h) */

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID, MEMORY_BASIC_INFORMATION *, SIZE_T);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
typedef DWORD (WINAPI *PFN_THREAD_START)(LPVOID);
__declspec(dllimport) HANDLE  WINAPI CreateThread(LPVOID, SIZE_T, PFN_THREAD_START, LPVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY, LPCWSTR, DWORD, DWORD, HKEY *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY);

#include "loaderlock_checks.h"

#define GENERIC_WRITE                  0x40000000UL
#define OPEN_EXISTING                  3UL
#define INVALID_FILE_ATTRIBUTES        0xFFFFFFFFUL
#define HKEY_LOCAL_MACHINE_ROOT        ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_READ_ACCESS                0x00020019UL
#define REG_EXPAND_SZ_TYPE             2UL
#define REG_DWORD_TYPE                 4UL
#define EVENT_TYPES_ERROR_WARNING_INFO 7UL
#define WIDE_END_OF_FILE               0xFFFF
#define SENTINEL_UNIT                  0xEEEE

typedef int (__cdecl *PFN__vsnwprintf)(WCHAR *buffer, SIZE_T count, const WCHAR *format, char *arguments);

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

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int position;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (position = 9; position >= 2; position--) { text[position] = digits[value & 0xF]; value >>= 4; }
    Emit(text);
}

/* "FAULTREP: PASS|FAIL <check>[ <detail>]" */
static void Report(BOOL passed, const char *check, const char *detail)
{
    Emit(passed ? "FAULTREP: PASS " : "FAULTREP: FAIL ");
    Emit(check);
    if (detail && detail[0]) { Emit(" "); Emit(detail); }
    Emit("\r\n");
    if (passed) g_passed++; else g_failed++;
}

/*---------------------------------------------------------------------------
  Small wide-string helpers (letter case folded for A-Z only: file and
  registry names compared here are ASCII).
---------------------------------------------------------------------------*/
static DWORD WideLength(const WCHAR *text)
{
    DWORD length = 0;
    while (text[length]) length++;
    return length;
}

static WCHAR FoldAscii(WCHAR character)
{
    return (character >= 'A' && character <= 'Z') ? (WCHAR)(character + ('a' - 'A')) : character;
}

/* TRUE when needle occurs in haystack, letter case aside. */
static BOOL ContainsWideNoCase(const WCHAR *haystack, const WCHAR *needle)
{
    DWORD haystackLength = WideLength(haystack), needleLength = WideLength(needle), start, i;
    for (start = 0; start + needleLength <= haystackLength; start++) {
        for (i = 0; i < needleLength; i++)
            if (FoldAscii(haystack[start + i]) != FoldAscii(needle[i])) break;
        if (i == needleLength) return TRUE;
    }
    return FALSE;
}

/* TRUE when path starts with folder followed by a backslash, letter case aside. */
static BOOL PathIsInFolder(const WCHAR *path, const WCHAR *folder)
{
    DWORD i, length = WideLength(folder);
    for (i = 0; i < length; i++)
        if (FoldAscii(path[i]) != FoldAscii(folder[i])) return FALSE;
    return path[length] == '\\';
}

static void JoinPath(WCHAR *target, const WCHAR *folder, const WCHAR *name)
{
    DWORD position = 0, i;
    while (folder[position]) { target[position] = folder[position]; position++; }
    if (position && target[position - 1] != '\\') target[position++] = '\\';
    for (i = 0; name[i]; i++) target[position++] = name[i];
    target[position] = 0;
}

/*---------------------------------------------------------------------------
  ntdll-exports
---------------------------------------------------------------------------*/
static PFN_LdrLockLoaderLock   g_lockLoaderLock;
static PFN_LdrUnlockLoaderLock g_unlockLoaderLock;
static PFN__vsnwprintf         g_vsnwprintf;

/* The module whose image holds address ("ExNtdll", "ntdll" or "other"). */
static const char *ImplementingModule(FARPROC address)
{
    static const WCHAR exNtdllName[] = { 'E','x','N','t','d','l','l','.','d','l','l', 0 };
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    MEMORY_BASIC_INFORMATION region;
    if (!VirtualQuery((LPCVOID)address, &region, sizeof(region))) return "unknown";
    if (region.AllocationBase == (PVOID)GetModuleHandleW(exNtdllName)) return "ExNtdll";
    if (region.AllocationBase == (PVOID)GetModuleHandleW(ntdllName)) return "ntdll";
    return "other";
}

static void CheckNtdllExports(void)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    static const char *const names[3] = { "LdrLockLoaderLock", "LdrUnlockLoaderLock", "_vsnwprintf" };
    static char detail[160];
    HMODULE ntdll = GetModuleHandleW(ntdllName);
    FARPROC found[3];
    DWORD position = 0;
    int i;
    BOOL all = TRUE;
    for (i = 0; i < 3; i++) {
        const char *text;
        found[i] = ntdll ? GetProcAddress(ntdll, names[i]) : NULL;
        if (!found[i]) all = FALSE;
        for (text = names[i]; *text; text++) detail[position++] = *text;
        detail[position++] = '=';
        for (text = found[i] ? ImplementingModule(found[i]) : "missing"; *text; text++) detail[position++] = *text;
        detail[position++] = ' ';
    }
    detail[position ? position - 1 : 0] = 0;
    g_lockLoaderLock = (PFN_LdrLockLoaderLock)found[0];
    g_unlockLoaderLock = (PFN_LdrUnlockLoaderLock)found[1];
    g_vsnwprintf = (PFN__vsnwprintf)found[2];
    Report(all, "ntdll-exports", detail);
}

/*---------------------------------------------------------------------------
  loader-lock
---------------------------------------------------------------------------*/
static void CheckLoaderLock(void)
{
    LOADERLOCK_DETAILS seen;
    unsigned failures;
    if (!g_lockLoaderLock || !g_unlockLoaderLock) { Report(FALSE, "loader-lock", "unresolved"); return; }
    failures = RunLoaderLockChecks(g_lockLoaderLock, g_unlockLoaderLock, &seen);
    if (failures == 0) {
        Report(TRUE, "loader-lock", "acquire/recursive/foreign-cookie/argument-order/try-only/held-elsewhere");
        return;
    }
    Emit("FAULTREP: FAIL loader-lock mask=");
    EmitHex(failures);
    Emit("\r\n");
    /* what the "another thread holds the lock" part saw */
    Emit("FAULTREP:   holder lock="); EmitHex((DWORD)seen.holderLockStatus);
    Emit(" disposition="); EmitHex(seen.holderDisposition);
    Emit(" cookie="); EmitHex(seen.holderCookie);
    Emit(" unlock="); EmitHex((DWORD)seen.holderUnlockStatus);
    Emit("\r\n");
    Emit("FAULTREP:   try-only status="); EmitHex((DWORD)seen.tryStatus);
    Emit(" disposition="); EmitHex(seen.tryDisposition);
    Emit(" cookie="); EmitHex(seen.tryCookie);
    Emit(" entered-while-held="); EmitDecimal((DWORD)seen.enteredWhileHeld);
    Emit(" entered-after="); EmitDecimal((DWORD)seen.enteredAfter);
    Emit("\r\n");
    Emit("FAULTREP:   waits held="); EmitHex(seen.heldWait);
    Emit(" release="); EmitHex(seen.releaseWait);
    Emit(" exit="); EmitHex(seen.exitWait);
    Emit("\r\n");
    g_failed++;
}

/*---------------------------------------------------------------------------
  vsnwprintf: each case formats into a buffer of sentinels and compares the
  result and every unit of the buffer with what XP's ntdll gives.
---------------------------------------------------------------------------*/
static int Format(WCHAR *buffer, SIZE_T count, const WCHAR *format, ...)
{
    __builtin_va_list arguments;
    int result;
    __builtin_va_start(arguments, format);
    result = g_vsnwprintf(buffer, count, format, (char *)arguments);
    __builtin_va_end(arguments);
    return result;
}

static void FillSentinels(WCHAR *buffer, DWORD units)
{
    DWORD i;
    for (i = 0; i < units; i++) buffer[i] = SENTINEL_UNIT;
}

/* The buffer holds expected[0..expectedUnits-1], then sentinels to units. */
static BOOL BufferIs(const WCHAR *buffer, DWORD units, const WCHAR *expected, DWORD expectedUnits)
{
    DWORD i;
    for (i = 0; i < units; i++)
        if (buffer[i] != (i < expectedUnits ? expected[i] : SENTINEL_UNIT)) return FALSE;
    return TRUE;
}

static void CheckVsnwprintf(void)
{
    static const WCHAR faultrepFormat[] = { '%','l','s','\\','d','w','w','i','n','.','e','x','e',' ',
                                            '-','x',' ','-','s',' ','%','l','u', 0 };
    static const WCHAR folder[] = { 'X',':','\\','S','y','s', 0 };
    static const WCHAR faultrepResult[] = { 'X',':','\\','S','y','s','\\','d','w','w','i','n','.','e','x','e',' ',
                                            '-','x',' ','-','s',' ','1','2','3','4', 0 };
    static const WCHAR decimalFormat[] = { '%','d', 0 };
    static const WCHAR digits[] = { '1','2','3','4','5' };
    static const WCHAR int64Format[] = { '%','I','6','4','d', 0 };
    static const WCHAR int64Result[] = { '4','8','8','6','7','1','8','3','4','5', 0 };
    static const WCHAR endOfFileFormat[] = { 'a','%','c','b', 0 };
    static const WCHAR endOfFileResult[] = { 'a', WIDE_END_OF_FILE, 0 };
    WCHAR buffer[48];
    unsigned failures = 0;
    int result;

    if (!g_vsnwprintf) { Report(FALSE, "vsnwprintf", "unresolved"); return; }

    /* a format faultrep.dll uses: the whole result, terminated */
    FillSentinels(buffer, 48);
    result = Format(buffer, 40, faultrepFormat, folder, 1234UL);
    if (result != 27 || !BufferIs(buffer, 48, faultrepResult, 28)) failures |= 1u << 0;
    /* exactly filled: every character, no terminator, the length */
    FillSentinels(buffer, 48);
    result = Format(buffer, 5, decimalFormat, 12345);
    if (result != 5 || !BufferIs(buffer, 48, digits, 5)) failures |= 1u << 1;
    /* one short: the room filled, no terminator, -1 */
    FillSentinels(buffer, 48);
    result = Format(buffer, 4, decimalFormat, 12345);
    if (result != -1 || !BufferIs(buffer, 48, digits, 4)) failures |= 1u << 2;
    /* a NULL buffer without room measures */
    if (Format(NULL, 0, decimalFormat, 12345) != 5) failures |= 1u << 3;
    /* a 64-bit integer */
    FillSentinels(buffer, 48);
    result = Format(buffer, 40, int64Format, (LONGLONG)0x123456789LL);
    if (result != 10 || !BufferIs(buffer, 48, int64Result, 11)) failures |= 1u << 4;
    /* U+FFFF ends the output: stored, terminated after, -1 */
    FillSentinels(buffer, 48);
    result = Format(buffer, 40, endOfFileFormat, (int)WIDE_END_OF_FILE);
    if (result != -1 || buffer[0] != endOfFileResult[0] || buffer[1] != endOfFileResult[1] || buffer[2] != 0)
        failures |= 1u << 5;

    if (failures == 0) {
        Report(TRUE, "vsnwprintf", "faultrep-format/exact-fill/truncation/measure/int64/weof");
    } else {
        Emit("FAULTREP: FAIL vsnwprintf mask=");
        EmitHex(failures);
        Emit("\r\n");
        g_failed++;
    }
}

/*---------------------------------------------------------------------------
  faultrep-loads
---------------------------------------------------------------------------*/
static WCHAR g_systemFolder[MAX_PATH + 1];

static void CheckFaultrepLoads(void)
{
    static const WCHAR faultrepName[] = { 'f','a','u','l','t','r','e','p','.','d','l','l', 0 };
    static const WCHAR dwwinName[] = { 'd','w','w','i','n','.','e','x','e', 0 };
    static const WCHAR dumprepName[] = { 'd','u','m','p','r','e','p','.','e','x','e', 0 };
    WCHAR path[MAX_PATH + 32], loadedFrom[MAX_PATH + 1];
    HMODULE faultrep;
    BOOL fromSystemFolder = FALSE, exportsReportFault = FALSE, helpersThere;

    faultrep = LoadLibraryW(faultrepName);
    if (faultrep) {
        DWORD length = GetModuleFileNameW(faultrep, loadedFrom, MAX_PATH);
        loadedFrom[length < MAX_PATH ? length : MAX_PATH] = 0;
        fromSystemFolder = length > 0 && PathIsInFolder(loadedFrom, g_systemFolder);
        exportsReportFault = GetProcAddress(faultrep, "ReportFault") != NULL;
        FreeLibrary(faultrep);
    }
    JoinPath(path, g_systemFolder, dwwinName);
    helpersThere = GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
    JoinPath(path, g_systemFolder, dumprepName);
    helpersThere = helpersThere && GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;

    Report(faultrep && fromSystemFolder && exportsReportFault, "faultrep-loads",
           !faultrep ? "LoadLibrary failed" : !fromSystemFolder ? "not from the system folder" :
           !exportsReportFault ? "no ReportFault" : "system folder, ReportFault");
    Report(helpersThere, "faultrep-helpers", helpersThere ? "dwwin.exe, dumprep.exe" : "missing");
}

/*---------------------------------------------------------------------------
  event-sources
---------------------------------------------------------------------------*/
static void CheckEventSource(const char *checkName, const WCHAR *keyPath)
{
    static const WCHAR messageFileValue[] = { 'E','v','e','n','t','M','e','s','s','a','g','e','F','i','l','e', 0 };
    static const WCHAR typesValue[] = { 'T','y','p','e','s','S','u','p','p','o','r','t','e','d', 0 };
    static const WCHAR faultrepName[] = { 'f','a','u','l','t','r','e','p','.','d','l','l', 0 };
    WCHAR messageFile[MAX_PATH * 2 + 1];
    DWORD type = 0, size = sizeof(messageFile) - sizeof(WCHAR), types = 0, typesSize = sizeof(types);
    HKEY key;
    BOOL namesFaultrep = FALSE, typesRight = FALSE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_ROOT, keyPath, 0, KEY_READ_ACCESS, &key) != 0) {
        Report(FALSE, checkName, "no such event source");
        return;
    }
    if (RegQueryValueExW(key, messageFileValue, NULL, &type, (BYTE *)messageFile, &size) == 0 &&
        type == REG_EXPAND_SZ_TYPE) {
        messageFile[size / sizeof(WCHAR)] = 0;
        namesFaultrep = ContainsWideNoCase(messageFile, faultrepName);
    }
    typesRight = RegQueryValueExW(key, typesValue, NULL, &type, (BYTE *)&types, &typesSize) == 0 &&
                 type == REG_DWORD_TYPE && types == EVENT_TYPES_ERROR_WARNING_INFO;
    RegCloseKey(key);
    Report(namesFaultrep && typesRight, checkName,
           !namesFaultrep ? "message file is not faultrep.dll" : !typesRight ? "TypesSupported is not 7" :
           "faultrep.dll, types 7");
}

static void CheckEventSources(void)
{
    static const WCHAR applicationError[] = { 'S','Y','S','T','E','M','\\','C','u','r','r','e','n','t',
        'C','o','n','t','r','o','l','S','e','t','\\','S','e','r','v','i','c','e','s','\\','E','v','e','n','t',
        'L','o','g','\\','A','p','p','l','i','c','a','t','i','o','n','\\','A','p','p','l','i','c','a','t','i',
        'o','n',' ','E','r','r','o','r', 0 };
    static const WCHAR applicationHang[] = { 'S','Y','S','T','E','M','\\','C','u','r','r','e','n','t',
        'C','o','n','t','r','o','l','S','e','t','\\','S','e','r','v','i','c','e','s','\\','E','v','e','n','t',
        'L','o','g','\\','A','p','p','l','i','c','a','t','i','o','n','\\','A','p','p','l','i','c','a','t','i',
        'o','n',' ','H','a','n','g', 0 };
    static const WCHAR systemError[] = { 'S','Y','S','T','E','M','\\','C','u','r','r','e','n','t',
        'C','o','n','t','r','o','l','S','e','t','\\','S','e','r','v','i','c','e','s','\\','E','v','e','n','t',
        'L','o','g','\\','S','y','s','t','e','m','\\','S','y','s','t','e','m',' ','E','r','r','o','r', 0 };
    CheckEventSource("event-source-application-error", applicationError);
    CheckEventSource("event-source-application-hang", applicationHang);
    CheckEventSource("event-source-system-error", systemError);
}

int main(void)
{
    UINT length = GetSystemDirectoryW(g_systemFolder, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) g_systemFolder[0] = 0;
    Emit("FAULTREP: START\r\n");
    CheckNtdllExports();
    CheckLoaderLock();
    CheckVsnwprintf();
    CheckFaultrepLoads();
    CheckEventSources();
    Emit("FAULTREP: RESULT pass=");
    EmitDecimal((DWORD)g_passed);
    Emit(" fail=");
    EmitDecimal((DWORD)g_failed);
    Emit("\r\n");
    return g_failed;
}

/* Freestanding entry point: no CRT, so call main and exit with its result. */
void __stdcall start(void) { ExitProcess((UINT)main()); }
