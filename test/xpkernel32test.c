/*===========================================================================
  xpkernel32test.c -- XPK32T.EXE: on-target test of the Windows XP kernel32
                      functions ExWrapper's augmented kernel32 publishes from
                      ExKernel, ntdll and lz32 (tools/augment_sysrepl_office.py:
                      XP_KERNEL32_EXKERNEL, XP_KERNEL32_TO_NTDLL,
                      XP_KERNEL32_LZ), and the ntdll functions behind them.

  The program IMPORTS every one of them by name, as a program written for
  Windows XP does: on a Windows 2000 without them it does not start. Each
  check gives Windows XP's own answer, so the same verdicts print on Windows
  XP SP3 (the functions are its own) and on Windows 2000 + ExWrapper:

    name-*      CheckNameLegalDOS8Dot3W / A: legal and illegal 8.3 names (the
                file systems' rule, ntdll's RtlIsNameLegalDOS8Dot3), the OEM
                form, the spaces flag left alone for an illegal name, every
                argument error, a buffer one byte short, a name too long for
                the thread's static string (the A form);
    break-*     DebugBreakProcess: a process no debugger watches keeps running
                (the break-in thread only breaks in when a debugger will see
                it); a debugged child: the break-in thread's creation, its
                breakpoint at ntdll!DbgBreakPoint, its end with exit code 0 --
                once with the breakpoint taken by the debugger, once with it
                handed back (the thread's own exception handler swallows it,
                the child keeps running); a handle without the rights, a NULL
                handle; ntdll's DbgUiIssueRemoteBreakin the same way;
    pointer-*   EncodeSystemPointer / DecodeSystemPointer round trips, the
                same through ntdll's RtlEncodeSystemPointer names, and the same
                encoding in another process (the machine's cookie);
                EncodePointer / DecodePointer and ntdll's RtlEncodePointer /
                RtlDecodePointer decoding each other's pointers;
    lasterror-* RestoreLastError and ntdll's RtlRestoreLastWin32Error /
                RtlSetLastWin32Error / RtlGetLastWin32Error;
    cpfile-*    GetCPFileNameFromRegistry: code pages 1252 and 437, an unknown
                one, a NULL buffer, a size of 0;
    quota       GetSystemRegistryQuota: TRUE, the quota above its use, NULL
                outputs;
    firmware-*  Get/SetFirmwareEnvironmentVariableW / A: every x86 machine's
                ERROR_INVALID_FUNCTION once the arguments pass, a NULL name, a
                malformed or NULL GUID; ntdll's two services;
    numa-*      the NUMA functions over SystemNumaProcessorMap (55) and
                SystemNumaAvailableMemory (60): one node holding every
                processor of the machine and its free memory, every argument
                error, the answer's size for every buffer length, the classes
                queried through ntdll directly (alignment, ReturnLength);
                NumaVirtualQueryNode over pages this test touched;
    geo-*       GetGeoInfoW / A (Windows XP's table: ISO codes, the nation, the
                latitude, RFC 1766 and LCID answers, the errors and the types
                XP answers with nothing), GetUserGeoID / SetUserGeoID (Nation,
                Region, refused GEOIDs; the user's setting put back after),
                EnumSystemGeoID (Windows XP's 260 nations, an early stop,
                the class and procedure errors);
    lz-*        the LZ functions over a compressed (COMPRESS.EXE "SZDD") file
                in %TEMP%: the expanded name, opening, reading, seeking,
                copying to an expanded file (LZCopy, CopyLZFile), LZInit over
                an OpenFile handle, LZCreateFileW / LZCloseFile, a plain file
                read as it is, LZStart / LZDone, a handle that is not one.

  Run with "child-sleep" or "child-cookie" it is a child of its own checks.

  Results go to the console and to COM1, one "XPK32: PASS|FAIL <check>" line
  each, "XPK32: INFO" lines with values that may differ between machines,
  then "XPK32: RESULT pass=<n> fail=<m>"; the exit code is the number of
  failures. Everything is language-neutral (numbers, ASCII names).
===========================================================================*/
#include "excore.h"
#include "lz_cases.h"

/*---------------------------------------------------------------------------
  kernel32: the harness's own needs.
---------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD, BOOL, DWORD);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetProcessAffinityMask(HANDLE, PDWORD, PDWORD);
__declspec(dllimport) VOID    WINAPI GlobalMemoryStatus(PVOID);
__declspec(dllimport) PVOID   WINAPI VirtualAlloc(PVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI VirtualFree(PVOID, SIZE_T, DWORD);
__declspec(dllimport) VOID    WINAPI OutputDebugStringA(LPCSTR);
__declspec(dllimport) BOOL    WINAPI WaitForDebugEvent(PVOID, DWORD);
__declspec(dllimport) BOOL    WINAPI ContinueDebugEvent(DWORD, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR,
                                                    PVOID, PVOID);
__declspec(dllimport) INT     WINAPI OpenFile(LPCSTR, PVOID, UINT);
__declspec(dllimport) INT     WINAPI _lclose(INT);
__declspec(dllimport) VOID    WINAPI SetFileApisToOEM(void);
__declspec(dllimport) VOID    WINAPI SetFileApisToANSI(void);
__declspec(dllimport) INT     WINAPI lstrcmpA(LPCSTR, LPCSTR);

/*---------------------------------------------------------------------------
  kernel32: the functions under test.
---------------------------------------------------------------------------*/
__declspec(dllimport) BOOL    WINAPI CheckNameLegalDOS8Dot3W(LPCWSTR, LPSTR, DWORD, PBOOL, PBOOL);
__declspec(dllimport) BOOL    WINAPI CheckNameLegalDOS8Dot3A(LPCSTR, LPSTR, DWORD, PBOOL, PBOOL);
__declspec(dllimport) BOOL    WINAPI DebugBreakProcess(HANDLE);
__declspec(dllimport) BOOL    WINAPI GetCPFileNameFromRegistry(UINT, LPWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI GetSystemRegistryQuota(PDWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI GetFirmwareEnvironmentVariableW(LPCWSTR, LPCWSTR, PVOID, DWORD);
__declspec(dllimport) DWORD   WINAPI GetFirmwareEnvironmentVariableA(LPCSTR, LPCSTR, PVOID, DWORD);
__declspec(dllimport) BOOL    WINAPI SetFirmwareEnvironmentVariableW(LPCWSTR, LPCWSTR, PVOID, DWORD);
__declspec(dllimport) BOOL    WINAPI SetFirmwareEnvironmentVariableA(LPCSTR, LPCSTR, PVOID, DWORD);
__declspec(dllimport) BOOL    WINAPI GetNumaHighestNodeNumber(PULONG);
__declspec(dllimport) BOOL    WINAPI GetNumaProcessorNode(UCHAR, UCHAR *);
__declspec(dllimport) BOOL    WINAPI GetNumaNodeProcessorMask(UCHAR, ULONGLONG *);
__declspec(dllimport) BOOL    WINAPI GetNumaAvailableMemoryNode(UCHAR, ULONGLONG *);
__declspec(dllimport) BOOL    WINAPI GetNumaProcessorMap(PVOID, ULONG, PULONG);
__declspec(dllimport) BOOL    WINAPI GetNumaAvailableMemory(PVOID, ULONG, PULONG);
__declspec(dllimport) ULONGLONG WINAPI NumaVirtualQueryNode(ULONG, ULONG_PTR *, ULONG_PTR *, SIZE_T);
__declspec(dllimport) INT     WINAPI GetUserGeoID(DWORD);
__declspec(dllimport) BOOL    WINAPI SetUserGeoID(INT);
__declspec(dllimport) BOOL    WINAPI EnumSystemGeoID(DWORD, LONG, BOOL (CALLBACK *)(LONG));
__declspec(dllimport) INT     WINAPI GetGeoInfoW(INT, DWORD, LPWSTR, INT, USHORT);
__declspec(dllimport) INT     WINAPI GetGeoInfoA(INT, DWORD, LPSTR, INT, USHORT);
__declspec(dllimport) PVOID   WINAPI EncodePointer(PVOID);
__declspec(dllimport) PVOID   WINAPI DecodePointer(PVOID);
__declspec(dllimport) PVOID   WINAPI EncodeSystemPointer(PVOID);
__declspec(dllimport) PVOID   WINAPI DecodeSystemPointer(PVOID);
__declspec(dllimport) VOID    WINAPI RestoreLastError(DWORD);
__declspec(dllimport) LONG    WINAPI CopyLZFile(INT, INT);
__declspec(dllimport) INT     WINAPI GetExpandedNameA(LPSTR, LPSTR);
__declspec(dllimport) INT     WINAPI GetExpandedNameW(LPWSTR, LPWSTR);
__declspec(dllimport) VOID    WINAPI LZClose(INT);
__declspec(dllimport) VOID    WINAPI LZCloseFile(INT);
__declspec(dllimport) LONG    WINAPI LZCopy(INT, INT);
__declspec(dllimport) INT     WINAPI LZCreateFileW(LPWSTR, DWORD, DWORD, DWORD, LPWSTR);
__declspec(dllimport) VOID    WINAPI LZDone(void);
__declspec(dllimport) INT     WINAPI LZInit(INT);
__declspec(dllimport) INT     WINAPI LZOpenFileA(LPSTR, PVOID, WORD);
__declspec(dllimport) INT     WINAPI LZOpenFileW(LPWSTR, PVOID, WORD);
__declspec(dllimport) INT     WINAPI LZRead(INT, LPSTR, INT);
__declspec(dllimport) LONG    WINAPI LZSeek(INT, LONG, INT);
__declspec(dllimport) INT     WINAPI LZStart(void);

/*---------------------------------------------------------------------------
  ntdll: the functions behind them.
---------------------------------------------------------------------------*/
__declspec(dllimport) ULONG    WINAPI RtlGetLastWin32Error(void);
__declspec(dllimport) VOID     WINAPI RtlSetLastWin32Error(ULONG);
__declspec(dllimport) VOID     WINAPI RtlRestoreLastWin32Error(ULONG);
__declspec(dllimport) NTSTATUS WINAPI DbgUiIssueRemoteBreakin(HANDLE);
__declspec(dllimport) VOID     WINAPI DbgUiRemoteBreakin(PVOID);
__declspec(dllimport) NTSTATUS WINAPI NtQuerySystemEnvironmentValueEx(PVOID, PVOID, PVOID, PULONG, PULONG);
__declspec(dllimport) NTSTATUS WINAPI NtSetSystemEnvironmentValueEx(PVOID, PVOID, PVOID, ULONG, ULONG);
__declspec(dllimport) NTSTATUS WINAPI NtQuerySystemInformation(ULONG, PVOID, ULONG, PULONG);
__declspec(dllimport) PVOID    WINAPI RtlEncodePointer(PVOID);
__declspec(dllimport) PVOID    WINAPI RtlDecodePointer(PVOID);
__declspec(dllimport) PVOID    WINAPI RtlEncodeSystemPointer(PVOID);
__declspec(dllimport) PVOID    WINAPI RtlDecodeSystemPointer(PVOID);
__declspec(dllimport) VOID     WINAPI DbgBreakPoint(void);

/*---------------------------------------------------------------------------
  advapi32: the user's geographical setting, put back after the test.
---------------------------------------------------------------------------*/
__declspec(dllimport) LONG WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG WINAPI RegQueryValueExW(HANDLE, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG WINAPI RegDeleteValueW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG WINAPI RegCloseKey(HANDLE);

#define GENERIC_READ_               0x80000000UL
#define GENERIC_WRITE_              0x40000000UL
#define CREATE_ALWAYS_              2UL
#define OPEN_EXISTING_              3UL
#define FILE_ATTRIBUTE_NORMAL_      0x80UL
#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define ERROR_INVALID_FUNCTION_     1UL
#define ERROR_ACCESS_DENIED_        5UL
#define ERROR_INVALID_HANDLE_       6UL
#define ERROR_BAD_LENGTH_           24UL
#define ERROR_INSUFFICIENT_BUFFER_  122UL
#define ERROR_FILENAME_EXCED_RANGE_ 206UL
#define ERROR_INVALID_FLAGS_        1004UL
#define ERROR_NOACCESS_             998UL
#define STATUS_NOT_IMPLEMENTED_     ((NTSTATUS)0xC0000002L)
#define STATUS_INFO_LENGTH_MISMATCH_ ((NTSTATUS)0xC0000004L)
#define STATUS_DATATYPE_MISALIGNMENT_ ((NTSTATUS)0x80000002L)
#define STILL_ACTIVE_               259UL
#define PROCESS_QUERY_INFORMATION_  0x0400UL
#define DEBUG_ONLY_THIS_PROCESS_    0x00000002UL
#define DBG_CONTINUE_               0x00010002UL
#define DBG_EXCEPTION_NOT_HANDLED_  0x80010001UL
#define EXCEPTION_BREAKPOINT_       0x80000003UL
#define MEM_COMMIT_RESERVE_         0x3000UL
#define MEM_RELEASE_                0x8000UL
#define PAGE_READWRITE_             0x04UL
#define LASTERROR_MARKER            0x1357UL
#define HKEY_CURRENT_USER_          ((HANDLE)(ULONG_PTR)0x80000001UL)
#define KEY_ALL_ACCESS_             0xF003FUL
#define REG_SZ_                     1UL

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted. The serial port is opened per line
  and closed again, never held (see aesprovtest.c).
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
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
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

static void EmitSigned(LONG value)
{
    if (value < 0) { Emit("-"); EmitUnsigned((DWORD)(-value)); }
    else EmitUnsigned((DWORD)value);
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

/* A wide string of ASCII characters, as ASCII (others as '?'). */
static void EmitWide(LPCWSTR text)
{
    char narrow[2];
    narrow[1] = 0;
    for (; *text != 0; text++) {
        narrow[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(narrow);
    }
}

static void Verdict(BOOL passed, const char *check)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "XPK32: PASS " : "XPK32: FAIL ");
    Emit(check);
}

/* The common shapes: a verdict with the observed value(s), ended. */
static void VerdictValue(BOOL passed, const char *check, const char *name, DWORD value)
{
    Verdict(passed, check);
    Emit(" "); Emit(name); Emit("="); EmitHex(value); Emit("\n");
}

static void VerdictResult(BOOL passed, const char *check, DWORD result, DWORD error)
{
    Verdict(passed, check);
    Emit(" result="); EmitHex(result); Emit(" error="); EmitUnsigned(error); Emit("\n");
}

static void Info(const char *what, DWORD value)
{
    Emit("XPK32: INFO "); Emit(what); Emit("="); EmitHex(value); Emit("\n");
}

/*---------------------------------------------------------------------------
  Small string helpers (no C runtime).
---------------------------------------------------------------------------*/
static DWORD NarrowLength(const char *text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}

static BOOL SameNarrow(const char *a, const char *b)
{
    while (*a != 0 && *a == *b) { a++; b++; }
    return *a == *b;
}

static BOOL SameWide(LPCWSTR a, LPCWSTR b)
{
    while (*a != 0 && *a == *b) { a++; b++; }
    return *a == *b;
}

static void CopyWide(LPWSTR destination, LPCWSTR source)
{
    while ((*destination++ = *source++) != 0) {}
}

static void AppendWide(LPWSTR destination, LPCWSTR source)
{
    while (*destination != 0) destination++;
    CopyWide(destination, source);
}

static void WideToNarrow(LPCWSTR source, char *destination)
{
    while ((*destination++ = (char)*source++) != 0) {}
}

static BOOL SameBytes(const void *a, const void *b, DWORD length)
{
    const unsigned char *x = (const unsigned char *)a, *y = (const unsigned char *)b;
    DWORD i;
    for (i = 0; i < length; i++) if (x[i] != y[i]) return FALSE;
    return TRUE;
}

static void Fill(void *buffer, unsigned char value, DWORD length)
{
    unsigned char *bytes = (unsigned char *)buffer;
    DWORD i;
    for (i = 0; i < length; i++) bytes[i] = value;
}

/*===========================================================================
  name-*: CheckNameLegalDOS8Dot3W / A
===========================================================================*/
typedef struct _NAME_CASE {
    const char *label;
    LPCWSTR     name;
    BOOL        legal;
    BOOL        spaces;          /* when legal */
    const char *oem;             /* when legal */
} NAME_CASE;

static const WCHAR g_nameFile[]     = { 'F','I','L','E','.','T','X','T', 0 };
static const WCHAR g_nameLower[]    = { 'f','i','l','e','.','t','x','t', 0 };
static const WCHAR g_nameSpace[]    = { 'A',' ','B','.','T','X','T', 0 };
static const WCHAR g_nameLong[]     = { 'L','O','N','G','F','I','L','E','N','A','M','E','.','T','X','T', 0 };
static const WCHAR g_nameLongExt[]  = { 'F','I','L','E','.','T','E','X','T', 0 };
static const WCHAR g_nameTwoDots[]  = { 'A','.','B','.','C', 0 };
static const WCHAR g_nameDot[]      = { '.', 0 };
static const WCHAR g_nameDotDot[]   = { '.','.', 0 };
static const WCHAR g_nameEmpty[]    = { 0 };
static const WCHAR g_nameStar[]     = { 'A','*','B', 0 };
static const WCHAR g_nameQuestion[] = { 'A','?','.','T','X','T', 0 };
static const WCHAR g_nameCon[]      = { 'C','O','N', 0 };
static const WCHAR g_nameFull[]     = { '1','2','3','4','5','6','7','8','.','1','2','3', 0 };
static const WCHAR g_nameNine[]     = { '1','2','3','4','5','6','7','8','9', 0 };
static const WCHAR g_nameTrailDot[] = { 'A','B','C','.', 0 };
static const WCHAR g_nameLeadSpace[] = { ' ','A','B','C', 0 };
static const WCHAR g_namePlus[]     = { 'A','+','B','.','T','X','T', 0 };
static const WCHAR g_nameAccent[]   = { 0x00E9, 'T', 0x00C9, '.', 'T','X','T', 0 };   /* "eTE.TXT", accented */

static const NAME_CASE g_nameCases[] = {
    { "upper",       g_nameFile,      TRUE,  FALSE, "FILE.TXT" },
    { "lower",       g_nameLower,     TRUE,  FALSE, "FILE.TXT" },
    { "space",       g_nameSpace,     TRUE,  TRUE,  "A B.TXT" },
    { "long-base",   g_nameLong,      FALSE, FALSE, NULL },
    { "long-ext",    g_nameLongExt,   FALSE, FALSE, NULL },
    { "two-dots",    g_nameTwoDots,   FALSE, FALSE, NULL },
    { "dot",         g_nameDot,       TRUE,  FALSE, "." },
    { "dotdot",      g_nameDotDot,    TRUE,  FALSE, ".." },
    { "empty",       g_nameEmpty,     TRUE,  FALSE, "" },              /* Windows XP: legal */
    { "star",        g_nameStar,      FALSE, FALSE, NULL },
    { "question",    g_nameQuestion,  FALSE, FALSE, NULL },
    { "con",         g_nameCon,       TRUE,  FALSE, "CON" },
    { "full",        g_nameFull,      TRUE,  FALSE, "12345678.123" },
    { "nine",        g_nameNine,      FALSE, FALSE, NULL },
    { "trailing-dot", g_nameTrailDot, FALSE, FALSE, NULL },
    { "leading-space", g_nameLeadSpace, TRUE, TRUE, " ABC" },            /* Windows XP: legal, with a space */
    { "plus",        g_namePlus,      FALSE, FALSE, NULL },
};

static void CheckOneName(const NAME_CASE *c, BOOL ansi)
{
    char oem[16], narrow[64];
    BOOL spaces = 0x55, legal = 0x55, result;
    DWORD error;
    Fill(oem, 0x7E, sizeof(oem));
    SetLastError(LASTERROR_MARKER);
    if (ansi) {
        WideToNarrow(c->name, narrow);
        result = CheckNameLegalDOS8Dot3A(narrow, oem, sizeof(oem), &spaces, &legal);
    } else {
        result = CheckNameLegalDOS8Dot3W(c->name, oem, sizeof(oem), &spaces, &legal);
    }
    error = GetLastError();
    Verdict(result == TRUE && legal == c->legal &&
            (c->legal ? (spaces == c->spaces && SameNarrow(oem, c->oem)) : spaces == 0x55) &&
            error == LASTERROR_MARKER,
            ansi ? "name-A-" : "name-W-");
    Emit(c->label);
    Emit(" result="); EmitUnsigned(result); Emit(" legal="); EmitHex(legal); Emit(" spaces="); EmitHex(spaces);
    if (legal == TRUE) { oem[15] = 0; Emit(" oem="); Emit(oem); }
    Emit("\n");
}

static void CheckNames(void)
{
    static const WCHAR fileName[] = { 'F','I','L','E','.','T','X','T', 0 };
    char oem[16], longName[300];
    BOOL spaces, legal, result;
    DWORD i;

    for (i = 0; i < sizeof(g_nameCases) / sizeof(g_nameCases[0]); i++) {
        CheckOneName(&g_nameCases[i], FALSE);
        CheckOneName(&g_nameCases[i], TRUE);
    }
    /* the accented name: the OEM form is the machine's OEM code page's; legal
       and without spaces in every one of them */
    {
        legal = 0x55; spaces = 0x55;
        result = CheckNameLegalDOS8Dot3W(g_nameAccent, oem, sizeof(oem), &spaces, &legal);
        Verdict(result == TRUE && legal == TRUE && spaces == FALSE, "name-W-accented");
        Emit(" legal="); EmitHex(legal); Emit("\n");
    }

    /* argument errors */
    legal = 0x55;
    SetLastError(0);
    result = CheckNameLegalDOS8Dot3W(NULL, oem, sizeof(oem), &spaces, &legal);
    VerdictResult(result == FALSE && GetLastError() == ERROR_INVALID_PARAMETER && legal == 0x55,
                  "name-W-null-name", result, GetLastError());
    SetLastError(0);
    result = CheckNameLegalDOS8Dot3W(fileName, oem, sizeof(oem), &spaces, NULL);
    VerdictResult(result == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "name-W-null-legal", result,
                  GetLastError());
    SetLastError(0);
    result = CheckNameLegalDOS8Dot3W(fileName, NULL, 5, &spaces, &legal);
    VerdictResult(result == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "name-W-null-oem-with-size",
                  result, GetLastError());
    SetLastError(0);
    result = CheckNameLegalDOS8Dot3W(fileName, oem, 0x10000, &spaces, &legal);
    VerdictResult(result == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "name-W-size-above-ffff",
                  result, GetLastError());
    legal = 0x55; spaces = 0x55;
    SetLastError(0);
    result = CheckNameLegalDOS8Dot3W(fileName, oem, 8, &spaces, &legal);     /* "FILE.TXT" + NUL needs 9 */
    VerdictResult(result == FALSE && GetLastError() == ERROR_INSUFFICIENT_BUFFER_ && legal == 0x55 &&
                  spaces == 0x55, "name-W-oem-one-byte-short", result, GetLastError());
    legal = 0x55; spaces = 0x55;
    SetLastError(LASTERROR_MARKER);
    result = CheckNameLegalDOS8Dot3W(fileName, NULL, 0, &spaces, &legal);
    VerdictResult(result == TRUE && legal == TRUE && spaces == FALSE && GetLastError() == LASTERROR_MARKER,
                  "name-W-no-oem", result, GetLastError());
    legal = 0x55;
    SetLastError(LASTERROR_MARKER);
    result = CheckNameLegalDOS8Dot3W(fileName, NULL, 0, NULL, &legal);
    VerdictResult(result == TRUE && legal == TRUE, "name-W-no-spaces-pointer", result, GetLastError());
    SetLastError(0);
    result = CheckNameLegalDOS8Dot3A(NULL, oem, sizeof(oem), &spaces, &legal);
    VerdictResult(result == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "name-A-null-name", result,
                  GetLastError());
    /* a name too long for the thread's static Unicode string */
    Fill(longName, 'A', sizeof(longName) - 1);
    longName[sizeof(longName) - 1] = 0;
    SetLastError(0);
    result = CheckNameLegalDOS8Dot3A(longName, oem, sizeof(oem), &spaces, &legal);
    VerdictResult(result == FALSE && GetLastError() == ERROR_FILENAME_EXCED_RANGE_, "name-A-too-long", result,
                  GetLastError());
    /* the A form through the OEM code page (SetFileApisToOEM) */
    SetFileApisToOEM();
    legal = 0x55;
    result = CheckNameLegalDOS8Dot3A("file.txt", oem, sizeof(oem), &spaces, &legal);
    SetFileApisToANSI();
    Verdict(result == TRUE && legal == TRUE && SameNarrow(oem, "FILE.TXT"), "name-A-oem-file-apis");
    Emit("\n");
}

/*===========================================================================
  break-*: DebugBreakProcess
===========================================================================*/
typedef struct _TEST_STARTUPINFO {          /* STARTUPINFOW */
    DWORD cb; LPWSTR lpReserved; LPWSTR lpDesktop; LPWSTR lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD wShowWindow, cbReserved2; BYTE *lpReserved2; HANDLE hStdInput, hStdOutput, hStdError;
} TEST_STARTUPINFO;

typedef struct _TEST_PROCESS_INFORMATION {
    HANDLE hProcess; HANDLE hThread; DWORD dwProcessId; DWORD dwThreadId;
} TEST_PROCESS_INFORMATION;

/* DEBUG_EVENT, as much of it as the checks read. */
#define EXCEPTION_DEBUG_EVENT_      1
#define CREATE_THREAD_DEBUG_EVENT_  2
#define CREATE_PROCESS_DEBUG_EVENT_ 3
#define EXIT_THREAD_DEBUG_EVENT_    4
#define EXIT_PROCESS_DEBUG_EVENT_   5
#define LOAD_DLL_DEBUG_EVENT_       6
#define OUTPUT_DEBUG_STRING_EVENT_  8
typedef struct _TEST_DEBUG_EVENT {
    DWORD dwDebugEventCode;
    DWORD dwProcessId;
    DWORD dwThreadId;
    union {
        struct { DWORD ExceptionCode, ExceptionFlags; PVOID ExceptionRecord, ExceptionAddress;
                 DWORD NumberParameters, ExceptionInformation[15];      /* EXCEPTION_RECORD: 80 bytes */
                 DWORD dwFirstChance; } Exception;
        struct { HANDLE hThread; PVOID lpThreadLocalBase; PVOID lpStartAddress; } CreateThread;
        struct { HANDLE hFile, hProcess, hThread; PVOID lpBaseOfImage; DWORD dwDebugInfoFileOffset,
                 nDebugInfoSize; PVOID lpThreadLocalBase, lpStartAddress, lpImageName; WORD fUnicode; }
            CreateProcessInfo;
        struct { DWORD dwExitCode; } ExitThread;
        struct { DWORD dwExitCode; } ExitProcess;
        struct { HANDLE hFile; PVOID lpBaseOfDll; DWORD dwDebugInfoFileOffset, nDebugInfoSize; PVOID lpImageName;
                 WORD fUnicode; } LoadDll;
        DWORD Raw[24];
    } u;
} TEST_DEBUG_EVENT;

static WCHAR g_selfPath[260];

/* Start this program as a child: "<self>" <mode>. */
static BOOL StartChild(const char *mode, DWORD flags, TEST_PROCESS_INFORMATION *child)
{
    WCHAR commandLine[400];
    TEST_STARTUPINFO startup;
    DWORD i, length = 0;
    Fill(&startup, 0, sizeof(startup));
    startup.cb = sizeof(startup);
    commandLine[length++] = '"';
    for (i = 0; g_selfPath[i] != 0; i++) commandLine[length++] = g_selfPath[i];
    commandLine[length++] = '"';
    commandLine[length++] = ' ';
    for (i = 0; mode[i] != 0; i++) commandLine[length++] = (WCHAR)mode[i];
    commandLine[length] = 0;
    return CreateProcessW(NULL, commandLine, NULL, NULL, FALSE, flags, NULL, NULL, &startup, child);
}

/* Wait for the next debug event of the child; FALSE after a timeout. */
static BOOL NextDebugEvent(TEST_DEBUG_EVENT *event, DWORD milliseconds)
{
    Fill(event, 0, sizeof(*event));
    return WaitForDebugEvent(event, milliseconds);
}

/* Run the debugged child until it says it is ready (its OutputDebugString),
   continuing every event before. */
static BOOL RunChildUntilReady(void)
{
    TEST_DEBUG_EVENT event;
    int events;
    for (events = 0; events < 200; events++) {
        if (!NextDebugEvent(&event, 20000)) return FALSE;
        if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT_ && event.u.CreateProcessInfo.hFile != NULL)
            CloseHandle(event.u.CreateProcessInfo.hFile);
        if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT_ && event.u.LoadDll.hFile != NULL)
            CloseHandle(event.u.LoadDll.hFile);
        ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE_);
        if (event.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT_) return TRUE;
        if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT_) return FALSE;
    }
    return FALSE;
}

/* Break into the debugged child (through kernel32 or ntdll) and follow the
   break-in thread: its creation, its breakpoint -- answered with
   `breakpointAnswer` -- and its end. */
static void BreakIntoDebuggedChild(const char *label, BOOL throughNtdll, DWORD breakpointAnswer)
{
    TEST_PROCESS_INFORMATION child;
    TEST_DEBUG_EVENT event;
    DWORD breakinThread = 0, exitCode = 0xFFFFFFFF, childExit = 0;
    BOOL created = FALSE, breakpointSeen = FALSE, breakpointAtDbgBreakPoint = FALSE, ended = FALSE;
    BOOL secondChance = FALSE, issued;
    PVOID startAddress = NULL;
    int events;

    if (!StartChild("child-sleep", DEBUG_ONLY_THIS_PROCESS_, &child)) {
        Verdict(FALSE, "break-"); Emit(label); Emit(" (the child did not start)\n");
        return;
    }
    if (!RunChildUntilReady()) {
        Verdict(FALSE, "break-"); Emit(label); Emit(" (the child never got ready)\n");
        TerminateProcess(child.hProcess, 1);
        CloseHandle(child.hProcess); CloseHandle(child.hThread);
        return;
    }
    issued = throughNtdll ? DbgUiIssueRemoteBreakin(child.hProcess) >= 0 : DebugBreakProcess(child.hProcess);
    for (events = 0; issued && events < 50 && !ended; events++) {
        if (!NextDebugEvent(&event, 20000)) break;
        switch (event.dwDebugEventCode) {
        case CREATE_THREAD_DEBUG_EVENT_:
            if (!created) {
                created = TRUE;
                breakinThread = event.dwThreadId;
                startAddress = event.u.CreateThread.lpStartAddress;
            }
            ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE_);
            break;
        case EXCEPTION_DEBUG_EVENT_:
            if (event.dwThreadId == breakinThread && event.u.Exception.ExceptionCode == EXCEPTION_BREAKPOINT_) {
                if (event.u.Exception.dwFirstChance) {
                    breakpointSeen = TRUE;
                    breakpointAtDbgBreakPoint = event.u.Exception.ExceptionAddress == (PVOID)DbgBreakPoint;
                    ContinueDebugEvent(event.dwProcessId, event.dwThreadId, breakpointAnswer);
                } else {
                    secondChance = TRUE;
                    ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE_);
                }
            } else {
                ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_EXCEPTION_NOT_HANDLED_);
            }
            break;
        case EXIT_THREAD_DEBUG_EVENT_:
            if (event.dwThreadId == breakinThread) { ended = TRUE; exitCode = event.u.ExitThread.dwExitCode; }
            ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE_);
            break;
        case LOAD_DLL_DEBUG_EVENT_:
            if (event.u.LoadDll.hFile != NULL) CloseHandle(event.u.LoadDll.hFile);
            ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE_);
            break;
        default:
            ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE_);
            break;
        }
    }
    /* the child itself still runs */
    GetExitCodeProcess(child.hProcess, &childExit);
    Verdict(issued && created && breakpointSeen && breakpointAtDbgBreakPoint && ended && exitCode == 0 &&
            !secondChance && childExit == STILL_ACTIVE_, "break-");
    Emit(label);
    Emit(" issued="); EmitUnsigned(issued); Emit(" thread="); EmitUnsigned(created);
    Emit(" breakpoint="); EmitUnsigned(breakpointSeen); Emit(" at-DbgBreakPoint="); EmitUnsigned(breakpointAtDbgBreakPoint);
    Emit(" ended="); EmitUnsigned(ended); Emit(" exit="); EmitHex(exitCode);
    Emit(" second-chance="); EmitUnsigned(secondChance); Emit(" child-running="); EmitUnsigned(childExit == STILL_ACTIVE_);
    Emit("\n");
    Info(startAddress == (PVOID)DbgUiRemoteBreakin ? "break-start-is-DbgUiRemoteBreakin" :
         "break-start-address", (DWORD)(ULONG_PTR)startAddress);

    TerminateProcess(child.hProcess, 7);
    for (events = 0; events < 100; events++) {
        if (!NextDebugEvent(&event, 10000)) break;
        if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT_ && event.u.LoadDll.hFile != NULL)
            CloseHandle(event.u.LoadDll.hFile);
        ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE_);
        if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT_) break;
    }
    CloseHandle(child.hProcess);
    CloseHandle(child.hThread);
}

static void CheckDebugBreak(void)
{
    TEST_PROCESS_INFORMATION child;
    DWORD exitCode = 0, error;
    BOOL result;
    HANDLE limited;

    /* a process no debugger watches: the break-in thread starts and ends, the
       process runs on (Windows 2000's own way -- a thread at DebugBreak --
       would end it with an unhandled breakpoint) */
    if (StartChild("child-sleep", 0, &child)) {
        Sleep(1500);                                        /* the child reaches its Sleep */
        result = DebugBreakProcess(child.hProcess);
        error = GetLastError();
        Sleep(1500);
        GetExitCodeProcess(child.hProcess, &exitCode);
        VerdictResult(result == TRUE && exitCode == STILL_ACTIVE_, "break-undebugged-child-runs-on", result, error);
        /* a handle without the right to create a thread in it */
        limited = OpenProcess(PROCESS_QUERY_INFORMATION_, FALSE, child.dwProcessId);
        SetLastError(0);
        result = DebugBreakProcess(limited);
        VerdictResult(result == FALSE && GetLastError() == ERROR_ACCESS_DENIED_, "break-handle-without-rights",
                      result, GetLastError());
        if (limited != NULL) CloseHandle(limited);
        TerminateProcess(child.hProcess, 0);
        WaitForSingleObject(child.hProcess, 5000);
        CloseHandle(child.hProcess);
        CloseHandle(child.hThread);
    } else {
        Verdict(FALSE, "break-undebugged-child-runs-on (the child did not start)\n");
    }
    /* this very process, which no debugger watches */
    result = DebugBreakProcess(GetCurrentProcess());
    Sleep(500);
    VerdictResult(result == TRUE, "break-self-undebugged", result, GetLastError());
    SetLastError(0);
    result = DebugBreakProcess(NULL);
    VerdictResult(result == FALSE && GetLastError() == ERROR_INVALID_HANDLE_, "break-null-handle", result,
                  GetLastError());
    /* a debugged child */
    BreakIntoDebuggedChild("debugged-taken", FALSE, DBG_CONTINUE_);
    BreakIntoDebuggedChild("debugged-handed-back", FALSE, DBG_EXCEPTION_NOT_HANDLED_);
    BreakIntoDebuggedChild("debugged-ntdll", TRUE, DBG_CONTINUE_);
}

/*===========================================================================
  pointer-*: the pointer encoding names of kernel32 and ntdll
===========================================================================*/
#define POINTER_SAMPLE ((PVOID)(ULONG_PTR)0x12345678UL)

static void CheckPointers(void)
{
    PVOID system = EncodeSystemPointer(POINTER_SAMPLE);
    PVOID process = EncodePointer(POINTER_SAMPLE);
    TEST_PROCESS_INFORMATION child;
    DWORD childEncoded = 0;

    Verdict(DecodeSystemPointer(system) == POINTER_SAMPLE && RtlDecodeSystemPointer(system) == POINTER_SAMPLE &&
            DecodeSystemPointer(RtlEncodeSystemPointer(POINTER_SAMPLE)) == POINTER_SAMPLE,
            "pointer-system-round-trip-kernel32-ntdll\n");
    Verdict(DecodePointer(process) == POINTER_SAMPLE && RtlDecodePointer(process) == POINTER_SAMPLE &&
            DecodePointer(RtlEncodePointer(POINTER_SAMPLE)) == POINTER_SAMPLE,
            "pointer-process-round-trip-kernel32-ntdll\n");
    Verdict(EncodeSystemPointer(NULL) != NULL || EncodePointer(NULL) != NULL, "pointer-encoded-differs\n");
    /* the machine's cookie: another process encodes the same way */
    if (StartChild("child-cookie", 0, &child)) {
        WaitForSingleObject(child.hProcess, 20000);
        GetExitCodeProcess(child.hProcess, &childEncoded);
        CloseHandle(child.hProcess);
        CloseHandle(child.hThread);
    }
    VerdictValue(childEncoded == (DWORD)(ULONG_PTR)system, "pointer-system-same-in-another-process", "child",
                 childEncoded);
}

/*===========================================================================
  lasterror-*: RestoreLastError and ntdll's names
===========================================================================*/
static void CheckLastError(void)
{
    SetLastError(1);
    RestoreLastError(0x2468);
    Verdict(GetLastError() == 0x2468 && RtlGetLastWin32Error() == 0x2468, "lasterror-restore\n");
    RtlRestoreLastWin32Error(0x1111);
    Verdict(GetLastError() == 0x1111, "lasterror-ntdll-restore\n");
    RtlSetLastWin32Error(0x2222);
    Verdict(GetLastError() == 0x2222 && RtlGetLastWin32Error() == 0x2222, "lasterror-ntdll-set-get\n");
}

/*===========================================================================
  cpfile-*: GetCPFileNameFromRegistry
===========================================================================*/
static void CheckCodePageFile(void)
{
    static const WCHAR c1252[] = { 'c','_','1','2','5','2','.','n','l','s', 0 };
    static const WCHAR c437[] = { 'c','_','4','3','7','.','n','l','s', 0 };
    WCHAR name[64];
    BOOL result;

    Fill(name, 0, sizeof(name));
    result = GetCPFileNameFromRegistry(1252, name, 64);
    Verdict(result == TRUE && SameWide(name, c1252), "cpfile-1252");
    Emit(" name="); EmitWide(name); Emit("\n");
    Fill(name, 0, sizeof(name));
    result = GetCPFileNameFromRegistry(437, name, 64);
    Verdict(result == TRUE && SameWide(name, c437), "cpfile-437");
    Emit(" name="); EmitWide(name); Emit("\n");
    Fill(name, 0x41, sizeof(name));
    SetLastError(LASTERROR_MARKER);
    result = GetCPFileNameFromRegistry(54321, name, 64);
    VerdictResult(result == FALSE && name[0] == 0x4141 && GetLastError() == LASTERROR_MARKER, "cpfile-unknown",
                  result, GetLastError());
    result = GetCPFileNameFromRegistry(1252, NULL, 64);
    VerdictResult(result == TRUE, "cpfile-null-buffer", result, GetLastError());
    Fill(name, 0x41, sizeof(name));
    result = GetCPFileNameFromRegistry(1252, name, 0);
    VerdictResult(result == TRUE && name[0] == 0x4141, "cpfile-size-0", result, GetLastError());
}

/*===========================================================================
  quota: GetSystemRegistryQuota
===========================================================================*/
static void CheckRegistryQuota(void)
{
    DWORD allowed = 0, used = 0;
    BOOL result = GetSystemRegistryQuota(&allowed, &used);
    Verdict(result == TRUE && allowed > used && used > 0, "quota\n");
    Info("quota-allowed", allowed);
    Info("quota-used", used);
    Verdict(GetSystemRegistryQuota(NULL, NULL) == TRUE && GetSystemRegistryQuota(&allowed, NULL) == TRUE,
            "quota-null-outputs\n");
}

/*===========================================================================
  firmware-*: the firmware variables of an x86 machine
===========================================================================*/
static const WCHAR g_zeroGuid[] = { '{','0','0','0','0','0','0','0','0','-','0','0','0','0','-','0','0','0','0','-',
                                    '0','0','0','0','-','0','0','0','0','0','0','0','0','0','0','0','0','}', 0 };
static const WCHAR g_badGuid[] = { '{','x','y','z','}', 0 };
static const WCHAR g_variable[] = { 'B','o','o','t','O','r','d','e','r', 0 };

static void CheckFirmware(void)
{
    char zeroGuidA[64], variableA[32];
    BYTE value[16];
    DWORD result;
    ULONG length = sizeof(value);
    WideToNarrow(g_zeroGuid, zeroGuidA);
    WideToNarrow(g_variable, variableA);

    SetLastError(0);
    result = GetFirmwareEnvironmentVariableW(g_variable, g_zeroGuid, value, sizeof(value));
    VerdictResult(result == 0 && GetLastError() == ERROR_INVALID_FUNCTION_, "firmware-get-W", result, GetLastError());
    SetLastError(0);
    result = GetFirmwareEnvironmentVariableW(g_variable, g_zeroGuid, NULL, 0);
    VerdictResult(result == 0 && GetLastError() == ERROR_INVALID_FUNCTION_, "firmware-get-W-size-0", result,
                  GetLastError());
    SetLastError(0);
    result = GetFirmwareEnvironmentVariableW(NULL, g_zeroGuid, value, sizeof(value));
    VerdictResult(result == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "firmware-get-W-null-name", result,
                  GetLastError());
    SetLastError(0);
    result = GetFirmwareEnvironmentVariableW(g_variable, g_badGuid, value, sizeof(value));
    VerdictResult(result == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "firmware-get-W-bad-guid", result,
                  GetLastError());
    SetLastError(0);
    result = GetFirmwareEnvironmentVariableW(g_variable, NULL, value, sizeof(value));
    VerdictResult(result == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "firmware-get-W-null-guid", result,
                  GetLastError());
    SetLastError(0);
    result = GetFirmwareEnvironmentVariableA(variableA, zeroGuidA, value, sizeof(value));
    VerdictResult(result == 0 && GetLastError() == ERROR_INVALID_FUNCTION_, "firmware-get-A", result, GetLastError());
    SetLastError(0);
    result = GetFirmwareEnvironmentVariableA(NULL, zeroGuidA, value, sizeof(value));
    VerdictResult(result == 0 && GetLastError() == ERROR_INVALID_FUNCTION_, "firmware-get-A-null-name-is-empty",
                  result, GetLastError());
    SetLastError(0);
    result = SetFirmwareEnvironmentVariableW(g_variable, g_zeroGuid, value, sizeof(value));
    VerdictResult(result == FALSE && GetLastError() == ERROR_INVALID_FUNCTION_, "firmware-set-W", result,
                  GetLastError());
    SetLastError(0);
    result = SetFirmwareEnvironmentVariableW(NULL, g_zeroGuid, value, sizeof(value));
    VerdictResult(result == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "firmware-set-W-null-name", result,
                  GetLastError());
    SetLastError(0);
    result = SetFirmwareEnvironmentVariableA(variableA, "{bad}", value, sizeof(value));
    VerdictResult(result == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "firmware-set-A-bad-guid", result,
                  GetLastError());
    SetLastError(0);
    result = SetFirmwareEnvironmentVariableA(variableA, zeroGuidA, value, sizeof(value));
    VerdictResult(result == FALSE && GetLastError() == ERROR_INVALID_FUNCTION_, "firmware-set-A", result,
                  GetLastError());
    VerdictValue(NtQuerySystemEnvironmentValueEx(NULL, NULL, NULL, &length, NULL) == STATUS_NOT_IMPLEMENTED_ &&
                 NtSetSystemEnvironmentValueEx(NULL, NULL, NULL, 0, 0) == STATUS_NOT_IMPLEMENTED_,
                 "firmware-ntdll-services", "query", (DWORD)NtQuerySystemEnvironmentValueEx(NULL, NULL, NULL,
                                                                                             &length, NULL));
}

/*===========================================================================
  numa-*: the NUMA functions and classes 55 / 60
===========================================================================*/
typedef struct _TEST_MEMORYSTATUS {
    DWORD dwLength, dwMemoryLoad, dwTotalPhys, dwAvailPhys, dwTotalPageFile, dwAvailPageFile, dwTotalVirtual,
          dwAvailVirtual;
} TEST_MEMORYSTATUS;

static void CheckNumaSizes(ULONG informationClass, const char *label)
{
    static const ULONG lengths[] = { 0, 3, 4, 7, 8, 15, 16, 17, 0x88 };
    ULONG expectedReturn[] = { 0, 0, 4, 4, 4, 4, 16, 16, 16 };
    DWORD buffer[0x88 / 4 + 1];
    ULONG i, returned;
    NTSTATUS status;
    for (i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        BOOL expectedOk = lengths[i] >= 4;
        Fill(buffer, 0xAB, sizeof(buffer));
        returned = 0x12345678;
        status = NtQuerySystemInformation(informationClass, buffer, lengths[i], &returned);
        Verdict(expectedOk ? (status == 0 && returned == expectedReturn[i] && buffer[0] == 0 &&
                              buffer[1] == 0xABABABABUL &&                       /* Reserved: not written */
                              (lengths[i] >= 16 || buffer[2] == 0xABABABABUL))
                           : (status == STATUS_INFO_LENGTH_MISMATCH_ && returned == 0 && buffer[0] == 0xABABABABUL),
                "numa-");
        Emit(label); Emit("-length-"); EmitUnsigned(lengths[i]);
        Emit(" status="); EmitHex((DWORD)status); Emit(" returned="); EmitUnsigned(returned); Emit("\n");
    }
    /* no ReturnLength; a buffer at an odd address */
    status = NtQuerySystemInformation(informationClass, buffer, 16, NULL);
    VerdictValue(status == 0, "numa-no-returnlength", "status", (DWORD)status);
    status = NtQuerySystemInformation(informationClass, (BYTE *)buffer + 1, 16, &returned);
    VerdictValue(status == STATUS_DATATYPE_MISALIGNMENT_, "numa-misaligned-buffer", "status", (DWORD)status);
}

static void CheckNuma(void)
{
    ULONG highest = 0x55, length = 0;
    UCHAR node = 0x55, processor;
    ULONGLONG mask = 0, bytes = 0;
    DWORD processMask = 0, systemMask = 0, map[0x88 / 4];
    TEST_MEMORYSTATUS memory;
    BOOL result;

    GetProcessAffinityMask(GetCurrentProcess(), &processMask, &systemMask);
    result = GetNumaHighestNodeNumber(&highest);
    VerdictResult(result == TRUE && highest == 0, "numa-highest-node", highest, GetLastError());
    result = GetNumaNodeProcessorMask(0, &mask);
    Verdict(result == TRUE && (DWORD)mask == systemMask && (DWORD)(mask >> 32) == 0, "numa-node0-mask");
    Emit(" mask="); EmitHex((DWORD)mask); Emit(" system="); EmitHex(systemMask); Emit("\n");
    SetLastError(0);
    result = GetNumaNodeProcessorMask(1, &mask);
    VerdictResult(result == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "numa-node1-mask", result,
                  GetLastError());
    for (processor = 0; processor < 32; processor++) {
        node = 0x55;
        SetLastError(0);
        result = GetNumaProcessorNode(processor, &node);
        if ((systemMask >> processor) & 1) {
            if (!(result == TRUE && node == 0)) break;
        } else if (!(result == FALSE && GetLastError() == ERROR_INVALID_PARAMETER && node == 0x55)) {
            break;
        }
    }
    VerdictValue(processor == 32, "numa-processor-node-each", "stopped-at", processor);
    SetLastError(0);
    result = GetNumaProcessorNode(32, &node);
    VerdictResult(result == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "numa-processor-32", result,
                  GetLastError());
    memory.dwLength = sizeof(memory);
    result = GetNumaAvailableMemoryNode(0, &bytes);
    GlobalMemoryStatus(&memory);
    /* free memory moves between the two readings: within 1/8 of each other */
    Verdict(result == TRUE && (DWORD)(bytes >> 32) == 0 &&
            (DWORD)bytes + (memory.dwAvailPhys >> 3) >= memory.dwAvailPhys &&
            (DWORD)bytes <= memory.dwAvailPhys + (memory.dwAvailPhys >> 3), "numa-node0-memory");
    Emit(" bytes="); EmitHex((DWORD)bytes); Emit(" avail="); EmitHex(memory.dwAvailPhys); Emit("\n");
    SetLastError(0);
    result = GetNumaAvailableMemoryNode(1, &bytes);
    VerdictResult(result == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "numa-node1-memory", result,
                  GetLastError());
    Fill(map, 0xCD, sizeof(map));
    result = GetNumaProcessorMap(map, sizeof(map), &length);
    Verdict(result == TRUE && length == 16 && map[0] == 0 && map[1] == 0 && map[2] == systemMask && map[3] == 0 &&
            map[4] == 0 && map[0x88 / 4 - 1] == 0, "numa-processor-map");
    Emit(" length="); EmitUnsigned(length); Emit("\n");
    Fill(map, 0xCD, sizeof(map));
    result = GetNumaAvailableMemory(map, sizeof(map), &length);
    Verdict(result == TRUE && length == 16 && map[0] == 0 && map[2] != 0 && map[4] == 0, "numa-available-memory");
    Emit(" length="); EmitUnsigned(length); Emit("\n");
    SetLastError(0);
    result = GetNumaProcessorMap(map, 3, &length);
    VerdictResult(result == FALSE && GetLastError() == ERROR_BAD_LENGTH_, "numa-processor-map-3-bytes", result,
                  GetLastError());
    CheckNumaSizes(55, "class55");
    CheckNumaSizes(60, "class60");

    /* NumaVirtualQueryNode over four pages this test commits and touches */
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 0x8000, MEM_COMMIT_RESERVE_, PAGE_READWRITE_);
        ULONG_PTR ranges[2], output[16];
        ULONGLONG count;
        ULONG i;
        BOOL ordered = TRUE;
        if (pages != NULL) {
            pages[0x0000] = 1; pages[0x1000] = 2; pages[0x3000] = 3; pages[0x5000] = 4;   /* four resident pages */
            ranges[0] = (ULONG_PTR)pages;
            ranges[1] = (ULONG_PTR)pages + 0x7FFF;
            Fill(output, 0xEE, sizeof(output));
            count = NumaVirtualQueryNode(1, ranges, output, sizeof(output));
            for (i = 0; i < (ULONG)count && i < 16; i++) {
                if ((output[i] & 0xFFF) != 0) ordered = FALSE;                  /* node 0 */
                if (i > 0 && output[i] <= output[i - 1]) ordered = FALSE;       /* ascending */
                if (output[i] < (ULONG_PTR)pages || output[i] > (ULONG_PTR)pages + 0x7000) ordered = FALSE;
            }
            Verdict(count == 4 && ordered && output[0] == (ULONG_PTR)pages && output[3] == (ULONG_PTR)pages + 0x5000,
                    "numa-virtual-query");
            Emit(" count="); EmitUnsigned((DWORD)count); Emit("\n");
            count = NumaVirtualQueryNode(1, ranges, output, 2 * sizeof(ULONG_PTR));
            VerdictValue(count == 2, "numa-virtual-query-capacity", "count", (DWORD)count);
            VirtualFree(pages, 0, MEM_RELEASE_);
        }
    }
}

/*===========================================================================
  geo-*: Windows XP's geographical locations
===========================================================================*/
#define GEO_NATION_             1
#define GEO_LATITUDE_           2
#define GEO_LONGITUDE_          3
#define GEO_ISO2_               4
#define GEO_ISO3_               5
#define GEO_RFC1766_            6
#define GEO_LCID_               7
#define GEO_TIMEZONES_          10
#define GEO_OFFICIALLANGUAGES_  11
#define GEO_ISO_UN_NUMBER_      12
#define GEOCLASS_NATION_        16
#define GEOCLASS_REGION_        14
#define GEOID_US                244
#define GEOID_KOREA             134
#define GEOID_KENYA             129
#define GEOID_GERMANY           94

static LONG g_geoCount, g_geoFirst[3], g_geoStopAfter;

static BOOL CALLBACK CountGeo(LONG geoId)
{
    if (g_geoCount < 3) g_geoFirst[g_geoCount] = geoId;
    g_geoCount++;
    return g_geoStopAfter == 0 || g_geoCount < g_geoStopAfter;
}

static void CheckGeoString(INT location, DWORD type, USHORT langId, const char *expected, const char *label)
{
    WCHAR wide[96];
    char narrow[96];
    INT count;
    Fill(wide, 0, sizeof(wide));
    count = GetGeoInfoW(location, type, wide, 96, langId);
    WideToNarrow(wide, narrow);
    Verdict(count > 0 && SameNarrow(narrow, expected) && count == (INT)NarrowLength(narrow) + 1, "geo-");
    Emit(label); Emit(" value="); Emit(narrow); Emit(" count="); EmitSigned(count); Emit("\n");
}

static void CheckGeo(void)
{
    static const WCHAR geoKey[] = { 'C','o','n','t','r','o','l',' ','P','a','n','e','l','\\','I','n','t','e','r','n',
                                    'a','t','i','o','n','a','l','\\','G','e','o', 0 };
    static const WCHAR nationValue[] = { 'N','a','t','i','o','n', 0 };
    WCHAR saved[32], wide[96];
    char narrow[96];
    DWORD savedType = 0, savedSize = sizeof(saved);
    BOOL hadNation = FALSE, result;
    HANDLE key = NULL;
    INT count, original;

    /* the user's setting, kept to put back */
    if (RegOpenKeyExW(HKEY_CURRENT_USER_, geoKey, 0, KEY_ALL_ACCESS_, &key) == 0) {
        hadNation = RegQueryValueExW(key, nationValue, NULL, &savedType, (BYTE *)saved, &savedSize) == 0;
        RegCloseKey(key);
    }
    original = GetUserGeoID(GEOCLASS_NATION_);
    Info("geo-user-nation-before", (DWORD)original);

    /* GetGeoInfoW: Windows XP's table */
    CheckGeoString(GEOID_US, GEO_ISO2_, 0x0409, "US", "iso2-us");
    CheckGeoString(GEOID_KOREA, GEO_ISO2_, 0x0409, "KR", "iso2-korea");
    CheckGeoString(GEOID_KENYA, GEO_ISO2_, 0x0409, "KE", "iso2-kenya");
    CheckGeoString(GEOID_GERMANY, GEO_ISO3_, 0x0409, "DEU", "iso3-germany");
    CheckGeoString(GEOID_US, GEO_NATION_, 0x0409, "244", "nation-us");
    CheckGeoString(GEOID_US, GEO_RFC1766_, 0x0409, "en-us", "rfc1766-us-english");
    CheckGeoString(GEOID_GERMANY, GEO_RFC1766_, 0x0407, "de-de", "rfc1766-germany-german");
    CheckGeoString(GEOID_US, GEO_LCID_, 0x0409, "00000409", "lcid-us-english");
    CheckGeoString(GEOID_GERMANY, GEO_LCID_, 0x0407, "00000407", "lcid-germany-german");
    CheckGeoString(GEOID_GERMANY, GEO_LCID_, 0x0409, "00000409", "lcid-germany-english");
    Fill(wide, 0, sizeof(wide));
    count = GetGeoInfoW(GEOID_US, GEO_LATITUDE_, wide, 96, 0x0409);
    WideToNarrow(wide, narrow);
    Verdict(count > 2 && narrow[0] >= '0' && narrow[0] <= '9', "geo-latitude-us");
    Emit(" value="); Emit(narrow); Emit("\n");
    Fill(wide, 0, sizeof(wide));
    count = GetGeoInfoW(GEOID_US, GEO_LONGITUDE_, wide, 96, 0x0409);
    WideToNarrow(wide, narrow);
    Verdict(count > 2 && narrow[0] == '-', "geo-longitude-us");
    Emit(" value="); Emit(narrow); Emit("\n");
    count = GetGeoInfoW(GEOID_US, GEO_ISO2_, NULL, 0, 0x0409);
    VerdictValue(count == 3, "geo-size-query", "count", (DWORD)count);
    SetLastError(0);
    count = GetGeoInfoW(GEOID_US, GEO_ISO3_, wide, 3, 0x0409);
    VerdictResult(count == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER_, "geo-buffer-short", (DWORD)count,
                  GetLastError());
    SetLastError(LASTERROR_MARKER);
    count = GetGeoInfoW(-1, GEO_ISO2_, wide, 96, 0x0409);
    VerdictResult(count == 0 && GetLastError() == LASTERROR_MARKER, "geo-not-available", (DWORD)count,
                  GetLastError());
    SetLastError(0);
    count = GetGeoInfoW(99999, GEO_ISO2_, wide, 96, 0x0409);
    VerdictResult(count == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "geo-unknown-location", (DWORD)count,
                  GetLastError());
    SetLastError(LASTERROR_MARKER);
    count = GetGeoInfoW(GEOID_US, GEO_TIMEZONES_, wide, 96, 0x0409);
    VerdictResult(count == 0 && GetLastError() == LASTERROR_MARKER, "geo-timezones", (DWORD)count, GetLastError());
    SetLastError(LASTERROR_MARKER);
    count = GetGeoInfoW(GEOID_US, GEO_OFFICIALLANGUAGES_, wide, 96, 0x0409);
    VerdictResult(count == 0 && GetLastError() == LASTERROR_MARKER, "geo-official-languages", (DWORD)count,
                  GetLastError());
    SetLastError(0);
    count = GetGeoInfoW(GEOID_US, GEO_ISO_UN_NUMBER_, wide, 96, 0x0409);
    VerdictResult(count == 0 && GetLastError() == ERROR_INVALID_FLAGS_, "geo-type-12", (DWORD)count, GetLastError());
    SetLastError(0);
    count = GetGeoInfoW(GEOID_US, GEO_ISO2_, NULL, 5, 0x0409);
    VerdictResult(count == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "geo-null-buffer-with-size", (DWORD)count,
                  GetLastError());
    SetLastError(0);
    count = GetGeoInfoW(GEOID_US, GEO_ISO2_, wide, -1, 0x0409);
    VerdictResult(count == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "geo-negative-size", (DWORD)count,
                  GetLastError());
    SetLastError(0);
    count = GetGeoInfoW(GEOID_US, GEO_ISO2_, wide, 96, 0x1234);
    VerdictResult(count == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "geo-not-a-language", (DWORD)count,
                  GetLastError());
    Fill(narrow, 0, sizeof(narrow));
    count = GetGeoInfoA(GEOID_US, GEO_ISO3_, narrow, 96, 0x0409);
    Verdict(count == 4 && SameNarrow(narrow, "USA"), "geo-A-iso3-us");
    Emit(" value="); Emit(narrow); Emit("\n");

    /* SetUserGeoID / GetUserGeoID */
    result = SetUserGeoID(GEOID_KOREA);
    VerdictResult(result == TRUE && GetUserGeoID(GEOCLASS_NATION_) == GEOID_KOREA, "geo-set-korea", result,
                  (DWORD)GetUserGeoID(GEOCLASS_NATION_));
    result = SetUserGeoID(GEOID_US);
    VerdictResult(result == TRUE && GetUserGeoID(GEOCLASS_NATION_) == GEOID_US, "geo-set-us", result,
                  (DWORD)GetUserGeoID(GEOCLASS_NATION_));
    SetLastError(LASTERROR_MARKER);
    result = SetUserGeoID(99999);
    VerdictResult(result == FALSE && GetLastError() == LASTERROR_MARKER && GetUserGeoID(GEOCLASS_NATION_) == GEOID_US,
                  "geo-set-unknown", result, GetLastError());
    result = SetUserGeoID(0);
    VerdictResult(result == FALSE, "geo-set-0", result, GetLastError());
    result = SetUserGeoID(-1);
    VerdictResult(result == FALSE, "geo-set-not-available", result, GetLastError());
    VerdictValue(GetUserGeoID(GEOCLASS_REGION_) == -1, "geo-user-region", "value",
                 (DWORD)GetUserGeoID(GEOCLASS_REGION_));
    VerdictValue(GetUserGeoID(5) == -1, "geo-user-class-5", "value", (DWORD)GetUserGeoID(5));

    /* EnumSystemGeoID */
    g_geoCount = 0; g_geoStopAfter = 0;
    result = EnumSystemGeoID(GEOCLASS_NATION_, 0, CountGeo);
    Verdict(result == TRUE && g_geoCount == 260 && g_geoFirst[0] == 2 && g_geoFirst[1] == 3 && g_geoFirst[2] == 4,
            "geo-enum-nations");
    Emit(" count="); EmitSigned(g_geoCount); Emit("\n");
    g_geoCount = 0; g_geoStopAfter = 3;
    result = EnumSystemGeoID(GEOCLASS_NATION_, GEOID_US, CountGeo);
    VerdictValue(result == TRUE && g_geoCount == 3, "geo-enum-stop", "count", (DWORD)g_geoCount);
    SetLastError(0);
    result = EnumSystemGeoID(GEOCLASS_REGION_, 0, CountGeo);
    VerdictResult(result == FALSE && GetLastError() == ERROR_INVALID_FLAGS_, "geo-enum-regions", result,
                  GetLastError());
    SetLastError(0);
    result = EnumSystemGeoID(GEOCLASS_NATION_, 0, NULL);
    VerdictResult(result == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "geo-enum-null-procedure", result,
                  GetLastError());

    /* the user's setting as it was */
    if (RegOpenKeyExW(HKEY_CURRENT_USER_, geoKey, 0, KEY_ALL_ACCESS_, &key) == 0) {
        if (hadNation) RegSetValueExW(key, nationValue, 0, savedType, (BYTE *)saved, savedSize);
        else RegDeleteValueW(key, nationValue);
        RegCloseKey(key);
    }
    VerdictValue(GetUserGeoID(GEOCLASS_NATION_) == original, "geo-user-setting-restored", "value",
                 (DWORD)GetUserGeoID(GEOCLASS_NATION_));
}

/*===========================================================================
  lz-*: the LZ functions over a compressed file
===========================================================================*/
typedef struct _TEST_OFSTRUCT {
    BYTE cBytes, fFixedDisk; WORD nErrCode, Reserved1, Reserved2; CHAR szPathName[128];
} TEST_OFSTRUCT;
#define OF_READ_        0x0000
#define OF_CREATE_      0x1000
#define LZ_SEEK_SET     0
#define LZ_SEEK_CURRENT 1
#define LZ_SEEK_END     2
#define LZERROR_BADINHANDLE_ (-1)

static WCHAR g_tempDirectory[260];

static BOOL WriteWholeFile(LPCWSTR path, const void *data, DWORD length)
{
    HANDLE file = CreateFileW(path, GENERIC_WRITE_, 0, NULL, CREATE_ALWAYS_, FILE_ATTRIBUTE_NORMAL_, NULL);
    DWORD written = 0;
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    WriteFile(file, data, length, &written, NULL);
    CloseHandle(file);
    return written == length;
}

static DWORD ReadWholeFile(LPCWSTR path, void *data, DWORD capacity)
{
    HANDLE file = CreateFileW(path, GENERIC_READ_, 0, NULL, OPEN_EXISTING_, 0, NULL);
    DWORD read = 0;
    if (file == INVALID_HANDLE_VALUE) return 0xFFFFFFFF;
    ReadFile(file, data, capacity, &read, NULL);
    CloseHandle(file);
    return read;
}

static unsigned char g_lzBuffer[LZ_EXPANDED_BYTES + 64];

static void CheckLz(void)
{
    static const WCHAR compressedName[] = { 'L','Z','T','E','S','T','.','T','X','_', 0 };
    static const WCHAR expandedName[] = { 'L','Z','E','X','P','.','T','X','T', 0 };
    static const WCHAR expandedName2[] = { 'L','Z','E','X','P','2','.','T','X','T', 0 };
    static const WCHAR plainName[] = { 'L','Z','P','L','A','I','N','.','T','X','T', 0 };
    /* the paths, static: together they would not fit one stack page */
    static WCHAR compressedPath[300], expandedPath[300], expandedPath2[300], plainPath[300], wideName[300];
    static char compressedPathA[300], expandedPathA[300], plainPathA[300], narrowName[300];
    TEST_OFSTRUCT of;
    INT source, destination, read, i, compressedNameLength;
    LONG copied, position;

    CopyWide(compressedPath, g_tempDirectory); AppendWide(compressedPath, compressedName);
    CopyWide(expandedPath, g_tempDirectory); AppendWide(expandedPath, expandedName);
    CopyWide(expandedPath2, g_tempDirectory); AppendWide(expandedPath2, expandedName2);
    CopyWide(plainPath, g_tempDirectory); AppendWide(plainPath, plainName);
    WideToNarrow(compressedPath, compressedPathA);
    WideToNarrow(expandedPath, expandedPathA);
    WideToNarrow(plainPath, plainPathA);
    if (!WriteWholeFile(compressedPath, g_lzCompressedFile, LZ_COMPRESSED_BYTES) ||
        !WriteWholeFile(plainPath, g_lzExpandedText, 100)) {
        Verdict(FALSE, "lz-files (could not write the test files)\n");
        return;
    }

    Verdict(LZStart() == 1, "lz-start\n");

    /* GetExpandedNameA / W: the name the compressed file was made from */
    i = GetExpandedNameA(compressedPathA, narrowName);
    for (compressedNameLength = 0; narrowName[compressedNameLength] != 0; compressedNameLength++) {}
    Verdict(i == 1 && compressedNameLength > 3 && narrowName[compressedNameLength - 1] == 'T' &&
            narrowName[compressedNameLength - 2] == 'X', "lz-expanded-name-A");
    Emit(" result="); EmitSigned(i); Emit(" ends="); Emit(narrowName + compressedNameLength - 4); Emit("\n");
    CopyWide(wideName, compressedPath);
    i = GetExpandedNameW(wideName, wideName);
    for (compressedNameLength = 0; wideName[compressedNameLength] != 0; compressedNameLength++) {}
    Verdict(i == 1 && compressedNameLength > 3 && wideName[compressedNameLength - 1] == 'T', "lz-expanded-name-W");
    Emit(" ends="); EmitWide(wideName + compressedNameLength - 4); Emit("\n");

    /* LZOpenFileA, LZRead the whole text, LZSeek */
    source = LZOpenFileA(compressedPathA, &of, OF_READ_);
    Fill(g_lzBuffer, 0, sizeof(g_lzBuffer));
    read = source >= 0 ? LZRead(source, (LPSTR)g_lzBuffer, sizeof(g_lzBuffer)) : -1;
    Verdict(source >= 0 && read == LZ_EXPANDED_BYTES && SameBytes(g_lzBuffer, g_lzExpandedText, LZ_EXPANDED_BYTES),
            "lz-open-read-whole");
    Emit(" handle-compressed="); EmitUnsigned(source >= 1024); Emit(" read="); EmitSigned(read); Emit("\n");
    if (source >= 0) {
        position = LZSeek(source, 100, LZ_SEEK_SET);
        read = LZRead(source, (LPSTR)g_lzBuffer, 20);
        Verdict(position == 100 && read == 20 && SameBytes(g_lzBuffer, g_lzExpandedText + 100, 20), "lz-seek-set-read");
        Emit(" position="); EmitSigned(position); Emit("\n");
        position = LZSeek(source, -10, LZ_SEEK_CURRENT);
        read = LZRead(source, (LPSTR)g_lzBuffer, 10);
        Verdict(position == 110 && read == 10 && SameBytes(g_lzBuffer, g_lzExpandedText + 110, 10),
                "lz-seek-current-read");
        Emit(" position="); EmitSigned(position); Emit("\n");
        position = LZSeek(source, 0, LZ_SEEK_END);
        read = LZRead(source, (LPSTR)g_lzBuffer, 10);
        Verdict(position == LZ_EXPANDED_BYTES && read == 0, "lz-seek-end");
        Emit(" position="); EmitSigned(position); Emit(" read="); EmitSigned(read); Emit("\n");
        position = LZSeek(source, LZ_EXPANDED_BYTES + 5, LZ_SEEK_SET);
        Info("lz-seek-past-end", (DWORD)position);
        LZClose(source);
    }

    /* LZCopy: expand into a new file */
    source = LZOpenFileA(compressedPathA, &of, OF_READ_);
    destination = LZOpenFileA(expandedPathA, &of, OF_CREATE_);
    copied = (source >= 0 && destination >= 0) ? LZCopy(source, destination) : -100;
    if (source >= 0) LZClose(source);
    if (destination >= 0) LZClose(destination);
    Fill(g_lzBuffer, 0, sizeof(g_lzBuffer));
    read = (INT)ReadWholeFile(expandedPath, g_lzBuffer, sizeof(g_lzBuffer));
    Verdict(copied == LZ_EXPANDED_BYTES && read == LZ_EXPANDED_BYTES &&
            SameBytes(g_lzBuffer, g_lzExpandedText, LZ_EXPANDED_BYTES), "lz-copy");
    Emit(" copied="); EmitSigned(copied); Emit("\n");

    /* CopyLZFile over handles OpenFile gave, and LZInit */
    {
        INT file = OpenFile(compressedPathA, &of, OF_READ_);
        INT lzHandle = file >= 0 ? LZInit(file) : -100;
        static char expandedPath2A[300];
        WideToNarrow(expandedPath2, expandedPath2A);
        destination = LZOpenFileA(expandedPath2A, &of, OF_CREATE_);
        copied = (lzHandle >= 0 && destination >= 0) ? CopyLZFile(lzHandle, destination) : -100;
        if (lzHandle >= 0) LZClose(lzHandle);
        if (destination >= 0) LZClose(destination);
        Fill(g_lzBuffer, 0, sizeof(g_lzBuffer));
        read = (INT)ReadWholeFile(expandedPath2, g_lzBuffer, sizeof(g_lzBuffer));
        Verdict(lzHandle >= 1024 && copied == LZ_EXPANDED_BYTES && read == LZ_EXPANDED_BYTES &&
                SameBytes(g_lzBuffer, g_lzExpandedText, LZ_EXPANDED_BYTES), "lz-init-copylzfile");
        Emit(" lzinit-compressed="); EmitUnsigned(lzHandle >= 1024); Emit(" copied="); EmitSigned(copied); Emit("\n");
    }

    /* LZOpenFileW, LZCreateFileW / LZCloseFile */
    CopyWide(wideName, compressedPath);
    source = LZOpenFileW(wideName, &of, OF_READ_);
    read = source >= 0 ? LZRead(source, (LPSTR)g_lzBuffer, 50) : -1;
    Verdict(source >= 0 && read == 50 && SameBytes(g_lzBuffer, g_lzExpandedText, 50), "lz-open-W");
    Emit("\n");
    if (source >= 0) LZClose(source);
    CopyWide(wideName, compressedPath);
    source = LZCreateFileW(wideName, GENERIC_READ_, 1 /* FILE_SHARE_READ */, OPEN_EXISTING_, NULL);
    read = source >= 0 ? LZRead(source, (LPSTR)g_lzBuffer, 50) : -1;
    Verdict(source >= 0 && read == 50 && SameBytes(g_lzBuffer, g_lzExpandedText, 50), "lz-create-file-W");
    Emit(" handle="); EmitSigned(source); Emit("\n");
    if (source >= 0) LZCloseFile(source);

    /* a file that is not compressed: read as it is */
    source = LZOpenFileA(plainPathA, &of, OF_READ_);
    read = source >= 0 ? LZRead(source, (LPSTR)g_lzBuffer, sizeof(g_lzBuffer)) : -1;
    Verdict(source >= 0 && source < 1024 && read == 100 && SameBytes(g_lzBuffer, g_lzExpandedText, 100),
            "lz-plain-file");
    Emit(" read="); EmitSigned(read); Emit("\n");
    if (source >= 0) LZClose(source);

    /* not a handle */
    read = LZRead(1023 + 17, (LPSTR)g_lzBuffer, 10);
    VerdictValue(read == LZERROR_BADINHANDLE_, "lz-read-bad-handle", "result", (DWORD)read);
    position = LZSeek(1023 + 17, 0, LZ_SEEK_SET);
    VerdictValue(position == LZERROR_BADINHANDLE_, "lz-seek-bad-handle", "result", (DWORD)position);

    LZDone();
    DeleteFileW(compressedPath);
    DeleteFileW(expandedPath);
    DeleteFileW(expandedPath2);
    DeleteFileW(plainPath);
}

/*===========================================================================
  The children, and the run.
===========================================================================*/
static BOOL CommandLineEndsWith(const char *mode)
{
    LPCWSTR line = GetCommandLineW();
    DWORD lineLength = 0, modeLength = 0, i;
    while (line[lineLength] != 0) lineLength++;
    while (lineLength > 0 && line[lineLength - 1] == ' ') lineLength--;
    while (mode[modeLength] != 0) modeLength++;
    if (lineLength < modeLength) return FALSE;
    for (i = 0; i < modeLength; i++) if (line[lineLength - modeLength + i] != (WCHAR)mode[i]) return FALSE;
    return TRUE;
}

void __stdcall start(void)
{
    DWORD length;

    if (CommandLineEndsWith("child-sleep")) {
        OutputDebugStringA("XPK32 child ready\n");
        Sleep(120000);
        ExitProcess(0);
    }
    if (CommandLineEndsWith("child-cookie")) {
        ExitProcess((UINT)(ULONG_PTR)EncodeSystemPointer(POINTER_SAMPLE));
    }

    GetModuleFileNameW(NULL, g_selfPath, 260);
    length = GetTempPathW(260, g_tempDirectory);
    if (length == 0 || length >= 260) g_tempDirectory[0] = 0;

    CheckNames();
    CheckLastError();
    CheckPointers();
    CheckCodePageFile();
    CheckRegistryQuota();
    CheckFirmware();
    CheckNuma();
    CheckGeo();
    CheckLz();
    CheckDebugBreak();

    Emit("XPK32: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
