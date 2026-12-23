/*===========================================================================
  vistaehtest.c -- VISTAEHT.EXE: on-target test of the exception handling
  of Windows Vista's C runtime that the augmented msvcrt.dll publishes from
  ExMsvcrt (modules/exmsvcrt/exmsvcrt_cxxeh.c, exmsvcrt_eh4.c):
  __CxxFrameHandler3 / __CxxFrameHandler2, _except_handler4_common and
  __uncaught_exception, imported from msvcrt.dll as a program built for
  Vista with the system C runtime imports them.

  The structured-exception checks run frames of vistaehtest_seh4.S, laid out
  exactly as Visual C++ 2005 lays out a function with __try blocks (EH4:
  scope table XORed with __security_cookie, an EH cookie in the frame),
  whose handler is _except_handler4 (vistaehtest_crt.c) -- the routine
  Microsoft's static library adds to every program -- calling msvcrt's
  _except_handler4_common:

    seh4-except              __except whose filter takes the exception;
                             the code the filter saw reaches the block
    seh4-finally-unwind      a __finally inside the __try of that __except
                             runs before the __except block (local unwind)
    seh4-continue-execution  a filter answering -1: execution goes on after
                             RaiseException, the block never runs
    seh4-continue-search     a filter answering 0: the next __except out
                             takes it
    seh4-global-unwind       the __finally of a function between the raise
                             and the __except runs before the block
                             (RtlUnwind through that function's frame)
    seh4-exception-information
                             GetExceptionInformation() in a filter: the
                             exception's code and arguments
    seh4-cxx-object          a C++ object thrown into an __except block is
                             destroyed (once) when the block takes it
    seh4-gs-cookie           a frame with a /GS cookie as well
    seh4-cookie-check        a frame whose EH cookie was overwritten: the
                             handler's check ends the process (a second run
                             of this program, exit code
                             STATUS_STACK_BUFFER_OVERRUN)

  First, crt-exports: every name the augmented msvcrt.dll publishes from
  ExMsvcrt for Vista programs is there (GetProcAddress), and three of the
  bounds-checked functions answer through the program's imports
  (crt-sprintf-s, crt-strcpy-s-range: ERANGE and an emptied destination,
  crt-wsplitpath-s); ExMsvcrt's host test holds all of them to Vista's
  msvcrt answer for answer.

  The C++ checks are in vistaehtest_cxx.cpp (synchronous, /EHs),
  vistaehtest_async.cpp (asynchronous, /EHa) and vistaehtest_es.S
  (exception specifications); their headers list them.

  Results go to the console and to COM1, one "VISTAEH: PASS|FAIL <check>"
  line each, then "VISTAEH: RESULT pass=<n> fail=<m>"; the exit code is the
  number of failures. Nothing here depends on the system's language, its
  Windows directory or its drives.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  kernel32 and msvcrt.
---------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID   WINAPI Sleep(DWORD);
__declspec(dllimport) VOID   WINAPI ExitProcess(UINT);
__declspec(dllimport) LPWSTR WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD  WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) BOOL   WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR,
                                                   PVOID, PVOID);
__declspec(dllimport) DWORD  WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL   WINAPI GetExitCodeProcess(HANDLE, PDWORD);
__declspec(dllimport) BOOL   WINAPI TerminateProcess(HANDLE, UINT);

/* vistaehtest_cxx.cpp, vistaehtest_async.cpp */
void RunCxxTests(void);
void RunAsyncCxxTests(void);
void ThrowCountedForSeh(void);
int CountedLive(void);
void CountedReset(void);

/* The C runtime's floating-point marker (the C++ part uses doubles). */
int _fltused = 0x9875;

/* Windows Vista's bounds-checked functions, imported from msvcrt.dll. */
__declspec(dllimport) int __cdecl sprintf_s(char *buffer, SIZE_T size, const char *format, ...);
__declspec(dllimport) int __cdecl strcpy_s(char *destination, SIZE_T size, const char *source);
__declspec(dllimport) int __cdecl _wsplitpath_s(const WCHAR *path, WCHAR *drive, SIZE_T driveSize, WCHAR *directory,
                                                SIZE_T directorySize, WCHAR *name, SIZE_T nameSize,
                                                WCHAR *extension, SIZE_T extensionSize);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);

/* vistaehtest_crt.c: the security cookie of this run. */
void VistaEhInitializeSecurityCookie(void);

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other tests).
---------------------------------------------------------------------------*/
#define STD_OUTPUT_HANDLE_      ((DWORD)-11)
#define GENERIC_WRITE_          0x40000000UL
#define OPEN_EXISTING_          3UL
#define INVALID_HANDLE_VALUE_   ((HANDLE)(LONG_PTR)-1)
#define SERIAL_LINE_CAPACITY    240
#define SERIAL_OPEN_ATTEMPTS    25
#define SERIAL_RETRY_DELAY_MS   4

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
    DWORD length = 0, written, index;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), text, length, &written, NULL);
    for (index = 0; index < length; index++) {
        g_serialLine[g_serialLineLength++] = text[index];
        if (text[index] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitUnsigned(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do {
        text[--position] = (char)('0' + value % 10);
        value /= 10;
    } while (value != 0);
    Emit(text + position);
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int index;
    text[0] = '0';
    text[1] = 'x';
    for (index = 0; index < 8; index++)
        text[2 + index] = digits[(value >> (28 - 4 * index)) & 0xF];
    text[10] = 0;
    Emit(text);
}

void VistaEhVerdict(int passed, const char *check)
{
    Emit(passed ? "VISTAEH: PASS " : "VISTAEH: FAIL ");
    Emit(check);
    Emit("\n");
    if (passed) g_passed++; else g_failed++;
}

void VistaEhInfo(const char *name, unsigned long value)
{
    Emit("VISTAEH: INFO ");
    Emit(name);
    Emit("=");
    EmitHex((DWORD)value);
    Emit("\n");
}

/*---------------------------------------------------------------------------
  routine() under __except (EXCEPTION_EXECUTE_HANDLER): TRUE and the code
  when an exception ended it (for the C++ parts).
---------------------------------------------------------------------------*/
#define EXCEPTION_EXECUTE_HANDLER_      1
#define EXCEPTION_CONTINUE_SEARCH_      0
#define EXCEPTION_CONTINUE_EXECUTION_   (-1)

int VistaEhGuardedCall(void (*routine)(void), unsigned long *exceptionCode)
{
    volatile int handled = 0;
    volatile unsigned long code = 0;
    __try {
        routine();
    } __except (EXCEPTION_EXECUTE_HANDLER_) {
        handled = 1;
        code = _exception_code();
    }
    *exceptionCode = code;
    return handled;
}

/*---------------------------------------------------------------------------
  The structured-exception checks: frames of vistaehtest_seh4.S.
---------------------------------------------------------------------------*/
#define CODE_EXCEPT         0xE0001001UL
#define CODE_GS             0xE0001007UL
#define CXX_EXCEPTION_CODE  0xE06D7363UL
#define STATUS_STACK_BUFFER_OVERRUN_ 0xC0000409UL

DWORD Seh4Except(void);
DWORD Seh4FinallyUnwind(void);
DWORD Seh4ContinueExecution(void);
DWORD Seh4ContinueSearch(void);
DWORD Seh4GlobalUnwind(void);
DWORD Seh4ExceptionInformation(void);
DWORD Seh4CxxObject(void);
DWORD Seh4WithGsCookie(void);
void  Seh4CorruptEhCookie(void);

/* The command-line argument that makes the program run the frame whose EH
   cookie is overwritten (in a second process of its own: it ends there). */
static const WCHAR kCorruptCookieArgument[] = { 'c','o','r','r','u','p','t','-','e','h','-','c','o','o','k','i','e',0 };

static BOOL CommandLineEndsWith(const WCHAR *argument)
{
    const WCHAR *commandLine = GetCommandLineW();
    SIZE_T lineLength = 0, argumentLength = 0;
    while (commandLine[lineLength] != 0) lineLength++;
    while (lineLength > 0 && commandLine[lineLength - 1] == ' ') lineLength--;
    while (argument[argumentLength] != 0) argumentLength++;
    if (lineLength < argumentLength) return FALSE;
    commandLine += lineLength - argumentLength;
    while (*argument != 0)
        if (*commandLine++ != *argument++) return FALSE;
    return TRUE;
}

/* The program again with the argument: its exit code. */
#define PROCESS_INFORMATION_WORDS   4
#define STARTUP_INFORMATION_BYTES   68
#define CHILD_WAIT_MILLISECONDS     60000UL
#define CHILD_DID_NOT_END           0xFFFFFFFFUL

static DWORD RunCorruptCookieChild(void)
{
    WCHAR modulePath[520];
    WCHAR commandLine[600];
    DWORD startupInformation[STARTUP_INFORMATION_BYTES / sizeof(DWORD)];
    HANDLE processInformation[PROCESS_INFORMATION_WORDS];
    DWORD exitCode = CHILD_DID_NOT_END, length, index, position = 0;

    length = GetModuleFileNameW(NULL, modulePath, 520);
    if (length == 0 || length >= 520) return CHILD_DID_NOT_END;
    commandLine[position++] = '"';
    for (index = 0; index < length; index++) commandLine[position++] = modulePath[index];
    commandLine[position++] = '"';
    commandLine[position++] = ' ';
    for (index = 0; kCorruptCookieArgument[index] != 0; index++) commandLine[position++] = kCorruptCookieArgument[index];
    commandLine[position] = 0;

    for (index = 0; index < STARTUP_INFORMATION_BYTES / sizeof(DWORD); index++) startupInformation[index] = 0;
    startupInformation[0] = STARTUP_INFORMATION_BYTES;
    if (!CreateProcessW(modulePath, commandLine, NULL, NULL, FALSE, 0, NULL, NULL, startupInformation,
                        processInformation))
        return CHILD_DID_NOT_END;
    if (WaitForSingleObject(processInformation[0], CHILD_WAIT_MILLISECONDS) == 0)
        GetExitCodeProcess(processInformation[0], &exitCode);
    else
        TerminateProcess(processInformation[0], CHILD_DID_NOT_END);
    CloseHandle(processInformation[1]);
    CloseHandle(processInformation[0]);
    return exitCode;
}

static void RunStructuredExceptionTests(void)
{
    DWORD result, exitCode;

    VistaEhVerdict(Seh4Except() == CODE_EXCEPT, "seh4-except");
    VistaEhVerdict(Seh4FinallyUnwind() == 3, "seh4-finally-unwind");
    VistaEhVerdict(Seh4ContinueExecution() == 0x11, "seh4-continue-execution");
    VistaEhVerdict(Seh4ContinueSearch() == 1, "seh4-continue-search");
    VistaEhVerdict(Seh4GlobalUnwind() == 0x11, "seh4-global-unwind");
    VistaEhVerdict(Seh4ExceptionInformation() == 1, "seh4-exception-information");
    CountedReset();
    result = Seh4CxxObject();
    VistaEhVerdict(result == CXX_EXCEPTION_CODE && CountedLive() == 0, "seh4-cxx-object");
    VistaEhVerdict(Seh4WithGsCookie() == CODE_GS, "seh4-gs-cookie");
    exitCode = RunCorruptCookieChild();
    VistaEhVerdict(exitCode == STATUS_STACK_BUFFER_OVERRUN_, "seh4-cookie-check");
    if (exitCode != STATUS_STACK_BUFFER_OVERRUN_)
        VistaEhInfo("cookie-check-exit-code", exitCode);
}

/*---------------------------------------------------------------------------
  The rest of what the augmented msvcrt.dll publishes from ExMsvcrt for a
  program built for Vista: every name there, and three of the bounds-checked
  functions called through the program's imports.
---------------------------------------------------------------------------*/
static const char *const kVistaRuntimeNames[] = {
    "__CxxFrameHandler3", "__CxxFrameHandler2", "_except_handler4_common", "_local_unwind4",
    "_seh_longjmp_unwind4", "__DestructExceptionObject", "__uncaught_exception", "__CxxExceptionFilter",
    "__CxxRegisterExceptionObject", "__CxxUnregisterExceptionObject", "__CxxDetectRethrow",
    "__CxxQueryExceptionSize", "__CxxCallUnwindDtor", "__CxxCallUnwindDelDtor", "__CxxCallUnwindVecDtor",
    "??0bad_cast@@AAE@PBQBD@Z", "??0bad_cast@@QAE@PBD@Z", "??_Fbad_cast@@QAEXXZ", "??_Fbad_typeid@@QAEXXZ",
    "??0exception@@QAE@ABQBDH@Z", "_ftol2", "_ftol2_sse", "_ftol2_sse_excpt", "_invalid_parameter", "strnlen",
    "memcpy_s", "strcpy_s", "wcscpy_s", "strcat_s", "wcscat_s", "strncpy_s", "wcsncpy_s", "wcsncat_s",
    "_wsplitpath_s", "_wmakepath_s", "sprintf_s", "vsprintf_s", "swprintf_s", "vswprintf_s", "_snwprintf_s",
    "_vsnwprintf_s",
};

#define ERANGE_ 34

static BOOL WideEqual(const WCHAR *first, const char *second)
{
    while (*first == (WCHAR)(unsigned char)*second) {
        if (*first == 0) return TRUE;
        first++;
        second++;
    }
    return FALSE;
}

static BOOL NarrowEqual(const char *first, const char *second)
{
    while (*first == *second) {
        if (*first == 0) return TRUE;
        first++;
        second++;
    }
    return FALSE;
}

static void RunRuntimeTests(void)
{
    static const WCHAR runtimeName[] = { 'm','s','v','c','r','t','.','d','l','l',0 };
    /* Only split into its parts by _wsplitpath_s, never opened: any drive letter
       serves, the machine's own drives and Windows folder play no part. */
    static const WCHAR samplePath[] = { 'C',':','\\','d','i','r','\\','f','i','l','e','.','e','x','t',0 };
    HMODULE runtime = GetModuleHandleW(runtimeName);
    char buffer[16], small[4];
    WCHAR drive[3], directory[16], name[16], extension[8];
    unsigned int index;
    int missing = 0, result;

    for (index = 0; index < sizeof(kVistaRuntimeNames) / sizeof(kVistaRuntimeNames[0]); index++) {
        if (runtime == NULL || GetProcAddress(runtime, kVistaRuntimeNames[index]) == NULL) {
            Emit("VISTAEH: INFO missing ");
            Emit(kVistaRuntimeNames[index]);
            Emit("\n");
            missing++;
        }
    }
    VistaEhVerdict(runtime != NULL && missing == 0, "crt-exports");

    result = sprintf_s(buffer, sizeof(buffer), "%d-%s", 42, "x");
    VistaEhVerdict(result == 4 && NarrowEqual(buffer, "42-x"), "crt-sprintf-s");

    small[0] = 'z';
    result = strcpy_s(small, sizeof(small), "abcdef");
    VistaEhVerdict(result == ERANGE_ && small[0] == 0, "crt-strcpy-s-range");

    result = _wsplitpath_s(samplePath, drive, 3, directory, 16, name, 16, extension, 8);
    VistaEhVerdict(result == 0 && WideEqual(drive, "C:") && WideEqual(directory, "\\dir\\") &&
                       WideEqual(name, "file") && WideEqual(extension, ".ext"),
                   "crt-wsplitpath-s");
}

/*---------------------------------------------------------------------------
  Entry point.
---------------------------------------------------------------------------*/
void __cdecl start(void)
{
    VistaEhInitializeSecurityCookie();

    if (CommandLineEndsWith(kCorruptCookieArgument)) {
        Seh4CorruptEhCookie();                 /* ends the process          */
        ExitProcess(1);                        /* not reached when it works */
    }

    RunRuntimeTests();
    RunStructuredExceptionTests();
    RunCxxTests();
    RunAsyncCxxTests();

    Emit("VISTAEH: RESULT pass=");
    EmitUnsigned((DWORD)g_passed);
    Emit(" fail=");
    EmitUnsigned((DWORD)g_failed);
    Emit("\n");
    ExitProcess((UINT)g_failed);
}
