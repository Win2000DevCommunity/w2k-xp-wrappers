/*===========================================================================
  testkit.h -- what the on-target tests without a C runtime have in common:
               their output, their verdicts, a few helpers.

  A test defines its name first:

      #define TEST_NAME "HIVEUNL"
      #include "testkit.h"

  Output: "HIVEUNL: PASS|FAIL|INFO <part>: <what> <value>" on the console and on
  COM1, where the harness reads it, and "HIVEUNL: RESULT pass=<n> fail=<m>" at the
  end (TestResult, which also gives the exit code: the number of failures).
===========================================================================*/
#ifndef TESTKIT_H
#define TESTKIT_H

#include "excore.h"

#define TEST_LINE_BYTES         400u
#define TEST_PATH_CHARACTERS    300u

#define GENERIC_READ_           0x80000000UL
#define GENERIC_WRITE_          0x40000000UL
#define DELETE_                 0x00010000UL
#define FILE_SHARE_ALL_         0x00000007UL
#define CREATE_ALWAYS_          2UL
#define OPEN_EXISTING_          3UL
#define WAIT_OBJECT_0_          0UL
#define WAIT_TIMEOUT_           258UL
#define INFINITE_               0xFFFFFFFFUL

typedef struct { DWORD Size; LPWSTR Reserved, Desktop, Title; DWORD Numbers[7]; DWORD Flags; WORD Show, More; PVOID Bytes; HANDLE Std[3]; }
    TEST_STARTUP;                                               /* STARTUPINFOW        */
typedef struct { HANDLE Process, Thread; DWORD ProcessId, ThreadId; } TEST_STARTED;      /* PROCESS_INFORMATION */

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, DWORD *, PVOID);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, DWORD *, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD, const HANDLE *, BOOL, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, DWORD (WINAPI *)(PVOID), PVOID, DWORD, DWORD *);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE, DWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, DWORD *);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR, TEST_STARTUP *,
                                                    TEST_STARTED *);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
__declspec(dllimport) LONG    WINAPI InterlockedExchangeAdd(LONG volatile *, LONG);

static LONG volatile g_testsPassed, g_testsFailed;

/* The compiler calls them, too: there is no C runtime. */
void *memset(void *destination, int value, SIZE_T bytes)
{
    BYTE *at = (BYTE *)destination;
    while (bytes-- != 0) *at++ = (BYTE)value;
    return destination;
}

void *memcpy(void *destination, const void *source, SIZE_T bytes)
{
    BYTE *to = (BYTE *)destination;
    const BYTE *from = (const BYTE *)source;
    while (bytes-- != 0) *to++ = *from++;
    return destination;
}

static __inline char *PutText(char *at, const char *text) { while (*text != 0) *at++ = *text++; *at = 0; return at; }
static __inline char *PutNumber(char *at, DWORD number, DWORD base)
{
    char digits[12];
    int  count = 0;
    do digits[count++] = "0123456789ABCDEF"[number % base]; while ((number /= base) != 0);
    while (count > 0) *at++ = digits[--count];
    *at = 0;
    return at;
}
/* ASCII as it is, another character as its number. */
static __inline char *PutWide(char *at, LPCWSTR text, SIZE_T characters)
{
    for (; characters-- != 0 && *text != 0; text++) {
        if (*text >= ' ' && *text < 0x7F) *at++ = (char)*text;
        else { *at++ = '<'; at = PutNumber(at, *text, 16); *at++ = '>'; }
    }
    *at = 0;
    return at;
}

static void Say(const char *line)
{
    DWORD  written, length = 0;
    int    attempt;
    HANDLE port;
    while (line[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), line, length, &written, NULL);
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) {
            WriteFile(port, line, length, &written, NULL);
            CloseHandle(port);
            return;
        }
        Sleep(20);
    }
}

/* A number below 100000 in decimal, a larger one -- a status -- in hexadecimal. */
static __inline char *PutValue(char *at, DWORD value)
{
    return value < 100000 ? PutNumber(at, value, 10) : PutNumber(PutText(at, "0x"), value, 16);
}

static void Line(const char *verdict, const char *part, const char *what, DWORD value)
{
    char line[TEST_LINE_BYTES], *at = PutText(line, TEST_NAME ": ");
    at = PutText(PutText(PutText(PutText(at, verdict), " "), part), ": ");
    PutText(PutValue(PutText(PutText(at, what), " "), value), "\r\n");
    Say(line);
}

static __inline void Info(const char *part, const char *what, DWORD value) { Line("INFO", part, what, value); }

static __inline BOOL NoteCheck(BOOL isRight, const char *part, const char *what, DWORD value)
{
    InterlockedIncrement(isRight ? &g_testsPassed : &g_testsFailed);
    Line(isRight ? "PASS" : "FAIL", part, what, value);
    return isRight;
}

/* The condition comes first, then the value, which is often the last error or the time of what the
   condition did: a function's arguments would be looked at in the other order. */
#define Check(isRight, part, what, value) \
    __extension__({ BOOL wasRight_ = (isRight); NoteCheck(wasRight_, part, what, (DWORD)(value)); })

/* The value has to be the expected one; a wrong one is shown with it. */
static __inline BOOL CheckValue(DWORD value, DWORD expected, const char *part, const char *what)
{
    char text[TEST_LINE_BYTES];
    if (value == expected) return Check(TRUE, part, what, value);
    PutText(PutValue(PutText(PutText(text, what), " (expected "), expected), ") is");
    return Check(FALSE, part, text, value);
}

static __inline DWORD TestResult(void)
{
    char line[TEST_LINE_BYTES], *at = PutNumber(PutText(line, TEST_NAME ": RESULT pass="), (DWORD)g_testsPassed, 10);
    PutText(PutNumber(PutText(at, " fail="), (DWORD)g_testsFailed, 10), "\r\n");
    Say(line);
    return (DWORD)g_testsFailed;
}

static __inline SIZE_T WideLength(LPCWSTR text) { SIZE_T length = 0; while (text[length] != 0) length++; return length; }
static __inline void AppendWide(LPWSTR text, LPCWSTR more)
{
    while (*text != 0) text++;
    while ((*text++ = *more++) != 0) { }
}
static __inline void AppendWideNumber(LPWSTR text, DWORD number)
{
    char digits[12];
    SIZE_T index;
    PutNumber(digits, number, 10);
    while (*text != 0) text++;
    for (index = 0; digits[index] != 0; index++) *text++ = (WCHAR)digits[index];
    *text = 0;
}
static __inline BOOL IsSameWide(LPCWSTR first, LPCWSTR second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

/* The command line behind the program's own name. */
static __inline LPCWSTR TestArguments(void)
{
    LPCWSTR at = GetCommandLineW();
    BOOL isQuoted = FALSE;
    for (; *at != 0 && (isQuoted || (*at != ' ' && *at != '\t')); at++)
        if (*at == '"') isQuoted = !isQuoted;
    while (*at == ' ' || *at == '\t') at++;
    return at;
}
static __inline DWORD WideToNumber(LPCWSTR text)
{
    DWORD number = 0;
    while (*text == ' ') text++;
    while (*text >= '0' && *text <= '9') number = number * 10 + (DWORD)(*text++ - '0');
    return number;
}

/* This program again, with other arguments; NULL when it does not start. */
static __inline HANDLE StartMyself(LPCWSTR arguments)
{
    WCHAR command[2 * TEST_PATH_CHARACTERS];
    TEST_STARTUP startup;
    TEST_STARTED started;
    memset(&startup, 0, sizeof(startup));
    startup.Size = sizeof(startup);
    command[0] = '"';
    GetModuleFileNameW(NULL, command + 1, TEST_PATH_CHARACTERS);
    AppendWide(command, L"\" ");
    AppendWide(command, arguments);
    if (!CreateProcessW(NULL, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &started)) return NULL;
    CloseHandle(started.Thread);
    return started.Process;
}

/* A routine of a DLL that is loaded for it; its absence is a failure of its own. */
static __inline FARPROC Routine(LPCWSTR dll, LPCSTR name)
{
    HMODULE module = GetModuleHandleW(dll);
    FARPROC routine;
    if (module == NULL) module = LoadLibraryW(dll);
    routine = module != NULL ? GetProcAddress(module, name) : NULL;
    if (routine == NULL) Check(FALSE, "exports", name, GetLastError());
    return routine;
}

static __inline BOOL IsSameName(LPCWSTR first, LPCWSTR second)
{
    for (; *first != 0; first++, second++) {
        WCHAR a = *first, b = *second;
        if (a >= 'A' && a <= 'Z') a += 'a' - 'A';
        if (b >= 'A' && b <= 'Z') b += 'a' - 'A';
        if (a != b) return FALSE;
    }
    return *second == 0;
}

/* The handles of all running programs of this name, 0 when none runs. */
static __inline DWORD HandlesOfPrograms(LPCWSTR name)
{
    typedef LONG (WINAPI *NT_QUERY_SYSTEM_INFORMATION)(DWORD informationClass, PVOID information, DWORD bytes, DWORD *needed);
    NT_QUERY_SYSTEM_INFORMATION query = (NT_QUERY_SYSTEM_INFORMATION)Routine(L"ntdll.dll", "NtQuerySystemInformation");
    DWORD bytes = 512 * 1024, needed, handles = 0;
    BYTE *data = (BYTE *)HeapAlloc(GetProcessHeap(), 0, bytes), *at = data;

    if (data != NULL && query != NULL && query(5 /* SystemProcessInformation */, data, bytes, &needed) >= 0) {
        for (;;) {
            LPCWSTR image = *(LPCWSTR *)(at + 0x3C);
            if (image != NULL && IsSameName(image, name)) handles += *(DWORD *)(at + 0x4C);
            if (*(DWORD *)at == 0) break;
            at += *(DWORD *)at;
        }
    }
    if (data != NULL) HeapFree(GetProcessHeap(), 0, data);
    return handles;
}

#endif /* TESTKIT_H */
