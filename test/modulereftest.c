/*===========================================================================
  modulereftest.c -- MODREF.EXE: references to DLLs (GetModuleHandleEx and
                     ntdll's LdrAddRefDll), and DLLs that come and go while
                     other threads use the loader.

  WHY
  ---
  A reference to a DLL counts for everything the DLL imports, too, and
  FreeLibrary takes all of it away again: a reference that is counted in another
  way than FreeLibrary counts unloads a DLL that somebody still uses, or keeps it
  for ever. The C runtime of Visual C++ 2015 and later takes one for every
  thread. And ExWrapper looks into some of Windows 2000's DLLs each time the
  program has loaded one (modules/exkernel/exkernel_moduleparts.c,
  exkernel_shutdown.c), while another thread may be unloading them.

  WHAT
  ----
    questions   what GetModuleHandleEx refuses, with which error; the program
                itself, a name, an address in a module and in none; the W and the
                A form;
    references  every one of them needs its FreeLibrary, and no other: the DLL
                and what it imports stay until the last one, and are gone then;
                for LdrAddRefDll the same; a DLL whose file has got another name
                meanwhile; a thread that acts for a client who lets it open
                nothing;
    pinned      (in a process of its own) a DLL that no FreeLibrary unloads;
    threads     one thread loads and frees four DLLs that ExWrapper looks into,
                one takes references to them and uses them, two load and free
                others; at the end the program has none of them that it did not
                have before.

  The same answers on Windows XP SP3 and on Windows 2000 with ExWrapper.

  Usage:  MODREF [SECONDS]      SECONDS: how long the threads work (20)
  The program starts itself with "/pin". Output: "MODREF: PASS|FAIL|INFO ..." on
  the console and COM1, "MODREF: RESULT pass=<n> fail=<m>" at the end. Exit code:
  the number of failed checks.
===========================================================================*/
#include "excore.h"

#define LINE_BYTES              300u
#define PATH_CHARACTERS         300u
#define LONG_NAME_CHARACTERS    300u

#define GENERIC_WRITE_          0x40000000UL
#define OPEN_EXISTING_          3UL
#define TOKEN_DUPLICATE_        0x0002UL
#define TOKEN_IMPERSONATE_      0x0004UL
#define TOKEN_QUERY_            0x0008UL
#define TOKEN_IMPERSONATION_    2               /* TOKEN_TYPE */
#define SECURITY_IDENTIFICATION 1
#define WAIT_MS                 60000u

#define PIN                     1u              /* GET_MODULE_HANDLE_EX_FLAG_... */
#define UNCHANGED_REFCOUNT      2u
#define FROM_ADDRESS            4u

#define ERROR_INVALID_PARAMETER_    87u
#define ERROR_MOD_NOT_FOUND_        126u
#define ERROR_FILENAME_EXCED_RANGE_ 206u
#define STATUS_INVALID_PARAMETER_   0xC000000DuL

#define NOTHING                 ((HMODULE)(ULONG_PTR)0x12345678u)

typedef struct { DWORD Size; LPWSTR Reserved, Desktop, Title; DWORD Numbers[7]; DWORD Flags; WORD Show, More; PVOID Bytes; HANDLE Std[3]; } STARTUP;
typedef struct { HANDLE Process, Thread; DWORD ProcessId, ThreadId; } STARTED;
typedef struct { DWORD Code, Flags; PVOID Next, Address; } FAULT;
typedef struct { const FAULT *Fault; PVOID Context; } FAULT_POINTERS;

typedef BOOL (WINAPI *GET_MODULE_HANDLE_EX_W)(DWORD flags, LPCWSTR nameOrAddress, HMODULE *module);
typedef BOOL (WINAPI *GET_MODULE_HANDLE_EX_A)(DWORD flags, LPCSTR nameOrAddress, HMODULE *module);
typedef LONG (WINAPI *LDR_ADD_REF_DLL)(ULONG flags, PVOID module);

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, DWORD *, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI MoveFileW(LPCWSTR, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE, DWORD, PVOID);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, DWORD (WINAPI *)(PVOID), PVOID, DWORD, DWORD *);
__declspec(dllimport) BOOL    WINAPI SwitchToThread(void);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, DWORD *);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR, STARTUP *, STARTED *);
__declspec(dllimport) PVOID   WINAPI SetUnhandledExceptionFilter(LONG (WINAPI *)(const FAULT_POINTERS *));
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
__declspec(dllimport) BOOL    WINAPI DuplicateTokenEx(HANDLE, DWORD, PVOID, int level, int type, HANDLE *);
__declspec(dllimport) BOOL    WINAPI SetThreadToken(HANDLE *, HANDLE);
__declspec(dllimport) BOOL    WINAPI RevertToSelf(void);
/* A program with user32.dll: ExWrapper's loader layer works in those. */
__declspec(dllimport) int     WINAPI GetSystemMetrics(int);

static GET_MODULE_HANDLE_EX_W g_getModuleHandleExW;
static GET_MODULE_HANDLE_EX_A g_getModuleHandleExA;
static LDR_ADD_REF_DLL        g_ldrAddRefDll;

/* A DLL that the program does not have, and one that it imports; on both systems. */
#define THE_DLL_A               "avifil32.dll"
#define THE_DLL                 L"avifil32.dll"
#define ITS_ROUTINE             "AVIFileInit"
#define ITS_IMPORT              L"msvfw32.dll"

/*---------------------------------------------------------------------------
  Output.
---------------------------------------------------------------------------*/
static int g_passed, g_failed;

static char *PutText(char *at, const char *text) { while (*text != 0) *at++ = *text++; *at = 0; return at; }
static char *PutNumber(char *at, DWORD number, DWORD base)
{
    char digits[12];
    int  count = 0;
    do digits[count++] = "0123456789ABCDEF"[number % base]; while ((number /= base) != 0);
    while (count > 0) *at++ = digits[--count];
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

static void Line(const char *verdict, const char *part, const char *what, DWORD value)
{
    char line[LINE_BYTES], *at = PutText(line, "MODREF: ");
    at = PutText(PutText(PutText(PutText(at, verdict), " "), part), ": ");
    PutText(PutNumber(PutText(PutText(at, what), " "), value, 10), "\r\n");
    Say(line);
}

static void Check(BOOL isRight, const char *part, const char *what, DWORD value)
{
    if (isRight) g_passed++;
    else g_failed++;
    Line(isRight ? "PASS" : "FAIL", part, what, value);
}

/* The compiler calls it, too: there is no C runtime. */
void *memset(void *destination, int value, SIZE_T bytes)
{
    BYTE *at = (BYTE *)destination;
    while (bytes-- != 0) *at++ = (BYTE)value;
    return destination;
}

static void Append(LPWSTR text, LPCWSTR more)
{
    while (*text != 0) text++;
    while ((*text++ = *more++) != 0) { }
}

static BOOL IsHere(LPCWSTR name) { return GetModuleHandleW(name) != NULL; }

/* A thread has used a DLL that is gone: the program ends here. */
static LONG WINAPI OnFault(const FAULT_POINTERS *pointers)
{
    char line[LINE_BYTES], *at = PutText(line, "MODREF: FAIL fault: ");
    at = PutNumber(at, pointers->Fault->Code, 16);
    PutText(PutNumber(PutText(at, " at "), (DWORD)(ULONG_PTR)pointers->Fault->Address, 16), "\r\n");
    Say(line);
    ExitProcess(99);
    return 0;
}

/*---------------------------------------------------------------------------
  Questions.
---------------------------------------------------------------------------*/
static void CheckAnswer(BOOL isTrue, HMODULE module, HMODULE expected, DWORD error, DWORD expectedError, const char *what)
{
    if (expectedError == 0) Check(isTrue && module == expected, "questions", what, isTrue ? 0 : error);
    else                    Check(!isTrue && module == NULL && error == expectedError, "questions", what, isTrue ? 0 : error);
}

static void AskW(DWORD flags, LPCVOID nameOrAddress, HMODULE expected, DWORD expectedError, const char *what)
{
    HMODULE module = NOTHING;
    BOOL isTrue;
    SetLastError(0);
    isTrue = g_getModuleHandleExW(flags, (LPCWSTR)nameOrAddress, &module);
    CheckAnswer(isTrue, module, expected, GetLastError(), expectedError, what);
}

static void AskA(DWORD flags, LPCVOID nameOrAddress, HMODULE expected, DWORD expectedError, const char *what)
{
    HMODULE module = NOTHING;
    BOOL isTrue;
    SetLastError(0);
    isTrue = g_getModuleHandleExA(flags, (LPCSTR)nameOrAddress, &module);
    CheckAnswer(isTrue, module, expected, GetLastError(), expectedError, what);
}

static void Questions(void)
{
    HMODULE program = GetModuleHandleW(NULL), kernel32 = GetModuleHandleW(L"kernel32.dll");
    PVOID   memory = HeapAlloc(GetProcessHeap(), 0, 100);
    char    longName[LONG_NAME_CHARACTERS + 1];
    int     onTheStack = 0, i;
    DWORD   error;
    BOOL    isTrue;

    AskW(8, L"kernel32.dll", NULL, ERROR_INVALID_PARAMETER_, "a flag there is none of");
    AskW(PIN | UNCHANGED_REFCOUNT, L"kernel32.dll", NULL, ERROR_INVALID_PARAMETER_, "pinned and unchanged");
    AskW(FROM_ADDRESS, NULL, NULL, ERROR_INVALID_PARAMETER_, "no address");
    SetLastError(0);
    isTrue = g_getModuleHandleExW(0, L"kernel32.dll", NULL);
    error = GetLastError();
    Check(!isTrue && error == ERROR_INVALID_PARAMETER_, "questions", "no room for the answer", error);

    AskW(0, NULL, program, 0, "no name: the program");
    AskW(PIN, NULL, program, 0, "no name, pinned");
    AskA(UNCHANGED_REFCOUNT, NULL, program, 0, "no name (A)");
    AskW(0, L"kernel32.dll", kernel32, 0, "a name");
    AskW(0, L"KERNEL32", kernel32, 0, "a name without its end");
    AskA(0, "kernel32.dll", kernel32, 0, "a name (A)");
    AskW(0, L"no such.dll", NULL, ERROR_MOD_NOT_FOUND_, "a name there is none of");
    AskA(0, "no such.dll", NULL, ERROR_MOD_NOT_FOUND_, "a name there is none of (A)");

    AskW(FROM_ADDRESS, (LPCVOID)(ULONG_PTR)Questions, program, 0, "an address in the program");
    AskW(FROM_ADDRESS, (const BYTE *)kernel32 + 0x2000, kernel32, 0, "an address in kernel32");
    AskA(FROM_ADDRESS, (const BYTE *)kernel32 + 0x2000, kernel32, 0, "an address in kernel32 (A)");
    AskW(FROM_ADDRESS | UNCHANGED_REFCOUNT, memory, NULL, ERROR_MOD_NOT_FOUND_, "an address on the heap");
    AskW(FROM_ADDRESS, memory, NULL, ERROR_MOD_NOT_FOUND_, "an address on the heap, with a reference");
    AskW(FROM_ADDRESS, &onTheStack, NULL, ERROR_MOD_NOT_FOUND_, "an address on the stack");
    AskA(FROM_ADDRESS, (LPCVOID)(ULONG_PTR)0x10u, NULL, ERROR_MOD_NOT_FOUND_, "an address where there is nothing (A)");

    for (i = 0; i < (int)LONG_NAME_CHARACTERS; i++) longName[i] = 'x';
    longName[LONG_NAME_CHARACTERS] = 0;
    AskA(0, longName, NULL, ERROR_FILENAME_EXCED_RANGE_, "a name that is too long (A)");
    HeapFree(GetProcessHeap(), 0, memory);
}

/*---------------------------------------------------------------------------
  References.
---------------------------------------------------------------------------*/
/* `references` are there: the DLL goes with the last one, and its import with it. */
static void LetGo(HMODULE module, LPCWSTR name, int references, const char *what)
{
    BOOL isRight = TRUE;
    int  i;
    for (i = 1; i < references; i++)
        isRight = FreeLibrary(module) && GetModuleHandleW(name) == module && IsHere(ITS_IMPORT) && isRight;
    Check(isRight, "references", what, (DWORD)references);
    FreeLibrary(module);
    Check(!IsHere(name) && !IsHere(ITS_IMPORT), "references", "... and gone with the last one", (DWORD)references);
    for (i = 0; i < 20 && IsHere(name); i++) FreeLibrary(module);                   /* for the next check */
}

static void References(void)
{
    HMODULE first, import, module = NULL;
    FARPROC routine;
    LONG    status;
    BOOL    isRight;

    Check(!IsHere(THE_DLL) && !IsHere(ITS_IMPORT), "references", "the program does not have the DLL", 0);
    first = LoadLibraryW(THE_DLL);
    Check(first != NULL && IsHere(ITS_IMPORT), "references", "LoadLibrary brings it and its import", GetLastError());
    if (first == NULL) return;
    LetGo(first, THE_DLL, 1, "LoadLibrary once");

    first = LoadLibraryW(THE_DLL);
    isRight = g_getModuleHandleExW(0, THE_DLL, &module) && module == first;
    LetGo(first, THE_DLL, 2, isRight ? "LoadLibrary and GetModuleHandleEx" : "GetModuleHandleEx FAILED");

    first = LoadLibraryW(THE_DLL);
    routine = GetProcAddress(first, ITS_ROUTINE);
    isRight = routine != NULL && g_getModuleHandleExW(0, THE_DLL, &module) && g_getModuleHandleExA(0, THE_DLL_A, &module) &&
              g_getModuleHandleExW(FROM_ADDRESS, (LPCWSTR)(ULONG_PTR)routine, &module) &&
              g_getModuleHandleExA(FROM_ADDRESS, (LPCSTR)(ULONG_PTR)routine, &module) &&
              g_getModuleHandleExW(UNCHANGED_REFCOUNT, THE_DLL, &module) && LoadLibraryW(THE_DLL) == first;
    LetGo(first, THE_DLL, 6, isRight ? "every kind, and one that changes nothing" : "every kind FAILED");

    /* Somebody has the import alone, too. */
    import = LoadLibraryW(ITS_IMPORT);
    first = LoadLibraryW(THE_DLL);
    isRight = g_getModuleHandleExW(0, THE_DLL, &module);
    FreeLibrary(first);
    FreeLibrary(first);
    Check(isRight && !IsHere(THE_DLL) && IsHere(ITS_IMPORT), "references", "the import stays for who has it alone", 0);
    FreeLibrary(import);
    Check(!IsHere(ITS_IMPORT), "references", "... and goes with that one", 0);
    while (IsHere(ITS_IMPORT) && FreeLibrary(import)) { }

    if (g_ldrAddRefDll == NULL) return;
    first = LoadLibraryW(THE_DLL);
    status = g_ldrAddRefDll(0, first);
    LetGo(first, THE_DLL, 2, status == 0 ? "LoadLibrary and LdrAddRefDll" : "LdrAddRefDll FAILED");
    status = g_ldrAddRefDll(2, GetModuleHandleW(L"kernel32.dll"));
    Check((DWORD)status == STATUS_INVALID_PARAMETER_, "references", "LdrAddRefDll with a flag there is none of", (DWORD)status);
    status = g_ldrAddRefDll(0, (PVOID)(ULONG_PTR)0x20000u);
    Check((DWORD)status == STATUS_INVALID_PARAMETER_, "references", "LdrAddRefDll for what is no module", (DWORD)status);
}

/* The DLL's file gets another name while the program has it, as updaters do. */
static void RenamedFile(void)
{
    WCHAR   original[PATH_CHARACTERS], copy[PATH_CHARACTERS], renamed[PATH_CHARACTERS];
    HMODULE first, module = NULL;
    BOOL    isRight;

    GetSystemDirectoryW(original, 200);
    Append(original, L"\\" THE_DLL);
    GetTempPathW(200, copy);
    GetTempPathW(200, renamed);
    Append(copy, L"MODREF1.DLL");
    Append(renamed, L"MODREF2.DLL");
    DeleteFileW(renamed);
    if (!CopyFileW(original, copy, FALSE) || (first = LoadLibraryW(copy)) == NULL || !MoveFileW(copy, renamed)) {
        Check(FALSE, "references", "a copy of the DLL could not be used", GetLastError());
        return;
    }
    isRight = g_getModuleHandleExW(0, L"MODREF1.DLL", &module) && module == first;
    LetGo(first, L"MODREF1.DLL", 2, isRight ? "a DLL whose file has another name now" : "renamed file FAILED");
    DeleteFileW(renamed);
}

/* The thread acts for a client at "identification": it can open no file. */
static void ForAClient(void)
{
    HANDLE  own, token = NULL;
    HMODULE first = LoadLibraryW(THE_DLL), module = NULL;
    BOOL    isActing, isRight;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE_ | TOKEN_QUERY_, &own)) own = NULL;
    isActing = own != NULL && DuplicateTokenEx(own, TOKEN_QUERY_ | TOKEN_IMPERSONATE_, NULL, SECURITY_IDENTIFICATION,
                                               TOKEN_IMPERSONATION_, &token) && SetThreadToken(NULL, token);
    isRight = g_getModuleHandleExW(0, THE_DLL, &module) && module == first;
    RevertToSelf();
    Check(isActing, "references", "the thread acts for a client", 0);
    LetGo(first, THE_DLL, 2, isRight ? "a reference taken for a client" : "for a client FAILED");
    if (token != NULL) CloseHandle(token);
    if (own != NULL) CloseHandle(own);
}

/*---------------------------------------------------------------------------
  Pinned. In a process of its own: bit 0 for the DLL, bit 1 for its import.
---------------------------------------------------------------------------*/
static DWORD Pinned(BOOL byNtdll)
{
    HMODULE first = LoadLibraryW(THE_DLL), module = NULL;
    int i;
    if (first == NULL || (byNtdll ? g_ldrAddRefDll(1, first) != 0 : !g_getModuleHandleExW(PIN, THE_DLL, &module))) return 100;
    for (i = 0; i < 20; i++) FreeLibrary(first);
    return (GetModuleHandleW(THE_DLL) == first ? 1u : 0u) + (IsHere(ITS_IMPORT) ? 2u : 0u);
}

static void AskNewProcess(LPCWSTR option, const char *what)
{
    WCHAR   command[PATH_CHARACTERS] = { 0 };
    STARTUP startup;
    STARTED started;
    DWORD   answer = 0;

    memset(&startup, 0, sizeof(startup));
    startup.Size = sizeof(startup);
    Append(command, L"\"");
    GetModuleFileNameW(NULL, command + 1, 250);
    Append(command, L"\" ");
    Append(command, option);
    if (CreateProcessW(NULL, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &started)) {
        WaitForSingleObject(started.Process, WAIT_MS);
        GetExitCodeProcess(started.Process, &answer);
        CloseHandle(started.Process);
        CloseHandle(started.Thread);
    }
    Check(answer == 3, "pinned", what, answer);
}

/*---------------------------------------------------------------------------
  The program's DLLs with the loader's counts, for who looks for a fault.
---------------------------------------------------------------------------*/
typedef struct _MODULE_ENTRY {                  /* LDR_DATA_TABLE_ENTRY */
    struct _MODULE_ENTRY *Next, *Previous;
    PVOID Links[4], Base, Start;
    ULONG Bytes;
    WORD  FullBytes, FullRoom;
    PVOID Full;
    WORD  NameBytes, NameRoom;
    const WCHAR *Name;
    ULONG Flags;
    WORD  Users, TlsIndex;
} MODULE_ENTRY;

static void ListModules(const char *when)
{
    const BYTE *processBlock;
    const MODULE_ENTRY *head, *entry;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(processBlock));
    head = (const MODULE_ENTRY *)(*(const BYTE *const *)(processBlock + 0x0C) + 0x0C);
    for (entry = head->Next; entry != head; entry = entry->Next) {
        char name[40];
        DWORD i;
        for (i = 0; i < entry->NameBytes / sizeof(WCHAR) && i < sizeof(name) - 1; i++) name[i] = (char)entry->Name[i];
        name[i] = 0;
        if (entry->Users != 0xFFFF) Line("INFO", when, name, entry->Users);
    }
}

/*---------------------------------------------------------------------------
  Threads.
---------------------------------------------------------------------------*/
static const LPCWSTR kLookedInto[] = { L"mlang.dll", L"msi.dll", L"secur32.dll", L"comctl32.dll" };
#define THOSE_THAT_GO  0x7u     /* not comctl32.dll: a user of it stays behind on every Windows 2000 when
                                   mlang.dll has come and gone */
static const LPCWSTR kOthers[]     = { L"version.dll", L"lz32.dll", L"mscms.dll", L"msacm32.dll" };
#define DLLS_OF_A_KIND 4
static LONG volatile g_isOver;
static DWORD g_rounds[4];

/* Loads a DLL and lets it go again at once. */
static DWORD WINAPI ComeAndGo(PVOID unused)
{
    (void)unused;
    while (!g_isOver) {
        HMODULE module = LoadLibraryW(kLookedInto[g_rounds[0]++ % DLLS_OF_A_KIND]);
        if (g_rounds[0] % 3 == 0) SwitchToThread();
        if (module != NULL) FreeLibrary(module);
    }
    return 0;
}

/* Takes a reference to one of them, if it is there, and uses it. */
static DWORD WINAPI TakeReferences(PVOID unused)
{
    (void)unused;
    while (!g_isOver) {
        HMODULE module = NULL;
        if (g_getModuleHandleExW(0, kLookedInto[g_rounds[1]++ % DLLS_OF_A_KIND], &module)) {
            if (*(const volatile WORD *)module != 0x5A4D /* "MZ" */) g_isOver = 2;
            FreeLibrary(module);
        }
        if (g_rounds[1] % 5 == 0) SwitchToThread();
    }
    return 0;
}

/* Loads something else: after each one ExWrapper looks at all four. */
static DWORD WINAPI LoadOthers(PVOID which)
{
    DWORD *rounds = &g_rounds[(ULONG_PTR)which];
    while (!g_isOver) {
        HMODULE module = LoadLibraryW(kOthers[(*rounds)++ % DLLS_OF_A_KIND]);
        if (module != NULL) FreeLibrary(module);
    }
    return 0;
}

static void Threads(DWORD seconds)
{
    static DWORD (WINAPI *const kWork[4])(PVOID) = { ComeAndGo, TakeReferences, LoadOthers, LoadOthers };
    HANDLE threads[4];
    DWORD  before = 0, after = 0, i, identifier;
    BOOL   areThrough = TRUE;

    for (i = 0; i < DLLS_OF_A_KIND; i++) if (IsHere(kLookedInto[i])) before |= 1u << i;
    for (i = 0; i < 4; i++) threads[i] = CreateThread(NULL, 0, kWork[i], (PVOID)(ULONG_PTR)i, 0, &identifier);
    for (i = 0; i < seconds && !g_isOver; i++) Sleep(1000);
    Check(g_isOver == 0, "threads", "every handle was one of a DLL that is there", (DWORD)g_isOver);
    g_isOver = 1;
    for (i = 0; i < 4; i++) {
        areThrough = WaitForSingleObject(threads[i], WAIT_MS) == 0 && areThrough;
        CloseHandle(threads[i]);
    }
    Check(areThrough, "threads", "all four came to their end", 0);
    for (i = 0; i < DLLS_OF_A_KIND; i++) if (IsHere(kLookedInto[i])) after |= 1u << i;
    Check((before & THOSE_THAT_GO) == (after & THOSE_THAT_GO), "threads", "the program has the DLLs it had before", after);
    if (((before ^ after) & THOSE_THAT_GO) != 0) ListModules("users after the threads");
    Line("INFO", "threads", "a DLL came and went, times:", g_rounds[0]);
    Line("INFO", "threads", "asked for one of them, times:", g_rounds[1]);
    Line("INFO", "threads", "others loaded, times:", g_rounds[2] + g_rounds[3]);
}

/*---------------------------------------------------------------------------
  Start.
---------------------------------------------------------------------------*/
static LPCWSTR FirstArgument(void)
{
    LPCWSTR at = GetCommandLineW();
    BOOL isQuoted = FALSE;
    for (; *at != 0 && (*at != ' ' || isQuoted); at++) if (*at == '"') isQuoted = !isQuoted;
    while (*at == ' ') at++;
    return at;
}

void start(void)
{
    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    LPCWSTR argument = FirstArgument();
    DWORD   seconds = 0;
    char    line[LINE_BYTES], *at;

    GetSystemMetrics(0);
    g_getModuleHandleExW = (GET_MODULE_HANDLE_EX_W)GetProcAddress(kernel32, "GetModuleHandleExW");
    g_getModuleHandleExA = (GET_MODULE_HANDLE_EX_A)GetProcAddress(kernel32, "GetModuleHandleExA");
    g_ldrAddRefDll = (LDR_ADD_REF_DLL)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "LdrAddRefDll");
    if (argument[0] == '/' && argument[1] == 'p') ExitProcess(Pinned(FALSE));
    if (argument[0] == '/' && argument[1] == 'l') ExitProcess(Pinned(TRUE));

    SetUnhandledExceptionFilter(OnFault);
    Check(g_getModuleHandleExW != NULL && g_getModuleHandleExA != NULL, "questions", "GetModuleHandleEx is there", 0);
    Check(g_ldrAddRefDll != NULL, "references", "LdrAddRefDll is there", 0);
    if (g_getModuleHandleExW != NULL && g_getModuleHandleExA != NULL) {
        for (; *argument >= '0' && *argument <= '9'; argument++) seconds = seconds * 10 + (*argument - '0');
        Questions();
        References();
        RenamedFile();
        ForAClient();
        AskNewProcess(L"/pin", "GetModuleHandleEx: the DLL (1) and its import (2) stay");
        if (g_ldrAddRefDll != NULL) AskNewProcess(L"/ldrpin", "LdrAddRefDll: the DLL (1) and its import (2) stay");
        Threads(seconds != 0 ? seconds : 20);
    }
    at = PutNumber(PutText(line, "MODREF: RESULT pass="), (DWORD)g_passed, 10);
    PutText(PutNumber(PutText(at, " fail="), (DWORD)g_failed, 10), "\r\n");
    Say(line);
    ExitProcess((UINT)g_failed);
}
