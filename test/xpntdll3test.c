/*===========================================================================
  xpntdll3test.c -- XPNTD3T.EXE: on-target test of the Windows XP ntdll
                    functions the augmented ntdll.dll publishes from ExNtdll
                    in the third round of DEFERRED_LOWLEVEL.md E (E3): the
                    lock-free SList under its ntdll names, and the filtered
                    debug output (DbgPrintEx and the debug-filter services).

  The functions are looked up by name in ntdll.dll (GetProcAddress), as the
  programs that use them -- WPF's milcore and wpfgfx, the Windows Imaging
  Component -- reach them through imports a Windows 2000 without them cannot
  satisfy. Each check gives Windows XP's own answer, so the same verdicts
  print on Windows XP SP3 and on Windows 2000 + ExWrapper:

    slist-*     RtlInitializeSListHead / RtlInterlockedPushEntrySList /
                RtlInterlockedPopEntrySList / RtlInterlockedFlushSList /
                RtlFirstEntrySList / RtlQueryDepthSList /
                RtlInterlockedPushListSList (Windows XP exports that one as a
                fastcall routine): every answer and all eight bytes of the
                header after each step (Windows XP's depth and sequence:
                push +1/+1, push-list +count/+1, pop -1/kept, flush 0/kept);
                kernel32's InterlockedPushEntrySList and ntdll's
                RtlInterlockedPopEntrySList on one list (one implementation);
                four threads pushing and popping 50,000 times each on one
                list -- nothing lost, nothing twice;
    filter-*    DbgQueryDebugFilterState / NtQueryDebugFilterState with the
                filter of a machine whose Debug Print Filter key holds nothing:
                level 0 (DPFLTR_ERROR_LEVEL) on for every component through
                WIN2000's default 1, levels 1..3 off, a Level above 31 taken as
                a mask, ComponentId -1, the last component (94) and an id past
                the table (STATUS_INVALID_PARAMETER_1);
                DbgSetDebugFilterState without SeDebugPrivilege
                (STATUS_ACCESS_DENIED), then with it enabled: a level set,
                seen, cleared;
    print-*     DbgPrintEx / vDbgPrintEx / vDbgPrintExWithPrefix: a filtered
                print answers 0 at once; a print that passes the filter is
                made (its answer reported as INFO: the kernel debugger's).

  The test enables SeDebugPrivilege itself (an administrator's token holds
  it) and leaves the filter as it found it. Results go to the console and
  to COM1, one "XPNTD3: PASS|FAIL <check>" line each, "XPNTD3: INFO" lines,
  then "XPNTD3: RESULT pass=<n> fail=<m>"; the exit code is the number of
  failures. Everything is language-neutral (numbers only).
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, PVOID, PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD, const HANDLE *, BOOL, DWORD);
__declspec(dllimport) PVOID   WINAPI VirtualAlloc(PVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
__declspec(dllimport) BOOL    WINAPI AdjustTokenPrivileges(HANDLE, BOOL, PVOID, DWORD, PVOID, PDWORD);

#define STD_OUTPUT_HANDLE_      ((DWORD)-11)
#define GENERIC_WRITE_          0x40000000UL
#define OPEN_EXISTING_          3UL
#define INVALID_HANDLE_VALUE_   ((HANDLE)(LONG_PTR)-1)
#define MEM_COMMIT_RESERVE_     0x3000UL
#define PAGE_READWRITE_         0x04UL
#define INFINITE_               0xFFFFFFFFUL
#define TOKEN_ADJUST_PRIVILEGES_ 0x0020UL
#define TOKEN_QUERY_            0x0008UL
#define SE_PRIVILEGE_ENABLED_   0x00000002UL
#define SE_DEBUG_PRIVILEGE_     20UL
#define STATUS_ACCESS_DENIED_   0xC0000022UL
#define STATUS_INVALID_PARAMETER_1_ 0xC00000EFUL
#define DPFLTR_IHVDRIVER_ID     77UL
#define DPFLTR_DEFAULT_ID       0xFFFFFFFFUL
#define DPFLTR_ENDOFTABLE_ID    94UL

typedef VOID         (WINAPI *PFN_InitializeSListHead)(PSLIST_HEADER);
typedef PSLIST_ENTRY (WINAPI *PFN_PushEntrySList)(PSLIST_HEADER, PSLIST_ENTRY);
typedef PSLIST_ENTRY (WINAPI *PFN_PopOrFlushSList)(PSLIST_HEADER);
typedef PSLIST_ENTRY (WINAPI *PFN_FirstEntrySList)(const SLIST_HEADER *);
typedef WORD         (WINAPI *PFN_QueryDepthSList)(PSLIST_HEADER);
typedef PSLIST_ENTRY (__fastcall *PFN_PushListSList)(PSLIST_HEADER, PSLIST_ENTRY, PSLIST_ENTRY, DWORD);
typedef LONG         (WINAPI *PFN_QueryFilter)(ULONG, ULONG);
typedef LONG         (WINAPI *PFN_SetFilter)(ULONG, ULONG, BOOLEAN);
typedef ULONG        (__cdecl *PFN_DbgPrintEx)(ULONG, ULONG, const char *, ...);
typedef ULONG        (WINAPI *PFN_vDbgPrintEx)(ULONG, ULONG, const char *, char *);
typedef ULONG        (WINAPI *PFN_vDbgPrintExWithPrefix)(const char *, ULONG, ULONG, const char *, char *);

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as xpexports2test.c).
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

static void VerdictValue(BOOL passed, const char *check, const char *name, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "XPNTD3: PASS " : "XPNTD3: FAIL ");
    Emit(check);
    Emit(" "); Emit(name); Emit("="); EmitHex(value); Emit("\n");
}

static void Info(const char *what, DWORD value)
{
    Emit("XPNTD3: INFO "); Emit(what); Emit("="); EmitHex(value); Emit("\n");
}

static HMODULE g_ntdll;
static FARPROC Ntdll(const char *name)
{
    FARPROC routine = GetProcAddress(g_ntdll, name);
    if (routine == NULL) { Emit("XPNTD3: FAIL missing "); Emit(name); Emit("\n"); g_failed++; }
    return routine;
}

/*---------------------------------------------------------------------------
  slist-*
---------------------------------------------------------------------------*/
static SLIST_HEADER g_header;                  /* 8-byte aligned (union with ULONGLONG) */
static SLIST_ENTRY  g_entries[6];

static DWORD HeaderLow(void)  { return (DWORD)g_header.Alignment; }
static DWORD HeaderHigh(void) { return (DWORD)(g_header.Alignment >> 32); }

static PFN_InitializeSListHead g_initialize;
static PFN_PushEntrySList      g_push;
static PFN_PopOrFlushSList     g_pop, g_flush;
static PFN_FirstEntrySList     g_first;
static PFN_QueryDepthSList     g_depth;
static PFN_PushListSList       g_pushList;

#define STRESS_THREADS     4
#define STRESS_ROUNDS      50000
#define STRESS_ENTRIES     64                   /* per thread                    */
static SLIST_HEADER g_stressHeader;

static DWORD WINAPI StressThread(PVOID parameter)
{
    SLIST_ENTRY *own = (SLIST_ENTRY *)parameter;
    DWORD round, held = STRESS_ENTRIES;
    SLIST_ENTRY *inHand[STRESS_ENTRIES];
    DWORD index;
    for (index = 0; index < STRESS_ENTRIES; index++) inHand[index] = &own[index];
    for (round = 0; round < STRESS_ROUNDS; round++) {
        if (held != 0 && (round & 1) == 0) {
            g_push(&g_stressHeader, inHand[--held]);
        } else {
            SLIST_ENTRY *taken = (SLIST_ENTRY *)g_pop(&g_stressHeader);
            if (taken != NULL && held < STRESS_ENTRIES) inHand[held++] = taken;
            else if (taken != NULL) g_push(&g_stressHeader, taken);
        }
    }
    while (held != 0) g_push(&g_stressHeader, inHand[--held]);   /* everything back */
    return 0;
}

static void CheckSList(void)
{
    PSLIST_ENTRY answer;
    g_initialize = (PFN_InitializeSListHead)Ntdll("RtlInitializeSListHead");
    g_push = (PFN_PushEntrySList)Ntdll("RtlInterlockedPushEntrySList");
    g_pop = (PFN_PopOrFlushSList)Ntdll("RtlInterlockedPopEntrySList");
    g_flush = (PFN_PopOrFlushSList)Ntdll("RtlInterlockedFlushSList");
    g_first = (PFN_FirstEntrySList)Ntdll("RtlFirstEntrySList");
    g_depth = (PFN_QueryDepthSList)Ntdll("RtlQueryDepthSList");
    g_pushList = (PFN_PushListSList)Ntdll("RtlInterlockedPushListSList");
    if (!g_initialize || !g_push || !g_pop || !g_flush || !g_first || !g_depth || !g_pushList) return;

    g_header.Alignment = 0xFFFFFFFFFFFFFFFFULL;
    g_initialize(&g_header);
    VerdictValue(HeaderLow() == 0 && HeaderHigh() == 0, "slist-initialize", "header", HeaderHigh());

    answer = g_push(&g_header, &g_entries[0]);
    VerdictValue(answer == NULL && HeaderLow() == (DWORD)&g_entries[0] && HeaderHigh() == 0x00010001,
                 "slist-push-first", "depth-sequence", HeaderHigh());
    answer = g_push(&g_header, &g_entries[1]);
    VerdictValue(answer == &g_entries[0] && g_entries[1].Next == &g_entries[0] && HeaderHigh() == 0x00020002,
                 "slist-push-second", "depth-sequence", HeaderHigh());
    VerdictValue(g_first(&g_header) == &g_entries[1] && g_depth(&g_header) == 2, "slist-first-depth", "depth",
                 g_depth(&g_header));

    answer = g_pop(&g_header);
    VerdictValue(answer == &g_entries[1] && HeaderLow() == (DWORD)&g_entries[0] && HeaderHigh() == 0x00020001,
                 "slist-pop", "depth-sequence", HeaderHigh());

    /* a chain of three (2 -> 3 -> 4) at once */
    g_entries[2].Next = &g_entries[3];
    g_entries[3].Next = &g_entries[4];
    g_entries[4].Next = (PSLIST_ENTRY)(ULONG_PTR)0x12345678;
    answer = g_pushList(&g_header, &g_entries[2], &g_entries[4], 3);
    VerdictValue(answer == &g_entries[0] && g_entries[4].Next == &g_entries[0] && HeaderHigh() == 0x00030004 &&
                 HeaderLow() == (DWORD)&g_entries[2], "slist-push-list", "depth-sequence", HeaderHigh());

    /* kernel32's push and ntdll's pop: one list */
    {
        static const WCHAR kKernel32[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
        PFN_PushEntrySList kernel32Push =
            (PFN_PushEntrySList)GetProcAddress(GetModuleHandleW(kKernel32), "InterlockedPushEntrySList");
        if (kernel32Push == NULL) { Emit("XPNTD3: FAIL missing kernel32 InterlockedPushEntrySList\n"); g_failed++; return; }
        answer = kernel32Push(&g_header, &g_entries[5]);
    }
    VerdictValue(answer == &g_entries[2] && HeaderHigh() == 0x00040005, "slist-kernel32-push", "depth-sequence",
                 HeaderHigh());
    answer = g_pop(&g_header);
    VerdictValue(answer == &g_entries[5], "slist-ntdll-pop-of-kernel32-push", "entry", (DWORD)answer);

    answer = g_flush(&g_header);
    VerdictValue(answer == &g_entries[2] && HeaderLow() == 0 && HeaderHigh() == 0x00040000, "slist-flush",
                 "depth-sequence", HeaderHigh());
    answer = g_flush(&g_header);
    VerdictValue(answer == NULL && HeaderHigh() == 0x00040000, "slist-flush-empty", "depth-sequence", HeaderHigh());
    answer = g_pop(&g_header);
    VerdictValue(answer == NULL && HeaderHigh() == 0x00040000, "slist-pop-empty", "depth-sequence", HeaderHigh());

    /* four threads, one list */
    {
        SLIST_ENTRY *pool = (SLIST_ENTRY *)VirtualAlloc(NULL, STRESS_THREADS * STRESS_ENTRIES * sizeof(SLIST_ENTRY),
                                                        MEM_COMMIT_RESERVE_, PAGE_READWRITE_);
        HANDLE threads[STRESS_THREADS];
        DWORD index, threadId, counted = 0;
        BOOL distinct = TRUE;
        g_initialize(&g_stressHeader);
        for (index = 0; index < STRESS_THREADS; index++)
            threads[index] = CreateThread(NULL, 0, (PVOID)StressThread, pool + index * STRESS_ENTRIES, 0, &threadId);
        WaitForMultipleObjects(STRESS_THREADS, threads, TRUE, INFINITE_);
        for (index = 0; index < STRESS_THREADS; index++) CloseHandle(threads[index]);
        /* every entry once: mark each popped entry */
        for (;;) {
            SLIST_ENTRY *taken = (SLIST_ENTRY *)g_pop(&g_stressHeader);
            if (taken == NULL) break;
            if (taken->Next == (PSLIST_ENTRY)(ULONG_PTR)1) distinct = FALSE;
            taken->Next = (PSLIST_ENTRY)(ULONG_PTR)1;
            counted++;
        }
        VerdictValue(counted == STRESS_THREADS * STRESS_ENTRIES && distinct, "slist-four-threads", "entries", counted);
    }
}

/*---------------------------------------------------------------------------
  filter-* and print-*
---------------------------------------------------------------------------*/
static BOOL SetDebugPrivilege(BOOL enable)
{
    HANDLE token;
    struct { DWORD count; DWORD low; LONG high; DWORD attributes; } privileges;
    BOOL ok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES_ | TOKEN_QUERY_, &token)) return FALSE;
    privileges.count = 1;
    privileges.low = SE_DEBUG_PRIVILEGE_;
    privileges.high = 0;
    privileges.attributes = enable ? SE_PRIVILEGE_ENABLED_ : 0;
    ok = AdjustTokenPrivileges(token, FALSE, &privileges, 0, NULL, NULL);
    CloseHandle(token);
    return ok;
}

static ULONG CallVPrint(PFN_vDbgPrintEx print, ULONG component, ULONG level, const char *format, ...)
{
    return print(component, level, format, (char *)&format + sizeof(format));
}

static ULONG CallVPrintPrefix(PFN_vDbgPrintExWithPrefix print, const char *prefix, ULONG component, ULONG level,
                              const char *format, ...)
{
    return print(prefix, component, level, format, (char *)&format + sizeof(format));
}

static void CheckDebugFilter(void)
{
    PFN_QueryFilter dbgQuery = (PFN_QueryFilter)Ntdll("DbgQueryDebugFilterState");
    PFN_QueryFilter ntQuery = (PFN_QueryFilter)Ntdll("NtQueryDebugFilterState");
    PFN_SetFilter dbgSet = (PFN_SetFilter)Ntdll("DbgSetDebugFilterState");
    PFN_SetFilter zwSet = (PFN_SetFilter)Ntdll("ZwSetDebugFilterState");
    PFN_DbgPrintEx printEx = (PFN_DbgPrintEx)Ntdll("DbgPrintEx");
    PFN_vDbgPrintEx vPrintEx = (PFN_vDbgPrintEx)Ntdll("vDbgPrintEx");
    PFN_vDbgPrintExWithPrefix vPrintPrefix = (PFN_vDbgPrintExWithPrefix)Ntdll("vDbgPrintExWithPrefix");
    LONG answer;
    ULONG printed;
    if (!dbgQuery || !ntQuery || !dbgSet || !zwSet || !printEx || !vPrintEx || !vPrintPrefix) return;

    answer = dbgQuery(DPFLTR_IHVDRIVER_ID, 0);
    VerdictValue(answer == 1, "filter-error-level-on", "answer", (DWORD)answer);
    answer = dbgQuery(DPFLTR_IHVDRIVER_ID, 1);
    VerdictValue(answer == 0, "filter-warning-level-off", "answer", (DWORD)answer);
    answer = ntQuery(DPFLTR_IHVDRIVER_ID, 3);
    VerdictValue(answer == 0, "filter-info-level-off", "answer", (DWORD)answer);
    answer = ntQuery(DPFLTR_IHVDRIVER_ID, 0x21);              /* a mask: bit 0 is WIN2000's */
    VerdictValue(answer == 1, "filter-level-as-mask", "answer", (DWORD)answer);
    answer = ntQuery(DPFLTR_IHVDRIVER_ID, 0x40);
    VerdictValue(answer == 0, "filter-level-as-mask-off", "answer", (DWORD)answer);
    answer = ntQuery(DPFLTR_DEFAULT_ID, 0);
    VerdictValue(answer == 1, "filter-default-id", "answer", (DWORD)answer);
    answer = ntQuery(DPFLTR_ENDOFTABLE_ID, 0);
    VerdictValue(answer == 1, "filter-last-component", "answer", (DWORD)answer);
    answer = ntQuery(DPFLTR_ENDOFTABLE_ID + 1, 0);
    VerdictValue((DWORD)answer == STATUS_INVALID_PARAMETER_1_, "filter-past-the-table", "answer", (DWORD)answer);

    SetDebugPrivilege(FALSE);
    answer = dbgSet(DPFLTR_IHVDRIVER_ID, 3, TRUE);
    VerdictValue((DWORD)answer == STATUS_ACCESS_DENIED_, "filter-set-without-privilege", "answer", (DWORD)answer);
    if (SetDebugPrivilege(TRUE)) {
        answer = zwSet(DPFLTR_ENDOFTABLE_ID + 1, 3, TRUE);
        VerdictValue((DWORD)answer == STATUS_INVALID_PARAMETER_1_, "filter-set-past-the-table", "answer",
                     (DWORD)answer);
        answer = dbgSet(DPFLTR_IHVDRIVER_ID, 3, TRUE);
        VerdictValue(answer == 0 && dbgQuery(DPFLTR_IHVDRIVER_ID, 3) == 1, "filter-set-on", "answer", (DWORD)answer);
        printed = printEx(DPFLTR_IHVDRIVER_ID, 3, "XPNTD3 info-level print %d\n", 3);
        Info("print-enabled-level-answer", printed);
        answer = zwSet(DPFLTR_IHVDRIVER_ID, 3, FALSE);
        VerdictValue(answer == 0 && dbgQuery(DPFLTR_IHVDRIVER_ID, 3) == 0, "filter-set-off", "answer", (DWORD)answer);
        SetDebugPrivilege(FALSE);
    } else {
        Info("filter-privilege-not-held", 0);
    }

    printed = printEx(DPFLTR_IHVDRIVER_ID, 2, "XPNTD3 filtered %d\n", 2);
    VerdictValue(printed == 0, "print-filtered", "answer", printed);
    printed = CallVPrint(vPrintEx, DPFLTR_IHVDRIVER_ID, 1, "XPNTD3 filtered %s\n", "v");
    VerdictValue(printed == 0, "print-v-filtered", "answer", printed);
    printed = CallVPrintPrefix(vPrintPrefix, "XPNTD3> ", DPFLTR_IHVDRIVER_ID, 0, "error-level %u\n", 0);
    Info("print-error-level-answer", printed);
    printed = printEx(DPFLTR_DEFAULT_ID, 0, "XPNTD3 default id\n");
    Info("print-default-id-answer", printed);
}

/* The entry point the build links every on-target test with (/entry:start). */
void __stdcall start(void)
{
    static const WCHAR kNtdll[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    g_ntdll = GetModuleHandleW(kNtdll);
    CheckSList();
    CheckDebugFilter();
    Emit("XPNTD3: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
