/*===========================================================================
  extprocinfotest.c -- EXTPROC.EXE: on-target test of Windows XP's process
                       information answers of NtQuerySystemInformation,
                       through ntdll's own export:
                         * SystemExtendedProcessInformation (class 57), which
                           Windows 2000's kernel does not have;
                         * SystemProcessInformation (class 5) given a buffer
                           too small: Windows XP reports the size the answer
                           needs in ReturnLength, Windows 2000 reports 0.
                           Chrome 49's crash handler (Crashpad's
                           ProcessReaderWin) sizes its buffer from that
                           report: 16 KB first, then the size reported plus
                           4 KB, twenty tries -- with 0 it never gets the
                           crashed process's threads and writes no dump.
                       On Windows 2000 + ExWrapper the augmented ntdll's
                       routine sends class 57, and class 5 once Windows 2000
                       found the buffer too small, to ExNtos.sys
                       (modules/exntos/exntos_procinfo.c); on Windows XP SP3
                       its kernel answers. Both must give Windows XP's answers.

  The checks (class 57):
    size-query          no buffer: STATUS_INFO_LENGTH_MISMATCH and the size the
                        answer needs in ReturnLength
    answer              a buffer that size and more: STATUS_SUCCESS, ReturnLength
                        within it
    layout              every process entry 0xB8 bytes plus 0x60 per thread, its
                        image name after its threads, the chain ending inside
                        ReturnLength
    idle-process        the first entry is the idle process (id 0, no name),
                        each of its threads with a kernel stack (base above
                        limit, both kernel addresses)
    own-threads         this process's threads, as class 5 lists them, each with
                        its kernel stack; the worker thread's Win32 start address
                        is the routine CreateThread was given, the first
                        thread's this program's entry point
    own-handle-count    this process's handle count, as class 5 gives it
    page-directory      the idle process's and this process's page directory
                        frames are not 0
    too-small           a buffer half the size: STATUS_INFO_LENGTH_MISMATCH,
                        ReturnLength the size needed
    no-return-length    no ReturnLength: STATUS_SUCCESS
    buffer-freed / buffer-kernel / buffer-misaligned
                        a buffer the caller cannot write, in kernel space, not
                        4-byte aligned: STATUS_ACCESS_VIOLATION,
                        STATUS_ACCESS_VIOLATION, STATUS_DATATYPE_MISALIGNMENT
    return-length-freed / return-length-unaligned
                        ReturnLength the caller cannot write:
                        STATUS_ACCESS_VIOLATION; at an odd address: written
                        all the same, STATUS_SUCCESS (Windows XP checks its
                        range, not its alignment)
    other-classes       class 5 still answered as before (a class this test
                        reads too)

  The checks (class 5, a buffer too small):
    class-5-size-query  no buffer: STATUS_INFO_LENGTH_MISMATCH and, in
                        ReturnLength, at least one process entry with a thread
    class-5-too-small   half the size reported: STATUS_INFO_LENGTH_MISMATCH,
                        ReturnLength larger than the length given
    class-5-sized       the size reported (with room for processes started
                        meanwhile): STATUS_SUCCESS, ReturnLength within it
    class-5-no-return-length
                        too small and no ReturnLength: STATUS_INFO_LENGTH_MISMATCH
    class-5-crash-handler-loop
                        Crashpad's own loop, as Chrome 49 runs it: STATUS_SUCCESS
                        within its twenty tries

  One "EXTPROC: PASS|FAIL <check> ..." line per check (console and COM1), then
  "EXTPROC: RESULT pass=<n> fail=<m>" (the exit code is the number of
  failures).
===========================================================================*/
#include "excore.h"

typedef LONG  (WINAPI *PFN_NtQuerySystemInformation)(ULONG informationClass, PVOID information,
                                                       ULONG length, ULONG *returnLength);
typedef DWORD (WINAPI *TEST_THREAD_ROUTINE)(PVOID parameter);

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, TEST_THREAD_ROUTINE, PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) PVOID   WINAPI VirtualAlloc(PVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI VirtualFree(PVOID, SIZE_T, DWORD);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);

#define SYSTEM_PROCESS_INFORMATION_CLASS          5
#define SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS 57

#define STATUS_SUCCESS_                 0x00000000UL
#define STATUS_DATATYPE_MISALIGNMENT_   0x80000002UL
#define STATUS_ACCESS_VIOLATION_        0xC0000005UL
#define STATUS_INFO_LENGTH_MISMATCH_    0xC0000004UL

#define MEM_COMMIT_                     0x00001000UL
#define MEM_RESERVE_                    0x00002000UL
#define MEM_RELEASE_                    0x00008000UL
#define PAGE_READWRITE_                 0x04UL

/* The layout (Windows XP's class 57; class 5 has 0x40-byte thread entries). */
#define PROCESS_ENTRY_BYTES                 0xB8
#define PROCESS_NEXT_ENTRY_OFFSET           0x00
#define PROCESS_NUMBER_OF_THREADS           0x04
#define PROCESS_IMAGE_NAME_LENGTH           0x38
#define PROCESS_IMAGE_NAME_MAXIMUM_LENGTH   0x3A
#define PROCESS_IMAGE_NAME_BUFFER           0x3C
#define PROCESS_UNIQUE_PROCESS_ID           0x44
#define PROCESS_HANDLE_COUNT                0x4C
#define PROCESS_PAGE_DIRECTORY_FRAME        0x54
#define THREAD_ENTRY_BYTES                  0x40
#define EXTENDED_THREAD_ENTRY_BYTES         0x60
#define THREAD_CLIENT_ID_PROCESS            0x20
#define THREAD_CLIENT_ID_THREAD             0x24
#define EXTENDED_THREAD_STACK_BASE          0x40
#define EXTENDED_THREAD_STACK_LIMIT         0x44
#define EXTENDED_THREAD_WIN32_START_ADDRESS 0x48
#define KERNEL_SPACE_START                  0x80000000UL
#define LARGEST_PLAUSIBLE_KERNEL_STACK      0x00100000UL   /* 1 MB */
#define BUFFER_SLACK_BYTES                  0x00010000UL   /* processes may start meanwhile */
#define MAXIMUM_OWN_THREADS                 64

/* Crashpad's sizing loop (third_party/crashpad/util/win/process_reader_win.cc,
   GetProcessInformation, as built into Chrome 49): the first buffer, what it
   adds to the size reported, and how many tries it makes. */
#define CRASH_HANDLER_FIRST_BYTES           16384UL
#define CRASH_HANDLER_EXTRA_BYTES           4096UL
#define CRASH_HANDLER_TRIES                 20
#define CRASH_HANDLER_BUFFER_BYTES          0x00400000UL   /* 4 MB: room for any size it may reach */

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held.
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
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
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Emit(text);
}

static void EmitDecimal(DWORD value)
{
    char text[12];
    int i = 11;
    text[i] = 0;
    do { text[--i] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + i);
}

/* A check's verdict; the caller adds details and ends the line. */
static void Verdict(BOOL ok, const char *check)
{
    if (ok) g_passed++; else g_failed++;
    Emit(ok ? "EXTPROC: PASS " : "EXTPROC: FAIL ");
    Emit(check);
}

/* A status check, in one line. */
static void StatusVerdict(const char *check, DWORD status, DWORD expected)
{
    Verdict(status == expected, check);
    Emit(" status="); EmitHex(status);
    Emit(" expected="); EmitHex(expected);
    Emit("\r\n");
}

static DWORD ReadUlong(const BYTE *base, DWORD offset) { return *(const DWORD *)(base + offset); }
static WORD  ReadUshort(const BYTE *base, DWORD offset) { return *(const WORD *)(base + offset); }

/*---------------------------------------------------------------------------
  A worker thread with a known start routine, waiting while the test looks.
---------------------------------------------------------------------------*/
static HANDLE g_release;

static DWORD WINAPI WorkerThread(PVOID parameter)
{
    (void)parameter;
    WaitForSingleObject(g_release, 60000);
    return 0;
}

/* The entry of `processId` in an answer of `entryThreadBytes` per thread. */
static const BYTE *FindProcess(const BYTE *answer, DWORD processId)
{
    const BYTE *entry = answer;
    for (;;) {
        if (ReadUlong(entry, PROCESS_UNIQUE_PROCESS_ID) == processId) return entry;
        if (ReadUlong(entry, PROCESS_NEXT_ENTRY_OFFSET) == 0) return NULL;
        entry += ReadUlong(entry, PROCESS_NEXT_ENTRY_OFFSET);
    }
}

/* Is a kernel stack's base and limit plausible? */
static BOOL KernelStackPlausible(const BYTE *extendedThread)
{
    DWORD base = ReadUlong(extendedThread, EXTENDED_THREAD_STACK_BASE);
    DWORD limit = ReadUlong(extendedThread, EXTENDED_THREAD_STACK_LIMIT);
    return limit >= KERNEL_SPACE_START && base > limit && base - limit <= LARGEST_PLAUSIBLE_KERNEL_STACK;
}

/*---------------------------------------------------------------------------
  Class 5 given a buffer too small: the size reported, and the loops callers
  build on it.
---------------------------------------------------------------------------*/
static void ProcessInformationSizeChecks(PFN_NtQuerySystemInformation query)
{
    BYTE *buffer = (BYTE *)VirtualAlloc(NULL, CRASH_HANDLER_BUFFER_BYTES, MEM_COMMIT_ | MEM_RESERVE_,
                                        PAGE_READWRITE_);
    ULONG needed = 0, returned = 0, size, length;
    DWORD status;
    int tries;

    if (buffer == NULL) {
        Verdict(FALSE, "class-5-setup");
        Emit("\r\n");
        return;
    }

    /* class-5-size-query */
    status = (DWORD)query(SYSTEM_PROCESS_INFORMATION_CLASS, NULL, 0, &needed);
    Verdict(status == STATUS_INFO_LENGTH_MISMATCH_ && needed >= PROCESS_ENTRY_BYTES + THREAD_ENTRY_BYTES,
            "class-5-size-query");
    Emit(" status="); EmitHex(status); Emit(" needed="); EmitDecimal(needed); Emit("\r\n");

    /* class-5-too-small: half of it (at least one byte) */
    length = needed / 2 != 0 ? needed / 2 : 1;
    status = (DWORD)query(SYSTEM_PROCESS_INFORMATION_CLASS, buffer, length, &returned);
    Verdict(status == STATUS_INFO_LENGTH_MISMATCH_ && returned > length, "class-5-too-small");
    Emit(" status="); EmitHex(status); Emit(" length="); EmitDecimal(length);
    Emit(" returned="); EmitDecimal(returned); Emit("\r\n");

    /* class-5-sized: the size reported, and room for processes started meanwhile */
    size = needed + BUFFER_SLACK_BYTES;
    if (size > CRASH_HANDLER_BUFFER_BYTES) size = CRASH_HANDLER_BUFFER_BYTES;
    returned = 0;
    status = (DWORD)query(SYSTEM_PROCESS_INFORMATION_CLASS, buffer, size, &returned);
    Verdict(status == STATUS_SUCCESS_ && returned >= PROCESS_ENTRY_BYTES && returned <= size, "class-5-sized");
    Emit(" status="); EmitHex(status); Emit(" length="); EmitDecimal(size);
    Emit(" returned="); EmitDecimal(returned); Emit("\r\n");

    /* class-5-no-return-length */
    status = (DWORD)query(SYSTEM_PROCESS_INFORMATION_CLASS, buffer, length, NULL);
    StatusVerdict("class-5-no-return-length", status, STATUS_INFO_LENGTH_MISMATCH_);

    /* class-5-crash-handler-loop: Crashpad's loop, ReturnLength being the
       very variable that holds the length */
    size = CRASH_HANDLER_FIRST_BYTES;
    status = 0xFFFFFFFFUL;
    for (tries = 1; tries <= CRASH_HANDLER_TRIES; tries++) {
        status = (DWORD)query(SYSTEM_PROCESS_INFORMATION_CLASS, buffer, size, &size);
        if (status != STATUS_INFO_LENGTH_MISMATCH_) break;
        size += CRASH_HANDLER_EXTRA_BYTES;
        if (size > CRASH_HANDLER_BUFFER_BYTES) break;           /* never on any machine */
    }
    Verdict(status == STATUS_SUCCESS_, "class-5-crash-handler-loop");
    Emit(" status="); EmitHex(status); Emit(" tries="); EmitDecimal((DWORD)(tries <= CRASH_HANDLER_TRIES ? tries : 0));
    Emit(" size="); EmitDecimal(size); Emit("\r\n");

    VirtualFree(buffer, 0, MEM_RELEASE_);
}

void __stdcall start(void)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    PFN_NtQuerySystemInformation query =
        (PFN_NtQuerySystemInformation)GetProcAddress(GetModuleHandleW(ntdllName), "NtQuerySystemInformation");
    BYTE *answer = NULL, *classic = NULL, *freed;
    ULONG needed = 0, returned = 0, size, classicReturned = 0;
    DWORD status, worker = 0, ownProcess = GetCurrentProcessId(), mainThread = GetCurrentThreadId();
    HANDLE workerThread;

    Emit("EXTPROC: START\r\n");
    g_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    workerThread = CreateThread(NULL, 0, WorkerThread, NULL, 0, &worker);
    Sleep(200);                                           /* the worker is waiting */
    if (query == NULL || workerThread == NULL) {
        Verdict(FALSE, "setup");
        Emit("\r\n");
        ExitProcess(1);
    }

    /* size-query, answer */
    status = (DWORD)query(SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS, NULL, 0, &needed);
    Verdict(status == STATUS_INFO_LENGTH_MISMATCH_ && needed >= PROCESS_ENTRY_BYTES + EXTENDED_THREAD_ENTRY_BYTES,
            "size-query");
    Emit(" status="); EmitHex(status); Emit(" needed="); EmitDecimal(needed); Emit("\r\n");
    size = needed + BUFFER_SLACK_BYTES;
    answer = (BYTE *)VirtualAlloc(NULL, size, MEM_COMMIT_ | MEM_RESERVE_, PAGE_READWRITE_);
    classic = (BYTE *)VirtualAlloc(NULL, size * 2, MEM_COMMIT_ | MEM_RESERVE_, PAGE_READWRITE_);
    status = answer ? (DWORD)query(SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS, answer, size, &returned) : 0xFFFFFFFFUL;
    Verdict(status == STATUS_SUCCESS_ && returned > 0 && returned <= size, "answer");
    Emit(" status="); EmitHex(status); Emit(" returned="); EmitDecimal(returned); Emit("\r\n");
    if (status != STATUS_SUCCESS_) goto finish;

    /* layout */
    {
        const BYTE *entry = answer;
        DWORD offset = 0, processes = 0, threads = 0;
        BOOL ok = TRUE;
        for (;;) {
            DWORD count = ReadUlong(entry, PROCESS_NUMBER_OF_THREADS);
            DWORD next = ReadUlong(entry, PROCESS_NEXT_ENTRY_OFFSET);
            DWORD nameBuffer = ReadUlong(entry, PROCESS_IMAGE_NAME_BUFFER);
            DWORD nameStart = (DWORD)(ULONG_PTR)(entry + PROCESS_ENTRY_BYTES + count * EXTENDED_THREAD_ENTRY_BYTES);
            processes++;
            threads += count;
            if (offset + PROCESS_ENTRY_BYTES + count * EXTENDED_THREAD_ENTRY_BYTES > returned) { ok = FALSE; break; }
            if (nameBuffer != 0 && (nameBuffer != nameStart ||
                                    ReadUshort(entry, PROCESS_IMAGE_NAME_LENGTH) >
                                        ReadUshort(entry, PROCESS_IMAGE_NAME_MAXIMUM_LENGTH)))
                ok = FALSE;
            if (next == 0) break;
            if ((next & 7) != 0 || next < PROCESS_ENTRY_BYTES + count * EXTENDED_THREAD_ENTRY_BYTES ||
                offset + next >= returned) { ok = FALSE; break; }
            offset += next;
            entry += next;
        }
        Verdict(ok, "layout");
        Emit(" processes="); EmitDecimal(processes); Emit(" threads="); EmitDecimal(threads); Emit("\r\n");
        if (!ok) goto finish;
    }

    /* idle-process, page-directory (idle) */
    {
        DWORD count = ReadUlong(answer, PROCESS_NUMBER_OF_THREADS), index;
        BOOL ok = ReadUlong(answer, PROCESS_UNIQUE_PROCESS_ID) == 0 && count >= 1 &&
                  ReadUlong(answer, PROCESS_IMAGE_NAME_BUFFER) == 0;
        for (index = 0; ok && index < count; index++)
            ok = KernelStackPlausible(answer + PROCESS_ENTRY_BYTES + index * EXTENDED_THREAD_ENTRY_BYTES);
        Verdict(ok, "idle-process");
        Emit(" threads="); EmitDecimal(count);
        if (count >= 1) {
            Emit(" stack-base="); EmitHex(ReadUlong(answer + PROCESS_ENTRY_BYTES, EXTENDED_THREAD_STACK_BASE));
            Emit(" stack-limit="); EmitHex(ReadUlong(answer + PROCESS_ENTRY_BYTES, EXTENDED_THREAD_STACK_LIMIT));
        }
        Emit("\r\n");
    }

    /* own-threads, page-directory, against class 5 taken right after */
    {
        const BYTE *own = FindProcess(answer, ownProcess);
        const BYTE *ownClassic = NULL;
        DWORD count = own ? ReadUlong(own, PROCESS_NUMBER_OF_THREADS) : 0, index;
        DWORD workerStart = 0, mainStart = 0, stacksPlausible = 0;
        BOOL sameThreads;
        status = classic ? (DWORD)query(SYSTEM_PROCESS_INFORMATION_CLASS, classic, size * 2, &classicReturned)
                         : 0xFFFFFFFFUL;
        StatusVerdict("other-classes class-5", status, STATUS_SUCCESS_);
        if (status == STATUS_SUCCESS_) ownClassic = FindProcess(classic, ownProcess);
        sameThreads = own != NULL && ownClassic != NULL &&
                      ReadUlong(ownClassic, PROCESS_NUMBER_OF_THREADS) == count && count <= MAXIMUM_OWN_THREADS;
        for (index = 0; sameThreads && index < count; index++) {
            const BYTE *thread = own + PROCESS_ENTRY_BYTES + index * EXTENDED_THREAD_ENTRY_BYTES;
            const BYTE *classicThread = ownClassic + PROCESS_ENTRY_BYTES + index * THREAD_ENTRY_BYTES;
            DWORD threadId = ReadUlong(thread, THREAD_CLIENT_ID_THREAD);
            sameThreads = threadId == ReadUlong(classicThread, THREAD_CLIENT_ID_THREAD) &&
                          ReadUlong(thread, THREAD_CLIENT_ID_PROCESS) == ownProcess;
            if (KernelStackPlausible(thread)) stacksPlausible++;
            if (threadId == worker) workerStart = ReadUlong(thread, EXTENDED_THREAD_WIN32_START_ADDRESS);
            if (threadId == mainThread) mainStart = ReadUlong(thread, EXTENDED_THREAD_WIN32_START_ADDRESS);
        }
        Verdict(sameThreads && stacksPlausible == count && workerStart == (DWORD)(ULONG_PTR)WorkerThread &&
                mainStart == (DWORD)(ULONG_PTR)start, "own-threads");
        Emit(" threads="); EmitDecimal(count);
        Emit(" stacks-plausible="); EmitDecimal(stacksPlausible);
        Emit(" worker-start="); EmitHex(workerStart); Emit(" expected="); EmitHex((DWORD)(ULONG_PTR)WorkerThread);
        Emit(" main-start="); EmitHex(mainStart); Emit(" expected="); EmitHex((DWORD)(ULONG_PTR)start);
        Emit("\r\n");
        Verdict(own != NULL && ownClassic != NULL &&
                ReadUlong(own, PROCESS_HANDLE_COUNT) == ReadUlong(ownClassic, PROCESS_HANDLE_COUNT),
                "own-handle-count");
        Emit(" class-57="); EmitDecimal(own != NULL ? ReadUlong(own, PROCESS_HANDLE_COUNT) : 0);
        Emit(" class-5="); EmitDecimal(ownClassic != NULL ? ReadUlong(ownClassic, PROCESS_HANDLE_COUNT) : 0);
        Emit("\r\n");
        Verdict(own != NULL && ReadUlong(own, PROCESS_PAGE_DIRECTORY_FRAME) != 0 &&
                ReadUlong(answer, PROCESS_PAGE_DIRECTORY_FRAME) != 0, "page-directory");
        Emit(" idle="); EmitHex(ReadUlong(answer, PROCESS_PAGE_DIRECTORY_FRAME));
        Emit(" own="); EmitHex(own ? ReadUlong(own, PROCESS_PAGE_DIRECTORY_FRAME) : 0);
        Emit("\r\n");
    }

    /* too-small, no-return-length */
    returned = 0;
    status = (DWORD)query(SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS, answer, needed / 2, &returned);
    Verdict(status == STATUS_INFO_LENGTH_MISMATCH_ && returned > needed / 2, "too-small");
    Emit(" status="); EmitHex(status); Emit(" returned="); EmitDecimal(returned); Emit("\r\n");
    status = (DWORD)query(SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS, answer, size, NULL);
    StatusVerdict("no-return-length", status, STATUS_SUCCESS_);

    /* buffers the caller cannot write, and misaligned ones */
    freed = (BYTE *)VirtualAlloc(NULL, size, MEM_COMMIT_ | MEM_RESERVE_, PAGE_READWRITE_);
    if (freed != NULL) VirtualFree(freed, 0, MEM_RELEASE_);
    status = (DWORD)query(SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS, freed, size, &returned);
    StatusVerdict("buffer-freed", status, STATUS_ACCESS_VIOLATION_);
    status = (DWORD)query(SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS, (PVOID)(ULONG_PTR)KERNEL_SPACE_START, size,
                          &returned);
    StatusVerdict("buffer-kernel", status, STATUS_ACCESS_VIOLATION_);
    status = (DWORD)query(SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS, answer + 2, size - 2, &returned);
    StatusVerdict("buffer-misaligned", status, STATUS_DATATYPE_MISALIGNMENT_);
    status = (DWORD)query(SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS, answer, size, (ULONG *)freed);
    StatusVerdict("return-length-freed", status, STATUS_ACCESS_VIOLATION_);
    status = (DWORD)query(SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS, answer, size,
                          (ULONG *)(classic != NULL ? classic + 1 : NULL));
    StatusVerdict("return-length-unaligned", status, STATUS_SUCCESS_);

finish:
    SetEvent(g_release);
    WaitForSingleObject(workerThread, 10000);
    CloseHandle(workerThread);
    if (answer != NULL) VirtualFree(answer, 0, MEM_RELEASE_);
    if (classic != NULL) VirtualFree(classic, 0, MEM_RELEASE_);
    ProcessInformationSizeChecks(query);
    Emit("EXTPROC: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
