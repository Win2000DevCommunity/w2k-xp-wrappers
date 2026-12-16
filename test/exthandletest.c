/*===========================================================================
  exthandletest.c -- HANDLEX.EXE: on-target test of Windows XP's
                     SystemExtendedHandleInformation (NtQuerySystemInformation
                     class 64) through ntdll's own export.

  Class 64 lists every handle of every process, as class 16
  (SystemHandleInformation) does, but with full-width process ids and
  handle values (class 16 keeps 16 bits of each) and 16-bit object type
  indexes. Windows 2000's kernel does not have it (STATUS_INVALID_INFO_CLASS).
  Chrome 49's crash handler (Crashpad's ProcessInfo::Handles) reads the
  crashed process's handles with it for the dump's handle list -- 2 MB
  first, doubled up to five times. On Windows 2000 + ExWrapper the augmented
  ntdll's routine sends class 64 to ExNtos.sys
  (modules/exntos/exntos_handleinfo.c); on Windows XP SP3 its kernel answers.
  Both must give Windows XP's answers.

  The answer (x86): NumberOfHandles, Reserved, then per handle 28 bytes --
  Object, UniqueProcessId, HandleValue, GrantedAccess, CreatorBackTraceIndex
  (16 bits), ObjectTypeIndex (16 bits), HandleAttributes, Reserved.

  The checks:
    header-too-small    a buffer of 4 bytes, not even the header:
                        STATUS_INFO_LENGTH_MISMATCH, ReturnLength 0
    answer              a buffer large enough: STATUS_SUCCESS, ReturnLength
                        8 + 28 per handle, NumberOfHandles that many
    reserved-kept       the header's Reserved and each entry's Reserved keep
                        the caller's bytes (Windows XP does not write them)
    own-handles         handles this test opens, each found once with this
                        process's id and its value: an inheritable event
                        (EVENT_ALL_ACCESS, attributes OBJ_INHERIT), a mutex
                        protected from closing (MUTANT_ALL_ACCESS,
                        OBJ_PROTECT_CLOSE), a duplicate of the event with
                        SYNCHRONIZE only (the event's own object); the event's
                        and the mutex's object type indexes differ; no creator
                        back trace index; every object in kernel space
    matches-class-16    this process's handles, as class 16 lists them taken
                        right after: the same handles, objects, access,
                        attributes and type indexes
    too-small           room for half the handles: STATUS_INFO_LENGTH_MISMATCH,
                        ReturnLength the size the whole answer needs,
                        NumberOfHandles every handle (written all the same)
    no-return-length    no ReturnLength: STATUS_SUCCESS
    buffer-freed / buffer-kernel / buffer-misaligned
                        STATUS_ACCESS_VIOLATION, STATUS_ACCESS_VIOLATION,
                        STATUS_DATATYPE_MISALIGNMENT
    return-length-freed / return-length-unaligned
                        STATUS_ACCESS_VIOLATION; STATUS_SUCCESS (Windows XP
                        checks ReturnLength's range, not its alignment)
    crash-handler-loop  Crashpad's own loop, as Chrome 49 runs it: 2 MB, then
                        twice the size, at most five tries: STATUS_SUCCESS
  And one INFO line: what a query with no buffer at all answers.

  One "HANDLEX: PASS|FAIL <check> ..." line per check (console and COM1), then
  "HANDLEX: RESULT pass=<n> fail=<m>" (the exit code is the number of
  failures).
===========================================================================*/
#include "excore.h"

typedef LONG (WINAPI *PFN_NtQuerySystemInformation)(ULONG informationClass, PVOID information,
                                                      ULONG length, ULONG *returnLength);

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI CreateMutexW(PVOID, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetHandleInformation(HANDLE, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI DuplicateHandle(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) PVOID   WINAPI VirtualAlloc(PVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI VirtualFree(PVOID, SIZE_T, DWORD);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);

#define SYSTEM_HANDLE_INFORMATION_CLASS           16
#define SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS  64

#define STATUS_SUCCESS_                 0x00000000UL
#define STATUS_DATATYPE_MISALIGNMENT_   0x80000002UL
#define STATUS_INFO_LENGTH_MISMATCH_    0xC0000004UL
#define STATUS_ACCESS_VIOLATION_        0xC0000005UL

#define MEM_COMMIT_                     0x00001000UL
#define MEM_RESERVE_                    0x00002000UL
#define MEM_RELEASE_                    0x00008000UL
#define PAGE_READWRITE_                 0x04UL

#define HANDLE_FLAG_PROTECT_FROM_CLOSE_ 0x00000002UL
#define DUPLICATE_SAME_ACCESS_          0x00000002UL
#define SYNCHRONIZE_                    0x00100000UL
#define EVENT_ALL_ACCESS_               0x001F0003UL
#define MUTANT_ALL_ACCESS_              0x001F0001UL

/* Handle attributes as the kernel reports them. */
#define OBJ_PROTECT_CLOSE_              0x00000001UL
#define OBJ_INHERIT_                    0x00000002UL

/* Class 64's layout (x86). */
#define EXTENDED_HEADER_BYTES                 8
#define EXTENDED_NUMBER_OF_HANDLES            0x00
#define EXTENDED_HEADER_RESERVED              0x04
#define EXTENDED_ENTRY_BYTES                  28
#define EXTENDED_ENTRY_OBJECT                 0x00
#define EXTENDED_ENTRY_PROCESS_ID             0x04
#define EXTENDED_ENTRY_HANDLE_VALUE           0x08
#define EXTENDED_ENTRY_GRANTED_ACCESS         0x0C
#define EXTENDED_ENTRY_BACK_TRACE_INDEX       0x10
#define EXTENDED_ENTRY_OBJECT_TYPE_INDEX      0x12
#define EXTENDED_ENTRY_ATTRIBUTES             0x14
#define EXTENDED_ENTRY_RESERVED               0x18

/* Class 16's layout (x86). */
#define CLASSIC_HEADER_BYTES                  4
#define CLASSIC_ENTRY_BYTES                   16
#define CLASSIC_ENTRY_PROCESS_ID              0x00      /* USHORT */
#define CLASSIC_ENTRY_OBJECT_TYPE_INDEX       0x04      /* UCHAR  */
#define CLASSIC_ENTRY_ATTRIBUTES              0x05      /* UCHAR  */
#define CLASSIC_ENTRY_HANDLE_VALUE            0x06      /* USHORT */
#define CLASSIC_ENTRY_OBJECT                  0x08
#define CLASSIC_ENTRY_GRANTED_ACCESS          0x0C

#define KERNEL_SPACE_START              0x80000000UL
#define FILL_PATTERN                    0xA5A5A5A5UL   /* what the caller's buffer holds before */
#define FILL_BYTE                       0xA5
#define FIRST_BUFFER_BYTES              0x00100000UL   /* 1 MB, doubled while too small */
#define LARGEST_BUFFER_BYTES            0x04000000UL   /* 64 MB: far beyond any machine's */

/* Crashpad's loop (third_party/crashpad/util/win/process_info.cc, Handles(),
   as built into Chrome 49). */
#define CRASH_HANDLER_FIRST_BYTES       (2UL * 1024 * 1024)
#define CRASH_HANDLER_TRIES             5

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
    Emit(ok ? "HANDLEX: PASS " : "HANDLEX: FAIL ");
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

static void Fill(BYTE *buffer, DWORD bytes)
{
    DWORD i;
    for (i = 0; i < bytes; i++) buffer[i] = FILL_BYTE;
}

static BYTE *Allocate(DWORD bytes)
{
    return (BYTE *)VirtualAlloc(NULL, bytes, MEM_COMMIT_ | MEM_RESERVE_, PAGE_READWRITE_);
}

/* Class `informationClass` into a buffer that doubles until the answer fits
   (filled with FILL_BYTE first); NULL when it never does. */
static BYTE *QueryWhole(PFN_NtQuerySystemInformation query, ULONG informationClass, DWORD *bufferBytes,
                        ULONG *returned, DWORD *status)
{
    DWORD size = FIRST_BUFFER_BYTES;
    while (size <= LARGEST_BUFFER_BYTES) {
        BYTE *buffer = Allocate(size);
        if (buffer == NULL) break;
        Fill(buffer, size);
        *returned = 0;
        *status = (DWORD)query(informationClass, buffer, size, returned);
        if (*status != STATUS_INFO_LENGTH_MISMATCH_) {
            *bufferBytes = size;
            return buffer;
        }
        VirtualFree(buffer, 0, MEM_RELEASE_);
        size *= 2;
    }
    return NULL;
}

/* This process's entry for `handle` in class 64's answer, or NULL; *found
   counts how many entries carry it. */
static const BYTE *FindOwnHandle(const BYTE *answer, DWORD count, DWORD processId, HANDLE handle, DWORD *found)
{
    const BYTE *match = NULL;
    DWORD index;
    *found = 0;
    for (index = 0; index < count; index++) {
        const BYTE *entry = answer + EXTENDED_HEADER_BYTES + index * EXTENDED_ENTRY_BYTES;
        if (ReadUlong(entry, EXTENDED_ENTRY_PROCESS_ID) == processId &&
            ReadUlong(entry, EXTENDED_ENTRY_HANDLE_VALUE) == (DWORD)(ULONG_PTR)handle) {
            match = entry;
            (*found)++;
        }
    }
    return match;
}

void __stdcall start(void)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    PFN_NtQuerySystemInformation query =
        (PFN_NtQuerySystemInformation)GetProcAddress(GetModuleHandleW(ntdllName), "NtQuerySystemInformation");
    DWORD ownProcess = GetCurrentProcessId(), status = 0, size = 0, classicSize = 0, classicStatus = 0;
    ULONG returned = 0, classicReturned = 0, count = 0;
    BYTE *answer = NULL, *classic = NULL, *small, *freed;
    HANDLE inheritable = NULL, protectedMutex = NULL, synchronizeOnly = NULL;
    struct { DWORD length; PVOID descriptor; BOOL inherit; } inheritAttributes = { 12, NULL, TRUE };

    Emit("HANDLEX: START\r\n");
    small = Allocate(0x1000);
    inheritable = CreateEventW(&inheritAttributes, TRUE, FALSE, NULL);
    protectedMutex = CreateMutexW(NULL, FALSE, NULL);
    if (protectedMutex != NULL)
        SetHandleInformation(protectedMutex, HANDLE_FLAG_PROTECT_FROM_CLOSE_, HANDLE_FLAG_PROTECT_FROM_CLOSE_);
    if (inheritable != NULL)
        DuplicateHandle(GetCurrentProcess(), inheritable, GetCurrentProcess(), &synchronizeOnly, SYNCHRONIZE_,
                        FALSE, 0);
    if (query == NULL || small == NULL || inheritable == NULL || protectedMutex == NULL || synchronizeOnly == NULL) {
        Verdict(FALSE, "setup");
        Emit("\r\n");
        ExitProcess(1);
    }

    /* INFO: no buffer at all */
    returned = 0xFFFFFFFFUL;
    status = (DWORD)query(SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS, NULL, 0, &returned);
    Emit("HANDLEX: INFO no-buffer status="); EmitHex(status); Emit(" returned="); EmitHex(returned); Emit("\r\n");

    /* header-too-small */
    Fill(small, 0x1000);
    returned = 0xFFFFFFFFUL;
    status = (DWORD)query(SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS, small, 4, &returned);
    Verdict(status == STATUS_INFO_LENGTH_MISMATCH_ && returned == 0 && ReadUlong(small, 0) == FILL_PATTERN,
            "header-too-small");
    Emit(" status="); EmitHex(status); Emit(" returned="); EmitDecimal(returned); Emit("\r\n");

    /* answer */
    answer = QueryWhole(query, SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS, &size, &returned, &status);
    if (answer != NULL) count = ReadUlong(answer, EXTENDED_NUMBER_OF_HANDLES);
    Verdict(answer != NULL && status == STATUS_SUCCESS_ && count > 0 &&
            returned == EXTENDED_HEADER_BYTES + count * EXTENDED_ENTRY_BYTES && returned <= size, "answer");
    Emit(" status="); EmitHex(status); Emit(" handles="); EmitDecimal(count);
    Emit(" returned="); EmitDecimal(returned); Emit("\r\n");
    if (answer == NULL || status != STATUS_SUCCESS_) goto finish;

    /* reserved-kept */
    {
        DWORD index, written = 0;
        for (index = 0; index < count; index++)
            if (ReadUlong(answer + EXTENDED_HEADER_BYTES + index * EXTENDED_ENTRY_BYTES, EXTENDED_ENTRY_RESERVED) !=
                FILL_PATTERN)
                written++;
        Verdict(ReadUlong(answer, EXTENDED_HEADER_RESERVED) == FILL_PATTERN && written == 0, "reserved-kept");
        Emit(" header-reserved="); EmitHex(ReadUlong(answer, EXTENDED_HEADER_RESERVED));
        Emit(" entries-written="); EmitDecimal(written); Emit("\r\n");
    }

    /* own-handles */
    {
        DWORD foundEvent, foundMutex, foundDuplicate, index, notKernel = 0, backTraced = 0;
        const BYTE *event = FindOwnHandle(answer, count, ownProcess, inheritable, &foundEvent);
        const BYTE *mutex = FindOwnHandle(answer, count, ownProcess, protectedMutex, &foundMutex);
        const BYTE *duplicate = FindOwnHandle(answer, count, ownProcess, synchronizeOnly, &foundDuplicate);
        BOOL ok = foundEvent == 1 && foundMutex == 1 && foundDuplicate == 1;
        for (index = 0; index < count; index++) {
            const BYTE *entry = answer + EXTENDED_HEADER_BYTES + index * EXTENDED_ENTRY_BYTES;
            if (ReadUlong(entry, EXTENDED_ENTRY_OBJECT) < KERNEL_SPACE_START) notKernel++;
            if (ReadUshort(entry, EXTENDED_ENTRY_BACK_TRACE_INDEX) != 0) backTraced++;
        }
        if (ok) {
            ok = ReadUlong(event, EXTENDED_ENTRY_GRANTED_ACCESS) == EVENT_ALL_ACCESS_ &&
                 ReadUlong(event, EXTENDED_ENTRY_ATTRIBUTES) == OBJ_INHERIT_ &&
                 ReadUlong(mutex, EXTENDED_ENTRY_GRANTED_ACCESS) == MUTANT_ALL_ACCESS_ &&
                 ReadUlong(mutex, EXTENDED_ENTRY_ATTRIBUTES) == OBJ_PROTECT_CLOSE_ &&
                 ReadUlong(duplicate, EXTENDED_ENTRY_GRANTED_ACCESS) == SYNCHRONIZE_ &&
                 ReadUlong(duplicate, EXTENDED_ENTRY_ATTRIBUTES) == 0 &&
                 ReadUlong(duplicate, EXTENDED_ENTRY_OBJECT) == ReadUlong(event, EXTENDED_ENTRY_OBJECT) &&
                 ReadUshort(duplicate, EXTENDED_ENTRY_OBJECT_TYPE_INDEX) ==
                     ReadUshort(event, EXTENDED_ENTRY_OBJECT_TYPE_INDEX) &&
                 ReadUshort(mutex, EXTENDED_ENTRY_OBJECT_TYPE_INDEX) !=
                     ReadUshort(event, EXTENDED_ENTRY_OBJECT_TYPE_INDEX) &&
                 ReadUlong(event, EXTENDED_ENTRY_OBJECT) != ReadUlong(mutex, EXTENDED_ENTRY_OBJECT);
        }
        Verdict(ok && notKernel == 0 && backTraced == 0, "own-handles");
        Emit(" found="); EmitDecimal(foundEvent); Emit(","); EmitDecimal(foundMutex); Emit(",");
        EmitDecimal(foundDuplicate);
        if (event != NULL) {
            Emit(" event-access="); EmitHex(ReadUlong(event, EXTENDED_ENTRY_GRANTED_ACCESS));
            Emit(" event-attributes="); EmitDecimal(ReadUlong(event, EXTENDED_ENTRY_ATTRIBUTES));
            Emit(" event-type="); EmitDecimal(ReadUshort(event, EXTENDED_ENTRY_OBJECT_TYPE_INDEX));
        }
        if (mutex != NULL) {
            Emit(" mutex-attributes="); EmitDecimal(ReadUlong(mutex, EXTENDED_ENTRY_ATTRIBUTES));
            Emit(" mutex-type="); EmitDecimal(ReadUshort(mutex, EXTENDED_ENTRY_OBJECT_TYPE_INDEX));
        }
        Emit(" objects-outside-kernel="); EmitDecimal(notKernel);
        Emit(" back-traced="); EmitDecimal(backTraced); Emit("\r\n");
    }

    /* matches-class-16: this process's handles both ways */
    classic = QueryWhole(query, SYSTEM_HANDLE_INFORMATION_CLASS, &classicSize, &classicReturned, &classicStatus);
    {
        DWORD classicCount = classic != NULL ? ReadUlong(classic, 0) : 0;
        DWORD index, ownClassic = 0, ownExtended = 0, unmatched = 0;
        for (index = 0; index < count; index++)
            if (ReadUlong(answer + EXTENDED_HEADER_BYTES + index * EXTENDED_ENTRY_BYTES,
                          EXTENDED_ENTRY_PROCESS_ID) == ownProcess)
                ownExtended++;
        for (index = 0; classic != NULL && classicStatus == STATUS_SUCCESS_ && index < classicCount; index++) {
            const BYTE *entry = classic + CLASSIC_HEADER_BYTES + index * CLASSIC_ENTRY_BYTES;
            DWORD found;
            const BYTE *extended;
            if (ReadUshort(entry, CLASSIC_ENTRY_PROCESS_ID) != (WORD)ownProcess) continue;
            ownClassic++;
            extended = FindOwnHandle(answer, count, ownProcess,
                                     (HANDLE)(ULONG_PTR)ReadUshort(entry, CLASSIC_ENTRY_HANDLE_VALUE), &found);
            if (extended == NULL || found != 1 ||
                ReadUlong(extended, EXTENDED_ENTRY_OBJECT) != ReadUlong(entry, CLASSIC_ENTRY_OBJECT) ||
                ReadUlong(extended, EXTENDED_ENTRY_GRANTED_ACCESS) != ReadUlong(entry, CLASSIC_ENTRY_GRANTED_ACCESS) ||
                ReadUlong(extended, EXTENDED_ENTRY_ATTRIBUTES) != entry[CLASSIC_ENTRY_ATTRIBUTES] ||
                ReadUshort(extended, EXTENDED_ENTRY_OBJECT_TYPE_INDEX) != entry[CLASSIC_ENTRY_OBJECT_TYPE_INDEX])
                unmatched++;
        }
        Verdict(classicStatus == STATUS_SUCCESS_ && ownClassic > 0 && ownClassic == ownExtended && unmatched == 0,
                "matches-class-16");
        Emit(" class-16-status="); EmitHex(classicStatus);
        Emit(" own-class-16="); EmitDecimal(ownClassic); Emit(" own-class-64="); EmitDecimal(ownExtended);
        Emit(" unmatched="); EmitDecimal(unmatched); Emit("\r\n");
    }

    /* too-small: room for half the handles */
    {
        DWORD length = EXTENDED_HEADER_BYTES + (count / 2) * EXTENDED_ENTRY_BYTES;
        DWORD total;
        Fill(answer, size);
        returned = 0;
        status = (DWORD)query(SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS, answer, length, &returned);
        total = ReadUlong(answer, EXTENDED_NUMBER_OF_HANDLES);
        Verdict(status == STATUS_INFO_LENGTH_MISMATCH_ && returned > length &&
                returned == EXTENDED_HEADER_BYTES + total * EXTENDED_ENTRY_BYTES &&
                ReadUlong(answer + length, 0) == FILL_PATTERN, "too-small");
        Emit(" status="); EmitHex(status); Emit(" length="); EmitDecimal(length);
        Emit(" returned="); EmitDecimal(returned); Emit(" handles="); EmitDecimal(total); Emit("\r\n");
    }

    /* no-return-length */
    status = (DWORD)query(SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS, answer, size, NULL);
    StatusVerdict("no-return-length", status, STATUS_SUCCESS_);

    /* buffers the caller cannot write, and misaligned ones */
    freed = Allocate(size);
    if (freed != NULL) VirtualFree(freed, 0, MEM_RELEASE_);
    status = (DWORD)query(SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS, freed, size, &returned);
    StatusVerdict("buffer-freed", status, STATUS_ACCESS_VIOLATION_);
    status = (DWORD)query(SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS, (PVOID)(ULONG_PTR)KERNEL_SPACE_START, size,
                          &returned);
    StatusVerdict("buffer-kernel", status, STATUS_ACCESS_VIOLATION_);
    status = (DWORD)query(SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS, answer + 2, size - 2, &returned);
    StatusVerdict("buffer-misaligned", status, STATUS_DATATYPE_MISALIGNMENT_);
    status = (DWORD)query(SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS, answer, size, (ULONG *)freed);
    StatusVerdict("return-length-freed", status, STATUS_ACCESS_VIOLATION_);
    status = (DWORD)query(SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS, answer, size, (ULONG *)(small + 1));
    StatusVerdict("return-length-unaligned", status, STATUS_SUCCESS_);

    /* crash-handler-loop: Crashpad's loop */
    {
        DWORD loopSize = CRASH_HANDLER_FIRST_BYTES;
        BYTE *buffer = NULL;
        int tries;
        status = 0xFFFFFFFFUL;
        for (tries = 1; tries <= CRASH_HANDLER_TRIES; tries++) {
            buffer = Allocate(loopSize);
            if (buffer == NULL) break;
            status = (DWORD)query(SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS, buffer, loopSize, &returned);
            if (status != STATUS_INFO_LENGTH_MISMATCH_) break;
            VirtualFree(buffer, 0, MEM_RELEASE_);
            buffer = NULL;
            loopSize *= 2;
        }
        Verdict(status == STATUS_SUCCESS_, "crash-handler-loop");
        Emit(" status="); EmitHex(status); Emit(" tries=");
        EmitDecimal((DWORD)(tries <= CRASH_HANDLER_TRIES ? tries : 0)); Emit("\r\n");
        if (buffer != NULL) VirtualFree(buffer, 0, MEM_RELEASE_);
    }

finish:
    if (answer != NULL) VirtualFree(answer, 0, MEM_RELEASE_);
    if (classic != NULL) VirtualFree(classic, 0, MEM_RELEASE_);
    SetHandleInformation(protectedMutex, HANDLE_FLAG_PROTECT_FROM_CLOSE_, 0);
    CloseHandle(protectedMutex);
    CloseHandle(synchronizeOnly);
    CloseHandle(inheritable);
    Emit("HANDLEX: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
