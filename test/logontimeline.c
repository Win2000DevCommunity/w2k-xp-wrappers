/*===========================================================================
  logontimeline.c -- LOGONTL.EXE: the start-up and logon timeline of the
                     running Windows, measured from inside it.

  Started at logon from HKEY_CURRENT_USER\...\CurrentVersion\Run (the measuring
  harness, harness/measure-logon.sh, registers it), it reports when each
  process of the start-up and the logon was created, in milliseconds after the
  system started, read from the kernel's own records:

    * the boot time -- SystemTimeOfDayInformation's BootTime -- and every
      process's CreateTime -- SystemProcessInformation (NtQuerySystemInformation
      classes 3 and 5, which Windows 2000 and XP both answer);
    * every process created since the start, by image name, with its creation
      time and the processor time (kernel + user) it has used so far -- which
      shows the work each did, not only when it started -- and this program
      itself (GetTickCount at its first instruction: the moment Explorer, the
      shell, ran the Run key -- the end of the logon);
    * the number of modules (DLLs) loaded in this process, from the loader's
      own list (PEB_LDR_DATA) -- what an ordinary program pays at start;
    * with a number of seconds on the command line ("LOGONTL.EXE 40"), the same
      process list once more that long after the first: the services that started
      only after the logon, and what each process had used by then.

  Output: one line per value on COM1 (and the console),
      "LOGONTL: <name> <field>=<value>" (the second list: "LOGONTL: later
      <name> <field>=<value>"), then "LOGONTL: DONE".
  Names are the processes' image names, which are not translated in any
  language of Windows; nothing here depends on a path or a drive letter.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) PVOID   WINAPI VirtualAlloc(PVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) LONG    WINAPI NtQuerySystemInformation(ULONG, PVOID, ULONG, PULONG);

#define STD_OUTPUT_HANDLE_              ((DWORD)-11)
#define GENERIC_WRITE_                  0x40000000UL
#define OPEN_EXISTING_                  3UL
#define INVALID_HANDLE_VALUE_           ((HANDLE)(LONG_PTR)-1)
#define MEM_COMMIT_RESERVE_             0x3000UL
#define PAGE_READWRITE_                 0x04UL
#define SYSTEM_TIME_OF_DAY_INFORMATION  3
#define SYSTEM_PROCESS_INFORMATION      5
#define PROCESS_LIST_BYTES              (512 * 1024)
#define FILETIME_UNITS_PER_MILLISECOND  10000
#define MILLISECONDS_PER_SECOND         1000

/* The second list's delay when the command line names none: 0, no second list.
   A build for a machine whose Run key starts the program without arguments can
   set another default. */
#ifndef DEFAULT_SECOND_LIST_SECONDS
#define DEFAULT_SECOND_LIST_SECONDS     0
#endif

/* SYSTEM_PROCESS_INFORMATION's fields this program reads (Windows 2000 and XP
   share them, x86): NextEntryOffset at 0, CreateTime at 20h, UserTime at 28h,
   KernelTime at 30h, ImageName (UNICODE_STRING) at 38h, UniqueProcessId at
   44h. */
#define SPI_NEXT_ENTRY_OFFSET   0x00
#define SPI_CREATE_TIME         0x20
#define SPI_USER_TIME           0x28
#define SPI_KERNEL_TIME         0x30
#define SPI_IMAGE_NAME_LENGTH   0x38
#define SPI_IMAGE_NAME_BUFFER   0x3C
#define SPI_PROCESS_ID          0x44

/*---------------------------------------------------------------------------
  Output: COM1 (opened per line, as the other on-target tests do) + console
---------------------------------------------------------------------------*/
static char  g_line[256];
static DWORD g_lineLength;

static void FlushLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    DWORD written;
    HANDLE port = INVALID_HANDLE_VALUE_;
    int attempt;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), g_line, g_lineLength, &written, NULL);
    for (attempt = 0; attempt < 25 && port == INVALID_HANDLE_VALUE_; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port == INVALID_HANDLE_VALUE_) Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE_) {
        WriteFile(port, g_line, g_lineLength, &written, NULL);
        CloseHandle(port);
    }
    g_lineLength = 0;
}

static void Put(const char *text)
{
    while (*text != 0 && g_lineLength < sizeof(g_line) - 2) {
        g_line[g_lineLength++] = *text;
        if (*text++ == '\n') FlushLine();
    }
}

static void PutUnsigned(DWORD value)
{
    char digits[11];
    int position = 10;
    digits[position] = 0;
    do { digits[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Put(digits + position);
}

/* a process image name (ASCII letters; anything else as '?') */
static void PutImageName(const WCHAR *name, USHORT lengthBytes)
{
    char one[2] = { 0, 0 };
    USHORT index;
    for (index = 0; index < lengthBytes / sizeof(WCHAR); index++) {
        one[0] = (name[index] > 0x20 && name[index] < 0x7F) ? (char)name[index] : '?';
        Put(one);
    }
}

static ULONGLONG ReadTime(const BYTE *entry, DWORD offset)
{
    return *(const ULONGLONG *)(entry + offset);
}

/* 100-nanosecond units to milliseconds with one 64-by-32-bit division (the
   processor's DIV: no C runtime helper); a span past 49 days, whose quotient
   would not fit, is reported as 0xFFFFFFFF. */
static DWORD Milliseconds(ULONGLONG hundredNanoseconds)
{
    DWORD high = (DWORD)(hundredNanoseconds >> 32), low = (DWORD)hundredNanoseconds, quotient, remainder;
    if (high >= FILETIME_UNITS_PER_MILLISECOND) return 0xFFFFFFFFUL;
    __asm__ ("divl %4" : "=a"(quotient), "=d"(remainder) : "a"(low), "d"(high), "r"((DWORD)FILETIME_UNITS_PER_MILLISECOND));
    (void)remainder;
    return quotient;
}

/* Every process created since the system started, with its creation time and
   the processor time it has used so far; "label" goes before each name. False
   when the kernel's records could not be read. */
static BOOL ReportProcesses(const char *label, BYTE *processes)
{
    ULONGLONG timeOfDay[6];                      /* SYSTEM_TIMEOFDAY_INFORMATION: BootTime first */
    ULONG returned = 0;
    BYTE *entry;

    if (processes == NULL ||
        NtQuerySystemInformation(SYSTEM_TIME_OF_DAY_INFORMATION, timeOfDay, sizeof(timeOfDay), &returned) < 0 ||
        NtQuerySystemInformation(SYSTEM_PROCESS_INFORMATION, processes, PROCESS_LIST_BYTES, &returned) < 0) {
        Put("LOGONTL: ERROR the kernel's process list could not be read\n");
        return FALSE;
    }
    for (entry = processes;; entry += *(const DWORD *)(entry + SPI_NEXT_ENTRY_OFFSET)) {
        USHORT nameBytes = *(const USHORT *)(entry + SPI_IMAGE_NAME_LENGTH);
        const WCHAR *name = *(const WCHAR *const *)(entry + SPI_IMAGE_NAME_BUFFER);
        ULONGLONG created = ReadTime(entry, SPI_CREATE_TIME);
        /* Every process of this start (the idle process has no name and no
           creation time; the System process was created at the boot time). */
        if (name != NULL && created >= timeOfDay[0]) {
            Put("LOGONTL: "); Put(label); PutImageName(name, nameBytes);
            Put(" pid="); PutUnsigned(*(const DWORD *)(entry + SPI_PROCESS_ID));
            Put(" start-ms="); PutUnsigned(Milliseconds(created - timeOfDay[0]));
            Put(" cpu-ms=");
            PutUnsigned(Milliseconds(ReadTime(entry, SPI_USER_TIME) + ReadTime(entry, SPI_KERNEL_TIME)));
            Put("\n");
        }
        if (*(const DWORD *)(entry + SPI_NEXT_ENTRY_OFFSET) == 0) break;
    }
    return TRUE;
}

/* How many modules the loader has loaded in this process: PEB (fs:[30h]) ->
   Ldr (+0Ch) -> InLoadOrderModuleList (+0Ch), a circular list headed there. */
static DWORD CountLoadedModules(void)
{
    BYTE *peb, *loaderData;
    void **head, **link;            /* LIST_ENTRY: Flink first */
    DWORD moduleCount = 0;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    loaderData = *(BYTE **)(peb + 0x0C);
    head = (void **)(loaderData + 0x0C);
    for (link = (void **)head[0]; link != head && moduleCount < 1000; link = (void **)link[0]) moduleCount++;
    return moduleCount;
}

/* The number at the end of the command line, or the build's default. */
static DWORD SecondListSeconds(void)
{
    const WCHAR *text = GetCommandLineW(), *end = text;
    DWORD seconds = 0, scale = 1;
    while (*end != 0) end++;
    while (end > text && end[-1] == ' ') end--;
    if (end == text || end[-1] < '0' || end[-1] > '9') return DEFAULT_SECOND_LIST_SECONDS;
    while (end > text && end[-1] >= '0' && end[-1] <= '9' && scale <= 1000) {
        seconds += (DWORD)(*--end - '0') * scale;
        scale *= 10;
    }
    return seconds;
}

void __stdcall start(void)
{
    DWORD selfMilliseconds = GetTickCount();     /* first: the end of the logon */
    BYTE *processes = (BYTE *)VirtualAlloc(NULL, PROCESS_LIST_BYTES, MEM_COMMIT_RESERVE_, PAGE_READWRITE_);
    DWORD secondListSeconds = SecondListSeconds();
    BOOL listed;

    Put("LOGONTL: self start-ms="); PutUnsigned(selfMilliseconds); Put("\n");
    listed = ReportProcesses("", processes);
    if (listed) {
        Put("LOGONTL: self modules="); PutUnsigned(CountLoadedModules()); Put("\n");
    }
    if (listed && secondListSeconds != 0) {
        Sleep(secondListSeconds * MILLISECONDS_PER_SECOND);
        listed = ReportProcesses("later ", processes);
    }
    Put("LOGONTL: DONE\n");
    ExitProcess(listed ? 0 : 1);
}
