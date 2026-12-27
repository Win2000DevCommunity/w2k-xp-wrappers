/*===========================================================================
  idesearchtest.c -- IDESRCHT.EXE: on-target test of Windows XP's quick search
                     for the drives of an IDE channel, which ExNtos.sys gives
                     Windows 2000's port driver atapi.sys
                     (modules/exntos/exntos_idesearch.c).

  Windows searches a channel when it starts, after a sleep state and when the
  Device Manager is told to look for new hardware. The test asks for the last
  one (CM_Reenumerate_DevNode), channel by channel, and measures it. A slave
  that is not there costs Windows 2000 about five seconds at every search,
  Windows XP three seconds once and up to one second from then on.

  For every channel of atapi.sys:
    same-drives         the search has found the drives that were there;
  for a channel with a master and no slave:
    first-search        with no SlaveDeviceDetectionTimeout in the channel's
                        registry key: the slave has its three seconds, and
                        nothing else is waited for;
    limit-learned       the search has written the value, 1;
    next-search         the slave has one second -- on Windows XP the rest of
                        the driver's current second, on Windows 2000 a whole
                        one;
    given-limit         with a value of 2, as an administrator may set it, the
                        slave has two seconds;
    given-limit-kept    the value is still 2;
  for a channel with a slave:
    slave-with-limit    with a value of 1 the slave is found all the same;
    limit-taken-back    (Windows 2000 only) the value is gone: a slave that is
                        there has its three seconds the next time. Windows XP
                        keeps the value, which is reported as INFO.
  The values are left as a search leaves them.

  Usage: IDESRCHT.EXE [seconds]. With a number of seconds, searches follow one
  another for that long while two threads write files past the cache, read
  them back and compare them: the drives must work on, and stay, while their
  channels are searched (stress-*).

  Administrators only (the right to load drivers). Results on the console and
  COM1, "IDESRCH: PASS|FAIL|INFO <check> channel=<n> <value>", "IDESRCH: RESULT
  pass=<n> fail=<m>"; the exit code is the number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, LPVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) DWORD   WINAPI SetFilePointer(HANDLE, LONG, LONG *, DWORD);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) DWORD   WINAPI GetVersion(void);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) LPVOID  WINAPI VirtualAlloc(LPVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID parameter);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, THREAD_ROUTINE, PVOID, DWORD, PDWORD);

typedef struct { DWORD LowPart; LONG HighPart; } PRIVILEGE_LUID;
typedef struct { DWORD PrivilegeCount; PRIVILEGE_LUID Luid; DWORD Attributes; } ONE_PRIVILEGE;
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
__declspec(dllimport) BOOL    WINAPI LookupPrivilegeValueW(LPCWSTR, LPCWSTR, PRIVILEGE_LUID *);
__declspec(dllimport) BOOL    WINAPI AdjustTokenPrivileges(HANDLE, BOOL, ONE_PRIVILEGE *, DWORD, PVOID, PDWORD);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);

/* setupapi.h, cfgmgr32.h */
typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } DEVICE_CLASS_GUID;
typedef struct { DWORD Size; DEVICE_CLASS_GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } DEVICE_INFO;
__declspec(dllimport) HANDLE  WINAPI SetupDiGetClassDevsW(const DEVICE_CLASS_GUID *, LPCWSTR, HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiEnumDeviceInfo(HANDLE, DWORD, DEVICE_INFO *);
__declspec(dllimport) BOOL    WINAPI SetupDiGetDeviceRegistryPropertyW(HANDLE, DEVICE_INFO *, DWORD, PDWORD, BYTE *, DWORD,
                                                                       PDWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiDestroyDeviceInfoList(HANDLE);
__declspec(dllimport) DWORD   WINAPI CM_Reenumerate_DevNode(DWORD, ULONG);
__declspec(dllimport) DWORD   WINAPI CM_Get_Child(DWORD *, DWORD, ULONG);
__declspec(dllimport) DWORD   WINAPI CM_Get_Sibling(DWORD *, DWORD, ULONG);
__declspec(dllimport) DWORD   WINAPI CM_Get_Device_IDW(DWORD, LPWSTR, ULONG, ULONG);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define GENERIC_READ_               0x80000000UL
#define GENERIC_WRITE_              0x40000000UL
#define CREATE_ALWAYS_              2UL
#define OPEN_EXISTING_              3UL
#define FILE_FLAG_NO_BUFFERING_     0x20000000UL
#define FILE_FLAG_WRITE_THROUGH_    0x80000000UL
#define MEM_COMMIT_                 0x00001000UL
#define PAGE_READWRITE_             0x00000004UL
#define INFINITE_                   0xFFFFFFFFUL
#define TOKEN_ADJUST_PRIVILEGES_    0x0020UL
#define TOKEN_QUERY_                0x0008UL
#define SE_PRIVILEGE_ENABLED_       0x00000002UL
#define HKEY_LOCAL_MACHINE_         ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_READ_                   0x00020019UL
#define KEY_WRITE_                  0x00020006UL
#define REG_DWORD_                  4UL
#define DIGCF_PRESENT_              0x00000002UL
#define SPDRP_SERVICE_              0x00000004UL
#define SPDRP_DRIVER_               0x00000009UL    /* the device's key below Control\Class */
#define CM_REENUMERATE_SYNCHRONOUS_ 0x00000001UL
#define MAX_PATH_CHARACTERS         260

/*---------------------------------------------------------------------------
  Output: console and COM1.
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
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
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitLine(const char *verdict, const char *check, DWORD channel, const char *unit, DWORD value)
{
    Emit("IDESRCH: "); Emit(verdict); Emit(" "); Emit(check); Emit(" channel="); EmitUnsigned(channel);
    Emit(" "); Emit(unit); Emit("="); EmitUnsigned(value); Emit("\n");
}

static BOOL Check(BOOL passed, const char *check, DWORD channel, const char *unit, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    EmitLine(passed ? "PASS" : "FAIL", check, channel, unit, value);
    return passed;
}

static BOOL IsWindows2000(void)
{
    DWORD version = GetVersion();
    return (version & 0xFF) == 5 && ((version >> 8) & 0xFF) == 0;
}

/*---------------------------------------------------------------------------
  The channels: the devices of the hard disk controller class whose driver is
  atapi.sys.
---------------------------------------------------------------------------*/
#define MAXIMUM_CHANNELS            16
#define DRIVES_PER_CHANNEL          2
#define DEVICE_ID_CHARACTERS        200

typedef struct {
    DWORD DevInst;
    WCHAR KeyPath[MAX_PATH_CHARACTERS];     /* its registry key, below HKEY_LOCAL_MACHINE */
} IDE_CHANNEL;

typedef struct {
    DWORD Count;
    WCHAR DeviceIds[DRIVES_PER_CHANNEL + 1][DEVICE_ID_CHARACTERS];
} CHANNEL_DRIVES;

static const DEVICE_CLASS_GUID kHardDiskControllers =
    { 0x4d36e96a, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
static const WCHAR kClassKeys[] = L"SYSTEM\\CurrentControlSet\\Control\\Class\\";
static const WCHAR kSlaveLimit[] = L"SlaveDeviceDetectionTimeout";

static IDE_CHANNEL g_channels[MAXIMUM_CHANNELS];
static DWORD       g_channelCount;

static BOOL SameText(const WCHAR *first, const WCHAR *second)
{
    for (; ; first++, second++) {
        WCHAR a = *first, b = *second;
        if (a >= 'A' && a <= 'Z') a = (WCHAR)(a + ('a' - 'A'));
        if (b >= 'A' && b <= 'Z') b = (WCHAR)(b + ('a' - 'A'));
        if (a != b) return FALSE;
        if (a == 0) return TRUE;
    }
}

static void AppendText(WCHAR *text, DWORD capacity, const WCHAR *addition)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    while (*addition != 0 && length + 1 < capacity) text[length++] = *addition++;
    text[length] = 0;
}

static void FindChannels(void)
{
    HANDLE devices = SetupDiGetClassDevsW(&kHardDiskControllers, NULL, NULL, DIGCF_PRESENT_);
    DEVICE_INFO device;
    WCHAR text[MAX_PATH_CHARACTERS];
    DWORD index;
    if (devices == INVALID_HANDLE_VALUE_) return;
    for (index = 0; g_channelCount < MAXIMUM_CHANNELS; index++) {
        IDE_CHANNEL *channel = &g_channels[g_channelCount];
        device.Size = sizeof(device);
        if (!SetupDiEnumDeviceInfo(devices, index, &device)) break;
        if (!SetupDiGetDeviceRegistryPropertyW(devices, &device, SPDRP_SERVICE_, NULL, (BYTE *)text, sizeof(text), NULL) ||
            !SameText(text, L"atapi") ||
            !SetupDiGetDeviceRegistryPropertyW(devices, &device, SPDRP_DRIVER_, NULL, (BYTE *)text, sizeof(text), NULL))
            continue;
        channel->DevInst = device.DevInst;
        channel->KeyPath[0] = 0;
        AppendText(channel->KeyPath, MAX_PATH_CHARACTERS, kClassKeys);
        AppendText(channel->KeyPath, MAX_PATH_CHARACTERS, text);
        g_channelCount++;
    }
    SetupDiDestroyDeviceInfoList(devices);
}

static void ReadDrives(const IDE_CHANNEL *channel, CHANNEL_DRIVES *drives)
{
    DWORD device, next;
    drives->Count = 0;
    if (CM_Get_Child(&device, channel->DevInst, 0) != 0) return;
    for (;;) {
        if (drives->Count > DRIVES_PER_CHANNEL) return;
        if (CM_Get_Device_IDW(device, drives->DeviceIds[drives->Count], DEVICE_ID_CHARACTERS, 0) == 0) drives->Count++;
        if (CM_Get_Sibling(&next, device, 0) != 0) return;
        device = next;
    }
}

static BOOL SameDrives(const CHANNEL_DRIVES *first, const CHANNEL_DRIVES *second)
{
    DWORD index;
    if (first->Count != second->Count) return FALSE;
    for (index = 0; index < first->Count; index++)
        if (!SameText(first->DeviceIds[index], second->DeviceIds[index])) return FALSE;
    return TRUE;
}

/* A search of the channel; the milliseconds it took. The call returns when
   the search is over. */
static DWORD Search(const IDE_CHANNEL *channel)
{
    DWORD begin = GetTickCount();
    if (CM_Reenumerate_DevNode(channel->DevInst, CM_REENUMERATE_SYNCHRONOUS_) != 0) return 0xFFFFFFFFUL;
    return GetTickCount() - begin;
}

/*---------------------------------------------------------------------------
  The channel's registry values.
---------------------------------------------------------------------------*/
/* 0 when the value is not there, as the driver takes it. */
static DWORD ReadChannelValue(const IDE_CHANNEL *channel, const WCHAR *valueName)
{
    DWORD value = 0, type = 0, bytes = sizeof(value);
    HANDLE key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, channel->KeyPath, 0, KEY_READ_, &key) != 0) return 0;
    if (RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)&value, &bytes) != 0 || type != REG_DWORD_) value = 0;
    RegCloseKey(key);
    return value;
}

/* 0 takes the value away. */
static void SetSlaveLimit(const IDE_CHANNEL *channel, DWORD seconds)
{
    HANDLE key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, channel->KeyPath, 0, KEY_WRITE_, &key) != 0) return;
    if (seconds == 0) RegDeleteValueW(key, kSlaveLimit);
    else RegSetValueExW(key, kSlaveLimit, 0, REG_DWORD_, (const BYTE *)&seconds, sizeof(seconds));
    RegCloseKey(key);
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
/* The driver's seconds are those of its clock, whose current second is over
   sooner; what else a search does takes a few milliseconds, on an emulator
   more. Windows 2000's own search takes two seconds longer than each. */
#define LONGEST_FIRST_SEARCH_MS     3600    /* three of the driver's seconds */
#define LONGEST_NEXT_SEARCH_MS      1600    /* one second                    */
#define LONGEST_GIVEN_SEARCH_MS     2600    /* two                           */
#define SHORTEST_GIVEN_SEARCH_MS    900
#define LONGEST_FULL_SEARCH_MS      900     /* both drives answer            */

static void TestMissingSlave(const IDE_CHANNEL *channel, DWORD number)
{
    DWORD milliseconds;

    SetSlaveLimit(channel, 0);
    milliseconds = Search(channel);
    Check(milliseconds <= LONGEST_FIRST_SEARCH_MS, "first-search", number, "ms", milliseconds);
    Check(ReadChannelValue(channel, kSlaveLimit) == 1, "limit-learned", number, "seconds",
          ReadChannelValue(channel, kSlaveLimit));
    milliseconds = Search(channel);
    Check(milliseconds <= LONGEST_NEXT_SEARCH_MS, "next-search", number, "ms", milliseconds);

    SetSlaveLimit(channel, 2);
    milliseconds = Search(channel);
    Check(milliseconds >= SHORTEST_GIVEN_SEARCH_MS && milliseconds <= LONGEST_GIVEN_SEARCH_MS, "given-limit", number, "ms",
          milliseconds);
    Check(ReadChannelValue(channel, kSlaveLimit) == 2, "given-limit-kept", number, "seconds",
          ReadChannelValue(channel, kSlaveLimit));
    SetSlaveLimit(channel, 1);
}

static void TestPresentSlave(const IDE_CHANNEL *channel, DWORD number)
{
    DWORD milliseconds, limit;

    SetSlaveLimit(channel, 1);
    milliseconds = Search(channel);
    limit = ReadChannelValue(channel, kSlaveLimit);
    Check(milliseconds <= LONGEST_FULL_SEARCH_MS, "slave-with-limit", number, "ms", milliseconds);
    if (IsWindows2000()) Check(limit == 0, "limit-taken-back", number, "seconds", limit);
    else EmitLine("INFO", "limit-taken-back", number, "seconds", limit);
    SetSlaveLimit(channel, 0);
}

static void TestChannel(const IDE_CHANNEL *channel, DWORD number)
{
    CHANNEL_DRIVES before, after;
    DWORD limit = ReadChannelValue(channel, kSlaveLimit);

    ReadDrives(channel, &before);
    EmitLine("INFO", "drives", number, "count", before.Count);
    EmitLine("INFO", "slave-limit-found", number, "seconds", limit);
    if (before.Count == DRIVES_PER_CHANNEL) TestPresentSlave(channel, number);
    else if (before.Count == 1 && ReadChannelValue(channel, L"MasterDeviceType") != 0) TestMissingSlave(channel, number);
    else EmitLine("INFO", "search", number, "ms", Search(channel));
    ReadDrives(channel, &after);
    Check(SameDrives(&before, &after), "same-drives", number, "count", after.Count);
}

/*---------------------------------------------------------------------------
  Searches while the disks work.
---------------------------------------------------------------------------*/
#define TRANSFER_BYTES              65536UL
#define TRANSFERS_PER_FILE          16
#define FILE_THREADS                2

typedef struct {
    WCHAR         Path[MAX_PATH_CHARACTERS];
    DWORD         Seed;
    DWORD         FilesCompared;
    DWORD         Errors;
    volatile LONG *Stop;
} FILE_WORK;

static DWORD PatternWord(DWORD seed, DWORD transfer, DWORD index)
{
    return (seed * 1000003UL + transfer) * 2654435761UL + index * 40503UL;
}

/* The file written once more past the cache, read back and compared. It keeps
   its place on the disk, so that hours of it need no more room. */
static BOOL WriteAndCompareFile(HANDLE file, DWORD *buffer, DWORD seed)
{
    const DWORD words = TRANSFER_BYTES / sizeof(DWORD);
    DWORD transfer, index, bytes;
    BOOL good = TRUE;
    SetFilePointer(file, 0, NULL, 0);
    for (transfer = 0; good && transfer < TRANSFERS_PER_FILE; transfer++) {
        for (index = 0; index < words; index++) buffer[index] = PatternWord(seed, transfer, index);
        good = WriteFile(file, buffer, TRANSFER_BYTES, &bytes, NULL) && bytes == TRANSFER_BYTES;
    }
    SetFilePointer(file, 0, NULL, 0);
    for (transfer = 0; good && transfer < TRANSFERS_PER_FILE; transfer++) {
        good = ReadFile(file, buffer, TRANSFER_BYTES, &bytes, NULL) && bytes == TRANSFER_BYTES;
        for (index = 0; good && index < words; index++) good = buffer[index] == PatternWord(seed, transfer, index);
    }
    return good;
}

static DWORD WINAPI FileThread(PVOID parameter)
{
    FILE_WORK *work = (FILE_WORK *)parameter;
    DWORD *buffer = (DWORD *)VirtualAlloc(NULL, TRANSFER_BYTES, MEM_COMMIT_, PAGE_READWRITE_);
    HANDLE file = CreateFileW(work->Path, GENERIC_READ_ | GENERIC_WRITE_, 0, NULL, CREATE_ALWAYS_,
                              FILE_FLAG_NO_BUFFERING_ | FILE_FLAG_WRITE_THROUGH_, NULL);
    if (file == INVALID_HANDLE_VALUE_) return 0;
    while (buffer != NULL && *work->Stop == 0) {
        if (WriteAndCompareFile(file, buffer, work->Seed + work->FilesCompared * FILE_THREADS)) work->FilesCompared++;
        else work->Errors++;
    }
    CloseHandle(file);
    DeleteFileW(work->Path);
    return 0;
}

static void TestSearchesUnderLoad(DWORD seconds)
{
    static FILE_WORK work[FILE_THREADS];
    static CHANNEL_DRIVES before[MAXIMUM_CHANNELS], after;
    static const WCHAR *const fileNames[FILE_THREADS] = { L"IDESRCH1.TMP", L"IDESRCH2.TMP" };
    HANDLE threads[FILE_THREADS];
    volatile LONG stop = 0;
    DWORD begin, index, searches = 0, longest = 0, files = 0, errors = 0, changed = 0;

    for (index = 0; index < g_channelCount; index++) ReadDrives(&g_channels[index], &before[index]);
    for (index = 0; index < FILE_THREADS; index++) {
        GetTempPathW(MAX_PATH_CHARACTERS, work[index].Path);
        AppendText(work[index].Path, MAX_PATH_CHARACTERS, fileNames[index]);
        work[index].Seed = index + 1;
        work[index].Stop = &stop;
        threads[index] = CreateThread(NULL, 0, FileThread, &work[index], 0, NULL);
    }
    begin = GetTickCount();
    while (GetTickCount() - begin < seconds * 1000) {
        for (index = 0; index < g_channelCount; index++) {
            DWORD milliseconds = Search(&g_channels[index]);
            if (milliseconds > longest) longest = milliseconds;
            searches++;
            ReadDrives(&g_channels[index], &after);
            if (!SameDrives(&before[index], &after)) changed++;
        }
    }
    stop = 1;
    for (index = 0; index < FILE_THREADS; index++) {
        if (threads[index] == NULL) continue;
        WaitForSingleObject(threads[index], INFINITE_);
        CloseHandle(threads[index]);
        files += work[index].FilesCompared;
        errors += work[index].Errors;
    }
    EmitLine("INFO", "stress-longest-search", 0, "ms", longest);
    Check(searches > 0 && changed == 0, "stress-same-drives", 0, "searches", searches);
    Check(files > 0 && errors == 0, "stress-files", 0, "files", files);
    if (errors != 0) EmitLine("INFO", "stress-file-errors", 0, "errors", errors);
}

/*---------------------------------------------------------------------------
  The program.
---------------------------------------------------------------------------*/
static void EnableDriverPrivilege(void)
{
    ONE_PRIVILEGE privilege;
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES_ | TOKEN_QUERY_, &token)) return;
    privilege.PrivilegeCount = 1;
    privilege.Attributes = SE_PRIVILEGE_ENABLED_;
    if (LookupPrivilegeValueW(NULL, L"SeLoadDriverPrivilege", &privilege.Luid))
        AdjustTokenPrivileges(token, FALSE, &privilege, 0, NULL, NULL);
    CloseHandle(token);
}

/* The number after the program's name, or 0. */
static DWORD SecondsFromCommandLine(void)
{
    const WCHAR *text = GetCommandLineW();
    DWORD seconds = 0;
    if (*text == '"') { for (text++; *text != 0 && *text != '"'; text++) { } if (*text == '"') text++; }
    else while (*text != 0 && *text != ' ') text++;
    while (*text == ' ') text++;
    for (; *text >= '0' && *text <= '9'; text++) seconds = seconds * 10 + (DWORD)(*text - '0');
    return seconds;
}

void __stdcall start(void)
{
    DWORD seconds = SecondsFromCommandLine(), index;

    EnableDriverPrivilege();
    FindChannels();
    EmitLine("INFO", "channels", 0, "count", g_channelCount);
    for (index = 0; index < g_channelCount; index++) TestChannel(&g_channels[index], index + 1);
    if (seconds != 0 && g_channelCount != 0) TestSearchesUnderLoad(seconds);
    Emit("IDESRCH: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
