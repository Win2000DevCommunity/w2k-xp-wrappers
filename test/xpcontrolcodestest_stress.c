/*===========================================================================
  xpcontrolcodestest_stress.c -- /stress SECONDS of XPCODES.EXE: the control
                                 codes from many threads at once, while other
                                 threads keep the same drives busy.

  Every worker asks, in a loop, what must have the same answer each time, or
  writes and reads back something of its own. A wrong answer is counted, and a
  request that never returns is noticed at the end.
===========================================================================*/
#include "xpcontrolcodestest.h"

typedef DWORD (WINAPI *THREAD_ROUTINE)(LPVOID);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, THREAD_ROUTINE, LPVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(VOID);
__declspec(dllimport) LPVOID  WINAPI VirtualAlloc(LPVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) UINT    WINAPI GetWindowsDirectoryW(LPWSTR, UINT);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);

#define CDROM_CHECK_VERIFY              0x00024800UL
#define CDROM_GET_CONFIGURATION         0x00024058UL
#define CDROM_GET_INQUIRY_DATA          0x00024064UL
#define CDROM_EXCLUSIVE_ACCESS          0x0002C05CUL
#define MOUNTMGR_QUERY_DOS_VOLUME_PATHS 0x006D0034UL
#define GENERIC_READ_WRITE              (GENERIC_READ_ | GENERIC_WRITE_)
#define CREATE_ALWAYS_                  2UL
#define NO_BUFFERING_WRITE_THROUGH      0xA0000000UL
#define COMMIT_AND_RESERVE              0x3000UL
#define READ_AND_WRITE_PAGES            4UL
#define WAIT_TIMEOUT_                   258UL
#define ERROR_MEDIA_CHANGED_            1110UL
#define SECTOR                          512u
#define BUFFER_BYTES                    0x20000u
#define FIRST_TRACK_SECTORS             63u             /* nothing changes them while Windows runs */

typedef struct {
    const char     *Name;
    THREAD_ROUTINE  Routine;
    DWORD           Argument;
    HANDLE          Thread;
    DWORD           Rounds, Wrong, LastWrong;
} WORKER;
static DWORD volatile g_end;                            /* GetTickCount() at which all stop    */
static DWORD g_scratchDisk;

static BOOL GoesOn(WORKER *worker) { worker->Rounds++; return (LONG)(g_end - GetTickCount()) > 0; }

static void Expect(WORKER *worker, BOOL isRight, DWORD what)
{
    if (isRight) return;
    worker->Wrong++;
    worker->LastWrong = what << 16 | (WORD)GetLastError();
}

static BYTE *Room(DWORD bytes) { return (BYTE *)VirtualAlloc(NULL, bytes, COMMIT_AND_RESERVE, READ_AND_WRITE_PAGES); }

/*---------------------------------------------------------------------------
  The workers.
---------------------------------------------------------------------------*/
static void ClearGaps(PARTITION_EX *partition)
{
    partition->Pad = 0;
    partition->Pad3 = 0;
    memset(partition->Pad2, 0, sizeof(partition->Pad2));
    memset(partition->Rest, 0, sizeof(partition->Rest));
}

static DWORD WINAPI AskDisk(LPVOID context)
{
    static const struct { DWORD Code, Length; } questions[] = {
        { DISK_GET_DRIVE_GEOMETRY_EX, 0x70 }, { DISK_GET_LENGTH_INFO, 8 }, { DISK_GET_PARTITION_INFO_EX, 0x90 },
        { DISK_GET_DRIVE_LAYOUT_EX, 0x30 + 16 * 0x90 }, { STORAGE_GET_HOTPLUG_INFO, 8 }, { PARTMGR_QUERY_DISK_SIGNATURE, 12 },
    };
    enum { QUESTIONS = sizeof(questions) / sizeof(questions[0]), ROOM = 0x1000 };
    WORKER *worker = (WORKER *)context;
    HANDLE device = OpenDisk(worker->Argument, GENERIC_READ_WRITE);
    BYTE *first = Room(QUESTIONS * ROOM), *again = Room(ROOM);
    DWORD errors[QUESTIONS], index, returned;
    memset(first, 0, QUESTIONS * ROOM);
    for (index = 0; index < QUESTIONS; index++)
        errors[index] = Ask(device, questions[index].Code, NULL, 0, first + index * ROOM, questions[index].Length, &returned);
    while (GoesOn(worker)) {
        index = worker->Rounds % QUESTIONS;
        memset(again, 0, ROOM);
        Expect(worker, Ask(device, questions[index].Code, NULL, 0, again, questions[index].Length, &returned) == errors[index], index);
        if (questions[index].Code == DISK_GET_PARTITION_INFO_EX) {      /* Windows XP leaves its gaps as they are */
            ClearGaps((PARTITION_EX *)(first + index * ROOM));
            ClearGaps((PARTITION_EX *)again);
        }
        Expect(worker, SameBytes(first + index * ROOM, again, questions[index].Length), 0x100 + index);
    }
    CloseHandle(device);
    return 0;
}

static DWORD WINAPI AskMountManager(LPVOID context)
{
    WORKER *worker = (WORKER *)context;
    HANDLE manager = CreateFileW(L"\\\\.\\MountPointManager", 0, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
    struct { USHORT Length; WCHAR Name[15]; } drive;
    struct { DWORD Length; WCHAR Text[500]; } first, again;
    WCHAR windows[300];
    DWORD returned = 0, error;
    GetWindowsDirectoryW(windows, 300);
    memcpy(drive.Name, L"\\DosDevices\\C:", 14 * sizeof(WCHAR));
    drive.Name[12] = windows[0];
    drive.Length = 14 * sizeof(WCHAR);
    memset(&first, 0, sizeof(first));
    error = Ask(manager, MOUNTMGR_QUERY_DOS_VOLUME_PATHS, &drive, 2 + drive.Length, &first, sizeof(first), &returned);
    Expect(worker, error == 0, 1);
    while (GoesOn(worker)) {
        memset(&again, 0, sizeof(again));
        Expect(worker, Ask(manager, MOUNTMGR_QUERY_DOS_VOLUME_PATHS, &drive, 2 + drive.Length, &again, sizeof(again), &returned) == error, 2);
        Expect(worker, SameBytes(&first, &again, sizeof(first)), 3);
        if ((worker->Rounds & 15) == 0) Sleep(1);
    }
    CloseHandle(manager);
    return 0;
}

/* A volume on dynamic disks, when there are so many. */
static DWORD WINAPI AskDynamicVolume(LPVOID context)
{
    WORKER *worker = (WORKER *)context;
    HANDLE volume = OpenDynamicVolume(worker->Argument);
    if (volume == INVALID_HANDLE_VALUE_) return 0;
    while (GoesOn(worker)) Expect(worker, IsDynamicVolumeRight(volume), 1);
    CloseHandle(volume);
    return 0;
}

/* Asks the CD-ROM drive, and locks it now and then. */
static DWORD WINAPI AskCdRom(LPVOID context)
{
    WORKER *worker = (WORKER *)context;
    HANDLE drive = OpenCdRomItself();
    DWORD configuration[4] = { 0, 0, 0, 0 }, returned, error;   /* GET_CONFIGURATION_IOCTL_INPUT: all features */
    struct { DWORD RequestType, Flags; char CallerName[64]; } lock;
    BYTE first[36], again[36], room[256];
    memset(first, 0, sizeof(first));
    if (drive == INVALID_HANDLE_VALUE_) return 0;
    Expect(worker, Ask(drive, CDROM_GET_INQUIRY_DATA, NULL, 0, first, sizeof(first), &returned) == 0, 1);
    while (GoesOn(worker)) {
        memset(again, 0, sizeof(again));
        Expect(worker, Ask(drive, CDROM_GET_INQUIRY_DATA, NULL, 0, again, sizeof(again), &returned) == 0 &&
                       SameBytes(first, again, sizeof(first)), 2);
        error = Ask(drive, CDROM_GET_CONFIGURATION, configuration, sizeof(configuration), room, sizeof(room), &returned);
        Expect(worker, error == 0 || error == ERROR_INVALID_FUNCTION_ || error == ERROR_MORE_DATA_, 3);
        if (worker->Rounds % 8 == 0) {
            memset(&lock, 0, sizeof(lock));
            lock.RequestType = 1;                       /* ExclusiveAccessLockDevice           */
            lock.Flags = 1;                             /*   although its volume is mounted    */
            memcpy(lock.CallerName, "XPCODES", 8);
            Expect(worker, Ask(drive, CDROM_EXCLUSIVE_ACCESS, &lock, sizeof(lock), NULL, 0, &returned) == 0, 4);
            Sleep(20);
            lock.RequestType = 2;                       /* ExclusiveAccessUnlockDevice         */
            Expect(worker, Ask(drive, CDROM_EXCLUSIVE_ACCESS, &lock, 8, NULL, 0, &returned) == 0, 5);
        }
        Sleep(5);
    }
    CloseHandle(drive);
    return 0;
}

/* Reads a sector of the disc, unless somebody has the drive for himself. When it
   is free again, the disc counts as a new one until somebody has asked for it. */
static DWORD WINAPI ReadCdRom(LPVOID context)
{
    WORKER *worker = (WORKER *)context;
    HANDLE drive = OpenCdRomItself();
    BYTE *first = Room(4096), *again = Room(4096);
    DWORD read = 0;
    BOOL hasFirst = FALSE;
    if (drive == INVALID_HANDLE_VALUE_) return 0;
    while (GoesOn(worker)) {
        SetFilePointer(drive, 16 * 2048, NULL, 0);
        if (ReadFile(drive, hasFirst ? again : first, 2048, &read, NULL) && read == 2048) {
            Expect(worker, !hasFirst || SameBytes(first, again, 2048), 1);
            hasFirst = TRUE;
        } else {
            DWORD error = GetLastError();
            Expect(worker, error == ERROR_ACCESS_DENIED_ || error == ERROR_MEDIA_CHANGED_, 2);
            if (error == ERROR_MEDIA_CHANGED_) Ask(drive, CDROM_CHECK_VERIFY, NULL, 0, NULL, 0, NULL);
        }
        Sleep(2);
    }
    CloseHandle(drive);
    return 0;
}

static DWORD Pass(HANDLE device, BYTE command, WORD flags, DWORD sector, DWORD count, void *data, DWORD length, PASS_THROUGH *answer)
{
    PASS_THROUGH request;
    DWORD returned, error;
    memset(&request, 0, sizeof(request));
    request.Length = sizeof(request);
    request.Flags = flags;
    request.DataLength = length;
    request.TimeOut = 20;
    request.DataPlace = (DWORD)(ULONG_PTR)data;
    request.Current[COUNT] = (BYTE)count;
    request.Current[LBA_LOW] = (BYTE)sector;
    request.Current[LBA_MID] = (BYTE)(sector >> 8);
    request.Current[LBA_HIGH] = (BYTE)(sector >> 16);
    request.Current[DRIVE] = LBA_ADDRESSES;
    request.Current[COMMAND] = command;
    error = Ask(device, ATA_PASS_THROUGH_DIRECT, &request, sizeof(request), &request, sizeof(request), &returned);
    *answer = request;
    return error;
}

/* Commands of the caller's own for a disk: every protocol, in turns. */
static DWORD WINAPI PassToDisk(LPVOID context)
{
    WORKER *worker = (WORKER *)context;
    HANDLE disk = OpenDisk(worker->Argument, GENERIC_READ_WRITE);
    BYTE *expected = Room(BUFFER_BYTES), *data = Room(BUFFER_BYTES);
    WORD identity[256];
    PASS_THROUGH answer;
    DWORD read = 0, round = 0;
    BOOL knows48Bit;
    Expect(worker, ReadFile(disk, expected, FIRST_TRACK_SECTORS * SECTOR, &read, NULL) && read == FIRST_TRACK_SECTORS * SECTOR, 1);
    Expect(worker, Pass(disk, 0xEC, FLAG_DATA_IN, 0, 0, identity, SECTOR, &answer) == 0, 2);
    knows48Bit = (identity[83] & 0x0400) != 0;
    while (GoesOn(worker)) {
        DWORD count = 1 + round * 7 % 40, sector = round * 5 % (FIRST_TRACK_SECTORS - 40), length = count * SECTOR, error;
        memset(data, 0xEE, length);
        switch (round++ % 8) {
        case 0:
            error = Pass(disk, 0xEC, FLAG_DATA_IN, 0, 0, data, SECTOR, &answer);
            Expect(worker, error == 0 && SameBytes(data + 20, identity + 10, 40) && answer.Current[STATUS] == 0x50, 3);
            break;
        case 1:
            error = Pass(disk, 0xC8, FLAG_DATA_IN | FLAG_USE_DMA, sector, count, data, length, &answer);
            Expect(worker, error == 0 && SameBytes(data, expected + sector * SECTOR, length), 4);
            break;
        case 2:
            error = Pass(disk, 0x20, FLAG_DATA_IN, sector, 1, data, SECTOR, &answer);
            Expect(worker, error == 0 && SameBytes(data, expected + sector * SECTOR, SECTOR), 5);
            break;
        case 3:
            error = Pass(disk, 0xC4, FLAG_DATA_IN, sector, count, data, length, &answer);
            Expect(worker, error == 0 && SameBytes(data, expected + sector * SECTOR, length), 6);
            break;
        case 4:
            error = Pass(disk, 0x02, 0, 0, 0, NULL, 0, &answer);
            Expect(worker, error == 0 && (answer.Current[STATUS] & 1) != 0, 7);
            break;
        case 5:
            error = Pass(disk, 0xE5, 0, 0, 0, NULL, 0, &answer);
            Expect(worker, error == 0 && answer.Current[STATUS] == 0x50, 8);
            break;
        case 6:
            if (!knows48Bit) break;
            error = Pass(disk, 0x25, FLAG_DATA_IN | FLAG_USE_DMA | FLAG_48BIT, sector, count, data, length, &answer);
            Expect(worker, error == 0 && SameBytes(data, expected + sector * SECTOR, length), 9);
            break;
        default:
            if (!knows48Bit) break;
            error = Pass(disk, 0x24, FLAG_DATA_IN | FLAG_48BIT, sector, 1, data, SECTOR, &answer);
            Expect(worker, error == 0 && SameBytes(data, expected + sector * SECTOR, SECTOR), 10);
        }
    }
    CloseHandle(disk);
    return 0;
}

static DWORD WINAPI PassToCdRom(LPVOID context)
{
    WORKER *worker = (WORKER *)context;
    HANDLE drive = OpenCdRomItself();
    WORD first[256], again[256];
    PASS_THROUGH answer;
    if (drive == INVALID_HANDLE_VALUE_) return 0;
    while (Pass(drive, 0xA1, FLAG_DATA_IN, 0, 0, first, SECTOR, &answer) != 0 && GoesOn(worker)) Sleep(10);
    while (GoesOn(worker)) {
        DWORD error = Pass(drive, 0xA1, FLAG_DATA_IN, 0, 0, again, SECTOR, &answer);
        Expect(worker, error == ERROR_ACCESS_DENIED_ || (error == 0 && SameBytes(first, again, SECTOR)), 1);
        Sleep(3);
    }
    CloseHandle(drive);
    return 0;
}

/* Writes a pattern on the scratch disk, in every protocol, and reads it back. */
static DWORD WINAPI PassWrites(LPVOID context)
{
    WORKER *worker = (WORKER *)context;
    HANDLE disk;
    BYTE *data = Room(BUFFER_BYTES), *again = Room(BUFFER_BYTES);
    PASS_THROUGH answer;
    DWORD index, read, base = 2000 + worker->Argument * 1000, round = 0;
    if (g_scratchDisk == 0) return 0;
    disk = OpenDisk(g_scratchDisk, GENERIC_READ_WRITE);
    while (GoesOn(worker)) {
        DWORD count = 1 + round * 11 % 60, sector = base + round * 13 % 900, error;
        for (index = 0; index < count * SECTOR; index += 4) *(DWORD *)(data + index) = index * 0x9E3779B1u ^ round ^ sector << 16;
        switch (round++ % 3) {
        case 0:  error = Pass(disk, 0xCA, FLAG_DATA_OUT | FLAG_USE_DMA, sector, count, data, count * SECTOR, &answer); break;
        case 1:  error = Pass(disk, 0xC5, FLAG_DATA_OUT, sector, count, data, count * SECTOR, &answer); break;
        default:                                        /* more than one can go wrong on Windows XP */
            count = IS_WINDOWS_XP() ? 1 : 1 + round % 24;
            error = Pass(disk, 0x30, FLAG_DATA_OUT, sector, count, data, count * SECTOR, &answer);
        }
        Expect(worker, error == 0 && answer.Current[STATUS] == 0x50, 1);
        SetFilePointer(disk, (LONG)(sector * SECTOR), NULL, 0);
        Expect(worker, ReadFile(disk, again, count * SECTOR, &read, NULL) && read == count * SECTOR && SameBytes(data, again, read), 2);
    }
    CloseHandle(disk);
    return 0;
}

/* What programs do all the time: files. */
static DWORD WINAPI UseFiles(LPVOID context)
{
    WORKER *worker = (WORKER *)context;
    BYTE *data = Room(BUFFER_BYTES), *again = Room(BUFFER_BYTES);
    WCHAR name[400];
    HANDLE file;
    DWORD length, index, moved;
    length = GetTempPathW(300, name);
    memcpy(name + length, L"xpcodes?.tmp", 13 * sizeof(WCHAR));
    name[length + 7] = (WCHAR)('0' + worker->Argument);
    file = CreateFileW(name, GENERIC_READ_WRITE, 0, NULL, CREATE_ALWAYS_, NO_BUFFERING_WRITE_THROUGH, NULL);
    if (file == INVALID_HANDLE_VALUE_) { Expect(worker, FALSE, 1); return 0; }
    while (GoesOn(worker)) {
        for (index = 0; index < BUFFER_BYTES; index += 4) *(DWORD *)(data + index) = index * 0x01000193u ^ worker->Rounds;
        SetFilePointer(file, (LONG)(worker->Rounds % 16 * BUFFER_BYTES), NULL, 0);
        Expect(worker, WriteFile(file, data, BUFFER_BYTES, &moved, NULL) && moved == BUFFER_BYTES, 2);
        SetFilePointer(file, (LONG)(worker->Rounds % 16 * BUFFER_BYTES), NULL, 0);
        Expect(worker, ReadFile(file, again, BUFFER_BYTES, &moved, NULL) && moved == BUFFER_BYTES && SameBytes(data, again, moved), 3);
    }
    CloseHandle(file);
    DeleteFileW(name);
    return 0;
}

static WORKER g_workers[] = {
    { "disk-codes",     AskDisk, 0 },
    { "disk-codes-2",   AskDisk, 0 },
    { "mount-manager",  AskMountManager, 0 },
    { "dynamic-volume", AskDynamicVolume, 0 },
    { "dynamic-volume-2", AskDynamicVolume, 1 },
    { "cdrom-codes",    AskCdRom, 0 },
    { "cdrom-reads",    ReadCdRom, 0 },
    { "ata",            PassToDisk, 0 },
    { "ata-2",          PassToDisk, 0 },
    { "ata-cdrom",      PassToCdRom, 0 },
    { "ata-writes",     PassWrites, 0 },
    { "ata-writes-2",   PassWrites, 1 },
    { "files",          UseFiles, 0 },
    { "files-2",        UseFiles, 1 },
};
#define WORKERS     (sizeof(g_workers) / sizeof(g_workers[0]))

void TestStress(DWORD seconds)
{
    DWORD index;
    HANDLE disk;
    for (g_disk = 1; g_disk < 4 && g_scratchDisk == 0; g_disk++) {
        disk = OpenDisk(g_disk, GENERIC_READ_WRITE);
        if (disk == INVALID_HANDLE_VALUE_) continue;
        if (IsScratchDisk(disk)) g_scratchDisk = g_disk;
        CloseHandle(disk);
    }
    g_prefix = "stress ";
    Info("scratch-disk", g_scratchDisk);
    g_end = GetTickCount() + seconds * 1000;
    for (index = 0; index < WORKERS; index++)
        g_workers[index].Thread = CreateThread(NULL, 0, g_workers[index].Routine, &g_workers[index], 0, NULL);
    for (index = 0; index < WORKERS; index++) {
        DWORD now = GetTickCount(), left = (LONG)(g_end - now) > 0 ? g_end - now : 0;
        BOOL hasEnded = WaitForSingleObject(g_workers[index].Thread, left + 60000) != WAIT_TIMEOUT_;
        Check(hasEnded, g_workers[index].Name, g_workers[index].Rounds);
        if (!Check(g_workers[index].Wrong == 0, "  wrong-answers", g_workers[index].Wrong)) Info("  the-last", g_workers[index].LastWrong);
    }
}
