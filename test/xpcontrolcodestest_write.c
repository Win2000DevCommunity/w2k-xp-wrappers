/*===========================================================================
  xpcontrolcodestest_write.c -- /write DISK of XPCODES.EXE: the codes that
                                write a disk's partition table, on a disk
                                nobody needs (xpcontrolcodestest.c).
===========================================================================*/
#include "xpcontrolcodestest.h"

/* user32: a window that hears of changes of a device it has open */
typedef HANDLE HWND;
typedef ULONG_PTR WPARAM;
typedef LONG_PTR LRESULT;
typedef struct { HWND Window; UINT Message; WPARAM WParam; LPARAM LParam; DWORD Time; LONG X, Y; } WINDOW_MESSAGE;
typedef LRESULT (WINAPI *WINDOW_PROCEDURE)(HWND, UINT, WPARAM, LPARAM);
typedef struct { UINT Style; WINDOW_PROCEDURE Procedure; int ClassExtra, WindowExtra; HINSTANCE Instance; HANDLE Icon, Cursor, Background;
                 LPCWSTR MenuName, ClassName; } WINDOW_CLASS;
__declspec(dllimport) USHORT  WINAPI RegisterClassW(const WINDOW_CLASS *);
__declspec(dllimport) HWND    WINAPI CreateWindowExW(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HANDLE, HINSTANCE, PVOID);
__declspec(dllimport) LRESULT WINAPI DefWindowProcW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) BOOL    WINAPI DestroyWindow(HWND);
__declspec(dllimport) BOOL    WINAPI PeekMessageW(WINDOW_MESSAGE *, HWND, UINT, UINT, UINT);
__declspec(dllimport) LRESULT WINAPI DispatchMessageW(const WINDOW_MESSAGE *);
__declspec(dllimport) HANDLE  WINAPI RegisterDeviceNotificationW(HANDLE, PVOID, DWORD);
__declspec(dllimport) BOOL    WINAPI UnregisterDeviceNotification(HANDLE);

/*---------------------------------------------------------------------------
  /write: a window that hears of the disk's changes.
---------------------------------------------------------------------------*/
#define WM_DEVICECHANGE_                0x0219u
#define DBT_CUSTOMEVENT_                0x8006u
#define DBT_DEVTYP_HANDLE_              6u
typedef struct {                                        /* DEV_BROADCAST_HANDLE */
    DWORD Size, DeviceType, Reserved; HANDLE Device; HANDLE Notification; DWORD EventGuid[4]; LONG NameOffset; BYTE Data[4];
} DEVICE_BROADCAST;
static DWORD g_layoutChanges;
static HWND  g_window;

static LRESULT WINAPI HearDeviceChanges(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    const DEVICE_BROADCAST *change = (const DEVICE_BROADCAST *)lParam;
    if (message == WM_DEVICECHANGE_ && wParam == DBT_CUSTOMEVENT_ && change->DeviceType == DBT_DEVTYP_HANDLE_ &&
        change->EventGuid[0] == 0x11DFF54Cu)            /* GUID_IO_DISK_LAYOUT_CHANGE */
        g_layoutChanges++;
    return message == WM_DEVICECHANGE_ ? 1 : DefWindowProcW(window, message, wParam, lParam);
}

static HANDLE WatchDisk(HANDLE disk)
{
    static const WCHAR kClass[] = L"XpCodesWatcher";
    WINDOW_CLASS windowClass;
    DEVICE_BROADCAST filter;
    if (g_window == NULL) {
        memset(&windowClass, 0, sizeof(windowClass));
        windowClass.Procedure = HearDeviceChanges;
        windowClass.ClassName = kClass;
        RegisterClassW(&windowClass);
        g_window = CreateWindowExW(0, kClass, kClass, 0, 0, 0, 0, 0, NULL, NULL, NULL, NULL);
    }
    memset(&filter, 0, sizeof(filter));
    filter.Size = sizeof(filter);
    filter.DeviceType = DBT_DEVTYP_HANDLE_;
    filter.Device = disk;
    return RegisterDeviceNotificationW(g_window, &filter, 0);
}

/* Lets the window work for a while; the changes heard of, counted from 0 again. */
static DWORD LayoutChangesHeard(DWORD expected)
{
    WINDOW_MESSAGE message;
    DWORD round, heard;
    for (round = 0; round < 60; round++) {
        while (PeekMessageW(&message, NULL, 0, 0, 1)) DispatchMessageW(&message);
        if (g_layoutChanges >= expected && round >= 10) break;
        Sleep(50);
    }
    heard = g_layoutChanges;
    g_layoutChanges = 0;
    return heard;
}

/*---------------------------------------------------------------------------
  /write: the codes that write.
---------------------------------------------------------------------------*/
DWORD g_disk;

/* A partition of the disk under the name both systems' drivers give it. */
static HANDLE OpenPartition(DWORD partition, DWORD access)
{
    WCHAR name[80] = L"\\\\?\\GLOBALROOT\\Device\\Harddisk";
    AppendNumber(name, g_disk);
    Append(name, L"\\Partition");
    AppendNumber(name, partition);
    return CreateFileW(name, access, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
}

/* Whether the partition's device exists; waits for the state expected. */
static BOOL PartitionDeviceIs(DWORD partition, BOOL expected)
{
    DWORD round;
    BOOL exists = !expected;
    for (round = 0; round < 100 && exists != expected; round++) {
        HANDLE device = OpenPartition(partition, 0);
        exists = device != INVALID_HANDLE_VALUE_;
        if (exists) CloseHandle(device);
        if (exists != expected) Sleep(100);
    }
    return exists == expected;
}

static void ShowDisk(HANDLE disk, const char *step)
{
    DWORD error, returned = 0, index;
    memset(&g_layoutEx, 0, sizeof(g_layoutEx));
    error = Ask(disk, DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, &g_layoutEx, sizeof(g_layoutEx), &returned);
    Info(step, error);
    Data("layout-ex", &g_layoutEx, 0x0C);
    for (index = 0; index < g_layoutEx.Count && index < 128; index++)
        if (g_layoutEx.Entry[index].Type != 0) Data("layout-ex-entry", &g_layoutEx.Entry[index], 0x28);
    if (Check(ReadFirstSector(disk, 512), "first-sector", GetLastError())) {
        Data("first-sector-table", g_sector + 0x1B8, 0x48);
        Info("first-sector-checksum", FirstSectorCheckSum());
    }
}

void SetEntry(PARTITION_EX *entry, LONGLONG start, LONGLONG length, BYTE type, DWORD hiddenSectors)
{
    memset(entry, 0, sizeof(*entry));
    entry->Start = start;
    entry->Length = length;
    entry->Type = type;
    entry->HiddenSectors = hiddenSectors;
    entry->Rewrite = 1;
}

/* The disk is a small fixed one, and no volume with a letter is on it. */
BOOL IsScratchDisk(HANDLE disk)
{
    DWORD drives = GetLogicalDrives(), letter, returned, extents[8];
    LONGLONG length = 0;
    GEOMETRY geometry;
    if (Ask(disk, DISK_GET_LENGTH_INFO, NULL, 0, &length, sizeof(length), &returned) != 0 || length > 1024ll * 1024 * 1024) return FALSE;
    if (Ask(disk, DISK_GET_DRIVE_GEOMETRY, NULL, 0, &geometry, sizeof(geometry), &returned) != 0 || geometry.MediaType != 12) return FALSE;
    for (letter = 2; letter < 26; letter++) {
        WCHAR name[] = L"\\\\.\\X:", root[] = L"X:\\";
        HANDLE volume;
        DWORD error;
        name[4] = root[0] = (WCHAR)('A' + letter);
        if ((drives & (1u << letter)) == 0 || GetDriveTypeW(root) != DRIVE_FIXED_) continue;
        volume = CreateFileW(name, GENERIC_READ_, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
        if (volume == INVALID_HANDLE_VALUE_) return FALSE;
        error = Ask(volume, VOLUME_GET_DISK_EXTENTS, NULL, 0, extents, sizeof(extents), &returned);
        CloseHandle(volume);
        if (error != 0 || (extents[2] == g_disk && letter == 2)) return FALSE;
    }
    return TRUE;
}

void TestWriting(DWORD number)
{
    HANDLE disk = OpenDisk(number, GENERIC_READ_ | GENERIC_WRITE_), partition, watch;
    DWORD create[6], returned, value;
    LONGLONG cylinder, length;
    BYTE setType[0x78];
    PARTITION_EX extended;

    g_disk = number;
    if (!Check(disk != INVALID_HANDLE_VALUE_, "scratch-disk", GetLastError())) return;
    if (!Check(IsScratchDisk(disk), "scratch-disk-is-one", number)) { CloseHandle(disk); return; }
    Ask(disk, DISK_GET_LENGTH_INFO, NULL, 0, &length, sizeof(length), &returned);
    TestGeometry(disk);
    cylinder = (LONGLONG)g_geometry.Geometry.TracksPerCylinder * g_geometry.Geometry.SectorsPerTrack * g_geometry.Geometry.BytesPerSector;
    watch = WatchDisk(disk);
    Check(watch != NULL, "watch-disk", GetLastError());

    /* an empty table */
    memset(create, 0, sizeof(create));
    create[1] = 0x12345678;
    Same("create-disk-short", Ask(disk, DISK_CREATE_DISK, create, sizeof(create) - 1, NULL, 0, NULL), ERROR_BAD_LENGTH_);
    Same("create-disk", Ask(disk, DISK_CREATE_DISK, create, sizeof(create), NULL, 0, NULL), 0);
    ShowDisk(disk, "after-create-disk");
    Same("create-disk-signature", g_layoutEx.Signature, 0x12345678);
    Info("create-disk-changes-heard", LayoutChangesHeard(0));
    create[0] = 1;
    Same("create-disk-gpt", Ask(disk, DISK_CREATE_DISK, create, sizeof(create), NULL, 0, NULL), ERROR_INVALID_PARAMETER_);
    create[0] = 3;
    Same("create-disk-unknown", Ask(disk, DISK_CREATE_DISK, create, sizeof(create), NULL, 0, NULL), ERROR_NOT_SUPPORTED_);

    /* two partitions */
    memset(&g_layoutEx, 0, sizeof(g_layoutEx));
    g_layoutEx.Count = 4;
    g_layoutEx.Signature = 0x12345678;
    SetEntry(&g_layoutEx.Entry[0], (LONGLONG)g_geometry.Geometry.SectorsPerTrack * 512, 2 * cylinder - g_geometry.Geometry.SectorsPerTrack * 512ll,
             0x06, g_geometry.Geometry.SectorsPerTrack);
    SetEntry(&g_layoutEx.Entry[1], 2 * cylinder, 3 * cylinder, 0x07, (DWORD)(2 * cylinder / 512));
    SetEntry(&g_layoutEx.Entry[2], 0, 0, 0, 0);
    SetEntry(&g_layoutEx.Entry[3], 0, 0, 0, 0);
    Same("set-layout-ex-no-header", Ask(disk, DISK_SET_DRIVE_LAYOUT_EX, &g_layoutEx, 0x2F, NULL, 0, NULL), ERROR_BAD_LENGTH_);
    Same("set-layout-ex-short", Ask(disk, DISK_SET_DRIVE_LAYOUT_EX, &g_layoutEx, LAYOUT_EX_BYTES(4) - 1, NULL, 0, NULL), ERROR_BAD_LENGTH_);
    g_layoutEx.Style = 1;
    Same("set-layout-ex-gpt", Ask(disk, DISK_SET_DRIVE_LAYOUT_EX, &g_layoutEx, LAYOUT_EX_BYTES(4), NULL, 0, NULL), ERROR_NOT_SUPPORTED_);
    g_layoutEx.Style = 0;
    LayoutChangesHeard(0);
    Same("set-layout-ex", Ask(disk, DISK_SET_DRIVE_LAYOUT_EX, &g_layoutEx, LAYOUT_EX_BYTES(4), &g_layoutEx, LAYOUT_EX_BYTES(4), &returned), 0);
    Same("set-layout-ex-bytes", returned, LAYOUT_EX_BYTES(4));
    Same("set-layout-ex-number-1", g_layoutEx.Entry[0].Number, 1);
    Same("set-layout-ex-number-2", g_layoutEx.Entry[1].Number, 2);
    Same("set-layout-ex-changes-heard", LayoutChangesHeard(1), 1);
    ShowDisk(disk, "after-set-layout-ex");
    Same("set-layout-ex-count", g_layoutEx.Count, 4);
    Same("set-layout-ex-type-2", g_layoutEx.Entry[1].Type, 7);
    Check(PartitionDeviceIs(1, TRUE), "partition-1-is-there", 1);
    Check(PartitionDeviceIs(2, TRUE), "partition-2-is-there", 1);

    /* a partition's own device */
    partition = OpenPartition(2, GENERIC_READ_ | GENERIC_WRITE_);
    if (Check(partition != INVALID_HANDLE_VALUE_, "partition-opened", GetLastError())) {
        static LAYOUT_EX whole;
        TestLengthAndPartition(partition, &length);
        Check(length == 3 * cylinder, "partition-length", (DWORD)(length / 512));
        TestGeometry(partition);
        Same("partition-layout-ex", Ask(partition, DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, &whole, sizeof(whole), NULL), 0);
        Same("partition-layout-ex-count", whole.Count, 4);
        memset(setType, 0, sizeof(setType));
        setType[8] = 0x0C;
        Same("set-partition-info-ex-short", Ask(partition, DISK_SET_PARTITION_INFO_EX, setType, sizeof(setType) - 1, NULL, 0, NULL), ERROR_BAD_LENGTH_);
        Same("set-partition-info-ex", Ask(partition, DISK_SET_PARTITION_INFO_EX, setType, sizeof(setType), NULL, 0, NULL), 0);
        Same("partition-info-ex-again", Ask(partition, DISK_GET_PARTITION_INFO_EX, NULL, 0, &extended, sizeof(extended), NULL), 0);
        Same("partition-type-is-set", extended.Type, 0x0C);
        setType[0] = 1;
        Info("set-partition-info-ex-gpt", Ask(partition, DISK_SET_PARTITION_INFO_EX, setType, sizeof(setType), NULL, 0, NULL));
        setType[0] = 0;
        Same("partition-update-properties", Ask(partition, DISK_UPDATE_PROPERTIES, NULL, 0, NULL, 0, NULL), 0);
        CloseHandle(partition);
    }
    Same("set-partition-info-ex-disk", Ask(disk, DISK_SET_PARTITION_INFO_EX, setType, sizeof(setType), NULL, 0, NULL), ERROR_GEN_FAILURE_);
    ShowDisk(disk, "after-set-partition-info-ex");
    Same("layout-type-is-set", g_layoutEx.Entry[1].Type, 0x0C);

    /* the older code tells of the change as well */
    memset(&g_layout, 0, sizeof(g_layout));
    Same("layout-to-set", Ask(disk, DISK_GET_DRIVE_LAYOUT, NULL, 0, &g_layout, sizeof(g_layout), &returned), 0);
    g_layout.Entry[1].Type = 0x0B;
    g_layout.Entry[1].Rewrite = 1;
    LayoutChangesHeard(0);
    Same("set-layout", Ask(disk, DISK_SET_DRIVE_LAYOUT, &g_layout, LAYOUT_BYTES(g_layout.Count), &g_layout, sizeof(g_layout), &returned), 0);
    Same("set-layout-bytes", returned, LAYOUT_BYTES(g_layout.Count));
    Same("set-layout-changes-heard", LayoutChangesHeard(1), 1);

    /* no partition at all */
    memset(&g_layoutEx, 0, sizeof(g_layoutEx));
    g_layoutEx.Signature = 0x87654321;
    Same("set-layout-ex-empty", Ask(disk, DISK_SET_DRIVE_LAYOUT_EX, &g_layoutEx, LAYOUT_EX_BYTES(0), NULL, 0, NULL), 0);
    Check(PartitionDeviceIs(1, FALSE), "partition-1-is-gone", 0);
    Check(PartitionDeviceIs(2, FALSE), "partition-2-is-gone", 0);
    ShowDisk(disk, "after-empty-layout-ex");
    Same("empty-layout-signature", g_layoutEx.Signature, 0x87654321);
    LayoutChangesHeard(1);

    /* a table written past the driver */
    if (Check(ReadFirstSector(disk, 512), "first-sector-to-change", 0)) {
        BYTE *entry = g_sector + 0x1BE;
        memset(entry, 0, 16);
        entry[1] = 1; entry[2] = 1; entry[4] = 0x06; entry[5] = 0xFE; entry[6] = 0x3F;
        *(DWORD *)(entry + 8) = g_geometry.Geometry.SectorsPerTrack;
        *(DWORD *)(entry + 12) = (DWORD)(cylinder / 512) - g_geometry.Geometry.SectorsPerTrack;
        SetFilePointer(disk, 0, NULL, 0);
        Check(WriteFile(disk, g_sector, 512, &value, NULL), "first-sector-written", GetLastError());
        Same("update-properties", Ask(disk, DISK_UPDATE_PROPERTIES, NULL, 0, NULL, 0, NULL), 0);
        Check(PartitionDeviceIs(1, TRUE), "partition-of-the-written-table", 1);
    }

    /* raw */
    memset(create, 0, sizeof(create));
    create[0] = 2;
    Same("create-disk-raw", Ask(disk, DISK_CREATE_DISK, create, sizeof(create), NULL, 0, NULL), 0);
    ShowDisk(disk, "after-create-disk-raw");
    Check(PartitionDeviceIs(1, FALSE), "partition-is-gone", 0);
    create[0] = 0;
    create[1] = 0xCAFE0001;
    Same("create-disk-again", Ask(disk, DISK_CREATE_DISK, create, sizeof(create), NULL, 0, NULL), 0);
    ShowDisk(disk, "after-create-disk-again");
    Same("delete-layout", Ask(disk, DISK_DELETE_DRIVE_LAYOUT, NULL, 0, NULL, 0, NULL), 0);
    ShowDisk(disk, "after-delete-layout");
    if (watch != NULL) UnregisterDeviceNotification(watch);
    CloseHandle(disk);
}
