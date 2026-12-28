/*===========================================================================
  xpcontrolcodestest_cdrom.c -- /cdrom of XPCODES.EXE: the control codes
                                Windows XP's CD-ROM driver answers and Windows
                                2000's does not.

  With a data disc in the first CD-ROM drive (the test's own will do):
    - the disk drivers' codes for the size, the partition and the layout;
    - IOCTL_CDROM_GET_CONFIGURATION, _SET_SPEED, _GET_INQUIRY_DATA;
    - IOCTL_CDROM_EXCLUSIVE_ACCESS: who may still use a locked drive;
    - the AACS codes of a drive for protected discs. A drive without AACS
      refuses them all; one that has it is only asked for an authentication
      grant, which is given back.
===========================================================================*/
#include "xpcontrolcodestest.h"

__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegEnumKeyExW(HANDLE, DWORD, LPWSTR, PDWORD, PDWORD, LPWSTR, PDWORD, PVOID);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);
#define REGISTRY_LOCAL_MACHINE          ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_ENUMERATE_                  0x0008UL

#define CDROM_GET_DRIVE_GEOMETRY        0x0002404CUL
#define CDROM_GET_DRIVE_GEOMETRY_EX     0x00024050UL
#define CDROM_GET_CONFIGURATION         0x00024058UL
#define CDROM_SET_SPEED                 0x00024060UL
#define CDROM_GET_INQUIRY_DATA          0x00024064UL
#define CDROM_EXCLUSIVE_ACCESS          0x0002C05CUL
#define CDROM_CHECK_VERIFY              0x00024800UL
#define DISK_IS_WRITABLE                0x00070024UL
#define DISK_VERIFY                     0x00070014UL
#define DISK_CHECK_VERIFY               0x00074800UL
#define STORAGE_GET_DEVICE_NUMBER       0x002D1080UL
#define AACS_READ_MEDIA_KEY_BLOCK_SIZE  0x003350C0UL
#define AACS_READ_MEDIA_KEY_BLOCK       0x003350C4UL
#define AACS_START_SESSION              0x003350C8UL
#define AACS_END_SESSION                0x003350CCUL
#define AACS_SEND_CERTIFICATE           0x003350D0UL
#define AACS_GET_CERTIFICATE            0x003350D4UL
#define AACS_GET_CHALLENGE_KEY          0x003350D8UL
#define AACS_SEND_CHALLENGE_KEY         0x003350DCUL
#define AACS_READ_VOLUME_ID             0x003350E0UL
#define AACS_READ_SERIAL_NUMBER         0x003350E4UL
#define AACS_READ_MEDIA_ID              0x003350E8UL
#define AACS_READ_BINDING_NONCE         0x003350ECUL
#define AACS_GENERATE_BINDING_NONCE     0x0033D0F0UL

#define SECTOR_BYTES                    2048u

/* The drive with the file system that is mounted on its disc. */
static HANDLE OpenDrive(void)
{
    return CreateFileW(L"\\\\.\\CdRom0", GENERIC_READ_ | GENERIC_WRITE_, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
}

/* The drive itself, past any file system: opened by the name of its device
   interface, as programs that record discs open it. The names of the
   interfaces of the class are in the registry, with '#' for each backslash. */
HANDLE OpenCdRomItself(void)
{
    static const WCHAR kClass[] = L"SYSTEM\\CurrentControlSet\\Control\\DeviceClasses\\{53f56308-b6bf-11d0-94f2-00a0c91efb8b}";
    static WCHAR name[400];
    HANDLE key, drive = INVALID_HANDLE_VALUE_;
    DWORD index, length, error = RegOpenKeyExW(REGISTRY_LOCAL_MACHINE, kClass, 0, KEY_ENUMERATE_, &key);
    if (error != 0) { SetLastError(error); return INVALID_HANDLE_VALUE_; }
    for (index = 0; drive == INVALID_HANDLE_VALUE_; index++) {
        length = 400;
        if (RegEnumKeyExW(key, index, name, &length, NULL, NULL, NULL, NULL) != 0) break;
        name[0] = name[1] = name[3] = '\\';             /* ##?#IDE#CdRom... */
        drive = CreateFileW(name, GENERIC_READ_ | GENERIC_WRITE_, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
    }
    error = GetLastError();
    RegCloseKey(key);
    SetLastError(error);
    return drive;
}

static BOOL ReadsSector(HANDLE drive)
{
    DWORD read = 0;
    SetFilePointer(drive, 16 * SECTOR_BYTES, NULL, 0);
    return ReadFile(drive, g_sector, SECTOR_BYTES, &read, NULL) && read == SECTOR_BYTES;
}

/*---------------------------------------------------------------------------
  The disk drivers' codes.
---------------------------------------------------------------------------*/
static void TestDiskCodes(HANDLE drive)
{
    static BYTE room[0x200];
    GEOMETRY geometry, again;
    PARTITION partition;
    PARTITION_EX extended;
    LONGLONG length = 0;
    DWORD returned = 0;
    struct { LONGLONG Start; DWORD Length; } verify;

    Same("check-verify", Ask(drive, CDROM_CHECK_VERIFY, NULL, 0, NULL, 0, NULL), 0);
    Same("disk-check-verify", Ask(drive, DISK_CHECK_VERIFY, NULL, 0, NULL, 0, NULL), 0);
    Same("geometry", Ask(drive, CDROM_GET_DRIVE_GEOMETRY, NULL, 0, &geometry, sizeof(geometry), &returned), 0);
    Data("geometry", &geometry, sizeof(geometry));
    memset(&again, 0xCC, sizeof(again));
    Same("disk-geometry", Ask(drive, DISK_GET_DRIVE_GEOMETRY, NULL, 0, &again, sizeof(again), &returned), 0);
    Same("disk-geometry-bytes", returned, sizeof(again));
    Check(SameBytes(&geometry, &again, sizeof(again)), "disk-geometry-is-the-same", again.BytesPerSector);
    CheckTooSmall(drive, "disk-geometry-too-small", DISK_GET_DRIVE_GEOMETRY, sizeof(again), ERROR_INSUFFICIENT_BUFFER_);
    memset(room, 0xCC, sizeof(room));
    Same("geometry-ex", Ask(drive, CDROM_GET_DRIVE_GEOMETRY_EX, NULL, 0, room, sizeof(room), &returned), 0);
    Info("geometry-ex-bytes", returned);
    Data("geometry-ex", room, 0x20);
    memset(room, 0xCC, sizeof(room));
    Same("disk-geometry-ex", Ask(drive, DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, room, sizeof(room), &returned), 0);
    Same("disk-geometry-ex-bytes", returned, 0x20);
    Data("disk-geometry-ex", room, 0x20);
    CheckTooSmall(drive, "disk-geometry-ex-too-small", DISK_GET_DRIVE_GEOMETRY_EX, 0x20, ERROR_INSUFFICIENT_BUFFER_);

    Same("length-info", Ask(drive, DISK_GET_LENGTH_INFO, NULL, 0, &length, sizeof(length), &returned), 0);
    Same("length-info-bytes", returned, sizeof(length));
    Check(length == *(LONGLONG *)(room + 0x18), "length-is-the-geometry's", (DWORD)(length / SECTOR_BYTES));
    CheckTooSmall(drive, "length-info-too-small", DISK_GET_LENGTH_INFO, sizeof(length), ERROR_INSUFFICIENT_BUFFER_);

    memset(&partition, 0xCC, sizeof(partition));
    Same("partition-info", Ask(drive, DISK_GET_PARTITION_INFO, NULL, 0, &partition, sizeof(partition), &returned), 0);
    Same("partition-info-bytes", returned, sizeof(partition));
    Data("partition-info", &partition, sizeof(partition));
    CheckTooSmall(drive, "partition-info-too-small", DISK_GET_PARTITION_INFO, sizeof(partition), ERROR_INSUFFICIENT_BUFFER_);
    memset(&extended, 0xCC, sizeof(extended));
    Same("partition-info-ex", Ask(drive, DISK_GET_PARTITION_INFO_EX, NULL, 0, &extended, sizeof(extended), &returned), 0);
    Same("partition-info-ex-bytes", returned, sizeof(extended));
    Data("partition-info-ex", &extended, 0x28);
    CheckTooSmall(drive, "partition-info-ex-too-small", DISK_GET_PARTITION_INFO_EX, sizeof(extended), ERROR_INSUFFICIENT_BUFFER_);
    memset(&g_layout, 0xCC, sizeof(g_layout));
    Same("layout", Ask(drive, DISK_GET_DRIVE_LAYOUT, NULL, 0, &g_layout, sizeof(g_layout), &returned), 0);
    Same("layout-bytes", returned, LAYOUT_BYTES(1));
    Data("layout", &g_layout, LAYOUT_BYTES(1));
    CheckTooSmall(drive, "layout-too-small", DISK_GET_DRIVE_LAYOUT, LAYOUT_BYTES(1), ERROR_INSUFFICIENT_BUFFER_);
    memset(&g_layoutEx, 0xCC, sizeof(g_layoutEx));
    Same("layout-ex", Ask(drive, DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, &g_layoutEx, sizeof(g_layoutEx), &returned), 0);
    Same("layout-ex-bytes", returned, LAYOUT_EX_BYTES(1));
    Data("layout-ex", &g_layoutEx, 0x0C);
    Data("layout-ex-entry", &g_layoutEx.Entry[0], 0x28);
    CheckTooSmall(drive, "layout-ex-too-small", DISK_GET_DRIVE_LAYOUT_EX, LAYOUT_EX_BYTES(1), ERROR_INSUFFICIENT_BUFFER_);

    Info("is-writable", Ask(drive, DISK_IS_WRITABLE, NULL, 0, NULL, 0, NULL));
    verify.Start = 16 * SECTOR_BYTES;
    verify.Length = 4 * SECTOR_BYTES;
    Info("verify", Ask(drive, DISK_VERIFY, &verify, sizeof(verify), NULL, 0, NULL));
    Same("verify-short", Ask(drive, DISK_VERIFY, &verify, 0x0F, NULL, 0, NULL), ERROR_BAD_LENGTH_);
}

/*---------------------------------------------------------------------------
  The drive's abilities.
---------------------------------------------------------------------------*/
static DWORD Configuration(HANDLE drive, DWORD feature, DWORD requestType, DWORD reserved, void *output, DWORD outputLength, DWORD *returned)
{
    DWORD input[4];                                     /* GET_CONFIGURATION_IOCTL_INPUT */
    input[0] = feature; input[1] = requestType; input[2] = reserved; input[3] = 0;
    return Ask(drive, CDROM_GET_CONFIGURATION, input, sizeof(input), output, outputLength, returned);
}

static void ShowFeature(HANDLE drive, const char *what, DWORD feature, DWORD outputLength)
{
    static BYTE output[0x1000];
    DWORD returned = 0;
    memset(output, 0xCC, sizeof(output));
    Info(what, Configuration(drive, feature, 2, 0, output, outputLength, &returned));
    Data(what, output, returned < 0x80 ? returned : 0x80);
}

static void TestAbilities(HANDLE drive)
{
    static BYTE all[0x1000], some[0x1000];
    DWORD returned = 0, words[4] = { 0, 0, 0, 0 }, inquiryBytes = 0;
    struct { DWORD RequestType; USHORT ReadSpeed, WriteSpeed; DWORD RotationControl; } speed;   /* CDROM_SET_SPEED */
    BYTE streaming[0x24];                                                                       /* CDROM_SET_STREAMING */

    /* GET CONFIGURATION */
    memset(all, 0xCC, sizeof(all));
    if (Same("configuration-all", Configuration(drive, 0, 0, 0, all, sizeof(all), &returned), 0)) {
        DWORD length = ((DWORD)all[0] << 24 | (DWORD)all[1] << 16 | (DWORD)all[2] << 8 | all[3]) + 4;
        Same("configuration-all-bytes", returned, length);
        Data("configuration-all", all, returned < 0x80 ? returned : 0x80);
        Same("configuration-current", Configuration(drive, 0, 1, 0, some, sizeof(some), &returned), 0);
        Data("configuration-current", some, returned < 0x80 ? returned : 0x80);
        Same("configuration-header", Configuration(drive, 0, 0, 0, some, 8, &returned), 0);
        Same("configuration-header-bytes", returned, 8);
        Check(SameBytes(some, all, 8), "configuration-header-is-the-same", some[3]);
        /* one feature: not every drive, and no virtual one, answers for all */
        ShowFeature(drive, "configuration-first", 0, sizeof(some));
        ShowFeature(drive, "configuration-first-header", 0, 8);
        ShowFeature(drive, "configuration-first-and-a-half", 0, 14);
        ShowFeature(drive, "configuration-one", 1, sizeof(some));
        ShowFeature(drive, "configuration-one-header", 1, 8);
        ShowFeature(drive, "configuration-none", 0xFFFF, sizeof(some));
    }
    Same("configuration-no-room", Configuration(drive, 0, 0, 0, some, 7, &returned), ERROR_INSUFFICIENT_BUFFER_);
    Same("configuration-feature-too-big", Configuration(drive, 0x10000, 0, 0, some, sizeof(some), &returned), ERROR_INVALID_PARAMETER_);
    Same("configuration-type-too-big", Configuration(drive, 0, 3, 0, some, sizeof(some), &returned), ERROR_INVALID_PARAMETER_);
    Same("configuration-reserved", Configuration(drive, 0, 0, 1, some, sizeof(some), &returned), ERROR_INVALID_PARAMETER_);
    Info("configuration-odd-room", Configuration(drive, 0, 0, 0, some, 9, &returned));
    Same("configuration-short-input", Ask(drive, CDROM_GET_CONFIGURATION, words, 15, some, sizeof(some), &returned), ERROR_BAD_LENGTH_);

    /* SET CD SPEED, SET STREAMING */
    speed.RequestType = 0;
    speed.ReadSpeed = 0xFFFF;
    speed.WriteSpeed = 0;
    speed.RotationControl = 0;
    Info("speed", Ask(drive, CDROM_SET_SPEED, &speed, sizeof(speed), NULL, 0, &returned));
    Same("speed-short", Ask(drive, CDROM_SET_SPEED, &speed, sizeof(speed) - 1, NULL, 0, NULL), ERROR_BAD_LENGTH_);
    Same("speed-shorter", Ask(drive, CDROM_SET_SPEED, &speed, 3, NULL, 0, NULL), ERROR_BAD_LENGTH_);
    speed.RequestType = 2;
    Same("speed-type-too-big", Ask(drive, CDROM_SET_SPEED, &speed, sizeof(speed), NULL, 0, NULL), ERROR_INVALID_PARAMETER_);
    memset(streaming, 0, sizeof(streaming));
    streaming[0] = 1;
    streaming[0x20] = 1;                                /* the drive's own speeds */
    Info("streaming", Ask(drive, CDROM_SET_SPEED, streaming, sizeof(streaming), NULL, 0, &returned));
    Same("streaming-short", Ask(drive, CDROM_SET_SPEED, streaming, sizeof(streaming) - 1, NULL, 0, NULL), ERROR_BAD_LENGTH_);
    Check(ReadsSector(drive), "reads-after-speed", GetLastError());

    /* the INQUIRY data */
    memset(all, 0xCC, sizeof(all));
    if (Same("inquiry-data", Ask(drive, CDROM_GET_INQUIRY_DATA, NULL, 0, all, sizeof(all), &inquiryBytes), 0)) {
        Info("inquiry-data-bytes", inquiryBytes);
        Data("inquiry-data", all, inquiryBytes < 0x60 ? inquiryBytes : 0x60);
        Same("inquiry-data-exact", Ask(drive, CDROM_GET_INQUIRY_DATA, NULL, 0, some, inquiryBytes, &returned), 0);
        Same("inquiry-data-too-small", Ask(drive, CDROM_GET_INQUIRY_DATA, NULL, 0, some, inquiryBytes - 1, &returned), ERROR_INSUFFICIENT_BUFFER_);
        Same("inquiry-data-no-room", Ask(drive, CDROM_GET_INQUIRY_DATA, NULL, 0, NULL, 0, &returned), ERROR_INSUFFICIENT_BUFFER_);
    }
}

/*---------------------------------------------------------------------------
  Exclusive access.
---------------------------------------------------------------------------*/
typedef struct { DWORD RequestType, Flags; char CallerName[64]; } EXCLUSIVE_LOCK;       /* CDROM_EXCLUSIVE_LOCK       */
typedef struct { BYTE LockState; char CallerName[64]; } EXCLUSIVE_LOCK_STATE;           /* CDROM_EXCLUSIVE_LOCK_STATE */
enum { QUERY_STATE, LOCK_DEVICE, UNLOCK_DEVICE };
#define LOCK_IGNORE_VOLUME              1u

static DWORD Lock(HANDLE drive, DWORD flags, const char *name)
{
    EXCLUSIVE_LOCK lock;
    DWORD index;
    memset(&lock, 0, sizeof(lock));
    lock.RequestType = LOCK_DEVICE;
    lock.Flags = flags;
    for (index = 0; index < sizeof(lock.CallerName) && name[index] != 0; index++) lock.CallerName[index] = name[index];
    return Ask(drive, CDROM_EXCLUSIVE_ACCESS, &lock, sizeof(lock), NULL, 0, NULL);
}
static DWORD Unlock(HANDLE drive)
{
    DWORD request[2] = { UNLOCK_DEVICE, 0 };
    return Ask(drive, CDROM_EXCLUSIVE_ACCESS, request, sizeof(request), NULL, 0, NULL);
}
static void LockStateIs(HANDLE drive, const char *check, BYTE expected, const char *name)
{
    DWORD request[2] = { QUERY_STATE, 0 }, returned = 0, index;
    EXCLUSIVE_LOCK_STATE state;
    BOOL sameName = TRUE;
    memset(&state, 0xCC, sizeof(state));
    Same(check, Ask(drive, CDROM_EXCLUSIVE_ACCESS, request, sizeof(request), &state, sizeof(state), &returned), 0);
    Same("  bytes", returned, sizeof(state));
    Same("  state", state.LockState, expected);
    for (index = 0; name[index] != 0; index++) if (state.CallerName[index] != name[index]) sameName = FALSE;
    Check(sameName && state.CallerName[index] == 0, "  name", state.CallerName[0]);
}

static void TestExclusiveAccess(void)
{
    static const char kName[] = "XPCODES test, part 1: exclusive_access-0";
    static const char kLongName[] = "0123456789012345678901234567890123456789012345678901234567890123";
    HANDLE drive = OpenCdRomItself(), other, third;
    DWORD request[2] = { 7, 0 }, number[3];
    GEOMETRY geometry;
    HOTPLUG hotplug;
    BYTE state[65];

    if (!Check(drive != INVALID_HANDLE_VALUE_, "drive-itself", GetLastError())) return;
    other = OpenDrive();
    if (!Check(other != INVALID_HANDLE_VALUE_, "second-handle", GetLastError())) { CloseHandle(drive); return; }
    LockStateIs(drive, "unlocked-state", 0, "");
    Same("lock-short", Ask(drive, CDROM_EXCLUSIVE_ACCESS, request, 7, NULL, 0, NULL), ERROR_BAD_LENGTH_);
    Same("lock-unknown", Ask(drive, CDROM_EXCLUSIVE_ACCESS, request, sizeof(request), NULL, 0, NULL), ERROR_INVALID_PARAMETER_);
    request[0] = QUERY_STATE;
    Same("lock-state-no-room", Ask(drive, CDROM_EXCLUSIVE_ACCESS, request, sizeof(request), state, 64, NULL), ERROR_INSUFFICIENT_BUFFER_);
    request[0] = LOCK_DEVICE;
    Same("lock-without-name", Ask(drive, CDROM_EXCLUSIVE_ACCESS, request, sizeof(request), NULL, 0, NULL), ERROR_BAD_LENGTH_);
    Same("lock-empty-name", Lock(drive, LOCK_IGNORE_VOLUME, ""), ERROR_INVALID_PARAMETER_);
    Same("lock-long-name", Lock(drive, LOCK_IGNORE_VOLUME, kLongName), ERROR_INVALID_PARAMETER_);
    Same("lock-bad-name", Lock(drive, LOCK_IGNORE_VOLUME, "what?"), ERROR_INVALID_PARAMETER_);
    Info("unlock-unlocked", Unlock(drive));
    Info("lock-with-volume", Lock(drive, 0, kName));    /* the disc has a file system that is mounted */
    Unlock(drive);
    Same("lock-through-the-volume", Lock(other, LOCK_IGNORE_VOLUME, kName), ERROR_INVALID_HANDLE_);

    Same("lock", Lock(drive, LOCK_IGNORE_VOLUME, kName), 0);
    LockStateIs(drive, "locked-state", 1, kName);
    LockStateIs(other, "locked-state-for-others", 1, kName);
    Check(ReadsSector(drive), "owner-reads", GetLastError());
    Same("owner-geometry", Ask(drive, CDROM_GET_DRIVE_GEOMETRY, NULL, 0, &geometry, sizeof(geometry), NULL), 0);
    SetLastError(0);
    Check(!ReadsSector(other) && GetLastError() == ERROR_ACCESS_DENIED_, "others-do-not-read", GetLastError());
    Same("others-geometry", Ask(other, CDROM_GET_DRIVE_GEOMETRY, NULL, 0, &geometry, sizeof(geometry), NULL), ERROR_ACCESS_DENIED_);
    Same("others-check-verify", Ask(other, DISK_CHECK_VERIFY, NULL, 0, NULL, 0, NULL), ERROR_ACCESS_DENIED_);
    Same("others-device-number", Ask(other, STORAGE_GET_DEVICE_NUMBER, NULL, 0, number, sizeof(number), NULL), 0);
    Same("others-hotplug-info", Ask(other, STORAGE_GET_HOTPLUG_INFO, NULL, 0, &hotplug, sizeof(hotplug), NULL), 0);
    third = OpenCdRomItself();
    Info("others-open", third != INVALID_HANDLE_VALUE_ ? 0 : GetLastError());
    if (third != INVALID_HANDLE_VALUE_) {
        Same("others-lock", Lock(third, LOCK_IGNORE_VOLUME, "other"), ERROR_ACCESS_DENIED_);
        CloseHandle(third);
    }
    Info("others-unlock", Unlock(other));
    Info("lock-twice", Lock(drive, LOCK_IGNORE_VOLUME, "again"));
    LockStateIs(other, "still-locked-state", 1, kName);
    Same("unlock", Unlock(drive), 0);
    LockStateIs(other, "unlocked-again-state", 0, "");
    Check(ReadsSector(other), "others-read-again", GetLastError());

    /* the lock goes with the handle that has it */
    third = OpenCdRomItself();
    Same("lock-by-a-third", Lock(third, LOCK_IGNORE_VOLUME, "third"), 0);
    LockStateIs(other, "locked-by-a-third-state", 1, "third");
    CloseHandle(third);
    LockStateIs(other, "third-closed-state", 0, "");
    Check(ReadsSector(other), "others-read-after-the-third", GetLastError());
    CloseHandle(other);
    CloseHandle(drive);
}

/*---------------------------------------------------------------------------
  AACS.
---------------------------------------------------------------------------*/
static void TestAacs(HANDLE drive)
{
    static BYTE room[0x9000];
    static const struct { DWORD Code, InputLength, OutputLength; const char *Name; } kCodes[] = {
        { AACS_READ_MEDIA_KEY_BLOCK_SIZE, 4, 4, "aacs-key-block-size" },
        { AACS_READ_MEDIA_KEY_BLOCK, 4, 0x8000, "aacs-key-block" },
        { AACS_END_SESSION, 4, 0, "aacs-end-session" },
        { AACS_SEND_CERTIFICATE, 0x74, 0, "aacs-send-certificate" },
        { AACS_GET_CERTIFICATE, 4, 0x70, "aacs-certificate" },
        { AACS_GET_CHALLENGE_KEY, 4, 0x50, "aacs-challenge-key" },
        { AACS_SEND_CHALLENGE_KEY, 0x54, 0, "aacs-send-challenge-key" },
        { AACS_READ_VOLUME_ID, 4, 0x20, "aacs-volume-id" },
        { AACS_READ_SERIAL_NUMBER, 4, 0x20, "aacs-serial-number" },
        { AACS_READ_MEDIA_ID, 4, 0x20, "aacs-media-id" },
        { AACS_READ_BINDING_NONCE, 0x18, 0x20, "aacs-binding-nonce" },
        { AACS_GENERATE_BINDING_NONCE, 0x18, 0x20, "aacs-new-binding-nonce" },
    };
    DWORD grant = 0, index, error, returned = 0;

    error = Ask(drive, AACS_START_SESSION, NULL, 0, &grant, sizeof(grant), &returned);
    Info("aacs-start-session", error);
    if (error == 0) {
        Same("aacs-start-session-bytes", returned, sizeof(grant));
        Same("aacs-end-session", Ask(drive, AACS_END_SESSION, &grant, sizeof(grant), NULL, 0, NULL), 0);
        return;
    }
    for (index = 0; index < sizeof(kCodes) / sizeof(kCodes[0]); index++) {
        memset(room, 0, sizeof(room));
        Same(kCodes[index].Name, Ask(drive, kCodes[index].Code, room, kCodes[index].InputLength, room, kCodes[index].OutputLength, NULL), error);
        /* without the ability the sizes do not matter */
        Same(kCodes[index].Name, Ask(drive, kCodes[index].Code, room, kCodes[index].InputLength - 1, room, kCodes[index].OutputLength, NULL), error);
    }
}

void TestCdRom(void)
{
    HANDLE drive = OpenDrive();
    if (!Check(drive != INVALID_HANDLE_VALUE_, "cdrom", GetLastError())) return;
    g_prefix = "cdrom-";
    TestDiskCodes(drive);
    TestAbilities(drive);
    TestExclusiveAccess();
    TestAacs(drive);
    g_prefix = "";
    CloseHandle(drive);
}
