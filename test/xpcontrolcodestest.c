/*===========================================================================
  xpcontrolcodestest.c -- XPCODES.EXE: on-target test of the device control
                          codes Windows XP's drivers answer and ExNtos.sys
                          answers for Windows 2000's (exntos_ctlcodes.c and the
                          files it names).

  The same program runs on Windows XP, whose answers are the reference, and on
  Windows 2000 with ExWrapper. What must hold on both is a check; what depends
  on the machine is shown as DATA, so that two reports of the same (virtual)
  machine can be compared line by line.

  PARTS
    /disk         every physical disk: IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, _GET_-
                  LENGTH_INFO, _GET_PARTITION_INFO_EX, _GET_DRIVE_LAYOUT_EX and
                  the smaller ones, against the older codes and the disk's own
                  first sector, with every size of buffer
    /volume       every volume with a drive letter on a fixed disk, but for those
                  of the Logical Disk Manager
    /dynamic      every volume on dynamic disks, if there are any; "/dynamic fill"
                  overwrites those without a file system first
                  (xpcontrolcodestest_dynamic.c)
    /hotplug      the two hot-plug codes, for disks, a CD-ROM drive and a volume
    /cdrom        the first CD-ROM drive, with a data disc in it
                  (xpcontrolcodestest_cdrom.c)
    /usb          the USB hubs, port by port; the first device that is no hub
                  goes and comes back (xpcontrolcodestest_usb.c)
    /security     the requests that encrypt memory (xpcontrolcodestest_security.c)
    /network      notifications of changed addresses and routes, withdrawn one by
                  one (xpcontrolcodestest_network.c)
    /mount [DISK] where the mount manager says a volume is reached; with the
                  number of a disk nobody needs also for volumes mounted on
                  folders (xpcontrolcodestest_mount.c)
    /appear DISK  (never by itself) partitions a disk nobody needs forty times
                  over: each time its volumes have to appear
    /ata [DISK]   the ATA pass-through, for every disk on an IDE channel and the
                  first CD-ROM drive; with the number of a disk nobody needs
                  also writing (xpcontrolcodestest_ata.c)
    /write DISK   (never by itself) the codes that write, on a disk nobody
                  needs: its partition table is replaced several times
                  (xpcontrolcodestest_write.c)
    /stress SECONDS  (never by itself) all of these codes from many threads at
                  once, with other work on the same drives
                  (xpcontrolcodestest_stress.c)
  Without a switch: everything but what needs a DISK. The disk must be a fixed
  one of less than 1 GB without a volume of this Windows; anything else is
  refused.

  OUTPUT (console and COM1): "XPCODES: PASS|FAIL|INFO <check> <value>",
  "XPCODES: DATA <what> <hexadecimal bytes>" and
  "XPCODES: RESULT pass=<n> fail=<m>"; the exit code is the number of failed
  checks. Win32 only, no C runtime.
===========================================================================*/
#include "xpcontrolcodestest.h"

/*---------------------------------------------------------------------------
  Output: console + COM1.
---------------------------------------------------------------------------*/
#define LINE_CAPACITY           400
#define SERIAL_OPEN_ATTEMPTS    25
#define SERIAL_RETRY_DELAY_MS   4
static char  g_line[LINE_CAPACITY];
static DWORD g_lineLength;
static int   g_passed, g_failed;
const char *g_prefix = "";           /* which device the checks are about */

static void FlushLine(void)
{
    static const WCHAR kSerialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;
    WriteFile(GetStdHandle((DWORD)-11), g_line, g_lineLength, &written, NULL);
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS && port == INVALID_HANDLE_VALUE_; attempt++) {
        port = CreateFileW(kSerialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port == INVALID_HANDLE_VALUE_) Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE_) {
        WriteFile(port, g_line, g_lineLength, &written, NULL);
        CloseHandle(port);
    }
    g_lineLength = 0;
}

static void Put(const char *text) { while (*text != 0 && g_lineLength < LINE_CAPACITY - 2) g_line[g_lineLength++] = *text++; }

static void PutNumber(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Put(text + position);
}

static void PutHexDigits(DWORD value, int digits)
{
    static const char kDigits[] = "0123456789ABCDEF";
    char text[9];
    text[digits] = 0;
    while (digits-- > 0) { text[digits] = kDigits[value & 15u]; value >>= 4; }
    Put(text);
}

static void Say(const char *verdict, const char *check, DWORD value)
{
    Put("XPCODES: "); Put(verdict); Put(" "); Put(g_prefix); Put(check); Put(" ");
    if (value > 99999999u) { Put("0x"); PutHexDigits(value, 8); } else PutNumber(value);
    Put("\r\n");
    FlushLine();
}

BOOL Check(BOOL passed, const char *check, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Say(passed ? "PASS" : "FAIL", check, value);
    return passed;
}
BOOL Same(const char *check, DWORD value, DWORD expected) { return Check(value == expected, check, value); }
void Info(const char *what, DWORD value) { Say("INFO", what, value); }

void Data(const char *what, const void *bytes, DWORD count)
{
    const BYTE *at = (const BYTE *)bytes;
    Put("XPCODES: DATA "); Put(g_prefix); Put(what); Put(" ");
    while (count-- > 0) PutHexDigits(*at++, 2);
    Put("\r\n");
    FlushLine();
}
/* Text in ASCII, a NUL in it as '|'. */
void ShowText(const char *what, const WCHAR *text, DWORD characters)
{
    Put("XPCODES: DATA "); Put(g_prefix); Put(what); Put(" ");
    while (characters-- > 0) {
        char letter[2] = { 0, 0 };
        letter[0] = *text == 0 ? '|' : (*text < 0x7F ? (char)*text : '?');
        Put(letter);
        text++;
    }
    Put("\r\n");
    FlushLine();
}

/*---------------------------------------------------------------------------
  Helpers.
---------------------------------------------------------------------------*/
void *memcpy(void *target, const void *source, unsigned int bytes)      /* the compiler's own calls */
{
    BYTE volatile *to = (BYTE volatile *)target;
    const BYTE *from = (const BYTE *)source;
    while (bytes--) *to++ = *from++;
    return target;
}
void *memset(void *target, int value, unsigned int bytes)
{
    BYTE volatile *to = (BYTE volatile *)target;
    while (bytes--) *to++ = (BYTE)value;
    return target;
}
BOOL SameBytes(const void *first, const void *second, DWORD bytes)
{
    const BYTE *left = (const BYTE *)first, *right = (const BYTE *)second;
    while (bytes--) if (*left++ != *right++) return FALSE;
    return TRUE;
}

ULONG Length(const WCHAR *text) { ULONG length = 0; while (text[length] != 0) length++; return length; }
void Append(WCHAR *text, const WCHAR *more)
{
    text += Length(text);
    while ((*text++ = *more++) != 0) ;
}
void AppendNumber(WCHAR *text, DWORD number)
{
    WCHAR digits[11];
    int at = 10;
    digits[at] = 0;
    do { digits[--at] = (WCHAR)('0' + number % 10); number /= 10; } while (number != 0);
    Append(text, digits + at);
}

/* What stands behind a switch on the command line, or NULL. */
const WCHAR *SwitchValue(const WCHAR *name)
{
    const WCHAR *line = GetCommandLineW();
    ULONG at, index, length = Length(name);
    for (at = 0; line[at] != 0; at++) {
        for (index = 0; index < length && line[at + index] == name[index]; index++) ;
        if (index == length && (line[at + length] == 0 || line[at + length] == ' ')) return line + at + length;
    }
    return NULL;
}

/* A request; its Win32 error, 0 when it worked. */
DWORD Ask(HANDLE device, DWORD code, const void *input, DWORD inputLength, void *output, DWORD outputLength, DWORD *returned)
{
    DWORD bytes = 0;
    BOOL worked;
    SetLastError(0);
    worked = DeviceIoControl(device, code, (LPVOID)input, inputLength, output, outputLength, &bytes, NULL);
    if (returned != NULL) *returned = bytes;
    return worked ? 0 : (GetLastError() != 0 ? GetLastError() : 0xFFFFFFFFUL);
}

HANDLE OpenDisk(DWORD number, DWORD access)
{
    WCHAR name[40] = L"\\\\.\\PhysicalDrive";
    AppendNumber(name, number);
    return CreateFileW(name, access, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
}

/* Too little room by one byte, and none. */
void CheckTooSmall(HANDLE device, const char *check, DWORD code, DWORD neededLength, DWORD expectedError)
{
    static BYTE room[0x100];
    Same(check, Ask(device, code, NULL, 0, room, neededLength - 1, NULL), expectedError);
    Same(check, Ask(device, code, NULL, 0, NULL, 0, NULL), expectedError);
}

/* A sector read from the device itself. */
BYTE __declspec(align(4096)) g_sector[4096];
BOOL ReadFirstSector(HANDLE disk, DWORD bytes)
{
    DWORD read = 0;
    SetFilePointer(disk, 0, NULL, 0);
    return ReadFile(disk, g_sector, bytes, &read, NULL) && read == bytes;
}
DWORD FirstSectorCheckSum(void)
{
    const DWORD *words = (const DWORD *)g_sector;
    DWORD sum = 0, index;
    for (index = 0; index < 512 / sizeof(DWORD); index++) sum += words[index];
    return 0 - sum;
}

/*---------------------------------------------------------------------------
  A disk, a partition or a volume: the codes all of them answer.
---------------------------------------------------------------------------*/
static BOOL SameExtendedPartition(const PARTITION *partition, const PARTITION_EX *extended)
{
    return extended->Style == 0 && extended->Start == partition->Start && extended->Length == partition->Length &&
           extended->Number == partition->Number && extended->Type == partition->Type && extended->Boot == partition->Boot &&
           extended->Recognized == partition->Recognized && extended->HiddenSectors == partition->HiddenSectors;
}

void TestLengthAndPartition(HANDLE device, LONGLONG *length)
{
    PARTITION partition;
    PARTITION_EX extended;
    DWORD returned;

    *length = 0;
    memset(&partition, 0, sizeof(partition));
    Same("partition-info", Ask(device, DISK_GET_PARTITION_INFO, NULL, 0, &partition, sizeof(partition), &returned), 0);
    Same("length-info", Ask(device, DISK_GET_LENGTH_INFO, NULL, 0, length, sizeof(*length), &returned), 0);
    Same("length-info-bytes", returned, sizeof(*length));
    Check(*length == partition.Length, "length-is-the-partition's", (DWORD)(*length / 512));
    CheckTooSmall(device, "length-info-too-small", DISK_GET_LENGTH_INFO, sizeof(*length), ERROR_INSUFFICIENT_BUFFER_);

    memset(&extended, 0xCC, sizeof(extended));
    Same("partition-info-ex", Ask(device, DISK_GET_PARTITION_INFO_EX, NULL, 0, &extended, sizeof(extended), &returned), 0);
    Same("partition-info-ex-bytes", returned, sizeof(extended));
    Check(SameExtendedPartition(&partition, &extended), "partition-info-ex-is-the-same", extended.Number);
    Same("partition-info-ex-rewrite", extended.Rewrite, 0);
    CheckTooSmall(device, "partition-info-ex-too-small", DISK_GET_PARTITION_INFO_EX, sizeof(extended), ERROR_INSUFFICIENT_BUFFER_);
    Data("partition-info-ex", &extended, 0x28);
}

GEOMETRY_EX g_geometry;
void TestGeometry(HANDLE device)
{
    static BYTE room[0x200];
    GEOMETRY older;
    GEOMETRY_EX *answer = (GEOMETRY_EX *)room;
    DWORD returned;

    Same("geometry", Ask(device, DISK_GET_DRIVE_GEOMETRY, NULL, 0, &older, sizeof(older), &returned), 0);
    CheckTooSmall(device, "geometry-ex-too-small", DISK_GET_DRIVE_GEOMETRY_EX, 0x20, ERROR_INSUFFICIENT_BUFFER_);
    memset(room, 0xCC, sizeof(room));
    Same("geometry-ex-short", Ask(device, DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, room, 0x20, &returned), 0);
    Same("geometry-ex-short-bytes", returned, 0x20);
    Check(SameBytes(&older, &answer->Geometry, sizeof(older)), "geometry-ex-is-the-same", answer->Geometry.BytesPerSector);
    memset(room, 0xCC, sizeof(room));
    Same("geometry-ex-with-partition", Ask(device, DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, room, 0x38, &returned), 0);
    Same("geometry-ex-with-partition-bytes", returned, 0x38);
    Same("geometry-ex-partition-size", answer->PartitionInfoSize, 0x18);
    memset(room, 0xCC, sizeof(room));
    Same("geometry-ex", Ask(device, DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, room, sizeof(room), &returned), 0);
    Same("geometry-ex-bytes", returned, sizeof(*answer));
    Same("geometry-ex-detection-size", answer->DetectionInfoSize, 0x38);
    g_geometry = *answer;
    Data("geometry-ex", answer, 0x40);
    Data("detection", &answer->DetectionInfoSize, 0x38);
}

LAYOUT    g_layout;
LAYOUT_EX g_layoutEx;
static void TestLayout(HANDLE device)
{
    DWORD returned, index, wrong = 0;
    memset(&g_layout, 0, sizeof(g_layout));
    memset(&g_layoutEx, 0xCC, sizeof(g_layoutEx));
    if (!Same("layout", Ask(device, DISK_GET_DRIVE_LAYOUT, NULL, 0, &g_layout, sizeof(g_layout), &returned), 0)) return;
    if (!Same("layout-ex", Ask(device, DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, &g_layoutEx, sizeof(g_layoutEx), &returned), 0)) return;
    Same("layout-ex-bytes", returned, LAYOUT_EX_BYTES(g_layoutEx.Count));
    Same("layout-ex-style", g_layoutEx.Style, 0);
    Same("layout-ex-count", g_layoutEx.Count, g_layout.Count);
    Same("layout-ex-signature", g_layoutEx.Signature, g_layout.Signature);
    for (index = 0; index < g_layout.Count; index++)
        if (!SameExtendedPartition(&g_layout.Entry[index], &g_layoutEx.Entry[index])) wrong++;
    Same("layout-ex-other-partitions", wrong, 0);
    if (g_layout.Count != 0) {
        Same("layout-ex-too-small", Ask(device, DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, &g_layoutEx, LAYOUT_EX_BYTES(g_layout.Count) - 1, NULL),
             ERROR_INSUFFICIENT_BUFFER_);
        Ask(device, DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, &g_layoutEx, sizeof(g_layoutEx), &returned);
    }
    Data("layout-ex", &g_layoutEx, 0x0C);
    for (index = 0; index < g_layoutEx.Count; index++) if (g_layoutEx.Entry[index].Type != 0) Data("layout-ex-entry", &g_layoutEx.Entry[index], 0x28);
}

/*---------------------------------------------------------------------------
  /disk
---------------------------------------------------------------------------*/
static void TestDisks(void)
{
    static const char *const kNames[] = { "disk0-", "disk1-", "disk2-", "disk3-" };
    DWORD number, value, returned, found = 0;
    LONGLONG length;
    for (number = 0; number < 4; number++) {
        HANDLE disk = OpenDisk(number, GENERIC_READ_ | GENERIC_WRITE_);
        if (disk == INVALID_HANDLE_VALUE_) continue;
        found++;
        g_prefix = kNames[number];
        TestLengthAndPartition(disk, &length);
        TestGeometry(disk);
        Check(g_geometry.DiskSize == length, "geometry-ex-disk-size", (DWORD)(g_geometry.DiskSize / 512));
        TestLayout(disk);
        Same("geometry-ex-signature", g_geometry.Signature, g_layoutEx.Signature);
        if (ReadFirstSector(disk, g_geometry.Geometry.BytesPerSector)) {
            Same("geometry-ex-checksum", g_geometry.CheckSum, FirstSectorCheckSum());
            Data("first-sector-table", g_sector + 0x1B8, 0x48);
        }
        value = 0xCCCCCCCC;
        Same("write-cache-state", Ask(disk, DISK_GET_WRITE_CACHE_STATE, NULL, 0, &value, sizeof(value), &returned), 0);
        Same("write-cache-state-bytes", returned, sizeof(value));
        Check(value <= 2, "write-cache-state-value", value);
        CheckTooSmall(disk, "write-cache-state-too-small", DISK_GET_WRITE_CACHE_STATE, sizeof(value), ERROR_INSUFFICIENT_BUFFER_);
        Same("update-properties", Ask(disk, DISK_UPDATE_PROPERTIES, NULL, 0, NULL, 0, NULL), 0);
        Same("performance-off", Ask(disk, DISK_PERFORMANCE_OFF, NULL, 0, NULL, 0, NULL), 0);
        value = 0;
        Same("signature", Ask(disk, PARTMGR_QUERY_DISK_SIGNATURE, NULL, 0, &value, sizeof(value), &returned), 0);
        Same("signature-is-the-layout's", value, g_layoutEx.Signature);
        Same("signature-too-small", Ask(disk, PARTMGR_QUERY_DISK_SIGNATURE, NULL, 0, &value, 3, NULL), ERROR_INVALID_PARAMETER_);
        Info("unclaimed-partitions", Ask(disk, PARTMGR_CHECK_UNCLAIMED, NULL, 0, NULL, 0, NULL));
        CloseHandle(disk);
    }
    g_prefix = "";
    Check(found != 0, "disks", found);
}

/*---------------------------------------------------------------------------
  /volume
---------------------------------------------------------------------------*/
static void TestVolumes(void)
{
    DWORD drives = GetLogicalDrives(), letter, found = 0, dynamic = 0, extents[8];
    static char prefix[] = "volume-X-";
    static WCHAR device[300];
    BYTE guid[16];
    LONGLONG length;
    for (letter = 2; letter < 26; letter++) {
        WCHAR root[] = L"X:\\", name[] = L"\\\\.\\X:";
        HANDLE volume;
        root[0] = name[4] = (WCHAR)('A' + letter);
        if ((drives & (1u << letter)) == 0 || GetDriveTypeW(root) != DRIVE_FIXED_) continue;
        if (IsDynamicVolume(name + 4, device, 300)) { dynamic++; continue; }
        volume = CreateFileW(name, GENERIC_READ_ | GENERIC_WRITE_, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
        if (volume == INVALID_HANDLE_VALUE_) { Info("volume-not-opened", GetLastError()); continue; }
        found++;
        prefix[7] = (char)('A' + letter);
        g_prefix = prefix;
        TestLengthAndPartition(volume, &length);
        TestGeometry(volume);
        TestLayout(volume);
        Same("disk-extents", Ask(volume, VOLUME_GET_DISK_EXTENTS, NULL, 0, extents, sizeof(extents), NULL), 0);
        Same("is-partition", Ask(volume, VOLUME_IS_PARTITION, NULL, 0, NULL, 0, NULL), extents[0] == 1 ? 0 : ERROR_GEN_FAILURE_);
        Same("stable-guid", Ask(volume, MOUNTDEV_QUERY_STABLE_GUID, NULL, 0, guid, sizeof(guid), NULL), ERROR_GEN_FAILURE_);
        Same("performance-off", Ask(volume, DISK_PERFORMANCE_OFF, NULL, 0, NULL, 0, NULL), 0);
        Same("update-properties", Ask(volume, DISK_UPDATE_PROPERTIES, NULL, 0, NULL, 0, NULL), 0);
        CloseHandle(volume);
    }
    g_prefix = "";
    Check(found + dynamic != 0, "volumes", found);
}

/*---------------------------------------------------------------------------
  /hotplug
---------------------------------------------------------------------------*/
/* `maySet`: the user's choice of the removal policy is changed and set back. */
static void TestHotplug(HANDLE device, BOOL maySet)
{
    static const DWORD kDeviceProperty[3] = { 0, 0, 0 };        /* STORAGE_PROPERTY_QUERY: the device descriptor */
    static BYTE descriptor[0x400];
    HOTPLUG information, wanted;
    DWORD returned = 0;

    memset(&information, 0xCC, sizeof(information));
    if (!Same("hotplug-info", Ask(device, STORAGE_GET_HOTPLUG_INFO, NULL, 0, &information, sizeof(information), &returned), 0)) return;
    Same("hotplug-info-bytes", returned, sizeof(information));
    Same("hotplug-info-size", information.Size, sizeof(information));
    CheckTooSmall(device, "hotplug-info-too-small", STORAGE_GET_HOTPLUG_INFO, sizeof(information), ERROR_INSUFFICIENT_BUFFER_);
    Data("hotplug-info", &information, sizeof(information));
    if (Same("device-property", Ask(device, STORAGE_QUERY_PROPERTY, kDeviceProperty, sizeof(kDeviceProperty), descriptor, sizeof(descriptor), NULL), 0))
        Same("hotplug-media-removable", information.MediaRemovable, descriptor[0x0A]);
    if (!maySet) return;

    Same("set-hotplug-info-short", Ask(device, STORAGE_SET_HOTPLUG_INFO, &information, sizeof(information) - 1, NULL, 0, NULL), ERROR_BAD_LENGTH_);
    wanted = information;
    wanted.Size++;
    Same("set-hotplug-info-size", Ask(device, STORAGE_SET_HOTPLUG_INFO, &wanted, sizeof(wanted), NULL, 0, NULL), ERROR_INVALID_PARAMETER_);
    wanted = information;
    wanted.MediaRemovable ^= 1;
    Same("set-hotplug-info-media", Ask(device, STORAGE_SET_HOTPLUG_INFO, &wanted, sizeof(wanted), NULL, 0, NULL), ERROR_INVALID_PARAMETER_);
    wanted = information;
    wanted.MediaHotplug ^= 1;
    Same("set-hotplug-info-media-hotplug", Ask(device, STORAGE_SET_HOTPLUG_INFO, &wanted, sizeof(wanted), NULL, 0, NULL), ERROR_INVALID_PARAMETER_);
    wanted = information;
    wanted.WriteCacheEnableOverride ^= 1;
    Same("set-hotplug-info-override", Ask(device, STORAGE_SET_HOTPLUG_INFO, &wanted, sizeof(wanted), NULL, 0, NULL), ERROR_INVALID_PARAMETER_);
    wanted = information;
    wanted.DeviceHotplug ^= 1;
    Same("set-hotplug-info", Ask(device, STORAGE_SET_HOTPLUG_INFO, &wanted, sizeof(wanted), NULL, 0, NULL), 0);
    memset(&information, 0xCC, sizeof(information));
    Same("hotplug-info-again", Ask(device, STORAGE_GET_HOTPLUG_INFO, NULL, 0, &information, sizeof(information), NULL), 0);
    Check(SameBytes(&information, &wanted, sizeof(wanted)), "hotplug-info-is-set", information.DeviceHotplug);
    wanted.DeviceHotplug ^= 1;
    Same("set-hotplug-info-back", Ask(device, STORAGE_SET_HOTPLUG_INFO, &wanted, sizeof(wanted), NULL, 0, NULL), 0);
    Same("hotplug-info-back", Ask(device, STORAGE_GET_HOTPLUG_INFO, NULL, 0, &information, sizeof(information), NULL), 0);
    Check(SameBytes(&information, &wanted, sizeof(wanted)), "hotplug-info-is-set-back", information.DeviceHotplug);
}

static void TestHotplugDevices(void)
{
    static const struct { const WCHAR *Name; const char *Prefix; BOOL MaySet; } kDevices[] = {
        { L"\\\\.\\PhysicalDrive0", "disk0-", FALSE }, { L"\\\\.\\PhysicalDrive1", "disk1-", TRUE }, { L"\\\\.\\CdRom0", "cdrom0-", TRUE },
        { L"\\\\.\\C:", "volume-C-", FALSE },
    };
    static WCHAR target[300];
    DWORD index, found = 0;
    for (index = 0; index < sizeof(kDevices) / sizeof(kDevices[0]); index++) {
        HANDLE device = CreateFileW(kDevices[index].Name, GENERIC_READ_ | GENERIC_WRITE_, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
        g_prefix = kDevices[index].Prefix;
        if (device == INVALID_HANDLE_VALUE_) { Info("not-opened", GetLastError()); continue; }
        found++;
        if (IsDynamicVolume(kDevices[index].Name + 4, target, 300)) {       /* may be on several disks: no answer */
            HOTPLUG information;
            Same("hotplug-info-dynamic", Ask(device, STORAGE_GET_HOTPLUG_INFO, NULL, 0, &information, sizeof(information), NULL), ERROR_INVALID_PARAMETER_);
        } else {
            TestHotplug(device, kDevices[index].MaySet);
        }
        CloseHandle(device);
    }
    g_prefix = "";
    Check(found != 0, "hotplug-devices", found);
}

/* A part that needs a scratch disk: the disk's number behind its switch. */
static void WithScratchDisk(const WCHAR *value, void (*part)(DWORD number), BOOL mayBeNone)
{
    if (value == NULL) return;
    while (*value == ' ') value++;
    if (*value >= '1' && *value <= '9') part((DWORD)(*value - '0'));
    else if (mayBeNone) part(0);
    else Check(FALSE, "a-disk-number-is-needed", 0);
}

void __stdcall start(void)
{
    const WCHAR *writeDisk = SwitchValue(L"/write"), *mountDisk = SwitchValue(L"/mount"), *appearDisk = SwitchValue(L"/appear"),
                *ataDisk = SwitchValue(L"/ata"), *stressSeconds = SwitchValue(L"/stress"), *dynamic = SwitchValue(L"/dynamic");
    DWORD seconds = 0;
    BOOL isNamed = writeDisk != NULL || mountDisk != NULL || appearDisk != NULL || ataDisk != NULL || stressSeconds != NULL ||
                   SwitchValue(L"/disk") != NULL || SwitchValue(L"/volume") != NULL || SwitchValue(L"/hotplug") != NULL ||
                   SwitchValue(L"/cdrom") != NULL || SwitchValue(L"/usb") != NULL || SwitchValue(L"/security") != NULL ||
                   SwitchValue(L"/network") != NULL || dynamic != NULL;
    SetErrorMode(0x8001);                               /* no "insert a disk" boxes */
    if (!isNamed || SwitchValue(L"/disk") != NULL) TestDisks();
    if (!isNamed || SwitchValue(L"/volume") != NULL) TestVolumes();
    if (!isNamed || dynamic != NULL) TestDynamicVolumes(dynamic != NULL && dynamic[0] == ' ' && dynamic[1] == 'f');
    if (!isNamed || SwitchValue(L"/hotplug") != NULL) TestHotplugDevices();
    if (!isNamed || SwitchValue(L"/cdrom") != NULL) TestCdRom();
    if (!isNamed || SwitchValue(L"/usb") != NULL) TestUsb();
    if (!isNamed || SwitchValue(L"/security") != NULL) TestSecurityDriver();
    if (!isNamed || SwitchValue(L"/network") != NULL) TestNetwork();
    WithScratchDisk(isNamed ? mountDisk : L"", TestMounting, TRUE);
    WithScratchDisk(appearDisk, TestAppearing, FALSE);
    WithScratchDisk(isNamed ? ataDisk : L"", TestAta, TRUE);
    WithScratchDisk(writeDisk, TestWriting, FALSE);
    if (stressSeconds != NULL) {
        while (*stressSeconds == ' ') stressSeconds++;
        while (*stressSeconds >= '0' && *stressSeconds <= '9') seconds = seconds * 10 + *stressSeconds++ - '0';
        TestStress(seconds != 0 ? seconds : 30);
    }
    Put("XPCODES: RESULT pass="); PutNumber((DWORD)g_passed);
    Put(" fail="); PutNumber((DWORD)g_failed); Put("\r\n");
    FlushLine();
    ExitProcess((UINT)g_failed);
}
