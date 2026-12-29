/*===========================================================================
  xpcontrolcodestest_dynamic.c -- XPCODES.EXE /dynamic: the control codes of the
                                  volumes on dynamic disks (dmio.sys;
                                  exntos_dynamicdisks.c on Windows 2000).

  Every volume of the Logical Disk Manager is asked every code Windows XP's
  driver knows and Windows 2000's does not, with rooms that are too small as
  well. Where a volume's data is said to be on the disks is checked at the
  disks: the same sector read through the volume and at the place named has to
  have the same bytes.

  "/dynamic fill" first writes a pattern over each such volume that has no file
  system, so that no two sectors are alike. Only for disks nobody needs: a volume
  another program has encrypted has no file system for Windows either.

  Two disk groups made for the test (Windows XP's diskpart: simple, spanned and
  striped volumes) go to both systems; the lines "DATA" have to be the same.
===========================================================================*/
#include "xpcontrolcodestest.h"

__declspec(dllimport) HANDLE WINAPI FindFirstVolumeW(LPWSTR, DWORD);
__declspec(dllimport) BOOL   WINAPI FindNextVolumeW(HANDLE, LPWSTR, DWORD);
__declspec(dllimport) BOOL   WINAPI FindVolumeClose(HANDLE);
__declspec(dllimport) DWORD  WINAPI QueryDosDeviceW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) BOOL   WINAPI GetVolumeInformationW(LPCWSTR, LPWSTR, DWORD, PDWORD, PDWORD, PDWORD, LPWSTR, DWORD);

#define ERROR_UNRECOGNIZED_VOLUME_      1005UL
#define MOUNTDEV_QUERY_UNIQUE_ID        0x004D0000UL
#define VOLUME_QUERY_FAILOVER_SET       0x00560018UL
#define VOLUME_QUERY_VOLUME_NUMBER      0x0056001CUL
#define VOLUME_LOGICAL_TO_PHYSICAL      0x00560020UL
#define VOLUME_PHYSICAL_TO_LOGICAL      0x00560024UL
#define VOLUME_GET_GPT_ATTRIBUTES       0x00560038UL
#define VOLUME_READ_PLEX                0x0056402EUL
#define DISK_PERFORMANCE                0x00070020UL

typedef struct { DWORD Disk, Pad; LONGLONG Start, Length; } EXTENT;
typedef struct { DWORD Count, Pad; EXTENT Entry[32]; } EXTENTS;
typedef struct { DWORD Disk, Pad; LONGLONG Offset; } PLACE;
typedef struct { DWORD Count, Pad; PLACE Entry[8]; } PLACES;
typedef struct { DWORD Count, Disk[32]; } FAILOVER;
typedef struct { DWORD Number; WCHAR Driver[8]; } NUMBER;
typedef struct { LONGLONG Offset; DWORD Bytes, Plex; } PLEX_INPUT;
typedef char AssertExtentsHeader[sizeof(EXTENTS) == 8 + 32 * 0x18 ? 1 : -1];
typedef char AssertPlacesHeader[sizeof(PLACES) == 8 + 8 * 0x10 ? 1 : -1];
typedef char AssertNumberSize[sizeof(NUMBER) == 0x14 ? 1 : -1];

#define SECTOR                          512u
#define OFFSETS_TRIED                   200u
static EXTENTS g_extents;

/*---------------------------------------------------------------------------
  Reading and writing.
---------------------------------------------------------------------------*/
static BOOL Transfer(HANDLE device, LONGLONG offset, void *buffer, DWORD bytes, BOOL isWrite)
{
    LONG high = (LONG)(offset >> 32);
    DWORD done = 0;
    SetFilePointer(device, (LONG)offset, &high, 0);
    return (isWrite ? WriteFile(device, buffer, bytes, &done, NULL) : ReadFile(device, buffer, bytes, &done, NULL)) && done == bytes;
}

/* Each sector says which one it is, and of which volume. */
static void Fill(HANDLE volume, LONGLONG length, DWORD volumeNumber)
{
    static DWORD block[0x10000 / sizeof(DWORD)];
    LONGLONG offset;
    BOOL worked = TRUE;
    for (offset = 0; offset < length && worked; offset += sizeof(block)) {
        DWORD bytes = length - offset < (LONGLONG)sizeof(block) ? (DWORD)(length - offset) : sizeof(block), index;
        for (index = 0; index < bytes / sizeof(DWORD); index++)
            block[index] = (index & 1) != 0 ? volumeNumber << 24 | index : (DWORD)(offset >> 9) + index / (SECTOR / sizeof(DWORD));
        worked = Transfer(volume, offset, block, bytes, TRUE);
    }
    Check(worked, "filled", (DWORD)(offset >> 20));
}

/*---------------------------------------------------------------------------
  Where the data is.
---------------------------------------------------------------------------*/
static DWORD Random(void)
{
    static DWORD state = 0x2F6E2B1u;
    state = state * 1103515245u + 12345u;
    return state >> 8;
}

/* One byte's places: each has to have the volume's data, and each has to lead back.
   What does not hold is counted in `wrong`. */
static void TryOffset(HANDLE volume, LONGLONG offset, DWORD *answered, DWORD wrong[3])
{
    BYTE own[SECTOR], there[SECTOR];
    PLACES places;
    DWORD returned = 0, index;
    if (!Transfer(volume, offset & ~(LONGLONG)(SECTOR - 1), own, SECTOR, FALSE)) return;
    if (Ask(volume, VOLUME_LOGICAL_TO_PHYSICAL, &offset, sizeof(offset), &places, sizeof(places), &returned) != 0) return;
    if (places.Count == 0 || returned != 8 + places.Count * sizeof(PLACE)) { wrong[0]++; return; }
    (*answered)++;
    for (index = 0; index < places.Count; index++) {
        HANDLE disk = OpenDisk(places.Entry[index].Disk, GENERIC_READ_);
        LONGLONG back = -1;
        if (!Transfer(disk, places.Entry[index].Offset & ~(LONGLONG)(SECTOR - 1), there, SECTOR, FALSE) || !SameBytes(own, there, SECTOR))
            wrong[1]++;
        if (disk != INVALID_HANDLE_VALUE_) CloseHandle(disk);
        if (Ask(volume, VOLUME_PHYSICAL_TO_LOGICAL, &places.Entry[index], sizeof(PLACE), &back, sizeof(back), NULL) != 0 || back != offset)
            wrong[2]++;
    }
}

static void TestPlaces(HANDLE volume, LONGLONG length)
{
    PLACES places;
    PLACE nowhere;
    LONGLONG offset = 0;
    DWORD answered = 0, wrong[3] = { 0, 0, 0 }, index, returned = 0;
    TryOffset(volume, 0, &answered, wrong);
    TryOffset(volume, length - 1, &answered, wrong);
    for (index = 0; index < g_extents.Count; index++) {                 /* the seams between the pieces */
        offset += g_extents.Entry[index].Length;
        if (offset >= length) break;
        TryOffset(volume, offset - 1, &answered, wrong);
        TryOffset(volume, offset, &answered, wrong);
    }
    for (index = 0; index < 20; index++) TryOffset(volume, (LONGLONG)index << 16, &answered, wrong);   /* and between stripes */
    while (index++ < OFFSETS_TRIED) {
        offset = ((LONGLONG)(((Random() << 16) ^ Random()) % (DWORD)(length / SECTOR)) * SECTOR) + Random() % SECTOR;
        TryOffset(volume, offset, &answered, wrong);
    }
    Check(answered > OFFSETS_TRIED - 20, "places-found", answered);
    Same("places-counted-wrong", wrong[0], 0);
    Same("places-with-other-data", wrong[1], 0);
    Same("places-that-lead-elsewhere", wrong[2], 0);

    memset(&places, 0, sizeof(places));
    offset = length / 2 + 77;
    Same("place-of-the-middle", Ask(volume, VOLUME_LOGICAL_TO_PHYSICAL, &offset, sizeof(offset), &places, sizeof(places), &returned), 0);
    places.Pad = places.Entry[0].Pad = 0;                               /* the drivers leave what was there */
    Data("place-of-the-middle", &places, 8 + sizeof(PLACE));
    Same("place-too-little-asked", Ask(volume, VOLUME_LOGICAL_TO_PHYSICAL, &offset, 7, &places, sizeof(places), NULL), ERROR_INVALID_PARAMETER_);
    Same("place-too-small", Ask(volume, VOLUME_LOGICAL_TO_PHYSICAL, &offset, sizeof(offset), &places, 0x17, NULL), ERROR_INSUFFICIENT_BUFFER_);
    Same("place-behind-the-end", Ask(volume, VOLUME_LOGICAL_TO_PHYSICAL, &length, sizeof(length), &places, sizeof(places), NULL),
         ERROR_INVALID_PARAMETER_);
    nowhere.Disk = g_extents.Entry[0].Disk;
    nowhere.Pad = 0;
    nowhere.Offset = 0;
    Same("nowhere", Ask(volume, VOLUME_PHYSICAL_TO_LOGICAL, &nowhere, sizeof(nowhere), &offset, sizeof(offset), NULL), ERROR_INVALID_PARAMETER_);
    nowhere.Disk = 77;
    Same("no-such-disk", Ask(volume, VOLUME_PHYSICAL_TO_LOGICAL, &nowhere, sizeof(nowhere), &offset, sizeof(offset), NULL), ERROR_INVALID_PARAMETER_);
    Same("back-too-little-asked", Ask(volume, VOLUME_PHYSICAL_TO_LOGICAL, &nowhere, 15, &offset, sizeof(offset), NULL), ERROR_INSUFFICIENT_BUFFER_);
    Same("back-too-small", Ask(volume, VOLUME_PHYSICAL_TO_LOGICAL, &nowhere, sizeof(nowhere), &offset, 7, NULL), ERROR_INSUFFICIENT_BUFFER_);
}

/*---------------------------------------------------------------------------
  The other codes.
---------------------------------------------------------------------------*/
static void TestIdentity(HANDLE volume)
{
    BYTE identifier[0x40], guid[16];
    NUMBER number;
    FAILOVER disks;
    ULONGLONG attributes = 0;
    DWORD returned = 0, index, extent;
    memset(identifier, 0, sizeof(identifier));
    Same("unique-id", Ask(volume, MOUNTDEV_QUERY_UNIQUE_ID, NULL, 0, identifier, sizeof(identifier), NULL), 0);
    Same("stable-guid", Ask(volume, MOUNTDEV_QUERY_STABLE_GUID, NULL, 0, guid, sizeof(guid), &returned), 0);
    Same("stable-guid-bytes", returned, sizeof(guid));
    Check(SameBytes(guid, identifier + 10, sizeof(guid)), "stable-guid-is-the-identifier", identifier[0]);
    Same("stable-guid-too-small", Ask(volume, MOUNTDEV_QUERY_STABLE_GUID, NULL, 0, guid, 15, NULL), ERROR_INVALID_PARAMETER_);

    memset(&number, 0xCC, sizeof(number));
    Same("volume-number", Ask(volume, VOLUME_QUERY_VOLUME_NUMBER, NULL, 0, &number, sizeof(number), &returned), 0);
    Same("volume-number-bytes", returned, sizeof(number));
    Check(SameBytes(number.Driver, L"DMIO    ", sizeof(number.Driver)), "volume-number-driver", number.Driver[0]);
    Info("volume-number-is", number.Number);
    Same("volume-number-too-small", Ask(volume, VOLUME_QUERY_VOLUME_NUMBER, NULL, 0, &number, sizeof(number) - 1, NULL), ERROR_INVALID_PARAMETER_);

    memset(&disks, 0, sizeof(disks));
    if (Same("failover-set", Ask(volume, VOLUME_QUERY_FAILOVER_SET, NULL, 0, &disks, sizeof(disks), &returned), 0)) {
        Same("failover-set-bytes", returned, (disks.Count + 1) * sizeof(DWORD));
        for (extent = 0; extent < g_extents.Count; extent++) {
            for (index = 0; index < disks.Count && disks.Disk[index] != g_extents.Entry[extent].Disk; index++) { }
            if (index == disks.Count) break;
        }
        Check(extent == g_extents.Count, "failover-set-has-the-volume's-disks", disks.Count);
        if (disks.Count > 1) {
            Same("failover-set-too-small", Ask(volume, VOLUME_QUERY_FAILOVER_SET, NULL, 0, &disks, 8, &returned), ERROR_MORE_DATA_);
            Check(disks.Count > 1, "failover-set-count-then", disks.Count);
        }
    }
    Same("failover-set-no-room", Ask(volume, VOLUME_QUERY_FAILOVER_SET, NULL, 0, &disks, 7, NULL), ERROR_INVALID_PARAMETER_);

    Same("gpt-attributes", Ask(volume, VOLUME_GET_GPT_ATTRIBUTES, NULL, 0, &attributes, sizeof(attributes), &returned), 0);
    Check(attributes == 0x8000000000000000ull, "gpt-attributes-no-letter", (DWORD)(attributes >> 32));
    Same("gpt-attributes-too-small", Ask(volume, VOLUME_GET_GPT_ATTRIBUTES, NULL, 0, &attributes, 7, NULL), ERROR_INVALID_PARAMETER_);
}

/* Only volumes that were partitions, or that Windows starts from, have an entry in
   the disk's table. */
static void TestEntry(HANDLE volume, LONGLONG length)
{
    PARTITION_EX entry;
    static LAYOUT older;
    DWORD returned = 0, error, olderError;
    BOOL hasEntry;
    memset(&entry, 0xCC, sizeof(entry));
    error = Ask(volume, DISK_GET_PARTITION_INFO_EX, NULL, 0, &entry, sizeof(entry), &returned);
    hasEntry = error == 0;
    Check(hasEntry || error == ERROR_INVALID_FUNCTION_, "partition-info-ex", error);
    if (hasEntry) {
        Same("partition-info-ex-bytes", returned, sizeof(entry));
        Check(entry.Length == length, "partition-info-ex-length", (DWORD)(entry.Length >> 20));
        Check(entry.Start == g_extents.Entry[0].Start, "partition-info-ex-start", (DWORD)(entry.Start >> 9));
        Data("partition-info-ex", &entry, 0x28);
    }
    Same("partition-info-ex-too-small", Ask(volume, DISK_GET_PARTITION_INFO_EX, NULL, 0, &entry, sizeof(entry) - 1, NULL), ERROR_INVALID_PARAMETER_);
    error = Ask(volume, VOLUME_IS_PARTITION, NULL, 0, NULL, 0, NULL);
    Same("is-partition", error, hasEntry && g_extents.Count == 1 ? 0 : ERROR_GEN_FAILURE_);

    olderError = Ask(volume, DISK_GET_DRIVE_LAYOUT, NULL, 0, &older, sizeof(older), NULL);
    error = Ask(volume, DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, &g_layoutEx, sizeof(g_layoutEx), &returned);
    Same("layout-ex", error, olderError);
    if (error == 0) {
        Same("layout-ex-bytes", returned, LAYOUT_EX_BYTES(g_layoutEx.Count));
        Same("layout-ex-signature", g_layoutEx.Signature, older.Signature);
        Data("layout-ex", &g_layoutEx, LAYOUT_EX_BYTES(1));
        Same("layout-ex-too-small", Ask(volume, DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, &g_layoutEx, LAYOUT_EX_BYTES(g_layoutEx.Count) - 1, NULL),
             ERROR_INSUFFICIENT_BUFFER_);
    }
}

/* Reading one copy works for a mirrored volume only. */
static void TestPlexes(HANDLE volume)
{
    static BYTE copyData[4 * SECTOR], own[4 * SECTOR];
    PLEX_INPUT input = { 0, sizeof(copyData), 0 };
    PLACES places;
    LONGLONG offset = 0;
    DWORD returned = 0, expected, plex;
    places.Count = 0;
    Ask(volume, VOLUME_LOGICAL_TO_PHYSICAL, &offset, sizeof(offset), &places, sizeof(places), NULL);
    Transfer(volume, 0, own, sizeof(own), FALSE);
    for (plex = 0; plex <= places.Count; plex++) {
        expected = places.Count > 1 && plex < places.Count ? 0 : ERROR_INVALID_FUNCTION_;
        input.Plex = plex;
        memset(copyData, 0xCC, sizeof(copyData));
        Same("read-plex", Ask(volume, VOLUME_READ_PLEX, &input, sizeof(input), copyData, sizeof(copyData), &returned), expected);
        if (expected == 0) Check(returned == sizeof(own) && SameBytes(copyData, own, sizeof(own)), "read-plex-data", returned);
    }
    input.Plex = 0;
    input.Bytes = 0;
    Same("read-plex-nothing", Ask(volume, VOLUME_READ_PLEX, &input, sizeof(input), copyData, sizeof(copyData), NULL), 0);
    input.Bytes = 100;
    Same("read-plex-half-a-sector", Ask(volume, VOLUME_READ_PLEX, &input, sizeof(input), copyData, sizeof(copyData), NULL), ERROR_INVALID_PARAMETER_);
    Same("read-plex-too-little-asked", Ask(volume, VOLUME_READ_PLEX, &input, sizeof(input) - 1, copyData, sizeof(copyData), NULL),
         ERROR_INVALID_PARAMETER_);
}

/* The type is what the Disk Management shows; a volume without an entry has none. */
static void TestType(HANDLE volume)
{
    BYTE information[0x78];                                         /* SET_PARTITION_INFORMATION_EX */
    PARTITION partition;
    PARTITION_EX entry;
    BYTE type;
    memset(information, 0, sizeof(information));
    if (!Same("partition-info", Ask(volume, DISK_GET_PARTITION_INFO, NULL, 0, &partition, sizeof(partition), NULL), 0)) return;
    type = information[8] = partition.Type;
    Same("set-type-too-little", Ask(volume, DISK_SET_PARTITION_INFO_EX, information, sizeof(information) - 1, NULL, 0, NULL), ERROR_INVALID_PARAMETER_);
    if (Ask(volume, DISK_GET_PARTITION_INFO_EX, NULL, 0, &entry, sizeof(entry), NULL) != 0) {
        Same("set-type-without-entry", Ask(volume, DISK_SET_PARTITION_INFO_EX, information, sizeof(information), NULL, 0, NULL), ERROR_INVALID_FUNCTION_);
        return;
    }
    information[8] = type == 0x06 ? 0x07 : 0x06;
    Same("set-type", Ask(volume, DISK_SET_PARTITION_INFO_EX, information, sizeof(information), NULL, 0, NULL), 0);
    Ask(volume, DISK_GET_PARTITION_INFO, NULL, 0, &partition, sizeof(partition), NULL);
    Same("type-then", partition.Type, information[8]);
    information[8] = type;
    Same("set-type-back", Ask(volume, DISK_SET_PARTITION_INFO_EX, information, sizeof(information), NULL, 0, NULL), 0);
    information[0] = 1;
    Same("set-type-gpt", Ask(volume, DISK_SET_PARTITION_INFO_EX, information, sizeof(information), NULL, 0, NULL), ERROR_INVALID_FUNCTION_);
}

/*---------------------------------------------------------------------------
  For /stress: questions with an answer that is the same each time, or leads back.
---------------------------------------------------------------------------*/
BOOL IsDynamicVolumeRight(HANDLE volume)
{
    PLACES places;
    FAILOVER disks;
    NUMBER number;
    LONGLONG length = 0, offset, back;
    DWORD returned, index;
    if (Ask(volume, DISK_GET_LENGTH_INFO, NULL, 0, &length, sizeof(length), NULL) != 0 || length < SECTOR) return FALSE;
    offset = (LONGLONG)(((Random() << 16) ^ Random()) % (DWORD)(length / SECTOR)) * SECTOR + 33;
    if (Ask(volume, VOLUME_LOGICAL_TO_PHYSICAL, &offset, sizeof(offset), &places, sizeof(places), &returned) != 0 || places.Count == 0) return FALSE;
    for (index = 0; index < places.Count; index++)
        if (Ask(volume, VOLUME_PHYSICAL_TO_LOGICAL, &places.Entry[index], sizeof(PLACE), &back, sizeof(back), NULL) != 0 || back != offset) return FALSE;
    return Ask(volume, VOLUME_QUERY_FAILOVER_SET, NULL, 0, &disks, sizeof(disks), NULL) == 0 && disks.Count != 0 &&
           Ask(volume, VOLUME_QUERY_VOLUME_NUMBER, NULL, 0, &number, sizeof(number), NULL) == 0 && number.Driver[0] == 'D';
}

/*---------------------------------------------------------------------------
  Every volume.
---------------------------------------------------------------------------*/
/* `dosName` as QueryDosDevice takes it: "X:", "Volume{...}". */
BOOL IsDynamicVolume(const WCHAR *dosName, WCHAR *device, DWORD deviceCharacters)
{
    static const WCHAR kFolder[] = L"\\Device\\HarddiskDmVolumes\\";
    DWORD index = 0;
    if (QueryDosDeviceW(dosName, device, deviceCharacters) == 0) return FALSE;
    while (kFolder[index] != 0 && device[index] == kFolder[index]) index++;
    return kFolder[index] == 0;
}

typedef struct {                                                    /* all zero at first */
    HANDLE Search;
    WCHAR  Name[64], Device[300];                                   /* "\\?\Volume{...}", "\Device\HarddiskDmVolumes\..." */
    BOOL   HasFileSystem;
} VOLUME_SEARCH;

/* The next of them, or INVALID_HANDLE_VALUE_. */
static HANDLE NextDynamicVolume(VOLUME_SEARCH *search)
{
    for (;;) {
        BOOL isFound;
        HANDLE volume;
        if (search->Search == NULL) isFound = (search->Search = FindFirstVolumeW(search->Name, 64)) != INVALID_HANDLE_VALUE_;
        else isFound = FindNextVolumeW(search->Search, search->Name, 64);
        if (!isFound) break;
        search->HasFileSystem = GetVolumeInformationW(search->Name, NULL, 0, NULL, NULL, NULL, NULL, 0) ||
                                GetLastError() != ERROR_UNRECOGNIZED_VOLUME_;
        search->Name[Length(search->Name) - 1] = 0;                 /* without the last backslash */
        if (!IsDynamicVolume(search->Name + 4, search->Device, 300)) continue;
        volume = CreateFileW(search->Name, GENERIC_READ_ | GENERIC_WRITE_, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
        if (volume != INVALID_HANDLE_VALUE_) return volume;
        Info("dynamic-volume-not-opened", GetLastError());
    }
    if (search->Search != INVALID_HANDLE_VALUE_) FindVolumeClose(search->Search);
    return INVALID_HANDLE_VALUE_;
}

/* The volume with this number among them, for /stress. */
HANDLE OpenDynamicVolume(DWORD number)
{
    VOLUME_SEARCH search;
    HANDLE volume;
    memset(&search, 0, sizeof(search));
    while ((volume = NextDynamicVolume(&search)) != INVALID_HANDLE_VALUE_ && number-- != 0) CloseHandle(volume);
    if (volume != INVALID_HANDLE_VALUE_) FindVolumeClose(search.Search);
    return volume;
}

static void TestVolume(HANDLE volume, BOOL mayFill)
{
    LONGLONG length = 0;
    PARTITION partition;
    DWORD returned = 0, index;
    BYTE performance[0x58];
    memset(&g_extents, 0, sizeof(g_extents));
    if (!Same("disk-extents", Ask(volume, VOLUME_GET_DISK_EXTENTS, NULL, 0, &g_extents, sizeof(g_extents), NULL), 0)) return;
    g_extents.Pad = 0;
    for (index = 0; index < g_extents.Count; index++) g_extents.Entry[index].Pad = 0;
    Data("disk-extents", &g_extents, 8 + (g_extents.Count < 4 ? g_extents.Count : 4) * sizeof(EXTENT));
    Same("length-info", Ask(volume, DISK_GET_LENGTH_INFO, NULL, 0, &length, sizeof(length), &returned), 0);
    Same("length-info-bytes", returned, sizeof(length));
    Same("length-info-too-small", Ask(volume, DISK_GET_LENGTH_INFO, NULL, 0, &length, 7, NULL), ERROR_INVALID_PARAMETER_);
    Same("partition-info", Ask(volume, DISK_GET_PARTITION_INFO, NULL, 0, &partition, sizeof(partition), NULL), 0);
    Check(partition.Length == length, "length-is-the-older-code's", (DWORD)(length >> 20));
    if (length == 0) return;
    if (mayFill) Fill(volume, length, g_extents.Entry[0].Disk + (DWORD)(g_extents.Entry[0].Start >> 20));
    TestIdentity(volume);
    TestPlaces(volume, length);
    TestEntry(volume, length);
    TestType(volume);
    TestPlexes(volume);
    Info("performance", Ask(volume, DISK_PERFORMANCE, NULL, 0, performance, sizeof(performance), &returned));
    Same("performance-too-small", Ask(volume, DISK_PERFORMANCE, NULL, 0, performance, sizeof(performance) - 1, NULL), ERROR_INSUFFICIENT_BUFFER_);
    Same("performance-off", Ask(volume, DISK_PERFORMANCE_OFF, NULL, 0, NULL, 0, NULL), 0);
}

void TestDynamicVolumes(BOOL mayFill)
{
    static VOLUME_SEARCH search;
    static char prefix[] = "dynamic-0-";
    HANDLE volume;
    DWORD found = 0;
    while ((volume = NextDynamicVolume(&search)) != INVALID_HANDLE_VALUE_) {
        prefix[8] = (char)('0' + found++ % 10);
        g_prefix = prefix;
        ShowText("device", search.Device, Length(search.Device));
        TestVolume(volume, mayFill && !search.HasFileSystem);
        CloseHandle(volume);
        g_prefix = "";
    }
    Info("dynamic-volumes", found);
}
