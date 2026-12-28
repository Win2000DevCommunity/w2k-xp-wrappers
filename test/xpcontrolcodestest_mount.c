/*===========================================================================
  xpcontrolcodestest_mount.c -- /mount DISK of XPCODES.EXE: where the mount
                                manager says a volume is reached (IOCTL_-
                                MOUNTMGR_QUERY_DOS_VOLUME_PATH and _PATHS),
                                and GetVolumePathNamesForVolumeName; and
                                /appear DISK: volumes that come and go.

  Two partitions are made on a disk nobody needs and formatted with NTFS, the
  volumes are mounted on folders of each other and of the system volume in
  every way that makes a difference, and after each step the answers are
  compared with those Windows XP gives. At the end the folders and partitions
  are gone again.

  /appear partitions the same disk and empties it again, many times over, with
  the codes that set a layout: each time both volumes have to appear.
===========================================================================*/
#include "xpcontrolcodestest.h"

__declspec(dllimport) UINT    WINAPI GetWindowsDirectoryW(LPWSTR, UINT);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) PVOID   WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI FindFirstVolumeW(LPWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI FindNextVolumeW(HANDLE, LPWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI FindVolumeClose(HANDLE);
__declspec(dllimport) BOOL    WINAPI GetVolumeNameForVolumeMountPointW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI SetVolumeMountPointW(LPCWSTR, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI DeleteVolumeMountPointW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI CreateDirectoryW(LPCWSTR, PVOID);
__declspec(dllimport) BOOL    WINAPI RemoveDirectoryW(LPCWSTR);

#define MOUNTMGR_QUERY_DOS_VOLUME_PATH  0x006D0030UL
#define MOUNTMGR_QUERY_DOS_VOLUME_PATHS 0x006D0034UL
#define FSCTL_LOCK_VOLUME_              0x00090018UL
#define FSCTL_DISMOUNT_VOLUME_          0x00090020UL

#define VOLUME_NAME_CAPACITY            52      /* "\\?\Volume{...}\" and a NUL: 50 */
#define PATH_CAPACITY                   120
#define ANSWER_CHARACTERS               2000

typedef struct { USHORT Length; WCHAR Name[200]; } TARGET;              /* MOUNTMGR_TARGET_NAME  */
typedef struct { DWORD MultiSzLength; WCHAR Text[ANSWER_CHARACTERS]; } PATHS;   /* MOUNTMGR_VOLUME_PATHS */
typedef BOOL (WINAPI *GET_VOLUME_PATH_NAMES)(LPCWSTR, LPWSTR, DWORD, PDWORD);

static HANDLE g_mountManager;
static PATHS  g_paths;
static WCHAR  g_expected[ANSWER_CHARACTERS];    /* a multi-string, built with Expect */
static DWORD  g_expectedCharacters;

/* A volume of the test: "\\?\Volume{...}\" and the letter it is formatted under. */
typedef struct { WCHAR Name[VOLUME_NAME_CAPACITY]; WCHAR Letter; } TEST_VOLUME;
static TEST_VOLUME g_system, g_first, g_second;

/*---------------------------------------------------------------------------
  Asking.
---------------------------------------------------------------------------*/
static DWORD AskForPaths(DWORD code, const WCHAR *name, DWORD characters, DWORD outputLength, DWORD *returned)
{
    static TARGET target;
    DWORD index;
    target.Length = (USHORT)(characters * sizeof(WCHAR));
    for (index = 0; index < characters; index++) target.Name[index] = name[index];
    memset(&g_paths, 0xCC, sizeof(g_paths));
    return Ask(g_mountManager, code, &target, sizeof(USHORT) + target.Length, &g_paths, outputLength, returned);
}

/* A volume's name as the mount manager takes it: "\??\Volume{...}". */
static DWORD AskForVolume(DWORD code, const TEST_VOLUME *volume, DWORD outputLength, DWORD *returned)
{
    WCHAR name[VOLUME_NAME_CAPACITY];
    memcpy(name, volume->Name, sizeof(name));
    name[1] = '?';
    return AskForPaths(code, name, 48, outputLength, returned);
}

static void Expect(const WCHAR *path)
{
    while (*path != 0) g_expected[g_expectedCharacters++] = *path++;
    g_expected[g_expectedCharacters++] = 0;
}

static void CheckAnswer(const char *check, DWORD error, DWORD returned)
{
    /* the list's own NUL */
    g_expected[g_expectedCharacters++] = 0;
    if (!Check(error == 0 && g_paths.MultiSzLength == g_expectedCharacters * sizeof(WCHAR) && returned == g_paths.MultiSzLength + 4 &&
               SameBytes(g_paths.Text, g_expected, g_paths.MultiSzLength), check, error))
        ShowText("expected", g_expected, g_expectedCharacters);
    if (error == 0) ShowText(check, g_paths.Text, g_paths.MultiSzLength / sizeof(WCHAR));
}

/* The one path of a volume. */
static void PathIs(const char *check, const TEST_VOLUME *volume, const WCHAR *expected)
{
    DWORD returned, error = AskForVolume(MOUNTMGR_QUERY_DOS_VOLUME_PATH, volume, sizeof(g_paths), &returned);
    g_expectedCharacters = 0;
    Expect(expected);
    CheckAnswer(check, error, returned);
}

/* All of them: up to three, NULL ends the list; and what kernel32 makes of
   them, with a backslash at the end of each. */
static void PathsAre(const char *check, const TEST_VOLUME *volume, const WCHAR *first, const WCHAR *second, const WCHAR *third)
{
    static WCHAR fromKernel32[ANSWER_CHARACTERS];
    static GET_VOLUME_PATH_NAMES getVolumePathNames;
    const WCHAR *paths[3];
    DWORD returned, error, index, count = 0;
    BOOL worked;

    paths[0] = first; paths[1] = second; paths[2] = third;
    error = AskForVolume(MOUNTMGR_QUERY_DOS_VOLUME_PATHS, volume, sizeof(g_paths), &returned);
    g_expectedCharacters = 0;
    for (index = 0; index < 3 && paths[index] != NULL; index++) Expect(paths[index]);
    CheckAnswer(check, error, returned);

    if (getVolumePathNames == NULL)
        getVolumePathNames = (GET_VOLUME_PATH_NAMES)GetProcAddress(GetModuleHandleW(L"KERNEL32.DLL"), "GetVolumePathNamesForVolumeNameW");
    if (getVolumePathNames == NULL) { Check(FALSE, "GetVolumePathNamesForVolumeNameW", GetLastError()); return; }
    g_expectedCharacters = 0;
    for (index = 0; index < 3 && paths[index] != NULL; index++) {
        Expect(paths[index]);
        g_expected[g_expectedCharacters - 1] = '\\';
        g_expected[g_expectedCharacters++] = 0;
    }
    g_expected[g_expectedCharacters++] = 0;
    worked = getVolumePathNames(volume->Name, fromKernel32, ANSWER_CHARACTERS, &count);
    if (!Check(worked && count == g_expectedCharacters && SameBytes(fromKernel32, g_expected, count * sizeof(WCHAR)), "  kernel32", count)) {
        ShowText("expected", g_expected, g_expectedCharacters);
        ShowText("kernel32", fromKernel32, count < ANSWER_CHARACTERS ? count : ANSWER_CHARACTERS);
    }
}

/*---------------------------------------------------------------------------
  The volumes.
---------------------------------------------------------------------------*/
/* Looks once through all volumes for the one that starts at `offset` on the
   scratch disk. */
static BOOL LookForVolumeAt(LONGLONG offset, TEST_VOLUME *volume)
{
    DWORD extents[8];
    HANDLE find = FindFirstVolumeW(volume->Name, VOLUME_NAME_CAPACITY);
    BOOL found = FALSE, more = find != INVALID_HANDLE_VALUE_;
    while (more && !found) {
        HANDLE device;
        WCHAR name[VOLUME_NAME_CAPACITY];
        memcpy(name, volume->Name, sizeof(name));
        name[48] = 0;                                   /* the volume, not its root folder */
        device = CreateFileW(name, 0, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
        found = device != INVALID_HANDLE_VALUE_ &&
                Ask(device, VOLUME_GET_DISK_EXTENTS, NULL, 0, extents, sizeof(extents), NULL) == 0 && extents[0] == 1 &&
                extents[2] == g_disk && *(LONGLONG *)&extents[4] == offset;
        if (device != INVALID_HANDLE_VALUE_) CloseHandle(device);
        if (!found) more = FindNextVolumeW(find, volume->Name, VOLUME_NAME_CAPACITY);
    }
    if (find != INVALID_HANDLE_VALUE_) FindVolumeClose(find);
    return found;
}

/* A volume appears some time after its partition: half a minute is far more
   than it takes. (On Windows 2000 a "Found New Hardware" wizard that waits for
   the user holds every other new device back, volumes too: finish it first.) */
#define APPEARANCE_PATIENCE_MS          30000u
static BOOL FindVolumeAt(LONGLONG offset, TEST_VOLUME *volume)
{
    DWORD start = GetTickCount();
    while (!LookForVolumeAt(offset, volume)) {
        if (GetTickCount() - start > APPEARANCE_PATIENCE_MS) return FALSE;
        Sleep(100);
    }
    return TRUE;
}

/* A letter Windows has given a volume by itself would be in the way. */
static void TakeLettersAway(const TEST_VOLUME *volume)
{
    WCHAR root[] = L"X:\\", name[VOLUME_NAME_CAPACITY];
    DWORD letter;
    for (letter = 2; letter < 26; letter++) {
        root[0] = (WCHAR)('A' + letter);
        if (GetVolumeNameForVolumeMountPointW(root, name, VOLUME_NAME_CAPACITY) && SameBytes(name, volume->Name, 49 * sizeof(WCHAR)))
            DeleteVolumeMountPointW(root);
    }
}

/* fmifs.dll, what FORMAT.COM and the Explorer format with. */
typedef BYTE (WINAPI *FORMAT_CALLBACK)(DWORD command, DWORD subAction, PVOID information);
typedef VOID (WINAPI *FORMAT_EX)(LPCWSTR root, DWORD mediaType, LPCWSTR fileSystem, LPCWSTR label, BOOL quick, DWORD clusterSize, FORMAT_CALLBACK);
#define FORMAT_DONE                     0x0Bu
#define FORMAT_FIXED_MEDIA              0x0Cu
static volatile BOOL g_formatted;
static BYTE WINAPI HearFormat(DWORD command, DWORD subAction, PVOID information)
{
    (void)subAction;
    if (command == FORMAT_DONE) g_formatted = *(BYTE *)information != 0;
    return TRUE;
}

static BOOL FormatWithNtfs(const TEST_VOLUME *volume)
{
    FORMAT_EX formatEx = (FORMAT_EX)GetProcAddress(LoadLibraryW(L"fmifs.dll"), "FormatEx");
    WCHAR root[] = L"X:\\";
    if (formatEx == NULL) return FALSE;
    root[0] = volume->Letter;
    g_formatted = FALSE;
    formatEx(root, FORMAT_FIXED_MEDIA, L"NTFS", L"XPCODES", TRUE, 0, HearFormat);
    return g_formatted;
}

/* The volume's file system writes what it still holds and leaves the volume, so
   that nothing is lost when its partition goes: a volume that goes while NTFS
   has it mounted makes Windows tell the user "Delayed Write Failed". The volume
   stays closed to everybody until the handle is closed. */
static HANDLE LeaveVolume(const TEST_VOLUME *volume, BOOL isReported)
{
    WCHAR name[VOLUME_NAME_CAPACITY];
    HANDLE device;
    DWORD error;
    memcpy(name, volume->Name, sizeof(name));
    name[48] = 0;                                       /* the volume, not its root folder */
    device = CreateFileW(name, GENERIC_READ_ | GENERIC_WRITE_, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
    if (device == INVALID_HANDLE_VALUE_) return device;
    Ask(device, FSCTL_LOCK_VOLUME_, NULL, 0, NULL, 0, NULL);            /* fails while another program has a file open */
    error = Ask(device, FSCTL_DISMOUNT_VOLUME_, NULL, 0, NULL, 0, NULL);
    if (isReported) Same("volume-left", error, 0);
    return device;
}

static WCHAR FreeLetter(WCHAR from)
{
    WCHAR letter;
    for (letter = from; letter < 'Z' && (GetLogicalDrives() & (1u << (letter - 'A'))) != 0; letter++) ;
    return letter;
}

/* The whole of it: partition, volume, letter, file system. */
static BOOL MakeVolume(LONGLONG offset, TEST_VOLUME *volume, WCHAR letter)
{
    WCHAR root[] = L"X:\\";
    if (!Check(FindVolumeAt(offset, volume), "volume-appeared", GetLastError())) return FALSE;
    TakeLettersAway(volume);
    root[0] = volume->Letter = FreeLetter(letter);
    return Check(SetVolumeMountPointW(root, volume->Name), "volume-letter", GetLastError()) &&
           Check(FormatWithNtfs(volume), "volume-formatted", GetLastError());
}

static void Letter(const TEST_VOLUME *volume, BOOL isGiven)
{
    WCHAR root[] = L"X:\\";
    root[0] = volume->Letter;
    if (isGiven) Check(SetVolumeMountPointW(root, volume->Name), "letter-given", GetLastError());
    else Check(DeleteVolumeMountPointW(root), "letter-taken", GetLastError());
}

/* `folder` ends with a backslash. */
static void Mount(const WCHAR *folder, const TEST_VOLUME *volume)
{
    CreateDirectoryW(folder, NULL);
    Check(SetVolumeMountPointW(folder, volume->Name), "mounted", GetLastError());
}
static void Unmount(const WCHAR *folder)
{
    Check(DeleteVolumeMountPointW(folder), "unmounted", GetLastError());
    RemoveDirectoryW(folder);
}

static WCHAR *Joined(WCHAR *path, const WCHAR *first, const WCHAR *second)
{
    path[0] = 0;
    Append(path, first);
    Append(path, second);
    return path;
}

/*---------------------------------------------------------------------------
  The rules of the requests, on the system volume.
---------------------------------------------------------------------------*/
static void TestRequests(void)
{
    WCHAR drive[] = L"X:", link[] = L"\\??\\X:", folder[] = L"\\??\\X:\\";
    DWORD returned;
    BYTE odd[8] = { 3, 0, '\\', 0, '?', 0, 0, 0 };

    drive[0] = link[4] = folder[4] = g_system.Letter;
    PathIs("system-path", &g_system, drive);
    PathsAre("system-paths", &g_system, drive, NULL, NULL);
    Same("path-by-letter", AskForPaths(MOUNTMGR_QUERY_DOS_VOLUME_PATH, link, 6, sizeof(g_paths), &returned), 0);
    Same("path-by-letter-bytes", returned, 12);
    Same("path-of-a-folder", AskForPaths(MOUNTMGR_QUERY_DOS_VOLUME_PATH, folder, 7, sizeof(g_paths), &returned), ERROR_ACCESS_DENIED_);
    Same("paths-of-nothing", AskForPaths(MOUNTMGR_QUERY_DOS_VOLUME_PATHS, L"\\??\\NoSuchVolume", 16, sizeof(g_paths), &returned),
         ERROR_FILE_NOT_FOUND_);
    Same("path-short-input", Ask(g_mountManager, MOUNTMGR_QUERY_DOS_VOLUME_PATH, odd, 3, &g_paths, sizeof(g_paths), NULL), ERROR_INVALID_PARAMETER_);
    Same("path-odd-length", Ask(g_mountManager, MOUNTMGR_QUERY_DOS_VOLUME_PATH, odd, sizeof(odd), &g_paths, sizeof(g_paths), NULL),
         ERROR_INVALID_PARAMETER_);
    odd[0] = 8;
    Same("paths-long-name", Ask(g_mountManager, MOUNTMGR_QUERY_DOS_VOLUME_PATHS, odd, sizeof(odd), &g_paths, sizeof(g_paths), NULL),
         ERROR_INVALID_PARAMETER_);
    Same("path-no-room", AskForVolume(MOUNTMGR_QUERY_DOS_VOLUME_PATH, &g_system, 3, &returned), ERROR_INVALID_PARAMETER_);
    Same("path-room-for-the-length", AskForVolume(MOUNTMGR_QUERY_DOS_VOLUME_PATH, &g_system, 4, &returned), ERROR_MORE_DATA_);
    Same("path-room-for-the-length-bytes", returned, 4);
    Same("path-length", g_paths.MultiSzLength, 8);
    Same("path-room-but-one", AskForVolume(MOUNTMGR_QUERY_DOS_VOLUME_PATH, &g_system, 11, &returned), ERROR_MORE_DATA_);
    Same("paths-room-for-the-length", AskForVolume(MOUNTMGR_QUERY_DOS_VOLUME_PATHS, &g_system, 4, &returned), ERROR_MORE_DATA_);
    Same("paths-length", g_paths.MultiSzLength, 8);
    Same("paths-room-but-one", AskForVolume(MOUNTMGR_QUERY_DOS_VOLUME_PATHS, &g_system, 11, &returned), ERROR_MORE_DATA_);
}

/*---------------------------------------------------------------------------
  The volumes mounted on each other. S is the system volume, A and B the two of
  the scratch disk.
---------------------------------------------------------------------------*/
static void TestFolders(void)
{
    WCHAR drive[] = L"X:", firstDrive[] = L"X:", volumeName[VOLUME_NAME_CAPACITY];
    static WCHAR base[PATH_CAPACITY], aOnS[PATH_CAPACITY], aOnSFolder[PATH_CAPACITY], bOnA[PATH_CAPACITY], bByLetter[PATH_CAPACITY],
        byS[PATH_CAPACITY], sByLetter[PATH_CAPACITY], sByS[PATH_CAPACITY], aRound[PATH_CAPACITY], folder[PATH_CAPACITY];

    drive[0] = g_system.Letter;
    firstDrive[0] = g_first.Letter;
    Joined(base, drive, L"\\XPCODES");
    CreateDirectoryW(base, NULL);
    Joined(aOnS, base, L"\\A");
    Joined(aOnSFolder, aOnS, L"\\");
    memcpy(volumeName, g_first.Name, sizeof(volumeName));
    volumeName[48] = 0;

    /* no letter, no folder */
    Letter(&g_first, FALSE);
    Letter(&g_second, FALSE);
    PathIs("nowhere-path", &g_first, volumeName);
    PathsAre("nowhere-paths", &g_first, NULL, NULL, NULL);

    /* A on a folder of S, B on a folder of A */
    Mount(aOnSFolder, &g_first);
    Mount(Joined(folder, aOnSFolder, L"B\\"), &g_second);
    Joined(bOnA, aOnS, L"\\B");
    PathIs("folder-path", &g_first, aOnS);
    PathsAre("folder-paths", &g_first, aOnS, NULL, NULL);
    PathIs("folder-in-folder-path", &g_second, bOnA);
    PathsAre("folder-in-folder-paths", &g_second, bOnA, NULL, NULL);

    /* A has a letter as well */
    Letter(&g_first, TRUE);
    Joined(bByLetter, firstDrive, L"\\B");
    PathIs("letter-and-folder-path", &g_first, firstDrive);
    PathsAre("letter-and-folder-paths", &g_first, firstDrive, aOnS, NULL);
    PathIs("folder-on-a-letter-path", &g_second, bByLetter);
    PathsAre("folder-on-a-letter-paths", &g_second, bByLetter, bOnA, NULL);

    /* S on a folder of B: every volume leads to every other */
    Mount(Joined(folder, Joined(byS, bByLetter, L"\\"), L"S\\"), &g_system);
    Joined(sByLetter, bByLetter, L"\\S");
    Joined(sByS, bOnA, L"\\S");
    Joined(aRound, sByLetter, L"\\XPCODES\\A");
    PathIs("round-system-path", &g_system, drive);
    PathsAre("round-system-paths", &g_system, drive, sByLetter, sByS);
    PathsAre("round-first-paths", &g_first, firstDrive, aOnS, aRound);
    PathsAre("round-second-paths", &g_second, bByLetter, bOnA, NULL);
    Unmount(folder);

    /* A and B on each other and nowhere else */
    Unmount(aOnSFolder);
    Joined(folder, g_second.Name, L"A\\");
    Mount(folder, &g_first);
    Letter(&g_first, FALSE);
    PathIs("each-other-path", &g_first, volumeName);
    PathsAre("each-other-paths", &g_first, NULL, NULL, NULL);
    PathsAre("each-other-paths-second", &g_second, NULL, NULL, NULL);

    /* a letter again: both are reached */
    Letter(&g_first, TRUE);
    PathIs("each-other-letter-path", &g_first, firstDrive);
    PathsAre("each-other-letter-paths", &g_first, firstDrive, Joined(aRound, bByLetter, L"\\A"), NULL);
    PathsAre("each-other-letter-paths-second", &g_second, bByLetter, NULL, NULL);

    Unmount(folder);
    Unmount(Joined(folder, Joined(byS, bByLetter, L"\\"), L""));
    PathsAre("alone-paths", &g_second, NULL, NULL, NULL);
    RemoveDirectoryW(base);
}

/* How often the answer changes hands without a mistake: other threads would
   not find anything a single one does not, so it is asked many times over. */
static void TestManyTimes(void)
{
    DWORD round, wrong = 0, returned;
    for (round = 0; round < 500; round++) {
        if (AskForVolume(MOUNTMGR_QUERY_DOS_VOLUME_PATHS, &g_system, sizeof(g_paths), &returned) != 0 || g_paths.MultiSzLength != 8) wrong++;
        if (AskForVolume(MOUNTMGR_QUERY_DOS_VOLUME_PATH, &g_system, sizeof(g_paths), &returned) != 0 || g_paths.MultiSzLength != 8) wrong++;
    }
    Same("many-times", wrong, 0);
}

/* Two partitions of 50 cylinders for the disk with the geometry in g_geometry. */
static void DescribeTwoPartitions(LONGLONG offsets[2])
{
    LONGLONG track = g_geometry.Geometry.SectorsPerTrack * 512ll, cylinder = track * g_geometry.Geometry.TracksPerCylinder;
    offsets[0] = track;
    offsets[1] = 50 * cylinder;
    memset(&g_layoutEx, 0, sizeof(g_layoutEx));
    g_layoutEx.Count = 4;
    g_layoutEx.Signature = 0x5A17C0DE;
    SetEntry(&g_layoutEx.Entry[0], offsets[0], 50 * cylinder - track, 7, g_geometry.Geometry.SectorsPerTrack);
    SetEntry(&g_layoutEx.Entry[1], offsets[1], 50 * cylinder, 7, (DWORD)(50 * cylinder / 512));
    SetEntry(&g_layoutEx.Entry[2], 0, 0, 0, 0);
    SetEntry(&g_layoutEx.Entry[3], 0, 0, 0, 0);
}

/* The disk nobody needs, opened and its geometry read; INVALID_HANDLE_VALUE_
   when it is not one. */
static HANDLE OpenScratchDisk(DWORD number)
{
    HANDLE disk;
    g_disk = number;
    disk = OpenDisk(number, GENERIC_READ_ | GENERIC_WRITE_);
    if (!Check(disk != INVALID_HANDLE_VALUE_, "scratch-disk", GetLastError())) return disk;
    if (Check(IsScratchDisk(disk), "scratch-disk-is-one", number) &&
        Same("geometry", Ask(disk, DISK_GET_DRIVE_GEOMETRY, NULL, 0, &g_geometry.Geometry, sizeof(g_geometry.Geometry), NULL), 0))
        return disk;
    CloseHandle(disk);
    return INVALID_HANDLE_VALUE_;
}

/* What there is instead of a volume that has not appeared. */
static void ExplainMissingVolume(HANDLE disk)
{
    WCHAR partition[] = L"\\\\.\\Harddisk?Partition?";
    DWORD index, returned = 0, volumes = 0;
    WCHAR name[VOLUME_NAME_CAPACITY];
    HANDLE find, device;
    partition[12] = (WCHAR)('0' + g_disk);
    for (index = 1; index <= 2; index++) {
        partition[22] = (WCHAR)('0' + index);
        device = CreateFileW(partition, 0, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
        Info("  its-partition", device != INVALID_HANDLE_VALUE_ ? 0 : GetLastError());
        if (device != INVALID_HANDLE_VALUE_) CloseHandle(device);
    }
    Info("  its-layout", Ask(disk, DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, &g_layoutEx, sizeof(g_layoutEx), &returned));
    Info("  its-layout-partition-number", g_layoutEx.Entry[0].Number);
    Info("  its-layout-partition-number", g_layoutEx.Entry[1].Number);
    for (find = FindFirstVolumeW(name, VOLUME_NAME_CAPACITY); find != INVALID_HANDLE_VALUE_; ) {
        volumes++;
        if (!FindNextVolumeW(find, name, VOLUME_NAME_CAPACITY)) break;
    }
    if (find != INVALID_HANDLE_VALUE_) FindVolumeClose(find);
    Info("  volumes-there-are", volumes);
}

#define APPEARANCE_ROUNDS               40u
void TestAppearing(DWORD number)
{
    HANDLE disk = OpenScratchDisk(number);
    LONGLONG offsets[2];
    DWORD round, index, returned, missing = 0, longest = 0, notSet = 0, notEmptied = 0;
    if (disk == INVALID_HANDLE_VALUE_) return;
    for (round = 0; round < APPEARANCE_ROUNDS && missing == 0; round++) {
        HANDLE left[2] = { INVALID_HANDLE_VALUE_, INVALID_HANDLE_VALUE_ };
        TEST_VOLUME volume;
        DWORD start = GetTickCount();
        DescribeTwoPartitions(offsets);
        if (Ask(disk, DISK_SET_DRIVE_LAYOUT_EX, &g_layoutEx, LAYOUT_EX_BYTES(4), &g_layoutEx, LAYOUT_EX_BYTES(4), &returned) != 0) notSet++;
        for (index = 0; index < 2; index++) {
            if (FindVolumeAt(offsets[index], &volume)) { left[index] = LeaveVolume(&volume, FALSE); continue; }
            missing++;
            Info("round", round);
            ExplainMissingVolume(disk);
        }
        if (GetTickCount() - start > longest) longest = GetTickCount() - start;
        if (Ask(disk, DISK_DELETE_DRIVE_LAYOUT, NULL, 0, NULL, 0, NULL) != 0) notEmptied++;
        for (index = 0; index < 2; index++) if (left[index] != INVALID_HANDLE_VALUE_) CloseHandle(left[index]);
    }
    Same("layouts-not-set", notSet, 0);
    Same("layouts-not-emptied", notEmptied, 0);
    Same("volumes-missing", missing, 0);
    Info("longest-wait-ms", longest);
    CloseHandle(disk);
}

void TestMounting(DWORD number)
{
    HANDLE disk, first = INVALID_HANDLE_VALUE_, second = INVALID_HANDLE_VALUE_;
    WCHAR windows[260], root[] = L"X:\\";
    LONGLONG offsets[2];
    DWORD returned;

    g_mountManager = CreateFileW(L"\\\\.\\MountPointManager", 0, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
    if (!Check(g_mountManager != INVALID_HANDLE_VALUE_, "mount-manager", GetLastError())) return;
    GetWindowsDirectoryW(windows, 260);
    g_system.Letter = root[0] = windows[0];
    Check(GetVolumeNameForVolumeMountPointW(root, g_system.Name, VOLUME_NAME_CAPACITY), "system-volume", GetLastError());
    TestRequests();
    TestManyTimes();
    if (number == 0) return;                            /* no scratch disk */

    disk = OpenScratchDisk(number);
    if (disk == INVALID_HANDLE_VALUE_) return;
    DescribeTwoPartitions(offsets);
    Same("two-partitions", Ask(disk, DISK_SET_DRIVE_LAYOUT_EX, &g_layoutEx, LAYOUT_EX_BYTES(4), &g_layoutEx, LAYOUT_EX_BYTES(4), &returned), 0);
    if (MakeVolume(offsets[0], &g_first, 'R') && MakeVolume(offsets[1], &g_second, 'S')) {
        TestFolders();
        second = LeaveVolume(&g_second, TRUE);
        first = LeaveVolume(&g_first, TRUE);
    } else {
        ExplainMissingVolume(disk);
    }
    Same("no-partition", Ask(disk, DISK_DELETE_DRIVE_LAYOUT, NULL, 0, NULL, 0, NULL), 0);
    if (first != INVALID_HANDLE_VALUE_) CloseHandle(first);
    if (second != INVALID_HANDLE_VALUE_) CloseHandle(second);
    CloseHandle(disk);
    CloseHandle(g_mountManager);
}
