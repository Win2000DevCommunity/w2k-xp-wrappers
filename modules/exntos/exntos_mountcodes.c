/*============================================================================
 * exntos_mountcodes.c -- the two control codes with which Windows XP's mount
 *                        manager tells where a volume is reached, and which
 *                        Windows 2000's does not know:
 *                          IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH    one place
 *                          IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATHS   all of them
 *
 * WHAT WINDOWS XP DOES (mountmgr.sys 5.1.2600.5512, read with its public
 * symbols)
 * ------------------------------------------------------------------------
 * Both take a volume's name (MOUNTMGR_TARGET_NAME: "\??\Volume{...}",
 * "\??\D:", "\Device\HarddiskVolume2") and answer with a multi-string
 * (MOUNTMGR_VOLUME_PATHS). A volume is reached under its drive letter and in
 * every folder it is mounted on, and such a folder is itself reached under
 * every path of the volume that holds it.
 *   - The first code gives one of the paths: the drive letter if there is one,
 *     otherwise the first folder's, and in front of it what leads to that
 *     folder's volume, up to a drive letter. A volume no letter leads to has
 *     its own name, in the form a program can open ("\\?\Volume{...}").
 *   - The second gives them all: the letter, then every folder under every path
 *     of its volume. Two volumes can be mounted on each other; a volume that is
 *     met again on the way counts with its drive letter alone.
 * GetVolumePathNamesForVolumeName is the second code; drivers use the first to
 * show a file's path the way the user knows it.
 *
 * ON WINDOWS 2000
 * ---------------
 * Windows 2000's mount manager knows the volumes, their letters and their names
 * (IOCTL_MOUNTMGR_QUERY_POINTS), but not the folders. Those are read where
 * Windows XP's mount manager and Windows 2000's own functions (FindFirstVolume-
 * MountPoint) read them: every NTFS volume keeps an index of the files that
 * carry a reparse point, and the reparse point of a mounted folder names the
 * volume that is mounted there. Windows XP keeps the list and brings it up to
 * date with every change; here it is read for each request, so it needs no
 * upkeep and is never out of date.
 *
 * PASSIVE_LEVEL, in the caller's thread; no lock of the mount manager is held.
 *============================================================================*/
#include "exntos.h"
#include "exntos_ctlcodes.h"
#include "exntos_class.h"

__declspec(dllimport) NTSTATUS __stdcall IoGetDeviceObjectPointer(UNICODE_STRING *objectName, ULONG desiredAccess,
                                                                  PVOID *fileObject, PVOID *deviceObject);
__declspec(dllimport) BOOLEAN  __stdcall IoSetThreadHardErrorMode(BOOLEAN enableHardErrors);
__declspec(dllimport) NTSTATUS __stdcall ZwOpenFile(HANDLE *fileHandle, ULONG desiredAccess, OBJECT_ATTRIBUTES *objectAttributes,
                                                    IO_STATUS_BLOCK *ioStatus, ULONG shareAccess, ULONG openOptions);
__declspec(dllimport) NTSTATUS __stdcall ZwQueryDirectoryFile(HANDLE fileHandle, HANDLE event, PVOID apcRoutine, PVOID apcContext,
                                                              IO_STATUS_BLOCK *ioStatus, PVOID fileInformation, ULONG length,
                                                              int fileInformationClass, BOOLEAN returnSingleEntry,
                                                              UNICODE_STRING *fileName, BOOLEAN restartScan);
__declspec(dllimport) NTSTATUS __stdcall ZwFsControlFile(HANDLE fileHandle, HANDLE event, PVOID apcRoutine, PVOID apcContext,
                                                         IO_STATUS_BLOCK *ioStatus, ULONG fsControlCode, PVOID inputBuffer,
                                                         ULONG inputLength, PVOID outputBuffer, ULONG outputLength);
__declspec(dllimport) NTSTATUS __stdcall ZwQueryInformationFile(HANDLE fileHandle, IO_STATUS_BLOCK *ioStatus, PVOID information,
                                                                ULONG length, int informationClass);

#define IOCTL_MOUNTMGR_QUERY_POINTS             0x006D0008UL    /* Windows 2000's own           */
#define IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH    0x006D0030UL
#define IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATHS   0x006D0034UL
#define IOCTL_MOUNTDEV_QUERY_DEVICE_NAME        0x004D0008UL    /* asked of a volume            */
#define FSCTL_GET_REPARSE_POINT                 0x000900A8UL


#define FILE_READ_ATTRIBUTES                    0x00000080UL
#define FILE_GENERIC_READ                       0x00120089UL
#define FILE_OPEN_BY_FILE_ID                    0x00002000UL
#define FILE_OPEN_REPARSE_POINT                 0x00200000UL
#define FILE_NAME_INFORMATION_CLASS             9
#define FILE_REPARSE_POINT_INFORMATION_CLASS    33
#define FILE_OBJECT_DEVICE_OBJECT               0x04
#define FILE_OBJECT_FILE_NAME                   0x30            /* UNICODE_STRING               */
#define POOL_TAG_MOUNT                          0x6D4E7845UL    /* "ExNm"                       */

/*----------------------------------------------------------------------------
 * The structures of the codes (mountmgr.h, ntifs.h).
 *--------------------------------------------------------------------------*/
typedef struct _TARGET_NAME {                           /* MOUNTMGR_TARGET_NAME, MOUNTDEV_NAME   */
    USHORT Length;                                      /* bytes                                 */
    WCHAR  Name[1];
} TARGET_NAME;
#define TARGET_NAME_HEADER_BYTES                2u

typedef struct _VOLUME_PATHS {                          /* MOUNTMGR_VOLUME_PATHS                 */
    ULONG MultiSzLength;                                /* bytes, with the NUL that ends it      */
    WCHAR MultiSz[1];
} VOLUME_PATHS;
#define VOLUME_PATHS_HEADER_BYTES               4u

typedef struct _MOUNT_POINT {                           /* MOUNTMGR_MOUNT_POINT: a link's name   */
    ULONG  LinkNameOffset;                              /* and where it leads, as offsets into   */
    USHORT LinkNameLength, Reserved1;                   /* the answer                            */
    ULONG  UniqueIdOffset;
    USHORT UniqueIdLength, Reserved2;                   /* 0: the link is not in use             */
    ULONG  DeviceNameOffset;
    USHORT DeviceNameLength, Reserved3;
} MOUNT_POINT;

typedef struct _MOUNT_POINTS {                          /* MOUNTMGR_MOUNT_POINTS                 */
    ULONG       Size;
    ULONG       Count;
    MOUNT_POINT Points[1];
} MOUNT_POINTS;
typedef char AssertMountPointsSize[sizeof(MOUNT_POINTS) == 0x20 ? 1 : -1];

typedef struct _REPARSE_POINT_ENTRY {                   /* FILE_REPARSE_POINT_INFORMATION        */
    LONGLONG FileReference;
    ULONG    Tag, Padding;
} REPARSE_POINT_ENTRY;
#define REPARSE_TAG_MOUNT_POINT                 0xA0000003UL

typedef struct _MOUNT_POINT_DATA {                      /* REPARSE_DATA_BUFFER of a mount point  */
    ULONG  Tag;
    USHORT DataLength, Reserved;
    USHORT SubstituteNameOffset, SubstituteNameLength, PrintNameOffset, PrintNameLength;
    WCHAR  Names[1];
} MOUNT_POINT_DATA;
#define MOUNT_POINT_NAMES_OFFSET                0x10u
#define REPARSE_DATA_BYTES_AT_MOST              0x4000u

typedef struct _FILE_NAME_INFORMATION {
    ULONG FileNameLength;                               /* bytes                                 */
    WCHAR FileName[1];
} FILE_NAME_INFORMATION;
#define FILE_NAME_HEADER_BYTES                  4u
#define PATH_BYTES_AT_MOST                      0xFFFEu         /* what a UNICODE_STRING holds   */

/*----------------------------------------------------------------------------
 * The volumes and the folders they are mounted on, as one request finds them.
 *--------------------------------------------------------------------------*/
typedef struct _VOLUME VOLUME;

typedef struct _MOUNTED_FOLDER {
    struct _MOUNTED_FOLDER *Next;                       /* the volume's next folder              */
    VOLUME *Host;                                       /* the volume the folder is on           */
    ULONG   Characters;                                 /* its path there: "\folder"             */
    WCHAR   Path[1];
} MOUNTED_FOLDER;

struct _VOLUME {
    UNICODE_STRING  DeviceName;                         /* "\Device\HarddiskVolume1"             */
    const WCHAR    *VolumeName;                         /* "\??\Volume{...}"; NULL without one   */
    WCHAR           DriveLetter;                        /* 0 without one                         */
    BOOLEAN         IsOnTheWay;                         /* its paths are being written           */
    MOUNTED_FOLDER *Folders, **LastFolderLink;          /* the folders it is mounted on, in the
                                                           order in which they were found        */
};

typedef struct _VOLUME_MAP {
    MOUNT_POINTS *Points;                               /* the names of the volumes stand here   */
    ULONG         VolumeCount;
    VOLUME        Volumes[1];
} VOLUME_MAP;

/* "\??\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" */
#define VOLUME_NAME_CHARACTERS                  48u
#define VOLUME_NAME_PREFIX                      L"\\??\\Volume{"
#define VOLUME_NAME_PREFIX_CHARACTERS           11u
#define VOLUME_NAME_FORM_CHARACTER              1u      /* '?' for the kernel, '\' for programs  */
/* "\DosDevices\X:" */
#define DRIVE_LINK_PREFIX                       L"\\DosDevices\\"
#define DRIVE_LINK_LETTER                       12u
#define DRIVE_LINK_CHARACTERS                   14u
#define DRIVE_PATH_CHARACTERS                   2u      /* "X:"                                  */

static BOOLEAN IsVolumeName(const WCHAR *name, ULONG characters)
{
    return characters == VOLUME_NAME_CHARACTERS &&
           ExnWideEqualCaseless(name, VOLUME_NAME_PREFIX_CHARACTERS, VOLUME_NAME_PREFIX, VOLUME_NAME_PREFIX_CHARACTERS) &&
           name[19] == '-' && name[24] == '-' && name[29] == '-' && name[34] == '-' && name[47] == '}';
}

static WCHAR DriveLetterOfLink(const WCHAR *name, ULONG characters)
{
    if (characters != DRIVE_LINK_CHARACTERS || name[DRIVE_LINK_LETTER + 1] != ':' || name[DRIVE_LINK_LETTER] < 'A' ||
        name[DRIVE_LINK_LETTER] > 'Z' ||
        !ExnWideEqualCaseless(name, DRIVE_LINK_LETTER, DRIVE_LINK_PREFIX, DRIVE_LINK_LETTER))
        return 0;
    return name[DRIVE_LINK_LETTER];
}

/* The mount manager's list of every link to every volume, in paged pool. */
static NTSTATUS TakeMountPoints(const EXN_CONTROL_REQUEST *request, MOUNT_POINTS **answer)
{
    static const MOUNT_POINT kAllOfThem;                /* no name: every link                   */
    ULONG bytes = sizeof(MOUNT_POINTS);
    for (;;) {
        MOUNT_POINTS *points = (MOUNT_POINTS *)ExAllocatePoolWithTag(PAGED_POOL, bytes, POOL_TAG_MOUNT);
        NTSTATUS status;
        if (points == NULL) return STATUS_INSUFFICIENT_RESOURCES;
        status = ExnAskDevice(request, IOCTL_MOUNTMGR_QUERY_POINTS, &kAllOfThem, sizeof(kAllOfThem), points, bytes, NULL);
        if (NT_SUCCESS(status)) {
            *answer = points;
            return status;
        }
        /* Too small: it says how much there is, and may be more the next time. */
        if (status == STATUS_BUFFER_OVERFLOW && points->Size > bytes) {
            bytes = points->Size;
            ExFreePool(points);
            continue;
        }
        ExFreePool(points);
        return status;
    }
}

static const WCHAR *NameInAnswer(const MOUNT_POINTS *points, ULONG offset)
{
    return (const WCHAR *)((const UCHAR *)points + offset);
}

/* The volumes, from that list: a volume's links stand one after the other and
   share the device's name. */
static NTSTATUS TakeVolumes(const EXN_CONTROL_REQUEST *request, VOLUME_MAP **answer)
{
    MOUNT_POINTS *points;
    VOLUME_MAP *map;
    VOLUME *volume = NULL;
    ULONG index;
    NTSTATUS status = TakeMountPoints(request, &points);

    if (!NT_SUCCESS(status)) return status;
    /* No more volumes than links. */
    map = (VOLUME_MAP *)ExAllocatePoolWithTag(PAGED_POOL, sizeof(*map) + points->Count * sizeof(VOLUME), POOL_TAG_MOUNT);
    if (map == NULL) {
        ExFreePool(points);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    map->Points = points;
    map->VolumeCount = 0;
    for (index = 0; index < points->Count; index++) {
        const MOUNT_POINT *point = &points->Points[index];
        const WCHAR *linkName = NameInAnswer(points, point->LinkNameOffset);
        ULONG linkCharacters = point->LinkNameLength / sizeof(WCHAR);
        if (index == 0 || point->DeviceNameOffset != points->Points[index - 1].DeviceNameOffset) {
            volume = &map->Volumes[map->VolumeCount++];
            memset(volume, 0, sizeof(*volume));
            volume->DeviceName.Buffer = (WCHAR *)NameInAnswer(points, point->DeviceNameOffset);
            volume->DeviceName.Length = volume->DeviceName.MaximumLength = point->DeviceNameLength;
            volume->LastFolderLink = &volume->Folders;
        }
        if (point->UniqueIdLength != 0 && volume->DriveLetter == 0)
            volume->DriveLetter = DriveLetterOfLink(linkName, linkCharacters);
        if (volume->VolumeName == NULL && IsVolumeName(linkName, linkCharacters)) volume->VolumeName = linkName;
    }
    *answer = map;
    return STATUS_SUCCESS;
}

static void ReleaseVolumes(VOLUME_MAP *map)
{
    ULONG index;
    for (index = 0; index < map->VolumeCount; index++) {
        MOUNTED_FOLDER *folder = map->Volumes[index].Folders;
        while (folder != NULL) {
            MOUNTED_FOLDER *next = folder->Next;
            ExFreePool(folder);
            folder = next;
        }
    }
    ExFreePool(map->Points);
    ExFreePool(map);
}

/* The volume with this link among its links. */
static VOLUME *VolumeOfLink(VOLUME_MAP *map, const WCHAR *linkName, ULONG characters)
{
    const MOUNT_POINTS *points = map->Points;
    VOLUME *volume = map->Volumes;
    ULONG index;
    for (index = 0; index < points->Count; index++) {
        const MOUNT_POINT *point = &points->Points[index];
        if (index != 0 && point->DeviceNameOffset != points->Points[index - 1].DeviceNameOffset) volume++;
        if (ExnWideEqualCaseless(NameInAnswer(points, point->LinkNameOffset), point->LinkNameLength / sizeof(WCHAR), linkName,
                                 characters))
            return volume;
    }
    return NULL;
}

/*----------------------------------------------------------------------------
 * The folders.
 *--------------------------------------------------------------------------*/
/* Whether the volume's medium can be taken out. Windows XP's mount manager
   leaves the folders of such volumes alone, so that nobody has to insert a
   disk for a question. */
static BOOLEAN IsRemovable(VOLUME *volume)
{
    PVOID fileObject, deviceObject;
    BOOLEAN isRemovable;
    if (!NT_SUCCESS(IoGetDeviceObjectPointer(&volume->DeviceName, FILE_READ_ATTRIBUTES, &fileObject, &deviceObject))) return TRUE;
    isRemovable = ExnHasRemovableMedia(*(PVOID *)((UCHAR *)fileObject + FILE_OBJECT_DEVICE_OBJECT));
    ObfDereferenceObject(fileObject);
    return isRemovable;
}

/* The index of the reparse points on an NTFS volume; any other volume has none
   and fails. */
static NTSTATUS OpenReparseIndex(const VOLUME *volume, HANDLE *index)
{
    static const WCHAR kIndexName[] = L"\\$Extend\\$Reparse:$R:$INDEX_ALLOCATION";
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK ioStatus;
    UNICODE_STRING name;
    NTSTATUS status;

    name.Length = (USHORT)(volume->DeviceName.Length + sizeof(kIndexName) - sizeof(WCHAR));
    name.MaximumLength = name.Length;
    name.Buffer = (WCHAR *)ExAllocatePoolWithTag(PAGED_POOL, name.Length, POOL_TAG_MOUNT);
    if (name.Buffer == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    memcpy(name.Buffer, volume->DeviceName.Buffer, volume->DeviceName.Length);
    memcpy((UCHAR *)name.Buffer + volume->DeviceName.Length, kIndexName, sizeof(kIndexName) - sizeof(WCHAR));
    ExnInitializeAttributes(&attributes, &name, NULL);
    status = ZwOpenFile(index, FILE_GENERIC_READ, &attributes, &ioStatus, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        FILE_SYNCHRONOUS_IO_NONALERT);
    ExFreePool(name.Buffer);
    return status;
}

/* One reparse point of the volume `host`: when it is a folder with a volume
   mounted on it, the folder joins that volume's list. `scratch` has room for a
   reparse point's data and for the longest path. */
static NTSTATUS NoteMountedFolder(VOLUME_MAP *map, VOLUME *host, HANDLE index, REPARSE_POINT_ENTRY *entry, UCHAR *scratch)
{
    const MOUNT_POINT_DATA *mountPoint = (const MOUNT_POINT_DATA *)scratch;
    const FILE_NAME_INFORMATION *path = (const FILE_NAME_INFORMATION *)scratch;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK ioStatus;
    UNICODE_STRING fileReference;
    MOUNTED_FOLDER *folder;
    VOLUME *mounted = NULL;
    const WCHAR *target;
    ULONG targetCharacters;
    HANDLE file;
    NTSTATUS status;

    fileReference.Buffer = (WCHAR *)&entry->FileReference;
    fileReference.Length = fileReference.MaximumLength = sizeof(entry->FileReference);
    ExnInitializeAttributes(&attributes, &fileReference, index);
    if (!NT_SUCCESS(ZwOpenFile(&file, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &attributes, &ioStatus,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               FILE_OPEN_BY_FILE_ID | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT)))
        return STATUS_SUCCESS;                          /* gone since                            */

    status = ZwFsControlFile(file, NULL, NULL, NULL, &ioStatus, FSCTL_GET_REPARSE_POINT, NULL, 0, scratch, REPARSE_DATA_BYTES_AT_MOST);
    if (NT_SUCCESS(status) && mountPoint->Tag == REPARSE_TAG_MOUNT_POINT &&
        MOUNT_POINT_NAMES_OFFSET + mountPoint->SubstituteNameOffset + mountPoint->SubstituteNameLength <= REPARSE_DATA_BYTES_AT_MOST) {
        target = (const WCHAR *)((const UCHAR *)mountPoint->Names + mountPoint->SubstituteNameOffset);
        targetCharacters = mountPoint->SubstituteNameLength / sizeof(WCHAR);
        /* "\??\Volume{...}\"; anything else is a folder joined to a folder. */
        if (targetCharacters == VOLUME_NAME_CHARACTERS + 1 && target[VOLUME_NAME_CHARACTERS] == '\\' &&
            IsVolumeName(target, VOLUME_NAME_CHARACTERS))
            mounted = VolumeOfLink(map, target, VOLUME_NAME_CHARACTERS);
    }
    if (mounted != NULL)
        status = ZwQueryInformationFile(file, &ioStatus, scratch, FILE_NAME_HEADER_BYTES + PATH_BYTES_AT_MOST,
                                        FILE_NAME_INFORMATION_CLASS);
    ZwClose(file);
    if (mounted == NULL || !NT_SUCCESS(status)) return STATUS_SUCCESS;

    folder = (MOUNTED_FOLDER *)ExAllocatePoolWithTag(PAGED_POOL, sizeof(*folder) + path->FileNameLength, POOL_TAG_MOUNT);
    if (folder == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    folder->Next = NULL;
    folder->Host = host;
    folder->Characters = path->FileNameLength / sizeof(WCHAR);
    memcpy(folder->Path, path->FileName, path->FileNameLength);
    *mounted->LastFolderLink = folder;
    mounted->LastFolderLink = &folder->Next;
    return STATUS_SUCCESS;
}

/* Every folder of the volume `host` that has a volume mounted on it. */
static NTSTATUS NoteFoldersOf(VOLUME_MAP *map, VOLUME *host, UCHAR *scratch)
{
    REPARSE_POINT_ENTRY entry, previous;
    IO_STATUS_BLOCK ioStatus;
    BOOLEAN isFirst = TRUE;
    HANDLE index;
    NTSTATUS status;

    if (IsRemovable(host)) return STATUS_SUCCESS;
    status = OpenReparseIndex(host, &index);
    if (!NT_SUCCESS(status)) return status == STATUS_INSUFFICIENT_RESOURCES ? status : STATUS_SUCCESS;
    status = STATUS_SUCCESS;
    memset(&previous, 0, sizeof(previous));
    while (NT_SUCCESS(status)) {
        memset(&entry, 0, sizeof(entry));
        /* The index is sorted by the kind of reparse point. Its end is told by
           the last entry once more, as Windows 2000's mount manager expects it,
           or by a status. */
        if (!NT_SUCCESS(ZwQueryDirectoryFile(index, NULL, NULL, NULL, &ioStatus, &entry, sizeof(entry),
                                             FILE_REPARSE_POINT_INFORMATION_CLASS, TRUE, NULL, isFirst)) ||
            entry.Tag > REPARSE_TAG_MOUNT_POINT ||
            (!isFirst && entry.FileReference == previous.FileReference && entry.Tag == previous.Tag))
            break;
        if (entry.Tag == REPARSE_TAG_MOUNT_POINT) status = NoteMountedFolder(map, host, index, &entry, scratch);
        previous = entry;
        isFirst = FALSE;
    }
    ZwClose(index);
    return status;
}

static NTSTATUS NoteAllFolders(VOLUME_MAP *map)
{
    UCHAR *scratch = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, FILE_NAME_HEADER_BYTES + PATH_BYTES_AT_MOST, POOL_TAG_MOUNT);
    BOOLEAN previousMode;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG index;

    if (scratch == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    previousMode = IoSetThreadHardErrorMode(FALSE);     /* a damaged volume is no message to the user here */
    for (index = 0; index < map->VolumeCount && NT_SUCCESS(status); index++)
        status = NoteFoldersOf(map, &map->Volumes[index], scratch);
    IoSetThreadHardErrorMode(previousMode);
    ExFreePool(scratch);
    return status;
}

/*----------------------------------------------------------------------------
 * The volume a request names.
 *--------------------------------------------------------------------------*/
/* The name a volume's own driver gives it, for any name that leads there. */
static NTSTATUS DeviceNameOf(UNICODE_STRING *anyName, TARGET_NAME **deviceName)
{
    PVOID fileObject, deviceObject;
    ULONG bytes = sizeof(TARGET_NAME);
    NTSTATUS status = IoGetDeviceObjectPointer(anyName, FILE_READ_ATTRIBUTES, &fileObject, &deviceObject);

    if (!NT_SUCCESS(status)) return status;
    /* A file or a folder on the volume is not the volume. */
    if (((const UNICODE_STRING *)((const UCHAR *)fileObject + FILE_OBJECT_FILE_NAME))->Length != 0)
        status = STATUS_OBJECT_NAME_NOT_FOUND;
    while (NT_SUCCESS(status)) {
        TARGET_NAME *name = (TARGET_NAME *)ExAllocatePoolWithTag(PAGED_POOL, bytes, POOL_TAG_MOUNT);
        if (name == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
        status = ExnSendDeviceControl(deviceObject, IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, NULL, 0, name, bytes, NULL);
        if (NT_SUCCESS(status)) {
            *deviceName = name;
            break;
        }
        if (status == STATUS_BUFFER_OVERFLOW && TARGET_NAME_HEADER_BYTES + name->Length > bytes) {
            bytes = TARGET_NAME_HEADER_BYTES + name->Length;
            status = STATUS_SUCCESS;                    /* once more, with room for all of it    */
        }
        ExFreePool(name);
    }
    ObfDereferenceObject(fileObject);
    return status;
}

static NTSTATUS FindVolume(VOLUME_MAP *map, UNICODE_STRING *anyName, VOLUME **answer)
{
    TARGET_NAME *deviceName;
    ULONG index;
    NTSTATUS status = DeviceNameOf(anyName, &deviceName);

    if (!NT_SUCCESS(status)) return status;
    status = STATUS_OBJECT_NAME_NOT_FOUND;
    for (index = 0; index < map->VolumeCount; index++) {
        const UNICODE_STRING *known = &map->Volumes[index].DeviceName;
        if (!ExnWideEqualCaseless(known->Buffer, known->Length / sizeof(WCHAR), deviceName->Name, deviceName->Length / sizeof(WCHAR)))
            continue;
        *answer = &map->Volumes[index];
        status = STATUS_SUCCESS;
        break;
    }
    ExFreePool(deviceName);
    return status;
}

/* The volumes with their folders, and the one the request asks for. */
static NTSTATUS TakeRequestedVolume(const EXN_CONTROL_REQUEST *request, VOLUME_MAP **map, VOLUME **volume)
{
    TARGET_NAME *target = (TARGET_NAME *)request->Buffer;
    UNICODE_STRING name;
    NTSTATUS status;

    if (request->InputLength < sizeof(TARGET_NAME) || (target->Length & 1) != 0 ||
        request->InputLength < TARGET_NAME_HEADER_BYTES + target->Length || request->OutputLength < VOLUME_PATHS_HEADER_BYTES)
        return STATUS_INVALID_PARAMETER;
    name.Buffer = target->Name;
    name.Length = name.MaximumLength = target->Length;
    status = TakeVolumes(request, map);
    if (!NT_SUCCESS(status)) return status;
    status = FindVolume(*map, &name, volume);
    if (NT_SUCCESS(status)) status = NoteAllFolders(*map);
    if (!NT_SUCCESS(status)) ReleaseVolumes(*map);
    return status;
}

/* The answer's length is told in any case; whether it fits decides the rest. */
static NTSTATUS AnswerLength(EXN_CONTROL_REQUEST *request, ULONG characters)
{
    ((VOLUME_PATHS *)request->Buffer)->MultiSzLength = characters * sizeof(WCHAR);
    if (request->OutputLength < VOLUME_PATHS_HEADER_BYTES + characters * sizeof(WCHAR)) {
        request->Returned = VOLUME_PATHS_HEADER_BYTES;
        return STATUS_BUFFER_OVERFLOW;
    }
    request->Returned = VOLUME_PATHS_HEADER_BYTES + characters * sizeof(WCHAR);
    return STATUS_SUCCESS;
}

/*----------------------------------------------------------------------------
 * IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH.
 *--------------------------------------------------------------------------*/
/* The way from the volume up to a drive letter, over the first folder of each
   volume without one: the length of the path and the volume with the letter;
   NULL when no letter is reached. */
static const VOLUME *FollowFoldersUp(const VOLUME_MAP *map, const VOLUME *volume, ULONG *characters)
{
    ULONG steps = 0;
    *characters = DRIVE_PATH_CHARACTERS;
    while (volume->DriveLetter == 0) {
        /* More steps than there are volumes: two are mounted on each other. */
        if (volume->Folders == NULL || steps++ == map->VolumeCount) return NULL;
        *characters += volume->Folders->Characters;
        volume = volume->Folders->Host;
    }
    return volume;
}

static NTSTATUS QueryDosVolumePath(EXN_CONTROL_REQUEST *request)
{
    static const ULONG kEndCharacters = 2;              /* the path's NUL and the list's         */
    WCHAR *text = ((VOLUME_PATHS *)request->Buffer)->MultiSz;
    const VOLUME *top;
    VOLUME_MAP *map;
    VOLUME *volume;
    ULONG characters;
    NTSTATUS status = TakeRequestedVolume(request, &map, &volume);

    if (!NT_SUCCESS(status)) return status;
    top = FollowFoldersUp(map, volume, &characters);
    if (top == NULL) characters = volume->VolumeName != NULL ? VOLUME_NAME_CHARACTERS : 0;
    status = AnswerLength(request, characters + kEndCharacters);
    if (NT_SUCCESS(status)) {
        memset(text + characters, 0, kEndCharacters * sizeof(WCHAR));
        if (top != NULL) {
            /* From the end to the front, as the way goes. */
            for (; volume != top; volume = volume->Folders->Host) {
                characters -= volume->Folders->Characters;
                memcpy(text + characters, volume->Folders->Path, volume->Folders->Characters * sizeof(WCHAR));
            }
            text[0] = top->DriveLetter;
            text[1] = ':';
        } else if (volume->VolumeName != NULL) {
            memcpy(text, volume->VolumeName, VOLUME_NAME_CHARACTERS * sizeof(WCHAR));
            text[VOLUME_NAME_FORM_CHARACTER] = '\\';
        }
    }
    ReleaseVolumes(map);
    return status;
}

/*----------------------------------------------------------------------------
 * IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATHS.
 *--------------------------------------------------------------------------*/
/* The folders from a volume further up down to the one asked for. */
typedef struct _WAY_DOWN {
    const MOUNTED_FOLDER   *Folder;
    const struct _WAY_DOWN *Rest;
} WAY_DOWN;
#define VOLUMES_ON_A_WAY_AT_MOST                64u     /* each takes a little of the kernel's stack */

typedef struct _PATH_WRITER {
    WCHAR *Text;                                        /* NULL: only count                      */
    ULONG  Characters;
} PATH_WRITER;

static void WriteText(PATH_WRITER *writer, const WCHAR *text, ULONG characters)
{
    if (writer->Text != NULL) memcpy(writer->Text + writer->Characters, text, characters * sizeof(WCHAR));
    writer->Characters += characters;
}

static void WritePath(PATH_WRITER *writer, WCHAR driveLetter, const WAY_DOWN *way)
{
    WCHAR drive[DRIVE_PATH_CHARACTERS], end = 0;
    drive[0] = driveLetter;
    drive[1] = ':';
    WriteText(writer, drive, DRIVE_PATH_CHARACTERS);
    for (; way != NULL; way = way->Rest) WriteText(writer, way->Folder->Path, way->Folder->Characters);
    WriteText(writer, &end, 1);
}

/* Every path of a volume, with the way down from it to the volume asked for. */
static void WritePathsOf(PATH_WRITER *writer, VOLUME *volume, const WAY_DOWN *way, ULONG depth)
{
    const MOUNTED_FOLDER *folder;
    if (volume->DriveLetter != 0) WritePath(writer, volume->DriveLetter, way);
    if (volume->IsOnTheWay || depth == VOLUMES_ON_A_WAY_AT_MOST) return;
    volume->IsOnTheWay = TRUE;
    for (folder = volume->Folders; folder != NULL; folder = folder->Next) {
        WAY_DOWN fromHost;
        fromHost.Folder = folder;
        fromHost.Rest = way;
        WritePathsOf(writer, folder->Host, &fromHost, depth + 1);
    }
    volume->IsOnTheWay = FALSE;
}

static NTSTATUS QueryDosVolumePaths(EXN_CONTROL_REQUEST *request)
{
    PATH_WRITER writer;
    VOLUME_MAP *map;
    VOLUME *volume;
    NTSTATUS status = TakeRequestedVolume(request, &map, &volume);

    if (!NT_SUCCESS(status)) return status;
    writer.Text = NULL;
    writer.Characters = 0;
    WritePathsOf(&writer, volume, NULL, 0);
    status = AnswerLength(request, writer.Characters + 1);
    if (NT_SUCCESS(status)) {
        writer.Text = ((VOLUME_PATHS *)request->Buffer)->MultiSz;
        writer.Characters = 0;
        WritePathsOf(&writer, volume, NULL, 0);
        writer.Text[writer.Characters] = 0;
    }
    ReleaseVolumes(map);
    return status;
}

const EXN_CONTROL_CODE g_exnMountManagerCodes[] = {
    { IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH,  QueryDosVolumePath },
    { IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATHS, QueryDosVolumePaths },
    { 0, NULL }
};
