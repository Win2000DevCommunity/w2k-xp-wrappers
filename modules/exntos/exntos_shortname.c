/*============================================================================
 * exntos_shortname.c -- Windows XP's FileShortNameInformation: giving a file
 *                       another 8.3 name (SetFileShortName).
 *
 * WHAT WINDOWS XP DOES (ntoskrnl and ntfs.sys 5.1.2600.5512, read with their
 * symbols)
 * ---------------------------------------------------------------------
 * NtSetInformationFile with the class 40 takes a handle with DELETE access and
 * a FILE_NAME_INFORMATION, and hands it to the file system. Only NTFS knows
 * the class (NtfsSetShortNameInfo):
 *   - the handle is a file's or a directory's, opened by a name, and not one
 *     of the system's own; the new name is a valid 8.3 name:
 *     STATUS_INVALID_PARAMETER otherwise;
 *   - the file was opened for restoring (the privilege SeRestorePrivilege and
 *     FILE_FLAG_BACKUP_SEMANTICS) and for writing:
 *     STATUS_PRIVILEGE_NOT_HELD otherwise;
 *   - the directory has an entry with that name already: nothing to do when it
 *     is this file's, STATUS_OBJECT_NAME_COLLISION when it is another one's;
 *   - a file with several names (hard links) has one short name at most; it
 *     belongs to the name it was made for. STATUS_OBJECT_NAME_COLLISION for
 *     the others.
 * The short name is stored in capitals; the long one stays as it is. Who
 * watches the directory is told that the former short name has become the new
 * one.
 *
 * ON WINDOWS 2000
 * ---------------
 * The kernel answers STATUS_INVALID_INFO_CLASS, and NTFS has no such request.
 * But it has a way to give a file both of its names at once, for programs that
 * save a file by deleting it and making it again with the 8.3 name they know:
 * it remembers the pair of names for some seconds (the kernel's "tunnel
 * cache"), and a file that comes into the directory with the short name gets
 * the long one back. So a file whose short name is to change is renamed to
 * that short name, and for this one rename, on this thread, the tunnel cache
 * knows the pair: the new short name and the long name the file has. NTFS
 * takes the former pair out and puts the new one in, in one transaction of its
 * log; nobody ever finds the file without its long name.
 *
 * After it NTFS's own record of the open file carries the short name. A second
 * rename, from the short name to the long one, changes nothing on the disk --
 * they are the same file's -- and the record has the long name again.
 *
 * The tunnel cache is not for directories. A directory is renamed to the short
 * name and back to its long one, and when NTFS asks the kernel for a short name
 * to go with that (RtlGenerate8dot3Name), it gets the wanted one.
 *
 * (Two renames that only change a letter's case and change it back would keep
 * the name for everybody, too. But Windows 2000's NTFS does not stand them when
 * another program opens the file in between: it takes the file for corrupt.)
 *
 * What NTFS asks the kernel in these renames, and what it is told here:
 *   FsRtlFindInTunnelCache       the pair of names, and when the file was made;
 *                                for directories nothing
 *   FsRtlAddToTunnelCache        nothing is remembered of the former pair
 *   RtlGenerate8dot3Name         the wanted name for a directory. Asked once
 *                                more for the same entry, it means that the name
 *                                is in use: Windows 2000's own answer then
 *   FsRtlIsFatDbcsLegal          "could this be an 8.3 name?" A name that is one
 *                                itself gets no other beside it. Here a
 *                                directory's does, as on Windows XP
 *   FsRtlNotifyFullReportChange  Windows XP's notification instead of the
 *                                renames that are made here
 * These are entries of ntfs.sys's import address table, redirected in memory
 * (exntos_imports.c) when the first short name is set. For every other thread
 * the kernel's routines answer as always.
 *
 * WHERE IT DIFFERS FROM WINDOWS XP
 * --------------------------------
 *   - NTFS does not tell others how a file was opened: the privilege is looked
 *     for when the name is set, and FILE_FLAG_BACKUP_SEMANTICS is not asked for.
 *   - A directory has only its short name for an instant, and its short name
 *     cannot be changed while a file in it is open (STATUS_ACCESS_DENIED).
 *   - A file that was made while Windows made no short names
 *     (NtfsDisable8dot3NameCreation) cannot get one, and none can be set while
 *     Windows makes none: STATUS_NOT_SUPPORTED.
 *============================================================================*/
#include "exntos.h"

/* ntifs.h / ntddk.h */
typedef struct _COUNTED_BYTES { USHORT Length, MaximumLength; CHAR *Buffer; } COUNTED_BYTES;      /* OEM_STRING */

#define FILE_SHORT_NAME_INFORMATION_CLASS   40
#define FILE_BOTH_DIRECTORY_INFORMATION     3
#define FILE_BASIC_INFORMATION_CLASS        4
#define FILE_STANDARD_INFORMATION_CLASS     5
#define FILE_INTERNAL_INFORMATION_CLASS     6
#define FILE_RENAME_INFORMATION_CLASS       10
#define FILE_ALTERNATE_NAME_INFORMATION_CLASS 21

#define KEY_READ_ACCESS                     0x00020019UL
#define DELETE_ACCESS                       0x00010000UL
#define FILE_LIST_DIRECTORY                 0x00000001UL
#define FILE_WRITE_DATA                     0x00000002UL
#define FILE_READ_ATTRIBUTES                0x00000080UL
#define FILE_WRITE_ATTRIBUTES               0x00000100UL
#define FILE_DIRECTORY_FILE                 0x00000001UL
#define FILE_OPEN_FOR_BACKUP_INTENT         0x00004000UL
#define FILE_OPEN_REPARSE_POINT             0x00200000UL

#define STATUS_PRIVILEGE_NOT_HELD           ((NTSTATUS)0xC0000061L)
#define STATUS_OBJECT_NAME_COLLISION        ((NTSTATUS)0xC0000035L)
#define STATUS_NO_SUCH_FILE                 ((NTSTATUS)0xC000000FL)

#define SE_RESTORE_PRIVILEGE_VALUE          18
#define SHORT_NAME_LARGEST_BYTES            (12 * sizeof(WCHAR))        /* "FILENAME.EXT"               */
#define LONG_NAME_LARGEST_CHARACTERS        255
#define FILE_OBJECT_DEVICE_OBJECT           0x04
#define SHORT_NAME_POOL_TAG                 0x6E537845UL                /* "ExSn"                       */
#define OBJECT_NAME_LARGEST_BYTES           (64 * 1024)
#define ACTION_RENAMED_OLD_NAME             4                           /* FILE_ACTION_... (winnt.h)    */
#define ACTION_RENAMED_NEW_NAME             5
#define LOW_REALTIME_PRIORITY_LEVEL         16
#define DIRECTORY_ATTEMPTS                  250                         /* five seconds                 */
#define DIRECTORY_ATTEMPT_PAUSE             (20 * 10000LL)

typedef struct _FILE_NAME_TO_SET {                      /* FILE_NAME_INFORMATION                        */
    ULONG FileNameLength;                               /* in bytes                                     */
    WCHAR FileName[1];
} FILE_NAME_TO_SET;
#define FILE_NAME_TO_SET_MINIMUM            8           /* IopSetOperationLength of Windows XP          */

typedef struct _FILE_RENAME_INFORMATION {
    BOOLEAN ReplaceIfExists;
    HANDLE  RootDirectory;
    ULONG   FileNameLength;
    WCHAR   FileName[LONG_NAME_LARGEST_CHARACTERS];
} FILE_RENAME_INFORMATION;

typedef struct _DIRECTORY_ENTRY {                       /* FILE_BOTH_DIR_INFORMATION                    */
    ULONG    NextEntryOffset;
    ULONG    FileIndex;
    LONGLONG Times[4];
    LONGLONG EndOfFile;
    LONGLONG AllocationSize;
    ULONG    FileAttributes;
    ULONG    FileNameLength;
    ULONG    EaSize;
    UCHAR    ShortNameLength;
    WCHAR    ShortName[12];
    WCHAR    FileName[LONG_NAME_LARGEST_CHARACTERS + 1];
} DIRECTORY_ENTRY;

typedef struct _FILE_BASIC_INFORMATION {
    LONGLONG CreationTime;
    LONGLONG OtherTimes[3];
    ULONG    FileAttributes;
} FILE_BASIC_INFORMATION;

typedef struct _FILE_STANDARD_INFORMATION {
    LONGLONG AllocationSize;
    LONGLONG EndOfFile;
    ULONG    NumberOfLinks;
    BOOLEAN  DeletePending;
    BOOLEAN  Directory;
} FILE_STANDARD_INFORMATION;

typedef struct _OBJECT_HANDLE_INFORMATION { ULONG HandleAttributes; ULONG GrantedAccess; } OBJECT_HANDLE_INFORMATION;

typedef NTSTATUS (__stdcall *EXN_NT_SET_INFORMATION_FILE)(HANDLE file, IO_STATUS_BLOCK *ioStatus, PVOID information,
                                                          ULONG length, ULONG informationClass);

__declspec(dllimport) NTSTATUS __stdcall ZwSetInformationFile(HANDLE file, IO_STATUS_BLOCK *ioStatus, PVOID information,
                                                              ULONG length, ULONG informationClass);
__declspec(dllimport) NTSTATUS __stdcall ZwQueryInformationFile(HANDLE file, IO_STATUS_BLOCK *ioStatus, PVOID information,
                                                                ULONG length, ULONG informationClass);
__declspec(dllimport) NTSTATUS __stdcall ZwQueryDirectoryFile(HANDLE file, HANDLE event, PVOID apcRoutine, PVOID apcContext,
                                                              IO_STATUS_BLOCK *ioStatus, PVOID information, ULONG length,
                                                              ULONG informationClass, BOOLEAN returnSingleEntry,
                                                              UNICODE_STRING *fileName, BOOLEAN restartScan);
__declspec(dllimport) PVOID    __stdcall IoGetBaseFileSystemDeviceObject(PVOID fileObject);
__declspec(dllimport) void     __stdcall ProbeForRead(const void *address, ULONG length, ULONG alignment);
__declspec(dllimport) WCHAR    __stdcall RtlUpcaseUnicodeChar(WCHAR character);
__declspec(dllimport) NTSTATUS __stdcall RtlUnicodeStringToCountedOemString(COUNTED_BYTES *destination,
                                                                            const UNICODE_STRING *source, BOOLEAN allocate);
/* What RtlGenerate8dot3Name remembers between two questions for one name; all zero before the first. */
typedef struct _GENERATE_NAME_CONTEXT {
    USHORT  Checksum;
    BOOLEAN IsChecksumInserted;
    UCHAR   NameLength;
    WCHAR   NameBuffer[8];
    ULONG   ExtensionLength;
    WCHAR   ExtensionBuffer[4];
    ULONG   LastIndexValue;
} GENERATE_NAME_CONTEXT;
#define WANTED_NAME_GIVEN                   0x6E537845UL                /* LastIndexValue: it was the wanted name */

__declspec(dllimport) void     __stdcall RtlGenerate8dot3Name(const UNICODE_STRING *name, BOOLEAN allowExtendedCharacters,
                                                              GENERATE_NAME_CONTEXT *context, UNICODE_STRING *shortName);
__declspec(dllimport) BOOLEAN  __stdcall FsRtlIsFatDbcsLegal(COUNTED_BYTES name, BOOLEAN wildCards, BOOLEAN path,
                                                             BOOLEAN leadingBackslash);
__declspec(dllimport) BOOLEAN  __stdcall FsRtlFindInTunnelCache(PVOID cache, ULONGLONG directoryKey, UNICODE_STRING *name,
                                                                UNICODE_STRING *shortName, UNICODE_STRING *longName,
                                                                ULONG *dataLength, PVOID data);
__declspec(dllimport) void     __stdcall FsRtlAddToTunnelCache(PVOID cache, ULONGLONG directoryKey, UNICODE_STRING *shortName,
                                                               UNICODE_STRING *longName, BOOLEAN keyByShortName,
                                                               ULONG dataLength, PVOID data);

__declspec(dllimport) void     __stdcall FsRtlNotifyFullReportChange(PVOID notifySync, PVOID notifyList, COUNTED_BYTES *fullTargetName,
                                                                     USHORT targetNameOffset, COUNTED_BYTES *streamName,
                                                                     COUNTED_BYTES *normalizedParentName, ULONG filterMatch,
                                                                     ULONG action, PVOID targetContext);
__declspec(dllimport) void     __stdcall ExRaiseStatus(NTSTATUS status);

/* What NTFS is told in one of the renames that change a short name. */
typedef enum _CHANGE_STEP {
    GiveBothNames,                          /* a file comes back from the tunnel cache with its pair of names */
    GiveShortName,                          /* a name gets the wanted short one beside it                     */
    GiveNothing                             /* what the kernel always says, but for the tunnel cache          */
} CHANGE_STEP;

/* Only one short name is changed at a time (g_changeMutex), so the thread that does it is all that
   NTFS's questions need to be told apart by. */
static struct {
    PVOID volatile        Thread;           /* the thread that renames; NULL: nobody does                     */
    CHANGE_STEP           Step;
    const UNICODE_STRING *ShortName;        /* the wanted one, in capitals                                    */
    const UNICODE_STRING *LongName;
    const UNICODE_STRING *FormerShortName;  /* empty: there was none                                          */
    LONGLONG              CreationTime;     /* NTFS takes it from the tunnel cache together with the names    */
    BOOLEAN               IsToBeReported;   /* this rename stands for the change, for those who watch         */
    BOOLEAN               IsTaken;          /* NTFS did not want the short name: the directory has it already */
} g_change;

static KMUTEX                      g_changeMutex;
static volatile LONG               g_ruleInstalled;
static EXN_NT_SET_INFORMATION_FILE g_windowsNtSetInformationFile;

static BOOLEAN IsChangingHere(void)
{
    return g_change.Thread != NULL && g_change.Thread == KeGetCurrentThread();
}

/*----------------------------------------------------------------------------
 * What NTFS gets instead of the kernel's routines.
 *--------------------------------------------------------------------------*/
static void __stdcall GenerateShortName(const UNICODE_STRING *name, BOOLEAN allowExtendedCharacters, GENERATE_NAME_CONTEXT *context,
                                        UNICODE_STRING *shortName)
{
    if (IsChangingHere() && g_change.Step == GiveShortName && g_change.ShortName->Length != 0) {
        if (context->LastIndexValue != WANTED_NAME_GIVEN && shortName->MaximumLength >= g_change.ShortName->Length) {
            memcpy(shortName->Buffer, g_change.ShortName->Buffer, g_change.ShortName->Length);
            shortName->Length = g_change.ShortName->Length;
            context->LastIndexValue = WANTED_NAME_GIVEN;
            g_change.IsTaken = FALSE;
            return;
        }
        context->LastIndexValue = 0;                    /* the kernel's routine begins at the beginning */
        g_change.IsTaken = TRUE;
    }
    RtlGenerate8dot3Name(name, allowExtendedCharacters, context, shortName);
}

static BOOLEAN __stdcall IsFatNameLegal(COUNTED_BYTES name, BOOLEAN wildCards, BOOLEAN path, BOOLEAN leadingBackslash)
{
    if (IsChangingHere() && g_change.Step == GiveShortName && g_change.ShortName->Length != 0) return FALSE;
    return FsRtlIsFatDbcsLegal(name, wildCards, path, leadingBackslash);
}

/* A long name's memory, when NTFS's own is too short for it, is the caller's to free, and without
   memory the kernel's routine raises the error, too. */
static BOOLEAN __stdcall FindInTunnelCache(PVOID cache, ULONGLONG directoryKey, UNICODE_STRING *name, UNICODE_STRING *shortName,
                                           UNICODE_STRING *longName, ULONG *dataLength, PVOID data)
{
    if (!IsChangingHere()) return FsRtlFindInTunnelCache(cache, directoryKey, name, shortName, longName, dataLength, data);
    if (g_change.Step != GiveBothNames || shortName->MaximumLength < g_change.ShortName->Length ||
        *dataLength < sizeof(g_change.CreationTime))
        return FALSE;
    if (longName->MaximumLength < g_change.LongName->Length) {
        WCHAR *memory = (WCHAR *)ExAllocatePoolWithTag(PAGED_POOL, g_change.LongName->Length, SHORT_NAME_POOL_TAG);
        if (memory == NULL) ExRaiseStatus(STATUS_INSUFFICIENT_RESOURCES);
        longName->Buffer = memory;
        longName->MaximumLength = g_change.LongName->Length;
    }
    memcpy(longName->Buffer, g_change.LongName->Buffer, g_change.LongName->Length);
    longName->Length = g_change.LongName->Length;
    memcpy(shortName->Buffer, g_change.ShortName->Buffer, g_change.ShortName->Length);
    shortName->Length = g_change.ShortName->Length;
    /* NTFS keeps when the file was made first in its data, and behind it the file's object
       identifier, if it had one. This file has not lost its own: there is none to be restored. */
    memset(data, 0, *dataLength);
    memcpy(data, &g_change.CreationTime, sizeof(g_change.CreationTime));
    return TRUE;
}

static void __stdcall AddToTunnelCache(PVOID cache, ULONGLONG directoryKey, UNICODE_STRING *shortName,
                                       UNICODE_STRING *longName, BOOLEAN keyByShortName, ULONG dataLength, PVOID data)
{
    if (IsChangingHere()) return;
    FsRtlAddToTunnelCache(cache, directoryKey, shortName, longName, keyByShortName, dataLength, data);
}

/* Who watches the directory learns from Windows XP that the former short name is the new one now,
   and nothing of the long one. `nameOffset` is where the name begins in the full one. */
static void __stdcall ReportChange(PVOID sync, PVOID list, COUNTED_BYTES *fullName, USHORT nameOffset, COUNTED_BYTES *streamName,
                                   COUNTED_BYTES *parentName, ULONG filterMatch, ULONG action, PVOID targetContext)
{
    COUNTED_BYTES formerName;

    if (!IsChangingHere()) {
        FsRtlNotifyFullReportChange(sync, list, fullName, nameOffset, streamName, parentName, filterMatch, action, targetContext);
        return;
    }
    if (!g_change.IsToBeReported) return;
    if (action == ACTION_RENAMED_NEW_NAME) {
        FsRtlNotifyFullReportChange(sync, list, fullName, nameOffset, streamName, parentName, filterMatch, action, targetContext);
    } else if (action == ACTION_RENAMED_OLD_NAME && g_change.FormerShortName->Length != 0 && nameOffset <= fullName->Length) {
        formerName.Length = formerName.MaximumLength = (USHORT)(nameOffset + g_change.FormerShortName->Length);
        formerName.Buffer = (CHAR *)ExAllocatePoolWithTag(PAGED_POOL, formerName.Length, SHORT_NAME_POOL_TAG);
        if (formerName.Buffer == NULL) return;
        memcpy(formerName.Buffer, fullName->Buffer, nameOffset);
        memcpy(formerName.Buffer + nameOffset, g_change.FormerShortName->Buffer, g_change.FormerShortName->Length);
        FsRtlNotifyFullReportChange(sync, list, &formerName, nameOffset, streamName, parentName, filterMatch, action, targetContext);
        ExFreePool(formerName.Buffer);
    }
}

#define NTFS_BINDING_COUNT  5

static void ListNtfsBindings(EXN_IMPORT_BINDING bindings[NTFS_BINDING_COUNT])
{
    bindings[0].WindowsRoutine = (PVOID)RtlGenerate8dot3Name;
    bindings[0].XpRoutine      = (PVOID)GenerateShortName;
    bindings[1].WindowsRoutine = (PVOID)FsRtlIsFatDbcsLegal;
    bindings[1].XpRoutine      = (PVOID)IsFatNameLegal;
    bindings[2].WindowsRoutine = (PVOID)FsRtlFindInTunnelCache;
    bindings[2].XpRoutine      = (PVOID)FindInTunnelCache;
    bindings[3].WindowsRoutine = (PVOID)FsRtlAddToTunnelCache;
    bindings[3].XpRoutine      = (PVOID)AddToTunnelCache;
    bindings[4].WindowsRoutine = (PVOID)FsRtlNotifyFullReportChange;
    bindings[4].XpRoutine      = (PVOID)ReportChange;
}

/* NTFS asks here from now on: once, and only when all five were found. */
static BOOLEAN RedirectNtfs(void)
{
    static BOOLEAN isRedirected;                        /* under g_changeMutex                        */
    EXN_IMPORT_BINDING bindings[NTFS_BINDING_COUNT];
    EXN_SYSTEM_MODULES *modules;
    ULONG index;

    if (isRedirected) return TRUE;
    ListNtfsBindings(bindings);
    modules = ExnTakeSystemModules(SHORT_NAME_POOL_TAG);
    if (modules == NULL) return FALSE;
    for (index = 0; index < modules->NumberOfModules; index++) {
        const EXN_SYSTEM_MODULE *module = &modules->Modules[index];
        ULONG binding;
        if (!ExnIsModuleNamed(module, "ntfs.sys")) continue;
        for (binding = 0; binding < NTFS_BINDING_COUNT; binding++)
            if (!ExnImageImports(module->ImageBase, module->ImageSize, bindings[binding].WindowsRoutine)) break;
        if (binding < NTFS_BINDING_COUNT) break;
        ExnKeepLoadedUntilRestart();
        isRedirected = ExnReplaceImports(module->ImageBase, module->ImageSize, bindings, NTFS_BINDING_COUNT) ==
                       NTFS_BINDING_COUNT;
        break;
    }
    ExFreePool(modules);
    return isRedirected;
}

/*----------------------------------------------------------------------------
 * Names.
 *--------------------------------------------------------------------------*/

/* As Windows XP's NtfsIsFatNameValid: at most "FILENAME.EXT", characters an 8.3 name may have
   without the registry's leave for others, and the FAT file system's rules. */
static BOOLEAN IsValidShortName(const UNICODE_STRING *name)
{
    static const WCHAR kFileSystemKey[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\FileSystem";
    CHAR characters[SHORT_NAME_LARGEST_BYTES];
    COUNTED_BYTES oemName;
    ULONG allowExtended = 0;
    HANDLE key;
    USHORT index;

    if (name->Length == 0 || (name->Length & 1) != 0 || name->Length > SHORT_NAME_LARGEST_BYTES) return FALSE;
    if (NT_SUCCESS(ExnOpenKey(&key, kFileSystemKey, KEY_READ_ACCESS))) {
        if (!ExnReadDword(key, L"NtfsAllowExtendedCharacterIn8dot3Name", &allowExtended)) allowExtended = 0;
        ZwClose(key);
    }
    for (index = 0; index < name->Length / sizeof(WCHAR); index++) {
        WCHAR character = name->Buffer[index];
        if (character <= L' ' || character == L'|' || (!allowExtended && character > L'~')) return FALSE;
    }
    oemName.Buffer = characters;
    oemName.Length = 0;
    oemName.MaximumLength = sizeof(characters);
    return NT_SUCCESS(RtlUnicodeStringToCountedOemString(&oemName, name, FALSE)) &&
           FsRtlIsFatDbcsLegal(oemName, FALSE, FALSE, FALSE);
}

static void MakeCapitals(UNICODE_STRING *name)
{
    USHORT index;
    for (index = 0; index < name->Length / sizeof(WCHAR); index++)
        name->Buffer[index] = RtlUpcaseUnicodeChar(name->Buffer[index]);
}

/* The same to the last letter's case. */
static BOOLEAN IsText(const UNICODE_STRING *name, const WCHAR *text, ULONG bytes)
{
    ULONG index;
    if (name->Length != bytes) return FALSE;
    for (index = 0; index < bytes / sizeof(WCHAR); index++)
        if (name->Buffer[index] != text[index]) return FALSE;
    return TRUE;
}

static BOOLEAN IsSameName(const WCHAR *first, ULONG firstBytes, const WCHAR *second, ULONG secondBytes)
{
    return ExnWideEqualCaseless(first, firstBytes / sizeof(WCHAR), second, secondBytes / sizeof(WCHAR));
}

/*----------------------------------------------------------------------------
 * The file.
 *--------------------------------------------------------------------------*/

/* The directory a file object's name lies in, opened, and the name's last part as the file was
   opened by it; the text is in paged pool and goes with *nameText. */
static NTSTATUS OpenDirectoryOf(PVOID fileObject, HANDLE *directory, UNICODE_STRING *lastPart, OBJECT_NAME_INFORMATION **nameText)
{
    OBJECT_NAME_INFORMATION *name = (OBJECT_NAME_INFORMATION *)ExAllocatePoolWithTag(PAGED_POOL, OBJECT_NAME_LARGEST_BYTES,
                                                                                     SHORT_NAME_POOL_TAG);
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK ioStatus;
    UNICODE_STRING directoryName;
    ULONG length = 0, characters, index;
    NTSTATUS status;

    if (name == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    status = ObQueryNameString(fileObject, name, OBJECT_NAME_LARGEST_BYTES, &length);
    if (!NT_SUCCESS(status)) { ExFreePool(name); return status; }

    /* "\Device\HarddiskVolume1\folder\file". A volume, its root and a file's stream have no
       name that could go with a short one. */
    characters = name->Name.Length / sizeof(WCHAR);
    for (index = characters; index != 0 && name->Name.Buffer[index - 1] != L'\\'; index--)
        if (name->Name.Buffer[index - 1] == L':') index = 1;
    if (index <= 1 || index == characters || characters - index > LONG_NAME_LARGEST_CHARACTERS) {
        ExFreePool(name);
        return STATUS_INVALID_PARAMETER;
    }
    lastPart->Buffer = &name->Name.Buffer[index];
    lastPart->Length = lastPart->MaximumLength = (USHORT)((characters - index) * sizeof(WCHAR));
    directoryName.Buffer = name->Name.Buffer;
    directoryName.Length = directoryName.MaximumLength = (USHORT)(index * sizeof(WCHAR));
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &directoryName;
    attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    status = ZwCreateFile(directory, FILE_LIST_DIRECTORY | SYNCHRONIZE, &attributes, &ioStatus, NULL, 0,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
                          FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT, NULL, 0);
    /* The device itself ends with a backslash here: it is not a directory. */
    if (!NT_SUCCESS(status)) { ExFreePool(name); return STATUS_INVALID_PARAMETER; }
    *nameText = name;
    return STATUS_SUCCESS;
}

/* A directory's entry of a name, short or long: STATUS_NO_SUCH_FILE when it has none. The first
   name a directory's handle is asked for is the only one it ever answers for. */
static NTSTATUS FindEntry(HANDLE directory, UNICODE_STRING *name, DIRECTORY_ENTRY *entry)
{
    IO_STATUS_BLOCK ioStatus;
    return ZwQueryDirectoryFile(directory, NULL, NULL, NULL, &ioStatus, entry, sizeof(*entry), FILE_BOTH_DIRECTORY_INFORMATION,
                                TRUE, name, TRUE);
}

/* The work buffers of one change. */
typedef struct _SHORT_NAME_WORK {
    DIRECTORY_ENTRY         Entry;                      /* the file's, as it was                         */
    DIRECTORY_ENTRY         NewEntry;
    FILE_RENAME_INFORMATION Rename;
} SHORT_NAME_WORK;

/* Another handle of a directory, or of a file in it. The kernel's own rename asks for no access. */
static NTSTATUS OpenInDirectory(HANDLE directory, UNICODE_STRING *name, ULONG desiredAccess, ULONG options, HANDLE *file)
{
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK ioStatus;
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = directory;
    attributes.ObjectName = name;
    attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    return ZwCreateFile(file, desiredAccess | SYNCHRONIZE, &attributes, &ioStatus, NULL, 0,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
                        FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT | options, NULL, 0);
}

static BOOLEAN IsSameFile(HANDLE first, HANDLE second)
{
    IO_STATUS_BLOCK ioStatus;
    LONGLONG firstReference, secondReference;
    return NT_SUCCESS(ZwQueryInformationFile(first, &ioStatus, &firstReference, sizeof(firstReference), FILE_INTERNAL_INFORMATION_CLASS)) &&
           NT_SUCCESS(ZwQueryInformationFile(second, &ioStatus, &secondReference, sizeof(secondReference), FILE_INTERNAL_INFORMATION_CLASS)) &&
           firstReference == secondReference;
}

typedef enum _NAME_OWNER { NobodysName, NameOfThisFile, NameOfAnotherFile } NAME_OWNER;

/* Whose name in the directory it is, short or long. */
static NAME_OWNER OwnerOfName(HANDLE directory, UNICODE_STRING *name, HANDLE file)
{
    HANDLE owner;
    NAME_OWNER result;
    NTSTATUS status = OpenInDirectory(directory, name, FILE_READ_ATTRIBUTES, FILE_OPEN_REPARSE_POINT, &owner);

    if (status == STATUS_OBJECT_NAME_NOT_FOUND) return NobodysName;
    if (!NT_SUCCESS(status)) return NameOfAnotherFile;          /* there, but it cannot be opened: on its way out */
    result = IsSameFile(owner, file) ? NameOfThisFile : NameOfAnotherFile;
    ZwClose(owner);
    return result;
}

/* Whether the name a file was opened by is the one that has the file's short name beside it, or
   is an 8.3 name itself. Only for such a name does NTFS keep a pair. */
static BOOLEAN IsNameWithShortName(HANDLE link)
{
    struct { ULONG Length; WCHAR Name[13]; } alternateName;
    IO_STATUS_BLOCK ioStatus;
    NTSTATUS status = ZwQueryInformationFile(link, &ioStatus, &alternateName, sizeof(alternateName), FILE_ALTERNATE_NAME_INFORMATION_CLASS);
    return NT_SUCCESS(status) || status == STATUS_BUFFER_OVERFLOW;
}

/* One rename within the directory; NTFS is told meanwhile what the step says. */
static NTSTATUS RenameLink(HANDLE link, FILE_RENAME_INFORMATION *rename, const UNICODE_STRING *newName, CHANGE_STEP step,
                           BOOLEAN isToBeReported)
{
    IO_STATUS_BLOCK ioStatus;
    NTSTATUS status;

    rename->ReplaceIfExists = FALSE;
    rename->RootDirectory = NULL;
    rename->FileNameLength = newName->Length;
    memcpy(rename->FileName, newName->Buffer, newName->Length);
    g_change.Step = step;
    g_change.IsToBeReported = isToBeReported;
    g_change.IsTaken = FALSE;
    g_change.Thread = KeGetCurrentThread();
    status = ZwSetInformationFile(link, &ioStatus, rename, sizeof(*rename), FILE_RENAME_INFORMATION_CLASS);
    g_change.Thread = NULL;
    return status;
}

/* Whether the directory has the long name with the new short one beside it. */
static BOOLEAN HasBothNames(HANDLE directory, DIRECTORY_ENTRY *entry)
{
    UNICODE_STRING noName = { 0, 0, NULL }, shortName = *g_change.ShortName;
    HANDLE again;
    NTSTATUS status = OpenInDirectory(directory, &noName, FILE_LIST_DIRECTORY, FILE_DIRECTORY_FILE, &again);
    if (!NT_SUCCESS(status)) return FALSE;
    status = FindEntry(again, &shortName, entry);
    ZwClose(again);
    return NT_SUCCESS(status) && IsText(g_change.ShortName, entry->ShortName, entry->ShortNameLength) &&
           IsText(g_change.LongName, entry->FileName, entry->FileNameLength);
}

static NTSTATUS ChangeFile(HANDLE directory, HANDLE link, SHORT_NAME_WORK *work)
{
    NTSTATUS status = RenameLink(link, &work->Rename, g_change.ShortName, GiveBothNames, TRUE);

    if (!NT_SUCCESS(status)) return status;
    if (HasBothNames(directory, &work->NewEntry)) {
        RenameLink(link, &work->Rename, g_change.LongName, GiveNothing, FALSE);
        return STATUS_SUCCESS;
    }
    /* NTFS makes no pairs of names: the file has its long name back, and the short one it had. */
    g_change.ShortName = g_change.FormerShortName;
    status = RenameLink(link, &work->Rename, g_change.LongName, GiveShortName, FALSE);
    return NT_SUCCESS(status) ? STATUS_NOT_SUPPORTED : status;
}

/* A directory has its long name back as soon as possible: nobody of lower priority gets the processor
   meanwhile, and when somebody has opened a file in it just now, it is tried again. */
static NTSTATUS ChangeDirectory(HANDLE link, SHORT_NAME_WORK *work)
{
    PVOID thread = KeGetCurrentThread();
    LONGLONG pause = -DIRECTORY_ATTEMPT_PAUSE;
    LONG priority = KeSetPriorityThread(thread, LOW_REALTIME_PRIORITY_LEVEL);
    NTSTATUS status = RenameLink(link, &work->Rename, g_change.ShortName, GiveNothing, TRUE);
    ULONG attempt;

    if (NT_SUCCESS(status)) {
        for (attempt = 0; ; attempt++) {
            status = RenameLink(link, &work->Rename, g_change.LongName, GiveShortName, FALSE);
            if (NT_SUCCESS(status) || attempt == DIRECTORY_ATTEMPTS) break;
            KeDelayExecutionThread(KERNEL_MODE, FALSE, &pause);
        }
        if (NT_SUCCESS(status) && g_change.IsTaken) status = STATUS_OBJECT_NAME_COLLISION;
    }
    KeSetPriorityThread(thread, priority);
    return status;
}

/* The file `file` has the entry work->Entry in the directory; its short name becomes `shortName`. */
static NTSTATUS ExchangeShortName(HANDLE directory, HANDLE file, SHORT_NAME_WORK *work, const UNICODE_STRING *shortName)
{
    UNICODE_STRING longName, formerShortName;
    FILE_STANDARD_INFORMATION standard;
    FILE_BASIC_INFORMATION basic;
    IO_STATUS_BLOCK ioStatus;
    HANDLE link;
    NTSTATUS status;

    longName.Buffer = work->Entry.FileName;
    longName.Length = longName.MaximumLength = (USHORT)work->Entry.FileNameLength;
    formerShortName.Buffer = work->Entry.ShortName;
    formerShortName.Length = formerShortName.MaximumLength = work->Entry.ShortNameLength;
    /* The renames go through a handle of their own: the caller's may have been opened in ways in
       which NTFS keeps no pairs of names. */
    status = OpenInDirectory(directory, &longName, FILE_READ_ATTRIBUTES, FILE_OPEN_REPARSE_POINT, &link);
    if (!NT_SUCCESS(status)) return status;
    status = ZwQueryInformationFile(link, &ioStatus, &standard, sizeof(standard), FILE_STANDARD_INFORMATION_CLASS);
    if (NT_SUCCESS(status))
        status = ZwQueryInformationFile(link, &ioStatus, &basic, sizeof(basic), FILE_BASIC_INFORMATION_CLASS);
    if (NT_SUCCESS(status) && !IsSameFile(link, file)) status = STATUS_INVALID_PARAMETER;       /* renamed just now */
    if (NT_SUCCESS(status) && !IsNameWithShortName(link))
        status = standard.NumberOfLinks > 1 ? STATUS_OBJECT_NAME_COLLISION : STATUS_NOT_SUPPORTED;
    if (NT_SUCCESS(status)) {
        g_change.ShortName = shortName;
        g_change.LongName = &longName;
        g_change.FormerShortName = &formerShortName;
        g_change.CreationTime = basic.CreationTime;
        status = standard.Directory ? ChangeDirectory(link, work) : ChangeFile(directory, link, work);
    }
    ZwClose(link);
    return status;
}

/* Windows makes no short names, for nobody. */
static BOOLEAN AreShortNamesOff(void)
{
    static const WCHAR kFileSystemKey[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\FileSystem";
    ULONG isOff = 0;
    HANDLE key;
    if (!NT_SUCCESS(ExnOpenKey(&key, kFileSystemKey, KEY_READ_ACCESS))) return FALSE;
    if (!ExnReadDword(key, L"NtfsDisable8dot3NameCreation", &isOff)) isOff = 0;
    ZwClose(key);
    return isOff != 0;
}

/* The file's short name becomes `shortName`, which is in capitals. */
static NTSTATUS ChangeShortName(PVOID fileObject, UNICODE_STRING *shortName)
{
    SHORT_NAME_WORK *work;
    OBJECT_NAME_INFORMATION *nameText = NULL;
    UNICODE_STRING lastPart;
    HANDLE directory = NULL, file = NULL;
    NTSTATUS status;

    work = (SHORT_NAME_WORK *)ExAllocatePoolWithTag(PAGED_POOL, sizeof(*work), SHORT_NAME_POOL_TAG);
    if (work == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    /* A handle of the kernel's own: the caller's may have become another file's meanwhile. */
    status = ObOpenObjectByPointer(fileObject, OBJ_KERNEL_HANDLE, NULL, 0, IoFileObjectType, KERNEL_MODE, &file);
    if (!NT_SUCCESS(status)) { ExFreePool(work); return status; }

    KeEnterCriticalRegion();
    KeWaitForSingleObject(&g_changeMutex, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    status = OpenDirectoryOf(fileObject, &directory, &lastPart, &nameText);
    if (NT_SUCCESS(status)) {
        status = FindEntry(directory, &lastPart, &work->Entry);
        if (!NT_SUCCESS(status)) {
            status = STATUS_INVALID_PARAMETER;
        } else if (!IsSameName(shortName->Buffer, shortName->Length, work->Entry.ShortName, work->Entry.ShortNameLength) &&
                   !IsSameName(shortName->Buffer, shortName->Length, work->Entry.FileName, work->Entry.FileNameLength)) {
            switch (OwnerOfName(directory, shortName, file)) {
            case NameOfThisFile:    break;              /* of another of its links: nothing to do */
            case NameOfAnotherFile: status = STATUS_OBJECT_NAME_COLLISION; break;
            default:
                status = AreShortNamesOff() || !RedirectNtfs() ? STATUS_NOT_SUPPORTED
                                                               : ExchangeShortName(directory, file, work, shortName);
            }
        }
        ZwClose(directory);
        ExFreePool(nameText);
    }
    KeReleaseMutex(&g_changeMutex, FALSE);
    KeLeaveCriticalRegion();
    ZwClose(file);
    ExFreePool(work);
    return status;
}

/*----------------------------------------------------------------------------
 * The service.
 *--------------------------------------------------------------------------*/

/* Whether a file lies on an NTFS volume: by the driver of its device. */
static BOOLEAN IsNtfsFile(const UCHAR *fileObject)
{
    static const WCHAR kNtfsDriverName[] = L"\\FileSystem\\Ntfs";
    PVOID device = IoGetBaseFileSystemDeviceObject((PVOID)fileObject);
    const UCHAR *driver = device != NULL ? *(const UCHAR *const *)((const UCHAR *)device + DEVICE_OBJECT_DRIVER_OBJECT) : NULL;
    const UNICODE_STRING *driverName;

    if (driver == NULL) return FALSE;
    driverName = (const UNICODE_STRING *)(driver + DRIVER_OBJECT_DRIVER_NAME);
    return ExnWideEqualCaseless(driverName->Buffer, driverName->Length / sizeof(WCHAR), kNtfsDriverName,
                                ExnWideLength(kNtfsDriverName));
}

/* NtSetInformationFile with the class 40, from a program or a driver. */
static NTSTATUS SetShortNameOfHandle(HANDLE handle, IO_STATUS_BLOCK *ioStatus, const FILE_NAME_TO_SET *information, ULONG length)
{
    CHAR previousMode = ExGetPreviousMode();
    OBJECT_HANDLE_INFORMATION handleInformation;
    EXN_PRIVILEGE_LUID restorePrivilege;
    WCHAR characters[SHORT_NAME_LARGEST_BYTES / sizeof(WCHAR)];
    UNICODE_STRING shortName;
    PVOID fileObject;
    ULONG nameBytes;
    NTSTATUS status;

    if (length < FILE_NAME_TO_SET_MINIMUM) return STATUS_INFO_LENGTH_MISMATCH;
    __try {
        if (previousMode != KERNEL_MODE) {
            ProbeForWrite(ioStatus, sizeof(*ioStatus), sizeof(ULONG));
            ProbeForRead(information, length, sizeof(ULONG));
        }
        nameBytes = information->FileNameLength;
        if (nameBytes > length - sizeof(ULONG) || nameBytes > sizeof(characters)) nameBytes = 0;
        memcpy(characters, information->FileName, nameBytes);
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        return (NTSTATUS)_exception_code();
    }

    status = ObReferenceObjectByHandle(handle, DELETE_ACCESS, IoFileObjectType, previousMode, &fileObject, &handleInformation);
    if (!NT_SUCCESS(status)) return status;
    shortName.Buffer = characters;
    shortName.Length = shortName.MaximumLength = (USHORT)nameBytes;
    restorePrivilege.LowPart = SE_RESTORE_PRIVILEGE_VALUE;
    restorePrivilege.HighPart = 0;
    if (!IsNtfsFile((const UCHAR *)fileObject)) {
        status = STATUS_INVALID_PARAMETER;              /* as every other file system of Windows XP says */
    } else if (!SeSinglePrivilegeCheck(restorePrivilege, previousMode) ||
               (previousMode != KERNEL_MODE && (handleInformation.GrantedAccess & (FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES)) == 0)) {
        status = STATUS_PRIVILEGE_NOT_HELD;
    } else if (!IsValidShortName(&shortName)) {
        status = STATUS_INVALID_PARAMETER;
    } else {
        MakeCapitals(&shortName);
        status = ChangeShortName(fileObject, &shortName);
    }
    ObfDereferenceObject(fileObject);

    if (NT_SUCCESS(status)) {
        __try {
            ioStatus->Status = status;
            ioStatus->Information = 0;
        } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
            status = (NTSTATUS)_exception_code();
        }
    }
    return status;
}

static NTSTATUS __stdcall SetInformationFile(HANDLE file, IO_STATUS_BLOCK *ioStatus, PVOID information, ULONG length,
                                             ULONG informationClass)
{
    if (informationClass == FILE_SHORT_NAME_INFORMATION_CLASS)
        return SetShortNameOfHandle(file, ioStatus, (const FILE_NAME_TO_SET *)information, length);
    return g_windowsNtSetInformationFile(file, ioStatus, information, length, informationClass);
}

/* DriverEntry (exntos.c): the kernel's own Zw stub has the service's number. */
void ExnStartShortNameRule(void)
{
    ULONG number = ExnKernelServiceNumberOf(L"ZwSetInformationFile", L"NtSetInformationFile", 5 * sizeof(ULONG));
    ULONG serviceCount = 0;
    const UCHAR *argumentBytes = NULL;
    PVOID *serviceTable = ExnKernelServiceTable(&serviceCount, &argumentBytes);

    if (number == EXN_SERVICE_NUMBER_UNKNOWN || InterlockedExchange(&g_ruleInstalled, TRUE)) return;
    KeInitializeMutex(&g_changeMutex, 0);
    g_windowsNtSetInformationFile = (EXN_NT_SET_INFORMATION_FILE)serviceTable[number];
    ExnKeepLoadedUntilRestart();
    ExnStoreIntoReadOnlyKernelWord((volatile ULONG *)&serviceTable[number], (ULONG)(ULONG_PTR)SetInformationFile);
}
