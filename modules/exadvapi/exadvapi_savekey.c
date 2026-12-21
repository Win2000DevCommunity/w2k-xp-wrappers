/*===========================================================================
  exadvapi_savekey.c -- Windows XP's RegSaveKeyExW / RegSaveKeyExA: save a
                        registry key and its subkeys to a hive file, in a
                        format the caller names.

  WHAT WINDOWS XP DOES (advapi32 and ntoskrnl 5.1.2600.5512, read with their
  symbols):

    RegSaveKeyExW(hKey, lpFile, lpSecurityAttributes, Flags)       77E3601E
      HKEY_PERFORMANCE_DATA: ERROR_INVALID_HANDLE. The predefined keys are
      mapped to real handles (MapPredefinedHandle; one it cannot map:
      ERROR_INVALID_HANDLE). The file name becomes a counted string
      (RtlInitUnicodeStringEx: a name longer than 32,766 characters is
      ERROR_FILENAME_EXCED_RANGE), the security attributes their RPC form.
      A key of another machine (the handle's bit 0, RegConnectRegistry) goes
      to that machine's registry server; this machine's key to
    LocalBaseRegSaveKeyEx                                           77E3C6F3
      NULL key, NULL or odd-length name, security attributes without a valid
      security descriptor: ERROR_INVALID_PARAMETER. The DOS path becomes an NT
      path (RtlDosPathNameToNtPathName_U, relative to its directory handle
      when it has one) and the file is CREATED -- NtCreateFile(GENERIC_WRITE |
      SYNCHRONIZE, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_CREATE,
      FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT), the caller's
      security descriptor on it; an existing file is ERROR_ALREADY_EXISTS. A
      merged HKEY_CLASSES_ROOT view (the handle's bit 1) is then
      ERROR_INVALID_PARAMETER, every other key goes to
    NtSaveKeyEx(KeyHandle, FileHandle, Format)                      00577E7D
      without SeBackupPrivilege: STATUS_PRIVILEGE_NOT_HELD; a format other
      than REG_STANDARD_FORMAT (1), REG_LATEST_FORMAT (2) and
      REG_NO_COMPRESSION (4): STATUS_INVALID_PARAMETER. Formats 1 and 2 save
      the key with CmSaveKey -- hive version 1.3 and 1.5 (Windows XP's own);
      format 4 is CmDumpKey (0057E625): the master hive (\REGISTRY,
      \REGISTRY\MACHINE, \REGISTRY\USER and keys created directly in them)
      STATUS_ACCESS_DENIED, a key that is not the root of its hive
      STATUS_INVALID_PARAMETER, otherwise the hive is written as it is in
      memory, without compacting it.
      The file stays when the save fails, as the caller created it.

  WHAT WINDOWS 2000 HAS. RegSaveKeyW / RegSaveKeyA, whose local path is
  LocalBaseRegSaveKeyEx without the format -- the same mapping, the same file
  creation, then NtSaveKey: the privilege check and CmSaveKey writing hive
  version 1.3, the only format Windows 2000's kernel writes and reads. It has
  no NtSaveKeyEx, no hive version 1.5 and no uncompressed save.

  WHAT EXWRAPPER DOES (the augmented advapi32 forwards both names here):
    * REG_STANDARD_FORMAT and REG_LATEST_FORMAT go through Windows 2000's own
      RegSaveKeyW / RegSaveKeyA: everything Windows XP does before the save,
      done by the same code, and the hive written in the newest format this
      kernel has, 1.3 -- which is Windows XP's REG_STANDARD_FORMAT. (A 1.5
      hive could not be loaded by Windows 2000.) Not a merged class key
      (HKEY_CLASSES_ROOT and the keys opened under it): Windows 2000's
      RegSaveKey -- like Windows XP's -- saves the merged view with
      NtSaveMergedKeys, Windows XP's RegSaveKeyEx refuses it after creating
      the file; such a key takes the path below.
    * REG_NO_COMPRESSION and any other format follow Windows XP's path up to
      the kernel and then do what NtSaveKeyEx does, in its order: the file is
      created as LocalBaseRegSaveKeyEx creates it, a merged class key
      refused, SeBackupPrivilege checked on the caller's effective token
      (the thread's impersonation token, else the process token), the format
      checked; for REG_NO_COMPRESSION the key is placed as CmDumpKey places
      it -- from its full name, read from the key itself, against the kernel's
      own list of loaded hives (HKLM\SYSTEM\CurrentControlSet\Control\hivelist,
      whose value names are the hives' mount points): the root of a hive is
      saved, a key under a hive root is STATUS_INVALID_PARAMETER, a key under
      none is in the master hive, STATUS_ACCESS_DENIED. The root of a hive is
      then saved with NtSaveKey: the same keys and values, the file compacted
      (Windows 2000's kernel has no uncompressed save -- the flag asks for
      speed, not for a different hive).
    * A key of another machine is saved by that machine's registry server
      through Windows 2000's remote call (BaseRegSaveKey, the one every
      Windows 2000 and XP server answers) for the three formats; another
      format is refused here with ERROR_INVALID_PARAMETER.

  Languages and paths: nothing here is localized or assumes a drive or a
  Windows folder name; the hive list is the kernel's own.
===========================================================================*/
#include "excore.h"

typedef HANDLE HKEY;

/*---------------------------------------------------------------------------
  Constants (winreg.h, winnt.h, ntstatus.h)
---------------------------------------------------------------------------*/
#define EXA_HKEY_CLASSES_ROOT       ((ULONG_PTR)0x80000000)
#define EXA_HKEY_CURRENT_USER       ((ULONG_PTR)0x80000001)
#define EXA_HKEY_LOCAL_MACHINE      ((ULONG_PTR)0x80000002)
#define EXA_HKEY_USERS              ((ULONG_PTR)0x80000003)
#define EXA_HKEY_PERFORMANCE_DATA   ((ULONG_PTR)0x80000004)
#define EXA_HKEY_CURRENT_CONFIG     ((ULONG_PTR)0x80000005)
#define EXA_PREDEFINED_KEY_FIRST    EXA_HKEY_CLASSES_ROOT
#define EXA_PREDEFINED_KEY_LAST     ((ULONG_PTR)0x80000FFF)

#define REG_STANDARD_FORMAT_        1
#define REG_LATEST_FORMAT_          2
#define REG_NO_COMPRESSION_         4

/* How advapi32 tags a key handle -- Windows 2000 and XP alike (NT handles
   are multiples of 4, so the two low bits are free for it). */
#define EXA_REMOTE_KEY_TAG          0x1   /* a key of another machine            */
#define EXA_MERGED_CLASS_KEY_TAG    0x2   /* a merged HKEY_CLASSES_ROOT view      */

#define EXA_STATUS_SUCCESS              ((NTSTATUS)0x00000000L)
#define EXA_STATUS_BUFFER_OVERFLOW      ((NTSTATUS)0x80000005L)
#define EXA_STATUS_INVALID_PARAMETER    ((NTSTATUS)0xC000000DL)
#define EXA_STATUS_ACCESS_DENIED        ((NTSTATUS)0xC0000022L)
#define EXA_STATUS_PRIVILEGE_NOT_HELD   ((NTSTATUS)0xC0000061L)
#define EXA_STATUS_NAME_TOO_LONG        ((NTSTATUS)0xC0000106L)
#define EXA_STATUS_NO_MEMORY            ((NTSTATUS)0xC0000017L)

#define EXA_ERROR_INVALID_HANDLE        6
#define EXA_ERROR_INVALID_PARAMETER     87

/* NtCreateFile, as LocalBaseRegSaveKeyEx calls it */
#define EXA_GENERIC_WRITE               0x40000000
#define EXA_SYNCHRONIZE                 0x00100000
#define EXA_FILE_ATTRIBUTE_NORMAL       0x00000080
#define EXA_FILE_SHARE_READ             0x00000001
#define EXA_FILE_CREATE                 0x00000002
#define EXA_FILE_SYNCHRONOUS_IO_NONALERT 0x00000020
#define EXA_FILE_OPEN_FOR_BACKUP_INTENT 0x00004000
#define EXA_OBJ_CASE_INSENSITIVE        0x00000040

/* the key names and rights this file opens */
#define EXA_MAXIMUM_ALLOWED             0x02000000
#define EXA_KEY_READ                    0x00020019
#define EXA_TOKEN_QUERY                 0x0008
#define EXA_SE_BACKUP_PRIVILEGE         17      /* SE_BACKUP_PRIVILEGE's LUID (low part) */
#define EXA_PRIVILEGE_SET_ALL_NECESSARY 1
#define EXA_ERROR_NO_TOKEN              1008
#define EXA_ERROR_NO_MORE_ITEMS         259
#define EXA_ERROR_MORE_DATA             234
#define EXA_OBJECT_NAME_INFORMATION     1       /* OBJECT_INFORMATION_CLASS ObjectNameInformation */

/* The longest name a counted string holds: 0xFFFE bytes, the terminator
   included (RtlInitUnicodeStringEx). */
#define EXA_MAXIMUM_COUNTED_NAME_BYTES  0xFFFC
/* Windows XP's RegSaveKeyExA converts into the thread's static Unicode
   string: 261 characters with the terminator (TEB.StaticUnicodeBuffer). */
#define EXA_STATIC_UNICODE_CHARACTERS   261

/*---------------------------------------------------------------------------
  NT structures
---------------------------------------------------------------------------*/
typedef struct _EXA_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} EXA_UNICODE_STRING;

typedef struct _EXA_ANSI_STRING {
    USHORT Length;
    USHORT MaximumLength;
    CHAR  *Buffer;
} EXA_ANSI_STRING;

typedef struct _EXA_OBJECT_ATTRIBUTES {
    ULONG               Length;
    HANDLE              RootDirectory;
    EXA_UNICODE_STRING *ObjectName;
    ULONG               Attributes;
    PVOID               SecurityDescriptor;
    PVOID               SecurityQualityOfService;
} EXA_OBJECT_ATTRIBUTES;

typedef struct _EXA_IO_STATUS_BLOCK {
    NTSTATUS  Status;
    ULONG_PTR Information;
} EXA_IO_STATUS_BLOCK;

/* RtlDosPathNameToNtPathName_U's relative name: the name below a directory
   the process has open (the current directory), and that directory's handle.
   Windows 2000's form is 12 bytes, Windows XP's 16 (a reference after them);
   the room for the larger one is given. */
typedef struct _EXA_RELATIVE_NAME {
    EXA_UNICODE_STRING RelativeName;
    HANDLE             ContainingDirectory;
    PVOID              CurrentDirectoryReference;
} EXA_RELATIVE_NAME;

typedef struct _EXA_SECURITY_ATTRIBUTES {
    DWORD nLength;
    PVOID lpSecurityDescriptor;
    BOOL  bInheritHandle;
} EXA_SECURITY_ATTRIBUTES;

typedef struct _EXA_PRIVILEGE_SET_ONE {
    DWORD PrivilegeCount;
    DWORD Control;
    DWORD LuidLowPart;
    LONG  LuidHighPart;
    DWORD Attributes;
} EXA_PRIVILEGE_SET_ONE;

/*---------------------------------------------------------------------------
  ntdll routines (the machine's own, found by name)
---------------------------------------------------------------------------*/
typedef BOOLEAN  (WINAPI *PFN_RtlDosPathNameToNtPathName_U)(const WCHAR *, EXA_UNICODE_STRING *, const WCHAR **,
                                                            EXA_RELATIVE_NAME *);
typedef NTSTATUS (WINAPI *PFN_NtCreateFile)(HANDLE *, ULONG, EXA_OBJECT_ATTRIBUTES *, EXA_IO_STATUS_BLOCK *,
                                            PVOID, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *PFN_NtSaveKey)(HANDLE, HANDLE);
typedef NTSTATUS (WINAPI *PFN_NtClose)(HANDLE);
typedef NTSTATUS (WINAPI *PFN_NtOpenKey)(HANDLE *, ULONG, EXA_OBJECT_ATTRIBUTES *);
typedef NTSTATUS (WINAPI *PFN_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, ULONG *);
typedef BOOLEAN  (WINAPI *PFN_RtlFreeHeap)(HANDLE, ULONG, PVOID);
typedef BOOLEAN  (WINAPI *PFN_RtlValidSecurityDescriptor)(PVOID);
typedef NTSTATUS (WINAPI *PFN_RtlAnsiStringToUnicodeString)(EXA_UNICODE_STRING *, EXA_ANSI_STRING *, BOOLEAN);
typedef ULONG    (WINAPI *PFN_RtlNtStatusToDosError)(NTSTATUS);

/*---------------------------------------------------------------------------
  advapi32 and kernel32 (Windows 2000's own)
---------------------------------------------------------------------------*/
__declspec(dllimport) LONG   WINAPI RegSaveKeyW(HKEY key, LPCWSTR file, PVOID securityAttributes);
__declspec(dllimport) LONG   WINAPI RegSaveKeyA(HKEY key, LPCSTR file, PVOID securityAttributes);
__declspec(dllimport) LONG   WINAPI RegOpenCurrentUser(DWORD access, HKEY *result);
__declspec(dllimport) LONG   WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *result);
__declspec(dllimport) LONG   WINAPI RegEnumValueW(HKEY key, DWORD index, LPWSTR name, DWORD *nameCharacters,
                                                  DWORD *reserved, DWORD *type, BYTE *data, DWORD *dataBytes);
__declspec(dllimport) LONG   WINAPI RegCloseKey(HKEY key);
__declspec(dllimport) BOOL   WINAPI OpenThreadToken(HANDLE thread, DWORD access, BOOL openAsSelf, HANDLE *token);
__declspec(dllimport) BOOL   WINAPI OpenProcessToken(HANDLE process, DWORD access, HANDLE *token);
__declspec(dllimport) BOOL   WINAPI PrivilegeCheck(HANDLE token, EXA_PRIVILEGE_SET_ONE *privileges, BOOL *result);
__declspec(dllimport) HANDLE WINAPI GetCurrentThread(void);
__declspec(dllimport) HANDLE WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID block);

/*---------------------------------------------------------------------------
  Small helpers
---------------------------------------------------------------------------*/
static ULONG ExaStatusToError(NTSTATUS status)
{
    PFN_RtlNtStatusToDosError toDosError = (PFN_RtlNtStatusToDosError)ExCoreGetNtRoutine("RtlNtStatusToDosError");
    return toDosError != NULL ? toDosError(status) : (ULONG)EXA_ERROR_INVALID_PARAMETER;
}

static BOOL ExaIsPredefinedKey(HKEY key)
{
    ULONG_PTR value = (ULONG_PTR)key;
    return value >= EXA_PREDEFINED_KEY_FIRST && value <= EXA_PREDEFINED_KEY_LAST;
}

static WCHAR ExaUpcaseAscii(WCHAR character)
{
    return (character >= L'a' && character <= L'z') ? (WCHAR)(character - (L'a' - L'A')) : character;
}

/* Compare `length` characters of two key names without regard to case. The
   names compared here are the kernel's own spellings of its key paths and of
   the hive mount points it lists, which differ only in ASCII case. */
static BOOL ExaNamesEqual(const WCHAR *first, const WCHAR *second, ULONG length)
{
    ULONG index;
    for (index = 0; index < length; index++)
        if (ExaUpcaseAscii(first[index]) != ExaUpcaseAscii(second[index]))
            return FALSE;
    return TRUE;
}

/*---------------------------------------------------------------------------
  The key to save, as MapPredefinedHandle gives it: a real handle (opened
  here for a predefined key, closed by the caller when *opened is TRUE).
  HKEY_CLASSES_ROOT is the merged class view (Windows 2000's and XP's
  OpenClassesRoot tag it), which the save refuses after creating the file.
---------------------------------------------------------------------------*/
static NTSTATUS ExaOpenNamedKey(const WCHAR *ntName, HKEY *key)
{
    PFN_NtOpenKey openKey = (PFN_NtOpenKey)ExCoreGetNtRoutine("NtOpenKey");
    EXA_UNICODE_STRING name;
    EXA_OBJECT_ATTRIBUTES attributes;
    ULONG length = 0;

    if (openKey == NULL) return EXA_STATUS_INVALID_PARAMETER;
    while (ntName[length] != 0) length++;
    name.Length = (USHORT)(length * sizeof(WCHAR));
    name.MaximumLength = (USHORT)(name.Length + sizeof(WCHAR));
    name.Buffer = (WCHAR *)ntName;
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &name;
    attributes.Attributes = EXA_OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    return openKey((HANDLE *)key, EXA_MAXIMUM_ALLOWED, &attributes);
}

static LONG ExaMapKeyForSave(HKEY key, HKEY *mapped, BOOL *opened)
{
    *mapped = key;
    *opened = FALSE;
    if (!ExaIsPredefinedKey(key))
        return 0;
    switch ((ULONG_PTR)key) {
    case EXA_HKEY_CLASSES_ROOT:
        /* the merged view: refused by the save, never opened for it */
        *mapped = (HKEY)(ULONG_PTR)EXA_MERGED_CLASS_KEY_TAG;
        return 0;
    case EXA_HKEY_CURRENT_USER:
        if (RegOpenCurrentUser(EXA_MAXIMUM_ALLOWED, mapped) != 0) return EXA_ERROR_INVALID_HANDLE;
        break;
    case EXA_HKEY_LOCAL_MACHINE:
        if (ExaOpenNamedKey(L"\\Registry\\Machine", mapped) < 0) return EXA_ERROR_INVALID_HANDLE;
        break;
    case EXA_HKEY_USERS:
        if (ExaOpenNamedKey(L"\\Registry\\User", mapped) < 0) return EXA_ERROR_INVALID_HANDLE;
        break;
    case EXA_HKEY_CURRENT_CONFIG:
        if (ExaOpenNamedKey(L"\\Registry\\Machine\\System\\CurrentControlSet\\Hardware Profiles\\Current",
                            mapped) < 0)
            return EXA_ERROR_INVALID_HANDLE;
        break;
    default:
        return EXA_ERROR_INVALID_HANDLE;       /* no other predefined key has a hive to save */
    }
    *opened = TRUE;
    return 0;
}

/*---------------------------------------------------------------------------
  SeSinglePrivilegeCheck(SeBackupPrivilege, UserMode) as the caller sees it:
  the privilege enabled in the effective token -- the thread's impersonation
  token when it has one, else the process token.
---------------------------------------------------------------------------*/
static BOOL ExaBackupPrivilegeHeld(void)
{
    HANDLE token = NULL;
    EXA_PRIVILEGE_SET_ONE privileges;
    BOOL held = FALSE;

    if (!OpenThreadToken(GetCurrentThread(), EXA_TOKEN_QUERY, TRUE, &token)) {
        if (GetLastError() != EXA_ERROR_NO_TOKEN) return FALSE;
        if (!OpenProcessToken(GetCurrentProcess(), EXA_TOKEN_QUERY, &token)) return FALSE;
    }
    privileges.PrivilegeCount = 1;
    privileges.Control = EXA_PRIVILEGE_SET_ALL_NECESSARY;
    privileges.LuidLowPart = EXA_SE_BACKUP_PRIVILEGE;
    privileges.LuidHighPart = 0;
    privileges.Attributes = 0;
    if (!PrivilegeCheck(token, &privileges, &held)) held = FALSE;
    CloseHandle(token);
    return held;
}

/*---------------------------------------------------------------------------
  Where CmDumpKey places a key: the root of a hive (saved), under a hive
  root (STATUS_INVALID_PARAMETER) or in the master hive
  (STATUS_ACCESS_DENIED). The key's full name comes from the key itself
  (NtQueryObject), the hives' mount points from the kernel's hive list.
---------------------------------------------------------------------------*/
static NTSTATUS ExaPlaceKeyForUncompressedSave(HKEY key)
{
    PFN_NtQueryObject queryObject = (PFN_NtQueryObject)ExCoreGetNtRoutine("NtQueryObject");
    HANDLE heap = GetProcessHeap();
    ULONG nameBufferBytes = 0x1000, returned = 0;
    EXA_UNICODE_STRING *keyName;
    HKEY hiveList;
    WCHAR mountPoint[512];
    DWORD index, mountPointCharacters;
    NTSTATUS placement = EXA_STATUS_ACCESS_DENIED;      /* under no hive: the master hive */
    ULONG keyNameCharacters;

    if (queryObject == NULL) return EXA_STATUS_INVALID_PARAMETER;
    keyName = (EXA_UNICODE_STRING *)HeapAlloc(heap, 0, nameBufferBytes);
    if (keyName == NULL) return EXA_STATUS_NO_MEMORY;
    if (queryObject((HANDLE)key, EXA_OBJECT_NAME_INFORMATION, keyName, nameBufferBytes, &returned) < 0 ||
        keyName->Buffer == NULL) {
        HeapFree(heap, 0, keyName);
        return EXA_STATUS_INVALID_PARAMETER;
    }
    keyNameCharacters = keyName->Length / sizeof(WCHAR);

    if (RegOpenKeyExW((HKEY)(ULONG_PTR)EXA_HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\hivelist",
                      0, EXA_KEY_READ, &hiveList) != 0) {
        HeapFree(heap, 0, keyName);
        return EXA_STATUS_INVALID_PARAMETER;
    }
    for (index = 0;; index++) {
        LONG result;
        mountPointCharacters = sizeof(mountPoint) / sizeof(mountPoint[0]);
        result = RegEnumValueW(hiveList, index, mountPoint, &mountPointCharacters, NULL, NULL, NULL, NULL);
        if (result == EXA_ERROR_NO_MORE_ITEMS) break;
        if (result == EXA_ERROR_MORE_DATA) continue;      /* no mount point is that long */
        if (result != 0) break;
        if (mountPointCharacters == keyNameCharacters &&
            ExaNamesEqual(mountPoint, keyName->Buffer, keyNameCharacters)) {
            placement = EXA_STATUS_SUCCESS;                /* the root of this hive */
            break;
        }
        if (keyNameCharacters > mountPointCharacters && keyName->Buffer[mountPointCharacters] == L'\\' &&
            ExaNamesEqual(mountPoint, keyName->Buffer, mountPointCharacters))
            placement = EXA_STATUS_INVALID_PARAMETER;      /* inside this hive, not its root */
    }
    RegCloseKey(hiveList);
    HeapFree(heap, 0, keyName);
    return placement;
}

/*---------------------------------------------------------------------------
  Windows XP's LocalBaseRegSaveKeyEx with NtSaveKeyEx's checks, for the
  formats Windows 2000's own RegSaveKey path does not cover. `fileName` is
  the counted name as RegSaveKeyExW passes it: its Length counts the
  terminator (XP's client adds it, the local side takes it off again).
---------------------------------------------------------------------------*/
static LONG ExaLocalSaveKeyEx(HKEY key, EXA_UNICODE_STRING *fileName,
                              const EXA_SECURITY_ATTRIBUTES *securityAttributes, DWORD format)
{
    PFN_RtlDosPathNameToNtPathName_U toNtPath =
        (PFN_RtlDosPathNameToNtPathName_U)ExCoreGetNtRoutine("RtlDosPathNameToNtPathName_U");
    PFN_NtCreateFile createFile = (PFN_NtCreateFile)ExCoreGetNtRoutine("NtCreateFile");
    PFN_NtSaveKey saveKey = (PFN_NtSaveKey)ExCoreGetNtRoutine("NtSaveKey");
    PFN_NtClose closeHandle = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    PFN_RtlFreeHeap freeHeap = (PFN_RtlFreeHeap)ExCoreGetNtRoutine("RtlFreeHeap");
    PFN_RtlValidSecurityDescriptor validDescriptor =
        (PFN_RtlValidSecurityDescriptor)ExCoreGetNtRoutine("RtlValidSecurityDescriptor");
    EXA_UNICODE_STRING ntName, *nameToOpen;
    EXA_RELATIVE_NAME relativeName;
    EXA_OBJECT_ATTRIBUTES attributes;
    EXA_IO_STATUS_BLOCK ioStatus;
    HANDLE file = NULL;
    NTSTATUS status;
    WCHAR *ntNameBuffer;

    if (toNtPath == NULL || createFile == NULL || saveKey == NULL || closeHandle == NULL || freeHeap == NULL ||
        validDescriptor == NULL)
        return EXA_ERROR_INVALID_PARAMETER;
    if (key == NULL || fileName == NULL || fileName->Buffer == NULL || (fileName->Length & 1) != 0)
        return EXA_ERROR_INVALID_PARAMETER;
    if (fileName->Length > 0) fileName->Length -= sizeof(WCHAR);    /* the terminator off again */
    if (securityAttributes != NULL &&
        (securityAttributes->lpSecurityDescriptor == NULL ||
         !validDescriptor(securityAttributes->lpSecurityDescriptor)))
        return EXA_ERROR_INVALID_PARAMETER;

    relativeName.RelativeName.Length = 0;
    relativeName.RelativeName.MaximumLength = 0;
    relativeName.RelativeName.Buffer = NULL;
    relativeName.ContainingDirectory = NULL;
    relativeName.CurrentDirectoryReference = NULL;
    if (!toNtPath(fileName->Buffer, &ntName, NULL, &relativeName))
        return EXA_ERROR_INVALID_PARAMETER;
    ntNameBuffer = ntName.Buffer;
    nameToOpen = &ntName;
    attributes.RootDirectory = NULL;
    if (relativeName.RelativeName.Length != 0) {
        nameToOpen = &relativeName.RelativeName;
        attributes.RootDirectory = relativeName.ContainingDirectory;
    }
    attributes.Length = sizeof(attributes);
    attributes.ObjectName = nameToOpen;
    attributes.Attributes = EXA_OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor = securityAttributes != NULL ? securityAttributes->lpSecurityDescriptor : NULL;
    attributes.SecurityQualityOfService = NULL;
    status = createFile(&file, EXA_GENERIC_WRITE | EXA_SYNCHRONIZE, &attributes, &ioStatus, NULL,
                        EXA_FILE_ATTRIBUTE_NORMAL, EXA_FILE_SHARE_READ, EXA_FILE_CREATE,
                        EXA_FILE_SYNCHRONOUS_IO_NONALERT | EXA_FILE_OPEN_FOR_BACKUP_INTENT, NULL, 0);
    freeHeap(GetProcessHeap(), 0, ntNameBuffer);
    if (status < 0)
        return (LONG)ExaStatusToError(status);

    /* NtSaveKeyEx's checks, in its order, then the save (the file stays when
       a check fails, as on Windows XP) */
    if (((ULONG_PTR)key & EXA_MERGED_CLASS_KEY_TAG) != 0)
        status = EXA_STATUS_INVALID_PARAMETER;
    else if (!ExaBackupPrivilegeHeld())
        status = EXA_STATUS_PRIVILEGE_NOT_HELD;
    else if (format != REG_STANDARD_FORMAT_ && format != REG_LATEST_FORMAT_ && format != REG_NO_COMPRESSION_)
        status = EXA_STATUS_INVALID_PARAMETER;
    else {
        status = EXA_STATUS_SUCCESS;
        if (format == REG_NO_COMPRESSION_)
            status = ExaPlaceKeyForUncompressedSave(key);
        if (status >= 0)
            status = saveKey((HANDLE)key, file);
    }
    closeHandle(file);
    return (LONG)ExaStatusToError(status);
}

/*---------------------------------------------------------------------------
  The format-independent half of Windows XP's client, for the paths this file
  handles itself: the key mapped, the name and security attributes checked,
  this machine's key saved by ExaLocalSaveKeyEx.
---------------------------------------------------------------------------*/
static LONG ExaSaveKeyExWithName(HKEY key, EXA_UNICODE_STRING *fileName,
                                 const EXA_SECURITY_ATTRIBUTES *securityAttributes, DWORD format)
{
    HKEY mapped;
    BOOL opened;
    LONG result;

    if (((ULONG_PTR)key & EXA_REMOTE_KEY_TAG) != 0 && !ExaIsPredefinedKey(key))
        return EXA_ERROR_INVALID_PARAMETER;               /* another machine: see the file's notes */
    result = ExaMapKeyForSave(key, &mapped, &opened);
    if (result != 0) return result;
    result = ExaLocalSaveKeyEx(mapped, fileName, securityAttributes, format);
    if (opened) RegCloseKey(mapped);
    return result;
}

/* Whether Windows 2000's own RegSaveKeyW / RegSaveKeyA does for this key and
   format what Windows XP's RegSaveKeyEx does. Not for a merged class key
   (HKEY_CLASSES_ROOT, or a key opened under it): Windows 2000's save writes
   the merged view (NtSaveMergedKeys, as Windows XP's RegSaveKey does too),
   where Windows XP's RegSaveKeyEx creates the file and refuses the key with
   ERROR_INVALID_PARAMETER -- this file's path. */
static BOOL ExaFormatIsSavedByRegSaveKey(HKEY key, DWORD format)
{
    BOOL predefined = ExaIsPredefinedKey(key);
    BOOL remote = !predefined && ((ULONG_PTR)key & EXA_REMOTE_KEY_TAG) != 0;
    BOOL mergedClasses = predefined ? ((ULONG_PTR)key == EXA_HKEY_CLASSES_ROOT)
                                    : (((ULONG_PTR)key & EXA_MERGED_CLASS_KEY_TAG) != 0);

    if (mergedClasses && !remote)
        return FALSE;
    if (format == REG_STANDARD_FORMAT_ || format == REG_LATEST_FORMAT_)
        return TRUE;
    /* a key of another machine: its server saves it in the format it writes */
    return format == REG_NO_COMPRESSION_ && remote;
}

/*===========================================================================
  RegSaveKeyExW
===========================================================================*/
LONG WINAPI ExAdvapiRegSaveKeyExW(HKEY key, LPCWSTR file, PVOID securityAttributes, DWORD format)
{
    EXA_UNICODE_STRING fileName;
    ULONG nameCharacters = 0;

    if ((ULONG_PTR)key == EXA_HKEY_PERFORMANCE_DATA)
        return EXA_ERROR_INVALID_HANDLE;
    if (ExaFormatIsSavedByRegSaveKey(key, format))
        return RegSaveKeyW(key, file, securityAttributes);

    /* RtlInitUnicodeStringEx, then the terminator counted as the client does */
    fileName.Buffer = (WCHAR *)file;
    fileName.Length = fileName.MaximumLength = 0;
    if (file != NULL) {
        while (file[nameCharacters] != 0) nameCharacters++;
        if (nameCharacters * sizeof(WCHAR) > EXA_MAXIMUM_COUNTED_NAME_BYTES)
            return (LONG)ExaStatusToError(EXA_STATUS_NAME_TOO_LONG);
        fileName.Length = (USHORT)(nameCharacters * sizeof(WCHAR));
        fileName.MaximumLength = (USHORT)(fileName.Length + sizeof(WCHAR));
    }
    if (fileName.Length > 0) fileName.Length += sizeof(WCHAR);
    return ExaSaveKeyExWithName(key, &fileName, (const EXA_SECURITY_ATTRIBUTES *)securityAttributes, format);
}

/*===========================================================================
  RegSaveKeyExA -- Windows XP's (77E35F29): the same, with the file name
  converted from the ANSI code page (RtlAnsiStringToUnicodeString, always
  ANSI whatever SetFileApisToOEM chose) into a buffer of the thread's static
  string's size -- a longer name fails as XP's does (STATUS_BUFFER_OVERFLOW,
  ERROR_MORE_DATA).
===========================================================================*/
LONG WINAPI ExAdvapiRegSaveKeyExA(HKEY key, LPCSTR file, PVOID securityAttributes, DWORD format)
{
    PFN_RtlAnsiStringToUnicodeString ansiToUnicode =
        (PFN_RtlAnsiStringToUnicodeString)ExCoreGetNtRoutine("RtlAnsiStringToUnicodeString");
    WCHAR converted[EXA_STATIC_UNICODE_CHARACTERS];
    EXA_UNICODE_STRING fileName;
    EXA_ANSI_STRING ansiName;
    NTSTATUS status;
    ULONG length = 0;

    if ((ULONG_PTR)key == EXA_HKEY_PERFORMANCE_DATA)
        return EXA_ERROR_INVALID_HANDLE;
    if (ExaFormatIsSavedByRegSaveKey(key, format))
        return RegSaveKeyA(key, file, securityAttributes);
    if (ansiToUnicode == NULL)
        return EXA_ERROR_INVALID_PARAMETER;

    /* RtlInitAnsiString (a NULL name is an empty one), then the conversion */
    if (file != NULL) while (file[length] != 0) length++;
    if (length > 0xFFFE) length = 0xFFFE;
    ansiName.Buffer = (CHAR *)file;
    ansiName.Length = (USHORT)length;
    ansiName.MaximumLength = (USHORT)(file != NULL ? length + 1 : 0);
    fileName.Buffer = converted;
    fileName.Length = 0;
    fileName.MaximumLength = (USHORT)sizeof(converted);
    status = ansiToUnicode(&fileName, &ansiName, FALSE);
    if (status < 0 || status == EXA_STATUS_BUFFER_OVERFLOW)
        return (LONG)ExaStatusToError(status);
    if (fileName.Length > 0) fileName.Length += sizeof(WCHAR);
    return ExaSaveKeyExWithName(key, &fileName, (const EXA_SECURITY_ATTRIBUTES *)securityAttributes, format);
}
