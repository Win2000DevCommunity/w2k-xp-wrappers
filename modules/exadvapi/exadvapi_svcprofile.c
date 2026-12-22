/*===========================================================================
  exadvapi_svcprofile.c -- the profiles of the service accounts LocalService
                           (S-1-5-19) and NetworkService (S-1-5-20) as Windows
                           XP's userenv makes and loads them.

  WHY
  ---
  ExAdvapi gives Windows 2000 the two accounts and mounts their hives itself
  (exadvapi_svcacct.c), from a copy of the Default User hive in the account's
  profile folder. Measured against Windows XP SP3, that left three things
  short of Windows XP's:
    * the security: the profile folder and its files inherited the profiles
      directory's ACL -- every user could read them and the account itself
      could not write in its own profile -- and every key of the hive kept
      the Default User template's ACL, which lets the account only read its
      own HKEY_CURRENT_USER. On Windows XP the folder and the hive belong to
      the account, LocalSystem and the Administrators alone;
    * the folders: only NTUSER.DAT, where Windows XP has the Default User
      profile's system folders (Cookies, History, Temporary Internet Files,
      ...);
    * the per-user classes hive: Windows XP loads UsrClass.dat at
      HKEY_USERS\<SID>_Classes with every profile load, and links the hive's
      Software\Classes to it. Its folder, <Local AppData>\Microsoft\Windows,
      is what makes the account's Local AppData exist -- Windows Presentation
      Foundation's setup (RemoveFontCacheData) asks SHGetFolderPath for the
      LocalService account's CSIDL_LOCAL_APPDATA and failed with
      ERROR_PATH_NOT_FOUND (Error 2004).

  WHAT WINDOWS XP DOES (userenv.dll 5.1.2600.5512, read with its symbols)
  ------------------------------------------------------------------------
  Its Service Control Manager loads the account's profile (LoadUserProfileW,
  lite load) whenever it starts a service as LocalService or NetworkService;
  userenv makes the profile the first time and loads it each time
  (CUserProfile::LoadUserProfileP):
    1. CreateLocalProfileImage -> CreateSecureDirectory: the folder created
       with a DACL of its own -- the account, LocalSystem and Administrators
       FILE_ALL_ACCESS on the folder, and the same three GENERIC_ALL inherited
       by everything below it (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE |
       INHERIT_ONLY_ACE); none of the profiles directory's ACEs;
    2. IssueDefaultProfile -> CopyProfileDirectoryEx(Default User, profile,
       CPD_SYSTEMDIRSONLY | ...): for a lite load only the Default User
       folders carrying FILE_ATTRIBUTE_SYSTEM are copied, with everything
       below them (RecurseDirectory: a folder that is not one is searched for
       system folders, its files left; encrypted folders and reparse points
       skipped); the hive itself is copied from Default User's NTUSER.DAT;
    3. SetupNewHive: SetDefaultUserHiveSecurity -- the account, LocalSystem
       and Administrators KEY_ALL_ACCESS, RESTRICTED KEY_READ, and the four
       inheritable (GENERIC_ALL / GENERIC_READ) -- set on every key of the new
       hive (ApplySecurityToRegistryTree); then SecureUserKey on
       Software\Microsoft\Windows\CurrentVersion\Policies and
       Software\Policies: the same with the account limited to KEY_READ /
       GENERIC_READ;
    4. LoadUserClasses, with every load: CreateClassesFolder (the account's
       CSIDL_LOCAL_APPDATA + "\Microsoft\Windows", created),
       MoveUserClassesBeforeMerge (an NT 4 upgrade's Software\Classes\Clsid
       moved to Explorer\Clsid), CreateClassHive (UsrClass.dat loaded at
       HKEY_USERS\<SID>_Classes; a new one gets the default hive security and
       the hidden attribute), MapUserClassesIntoUserHive (Software\Classes, a
       volatile registry link to \Registry\User\<SID>_Classes).
  (Measured on Windows XP SP3: "LocalService" carries exactly the six folder
  ACEs; HKEY_USERS\S-1-5-19 and every key below it the eight hive ACEs, the
  two policy keys the account's KEY_READ; S-1-5-19_Classes and
  S-1-5-20_Classes loaded, Software\Classes a REG_LINK to them.)

  ON WINDOWS 2000
  ---------------
  The same steps, run by ExMountServiceAccountHives (exadvapi_svcacct.c) when
  it mounts the hives -- at every boot by the ExSvcHost service, and by the
  ExSvcAcctd tool when it is run: ExSvcProfileMakeImage before the hive is
  loaded (steps 1 and 2), ExSvcProfileSetupHive after (step 3),
  ExSvcProfileLoadClasses after that (step 4). The paths come from the
  running system -- the profiles directory and Default User from
  ProfileList, the account's Local AppData from its own hive's User Shell
  Folders -- so every language of Windows 2000 gets its own folder names, as
  from Windows XP's shell. Where the folders the classes
  folder needs are made here rather than by the shell (SHGetFolderPath with
  CSIDL_FLAG_CREATE, as Windows XP's GetFolderPath asks), each one takes the
  attributes of the Default User folder of the same name, which is what the
  shell's folders carry on Windows XP (Local Settings and its Application
  Data hidden).
  A profile an earlier ExWrapper made (its folder without the account's ACE,
  its hive without the account's key ACE) is brought to the same state once:
  the folder's DACL set and inherited by what is in it
  (SetNamedSecurityInfoW), the system folders copied, and the hive's root
  given the hive DACL with the inherited ACEs of every key below it
  recomputed (SetSecurityInfo) -- keys a program gave an ACL of its own keep
  it, where a new hive's keys all get the DACL itself, as Windows XP's do.
  Such a hive has no classes hive yet; if its Software\Classes is a key of
  its own with something in it, that is carried into the new classes hive
  before the link takes the key's place, so no per-user class registration
  is lost. (A hive made new from Default User loses such a key to the link,
  as Windows XP's userenv has it.)
  Windows XP's PatchLocalAppData (writing a Local AppData value an NT 4
  profile lacks) is not needed: a hive made from Default User has the value;
  without one the classes hive is not loaded.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Win32 and native declarations.
---------------------------------------------------------------------------*/
typedef struct _EXSP_FIND_DATA {          /* WIN32_FIND_DATAW */
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD    nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    WCHAR    cFileName[260];
    WCHAR    cAlternateFileName[14];
} EXSP_FIND_DATA;

typedef struct _EXSP_SECURITY_DESCRIPTOR { /* an absolute SECURITY_DESCRIPTOR */
    BYTE  Revision, Sbz1;
    WORD  Control;
    PVOID Owner, Group, Sacl, Dacl;
} EXSP_SECURITY_DESCRIPTOR;

typedef struct _EXSP_SECURITY_ATTRIBUTES {
    DWORD nLength;
    PVOID lpSecurityDescriptor;
    BOOL  bInheritHandle;
} EXSP_SECURITY_ATTRIBUTES;

typedef struct _EXSP_UNICODE_STRING {
    USHORT Length, MaximumLength;
    PWSTR  Buffer;
} EXSP_UNICODE_STRING;

typedef struct _EXSP_OBJECT_ATTRIBUTES {
    ULONG                Length;
    HANDLE               RootDirectory;
    EXSP_UNICODE_STRING *ObjectName;
    ULONG                Attributes;
    PVOID                SecurityDescriptor, SecurityQualityOfService;
} EXSP_OBJECT_ATTRIBUTES;

__declspec(dllimport) HANDLE WINAPI FindFirstFileW(const WCHAR *pattern, EXSP_FIND_DATA *data);
__declspec(dllimport) BOOL   WINAPI FindNextFileW(HANDLE search, EXSP_FIND_DATA *data);
__declspec(dllimport) BOOL   WINAPI FindClose(HANDLE search);
__declspec(dllimport) BOOL   WINAPI CreateDirectoryW(const WCHAR *path, EXSP_SECURITY_ATTRIBUTES *attributes);
__declspec(dllimport) BOOL   WINAPI CopyFileW(const WCHAR *source, const WCHAR *target, BOOL failIfExists);
__declspec(dllimport) DWORD  WINAPI GetFileAttributesW(const WCHAR *path);
__declspec(dllimport) BOOL   WINAPI SetFileAttributesW(const WCHAR *path, DWORD attributes);
__declspec(dllimport) BOOL   WINAPI DeleteFileW(const WCHAR *path);
__declspec(dllimport) DWORD  WINAPI ExpandEnvironmentStringsW(const WCHAR *source, WCHAR *target, DWORD size);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID block);

__declspec(dllimport) BOOL   WINAPI InitializeAcl(PVOID acl, DWORD length, DWORD revision);
__declspec(dllimport) BOOL   WINAPI AddAccessAllowedAce(PVOID acl, DWORD revision, DWORD mask, PVOID sid);
__declspec(dllimport) BOOL   WINAPI GetAce(PVOID acl, DWORD index, PVOID *ace);
__declspec(dllimport) BOOL   WINAPI InitializeSecurityDescriptor(EXSP_SECURITY_DESCRIPTOR *descriptor, DWORD revision);
__declspec(dllimport) BOOL   WINAPI SetSecurityDescriptorDacl(EXSP_SECURITY_DESCRIPTOR *descriptor, BOOL present,
                                                              PVOID dacl, BOOL defaulted);
__declspec(dllimport) BOOL   WINAPI GetSecurityDescriptorDacl(PVOID descriptor, BOOL *present, PVOID *dacl,
                                                              BOOL *defaulted);
__declspec(dllimport) BOOL   WINAPI EqualSid(PVOID first, PVOID second);
__declspec(dllimport) BOOL   WINAPI GetFileSecurityW(const WCHAR *path, DWORD information, PVOID descriptor,
                                                     DWORD length, DWORD *needed);
__declspec(dllimport) DWORD  WINAPI SetNamedSecurityInfoW(WCHAR *name, DWORD objectType, DWORD information,
                                                          PVOID owner, PVOID group, PVOID dacl, PVOID sacl);
__declspec(dllimport) DWORD  WINAPI SetSecurityInfo(HANDLE handle, DWORD objectType, DWORD information,
                                                    PVOID owner, PVOID group, PVOID dacl, PVOID sacl);
__declspec(dllimport) LONG   WINAPI RegOpenKeyExW(HANDLE key, const WCHAR *subKey, DWORD options, DWORD access,
                                                  HANDLE *result);
__declspec(dllimport) LONG   WINAPI RegCreateKeyExW(HANDLE key, const WCHAR *subKey, DWORD reserved, WCHAR *keyClass,
                                                    DWORD options, DWORD access, void *attributes, HANDLE *result,
                                                    DWORD *disposition);
__declspec(dllimport) LONG   WINAPI RegCloseKey(HANDLE key);
__declspec(dllimport) LONG   WINAPI RegEnumKeyExW(HANDLE key, DWORD index, WCHAR *name, DWORD *nameLength,
                                                  DWORD *reserved, WCHAR *keyClass, DWORD *classLength,
                                                  FILETIME *lastWrite);
__declspec(dllimport) LONG   WINAPI RegQueryValueExW(HANDLE key, const WCHAR *name, DWORD *reserved, DWORD *type,
                                                     BYTE *data, DWORD *size);
__declspec(dllimport) LONG   WINAPI RegQueryInfoKeyW(HANDLE key, WCHAR *keyClass, DWORD *classLength,
                                                     DWORD *reserved, DWORD *subKeys, DWORD *maxSubKeyLength,
                                                     DWORD *maxClassLength, DWORD *values, DWORD *maxValueNameLength,
                                                     DWORD *maxValueLength, DWORD *securityLength,
                                                     FILETIME *lastWrite);
__declspec(dllimport) LONG   WINAPI RegDeleteKeyW(HANDLE key, const WCHAR *subKey);
__declspec(dllimport) LONG   WINAPI RegSetKeySecurity(HANDLE key, DWORD information, PVOID descriptor);
__declspec(dllimport) LONG   WINAPI RegGetKeySecurity(HANDLE key, DWORD information, PVOID descriptor, DWORD *length);
__declspec(dllimport) LONG   WINAPI RegLoadKeyW(HANDLE key, const WCHAR *subKey, const WCHAR *file);
__declspec(dllimport) LONG   WINAPI RegUnLoadKeyW(HANDLE key, const WCHAR *subKey);
__declspec(dllimport) LONG   WINAPI RegSaveKeyW(HANDLE key, const WCHAR *file, void *attributes);
__declspec(dllimport) LONG   WINAPI RegRestoreKeyW(HANDLE key, const WCHAR *file, DWORD flags);
__declspec(dllimport) LONG   WINAPI RegFlushKey(HANDLE key);

typedef NTSTATUS (WINAPI *PFN_NtOpenKey)(HANDLE *key, ULONG access, EXSP_OBJECT_ATTRIBUTES *attributes);
typedef NTSTATUS (WINAPI *PFN_NtCreateKey)(HANDLE *key, ULONG access, EXSP_OBJECT_ATTRIBUTES *attributes,
                                           ULONG titleIndex, EXSP_UNICODE_STRING *keyClass, ULONG options,
                                           ULONG *disposition);
typedef NTSTATUS (WINAPI *PFN_NtSetValueKey)(HANDLE key, EXSP_UNICODE_STRING *name, ULONG titleIndex, ULONG type,
                                             PVOID data, ULONG size);
typedef NTSTATUS (WINAPI *PFN_NtDeleteKey)(HANDLE key);
typedef NTSTATUS (WINAPI *PFN_NtClose)(HANDLE handle);

/*---------------------------------------------------------------------------
  Constants (winnt.h, winerror.h, aclapi.h), by their documented values.
---------------------------------------------------------------------------*/
#define EXSP_MAX_PATH                 260
#define EXSP_HKEY_USERS               ((HANDLE)(ULONG_PTR)0x80000003u)
#define EXSP_INVALID_HANDLE           ((HANDLE)(LONG_PTR)-1)
#define EXSP_INVALID_ATTRIBUTES       0xFFFFFFFFu
#define EXSP_ERROR_SUCCESS            0
#define EXSP_ERROR_FILE_NOT_FOUND     2
#define EXSP_ERROR_INSUFFICIENT_BUFFER 122
#define EXSP_ERROR_NO_MORE_ITEMS      259

#define EXSP_FILE_ATTRIBUTE_READONLY      0x0001u
#define EXSP_FILE_ATTRIBUTE_HIDDEN        0x0002u
#define EXSP_FILE_ATTRIBUTE_SYSTEM        0x0004u
#define EXSP_FILE_ATTRIBUTE_DIRECTORY     0x0010u
#define EXSP_FILE_ATTRIBUTE_ARCHIVE       0x0020u
#define EXSP_FILE_ATTRIBUTE_REPARSE_POINT 0x0400u
#define EXSP_FILE_ATTRIBUTE_NOT_INDEXED   0x2000u
#define EXSP_FILE_ATTRIBUTE_ENCRYPTED     0x4000u
/* The attributes a folder made here takes from its Default User twin. */
#define EXSP_FOLDER_ATTRIBUTES_KEPT   (EXSP_FILE_ATTRIBUTE_READONLY | EXSP_FILE_ATTRIBUTE_HIDDEN | \
                                       EXSP_FILE_ATTRIBUTE_SYSTEM | EXSP_FILE_ATTRIBUTE_ARCHIVE | \
                                       EXSP_FILE_ATTRIBUTE_NOT_INDEXED)

#define EXSP_ACL_REVISION             2
#define EXSP_SD_REVISION              1
#define EXSP_ACCESS_ALLOWED_ACE_TYPE  0
#define EXSP_INHERITED_ONLY_FLAGS     0x0Bu       /* OBJECT_INHERIT | CONTAINER_INHERIT | INHERIT_ONLY */
#define EXSP_FILE_ALL_ACCESS          0x001F01FFu
#define EXSP_KEY_ALL_ACCESS           0x000F003Fu
#define EXSP_KEY_READ                 0x00020019u
#define EXSP_KEY_QUERY_VALUE          0x00000001u
#define EXSP_KEY_SECURITY_ACCESS      0x00060008u /* WRITE_DAC | WRITE_OWNER | KEY_ENUMERATE_SUB_KEYS */
#define EXSP_READ_CONTROL             0x00020000u
#define EXSP_GENERIC_READ             0x80000000u
#define EXSP_GENERIC_ALL              0x10000000u
#define EXSP_MAXIMUM_ALLOWED          0x02000000u
#define EXSP_KEY_LINK_ACCESS          0x00000022u /* KEY_SET_VALUE | KEY_CREATE_LINK */
#define EXSP_DACL_INFORMATION         0x00000004u
#define EXSP_PROTECTED_DACL           0x80000000u
#define EXSP_SE_FILE_OBJECT           1
#define EXSP_SE_REGISTRY_KEY          4
#define EXSP_REG_SZ                   1
#define EXSP_REG_EXPAND_SZ            2
#define EXSP_REG_LINK                 6
#define EXSP_REG_OPTION_VOLATILE      0x1u
#define EXSP_REG_OPTION_CREATE_LINK   0x2u
#define EXSP_OBJ_CASE_INSENSITIVE     0x40u
#define EXSP_OBJ_OPENLINK             0x100u
#define EXSP_STATUS_NAME_NOT_FOUND    ((NTSTATUS)0xC0000034)
#define EXSP_NT_SUCCESS(status)       ((NTSTATUS)(status) >= 0)
/* A registry key name is at most 255 characters. */
#define EXSP_KEY_NAME_CHARS           261
/* Folders deeper than this below Default User are not looked into. */
#define EXSP_COPY_DEPTH_LIMIT         24

/* The fixed SIDs of the ACLs. */
static const BYTE kSidLocalSystem[]    = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };                     /* S-1-5-18 */
static const BYTE kSidAdministrators[] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0 };   /* S-1-5-32-544 */
static const BYTE kSidRestricted[]     = { 1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0 };                     /* S-1-5-12 */

/* Names (registry paths and file names are the same on every language of
   Windows; the folder names come from the system). */
static const WCHAR kAllFiles[]         = L"\\*";
static const WCHAR kPathSeparator[]    = L"\\";
static const WCHAR kClassesSuffix[]    = L"_Classes";
static const WCHAR kUsrClassFile[]     = L"\\UsrClass.dat";
static const WCHAR kClassesFolderTail[] = L"\\Microsoft\\Windows";
static const WCHAR kTempClassesHive[]  = L"\\TempClassesHive.dat";
static const WCHAR kSoftwareClasses[]  = L"Software\\Classes";
static const WCHAR kSoftwareClassesClsid[] = L"Software\\Classes\\Clsid";
static const WCHAR kExplorerClsid[]    = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Clsid";
static const WCHAR kUserShellFolders[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders";
static const WCHAR kLocalAppDataValue[] = L"Local AppData";
static const WCHAR kUserProfileVariable[] = L"%USERPROFILE%";
static const WCHAR kRegistryUserPrefix[] = L"\\Registry\\User\\";
static const WCHAR kSymbolicLinkValue[] = L"SymbolicLinkValue";
static const WCHAR kWindowsPoliciesKey[] = L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies";
static const WCHAR kPoliciesKey[]      = L"\\Software\\Policies";

/*---------------------------------------------------------------------------
  Strings.
---------------------------------------------------------------------------*/
static ULONG ExspLength(const WCHAR *text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

/* Append `text` at `length` within `capacity`; FALSE (and nothing changed)
   when it does not fit. */
static BOOL ExspAppend(WCHAR *buffer, ULONG *length, ULONG capacity, const WCHAR *text)
{
    ULONG add = ExspLength(text), i;
    if (*length + add + 1 > capacity) return FALSE;
    for (i = 0; i <= add; i++) buffer[*length + i] = text[i];
    *length += add;
    return TRUE;
}

static WCHAR ExspUpper(WCHAR c) { return (c >= 'a' && c <= 'z') ? (WCHAR)(c - 'a' + 'A') : c; }

static BOOL ExspIsDotEntry(const WCHAR *name)
{
    return name[0] == '.' && (name[1] == 0 || (name[1] == '.' && name[2] == 0));
}

/*---------------------------------------------------------------------------
  Security descriptors.
---------------------------------------------------------------------------*/
/* Room for an ACL of up to eight ACEs over these SIDs (XP's sizing:
   sizeof(ACL) and eight ACCESS_ALLOWED_ACE headers, each SID twice). */
#define EXSP_ACL_BYTES  256

/* XP's ACE flags on an ACE just added: ACE `index` made inherit-only. */
static BOOL ExspAddAce(BYTE *acl, ULONG index, DWORD mask, PVOID sid, BOOL inheritOnly)
{
    BYTE *ace;
    if (!AddAccessAllowedAce(acl, EXSP_ACL_REVISION, mask, sid)) return FALSE;
    if (inheritOnly) {
        if (!GetAce(acl, index, (PVOID *)&ace)) return FALSE;
        ace[1] |= EXSP_INHERITED_ONLY_FLAGS;
    }
    return TRUE;
}

/* CreateSecureDirectory's DACL: the account, LocalSystem, Administrators. */
static BOOL ExspBuildProfileFolderAcl(BYTE *acl, PVOID accountSid)
{
    return InitializeAcl(acl, EXSP_ACL_BYTES, EXSP_ACL_REVISION) &&
           ExspAddAce(acl, 0, EXSP_FILE_ALL_ACCESS, accountSid, FALSE) &&
           ExspAddAce(acl, 1, EXSP_FILE_ALL_ACCESS, (PVOID)kSidLocalSystem, FALSE) &&
           ExspAddAce(acl, 2, EXSP_FILE_ALL_ACCESS, (PVOID)kSidAdministrators, FALSE) &&
           ExspAddAce(acl, 3, EXSP_GENERIC_ALL, accountSid, TRUE) &&
           ExspAddAce(acl, 4, EXSP_GENERIC_ALL, (PVOID)kSidLocalSystem, TRUE) &&
           ExspAddAce(acl, 5, EXSP_GENERIC_ALL, (PVOID)kSidAdministrators, TRUE);
}

/* SetDefaultUserHiveSecurity's DACL, or SecureUserKey's (`policyKey`: the
   account limited to reading). */
static BOOL ExspBuildHiveAcl(BYTE *acl, PVOID accountSid, BOOL policyKey)
{
    DWORD accountMask = policyKey ? EXSP_KEY_READ : EXSP_KEY_ALL_ACCESS;
    DWORD accountInherited = policyKey ? EXSP_GENERIC_READ : EXSP_GENERIC_ALL;
    return InitializeAcl(acl, EXSP_ACL_BYTES, EXSP_ACL_REVISION) &&
           ExspAddAce(acl, 0, accountMask, accountSid, FALSE) &&
           ExspAddAce(acl, 1, EXSP_KEY_ALL_ACCESS, (PVOID)kSidLocalSystem, FALSE) &&
           ExspAddAce(acl, 2, EXSP_KEY_ALL_ACCESS, (PVOID)kSidAdministrators, FALSE) &&
           ExspAddAce(acl, 3, EXSP_KEY_READ, (PVOID)kSidRestricted, FALSE) &&
           ExspAddAce(acl, 4, accountInherited, accountSid, TRUE) &&
           ExspAddAce(acl, 5, EXSP_GENERIC_ALL, (PVOID)kSidLocalSystem, TRUE) &&
           ExspAddAce(acl, 6, EXSP_GENERIC_ALL, (PVOID)kSidAdministrators, TRUE) &&
           ExspAddAce(acl, 7, EXSP_GENERIC_READ, (PVOID)kSidRestricted, TRUE);
}

static BOOL ExspMakeDescriptor(EXSP_SECURITY_DESCRIPTOR *descriptor, BYTE *acl)
{
    return InitializeSecurityDescriptor(descriptor, EXSP_SD_REVISION) &&
           SetSecurityDescriptorDacl(descriptor, TRUE, acl, FALSE);
}

/* Whether a self-relative descriptor's DACL allows anything to `sid` -- the
   mark of a profile folder or hive made under Windows XP's rules. */
static BOOL ExspDescriptorAllowsSid(PVOID descriptor, PVOID sid)
{
    BOOL present = FALSE, defaulted = FALSE;
    PVOID dacl = NULL;
    WORD aceCount, i;

    if (!GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) || !present || dacl == NULL)
        return FALSE;
    aceCount = ((const WORD *)dacl)[2];
    for (i = 0; i < aceCount; i++) {
        BYTE *ace;
        if (!GetAce(dacl, i, (PVOID *)&ace)) break;
        if (ace[0] == EXSP_ACCESS_ALLOWED_ACE_TYPE && EqualSid(ace + 8, sid)) return TRUE;
    }
    return FALSE;
}

static BOOL ExspFolderAllowsSid(const WCHAR *path, PVOID sid)
{
    DWORD needed = 0;
    PVOID descriptor;
    BOOL allows = FALSE;

    GetFileSecurityW(path, EXSP_DACL_INFORMATION, NULL, 0, &needed);
    if (needed == 0) return FALSE;
    descriptor = HeapAlloc(GetProcessHeap(), 0, needed);
    if (descriptor == NULL) return FALSE;
    if (GetFileSecurityW(path, EXSP_DACL_INFORMATION, descriptor, needed, &needed))
        allows = ExspDescriptorAllowsSid(descriptor, sid);
    HeapFree(GetProcessHeap(), 0, descriptor);
    return allows;
}

static BOOL ExspKeyAllowsSid(HANDLE key, PVOID sid)
{
    DWORD needed = 0;
    PVOID descriptor;
    BOOL allows = FALSE;

    if (RegGetKeySecurity(key, EXSP_DACL_INFORMATION, NULL, &needed) != EXSP_ERROR_INSUFFICIENT_BUFFER || needed == 0)
        return FALSE;
    descriptor = HeapAlloc(GetProcessHeap(), 0, needed);
    if (descriptor == NULL) return FALSE;
    if (RegGetKeySecurity(key, EXSP_DACL_INFORMATION, descriptor, &needed) == EXSP_ERROR_SUCCESS)
        allows = ExspDescriptorAllowsSid(descriptor, sid);
    HeapFree(GetProcessHeap(), 0, descriptor);
    return allows;
}

/* ApplySecurityToRegistryTree: the descriptor on the key and on every key
   below it. */
static LONG ExspApplySecurityToRegistryTree(HANDLE key, EXSP_SECURITY_DESCRIPTOR *descriptor)
{
    WCHAR name[EXSP_KEY_NAME_CHARS];
    DWORD index, nameLength;
    LONG result;

    RegSetKeySecurity(key, EXSP_DACL_INFORMATION, descriptor);
    for (index = 0; ; index++) {
        HANDLE subKey = NULL;
        nameLength = EXSP_KEY_NAME_CHARS;
        result = RegEnumKeyExW(key, index, name, &nameLength, NULL, NULL, NULL, NULL);
        if (result != EXSP_ERROR_SUCCESS) break;
        if (RegOpenKeyExW(key, name, 0, EXSP_KEY_SECURITY_ACCESS, &subKey) == EXSP_ERROR_SUCCESS) {
            ExspApplySecurityToRegistryTree(subKey, descriptor);
            RegCloseKey(subKey);
        }
    }
    return result == EXSP_ERROR_NO_MORE_ITEMS ? EXSP_ERROR_SUCCESS : result;
}

/*---------------------------------------------------------------------------
  Folders.
---------------------------------------------------------------------------*/
/* TRUE for a non-empty path naming a folder that exists. */
static BOOL ExspIsExistingFolder(const WCHAR *path)
{
    DWORD attributes;
    if (path == NULL || path[0] == 0) return FALSE;
    attributes = GetFileAttributesW(path);
    return attributes != EXSP_INVALID_ATTRIBUTES && (attributes & EXSP_FILE_ATTRIBUTE_DIRECTORY) != 0;
}

/* The folders of `target` below its first `rootLength` characters that do
   not exist yet, made one by one; with a `templateRoot` (Default User), each
   one takes the attributes of the folder at the same place below it, when
   there is one. */
static void ExspCreateFolderChain(WCHAR *target, ULONG rootLength, const WCHAR *templateRoot)
{
    WCHAR templatePath[EXSP_MAX_PATH];
    ULONG templateRootLength = templateRoot != NULL ? ExspLength(templateRoot) : 0;
    ULONG length = ExspLength(target), position;

    for (position = rootLength + 1; position <= length; position++) {
        WCHAR saved = target[position];
        if (saved != '\\' && saved != 0) continue;
        target[position] = 0;
        if (GetFileAttributesW(target) == EXSP_INVALID_ATTRIBUTES && CreateDirectoryW(target, NULL)) {
            ULONG relative = position - rootLength, i;
            if (templateRoot != NULL && templateRootLength + relative + 1 <= EXSP_MAX_PATH) {
                DWORD templateAttributes;
                for (i = 0; i < templateRootLength; i++) templatePath[i] = templateRoot[i];
                for (i = 0; i < relative; i++) templatePath[templateRootLength + i] = target[rootLength + i];
                templatePath[templateRootLength + relative] = 0;
                templateAttributes = GetFileAttributesW(templatePath);
                if (templateAttributes != EXSP_INVALID_ATTRIBUTES &&
                    (templateAttributes & EXSP_FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                    (templateAttributes & EXSP_FOLDER_ATTRIBUTES_KEPT) != 0)
                    SetFileAttributesW(target, templateAttributes & EXSP_FOLDER_ATTRIBUTES_KEPT);
            }
        }
        target[position] = saved;
    }
}

/* RecurseDirectory with CPD_SYSTEMDIRSONLY: below `source` (a Default User
   folder) the folders marked System are copied to `target` with everything
   below them; elsewhere only folders are looked into. Files already in the
   profile are kept; copy errors are passed over (CPD_IGNORECOPYERRORS). */
static void ExspCopySystemFolders(WCHAR *source, ULONG sourceLength, WCHAR *target, ULONG targetLength,
                                  ULONG targetRootLength, const WCHAR *templateRoot, BOOL insideSystemFolder,
                                  ULONG depth)
{
    EXSP_FIND_DATA found;
    HANDLE search;
    ULONG patternLength = sourceLength;

    if (depth > EXSP_COPY_DEPTH_LIMIT) return;
    if (!ExspAppend(source, &patternLength, EXSP_MAX_PATH, kAllFiles)) return;
    search = FindFirstFileW(source, &found);
    source[sourceLength] = 0;
    if (search == EXSP_INVALID_HANDLE) return;
    do {
        ULONG childSource = sourceLength, childTarget = targetLength;
        DWORD attributes = found.dwFileAttributes;
        BOOL isFolder = (attributes & EXSP_FILE_ATTRIBUTE_DIRECTORY) != 0;

        if (ExspIsDotEntry(found.cFileName)) continue;
        if (!ExspAppend(source, &childSource, EXSP_MAX_PATH, kPathSeparator) ||
            !ExspAppend(source, &childSource, EXSP_MAX_PATH, found.cFileName) ||
            !ExspAppend(target, &childTarget, EXSP_MAX_PATH, kPathSeparator) ||
            !ExspAppend(target, &childTarget, EXSP_MAX_PATH, found.cFileName)) {
            source[sourceLength] = 0;
            target[targetLength] = 0;
            continue;
        }
        if (isFolder) {
            if ((attributes & EXSP_FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
                if (insideSystemFolder) {
                    ExspCreateFolderChain(target, targetRootLength, templateRoot);
                    ExspCopySystemFolders(source, childSource, target, childTarget, targetRootLength,
                                          templateRoot, TRUE, depth + 1);
                } else if ((attributes & EXSP_FILE_ATTRIBUTE_ENCRYPTED) == 0) {
                    BOOL systemFolder = (attributes & EXSP_FILE_ATTRIBUTE_SYSTEM) != 0;
                    if (systemFolder) ExspCreateFolderChain(target, targetRootLength, templateRoot);
                    ExspCopySystemFolders(source, childSource, target, childTarget, targetRootLength,
                                          templateRoot, systemFolder, depth + 1);
                }
            }
        } else if (insideSystemFolder) {
            CopyFileW(source, target, TRUE);
        }
        source[sourceLength] = 0;
        target[targetLength] = 0;
    } while (FindNextFileW(search, &found));
    FindClose(search);
}

/*---------------------------------------------------------------------------
  ExSvcProfileMakeImage: steps 1 and 2 -- CreateLocalProfileImage and the
  lite load's IssueDefaultProfile -- for a profile folder that does not yet
  exist, or one an earlier ExWrapper made without the account's ACE.
---------------------------------------------------------------------------*/
void ExSvcProfileMakeImage(PVOID accountSid, const WCHAR *profileFolder, const WCHAR *defaultUserFolder)
{
    WCHAR source[EXSP_MAX_PATH], target[EXSP_MAX_PATH];
    BYTE acl[EXSP_ACL_BYTES];
    EXSP_SECURITY_DESCRIPTOR descriptor;
    EXSP_SECURITY_ATTRIBUTES securityAttributes;
    ULONG sourceLength = 0, targetLength = 0;

    if (profileFolder == NULL || profileFolder[0] == 0) return;
    if (!ExspBuildProfileFolderAcl(acl, accountSid) || !ExspMakeDescriptor(&descriptor, acl)) return;
    if (!ExspAppend(target, &targetLength, EXSP_MAX_PATH, profileFolder)) return;

    if (GetFileAttributesW(target) == EXSP_INVALID_ATTRIBUTES) {
        /* CreateSecureDirectory: the folder with its own DACL */
        securityAttributes.nLength = sizeof(securityAttributes);
        securityAttributes.lpSecurityDescriptor = &descriptor;
        securityAttributes.bInheritHandle = FALSE;
        if (!CreateDirectoryW(target, &securityAttributes)) return;
    } else if (ExspFolderAllowsSid(target, accountSid)) {
        return;                                     /* made under Windows XP's rules already */
    } else {
        /* a folder an earlier ExWrapper made: the DACL Windows XP gives it,
           inherited by what is in it -- the profiles directory's ACEs no
           longer reach it */
        SetNamedSecurityInfoW(target, EXSP_SE_FILE_OBJECT, EXSP_DACL_INFORMATION | EXSP_PROTECTED_DACL,
                              NULL, NULL, acl, NULL);
    }

    /* IssueDefaultProfile: Default User's system folders -- only from a
       Default User folder that exists (an empty path would name the root of
       the current drive) */
    if (!ExspIsExistingFolder(defaultUserFolder)) return;
    if (!ExspAppend(source, &sourceLength, EXSP_MAX_PATH, defaultUserFolder)) return;
    ExspCopySystemFolders(source, sourceLength, target, targetLength, targetLength, defaultUserFolder, FALSE, 0);
}

/*---------------------------------------------------------------------------
  ExSvcProfileSetupHive: step 3 -- SetupNewHive -- for the mounted hive at
  HKEY_USERS\<sidString>.
---------------------------------------------------------------------------*/
static void ExspSecureUserKey(PVOID accountSid, const WCHAR *sidString, const WCHAR *subKeyTail)
{
    WCHAR path[EXSP_MAX_PATH];
    BYTE acl[EXSP_ACL_BYTES];
    EXSP_SECURITY_DESCRIPTOR descriptor;
    HANDLE key = NULL;
    DWORD disposition = 0;
    ULONG length = 0;

    if (!ExspAppend(path, &length, EXSP_MAX_PATH, sidString) ||
        !ExspAppend(path, &length, EXSP_MAX_PATH, subKeyTail))
        return;
    if (!ExspBuildHiveAcl(acl, accountSid, TRUE) || !ExspMakeDescriptor(&descriptor, acl)) return;
    if (RegCreateKeyExW(EXSP_HKEY_USERS, path, 0, NULL, 0, EXSP_KEY_SECURITY_ACCESS, NULL, &key, &disposition)
        != EXSP_ERROR_SUCCESS)
        return;
    ExspApplySecurityToRegistryTree(key, &descriptor);
    RegCloseKey(key);
}

void ExSvcProfileSetupHive(PVOID accountSid, const WCHAR *sidString, BOOL newHive)
{
    BYTE acl[EXSP_ACL_BYTES];
    EXSP_SECURITY_DESCRIPTOR descriptor;
    HANDLE root = NULL;

    if (RegOpenKeyExW(EXSP_HKEY_USERS, sidString, 0, EXSP_KEY_SECURITY_ACCESS | EXSP_READ_CONTROL | EXSP_KEY_QUERY_VALUE,
                      &root) != EXSP_ERROR_SUCCESS)
        return;
    if (!newHive && ExspKeyAllowsSid(root, accountSid)) {
        RegCloseKey(root);                          /* set up under Windows XP's rules already */
        return;
    }
    if (ExspBuildHiveAcl(acl, accountSid, FALSE) && ExspMakeDescriptor(&descriptor, acl)) {
        if (newHive) {
            /* SetDefaultUserHiveSecurity over the new hive */
            ExspApplySecurityToRegistryTree(root, &descriptor);
        } else {
            /* a hive an earlier ExWrapper made: the root's DACL, and the
               inherited ACEs of every key below it recomputed */
            SetSecurityInfo(root, EXSP_SE_REGISTRY_KEY, EXSP_DACL_INFORMATION | EXSP_PROTECTED_DACL, NULL, NULL,
                            acl, NULL);
        }
        ExspSecureUserKey(accountSid, sidString, kWindowsPoliciesKey);
        ExspSecureUserKey(accountSid, sidString, kPoliciesKey);
        RegFlushKey(root);
    }
    RegCloseKey(root);
}

/*---------------------------------------------------------------------------
  Step 4 -- LoadUserClasses.
---------------------------------------------------------------------------*/
/* The account's CSIDL_LOCAL_APPDATA from its hive's User Shell Folders,
   %USERPROFILE% being the account's profile folder. */
static BOOL ExspLocalAppDataFolder(HANDLE hiveRoot, const WCHAR *profileFolder, WCHAR *folder, ULONG capacity)
{
    WCHAR raw[EXSP_MAX_PATH], substituted[EXSP_MAX_PATH];
    HANDLE key = NULL;
    DWORD type = 0, size = sizeof(raw) - sizeof(WCHAR);
    ULONG variableLength = ExspLength(kUserProfileVariable), length = 0, i;
    LONG result;

    if (RegOpenKeyExW(hiveRoot, kUserShellFolders, 0, EXSP_KEY_QUERY_VALUE, &key) != EXSP_ERROR_SUCCESS) return FALSE;
    result = RegQueryValueExW(key, kLocalAppDataValue, NULL, &type, (BYTE *)raw, &size);
    RegCloseKey(key);
    if (result != EXSP_ERROR_SUCCESS || (type != EXSP_REG_SZ && type != EXSP_REG_EXPAND_SZ)) return FALSE;
    raw[size / sizeof(WCHAR)] = 0;

    /* %USERPROFILE% (any case) -> the profile folder */
    substituted[0] = 0;
    for (i = 0; raw[i] != 0; ) {
        ULONG k = 0;
        while (k < variableLength && raw[i + k] != 0 && ExspUpper(raw[i + k]) == kUserProfileVariable[k]) k++;
        if (k == variableLength) {
            if (!ExspAppend(substituted, &length, EXSP_MAX_PATH, profileFolder)) return FALSE;
            i += variableLength;
        } else {
            if (length + 2 > EXSP_MAX_PATH) return FALSE;
            substituted[length++] = raw[i++];
            substituted[length] = 0;
        }
    }
    /* any other variable (%SystemDrive%, ...) as the system has it */
    size = ExpandEnvironmentStringsW(substituted, folder, capacity);
    if (size == 0 || size > capacity) return FALSE;
    length = ExspLength(folder);
    while (length > 0 && folder[length - 1] == '\\') folder[--length] = 0;
    return length > 0;
}

/* RegDelnode: a key and every key below it. */
static LONG ExspDeleteKeyTree(HANDLE parent, const WCHAR *subKey)
{
    WCHAR name[EXSP_KEY_NAME_CHARS];
    HANDLE key = NULL;
    DWORD nameLength;
    LONG result = RegOpenKeyExW(parent, subKey, 0, EXSP_KEY_ALL_ACCESS, &key);

    if (result != EXSP_ERROR_SUCCESS) return result;
    for (;;) {
        nameLength = EXSP_KEY_NAME_CHARS;
        if (RegEnumKeyExW(key, 0, name, &nameLength, NULL, NULL, NULL, NULL) != EXSP_ERROR_SUCCESS) break;
        if (ExspDeleteKeyTree(key, name) != EXSP_ERROR_SUCCESS) break;
    }
    RegCloseKey(key);
    return RegDeleteKeyW(parent, subKey);
}

/* MoveUserClassesBeforeMerge: an NT 4 profile's Software\Classes\Clsid
   moved to Explorer\Clsid, unless that already has keys. */
static void ExspMoveUserClassesBeforeMerge(HANDLE hiveRoot, const WCHAR *classesFolder)
{
    WCHAR tempHive[EXSP_MAX_PATH];
    HANDLE classesClsid = NULL, explorerClsid = NULL;
    DWORD subKeys = 0, disposition = 0;
    ULONG length = 0;

    if (RegOpenKeyExW(hiveRoot, kSoftwareClassesClsid, 0, EXSP_KEY_ALL_ACCESS, &classesClsid) != EXSP_ERROR_SUCCESS)
        return;
    if (RegQueryInfoKeyW(classesClsid, NULL, NULL, NULL, &subKeys, NULL, NULL, NULL, NULL, NULL, NULL, NULL)
            != EXSP_ERROR_SUCCESS || subKeys == 0)
        goto done;
    if (RegOpenKeyExW(hiveRoot, kExplorerClsid, 0, EXSP_KEY_ALL_ACCESS, &explorerClsid) == EXSP_ERROR_SUCCESS) {
        DWORD explorerSubKeys = 0;
        RegQueryInfoKeyW(explorerClsid, NULL, NULL, NULL, &explorerSubKeys, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        RegCloseKey(explorerClsid);
        explorerClsid = NULL;
        if (explorerSubKeys != 0) goto done;
    }
    if (!ExspAppend(tempHive, &length, EXSP_MAX_PATH, classesFolder) ||
        !ExspAppend(tempHive, &length, EXSP_MAX_PATH, kTempClassesHive))
        goto done;
    DeleteFileW(tempHive);
    if (RegSaveKeyW(classesClsid, tempHive, NULL) == EXSP_ERROR_SUCCESS &&
        RegCreateKeyExW(hiveRoot, kExplorerClsid, 0, NULL, 0, EXSP_KEY_ALL_ACCESS, NULL, &explorerClsid, &disposition)
            == EXSP_ERROR_SUCCESS) {
        RegRestoreKeyW(explorerClsid, tempHive, 0);
        RegCloseKey(explorerClsid);
    }
    DeleteFileW(tempHive);
done:
    RegCloseKey(classesClsid);
}

/* A hive an earlier ExWrapper mounted had no classes hive: its
   Software\Classes, when it has one, is a key of its own. Before that key
   gives way to the link (MapUserClassesIntoUserHive deletes it), what is in it
   is carried into the account's new classes hive -- where Windows XP keeps a
   profile's per-user classes -- so nothing a program registered there is
   lost (as Windows XP's userenv carries an NT 4 profile's
   Software\Classes\Clsid over, MoveUserClassesBeforeMerge). Saved to a file
   in the classes folder and restored onto the new hive's root (the only
   handle to it open: NtRestoreKey refuses a hive root another handle holds);
   the caller then gives every key the hive's security. */
static void ExspCarryClassesIntoNewHive(HANDLE hiveRoot, const WCHAR *classesKeyName, const WCHAR *classesFolder)
{
    WCHAR tempHive[EXSP_MAX_PATH];
    HANDLE userClasses = NULL, classesRoot = NULL;
    DWORD subKeys = 0, values = 0;
    ULONG length = 0;

    /* a link left from an earlier load names no loaded hive now: it does not open */
    if (RegOpenKeyExW(hiveRoot, kSoftwareClasses, 0, EXSP_KEY_READ, &userClasses) != EXSP_ERROR_SUCCESS) return;
    if (RegQueryInfoKeyW(userClasses, NULL, NULL, NULL, &subKeys, NULL, NULL, &values, NULL, NULL, NULL, NULL)
            != EXSP_ERROR_SUCCESS || (subKeys == 0 && values == 0) ||
        !ExspAppend(tempHive, &length, EXSP_MAX_PATH, classesFolder) ||
        !ExspAppend(tempHive, &length, EXSP_MAX_PATH, kTempClassesHive) ||
        RegOpenKeyExW(EXSP_HKEY_USERS, classesKeyName, 0, EXSP_KEY_ALL_ACCESS, &classesRoot) != EXSP_ERROR_SUCCESS) {
        RegCloseKey(userClasses);
        return;
    }
    DeleteFileW(tempHive);
    if (RegSaveKeyW(userClasses, tempHive, NULL) == EXSP_ERROR_SUCCESS)    /* SeBackupPrivilege: the caller's */
        RegRestoreKeyW(classesRoot, tempHive, 0);                         /* SeRestorePrivilege: the caller's */
    DeleteFileW(tempHive);
    RegCloseKey(classesRoot);
    RegCloseKey(userClasses);
}

/* CreateRegLink / DeleteRegLink: a registry link key's own key, through
   ntdll (OBJ_OPENLINK). */
static void ExspInitString(EXSP_UNICODE_STRING *string, const WCHAR *text)
{
    ULONG length = ExspLength(text);
    string->Buffer = (PWSTR)text;
    string->Length = (USHORT)(length * sizeof(WCHAR));
    string->MaximumLength = (USHORT)((length + 1) * sizeof(WCHAR));
}

static void ExspLinkAttributes(EXSP_OBJECT_ATTRIBUTES *attributes, HANDLE root, EXSP_UNICODE_STRING *name)
{
    attributes->Length = sizeof(*attributes);
    attributes->RootDirectory = root;
    attributes->ObjectName = name;
    attributes->Attributes = EXSP_OBJ_OPENLINK | EXSP_OBJ_CASE_INSENSITIVE;
    attributes->SecurityDescriptor = NULL;
    attributes->SecurityQualityOfService = NULL;
}

/* 0 when the link (or a key without subkeys) was deleted, a status when not
   (STATUS_OBJECT_NAME_NOT_FOUND when there is none). */
static NTSTATUS ExspDeleteRegLink(HANDLE root, const WCHAR *name)
{
    PFN_NtOpenKey openKey = (PFN_NtOpenKey)ExCoreGetNtRoutine("NtOpenKey");
    PFN_NtDeleteKey deleteKey = (PFN_NtDeleteKey)ExCoreGetNtRoutine("NtDeleteKey");
    PFN_NtClose close = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    EXSP_UNICODE_STRING keyName;
    EXSP_OBJECT_ATTRIBUTES attributes;
    HANDLE key = NULL;
    NTSTATUS status;

    if (openKey == NULL || deleteKey == NULL || close == NULL) return EXSP_STATUS_NAME_NOT_FOUND;
    ExspInitString(&keyName, name);
    ExspLinkAttributes(&attributes, root, &keyName);
    status = openKey(&key, EXSP_MAXIMUM_ALLOWED, &attributes);
    if (!EXSP_NT_SUCCESS(status)) return status;
    status = deleteKey(key);
    close(key);
    return status;
}

static BOOL ExspCreateRegLink(HANDLE root, const WCHAR *name, const WCHAR *target)
{
    PFN_NtOpenKey openKey = (PFN_NtOpenKey)ExCoreGetNtRoutine("NtOpenKey");
    PFN_NtCreateKey createKey = (PFN_NtCreateKey)ExCoreGetNtRoutine("NtCreateKey");
    PFN_NtSetValueKey setValue = (PFN_NtSetValueKey)ExCoreGetNtRoutine("NtSetValueKey");
    PFN_NtClose close = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    EXSP_UNICODE_STRING keyName, valueName, targetName;
    EXSP_OBJECT_ATTRIBUTES attributes;
    HANDLE key = NULL;
    ULONG disposition = 0;
    NTSTATUS status;

    if (openKey == NULL || createKey == NULL || setValue == NULL || close == NULL) return FALSE;
    ExspInitString(&keyName, name);
    ExspInitString(&valueName, kSymbolicLinkValue);
    ExspInitString(&targetName, target);
    ExspLinkAttributes(&attributes, root, &keyName);
    status = openKey(&key, EXSP_MAXIMUM_ALLOWED, &attributes);
    if (status == EXSP_STATUS_NAME_NOT_FOUND)
        status = createKey(&key, EXSP_KEY_LINK_ACCESS, &attributes, 0, NULL,
                           EXSP_REG_OPTION_CREATE_LINK | EXSP_REG_OPTION_VOLATILE, &disposition);
    if (!EXSP_NT_SUCCESS(status)) return FALSE;
    /* the target without its terminator, as Windows XP writes it */
    status = setValue(key, &valueName, 0, EXSP_REG_LINK, targetName.Buffer, targetName.Length);
    close(key);
    return EXSP_NT_SUCCESS(status);
}

/* MapUserClassesIntoUserHive: Software\Classes, a link to the classes hive. */
static void ExspMapUserClassesIntoUserHive(HANDLE hiveRoot, const WCHAR *sidString)
{
    WCHAR target[EXSP_MAX_PATH];
    ULONG length = 0;
    NTSTATUS status;

    if (!ExspAppend(target, &length, EXSP_MAX_PATH, kRegistryUserPrefix) ||
        !ExspAppend(target, &length, EXSP_MAX_PATH, sidString) ||
        !ExspAppend(target, &length, EXSP_MAX_PATH, kClassesSuffix))
        return;
    /* the link, or a key of that name: gone (a key's subkeys with it) */
    status = ExspDeleteRegLink(hiveRoot, kSoftwareClasses);
    if (!EXSP_NT_SUCCESS(status) && status != EXSP_STATUS_NAME_NOT_FOUND) {
        LONG result = ExspDeleteKeyTree(hiveRoot, kSoftwareClasses);
        if (result != EXSP_ERROR_SUCCESS && result != EXSP_ERROR_FILE_NOT_FOUND) return;
    }
    ExspCreateRegLink(hiveRoot, kSoftwareClasses, target);
}

void ExSvcProfileLoadClasses(PVOID accountSid, const WCHAR *sidString, const WCHAR *profileFolder,
                             const WCHAR *defaultUserFolder, BOOL earlierHive)
{
    WCHAR classesKey[64], folder[EXSP_MAX_PATH], hiveFile[EXSP_MAX_PATH];
    HANDLE hiveRoot = NULL, classesRoot = NULL;
    ULONG keyLength = 0, folderLength, fileLength = 0, profileLength = ExspLength(profileFolder);
    BOOL existed;

    if (!ExspAppend(classesKey, &keyLength, 64, sidString) || !ExspAppend(classesKey, &keyLength, 64, kClassesSuffix))
        return;
    if (RegOpenKeyExW(EXSP_HKEY_USERS, classesKey, 0, EXSP_KEY_QUERY_VALUE, &classesRoot) == EXSP_ERROR_SUCCESS) {
        RegCloseKey(classesRoot);                   /* loaded already */
        return;
    }
    if (RegOpenKeyExW(EXSP_HKEY_USERS, sidString, 0, EXSP_KEY_ALL_ACCESS, &hiveRoot) != EXSP_ERROR_SUCCESS) return;

    /* CreateClassesFolder: <Local AppData>\Microsoft\Windows */
    if (!ExspLocalAppDataFolder(hiveRoot, profileFolder, folder, EXSP_MAX_PATH)) goto done;
    folderLength = ExspLength(folder);
    if (!ExspAppend(folder, &folderLength, EXSP_MAX_PATH, kClassesFolderTail)) goto done;
    {
        /* below the profile folder, each made folder takes its Default User
           twin's attributes; a Local AppData outside the profile is made as is */
        ULONG i;
        BOOL insideProfile = folderLength > profileLength && folder[profileLength] == '\\';
        for (i = 0; insideProfile && i < profileLength; i++)
            if (ExspUpper(folder[i]) != ExspUpper(profileFolder[i])) insideProfile = FALSE;
        if (insideProfile) {
            ExspCreateFolderChain(folder, profileLength,
                                  ExspIsExistingFolder(defaultUserFolder) ? defaultUserFolder : NULL);
        } else {
            ULONG root = 0;
            while (root < folderLength && folder[root] != '\\') root++;   /* the drive */
            ExspCreateFolderChain(folder, root, NULL);
        }
    }
    if (GetFileAttributesW(folder) == EXSP_INVALID_ATTRIBUTES) goto done;

    ExspMoveUserClassesBeforeMerge(hiveRoot, folder);

    /* CreateClassHive: UsrClass.dat at HKEY_USERS\<SID>_Classes */
    if (!ExspAppend(hiveFile, &fileLength, EXSP_MAX_PATH, folder) ||
        !ExspAppend(hiveFile, &fileLength, EXSP_MAX_PATH, kUsrClassFile))
        goto done;
    existed = GetFileAttributesW(hiveFile) != EXSP_INVALID_ATTRIBUTES;
    if (RegLoadKeyW(EXSP_HKEY_USERS, classesKey, hiveFile) != EXSP_ERROR_SUCCESS) goto done;
    /* A hive made new from Default User loses a Software\Classes key of its
       own to the link, as on Windows XP; one an earlier ExWrapper made keeps
       what is in it. The carry restores onto the new hive's root, which the
       registry refuses (access denied) while any other handle to that root
       is open -- so it comes before the root is opened for its security. */
    if (!existed && earlierHive) ExspCarryClassesIntoNewHive(hiveRoot, classesKey, folder);
    if (RegOpenKeyExW(EXSP_HKEY_USERS, classesKey, 0, EXSP_KEY_SECURITY_ACCESS, &classesRoot) != EXSP_ERROR_SUCCESS) {
        RegUnLoadKeyW(EXSP_HKEY_USERS, classesKey);
        goto done;
    }
    if (!existed) {
        BYTE acl[EXSP_ACL_BYTES];
        EXSP_SECURITY_DESCRIPTOR descriptor;
        if (ExspBuildHiveAcl(acl, accountSid, FALSE) && ExspMakeDescriptor(&descriptor, acl))
            ExspApplySecurityToRegistryTree(classesRoot, &descriptor);
        SetFileAttributesW(hiveFile, EXSP_FILE_ATTRIBUTE_HIDDEN);
    }
    RegCloseKey(classesRoot);

    ExspMapUserClassesIntoUserHive(hiveRoot, sidString);
done:
    RegCloseKey(hiveRoot);
}
