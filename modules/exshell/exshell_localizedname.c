/*===========================================================================
  exshell_localizedname.c -- Windows XP's SHSetLocalizedName.

  SHSetLocalizedName(path, resource module, resource ID) gives a file or a
  folder a display name taken from a string resource ("@module,-ID"), so a
  program -- typically an installer -- can show the user a translated name
  while the item keeps its file-system name. It is Windows XP's (shell32
  6.00.2900.5512, exported by name, ordinal 334); Windows 2000's shell32 does
  not have it, and its folder objects do not know the "@module,-ID" names
  either, so the whole of XP's path is reproduced here.

  How Windows XP does it (shell32 SP3, reverse engineered with its symbols):

    SHSetLocalizedName (0x7CA2164C)
      * COM for the calling thread (_SHCoInitialize: apartment, else free
        threading, both with OLE1 DDE disabled);
      * the desktop folder parses the path into an absolute item ID list, and
        SHBindToParent gives the item's parent folder and its last ID;
      * the module's short path (GetShortPathNameW) when there is one, then the
        name "@<module>,<-ID>" (wnsprintfW, room for the path plus 14);
      * the parent folder's IShellFolder::SetNameOf(NULL, item, name,
        SHGDN_NORMAL, NULL); its result is the function's.

    CFSFolder::SetNameOf (0x7CA21791), the file-system folder's, for such a
    name: CFSFolder::_SetLocalizedDisplayName first (0x7CA21876):
      * a name that starts with '@' and loads (SHLoadIndirectString) goes into
        desktop.ini -- a file's into its folder's, section
        [LocalizedFileNames], under the file's name; a folder's into its own,
        [.ShellClassInfo] LocalizedResourceName. _SetFolderString
        (0x7CA21952) writes it: _GetIniPath (0x7C9F06E3) creates a missing
        desktop.ini (hidden and system, CREATE_NEW) and marks the folder a
        system folder (PathMakeSystemFolderW) -- for a network path it does
        not look whether the file is there when the "UseDesktopIniCache"
        policy (restriction 0x41000005) is set -- and shlwapi ordinal 474
        writes the value (WritePrivateProfileStringW, or shlwapi's UTF-7
        writer for a key that starts with '@');
      * a name that does not load is kept per user when the item already has
        a localized name: in HKCU\Software\Microsoft\Windows\Shell\
        LocalizedResourceName, under the item's resource name (SKSetValueW,
        shlwapi ordinal 517) -- the name XP's Explorer then shows instead of
        the resource's. An item that has none gives E_FAIL. The resource name
        is the one XP's folder put into the item's ID when it parsed the path
        (CFSFolder::_GetItemExStrings, 0x7C9ED757, through _CreateIDList):
        a system folder's own LocalizedResourceName (none for a personalized
        folder, whose desktop.ini names an owner), any other item's entry in
        the [LocalizedFileNames] of a folder that is a system folder (read-only
        or system attribute) with such a section; environment variables
        expanded, a name in shell32.dll shortened to "@shell32.dll,..."
        (_CopyResource), and the text kept in the ANSI code page in the ID;
      * the item is announced changed (SHCNE_UPDATEITEM, SHCNF_FLUSH);
      * when that fails, SetNameOf looks at the resource index after the comma
        (PathParseIconLocationW on the name with its blanks removed): for
        index 0 it renames the item to the text before the comma, as for any
        new name (the item's hidden extension kept, SHRenameFileEx with no
        window, which shows no message and asks nothing); otherwise the
        failure stands.

  On Windows 2000 the parent folder's own SetNameOf would rename the item to
  the "@..." text, and its rename opens a message box even without a window,
  so for an item of a file-system folder all of the above runs here instead,
  on the paths Windows 2000's shell gives (the item's and its folder's, by
  SHGetPathFromIDListW), with the same shlwapi functions Windows XP's shell32
  calls (Internet Explorer 6's shlwapi, which ExWrapper's setup requires, has
  each at XP's number). An item of any other folder (a drive under My
  Computer, a namespace extension's item) goes to its folder's SetNameOf with
  the name, as on Windows XP. Three answers come from Windows 2000's shell:
  whether the item's extension is hidden (the file-system folder's rule,
  which it applies to the item's in-folder name -- the same settings and
  type flags as XP's), the name check of PathCleanupSpec, and the rename
  itself (SHFileOperationW); for a network folder the desktop.ini existence
  check does not ask the folder's network provider (Windows 2000's shell does
  not give it). Windows 2000's Explorer does not read LocalizedFileNames or
  LocalizedResourceName (its shell32 has neither name): the setting is kept
  as Windows XP keeps it, and Explorer goes on showing the item's own name.

  Every path is the one the shell and the item give, and every text the
  system shows comes from the system's own resources; nothing is assumed
  about the Windows directory, the system drive or the language of the
  system.
===========================================================================*/
#include "exshell_internal.h"

/*---------------------------------------------------------------------------
  Windows 2000 entry points this file uses: the import libraries of the
  module's link set (kernel32, ole32, user32), the rest from the mapped
  shell32 and shlwapi (exshell.c).
---------------------------------------------------------------------------*/
__declspec(dllimport) HRESULT WINAPI CoInitializeEx(void *reserved, DWORD concurrencyModel);
__declspec(dllimport) VOID    WINAPI CoUninitialize(void);
__declspec(dllimport) DWORD   WINAPI GetShortPathNameW(LPCWSTR longPath, LPWSTR shortPath, DWORD characters);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID memory);
__declspec(dllimport) int     WINAPI lstrlenW(LPCWSTR text);
__declspec(dllimport) int     WINAPI lstrlenA(const char *text);
__declspec(dllimport) int     WINAPI lstrcmpW(LPCWSTR left, LPCWSTR right);
__declspec(dllimport) int     WINAPI lstrcmpiW(LPCWSTR left, LPCWSTR right);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR path);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD share, void *security,
                                                 DWORD disposition, DWORD attributes, HANDLE templateFile);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI GetPrivateProfileSectionW(LPCWSTR section, LPWSTR buffer, DWORD characters,
                                                               LPCWSTR fileName);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) int     WINAPI LoadStringW(HMODULE module, UINT id, LPWSTR buffer, int characters);

/* WIN32_FIND_DATAW, for the item's 8.3 name. */
typedef struct _EX_WIN32_FIND_DATAW {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime;
    FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime;
    DWORD    nFileSizeHigh;
    DWORD    nFileSizeLow;
    DWORD    dwReserved0;
    DWORD    dwReserved1;
    WCHAR    cFileName[260];
    WCHAR    cAlternateFileName[14];
} EX_WIN32_FIND_DATAW;
__declspec(dllimport) HANDLE  WINAPI FindFirstFileW(LPCWSTR pattern, EX_WIN32_FIND_DATAW *findData);
__declspec(dllimport) BOOL    WINAPI FindClose(HANDLE find);

/* SHFILEOPSTRUCTW (shellapi.h), for the rename. */
typedef struct _EX_SHFILEOPSTRUCTW {
    HANDLE  hwnd;
    UINT    wFunc;
    LPCWSTR pFrom;
    LPCWSTR pTo;
    WORD    fFlags;
    BOOL    fAnyOperationsAborted;
    PVOID   hNameMappings;
    LPCWSTR lpszProgressTitle;
} EX_SHFILEOPSTRUCTW;

typedef HRESULT (WINAPI *PFN_SHLoadIndirectString)(LPCWSTR source, LPWSTR buffer, UINT characters, void **reserved);
typedef int     (__cdecl *PFN_wnsprintfW)(LPWSTR buffer, int characters, LPCWSTR format, ...);
typedef LPWSTR  (WINAPI *PFN_PathCombineW)(LPWSTR destination, LPCWSTR directory, LPCWSTR file);
typedef BOOL    (WINAPI *PFN_PathIsNetworkPathW)(LPCWSTR path);
typedef BOOL    (WINAPI *PFN_PathFileExistsW)(LPCWSTR path);
typedef BOOL    (WINAPI *PFN_PathMakeSystemFolderW)(LPCWSTR path);
typedef void    (WINAPI *PFN_PathRemoveBlanksW)(LPWSTR path);
typedef int     (WINAPI *PFN_PathParseIconLocationW)(LPWSTR location);
typedef LPWSTR  (WINAPI *PFN_PathFindFileNameW)(LPCWSTR path);
typedef LPWSTR  (WINAPI *PFN_PathFindExtensionW)(LPCWSTR path);
typedef void    (WINAPI *PFN_PathRemoveExtensionW)(LPWSTR path);
typedef LPWSTR  (WINAPI *PFN_StrStrIW)(LPCWSTR text, LPCWSTR search);
typedef LPWSTR  (WINAPI *PFN_StrChrW)(LPCWSTR text, WCHAR character);
typedef LPWSTR  (WINAPI *PFN_StrCpyNW)(LPWSTR destination, LPCWSTR source, int characters);
typedef LPWSTR  (WINAPI *PFN_StrCatBuffW)(LPWSTR destination, LPCWSTR source, int characters);
typedef int     (WINAPI *PFN_StrCmpCW)(LPCWSTR left, LPCWSTR right);
typedef HRESULT (WINAPI *PFN_StrRetToBufW)(EXSH_STRRET *strret, LPCITEMIDLIST item, LPWSTR buffer, UINT characters);
typedef HRESULT (WINAPI *PFN_ShlwapiDllGetVersion)(void *versionInformation);
typedef BOOL    (WINAPI *PFN_SHGetPathFromIDListW)(LPCITEMIDLIST pidl, LPWSTR path);
typedef VOID    (WINAPI *PFN_SHChangeNotify)(LONG eventId, UINT flags, const void *item1, const void *item2);
typedef DWORD   (WINAPI *PFN_SHRestricted)(DWORD restriction);
typedef int     (WINAPI *PFN_PathCleanupSpec)(LPCWSTR directory, LPWSTR spec);
typedef int     (WINAPI *PFN_SHFileOperationW)(EX_SHFILEOPSTRUCTW *operation);

/* shlwapi's unnamed exports Windows XP's shell32 calls for this path. */
typedef int     (WINAPI *PFN_ShlwapiAnsiToUnicode)(const char *source, LPWSTR destination, int characters);
typedef int     (WINAPI *PFN_ShlwapiUnicodeToAnsi)(LPCWSTR source, char *destination, int characters);
typedef DWORD   (WINAPI *PFN_ShlwapiExpandEnvironment)(LPCWSTR source, LPWSTR destination, DWORD characters);
typedef DWORD   (WINAPI *PFN_ShlwapiGetIniString)(LPCWSTR section, LPCWSTR key, LPWSTR buffer, DWORD characters,
                                                  LPCWSTR iniFile);
typedef BOOL    (WINAPI *PFN_ShlwapiSetIniString)(LPCWSTR section, LPCWSTR key, LPCWSTR value, LPCWSTR iniFile);
typedef HRESULT (WINAPI *PFN_ShlwapiShellKeyGetValue)(DWORD shellKey, LPCWSTR subKey, LPCWSTR valueName,
                                                      DWORD *type, void *data, DWORD *bytes);
typedef HRESULT (WINAPI *PFN_ShlwapiShellKeySetValue)(DWORD shellKey, LPCWSTR subKey, LPCWSTR valueName,
                                                      DWORD type, const void *data, DWORD bytes);

#define SHLWAPI_ORDINAL_ANSI_TO_UNICODE      215   /* SHAnsiToUnicode: the ANSI code page               */
#define SHLWAPI_ORDINAL_UNICODE_TO_ANSI      217   /* SHUnicodeToAnsi                                    */
#define SHLWAPI_ORDINAL_EXPAND_ENVIRONMENT   460   /* environment strings expanded, no user token        */
#define SHLWAPI_ORDINAL_GET_INI_STRING       473   /* desktop.ini reader (UTF-7 for a key with '@')      */
#define SHLWAPI_ORDINAL_SET_INI_STRING       474   /* desktop.ini writer (UTF-7 for a key with '@')      */
#define SHLWAPI_ORDINAL_SHELL_KEY_GET_VALUE  516   /* SKGetValueW: a value under one of the shell's keys */
#define SHLWAPI_ORDINAL_SHELL_KEY_SET_VALUE  517   /* SKSetValueW                                         */

/* The shell's keys (shlwapi's SHELLKEY): the root in the low four bits, the
   path in the next eight. */
#define SHELLKEY_HKCU_EXPLORER   0x01   /* HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer */
#define SHELLKEY_HKCU_SHELL      0x11   /* HKCU\Software\Microsoft\Windows\Shell                   */

/* shell32's unnamed exports this file calls (the same numbers in Windows
   2000's shell32 and Windows XP's). */
#define SHELL32_ORDINAL_SHRESTRICTED       100
#define SHELL32_ORDINAL_PATHCLEANUPSPEC    171

/* The helpers below each keep path buffers on the stack. Kept as separate
   functions, every frame stays under the 4 KB a frame may take without the C
   runtime's stack probe (__chkstk), which a module without the C runtime does
   not have: inlined into one caller, their buffers would add up past it. */
#define LOCALIZED_NAME_FRAME __attribute__((noinline))

/* COM's concurrency flags as _SHCoInitialize passes them. */
#define EX_COINIT_APARTMENTTHREADED   0x2
#define EX_COINIT_DISABLE_OLE1DDE     0x4

/* The display-name flags and item attribute this file asks about. */
#define EX_SHGDN_NORMAL               0x00000000
#define EX_SHGDN_INFOLDER             0x00000001
#define EX_SFGAO_FILESYSTEM           0x40000000

/* The change notification Windows XP sends for the item (_UpdateItem). */
#define EX_SHCNE_UPDATEITEM           0x00002000L
#define EX_SHCNF_IDLIST_FLUSH         0x1000          /* SHCNF_IDLIST (0) | SHCNF_FLUSH */

/* The Explorer policy "UseDesktopIniCache" (Windows XP's restriction table). */
#define EX_REST_USEDESKTOPINICACHE    0x41000005

/* SHFileOperation's rename and the flags XP's SHRenameFileEx passes. */
#define EX_FO_RENAME                  0x0004
#define EX_FOF_SILENT                 0x0004
#define EX_FOF_ALLOWUNDO              0x0040

#define EX_FILE_ATTRIBUTE_READONLY    0x00000001
#define EX_FILE_ATTRIBUTE_HIDDEN      0x00000002
#define EX_FILE_ATTRIBUTE_SYSTEM      0x00000004
#define EX_FILE_ATTRIBUTE_DIRECTORY   0x00000010
#define EX_INVALID_FILE_ATTRIBUTES    0xFFFFFFFF
#define EX_FILE_SHARE_DELETE          0x00000004
#define EX_CREATE_NEW                 1
#define EX_INVALID_HANDLE_VALUE       ((HANDLE)(LONG_PTR)-1)
#define EX_LPTR                       0x0040          /* LMEM_FIXED | LMEM_ZEROINIT */
#define EX_REG_SZ                     1
#define EX_REG_BINARY                 3

/* The Win32 errors this path returns, and their HRESULTs. */
#define EX_ERROR_BAD_DEVICE           1200
#define EX_ERROR_CANCELLED            1223
#define EX_HRESULT_FROM_WIN32(code)   ((HRESULT)(((DWORD)(code) & 0xFFFF) | 0x80070000UL))

/* Room Windows XP keeps for a name: the module's path plus "@", ",", the
   sign, ten digits and the terminator (wnsprintfW's limit, in characters). */
#define LOCALIZED_NAME_EXTRA_CHARACTERS 14

/* A Windows XP path buffer: MAX_PATH characters; the rename's paths have
   room for the second terminator SHFileOperation's lists end with. */
#define EX_PATH_CHARACTERS            260
#define EX_PATH_LIST_CHARACTERS       (EX_PATH_CHARACTERS + 2)

/* The buffers of Windows XP's desktop.ini reader (GetFolderStringEx) and of
   a personalized folder's owner (EXSTRINGS). */
#define INI_READ_CHARACTERS           1024
#define FOLDER_OWNER_CHARACTERS       256

/* Windows XP's "Shortcut to" learning (CheckShortcutRename): the string the
   shell names new shortcuts with (shell32's IDS 0x1038, "Shortcut () to
   %s.lnk" in English -- the same number in Windows 2000's shell32), its room,
   and the count of prefixed shortcuts left before the shell stops adding it. */
#define SHELL32_STRING_SHORTCUT_TO_FORMAT  0x1038
#define SHORTCUT_FORMAT_CHARACTERS         80
#define SHORTCUT_PREFIX_DEFAULT_COUNT      20
#define SHORTCUT_PREFIX_RENAME_PENALTY     5

static const WCHAR kDesktopIni[]          = { 'd','e','s','k','t','o','p','.','i','n','i', 0 };
static const WCHAR kLocalizedFileNames[]  = { 'L','o','c','a','l','i','z','e','d','F','i','l','e','N','a','m','e','s', 0 };
static const WCHAR kShellClassInfo[]      = { '.','S','h','e','l','l','C','l','a','s','s','I','n','f','o', 0 };
static const WCHAR kLocalizedResource[]   = { 'L','o','c','a','l','i','z','e','d','R','e','s','o','u','r','c','e','N','a','m','e', 0 };
static const WCHAR kDeleteOnCopy[]        = { 'D','e','l','e','t','e','O','n','C','o','p','y', 0 };
static const WCHAR kOwnerKey[]            = { '@','O','w','n','e','r', 0 };
static const WCHAR kShell32Dll[]          = { 's','h','e','l','l','3','2','.','d','l','l', 0 };
static const WCHAR kShortcutExtension[]   = { '.','l','n','k', 0 };
static const WCHAR kShortcutCountValue[]  = { 'l','i','n','k', 0 };
static const WCHAR kLocalizedNameFormat[] = { '@','%','s',',','%','d', 0 };

/*---------------------------------------------------------------------------
  One of shlwapi's unnamed exports above, when the shlwapi.dll on the machine
  is the one the numbers belong to. Windows 2000's own shlwapi (5.0) numbers
  its exports differently -- 474 is AssocQueryStringW there --, so a number is
  used only with shlwapi 6.0 or later: Internet Explorer 6's, which
  ExWrapper's setup requires, or Windows XP's. Returns NULL otherwise.
---------------------------------------------------------------------------*/
typedef struct _EX_DLLVERSIONINFO {
    DWORD cbSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformID;
} EX_DLLVERSIONINFO;

static FARPROC ShlwapiOrdinal(WORD ordinal)
{
    PFN_ShlwapiDllGetVersion getVersion = (PFN_ShlwapiDllGetVersion)ExShellShlwapiByName("DllGetVersion");
    EX_DLLVERSIONINFO version;

    if (getVersion == NULL)
        return NULL;
    version.cbSize = sizeof(version);
    version.dwMajorVersion = 0;
    if (EX_FAILED(getVersion(&version)) || version.dwMajorVersion < 6)
        return NULL;
    return ExShellShlwapiByName((LPCSTR)(ULONG_PTR)ordinal);
}

/*---------------------------------------------------------------------------
  COM for the calling thread, as Windows XP's _SHCoInitialize (0x7C9EF7DE)
  asks for it: a single-threaded apartment, and when that fails (the thread
  is already in the multithreaded one) the multithreaded apartment. The
  answer is the last call's; a successful one is balanced by CoUninitialize.
---------------------------------------------------------------------------*/
static HRESULT InitializeComForShellCall(void)
{
    HRESULT result = CoInitializeEx(NULL, EX_COINIT_APARTMENTTHREADED | EX_COINIT_DISABLE_OLE1DDE);
    if (EX_FAILED(result))
        result = CoInitializeEx(NULL, EX_COINIT_DISABLE_OLE1DDE);
    return result;
}

/*---------------------------------------------------------------------------
  The desktop.ini of a folder, as Windows XP's _GetIniPath (0x7C9F06E3)
  finds it for a folder object with no network provider: iniPath receives
  <folder>\desktop.ini (EX_PATH_CHARACTERS). Returns whether the file is
  there; for a network path with the "UseDesktopIniCache" policy set, it is
  taken to be there without looking. With createIfMissing, a missing file is
  created (empty, hidden and system, never over an existing one) and the
  folder becomes a system folder -- then the answer is TRUE.
---------------------------------------------------------------------------*/
LOCALIZED_NAME_FRAME static BOOL FindDesktopIni(BOOL createIfMissing, LPCWSTR folderPath, LPWSTR iniPath)
{
    PFN_PathCombineW          combine        = (PFN_PathCombineW)ExShellShlwapiByName("PathCombineW");
    PFN_PathIsNetworkPathW    isNetworkPath  = (PFN_PathIsNetworkPathW)ExShellShlwapiByName("PathIsNetworkPathW");
    PFN_PathFileExistsW       fileExists     = (PFN_PathFileExistsW)ExShellShlwapiByName("PathFileExistsW");
    PFN_PathMakeSystemFolderW makeSystemFolder =
        (PFN_PathMakeSystemFolderW)ExShellShlwapiByName("PathMakeSystemFolderW");
    PFN_SHRestricted          restricted     =
        (PFN_SHRestricted)ExShellShell32ByName((LPCSTR)(ULONG_PTR)SHELL32_ORDINAL_SHRESTRICTED);
    BOOL iniExists;

    if (combine == NULL || isNetworkPath == NULL || fileExists == NULL || makeSystemFolder == NULL)
        return FALSE;
    iniPath[0] = 0;
    if (combine(iniPath, folderPath, kDesktopIni) == NULL)
        return FALSE;

    if (isNetworkPath(iniPath) && restricted != NULL && restricted(EX_REST_USEDESKTOPINICACHE) != 0)
        iniExists = TRUE;                    /* the policy: no look over the network */
    else
        iniExists = fileExists(iniPath);

    if (createIfMissing && !iniExists) {
        HANDLE newIni = CreateFileW(iniPath, 0, EX_FILE_SHARE_DELETE, NULL, EX_CREATE_NEW,
                                    EX_FILE_ATTRIBUTE_HIDDEN | EX_FILE_ATTRIBUTE_SYSTEM, NULL);
        if (newIni != EX_INVALID_HANDLE_VALUE) {
            makeSystemFolder(folderPath);
            iniExists = TRUE;
            CloseHandle(newIni);
        }
    }
    return iniExists;
}

/*---------------------------------------------------------------------------
  Windows XP's _SetFolderString(TRUE, ...) (0x7CA21952): the folder's
  desktop.ini, created if need be, gets [section] key=value through shlwapi's
  writer. Returns the writer's answer (nonzero on success), FALSE when there
  is no desktop.ini to write.
---------------------------------------------------------------------------*/
LOCALIZED_NAME_FRAME static BOOL SetFolderIniString(LPCWSTR folderPath, LPCWSTR section, LPCWSTR key, LPCWSTR value)
{
    PFN_ShlwapiSetIniString setIniString =
        (PFN_ShlwapiSetIniString)ShlwapiOrdinal(SHLWAPI_ORDINAL_SET_INI_STRING);
    WCHAR iniPath[EX_PATH_CHARACTERS];

    if (setIniString == NULL)
        return FALSE;
    if (!FindDesktopIni(TRUE, folderPath, iniPath))
        return FALSE;
    return setIniString(section, key, value, iniPath);
}

/*---------------------------------------------------------------------------
  Windows XP's GetFolderStringEx (0x7C9F075E): [section] key of the folder's
  desktop.ini when the file is there (not created), read by shlwapi's reader
  into a buffer of INI_READ_CHARACTERS, its environment variables expanded
  into value (valueCharacters; the text as read when the expansion fails).
  Returns the reader's count of characters: 0 when there is no such value.
---------------------------------------------------------------------------*/
LOCALIZED_NAME_FRAME static DWORD ReadFolderIniString(LPCWSTR folderPath, LPCWSTR section, LPCWSTR key,
                                 LPWSTR value, DWORD valueCharacters)
{
    PFN_ShlwapiGetIniString getIniString =
        (PFN_ShlwapiGetIniString)ShlwapiOrdinal(SHLWAPI_ORDINAL_GET_INI_STRING);
    PFN_ShlwapiExpandEnvironment expandEnvironment =
        (PFN_ShlwapiExpandEnvironment)ShlwapiOrdinal(SHLWAPI_ORDINAL_EXPAND_ENVIRONMENT);
    WCHAR iniPath[EX_PATH_CHARACTERS];
    WCHAR readValue[INI_READ_CHARACTERS];
    DWORD charactersRead;

    if (getIniString == NULL || expandEnvironment == NULL)
        return 0;
    if (!FindDesktopIni(FALSE, folderPath, iniPath))
        return 0;
    charactersRead = getIniString(section, key, readValue, INI_READ_CHARACTERS, iniPath);
    if (charactersRead != 0)
        expandEnvironment(readValue, value, valueCharacters);
    return charactersRead;
}

/*---------------------------------------------------------------------------
  Windows XP's CFSFolder::_HasLocalizedFileNames (0x7C9F0C53): the folder's
  desktop.ini is there and its [LocalizedFileNames] section holds something.
  (With the "UseDesktopIniCache" policy XP reads the section through its
  cache of desktop.ini files; Windows 2000's shell has none, and the file
  holds the same text.)
---------------------------------------------------------------------------*/
LOCALIZED_NAME_FRAME static BOOL FolderHasLocalizedFileNames(LPCWSTR folderPath)
{
    WCHAR iniPath[EX_PATH_CHARACTERS];
    WCHAR sectionStart[4];

    if (!FindDesktopIni(FALSE, folderPath, iniPath))
        return FALSE;
    return GetPrivateProfileSectionW(kLocalizedFileNames, sectionStart, 4, iniPath) != 0;
}

/*---------------------------------------------------------------------------
  What Windows 2000's shell tells about the item: its absolute ID list, its
  path and its folder's path, its file-system name, its attributes and
  whether it is a folder. A file-system item is one whose folder has a
  file-system path and which the folder marks SFGAO_FILESYSTEM -- the items
  Windows XP's CFSFolder holds.
---------------------------------------------------------------------------*/
typedef struct _LOCALIZED_NAME_TARGET {
    LPCITEMIDLIST absoluteItem;                   /* the whole ID list, from the desktop */
    WCHAR         itemPath[EX_PATH_CHARACTERS];
    WCHAR         folderPath[EX_PATH_CHARACTERS];
    LPCWSTR       fileSystemName;                 /* the item's own name, within itemPath */
    DWORD         fileAttributes;                 /* XP: the find data its item ID was made from */
    BOOL          isFolder;
} LOCALIZED_NAME_TARGET;

LOCALIZED_NAME_FRAME static BOOL DescribeFileSystemItem(EXSH_SHELLFOLDER *parentFolder, LPCITEMIDLIST lastItem,
                                   LPCITEMIDLIST absoluteItem, LOCALIZED_NAME_TARGET *target)
{
    PFN_SHGetPathFromIDListW pathFromIdList =
        (PFN_SHGetPathFromIDListW)ExShellShell32ByName("SHGetPathFromIDListW");
    PFN_PathFindFileNameW findFileName = (PFN_PathFindFileNameW)ExShellShlwapiByName("PathFindFileNameW");
    LPITEMIDLIST folderIdList;
    ULONG attributes = EX_SFGAO_FILESYSTEM;
    BOOL folderHasPath;

    if (pathFromIdList == NULL || findFileName == NULL)
        return FALSE;
    if (EX_FAILED(parentFolder->lpVtbl->GetAttributesOf(parentFolder, 1, &lastItem, &attributes)) ||
        (attributes & EX_SFGAO_FILESYSTEM) == 0)
        return FALSE;
    target->itemPath[0] = target->folderPath[0] = 0;
    if (!pathFromIdList(absoluteItem, target->itemPath) || target->itemPath[0] == 0)
        return FALSE;

    folderIdList = ExShellILClone(absoluteItem);
    if (folderIdList == NULL)
        return FALSE;
    ExShellILRemoveLastID(folderIdList);
    folderHasPath = pathFromIdList(folderIdList, target->folderPath) && target->folderPath[0] != 0;
    ExShellILFree(folderIdList);
    if (!folderHasPath)
        return FALSE;

    target->fileAttributes = GetFileAttributesW(target->itemPath);
    target->absoluteItem = absoluteItem;
    target->fileSystemName = findFileName(target->itemPath);
    target->isFolder = target->fileAttributes != EX_INVALID_FILE_ATTRIBUTES &&
                       (target->fileAttributes & EX_FILE_ATTRIBUTE_DIRECTORY) != 0;
    return TRUE;
}

/*---------------------------------------------------------------------------
  The item's resource name -- the localized name it already has -- as
  Windows XP's folder puts it into the item ID it parses
  (CFSFolder::_GetItemExStrings, 0x7C9ED757, then _CopyResource, 0x7C9F0A81)
  and reads it back (CFileSysItemString::_ResourceName, 0x7C9EEA9B):

    * a folder with the read-only or system attribute: its own desktop.ini's
      [.ShellClassInfo] LocalizedResourceName -- none when [DeleteOnCopy]
      names an owner (a personalized folder such as My Documents, whose ID
      carries the owner instead);
    * any other item, when its folder has the read-only or system attribute
      (CFSFolder::_Attributes: a folder that cannot be read counts as a plain
      directory) and localized file names: its entry in the folder's
      [LocalizedFileNames];
    * environment variables expanded; a name that mentions shell32.dll is
      kept from the '@' put before that mention ("@shell32.dll,-ID"); the
      text goes through the ANSI code page, as the item ID stores it.

  resourceName receives the name (EX_PATH_CHARACTERS). Returns FALSE when the
  item has none.
---------------------------------------------------------------------------*/
LOCALIZED_NAME_FRAME static BOOL ItemResourceName(const LOCALIZED_NAME_TARGET *target, LPWSTR resourceName)
{
    PFN_StrStrIW             findInsensitive = (PFN_StrStrIW)ExShellShlwapiByName("StrStrIW");
    PFN_ShlwapiUnicodeToAnsi unicodeToAnsi   =
        (PFN_ShlwapiUnicodeToAnsi)ShlwapiOrdinal(SHLWAPI_ORDINAL_UNICODE_TO_ANSI);
    PFN_ShlwapiAnsiToUnicode ansiToUnicode   =
        (PFN_ShlwapiAnsiToUnicode)ShlwapiOrdinal(SHLWAPI_ORDINAL_ANSI_TO_UNICODE);
    WCHAR iniValue[EX_PATH_CHARACTERS];
    WCHAR shortenedValue[EX_PATH_CHARACTERS + 1];
    char  idText[EX_PATH_CHARACTERS];             /* the name as XP's item ID keeps it */
    LPCWSTR copySource = iniValue;
    LPWSTR shell32Mention;
    DWORD found;

    if (findInsensitive == NULL || unicodeToAnsi == NULL || ansiToUnicode == NULL)
        return FALSE;

    if ((target->fileAttributes & EX_FILE_ATTRIBUTE_DIRECTORY) != 0 &&
        (target->fileAttributes & (EX_FILE_ATTRIBUTE_READONLY | EX_FILE_ATTRIBUTE_SYSTEM)) != 0) {
        WCHAR owner[FOLDER_OWNER_CHARACTERS];
        if (ReadFolderIniString(target->itemPath, kDeleteOnCopy, kOwnerKey, owner, FOLDER_OWNER_CHARACTERS) != 0)
            return FALSE;                         /* personalized: an owner, no resource name */
        found = ReadFolderIniString(target->itemPath, kShellClassInfo, kLocalizedResource,
                                    iniValue, EX_PATH_CHARACTERS);
    } else {
        DWORD folderAttributes = GetFileAttributesW(target->folderPath);
        if (folderAttributes == EX_INVALID_FILE_ATTRIBUTES)
            folderAttributes = EX_FILE_ATTRIBUTE_DIRECTORY;
        if ((folderAttributes & (EX_FILE_ATTRIBUTE_READONLY | EX_FILE_ATTRIBUTE_SYSTEM)) == 0 ||
            !FolderHasLocalizedFileNames(target->folderPath))
            return FALSE;
        found = ReadFolderIniString(target->folderPath, kLocalizedFileNames, target->fileSystemName,
                                    iniValue, EX_PATH_CHARACTERS);
    }
    if (found == 0)
        return FALSE;

    /* _CopyResource: '@' over the character before "shell32.dll", the copy
       from there. (A mention at the very start gives XP the same text, the
       '@' written just before its buffer; here it is put in front.) */
    shell32Mention = findInsensitive(iniValue, kShell32Dll);
    if (shell32Mention != NULL) {
        int index = 0;
        shortenedValue[index++] = L'@';
        while (shell32Mention[index - 1] != 0 && index < EX_PATH_CHARACTERS) {
            shortenedValue[index] = shell32Mention[index - 1];
            index++;
        }
        shortenedValue[index] = 0;
        copySource = shortenedValue;
    }
    if (unicodeToAnsi(copySource, idText, EX_PATH_CHARACTERS) == 0)
        return FALSE;
    resourceName[0] = 0;
    ansiToUnicode(idText, resourceName, EX_PATH_CHARACTERS);
    return TRUE;
}

/*---------------------------------------------------------------------------
  Windows XP's CFSFolder::_SetLocalizedDisplayName (0x7CA21876) for the name
  SHSetLocalizedName built (never empty: it starts with '@', so XP's removal
  of a per-user name for an empty one does not arise here):

    * a name that loads goes into desktop.ini -- a file's into its folder's
      [LocalizedFileNames] under its name, a folder's into its own
      [.ShellClassInfo] LocalizedResourceName;
    * one that does not load becomes the item's per-user name, under its
      resource name in HKCU\Software\Microsoft\Windows\Shell\
      LocalizedResourceName, when the item has a resource name;
    * then the item is announced changed. S_OK, or E_FAIL.
---------------------------------------------------------------------------*/
LOCALIZED_NAME_FRAME static HRESULT StoreLocalizedDisplayName(const LOCALIZED_NAME_TARGET *target, LPCWSTR localizedName)
{
    PFN_SHLoadIndirectString loadIndirectString =
        (PFN_SHLoadIndirectString)ExShellShlwapiByName("SHLoadIndirectString");
    PFN_SHChangeNotify changeNotify = (PFN_SHChangeNotify)ExShellShell32ByName("SHChangeNotify");
    WCHAR loadedName[EX_PATH_CHARACTERS];

    if (localizedName[0] == L'@' && loadIndirectString != NULL &&
        EX_SUCCEEDED(loadIndirectString(localizedName, loadedName, EX_PATH_CHARACTERS, NULL))) {
        LPCWSTR iniFolder, section, key;
        if (!target->isFolder) {
            iniFolder = target->folderPath;
            section = kLocalizedFileNames;
            key = target->fileSystemName;
        } else {
            iniFolder = target->itemPath;
            section = kShellClassInfo;
            key = kLocalizedResource;
        }
        if (!SetFolderIniString(iniFolder, section, key, localizedName))
            return EX_E_FAIL;
    } else {
        PFN_ShlwapiShellKeySetValue setShellKeyValue =
            (PFN_ShlwapiShellKeySetValue)ShlwapiOrdinal(SHLWAPI_ORDINAL_SHELL_KEY_SET_VALUE);
        WCHAR resourceName[EX_PATH_CHARACTERS];
        if (!ItemResourceName(target, resourceName) || setShellKeyValue == NULL)
            return EX_E_FAIL;
        if (setShellKeyValue(SHELLKEY_HKCU_SHELL, kLocalizedResource, resourceName, EX_REG_SZ, localizedName,
                             (DWORD)(lstrlenW(localizedName) + 1) * sizeof(WCHAR)) != EX_S_OK)
            return EX_E_FAIL;
    }

    if (changeNotify != NULL)
        changeNotify(EX_SHCNE_UPDATEITEM, EX_SHCNF_IDLIST_FLUSH, target->absoluteItem, NULL);
    return EX_S_OK;
}

/*===========================================================================
  The rename SetNameOf falls back to (index 0), as Windows XP does it for
  SHGDN_NORMAL and no window.
===========================================================================*/

/*---------------------------------------------------------------------------
  Windows XP's _PathIsInvalid (0x7C9EFC56): a name of at most six characters
  that, without its extension, is a device -- NUL, PRN, CON, AUX, or LPT /
  COM with one digit. A longer name is not looked at.
---------------------------------------------------------------------------*/
static BOOL NameIsReservedDevice(LPCWSTR name)
{
    static const WCHAR kNul[] = { 'N','U','L', 0 }, kPrn[] = { 'P','R','N', 0 };
    static const WCHAR kCon[] = { 'C','O','N', 0 }, kAux[] = { 'A','U','X', 0 };
    static const WCHAR kLpt[] = { 'L','P','T', 0 }, kCom[] = { 'C','O','M', 0 };
    static const WCHAR *const kPlainDevices[]    = { kNul, kPrn, kCon, kAux };
    static const WCHAR *const kNumberedDevices[] = { kLpt, kCom };
    PFN_PathRemoveExtensionW removeExtension =
        (PFN_PathRemoveExtensionW)ExShellShlwapiByName("PathRemoveExtensionW");
    const WCHAR *const *devices = kPlainDevices;
    WCHAR shortName[7];
    int length, deviceCount = 4, index;

    for (length = 0; name[length] != 0; length++)
        if (length == 6)
            return FALSE;                         /* XP's 7-character copy failed */
    for (index = 0; index <= length; index++)
        shortName[index] = name[index];
    if (removeExtension != NULL)
        removeExtension(shortName);
    length = lstrlenW(shortName);
    if (length == 4) {
        if (shortName[3] < L'0' || shortName[3] > L'9')
            return FALSE;
        devices = kNumberedDevices;
        deviceCount = 2;
        shortName[3] = 0;
        length = 3;
    }
    if (length != 3)
        return FALSE;
    for (index = 0; index < deviceCount; index++)
        if (lstrcmpiW(devices[index], shortName) == 0)
            return TRUE;
    return FALSE;
}

/*---------------------------------------------------------------------------
  Windows XP's _PrepareNameForRename (0x7CAD6496): an empty name is
  cancelled, a device name refused (_CheckPortName); otherwise a name with
  exactly two straight double quotes gets typographic ones (DoSmartQuotes,
  0x7CAD644B).
---------------------------------------------------------------------------*/
static HRESULT PrepareNameForRename(LPWSTR newName)
{
    PFN_StrChrW findCharacter = (PFN_StrChrW)ExShellShlwapiByName("StrChrW");
    LPWSTR firstQuote, secondQuote;

    if (newName[0] == 0)
        return EX_HRESULT_FROM_WIN32(EX_ERROR_CANCELLED);
    if (NameIsReservedDevice(newName))
        return EX_HRESULT_FROM_WIN32(EX_ERROR_BAD_DEVICE);
    if (findCharacter != NULL) {
        firstQuote = findCharacter(newName, L'"');
        secondQuote = firstQuote ? findCharacter(firstQuote + 1, L'"') : NULL;
        if (secondQuote != NULL && findCharacter(secondQuote + 1, L'"') == NULL) {
            *firstQuote = 0x201C;                 /* LEFT DOUBLE QUOTATION MARK */
            *secondQuote = 0x201D;                /* RIGHT DOUBLE QUOTATION MARK */
        }
    }
    return EX_S_OK;
}

/*---------------------------------------------------------------------------
  Whether the shell hides the item's extension from the user -- Windows XP's
  !CFileSysItemString::ShowExtension(_DefaultShowExt()) (0x7C9EEB4A): the
  "hide extensions for known file types" setting, the type's NeverShowExt /
  AlwaysShowExt, unregistered types and folders shown whole. Windows 2000's
  file-system folder applies that same rule to the item's in-folder display
  name, so the extension is hidden when that name is the file-system name
  without it. A name with no extension has nothing to hide.
---------------------------------------------------------------------------*/
LOCALIZED_NAME_FRAME static BOOL ShellHidesExtension(EXSH_SHELLFOLDER *parentFolder, LPCITEMIDLIST lastItem, LPCWSTR fileSystemName)
{
    PFN_PathFindExtensionW findExtension = (PFN_PathFindExtensionW)ExShellShlwapiByName("PathFindExtensionW");
    PFN_StrRetToBufW       strRetToBuffer = (PFN_StrRetToBufW)ExShellShlwapiByName("StrRetToBufW");
    EXSH_STRRET displayName;
    WCHAR shownName[EX_PATH_CHARACTERS];
    LPCWSTR extension;
    int baseLength, index;

    if (findExtension == NULL || strRetToBuffer == NULL)
        return FALSE;
    extension = findExtension(fileSystemName);
    if (extension == NULL || *extension == 0)
        return FALSE;
    if (EX_FAILED(parentFolder->lpVtbl->GetDisplayNameOf(parentFolder, lastItem, EX_SHGDN_INFOLDER, &displayName)))
        return FALSE;
    shownName[0] = 0;
    if (EX_FAILED(strRetToBuffer(&displayName, lastItem, shownName, EX_PATH_CHARACTERS)))
        return FALSE;
    baseLength = (int)(extension - fileSystemName);
    if (lstrlenW(shownName) != baseLength)
        return FALSE;
    for (index = 0; index < baseLength; index++)
        if (shownName[index] != fileSystemName[index])
            return FALSE;
    return TRUE;
}

/*---------------------------------------------------------------------------
  The item's 8.3 name, as Windows XP's item ID keeps it
  (CFileSysItemString::AltName, 0x7CA3BF6A): the find data's alternate name,
  or the name itself when it needs none, in the ANSI code page. Read back into
  alternateName (EX_PATH_CHARACTERS); ansiLength receives its ANSI length.
---------------------------------------------------------------------------*/
LOCALIZED_NAME_FRAME static BOOL ItemAlternateName(LPCWSTR itemPath, LPWSTR alternateName, int *ansiLength)
{
    PFN_ShlwapiUnicodeToAnsi unicodeToAnsi =
        (PFN_ShlwapiUnicodeToAnsi)ShlwapiOrdinal(SHLWAPI_ORDINAL_UNICODE_TO_ANSI);
    PFN_ShlwapiAnsiToUnicode ansiToUnicode =
        (PFN_ShlwapiAnsiToUnicode)ShlwapiOrdinal(SHLWAPI_ORDINAL_ANSI_TO_UNICODE);
    EX_WIN32_FIND_DATAW findData;
    char ansiName[EX_PATH_CHARACTERS];
    HANDLE find;

    if (unicodeToAnsi == NULL || ansiToUnicode == NULL)
        return FALSE;
    find = FindFirstFileW(itemPath, &findData);
    if (find == EX_INVALID_HANDLE_VALUE)
        return FALSE;
    FindClose(find);
    ansiName[0] = 0;
    unicodeToAnsi(findData.cAlternateFileName[0] != 0 ? findData.cAlternateFileName : findData.cFileName,
                  ansiName, EX_PATH_CHARACTERS);
    *ansiLength = lstrlenA(ansiName);
    alternateName[0] = 0;
    ansiToUnicode(ansiName, alternateName, EX_PATH_CHARACTERS);
    return TRUE;
}

/*---------------------------------------------------------------------------
  Windows XP's count of shortcuts the shell still names "Shortcut to ..."
  (g_iUseLinkPrefix): -1 until read from HKCU\...\Explorer "link"
  (LoadUseLinkPrefixCount, 0x7CAC24BE: SKGetValueW, 20 when absent or
  negative), written back by SaveUseLinkPrefixCount (0x7CAC250C) as
  REG_BINARY. Windows 2000's shell keeps the same value.
---------------------------------------------------------------------------*/
static LONG g_shortcutPrefixCount = -1;

static void LoadShortcutPrefixCount(void)
{
    PFN_ShlwapiShellKeyGetValue getShellKeyValue =
        (PFN_ShlwapiShellKeyGetValue)ShlwapiOrdinal(SHLWAPI_ORDINAL_SHELL_KEY_GET_VALUE);
    DWORD bytes = sizeof(g_shortcutPrefixCount);

    if (g_shortcutPrefixCount >= 0)
        return;
    if (getShellKeyValue == NULL ||
        EX_FAILED(getShellKeyValue(SHELLKEY_HKCU_EXPLORER, NULL, kShortcutCountValue, NULL,
                                   &g_shortcutPrefixCount, &bytes)) ||
        g_shortcutPrefixCount < 0)
        g_shortcutPrefixCount = SHORTCUT_PREFIX_DEFAULT_COUNT;
}

static void SaveShortcutPrefixCount(void)
{
    PFN_ShlwapiShellKeySetValue setShellKeyValue =
        (PFN_ShlwapiShellKeySetValue)ShlwapiOrdinal(SHLWAPI_ORDINAL_SHELL_KEY_SET_VALUE);

    if (g_shortcutPrefixCount >= 0 && setShellKeyValue != NULL)
        setShellKeyValue(SHELLKEY_HKCU_EXPLORER, NULL, kShortcutCountValue, EX_REG_BINARY,
                         &g_shortcutPrefixCount, sizeof(g_shortcutPrefixCount));
}

/* Windows XP's _StripNumber (0x7CAC2533): the first "(digits)" group, and one
   space after it, taken out of the name. */
static void StripShortcutNumber(LPWSTR name)
{
    for (; *name != 0; name++) {
        LPWSTR scan, rest;
        int index;
        if (*name != L'(')
            continue;
        for (scan = name + 1; *scan >= L'0' && *scan <= L'9'; scan++) {}
        if (*scan != L')')
            continue;
        rest = scan + 1;
        if (*rest == L' ')
            rest++;
        for (index = 0; (name[index] = rest[index]) != 0; index++) {}
        return;
    }
}

/*---------------------------------------------------------------------------
  Windows XP's CheckShortcutRename (0x7CAC2E1B): renaming a shortcut so that
  it loses the shell's "Shortcut to" wording -- the old name is the shell's
  format filled with the new name, numbers such as "(2)" left out -- counts
  against the prefix: five fewer prefixed shortcuts before the shell stops
  adding it.
---------------------------------------------------------------------------*/
LOCALIZED_NAME_FRAME static void NoteShortcutPrefixRemoval(LPCWSTR oldPath, LPCWSTR newPath)
{
    PFN_PathFindFileNameW    findFileName    = (PFN_PathFindFileNameW)ExShellShlwapiByName("PathFindFileNameW");
    PFN_PathFindExtensionW   findExtension   = (PFN_PathFindExtensionW)ExShellShlwapiByName("PathFindExtensionW");
    PFN_PathRemoveExtensionW removeExtension =
        (PFN_PathRemoveExtensionW)ExShellShlwapiByName("PathRemoveExtensionW");
    PFN_StrCpyNW             copyLimited     = (PFN_StrCpyNW)ExShellShlwapiByName("StrCpyNW");
    PFN_wnsprintfW           formatText      = (PFN_wnsprintfW)ExShellShlwapiByName("wnsprintfW");
    WCHAR newBaseName[EX_PATH_CHARACTERS], prefixedName[EX_PATH_CHARACTERS];
    WCHAR oldFileName[EX_PATH_CHARACTERS], shortcutFormat[SHORTCUT_FORMAT_CHARACTERS];
    LPCWSTR oldName;

    if (g_shortcutPrefixCount == 0)
        return;
    if (findFileName == NULL || findExtension == NULL || removeExtension == NULL ||
        copyLimited == NULL || formatText == NULL)
        return;
    oldName = findFileName(oldPath);
    if (oldName == NULL || lstrcmpiW(kShortcutExtension, findExtension(oldName)) != 0)
        return;

    copyLimited(newBaseName, findFileName(newPath), EX_PATH_CHARACTERS);
    removeExtension(newBaseName);
    shortcutFormat[0] = 0;
    LoadStringW(GetModuleHandleW(kShell32Dll), SHELL32_STRING_SHORTCUT_TO_FORMAT, shortcutFormat,
                SHORTCUT_FORMAT_CHARACTERS);
    formatText(prefixedName, EX_PATH_CHARACTERS, shortcutFormat, newBaseName);
    copyLimited(oldFileName, oldName, EX_PATH_CHARACTERS);
    StripShortcutNumber(prefixedName);
    StripShortcutNumber(oldFileName);
    if (lstrcmpW(prefixedName, oldFileName) != 0)
        return;

    LoadShortcutPrefixCount();
    g_shortcutPrefixCount -= SHORTCUT_PREFIX_RENAME_PENALTY;
    if (g_shortcutPrefixCount < 0)
        g_shortcutPrefixCount = 0;
    SaveShortcutPrefixCount();
}

/*---------------------------------------------------------------------------
  Windows XP's SHRenameFileEx (0x7CAC2F25) with no window and no site -- so
  without its messages and questions: a new name PathCleanupSpec would change
  (bad characters, too long) is cancelled; so is one that is empty or starts
  with '.' once its blanks are removed. XP asks about changing the extension
  of a registered type only with a window, so here the rename goes ahead.
  The rename is SHFileOperation's (silent, undoable); a shortcut's is noted
  for the "Shortcut to" learning. Returns SHFileOperation's answer, or
  ERROR_CANCELLED.
---------------------------------------------------------------------------*/
LOCALIZED_NAME_FRAME static DWORD RenameFileWithoutWindow(LPCWSTR folderPath, LPCWSTR oldName, LPCWSTR newName)
{
    PFN_PathCombineW     combine       = (PFN_PathCombineW)ExShellShlwapiByName("PathCombineW");
    PFN_StrCpyNW         copyLimited   = (PFN_StrCpyNW)ExShellShlwapiByName("StrCpyNW");
    PFN_PathRemoveBlanksW removeBlanks = (PFN_PathRemoveBlanksW)ExShellShlwapiByName("PathRemoveBlanksW");
    PFN_PathCleanupSpec  cleanupSpec   =
        (PFN_PathCleanupSpec)ExShellShell32ByName((LPCSTR)(ULONG_PTR)SHELL32_ORDINAL_PATHCLEANUPSPEC);
    PFN_SHFileOperationW fileOperation = (PFN_SHFileOperationW)ExShellShell32ByName("SHFileOperationW");
    WCHAR fromPathList[EX_PATH_LIST_CHARACTERS], toPathList[EX_PATH_LIST_CHARACTERS];
    WCHAR checkedName[EX_PATH_CHARACTERS];
    EX_SHFILEOPSTRUCTW operation;
    DWORD result;

    if (combine == NULL || copyLimited == NULL || removeBlanks == NULL || cleanupSpec == NULL ||
        fileOperation == NULL)
        return EX_ERROR_CANCELLED;

    fromPathList[0] = 0;
    combine(fromPathList, folderPath, oldName);
    fromPathList[lstrlenW(fromPathList) + 1] = 0;         /* the list's second terminator */

    copyLimited(checkedName, newName, EX_PATH_CHARACTERS);
    if (cleanupSpec(folderPath, checkedName) != 0)
        return EX_ERROR_CANCELLED;
    copyLimited(checkedName, newName, EX_PATH_CHARACTERS);
    removeBlanks(checkedName);
    if (checkedName[0] == 0 || checkedName[0] == L'.')
        return EX_ERROR_CANCELLED;

    toPathList[0] = 0;
    combine(toPathList, folderPath, checkedName);
    toPathList[lstrlenW(toPathList) + 1] = 0;

    operation.hwnd = NULL;
    operation.wFunc = EX_FO_RENAME;
    operation.pFrom = fromPathList;
    operation.pTo = toPathList;
    operation.fFlags = EX_FOF_SILENT | EX_FOF_ALLOWUNDO;
    operation.fAnyOperationsAborted = FALSE;
    operation.hNameMappings = NULL;
    operation.lpszProgressTitle = NULL;
    result = (DWORD)fileOperation(&operation);
    if (result == 0)
        NoteShortcutPrefixRemoval(fromPathList, toPathList);
    return result;
}

/*---------------------------------------------------------------------------
  Windows XP's CFSFolder::SetNameOf rename (from 0x7CA5148B) for SHGDN_NORMAL
  and no window: the name prepared, the item's extension added when the shell
  hides it, the 8.3 name used for the old one when folder and name would pass
  MAX_PATH, and the rename unless the names are equal (StrCmpCW). newName
  (EX_PATH_CHARACTERS) is changed in place. S_OK or the failure's HRESULT.
---------------------------------------------------------------------------*/
LOCALIZED_NAME_FRAME static HRESULT RenameFileSystemItem(EXSH_SHELLFOLDER *parentFolder, LPCITEMIDLIST lastItem,
                                    const LOCALIZED_NAME_TARGET *target, LPWSTR newName)
{
    PFN_StrCpyNW           copyLimited   = (PFN_StrCpyNW)ExShellShlwapiByName("StrCpyNW");
    PFN_StrCatBuffW        appendLimited = (PFN_StrCatBuffW)ExShellShlwapiByName("StrCatBuffW");
    PFN_PathFindExtensionW findExtension = (PFN_PathFindExtensionW)ExShellShlwapiByName("PathFindExtensionW");
    PFN_StrCmpCW           compareExact  = (PFN_StrCmpCW)ExShellShlwapiByName("StrCmpCW");
    WCHAR oldName[EX_PATH_CHARACTERS];
    HRESULT result;
    DWORD renameResult;
    int folderLength;

    if (copyLimited == NULL || appendLimited == NULL || findExtension == NULL || compareExact == NULL)
        return EX_E_FAIL;
    result = PrepareNameForRename(newName);
    if (EX_FAILED(result))
        return result;

    copyLimited(oldName, target->fileSystemName, EX_PATH_CHARACTERS);
    if (ShellHidesExtension(parentFolder, lastItem, oldName))
        appendLimited(newName, findExtension(oldName), EX_PATH_CHARACTERS);

    folderLength = lstrlenW(target->folderPath);
    if (folderLength + lstrlenW(oldName) + 2 > EX_PATH_CHARACTERS) {
        WCHAR alternateName[EX_PATH_CHARACTERS];
        int alternateAnsiLength;
        if (ItemAlternateName(target->itemPath, alternateName, &alternateAnsiLength) &&
            alternateAnsiLength + 2 + folderLength <= EX_PATH_CHARACTERS)
            copyLimited(oldName, alternateName, EX_PATH_CHARACTERS);
    }

    if (compareExact(oldName, newName) != 0) {
        renameResult = RenameFileWithoutWindow(target->folderPath, oldName, newName);
        if ((int)renameResult > 0)
            return EX_HRESULT_FROM_WIN32(renameResult);
        if ((int)renameResult < 0)
            return (HRESULT)renameResult;
    }
    return EX_S_OK;
}

/*---------------------------------------------------------------------------
  Windows XP's CFSFolder::SetNameOf (0x7CA21791) for SHGDN_NORMAL and a
  name SHSetLocalizedName built: the localized name first; when it cannot be
  set, a name whose resource index (after the comma, read on the name with
  its blanks removed) is 0 renames the item to the text before the comma,
  any other keeps the failure.
---------------------------------------------------------------------------*/
LOCALIZED_NAME_FRAME static HRESULT SetFileSystemItemName(EXSH_SHELLFOLDER *parentFolder, LPCITEMIDLIST lastItem,
                                     const LOCALIZED_NAME_TARGET *target, LPCWSTR localizedName)
{
    PFN_PathRemoveBlanksW      removeBlanks  = (PFN_PathRemoveBlanksW)ExShellShlwapiByName("PathRemoveBlanksW");
    PFN_PathParseIconLocationW parseLocation = (PFN_PathParseIconLocationW)ExShellShlwapiByName("PathParseIconLocationW");
    WCHAR renameText[EX_PATH_CHARACTERS];
    HRESULT result;
    int copied;

    if (removeBlanks == NULL || parseLocation == NULL)
        return EX_E_FAIL;

    /* XP's copy of the name (at most MAX_PATH characters, SHUnicodeToUnicode),
       blanks removed, before anything else. */
    for (copied = 0; copied < EX_PATH_CHARACTERS - 1 && localizedName[copied] != 0; copied++)
        renameText[copied] = localizedName[copied];
    renameText[copied] = 0;
    removeBlanks(renameText);

    result = StoreLocalizedDisplayName(target, localizedName);
    if (EX_SUCCEEDED(result))
        return result;
    if (localizedName[0] == L'@' && parseLocation(renameText + 1) != 0)
        return result;                            /* the index cuts the copy at the comma */
    return RenameFileSystemItem(parentFolder, lastItem, target, renameText);
}

/*===========================================================================
  SHSetLocalizedName -- Windows XP's (0x7CA2164C), in its order: COM, the
  item's parent folder, the "@<module>,<-ID>" name with the module's short
  path, the name set on the item, everything released. Answers what XP's
  answers: the first failure's HRESULT, or the setting's.
===========================================================================*/
HRESULT WINAPI ExShellSHSetLocalizedName(LPCWSTR itemPath, LPCWSTR resourceModule, int resourceId)
{
    PFN_wnsprintfW formatName = (PFN_wnsprintfW)ExShellShlwapiByName("wnsprintfW");
    EXSH_SHELLFOLDER *desktop = NULL, *parentFolder = NULL;
    LPITEMIDLIST absoluteItem = NULL;
    LPCITEMIDLIST lastItem = NULL;
    LPWSTR shortModulePath, localizedName;
    LPCWSTR moduleInName = resourceModule;
    DWORD moduleCharacters, shortCharacters;
    HRESULT result;

    result = InitializeComForShellCall();
    if (EX_FAILED(result))
        return result;

    result = ExShellDesktopFolder(&desktop);
    if (EX_SUCCEEDED(result)) {
        result = desktop->lpVtbl->ParseDisplayName(desktop, NULL, NULL, (LPWSTR)itemPath, NULL,
                                                   &absoluteItem, NULL);
        if (EX_SUCCEEDED(result)) {
            result = ExShellBindToParent(absoluteItem, &EXSH_IID_IShellFolder, (void **)&parentFolder, &lastItem);
            if (EX_SUCCEEDED(result)) {
                /* The module by its short path when it has one. As on Windows XP,
                   the buffer holds the long path's length: a short path that would
                   not fit leaves it empty (zero-filled), and the name its count. */
                moduleCharacters = (DWORD)lstrlenW(resourceModule) + 1;
                shortModulePath = (LPWSTR)LocalAlloc(EX_LPTR, moduleCharacters * sizeof(WCHAR));
                if (shortModulePath == NULL) {
                    result = EX_E_OUTOFMEMORY;
                } else {
                    shortCharacters = GetShortPathNameW(resourceModule, shortModulePath, moduleCharacters);
                    if (shortCharacters != 0) {
                        moduleInName = shortModulePath;
                        moduleCharacters = shortCharacters;
                    }
                    localizedName = (LPWSTR)LocalAlloc(EX_LPTR,
                        (moduleCharacters + LOCALIZED_NAME_EXTRA_CHARACTERS) * sizeof(WCHAR));
                    if (localizedName == NULL || formatName == NULL) {
                        result = localizedName == NULL ? EX_E_OUTOFMEMORY : EX_E_FAIL;
                    } else {
                        LOCALIZED_NAME_TARGET target;
                        /* The ID negated as XP's "neg" does it: two's complement, so
                           the most negative int stays itself rather than overflowing. */
                        int negatedResourceId = (int)(0u - (unsigned int)resourceId);
                        formatName(localizedName, (int)(moduleCharacters + LOCALIZED_NAME_EXTRA_CHARACTERS),
                                   kLocalizedNameFormat, moduleInName, negatedResourceId);
                        if (DescribeFileSystemItem(parentFolder, lastItem, absoluteItem, &target))
                            result = SetFileSystemItemName(parentFolder, lastItem, &target, localizedName);
                        else
                            result = parentFolder->lpVtbl->SetNameOf(parentFolder, NULL, lastItem, localizedName,
                                                                     EX_SHGDN_NORMAL, NULL);
                    }
                    if (localizedName != NULL)
                        LocalFree(localizedName);
                    LocalFree(shortModulePath);
                }
                parentFolder->lpVtbl->Release(parentFolder);
            }
            ExShellSHFree(absoluteItem);
        }
        desktop->lpVtbl->Release(desktop);
    }
    CoUninitialize();
    return result;
}
