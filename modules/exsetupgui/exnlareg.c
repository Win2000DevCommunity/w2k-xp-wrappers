/*===========================================================================
  exnlareg.c -- the Winsock catalog entry and the registry key of Windows
                XP's Network Location Awareness (ExWrapperSetup). See
                exnlareg.h.

  The catalog is changed only through ws2_32's WSCInstallNameSpace and
  WSCUnInstallNameSpace, which write it and tell every running program's
  ws2_32 that it changed. Reading which provider holds XP's identifier is
  done in the catalog's registry form (Winsock 2's own layout, the same on
  Windows 2000 and XP):
      HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters
          Current_NameSpace_Catalog = "NameSpace_Catalog5"
          <that>\Catalog_Entries\<12 digits>
              ProviderId (16 bytes), LibraryPath, DisplayString, ...
  -- WSAEnumNameSpaceProviders reports the identifier but not the library.
===========================================================================*/
#include "excore.h"
#include "exnla.h"
#include "exnlareg.h"

typedef HANDLE HKEY;
#define HKEY_LOCAL_MACHINE_    ((HKEY)(ULONG_PTR)0x80000002u)
#define HKEY_CURRENT_USER_     ((HKEY)(ULONG_PTR)0x80000001u)
#define KEY_READ_              0x00020019u
#define KEY_ALL_ACCESS_        0x000F003Fu
#define REG_OPTION_NON_VOLATILE_ 0u
#define REG_CREATED_NEW_KEY_   1u
#define ERROR_SUCCESS_         0
#define ERROR_NO_MORE_ITEMS_   259

__declspec(dllimport) HANDLE  WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HANDLE module, LPCSTR name);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *opened);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HKEY key, LPCWSTR subKey, DWORD reserved, LPWSTR keyClass,
                                                     DWORD options, DWORD access, PVOID security, HKEY *opened,
                                                     DWORD *disposition);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, DWORD *reserved, DWORD *type,
                                                      BYTE *data, DWORD *dataBytes);
__declspec(dllimport) LONG    WINAPI RegEnumKeyExW(HKEY key, DWORD index, LPWSTR name, DWORD *nameLength,
                                                   DWORD *reserved, LPWSTR keyClass, DWORD *classLength,
                                                   PVOID lastWriteTime);
__declspec(dllimport) LONG    WINAPI RegQueryInfoKeyW(HKEY key, LPWSTR keyClass, DWORD *classLength, DWORD *reserved,
                                                      DWORD *subKeys, DWORD *maxSubKeyLength, DWORD *maxClassLength,
                                                      DWORD *values, DWORD *maxValueNameLength, DWORD *maxValueLength,
                                                      DWORD *securityDescriptorLength, PVOID lastWriteTime);
__declspec(dllimport) LONG    WINAPI RegDeleteKeyW(HKEY key, LPCWSTR subKey);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);

/* ws2_32's catalog functions (Windows 2000 and XP). */
typedef INT (WINAPI *PFN_WSCInstallNameSpace)(LPWSTR identifier, LPWSTR libraryPath, DWORD nameSpace,
                                              DWORD version, const void *providerId);
typedef INT (WINAPI *PFN_WSCUnInstallNameSpace)(const void *providerId);

/* Windows XP's provider identifier, in the byte order the catalog stores. */
typedef struct _EXNLAREG_GUID { ULONG Data1; USHORT Data2, Data3; BYTE Data4[8]; } EXNLAREG_GUID;
static const EXNLAREG_GUID kNlaProviderId = EXNLA_PROVIDER_GUID_INITIALIZER;

static const WCHAR kWinsockParameters[] = L"SYSTEM\\CurrentControlSet\\Services\\WinSock2\\Parameters";
/* The library ExWrapper registers: ExWsock.dll in system32, written with
   %SystemRoot% as Windows writes its own entries (the catalog's paths are
   expanded by ws2_32 when it loads a provider); no drive or folder name is
   assumed. */
static const WCHAR kExWsockLibraryPath[] = L"%SystemRoot%\\System32\\ExWsock.dll";
static const WCHAR kExWsockFileName[] = L"ExWsock.dll";
static const WCHAR kFriendlyNamesKey[] =
    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Network\\Location Awareness";

static HANDLE Ws2Module(void)
{
    static HANDLE ws2;
    if (ws2 == NULL)
        ws2 = LoadLibraryW(L"ws2_32.dll");
    return ws2;
}

static WCHAR LowerAscii(WCHAR character)
{
    return (character >= L'A' && character <= L'Z') ? (WCHAR)(character - L'A' + L'a') : character;
}

static unsigned int TextLength(const WCHAR *text)
{
    unsigned int length = 0;
    while (text[length] != 0)
        length++;
    return length;
}

BOOL ExNlaIsExWrapperProvider(const WCHAR *libraryPath)
{
    unsigned int pathLength = TextLength(libraryPath), nameLength = TextLength(kExWsockFileName), index;
    if (pathLength < nameLength + 1 || libraryPath[pathLength - nameLength - 1] != L'\\')
        return FALSE;
    for (index = 0; index < nameLength; index++)
        if (LowerAscii(libraryPath[pathLength - nameLength + index]) != LowerAscii(kExWsockFileName[index]))
            return FALSE;
    return TRUE;
}

BOOL ExNlaFindNameSpace(WCHAR *libraryPath, unsigned int capacity)
{
    static WCHAR catalog[64], entriesPath[96], entryName[32];
    HKEY parameters = NULL, entries = NULL;
    DWORD type, bytes, index;
    BOOL found = FALSE;
    unsigned int at = 0, i;

    if (capacity != 0)
        libraryPath[0] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kWinsockParameters, 0, KEY_READ_, &parameters) != ERROR_SUCCESS_)
        return FALSE;
    bytes = sizeof(catalog) - sizeof(WCHAR);
    if (RegQueryValueExW(parameters, L"Current_NameSpace_Catalog", NULL, &type, (BYTE *)catalog, &bytes) !=
            ERROR_SUCCESS_) {
        RegCloseKey(parameters);
        return FALSE;
    }
    catalog[bytes / sizeof(WCHAR)] = 0;
    for (i = 0; catalog[i] != 0 && at < 64; i++)
        entriesPath[at++] = catalog[i];
    for (i = 0; L"\\Catalog_Entries"[i] != 0 && at < 95; i++)
        entriesPath[at++] = L"\\Catalog_Entries"[i];
    entriesPath[at] = 0;
    if (RegOpenKeyExW(parameters, entriesPath, 0, KEY_READ_, &entries) == ERROR_SUCCESS_) {
        for (index = 0; !found; index++) {
            DWORD nameLength = sizeof(entryName) / sizeof(entryName[0]);
            HKEY entry = NULL;
            BYTE providerId[16];
            if (RegEnumKeyExW(entries, index, entryName, &nameLength, NULL, NULL, NULL, NULL) != ERROR_SUCCESS_)
                break;
            if (RegOpenKeyExW(entries, entryName, 0, KEY_READ_, &entry) != ERROR_SUCCESS_)
                continue;
            bytes = sizeof(providerId);
            if (RegQueryValueExW(entry, L"ProviderId", NULL, &type, providerId, &bytes) == ERROR_SUCCESS_ &&
                bytes == sizeof(providerId)) {
                const BYTE *nla = (const BYTE *)&kNlaProviderId;
                for (i = 0; i < sizeof(providerId) && providerId[i] == nla[i]; i++)
                    ;
                if (i == sizeof(providerId)) {
                    found = TRUE;
                    if (capacity > 1) {
                        bytes = (capacity - 1) * sizeof(WCHAR);
                        if (RegQueryValueExW(entry, L"LibraryPath", NULL, &type, (BYTE *)libraryPath, &bytes) ==
                                ERROR_SUCCESS_)
                            libraryPath[bytes / sizeof(WCHAR)] = 0;
                        else
                            libraryPath[0] = 0;
                    }
                }
            }
            RegCloseKey(entry);
        }
        RegCloseKey(entries);
    }
    RegCloseKey(parameters);
    return found;
}

BOOL ExNlaInstallNameSpace(void)
{
    static WCHAR identifier[] = EXNLA_PROVIDER_DISPLAY_NAME;
    static WCHAR libraryPath[sizeof(kExWsockLibraryPath) / sizeof(WCHAR)];
    PFN_WSCInstallNameSpace install;
    unsigned int i;
    HANDLE ws2 = Ws2Module();

    install = ws2 ? (PFN_WSCInstallNameSpace)GetProcAddress(ws2, "WSCInstallNameSpace") : NULL;
    if (install == NULL)
        return FALSE;
    for (i = 0; kExWsockLibraryPath[i] != 0; i++)
        libraryPath[i] = kExWsockLibraryPath[i];
    libraryPath[i] = 0;
    return install(identifier, libraryPath, EXNLA_NAME_SPACE, EXNLA_PROVIDER_VERSION, &kNlaProviderId) == 0;
}

BOOL ExNlaUninstallNameSpace(void)
{
    PFN_WSCUnInstallNameSpace uninstall;
    HANDLE ws2 = Ws2Module();
    uninstall = ws2 ? (PFN_WSCUnInstallNameSpace)GetProcAddress(ws2, "WSCUnInstallNameSpace") : NULL;
    return uninstall != NULL && uninstall(&kNlaProviderId) == 0;
}

BOOL ExNlaFriendlyNamesKeyExists(void)
{
    HKEY key = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kFriendlyNamesKey, 0, KEY_READ_, &key) != ERROR_SUCCESS_)
        return FALSE;
    RegCloseKey(key);
    return TRUE;
}

/* Created as Windows XP's NLA service creates it (the class "REG_SZ"). */
BOOL ExNlaCreateFriendlyNamesKey(void)
{
    static WCHAR keyClass[] = L"REG_SZ";
    HKEY key = NULL;
    DWORD disposition = 0;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE_, kFriendlyNamesKey, 0, keyClass, REG_OPTION_NON_VOLATILE_,
                        KEY_ALL_ACCESS_, NULL, &key, &disposition) != ERROR_SUCCESS_)
        return FALSE;
    RegCloseKey(key);
    return disposition == REG_CREATED_NEW_KEY_;
}

BOOL ExNlaRemoveFriendlyNamesKey(void)
{
    /* The key has values only (the friendly names), no subkeys:
       RegDeleteKeyW removes it with them. */
    return RegDeleteKeyW(HKEY_LOCAL_MACHINE_, kFriendlyNamesKey) == ERROR_SUCCESS_;
}

void ExNlaRemoveEmptyUserFriendlyNamesKey(void)
{
    HKEY key = NULL;
    DWORD values = 1, subKeys = 1;
    if (RegOpenKeyExW(HKEY_CURRENT_USER_, kFriendlyNamesKey, 0, KEY_READ_, &key) != ERROR_SUCCESS_)
        return;
    if (RegQueryInfoKeyW(key, NULL, NULL, NULL, &subKeys, NULL, NULL, &values, NULL, NULL, NULL, NULL) !=
            ERROR_SUCCESS_)
        values = subKeys = 1;
    RegCloseKey(key);
    if (values == 0 && subKeys == 0)
        RegDeleteKeyW(HKEY_CURRENT_USER_, kFriendlyNamesKey);
}
