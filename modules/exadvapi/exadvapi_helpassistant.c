/*============================================================================
 * exadvapi_helpassistant.c -- Windows XP's Help Assistant, as winsta.dll tells
 *                             programs about it.
 *
 *   BOOLEAN WinStationIsHelpAssistantSession(HANDLE hServer, ULONG SessionId);
 *   BOOLEAN RemoteAssistancePrepareSystemRestore(HANDLE hServer);
 *
 * WHO CALLS THEM
 * --------------
 * Windows XP's logon window, its control panels and the DirectX runtime ask
 * whether a session is the one of somebody who helps the user over Remote
 * Assistance. Its System Restore (srrstr.dll) calls the second one before it
 * puts an older registry in place.
 *
 * WHAT WINDOWS XP DOES (winsta.dll and termsrv.dll 5.1.2600.5512, read with
 * their symbols)
 * ------------------------------------------------------------------------
 * A helper logs on to a session of his own as the user "HelpAssistant", over
 * the Remote Desktop protocol. A session of that user is the Help Assistant's,
 * with a valid invitation or without one; the console's never is. A session that
 * does not exist: ERROR_CTX_WINSTATION_NOT_FOUND; for any other, FALSE with no
 * error.
 *
 * RemoteAssistancePrepareSystemRestore keeps what open invitations need in the
 * key System Restore leaves alone, HKLM\Software\Microsoft\Remote Desktop\
 * Pending Help Session: that a restoration is under way, the key the Help
 * Assistant's password is encrypted with (the system's secret, LSA private data),
 * and two settings of the terminal server. Without that key -- nobody has ever
 * invited anybody -- it answers ERROR_INTERNAL_ERROR. Administrators only.
 *
 * HOW IT IS DONE HERE
 * -------------------
 * The same, without the detour over the terminal server, which Windows 2000
 * Professional does not have. The sessions and their users are those wtsapi32
 * knows (exadvapi_wtssession.c; on a server with Terminal Services, the
 * server's own). Remote Assistance itself is not a part of Windows 2000; if a
 * program brings its data, they are kept as on Windows XP.
 *============================================================================*/
#include "excore.h"

typedef HANDLE HKEY;

typedef struct _LSA_TEXT { USHORT Length, MaximumLength; LPWSTR Buffer; } LSA_TEXT;
typedef struct _LSA_ATTRIBUTES { ULONG Length; PVOID Fields[5]; } LSA_ATTRIBUTES;
typedef struct _SID_AUTHORITY { BYTE Value[6]; } SID_AUTHORITY;

__declspec(dllimport) DWORD    WINAPI GetLastError(void);
__declspec(dllimport) VOID     WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD    WINAPI GetCurrentProcessId(void);
__declspec(dllimport) BOOL     WINAPI ProcessIdToSessionId(DWORD processId, DWORD *sessionId);
__declspec(dllimport) PVOID    WINAPI LocalFree(PVOID memory);
__declspec(dllimport) int      WINAPI lstrcmpiW(LPCWSTR first, LPCWSTR second);
__declspec(dllimport) int      WINAPI lstrlenW(LPCWSTR text);
__declspec(dllimport) LONG     WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *opened);
__declspec(dllimport) LONG     WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, DWORD *reserved, DWORD *type, BYTE *data, DWORD *bytes);
__declspec(dllimport) LONG     WINAPI RegSetValueExW(HKEY key, LPCWSTR name, DWORD reserved, DWORD type, const BYTE *data, DWORD bytes);
__declspec(dllimport) LONG     WINAPI RegCloseKey(HKEY key);
__declspec(dllimport) BOOL     WINAPI AllocateAndInitializeSid(SID_AUTHORITY *authority, BYTE count, DWORD a0, DWORD a1, DWORD a2, DWORD a3,
                                                               DWORD a4, DWORD a5, DWORD a6, DWORD a7, PVOID *sid);
__declspec(dllimport) PVOID    WINAPI FreeSid(PVOID sid);
__declspec(dllimport) BOOL     WINAPI CheckTokenMembership(HANDLE token, PVOID sid, BOOL *isMember);
__declspec(dllimport) NTSTATUS WINAPI LsaOpenPolicy(LSA_TEXT *system, LSA_ATTRIBUTES *attributes, DWORD access, HANDLE *policy);
__declspec(dllimport) NTSTATUS WINAPI LsaClose(HANDLE policy);
__declspec(dllimport) NTSTATUS WINAPI LsaRetrievePrivateData(HANDLE policy, LSA_TEXT *name, LSA_TEXT **data);
__declspec(dllimport) NTSTATUS WINAPI LsaFreeMemory(PVOID memory);
__declspec(dllimport) ULONG    WINAPI LsaNtStatusToWinError(NTSTATUS status);

/* exadvapi_wtssession.c */
BOOL WINAPI ExAdvapiWTSQuerySessionInformationW(HANDLE server, DWORD sessionId, DWORD infoClass, LPWSTR *buffer, DWORD *bytesReturned);

#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_READ_                       0x00020019u
#define KEY_ALL_ACCESS_                 0x000F003Fu
#define REG_BINARY_                     3u
#define REG_DWORD_                      4u
#define POLICY_GET_PRIVATE_INFORMATION_ 0x00000004u

#define ERROR_FILE_NOT_FOUND_           2u
#define ERROR_ACCESS_DENIED_            5u
#define ERROR_APP_WRONG_OS_             1151u
#define ERROR_INTERNAL_ERROR_           1359u

#define THIS_SESSION                    0xFFFFFFFFu     /* LOGONID_CURRENT                            */
#define WTSUserName_                    5u
#define WTSClientProtocolType_          16u
#define PROTOCOL_REMOTE_DESKTOP         2u              /* WTS_PROTOCOL_TYPE_RDP                      */

/* What WinStationOpenServer gives for a computer without a terminal server. */
#define NOT_A_TERMINAL_SERVER           ((HANDLE)(LONG_PTR)-3)

/*---------------------------------------------------------------------------
  WinStationIsHelpAssistantSession
---------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiWinStationIsHelpAssistantSession(HANDLE server, ULONG sessionId)
{
    LPWSTR userName = NULL, protocol = NULL;
    DWORD bytes;
    BOOL isHelpAssistant;

    if (server == NOT_A_TERMINAL_SERVER) {
        SetLastError(ERROR_APP_WRONG_OS_);
        return FALSE;
    }
    if (sessionId == THIS_SESSION && !ProcessIdToSessionId(GetCurrentProcessId(), &sessionId)) sessionId = 0;
    /* A session that is not there has no user name to give: the last error says so. */
    if (!ExAdvapiWTSQuerySessionInformationW(server, sessionId, WTSUserName_, &userName, &bytes)) return FALSE;
    isHelpAssistant = lstrcmpiW(userName, L"HelpAssistant") == 0 &&
                      ExAdvapiWTSQuerySessionInformationW(server, sessionId, WTSClientProtocolType_, &protocol, &bytes) &&
                      *(const USHORT *)protocol == PROTOCOL_REMOTE_DESKTOP;
    LocalFree(userName);
    if (protocol != NULL) LocalFree(protocol);
    SetLastError(0);
    return isHelpAssistant;
}

/*---------------------------------------------------------------------------
  RemoteAssistancePrepareSystemRestore
---------------------------------------------------------------------------*/
static BOOL IsCallerAdministrator(void)
{
    SID_AUTHORITY ntAuthority = { { 0, 0, 0, 0, 0, 5 } };
    PVOID administrators;
    BOOL isMember = FALSE;

    if (!AllocateAndInitializeSid(&ntAuthority, 2, 32, 544, 0, 0, 0, 0, 0, 0, &administrators)) return FALSE;
    if (!CheckTokenMembership(NULL, administrators, &isMember)) isMember = FALSE;
    FreeSid(administrators);
    return isMember;
}

/* The key for the Help Assistant's password goes from the system's secrets into the registry. */
static DWORD KeepEncryptionKey(HKEY pendingSessions)
{
    static WCHAR secretName[] = L"c261dd33-c55b-4a37-924b-746bbf3569ad-RemoteDesktopHelpAssistantEncrypt";
    LSA_ATTRIBUTES attributes = { sizeof(attributes), { NULL, NULL, NULL, NULL, NULL } };
    LSA_TEXT name, *secret = NULL;
    HANDLE policy;
    NTSTATUS status;
    DWORD error, index;

    name.Buffer = secretName;
    name.Length = sizeof(secretName) - sizeof(WCHAR);
    name.MaximumLength = sizeof(secretName);
    status = LsaOpenPolicy(NULL, &attributes, POLICY_GET_PRIVATE_INFORMATION_, &policy);
    if (status != 0) return LsaNtStatusToWinError(status);
    status = LsaRetrievePrivateData(policy, &name, &secret);
    LsaClose(policy);
    if (status != 0) return LsaNtStatusToWinError(status);
    if (secret == NULL || secret->Length == 0) {
        error = ERROR_FILE_NOT_FOUND_;
    } else {
        RegSetValueExW(pendingSessions, L"SystemRestore_KEY", 0, REG_BINARY_, (const BYTE *)secret->Buffer, secret->Length);
        for (index = 0; index < secret->Length; index++) ((volatile BYTE *)secret->Buffer)[index] = 0;
        error = 0;
    }
    if (secret != NULL) LsaFreeMemory(secret);
    return error;
}

/* A setting of the terminal server, 0 when it is not there, under another name. */
static DWORD KeepSetting(HKEY terminalServer, LPCWSTR setting, HKEY pendingSessions, LPCWSTR keptAs)
{
    DWORD value = 0, type = 0, bytes = sizeof(value);
    if (RegQueryValueExW(terminalServer, setting, NULL, &type, (BYTE *)&value, &bytes) != 0 || type != REG_DWORD_) value = 0;
    return (DWORD)RegSetValueExW(pendingSessions, keptAs, 0, REG_DWORD_, (const BYTE *)&value, sizeof(value));
}

static DWORD PrepareSystemRestore(void)
{
    HKEY pendingSessions, terminalServer;
    DWORD isRestoring = 1, error;

    if (!IsCallerAdministrator()) return ERROR_ACCESS_DENIED_;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"Software\\Microsoft\\Remote Desktop\\Pending Help Session", 0, KEY_ALL_ACCESS_,
                      &pendingSessions) != 0)
        return ERROR_INTERNAL_ERROR_;
    RegSetValueExW(pendingSessions, L"SystemRestore", 0, REG_DWORD_, (const BYTE *)&isRestoring, sizeof(isRestoring));
    error = KeepEncryptionKey(pendingSessions);
    if (error == 0)
        error = (DWORD)RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"System\\CurrentControlSet\\Control\\Terminal Server", 0, KEY_READ_,
                                     &terminalServer);
    if (error == 0) {
        KeepSetting(terminalServer, L"fEnableSalem", pendingSessions, L"SystemRestore_AllowToGetHelp");
        error = KeepSetting(terminalServer, L"fInHelpMode", pendingSessions, L"SystemRestore_fInHelpMode");
        RegCloseKey(terminalServer);
    }
    RegCloseKey(pendingSessions);
    return error;
}

BOOL WINAPI ExAdvapiRemoteAssistancePrepareSystemRestore(HANDLE server)
{
    /* Another computer's terminal server refuses it, as on Windows XP. */
    DWORD error = server == NULL                  ? PrepareSystemRestore()
                : server == NOT_A_TERMINAL_SERVER ? ERROR_APP_WRONG_OS_ : ERROR_ACCESS_DENIED_;
    SetLastError(error);
    return error == 0;
}
