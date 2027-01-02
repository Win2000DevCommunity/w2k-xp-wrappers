/*============================================================================
 * exadvapi_username.c -- Windows XP's GetUserName: also for a thread whose
 *                        client only lets himself be identified.
 *
 * A server's thread acts for its client at the level the client allows.
 * "Identification" is what every COM client allows that asks for nothing else,
 * and many a program that opens a pipe: the server may see who it is, and may
 * open nothing in his name. To ask for his name is just that.
 *
 * WHAT WINDOWS XP DOES (advapi32, secur32 and lsasrv 5.1.2600.5512, read with
 * their symbols and asked on a running system)
 * --------------------
 * GetUserName asks the LSA as GetUserNameEx does, for the name NameSamCompatible
 * with a flag that takes the domain off and gives the system's own name
 * ("SYSTEM") for a process of the system. The question goes through the LSA's
 * port, which carries the thread's identity at every level from "identification"
 * up. At "anonymous" the answer is ERROR_CANT_OPEN_ANONYMOUS.
 *
 * ON WINDOWS 2000
 * ---------------
 * GetUserName asks through the LSA's named pipe (LsaGetUserName). A thread at
 * "identification" cannot open one: ERROR_INVALID_HANDLE the first time,
 * ERROR_ACCESS_DENIED after that. Its GetUserNameEx goes through the port, and its
 * LSA knows Windows XP's flag for the system; the domain it leaves in front of
 * every other name.
 *
 * Found with a driver of the User-Mode Driver Framework that asks who has sent
 * a request (IWDFIoRequest::Impersonate).
 *
 * HOW IT IS DONE HERE
 * -------------------
 * The augmented advapi32 sends GetUserNameW and A here (ADVAPI32_USER_NAME_REDIRECTS
 * in tools/augment_sysrepl_office.py). Windows 2000's own answers, but for a thread
 * below "impersonation": then it is asked Windows XP's way, and the domain
 * taken off. secur32 makes its connection to the port with the process's
 * identity (exidentity.h), as Windows XP's does.
 *============================================================================*/
#include "exidentity.h"

typedef BOOL (WINAPI *GET_USER_NAME_W)(LPWSTR name, DWORD *characters);
typedef BOOL (WINAPI *GET_USER_NAME_A)(LPSTR name, DWORD *bytes);
typedef BOOLEAN (WINAPI *GET_USER_NAME_EX_W)(ULONG nameFormat, LPWSTR name, ULONG *characters);

__declspec(dllimport) BOOL    WINAPI OpenThreadToken(HANDLE thread, DWORD access, BOOL openAsSelf, HANDLE *token);
__declspec(dllimport) BOOL    WINAPI GetTokenInformation(HANDLE token, DWORD informationClass, PVOID information, DWORD bytes,
                                                         DWORD *needed);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) INT     WINAPI WideCharToMultiByte(UINT codePage, DWORD flags, LPCWSTR wide, INT wideCharacters, LPSTR text,
                                                         INT bytes, LPCSTR defaultCharacter, BOOL *isDefaultUsed);

#define TOKEN_IMPERSONATION_LEVEL       9u          /* TOKEN_INFORMATION_CLASS    */
#define SECURITY_IMPERSONATION          2u          /* SECURITY_IMPERSONATION_LEVEL */
#define CP_ACP_                         0u
#define ERROR_SUCCESS_                  0u
#define ERROR_INSUFFICIENT_BUFFER_      122u
#define ERROR_PROC_NOT_FOUND_           127u
#define ERROR_CANT_OPEN_ANONYMOUS_      1347u

/* NameSamCompatible, and the flag GetUserName has on Windows XP. */
#define NAME_OF_USER_ALONE              0x10002u
/* A domain's name, a backslash, a user's name and the NUL (DNLEN, UNLEN), with room to spare. */
#define NAME_CHARACTERS                 384u

BOOL WINAPI ExAdvapiGetUserNameW(LPWSTR name, DWORD *characters);
BOOL WINAPI ExAdvapiGetUserNameA(LPSTR name, DWORD *bytes);

/*----------------------------------------------------------------------------
 * Windows 2000's own functions. The augmented advapi32 keeps them at two
 * ordinals without a name, in the order of ADVAPI32_USER_NAME_REDIRECTS.
 *----------------------------------------------------------------------------*/
#define EXU_FIRST_ALIAS_ORDINAL         1220u
#define ORIGINAL_GET_USER_NAME_W        (EXU_FIRST_ALIAS_ORDINAL + 0)
#define ORIGINAL_GET_USER_NAME_A        (EXU_FIRST_ALIAS_ORDINAL + 1)

static FARPROC Original(ULONG ordinal)
{
    return GetProcAddress(GetModuleHandleW(L"advapi32.dll"), (LPCSTR)(ULONG_PTR)ordinal);
}

/*----------------------------------------------------------------------------
 * Windows XP's way.
 *----------------------------------------------------------------------------*/

/* Whether this thread acts for somebody at a level at which it can open nothing. */
static BOOL IsActingBelowImpersonation(void)
{
    HANDLE token;
    DWORD level = SECURITY_IMPERSONATION, bytes;
    if (!OpenThreadToken(EX_THIS_THREAD, EX_TOKEN_QUERY, TRUE, &token)) return GetLastError() == ERROR_CANT_OPEN_ANONYMOUS_;
    if (!GetTokenInformation(token, TOKEN_IMPERSONATION_LEVEL, &level, sizeof(level), &bytes)) level = SECURITY_IMPERSONATION;
    CloseHandle(token);
    return level < SECURITY_IMPERSONATION;
}

/* secur32's GetUserNameExW, connected to the LSA. */
static DWORD ConnectToLsa(GET_USER_NAME_EX_W *getUserNameEx)
{
    static GET_USER_NAME_EX_W volatile g_connected;
    WCHAR ownName[NAME_CHARACTERS];
    ULONG characters = NAME_CHARACTERS;
    HMODULE secur32;
    HANDLE client;
    NTSTATUS status;
    DWORD error = ERROR_SUCCESS_;
    *getUserNameEx = g_connected;
    if (*getUserNameEx != NULL) return ERROR_SUCCESS_;
    status = ExBecomeSelf(&client);
    if (status < 0) return ExCoreSetLastErrorFromNtStatus(status);
    secur32 = LoadLibraryW(L"secur32.dll");                     /* stays loaded */
    if (secur32 == NULL) {
        error = GetLastError();
    } else {
        *getUserNameEx = (GET_USER_NAME_EX_W)GetProcAddress(secur32, "GetUserNameExW");
        if (*getUserNameEx == NULL) error = ERROR_PROC_NOT_FOUND_;
        else if ((*getUserNameEx)(NAME_OF_USER_ALONE, ownName, &characters)) g_connected = *getUserNameEx;
    }
    ExBecomeClientAgain(client);
    return error;
}

/* The client's name without the domain; an error otherwise. */
static DWORD AskLsa(WCHAR name[NAME_CHARACTERS], ULONG *length)
{
    GET_USER_NAME_EX_W getUserNameEx;
    WCHAR whole[NAME_CHARACTERS];
    ULONG characters = NAME_CHARACTERS, begin = 0, index;
    DWORD error = ConnectToLsa(&getUserNameEx);
    if (error != ERROR_SUCCESS_) return error;
    if (!getUserNameEx(NAME_OF_USER_ALONE, whole, &characters)) return GetLastError();
    for (index = 0; whole[index] != 0; index++)
        if (whole[index] == '\\' && begin == 0) begin = index + 1;
    *length = index - begin;
    for (index = 0; index <= *length; index++) name[index] = whole[begin + index];
    return ERROR_SUCCESS_;
}

static BOOL Fail(DWORD error)
{
    SetLastError(error);
    return FALSE;
}

BOOL WINAPI ExAdvapiGetUserNameW(LPWSTR name, DWORD *characters)
{
    WCHAR clientName[NAME_CHARACTERS];
    DWORD lastError = GetLastError(), error;
    ULONG length, room, index;
    if (!IsActingBelowImpersonation()) {
        GET_USER_NAME_W original = (GET_USER_NAME_W)Original(ORIGINAL_GET_USER_NAME_W);
        SetLastError(lastError);
        return original != NULL ? original(name, characters) : Fail(ERROR_PROC_NOT_FOUND_);
    }
    error = AskLsa(clientName, &length);
    if (error != ERROR_SUCCESS_) return Fail(error);
    room = *characters;
    *characters = length + 1;
    if (room < length + 1) return Fail(ERROR_INSUFFICIENT_BUFFER_);
    for (index = 0; index <= length; index++) name[index] = clientName[index];
    return TRUE;
}

BOOL WINAPI ExAdvapiGetUserNameA(LPSTR name, DWORD *bytes)
{
    WCHAR clientName[NAME_CHARACTERS];
    DWORD lastError = GetLastError(), error;
    ULONG length, room, needed;
    if (!IsActingBelowImpersonation()) {
        GET_USER_NAME_A original = (GET_USER_NAME_A)Original(ORIGINAL_GET_USER_NAME_A);
        SetLastError(lastError);
        return original != NULL ? original(name, bytes) : Fail(ERROR_PROC_NOT_FOUND_);
    }
    error = AskLsa(clientName, &length);
    if (error != ERROR_SUCCESS_) return Fail(error);
    needed = (ULONG)WideCharToMultiByte(CP_ACP_, 0, clientName, (INT)length + 1, NULL, 0, NULL, NULL);
    room = *bytes;
    *bytes = needed;
    if (room < needed) return Fail(ERROR_INSUFFICIENT_BUFFER_);
    return WideCharToMultiByte(CP_ACP_, 0, clientName, (INT)length + 1, name, (INT)room, NULL, NULL) != 0;
}
