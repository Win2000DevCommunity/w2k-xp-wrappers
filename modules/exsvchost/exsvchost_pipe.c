/*============================================================================
 * exsvchost_pipe.c -- a named pipe of the ExSvcHost service's: programs ask,
 *                     the service answers (exsvchost_pipe.h).
 *
 * The thread's OVERLAPPED is made ready before every operation, offset zero
 * included: PrepareOverlapped explains acceptance run #61, where an offset left
 * as the stack had it made the service drop every client.
 *
 * The instance of the pipe is created once and used for every client, with
 * FILE_FLAG_FIRST_PIPE_INSTANCE: no other program can have taken the name
 * before. Only while a client waits for a late answer there are more.
 *============================================================================*/
#include "exsvchost_pipe.h"

/*---------------------------------------------------------------------------
  Windows definitions (winnt.h, winbase.h, winerror.h).
---------------------------------------------------------------------------*/
typedef struct _EXS_SECURITY_ATTRIBUTES {
    DWORD nLength;
    PVOID lpSecurityDescriptor;
    BOOL  bInheritHandle;
} EXS_SECURITY_ATTRIBUTES;

typedef struct _EXS_SID_IDENTIFIER_AUTHORITY { BYTE Value[6]; } EXS_SID_IDENTIFIER_AUTHORITY;

typedef struct _EXS_OVERLAPPED {
    ULONG_PTR Internal;
    ULONG_PTR InternalHigh;
    DWORD     Offset;
    DWORD     OffsetHigh;
    HANDLE    hEvent;
} EXS_OVERLAPPED;

#define EXS_WAIT_OBJECT_0                 0u
#define EXS_INFINITE                      0xFFFFFFFFu
#define EXS_ERROR_SUCCESS                 0u
#define EXS_ERROR_ACCESS_DENIED           5u
#define EXS_ERROR_NO_DATA                 232u    /* a client connected and left before ConnectNamedPipe */
#define EXS_ERROR_PIPE_CONNECTED          535u
#define EXS_ERROR_IO_PENDING              997u

#define EXS_PIPE_ACCESS_DUPLEX            0x00000003u
#define EXS_FILE_FLAG_OVERLAPPED          0x40000000u
#define EXS_FILE_FLAG_FIRST_PIPE_INSTANCE 0x00080000u
#define EXS_PIPE_TYPE_MESSAGE             0x00000004u
#define EXS_PIPE_READMODE_MESSAGE         0x00000002u
#define EXS_PIPE_WAIT                     0x00000000u
#define EXS_PIPE_UNLIMITED_INSTANCES      255u
#define EXS_PIPE_RETRY_MILLISECONDS       5000u   /* the pipe could not be created, or could not
                                                     listen: try again after this pause        */

#define EXS_LATE_ANSWER_MILLISECONDS      1000u   /* the client waits for it: it is taken at once */

/* Pipe access for clients: read and write messages, set the read mode,
   wait -- but never create a pipe instance (FILE_CREATE_PIPE_INSTANCE, 0x4). */
#define EXS_PIPE_CLIENT_ACCESS            0x00120183u  /* FILE_READ_DATA | FILE_WRITE_DATA |
                                                          FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES |
                                                          READ_CONTROL | SYNCHRONIZE                 */
#define EXS_FILE_ALL_ACCESS               0x001F01FFu
#define EXS_ACL_REVISION                  2u
#define EXS_SECURITY_DESCRIPTOR_REVISION  1u
#define EXS_SECURITY_WORLD_RID            0u
#define EXS_SECURITY_NETWORK_RID          2u
#define EXS_SECURITY_LOCAL_SYSTEM_RID     18u
#define EXS_SECURITY_BUILTIN_DOMAIN_RID   32u
#define EXS_DOMAIN_ALIAS_RID_ADMINS       544u

/* The largest request and answer any of the pipes has. */
#define EXS_MESSAGE_MOST_BYTES            256u

__declspec(dllimport) HANDLE  WINAPI CreateEventW(void *sa, BOOL manualReset, BOOL initial, const WCHAR *name);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL waitAll,
                                                            DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD access, BOOL inherit, DWORD processId);
__declspec(dllimport) HANDLE  WINAPI CreateNamedPipeW(const WCHAR *name, DWORD openMode, DWORD pipeMode,
                                                      DWORD maxInstances, DWORD outBufferSize,
                                                      DWORD inBufferSize, DWORD defaultTimeout, void *sa);
__declspec(dllimport) BOOL    WINAPI ConnectNamedPipe(HANDLE pipe, EXS_OVERLAPPED *overlapped);
__declspec(dllimport) BOOL    WINAPI DisconnectNamedPipe(HANDLE pipe);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE file, void *buffer, DWORD size, DWORD *read,
                                              EXS_OVERLAPPED *overlapped);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE file, const void *buffer, DWORD size, DWORD *written,
                                               EXS_OVERLAPPED *overlapped);
__declspec(dllimport) BOOL    WINAPI GetOverlappedResult(HANDLE file, EXS_OVERLAPPED *overlapped, DWORD *bytes,
                                                         BOOL wait);
__declspec(dllimport) BOOL    WINAPI CancelIo(HANDLE file);
__declspec(dllimport) BOOL    WINAPI ImpersonateNamedPipeClient(HANDLE pipe);
__declspec(dllimport) BOOL    WINAPI RevertToSelf(void);
__declspec(dllimport) BOOL    WINAPI InitializeSecurityDescriptor(PVOID descriptor, DWORD revision);
__declspec(dllimport) BOOL    WINAPI SetSecurityDescriptorDacl(PVOID descriptor, BOOL present, PVOID dacl,
                                                               BOOL defaulted);
__declspec(dllimport) BOOL    WINAPI InitializeAcl(PVOID acl, DWORD length, DWORD revision);
__declspec(dllimport) BOOL    WINAPI AddAccessAllowedAce(PVOID acl, DWORD revision, DWORD mask, PVOID sid);
__declspec(dllimport) BOOL    WINAPI AddAccessDeniedAce(PVOID acl, DWORD revision, DWORD mask, PVOID sid);
__declspec(dllimport) BOOL    WINAPI AllocateAndInitializeSid(EXS_SID_IDENTIFIER_AUTHORITY *authority,
                                                              BYTE count, DWORD a0, DWORD a1, DWORD a2,
                                                              DWORD a3, DWORD a4, DWORD a5, DWORD a6,
                                                              DWORD a7, PVOID *sid);
__declspec(dllimport) PVOID   WINAPI FreeSid(PVOID sid);

HANDLE ExsOpenClientsProcess(HANDLE pipe, DWORD processId, DWORD desiredAccess, DWORD *error)
{
    HANDLE process;

    if (!ImpersonateNamedPipeClient(pipe)) {
        *error = EXS_ERROR_ACCESS_DENIED;
        return NULL;
    }
    process = OpenProcess(desiredAccess, FALSE, processId);
    *error = process != NULL ? EXS_ERROR_SUCCESS : GetLastError();
    RevertToSelf();
    if (process == NULL && *error == EXS_ERROR_SUCCESS) *error = EXS_ERROR_ACCESS_DENIED;
    return process;
}

/*---------------------------------------------------------------------------
  One operation on a pipe.
---------------------------------------------------------------------------*/

/* Make the OVERLAPPED ready for the next operation on the pipe: no status, no
   byte count, an offset of zero -- what Win32 requires for a device that does
   not seek, such as a pipe -- and its event not signalled.

   The offset is not a formality. ReadFile and WriteFile hand it to
   NtReadFile / NtWriteFile, which refuse a negative one with
   ERROR_INVALID_PARAMETER before the pipe file system sees the request;
   ConnectNamedPipe takes none. Left as the stack had it, this thread's
   offset depended on what the DLL_THREAD_ATTACH calls run at the thread's
   start had written there, which changes with the order in which the
   service's threads and its DLL loads happen. In one boot of seven
   (acceptance run #61) it was negative: the service accepted every client
   and failed every first read, and each client saw ERROR_PIPE_NOT_CONNECTED.
   test/pipeoffsetprobe.c shows the refusal on Windows 2000 and Windows XP
   alike. */
static void PrepareOverlapped(EXS_OVERLAPPED *overlapped)
{
    overlapped->Internal     = 0;
    overlapped->InternalHigh = 0;
    overlapped->Offset       = 0;
    overlapped->OffsetHigh   = 0;
    ResetEvent(overlapped->hEvent);
}

/* Wait for one overlapped operation, the service's stop (NULL: that is not waited for), or the
   time limit. Returns TRUE when the operation completed (its byte count in *bytes). */
static BOOL AwaitPipeIo(HANDLE pipe, EXS_OVERLAPPED *overlapped, HANDLE stopEvent, DWORD milliseconds, DWORD *bytes)
{
    HANDLE waits[2];
    waits[0] = overlapped->hEvent;
    waits[1] = stopEvent;
    if (WaitForMultipleObjects(stopEvent != NULL ? 2 : 1, waits, FALSE, milliseconds) == EXS_WAIT_OBJECT_0)
        return GetOverlappedResult(pipe, overlapped, bytes, FALSE);
    CancelIo(pipe);                                        /* stop, or the client is too slow */
    GetOverlappedResult(pipe, overlapped, bytes, TRUE);    /* the cancelled I/O has ended     */
    return FALSE;
}

/* Start an overlapped read or write and wait for it. */
static BOOL TransferMessage(HANDLE pipe, BOOL isWrite, void *buffer, DWORD size, EXS_OVERLAPPED *overlapped,
                            HANDLE stopEvent, DWORD milliseconds, DWORD *bytes)
{
    BOOL isStarted;
    PrepareOverlapped(overlapped);
    *bytes = 0;
    isStarted = isWrite ? WriteFile(pipe, buffer, size, NULL, overlapped)
                        : ReadFile(pipe, buffer, size, NULL, overlapped);
    if (!isStarted && GetLastError() != EXS_ERROR_IO_PENDING) return FALSE;
    return AwaitPipeIo(pipe, overlapped, stopEvent, milliseconds, bytes);
}

/* The client has its answer and closes its end, or it was too slow: the answer is not thrown away
   by the service's closing first. */
static void AwaitClientsLeave(const EXS_SERVED_PIPE *servedPipe, HANDLE pipe, EXS_OVERLAPPED *overlapped, HANDLE stopEvent)
{
    BYTE afterAnswer;
    DWORD bytes;
    TransferMessage(pipe, FALSE, &afterAnswer, sizeof(afterAnswer), overlapped, stopEvent, servedPipe->ClientMilliseconds,
                    &bytes);
}

/* Closed and not disconnected: a client that is about to read still finds the answer. */
void ExsSendLateAnswer(HANDLE pipe, const void *answer, DWORD answerBytes)
{
    EXS_OVERLAPPED overlapped;
    DWORD bytes;

    overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (overlapped.hEvent != NULL) {
        TransferMessage(pipe, TRUE, (void *)answer, answerBytes, &overlapped, NULL, EXS_LATE_ANSWER_MILLISECONDS, &bytes);
        CloseHandle(overlapped.hEvent);
    }
    CloseHandle(pipe);
}

/*---------------------------------------------------------------------------
  The pipe.
---------------------------------------------------------------------------*/

/* The pipe's DACL: NETWORK denied (no remote client), LocalSystem and
   Administrators in full, and for a pipe that is for everybody, Everyone may
   connect and exchange messages. */
static BOOL BuildPipeSecurity(BOOL isForAdministrators, DWORD *descriptor, DWORD *acl, DWORD aclBytes)
{
    EXS_SID_IDENTIFIER_AUTHORITY worldAuthority = { { 0, 0, 0, 0, 0, 1 } };
    EXS_SID_IDENTIFIER_AUTHORITY ntAuthority    = { { 0, 0, 0, 0, 0, 5 } };
    PVOID everyone = NULL, network = NULL, localSystem = NULL, administrators = NULL;
    BOOL isBuilt =
        AllocateAndInitializeSid(&worldAuthority, 1, EXS_SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone) &&
        AllocateAndInitializeSid(&ntAuthority, 1, EXS_SECURITY_NETWORK_RID, 0, 0, 0, 0, 0, 0, 0, &network) &&
        AllocateAndInitializeSid(&ntAuthority, 1, EXS_SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &localSystem) &&
        AllocateAndInitializeSid(&ntAuthority, 2, EXS_SECURITY_BUILTIN_DOMAIN_RID, EXS_DOMAIN_ALIAS_RID_ADMINS,
                                 0, 0, 0, 0, 0, 0, &administrators) &&
        InitializeAcl(acl, aclBytes, EXS_ACL_REVISION) &&
        AddAccessDeniedAce(acl, EXS_ACL_REVISION, EXS_FILE_ALL_ACCESS, network) &&
        AddAccessAllowedAce(acl, EXS_ACL_REVISION, EXS_FILE_ALL_ACCESS, localSystem) &&
        AddAccessAllowedAce(acl, EXS_ACL_REVISION, EXS_FILE_ALL_ACCESS, administrators) &&
        (isForAdministrators || AddAccessAllowedAce(acl, EXS_ACL_REVISION, EXS_PIPE_CLIENT_ACCESS, everyone)) &&
        InitializeSecurityDescriptor(descriptor, EXS_SECURITY_DESCRIPTOR_REVISION) &&
        SetSecurityDescriptorDacl(descriptor, TRUE, acl, FALSE);

    if (everyone != NULL)       FreeSid(everyone);
    if (network != NULL)        FreeSid(network);
    if (localSystem != NULL)    FreeSid(localSystem);
    if (administrators != NULL) FreeSid(administrators);
    return isBuilt;
}

static BOOL AwaitClient(HANDLE pipe, EXS_OVERLAPPED *overlapped, HANDLE stopEvent)
{
    DWORD error, bytes = 0;

    PrepareOverlapped(overlapped);
    if (ConnectNamedPipe(pipe, overlapped)) return TRUE;
    error = GetLastError();
    if (error == EXS_ERROR_PIPE_CONNECTED) return TRUE;                 /* the client came first */
    if (error == EXS_ERROR_IO_PENDING) return AwaitPipeIo(pipe, overlapped, stopEvent, EXS_INFINITE, &bytes);
    /* ERROR_NO_DATA: a client came and went. Anything else is not an answer this service's own
       instance should give: ask again after a pause, never in a loop that would hold the
       processor. */
    if (error != EXS_ERROR_NO_DATA) WaitForSingleObject(stopEvent, EXS_PIPE_RETRY_MILLISECONDS);
    return FALSE;
}

DWORD ExsServePipe(const EXS_SERVED_PIPE *servedPipe, HANDLE stopEvent)
{
    DWORD descriptor[16];                         /* SECURITY_DESCRIPTOR (20 bytes), aligned */
    DWORD acl[96];                                /* room for the four ACEs                  */
    DWORD request[EXS_MESSAGE_MOST_BYTES / sizeof(DWORD)], answer[EXS_MESSAGE_MOST_BYTES / sizeof(DWORD)];
    EXS_SECURITY_ATTRIBUTES attributes;
    EXS_OVERLAPPED overlapped;
    HANDLE pipe = INVALID_HANDLE_VALUE;
    DWORD firstInstance = EXS_FILE_FLAG_FIRST_PIPE_INSTANCE;

    if (servedPipe->RequestBytes > sizeof(request) || servedPipe->AnswerBytes > sizeof(answer) ||
        !BuildPipeSecurity(servedPipe->IsForAdministrators, descriptor, acl, sizeof(acl)))
        return 1;
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = descriptor;
    attributes.bInheritHandle = FALSE;
    overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (overlapped.hEvent == NULL) return 1;
    PrepareOverlapped(&overlapped);               /* every field defined from the start      */

    while (WaitForSingleObject(stopEvent, 0) != EXS_WAIT_OBJECT_0) {
        DWORD bytes = 0;

        if (pipe == INVALID_HANDLE_VALUE) {
            pipe = CreateNamedPipeW(servedPipe->Name,
                                    EXS_PIPE_ACCESS_DUPLEX | EXS_FILE_FLAG_OVERLAPPED | firstInstance,
                                    EXS_PIPE_TYPE_MESSAGE | EXS_PIPE_READMODE_MESSAGE | EXS_PIPE_WAIT,
                                    EXS_PIPE_UNLIMITED_INSTANCES, servedPipe->AnswerBytes, servedPipe->RequestBytes, 0,
                                    &attributes);
            if (pipe == INVALID_HANDLE_VALUE) {
                WaitForSingleObject(stopEvent, EXS_PIPE_RETRY_MILLISECONDS);
                continue;
            }
        }
        if (AwaitClient(pipe, &overlapped, stopEvent) &&
            TransferMessage(pipe, FALSE, request, servedPipe->RequestBytes, &overlapped, stopEvent,
                            servedPipe->ClientMilliseconds, &bytes) &&
            bytes == servedPipe->RequestBytes) {
            if (!servedPipe->Answer(pipe, request, answer)) {
                /* This client waits for its answer: another instance for the next one, which is not
                   the first as long as the client has this one. */
                pipe = INVALID_HANDLE_VALUE;
                firstInstance = 0;
                continue;
            }
            if (TransferMessage(pipe, TRUE, answer, servedPipe->AnswerBytes, &overlapped, stopEvent,
                                servedPipe->ClientMilliseconds, &bytes))
                AwaitClientsLeave(servedPipe, pipe, &overlapped, stopEvent);
        }
        DisconnectNamedPipe(pipe);
    }

    if (pipe != INVALID_HANDLE_VALUE) CloseHandle(pipe);
    CloseHandle(overlapped.hEvent);
    return 0;
}
