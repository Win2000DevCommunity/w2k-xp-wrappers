/*===========================================================================
  exaskservice.c -- ExCore's way to ask the ExSvcHost service something: one
                    request, one answer, over a named pipe.

  The service runs as the system for the life of Windows and does what Windows
  XP's kernel or its services do for a program and Windows 2000's do not
  (modules/exsvchost; the server's half of this is exsvchost_pipe.c). Each of
  its parts has a pipe of its own, and the header that describes the part has
  the pipe's name and the two messages.

  The request and the answer are written and read separately (not with
  TransactNamedPipe) for one fact: the service drops a client that has not sent
  its request in a while -- one slow client must not keep the others waiting --,
  and a client held up that long between connecting and writing (paged out on a
  machine short of memory, say) finds the pipe disconnected. Such a request
  never reached the service, which has not acted on it, so it is sent again on a
  new connection. A request that the service may have seen is never sent twice.

  One thread of the service answers one client after the other. Those who wait
  for the pipe are woken together when it is free, one of them gets it, and the
  others wait again: as long as the caller allows, however often that is. (Three
  attempts, as it was before, were too few with eight threads asking at once: a
  request was given up that nobody noticed.)
===========================================================================*/
#define EXCORE_BUILD
#include "excore.h"

#define ERROR_FILE_NOT_FOUND_       2u
#define ERROR_PATH_NOT_FOUND_       3u
#define ERROR_INVALID_DATA_         13u
#define ERROR_BROKEN_PIPE_          109u
#define ERROR_PIPE_BUSY_            231u
#define ERROR_NO_DATA_              232u
#define ERROR_PIPE_NOT_CONNECTED_   233u
#define ERROR_SERVICE_NOT_ACTIVE_   1062u

#define FILE_READ_DATA_             0x0001u
#define FILE_WRITE_DATA_            0x0002u
#define FILE_WRITE_ATTRIBUTES_      0x0100u
#define SYNCHRONIZE_                0x00100000u
#define OPEN_EXISTING_              3u
#define SECURITY_SQOS_PRESENT_      0x00100000u
#define SECURITY_IMPERSONATION_     0x00020000u     /* SecurityImpersonation << 16            */
#define PIPE_READMODE_MESSAGE_      0x00000002u

#define EXCHANGE_ATTEMPTS           3               /* for a request the service did not see  */

__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD shareMode, PVOID attributes,
                                                DWORD creation, DWORD flags, HANDLE templateFile);
__declspec(dllimport) BOOL   WINAPI WaitNamedPipeW(LPCWSTR name, DWORD milliseconds);
__declspec(dllimport) BOOL   WINAPI SetNamedPipeHandleState(HANDLE pipe, DWORD *mode, DWORD *maxCollection,
                                                            DWORD *collectTimeout);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE file, const void *buffer, DWORD size, DWORD *written, PVOID overlapped);
__declspec(dllimport) BOOL   WINAPI ReadFile(HANDLE file, void *buffer, DWORD size, DWORD *read, PVOID overlapped);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) DWORD  WINAPI GetTickCount(void);

/* INVALID_HANDLE_VALUE, and why as the last error. */
static HANDLE ConnectToService(LPCWSTR pipeName, DWORD waitMilliseconds)
{
    DWORD start = GetTickCount(), elapsed;
    HANDLE pipe;

    for (;;) {
        pipe = CreateFileW(pipeName, FILE_READ_DATA_ | FILE_WRITE_DATA_ | FILE_WRITE_ATTRIBUTES_ | SYNCHRONIZE_, 0, NULL,
                           OPEN_EXISTING_, SECURITY_SQOS_PRESENT_ | SECURITY_IMPERSONATION_, NULL);
        if (pipe != INVALID_HANDLE_VALUE || GetLastError() != ERROR_PIPE_BUSY_) return pipe;
        elapsed = GetTickCount() - start;
        if (elapsed >= waitMilliseconds) return INVALID_HANDLE_VALUE;
        WaitNamedPipeW(pipeName, waitMilliseconds - elapsed);
    }
}

/* One exchange. *isSent: the request has reached the pipe. */
static DWORD ExchangeMessages(LPCWSTR pipeName, const void *request, DWORD requestBytes, void *answer, DWORD answerBytes,
                              DWORD waitMilliseconds, BOOL *isSent)
{
    HANDLE pipe = ConnectToService(pipeName, waitMilliseconds);
    DWORD readMode = PIPE_READMODE_MESSAGE_, bytes = 0, error;

    *isSent = FALSE;
    if (pipe == INVALID_HANDLE_VALUE) {
        error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND_ || error == ERROR_PATH_NOT_FOUND_ || error == ERROR_PIPE_BUSY_
             ? ERROR_SERVICE_NOT_ACTIVE_ : error;
    }
    if (!SetNamedPipeHandleState(pipe, &readMode, NULL, NULL) || !WriteFile(pipe, request, requestBytes, &bytes, NULL)) {
        error = GetLastError();
    } else {
        *isSent = TRUE;
        error = !ReadFile(pipe, answer, answerBytes, &bytes, NULL) ? GetLastError()
              : bytes != answerBytes ? ERROR_INVALID_DATA_ : 0;
    }
    CloseHandle(pipe);
    return error;
}

DWORD WINAPI ExCoreAskService(LPCWSTR pipeName, const void *request, DWORD requestBytes, void *answer, DWORD answerBytes,
                              DWORD waitMilliseconds)
{
    DWORD error;
    BOOL isSent;
    int exchange = 0;

    do {
        error = ExchangeMessages(pipeName, request, requestBytes, answer, answerBytes, waitMilliseconds, &isSent);
    } while (!isSent && ++exchange < EXCHANGE_ATTEMPTS &&
             (error == ERROR_PIPE_NOT_CONNECTED_ || error == ERROR_BROKEN_PIPE_ || error == ERROR_NO_DATA_));
    return error;
}
