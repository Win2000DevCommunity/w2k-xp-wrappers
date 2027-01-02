/*===========================================================================
  exadvapi_idletask.c -- ExAdvapi: Windows XP's idle tasks, the program's half.

      RegisterIdleTask     work for the time when nobody uses the computer:
                           "start" is set when it may be done, "stop" when it
                           has to stop
      UnregisterIdleTask   the work is done, or will not be
      ProcessIdleTasks     all of it now: "rundll32 advapi32.dll,ProcessIdleTasks"

  Windows XP's advapi32 (5.1.2600.5512, ItCli...) makes the two events and asks
  the Task Scheduler service over RPC; here the ExSvcHost service keeps the tasks
  and is asked over its named pipe. include/exidletasks.h has the rules, and
  modules/exsvchost/exsvchost_idletasks.c the service's half.

  As on Windows XP: only administrators and the system have idle tasks
  (ERROR_ACCESS_DENIED for everybody else); RPC_S_SERVER_UNAVAILABLE when nobody
  keeps them; RPC_X_ENUM_VALUE_OUT_OF_RANGE for a task number of more than 15
  bits, which Windows XP's RPC does not take as far as the service; a failed
  registration leaves no events; UnregisterIdleTask closes both events and always
  succeeds.
===========================================================================*/
#include "excore.h"
#include "exidletasks.h"

#define ERROR_INVALID_DATA_         13u
#define ERROR_SERVICE_NOT_ACTIVE_   1062u
#define RPC_S_SERVER_UNAVAILABLE_   1722u
#define RPC_X_ENUM_VALUE_OUT_OF_RANGE_ 1781u
#define LARGEST_RPC_ENUM            0x7FFFu

__declspec(dllimport) HANDLE WINAPI CreateEventW(PVOID attributes, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD  WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);

/* One request to the keeper of the idle tasks, with its answer's error for an error on the way. */
static DWORD AskForIdleTask(EXIDLETASKS_REQUEST *request, EXIDLETASKS_ANSWER *answer)
{
    DWORD error;
    request->Version = EXIDLETASKS_PROTOCOL_VERSION;
    request->ProcessId = GetCurrentProcessId();
    error = ExCoreAskService(EXIDLETASKS_PIPE_NAME, request, sizeof(*request), answer, sizeof(*answer),
                             EXIDLETASKS_CLIENT_WAIT_MILLISECONDS);
    if (error == ERROR_SERVICE_NOT_ACTIVE_) return RPC_S_SERVER_UNAVAILABLE_;
    if (error != 0) return error;
    return answer->Version == EXIDLETASKS_PROTOCOL_VERSION ? answer->Error : ERROR_INVALID_DATA_;
}

DWORD WINAPI ExAdvapiRegisterIdleTask(DWORD taskNumber, HANDLE *idleTask, HANDLE *startEvent, HANDLE *stopEvent)
{
    EXIDLETASKS_REQUEST request;
    EXIDLETASKS_ANSWER answer;
    DWORD error;

    *stopEvent = NULL;
    *startEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (*startEvent != NULL) *stopEvent = CreateEventW(NULL, TRUE, TRUE, NULL);
    if (*stopEvent == NULL) {
        error = GetLastError();
    } else if (taskNumber > LARGEST_RPC_ENUM) {
        error = RPC_X_ENUM_VALUE_OUT_OF_RANGE_;
    } else {
        request.Operation = EXIDLETASKS_REGISTER;
        request.TaskNumber = taskNumber;
        request.StartEvent = (unsigned long)(ULONG_PTR)*startEvent;
        request.StopEvent = (unsigned long)(ULONG_PTR)*stopEvent;
        request.Registration = 0;
        error = AskForIdleTask(&request, &answer);
    }
    if (error == 0) {
        *idleTask = (HANDLE)(ULONG_PTR)answer.Registration;
        return 0;
    }
    if (*startEvent != NULL) { CloseHandle(*startEvent); *startEvent = NULL; }
    if (*stopEvent != NULL)  { CloseHandle(*stopEvent);  *stopEvent = NULL; }
    return error;
}

DWORD WINAPI ExAdvapiUnregisterIdleTask(HANDLE idleTask, HANDLE startEvent, HANDLE stopEvent)
{
    EXIDLETASKS_REQUEST request;
    EXIDLETASKS_ANSWER answer;

    request.Operation = EXIDLETASKS_UNREGISTER;
    request.TaskNumber = request.StartEvent = request.StopEvent = 0;
    request.Registration = (unsigned long)(ULONG_PTR)idleTask;
    AskForIdleTask(&request, &answer);
    if (startEvent != NULL) CloseHandle(startEvent);
    if (stopEvent != NULL)  CloseHandle(stopEvent);
    return 0;
}

DWORD WINAPI ExAdvapiProcessIdleTasks(void)
{
    EXIDLETASKS_REQUEST request;
    EXIDLETASKS_ANSWER answer;

    request.Operation = EXIDLETASKS_PROCESS;
    request.TaskNumber = request.StartEvent = request.StopEvent = request.Registration = 0;
    return AskForIdleTask(&request, &answer);
}
