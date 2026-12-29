/*===========================================================================
  exadvapi_serviceevents.c -- the service controller tells WMI what happens to the
                              services.

  WHAT WINDOWS XP DOES (services.exe 5.1.2600.5512, read with its symbols)
  -----------------------------------------------------------------------
  The controller is a WMI event provider of the kind that does without COM
  (ncobjapi.dll): "SCM Event Provider" in root\cimv2. Each of its messages is an event of
  a class of its own, derived from MSFT_SCMEventLogEvent, with the message's values as
  properties:
      - everything Windows 2000's controller writes into the System log: a service that
        did not start, and why, one that ended with an error, a driver that was not
        loaded, ... (numbers 7000 to 7032);
      - 7035, MSFT_NetServiceControlSuccess: a program has started, stopped, paused or
        continued a service, with the user who did (ScLogControlEvent, called by
        RStartServiceW and ScSendControl);
      - 7036, MSFT_NetServiceStatusSuccess: a service runs, is paused or has stopped --
        once the automatic start is over (RSetServiceStatus);
      - 7034: a service has ended and nothing is to be done about it;
      - 7038: a service's user could not log on.
  The words for a control and a state come from the controller's resources, in the
  language of Windows. The controller writes nothing into the log itself: a permanent
  subscription, which Setup makes, writes every one of these events there.

  HOW IT IS DONE HERE
  -------------------
  Windows 2000's controller goes on writing its messages into the log. What it writes, and
  what programs and services say to it, is seen on the way (the imports of services.exe
  and its interface's table of routines, see exadvapi_servicestart.c), and becomes the
  same events: the classes are in modules/exwmiprv/xpservices.mof. 7035 and 7036 are
  events only; the log's texts for them came with Windows XP.

  The words are those of Windows 2000's own console for the services, in every language
  there is (filemgmt.dll). An English Windows says what Windows XP says ("running", where
  that console has "Started"): programs compare it.

  Nothing here may hold the controller up. Its threads only note what has happened, in a
  list of a limited length; a thread of this file's does the rest. It has the display
  names read out of the registry, not out of the records, which are locked by turns. And
  ncobjapi.dll needs nothing but a pipe: WMI may run or not.

  One value has to be looked for. When a service's user cannot log on, Windows 2000's
  message (7013) does not say which service it is. But the controller has just made the
  name of the secret with the password, "_SC_" and the service's name, on the same thread
  (ScLogonService): it goes through RtlInitUnicodeString.
===========================================================================*/
#include "exadvapi_controller.h"

typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID parameter);
typedef struct { ULONG_PTR parts[6]; } CRITICAL_SECTION_;             /* RTL_CRITICAL_SECTION, 24 bytes */
typedef struct { USHORT length, capacity; LPWSTR text; } UNICODE_STRING_;

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR fileName);
__declspec(dllimport) HMODULE WINAPI LoadLibraryExW(LPCWSTR fileName, HANDLE file, DWORD flags);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) INT     WINAPI LCMapStringW(DWORD locale, DWORD flags, LPCWSTR source, INT sourceLength, LPWSTR target, INT targetLength);
__declspec(dllimport) WORD    WINAPI GetUserDefaultUILanguage(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stack, THREAD_ROUTINE routine, PVOID parameter,
                                                  DWORD flags, DWORD *threadId);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI TlsAlloc(void);
__declspec(dllimport) PVOID   WINAPI TlsGetValue(DWORD index);
__declspec(dllimport) BOOL    WINAPI TlsSetValue(DWORD index, PVOID value);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) void    WINAPI SetLastError(DWORD error);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID memory);
__declspec(dllimport) VOID    WINAPI InitializeCriticalSection(CRITICAL_SECTION_ *section);
__declspec(dllimport) VOID    WINAPI EnterCriticalSection(CRITICAL_SECTION_ *section);
__declspec(dllimport) VOID    WINAPI LeaveCriticalSection(CRITICAL_SECTION_ *section);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options, DWORD access, HANDLE *opened);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE key, LPCWSTR name, DWORD *reserved, DWORD *type, PVOID data, DWORD *bytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE key);
__declspec(dllimport) BOOL    WINAPI OpenThreadToken(HANDLE thread, DWORD access, BOOL openAsSelf, HANDLE *token);
__declspec(dllimport) BOOL    WINAPI GetTokenInformation(HANDLE token, DWORD informationClass, PVOID information, DWORD bytes, DWORD *needed);
__declspec(dllimport) BOOL    WINAPI ConvertSidToStringSidW(PVOID sid, LPWSTR *text);

#define HKEY_LOCAL_MACHINE_             ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_                0x0001UL
#define REG_SZ_                         1
#define REG_EXPAND_SZ_                  2
#define TOKEN_QUERY_                    0x0008UL
#define TOKEN_USER_CLASS                1
#define LMEM_ZEROINIT_                  0x0040           /* and fixed */
#define WAIT_TIMEOUT_                   258
#define INFINITE_                       0xFFFFFFFFUL
#define NO_ERROR_                       0
#define NO_TLS_INDEX                    0xFFFFFFFFUL     /* TLS_OUT_OF_INDEXES */
#define LOAD_AS_DATA                    2                /* LOAD_LIBRARY_AS_DATAFILE */
#define LOCALE_SYSTEM_DEFAULT_          0x0800
#define LCMAP_LOWERCASE_                0x0100
#define PRIMARY_LANGUAGE(language)      ((language) & 0x3FF)
#define LANGUAGE_ENGLISH                0x09

/*===========================================================================
  Section 1 -- the events: Windows XP's classes, and the values of the controller's
  messages they are made of.
===========================================================================*/
/* The values, in the message's order, a letter for each: */
#define TEXT_                           't'              /* a text */
#define DECIMAL_                        'd'              /* a number */
#define HEXADECIMAL_                    'x'              /* one written in hexadecimal */
#define ERROR_                          'e'              /* a Windows error, "%%5": the log shows its text; or an NT status, in hexadecimal */
/* ... and those this file notes itself: */
#define SERVICE_                        's'              /* a service's name, for its display name */
#define CONTROL_                        'c'              /* what a program tells it, a number, for the word */
#define STATE_                          'r'              /* its state */
#define USER_OF_                        'u'              /* a service's name again, for its user */
#define MOST_VALUES                     5

typedef struct {
    WORD    number;                                      /* the message's, without its severity and origin */
    LPCWSTR className, properties;                       /* the properties as ncobjapi.dll wants them */
    CHAR    values[MOST_VALUES + 1];
} EVENT_KIND;

/* The first four are the ones Windows 2000 has no message for. */
enum { KIND_CONTROL, KIND_STATE, KIND_LOGON, KIND_CRASH_WITHOUT_ACTION };
static const EVENT_KIND kEventKinds[] = {
    { 7035, L"MSFT_NetServiceControlSuccess",      L"Service!s! Control!s! sid!s!",                                       "sct" },
    { 7036, L"MSFT_NetServiceStatusSuccess",       L"Service!s! Control!s!",                                              "sr" },
    { 7038, L"MSFT_NetFirstLogonFailedII",         L"Service!s! Account!s! Error!u!",                                     "tue" },
    { 7034, L"MSFT_NetServiceCrashNoAction",       L"Service!s! TimesFailed!u!",                                          "td" },
    { 7000, L"MSFT_NetServiceStartFailed",         L"Service!s! Error!u!",                                                "te" },
    { 7001, L"MSFT_NetServiceStartFailedII",       L"Service!s! DependedOnService!s! Error!u!",                           "tte" },
    { 7002, L"MSFT_NetServiceStartFailedGroup",    L"Service!s! Group!s!",                                                "tt" },
    { 7003, L"MSFT_NetServiceStartFailedNone",     L"Service!s! NonExistingService!s!",                                   "tt" },
    { 7005, L"MSFT_NetCallToFunctionFailed",       L"FunctionName!s! Error!u!",                                           "te" },
    { 7006, L"MSFT_NetCallToFunctionFailedII",     L"FunctionName!s! Argument!s! Error!u!",                               "tte" },
    { 7007, L"MSFT_NetRevertedToLastKnownGood",    L"",                                                                   "" },
    { 7008, L"MSFT_NetBadAccount",                 L"",                                                                   "" },
    { 7009, L"MSFT_NetConnectionTimeout",          L"Milliseconds!u! Service!s!",                                         "dt" },
    { 7010, L"MSFT_NetReadfileTimeout",            L"Milliseconds!u!",                                                    "d" },
    { 7011, L"MSFT_NetTransactTimeout",            L"Milliseconds!u! Service!s!",                                         "dt" },
    { 7012, L"MSFT_NetTransactInvalid",            L"",                                                                   "" },
    { 7015, L"MSFT_NetInvalidDriverDependency",    L"Driver!s!",                                                          "t" },
    { 7016, L"MSFT_NetBadServiceState",            L"Service!s! State!u!",                                                "tx" },
    { 7017, L"MSFT_NetCircularDependencyDemand",   L"Service!s!",                                                         "t" },
    { 7018, L"MSFT_NetCircularDependencyAuto",     L"",                                                                   "" },
    { 7019, L"MSFT_NetDependOnLaterService",       L"Service!s!",                                                         "t" },
    { 7020, L"MSFT_NetDependOnLaterGroup",         L"Service!s!",                                                         "t" },
    { 7021, L"MSFT_NetSevereServiceFailed",        L"Service!s!",                                                         "t" },
    { 7022, L"MSFT_NetServiceStartHung",           L"Service!s!",                                                         "t" },
    { 7023, L"MSFT_NetServiceExitFailed",          L"Service!s! Error!u!",                                                "te" },
    { 7024, L"MSFT_NetServiceExitFailedSpecific",  L"Service!s! Error!u!",                                                "td" },
    { 7026, L"MSFT_NetBootSystemDriversFailed",    L"DriverList!s!",                                                      "t" },
    { 7028, L"MSFT_NetTakeOwnership",              L"RegistryKey!s!",                                                     "t" },
    { 7030, L"MSFT_NetServiceNotInteractive",      L"Service!s!",                                                         "t" },
    { 7031, L"MSFT_NetServiceCrash",               L"Service!s! TimesFailed!u! ActionDelay!u! ActionType!u! Action!s!",   "tdddt" },
    { 7032, L"MSFT_NetServiceRecoveryFailed",      L"ActionType!u! Action!s! Service!s! Error!u!",                        "dtte" },
};
#define EVENT_KINDS                     (sizeof(kEventKinds) / sizeof(kEventKinds[0]))
#define NUMBER_OF_FAILED_LOGON          7013             /* Windows 2000's own; for Windows XP's 7038 */
#define NUMBER_OF_CRASH                 7031
#define CRASH_VALUES                    5
#define CRASH_ACTION                    3                /* the place of ActionType: "0" is no action */

/*===========================================================================
  Section 2 -- what has happened is noted.
===========================================================================*/
typedef struct SERVICE_REPORT_ {
    struct SERVICE_REPORT_ *next;
    const EVENT_KIND       *kind;
    DWORD                   valueCount;
    WCHAR                   values[1];                   /* each with its NUL, one behind the other */
} SERVICE_REPORT;

#define MOST_REPORTS                    512              /* that wait; when Windows starts there are some hundred */
#define LONGEST_VALUE                   1024             /* characters; the list of drivers is cut off */

static CRITICAL_SECTION_ g_reportsLock;
static SERVICE_REPORT   *g_firstReport, *g_lastReport;
static DWORD             g_reportCount;
static HANDLE            g_reported;                     /* event */
static LONG volatile     g_reportThreadStarted;
static HANDLE            g_controllerThread;

static DWORD WINAPI ReportThread(PVOID parameter);

static DWORD LengthOf(LPCWSTR text)
{
    DWORD length = 0;
    while (length < LONGEST_VALUE && text[length] != 0) length++;
    return length;
}

/* Never waits, and never fails for its caller; it leaves the thread's last error alone. */
static void Report(const EVENT_KIND *kind, const LPCWSTR *values, DWORD count)
{
    DWORD lastError = GetLastError(), characters = 0, index, character, threadId;
    SERVICE_REPORT *report = NULL;
    BOOL isNoted = FALSE;
    WCHAR *target;
    HANDLE thread;

    if (g_reported == NULL) return;
    for (index = 0; index < count; index++) characters += values[index] != NULL ? LengthOf(values[index]) + 1 : 1;
    report = (SERVICE_REPORT *)LocalAlloc(LMEM_ZEROINIT_, sizeof(*report) + characters * sizeof(WCHAR));
    if (report != NULL) {
        report->kind = kind;
        report->valueCount = count;
        target = report->values;
        for (index = 0; index < count; index++) {
            DWORD length = values[index] != NULL ? LengthOf(values[index]) : 0;
            for (character = 0; character < length; character++) target[character] = values[index][character];
            target += length + 1;                        /* the memory was zeros */
        }
        EnterCriticalSection(&g_reportsLock);
        if (g_reportCount < MOST_REPORTS) {
            if (g_lastReport != NULL) g_lastReport->next = report;
            else g_firstReport = report;
            g_lastReport = report;
            g_reportCount++;
            isNoted = TRUE;
        }
        LeaveCriticalSection(&g_reportsLock);
        if (!isNoted) LocalFree(report);
        else SetEvent(g_reported);
    }
    if (isNoted && InterlockedExchange(&g_reportThreadStarted, TRUE) == FALSE) {
        thread = CreateThread(NULL, 0, ReportThread, NULL, 0, &threadId);
        if (thread != NULL) CloseHandle(thread);
        else InterlockedExchange(&g_reportThreadStarted, FALSE);                /* the next report tries again */
    }
    SetLastError(lastError);
}

static SERVICE_REPORT *NextReport(void)
{
    SERVICE_REPORT *report;
    EnterCriticalSection(&g_reportsLock);
    report = g_firstReport;
    if (report != NULL) {
        g_firstReport = report->next;
        if (g_firstReport == NULL) g_lastReport = NULL;
        g_reportCount--;
    }
    LeaveCriticalSection(&g_reportsLock);
    return report;
}

/* The value behind another one in a report. */
static LPCWSTR ValueBehind(LPCWSTR value)
{
    while (*value != 0) value++;
    return value + 1;
}

/*===========================================================================
  Section 3 -- what programs and services say (the controller's interface).
===========================================================================*/
/* [MS-SCMR] documents the operation numbers. */
#define OPERATION_CONTROL_SERVICE       1
#define OPERATION_SET_SERVICE_STATUS    7
#define SERVICE_CONTROL_STOP_           1
#define SERVICE_CONTROL_PAUSE_          2
#define SERVICE_CONTROL_CONTINUE_       3
#define CONTROL_START                   0                /* not one a service gets */

typedef struct { DWORD type, state, acceptedControls, exitCode, ownExitCode, checkPoint, waitHint; } SERVICE_STATUS_;
typedef DWORD (WINAPI *CONTROL_SERVICE_ROUTINE)(CONTROLLER_HANDLE *handle, DWORD control, SERVICE_STATUS_ *status);
typedef DWORD (WINAPI *SET_STATUS_ROUTINE)(CONTROLLER_HANDLE *handle, SERVICE_STATUS_ *status);
static CONTROL_SERVICE_ROUTINE g_controlService;
static SET_STATUS_ROUTINE      g_setServiceStatus;

/* A digit is all it takes. */
static void WriteDigit(WCHAR digit[2], DWORD number) { digit[0] = (WCHAR)('0' + number); digit[1] = 0; }

/* The user whose request the thread serves, as text, the caller's to free; NULL when he is not known. */
static LPWSTR SidOfClient(void)
{
    typedef LONG (WINAPI *IMPERSONATE_ROUTINE)(PVOID binding);
    typedef LONG (WINAPI *REVERT_ROUTINE)(void);
    HMODULE runtime = GetModuleHandleW(L"rpcrt4.dll");
    IMPERSONATE_ROUTINE impersonate = runtime != NULL ? (IMPERSONATE_ROUTINE)GetProcAddress(runtime, "RpcImpersonateClient") : NULL;
    REVERT_ROUTINE revert = runtime != NULL ? (REVERT_ROUTINE)GetProcAddress(runtime, "RpcRevertToSelf") : NULL;
    struct { PVOID sid; DWORD attributes; BYTE room[80]; } user;                /* TOKEN_USER; a SID has 68 bytes at most */
    HANDLE token = NULL;
    LPWSTR text = NULL;
    DWORD bytes;

    if (impersonate == NULL || revert == NULL || impersonate(NULL) != 0) return NULL;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_, TRUE, &token)) token = NULL;
    revert();
    if (token == NULL) return NULL;
    if (!GetTokenInformation(token, TOKEN_USER_CLASS, &user, sizeof(user), &bytes) || !ConvertSidToStringSidW(user.sid, &text)) text = NULL;
    CloseHandle(token);
    return text;
}

static void ReportControl(const CONTROLLER_HANDLE *handle, DWORD control)
{
    WCHAR digit[2];
    LPWSTR sid = SidOfClient();
    LPCWSTR values[3] = { handle->service->name, digit, sid };
    WriteDigit(digit, control);
    Report(&kEventKinds[KIND_CONTROL], values, 3);
    LocalFree(sid);
}

void ExaServiceWasStarted(const CONTROLLER_HANDLE *handle)
{
    if (IsServiceHandle(handle)) ReportControl(handle, CONTROL_START);
}

/* A driver is told nothing: the controller unloads it. */
static DWORD WINAPI ControllerControlService(CONTROLLER_HANDLE *handle, DWORD control, SERVICE_STATUS_ *status)
{
    DWORD answer = g_controlService(handle, control, status);
    if (answer == NO_ERROR_ && (control == SERVICE_CONTROL_STOP_ || control == SERVICE_CONTROL_PAUSE_ || control == SERVICE_CONTROL_CONTINUE_) &&
        IsServiceHandle(handle) && (handle->service->type & SERVICE_TYPE_WIN32) != 0) ReportControl(handle, control);
    return answer;
}

/* A new state is told before what the controller has to say about it ("ended with an error"),
   which it says before the routine returns: until then the state is this thread's to tell. */
typedef struct { LPCWSTR serviceName; DWORD state; } STATE_TO_TELL;
static DWORD g_stateToTell = NO_TLS_INDEX;

static void TellState(void)
{
    DWORD lastError = GetLastError();                    /* TlsGetValue forgets it, and the controller may ask for it */
    const STATE_TO_TELL *told = g_stateToTell != NO_TLS_INDEX ? (const STATE_TO_TELL *)TlsGetValue(g_stateToTell) : NULL;
    WCHAR digit[2];
    LPCWSTR values[2] = { NULL, digit };
    SetLastError(lastError);
    if (told == NULL) return;
    TlsSetValue(g_stateToTell, NULL);
    values[0] = told->serviceName;
    WriteDigit(digit, told->state);
    Report(&kEventKinds[KIND_STATE], values, 2);
}

static DWORD WINAPI ControllerSetServiceStatus(CONTROLLER_HANDLE *handle, SERVICE_STATUS_ *status)
{
    STATE_TO_TELL told;
    DWORD answer;
    if (g_stateToTell == NO_TLS_INDEX || !IsServiceHandle(handle) || status == NULL || status->state == handle->service->state ||
        (status->state != SERVICE_STATE_STOPPED && status->state != SERVICE_STATE_RUNNING && status->state != SERVICE_STATE_PAUSED) ||
        WaitForSingleObject(g_controllerThread, 0) == WAIT_TIMEOUT_)            /* the automatic start is not over */
        return g_setServiceStatus(handle, status);
    told.serviceName = handle->service->name;            /* the handle keeps the record */
    told.state = status->state;
    TlsSetValue(g_stateToTell, &told);
    answer = g_setServiceStatus(handle, status);
    if (answer == NO_ERROR_) TellState();
    else TlsSetValue(g_stateToTell, NULL);
    return answer;
}

void ExaTakeEventRoutines(PVOID *routines, DWORD count)
{
    if (g_reported == NULL || count <= OPERATION_SET_SERVICE_STATUS) return;
    g_controlService = (CONTROL_SERVICE_ROUTINE)routines[OPERATION_CONTROL_SERVICE];
    g_setServiceStatus = (SET_STATUS_ROUTINE)routines[OPERATION_SET_SERVICE_STATUS];
    routines[OPERATION_CONTROL_SERVICE] = (PVOID)ControllerControlService;
    routines[OPERATION_SET_SERVICE_STATUS] = (PVOID)ControllerSetServiceStatus;
}

/*===========================================================================
  Section 4 -- what the controller writes into the System log.
===========================================================================*/
static HANDLE (WINAPI *g_registerEventSource)(LPCWSTR server, LPCWSTR source);
static BOOL   (WINAPI *g_deregisterEventSource)(HANDLE log);
static BOOL   (WINAPI *g_reportEvent)(HANDLE log, WORD type, WORD category, DWORD eventId, PVOID user, WORD count, DWORD dataBytes,
                                      const LPCWSTR *texts, PVOID data);
static VOID   (WINAPI *g_initUnicodeString)(UNICODE_STRING_ *string, LPCWSTR text);

/* The log's service is not there yet, and the controller would say nothing: it says it to this. */
static BYTE g_noLog;

static HANDLE WINAPI ControllerRegisterEventSourceW(LPCWSTR server, LPCWSTR source)
{
    HANDLE log = g_registerEventSource(server, source);
    return log != NULL ? log : (HANDLE)&g_noLog;
}

static BOOL WINAPI ControllerDeregisterEventSource(HANDLE log)
{
    return log == (HANDLE)&g_noLog || g_deregisterEventSource(log);
}

/* The service whose user is being logged on: a start has the controller to itself, so there is
   one at a time; the thread tells whether it is still that one. */
#define SECRET_BEGINNING                L"_SC_"
#define SECRET_BEGINNING_LENGTH         4
#define SERVICE_NAME_CHARACTERS         257              /* with the NUL: the controller takes no longer one */
static DWORD g_logonThreadId;
static WCHAR g_logonService[SERVICE_NAME_CHARACTERS];

static VOID WINAPI ControllerRtlInitUnicodeString(UNICODE_STRING_ *string, LPCWSTR text)
{
    DWORD index;
    g_initUnicodeString(string, text);
    if (text == NULL) return;
    for (index = 0; index < SECRET_BEGINNING_LENGTH; index++) if (text[index] != SECRET_BEGINNING[index]) return;
    EnterCriticalSection(&g_reportsLock);
    for (index = 0; index < SERVICE_NAME_CHARACTERS - 1 && text[SECRET_BEGINNING_LENGTH + index] != 0; index++)
        g_logonService[index] = text[SECRET_BEGINNING_LENGTH + index];
    g_logonService[index] = 0;
    g_logonThreadId = GetCurrentThreadId();
    LeaveCriticalSection(&g_reportsLock);
}

/* Windows XP names the service as its key is named here. */
static void ReportFailedLogon(LPCWSTR error)
{
    WCHAR service[SERVICE_NAME_CHARACTERS];
    LPCWSTR values[3] = { service, service, error };
    DWORD index;
    BOOL isKnown;
    EnterCriticalSection(&g_reportsLock);
    isKnown = g_logonThreadId == GetCurrentThreadId();
    for (index = 0; index < SERVICE_NAME_CHARACTERS; index++) service[index] = g_logonService[index];
    g_logonThreadId = 0;
    LeaveCriticalSection(&g_reportsLock);
    if (isKnown) Report(&kEventKinds[KIND_LOGON], values, 3);
}

static BOOL WINAPI ControllerReportEventW(HANDLE log, WORD type, WORD category, DWORD eventId, PVOID user, WORD count, DWORD dataBytes,
                                          const LPCWSTR *texts, PVOID data)
{
    BOOL isWritten = log != (HANDLE)&g_noLog && g_reportEvent(log, type, category, eventId, user, count, dataBytes, texts, data);
    WORD number = (WORD)eventId;
    DWORD index;
    TellState();
    if (number == NUMBER_OF_FAILED_LOGON && count == 1) {
        ReportFailedLogon(texts[0]);
    } else if (number == NUMBER_OF_CRASH && count == CRASH_VALUES && texts[CRASH_ACTION][0] == '0' && texts[CRASH_ACTION][1] == 0) {
        Report(&kEventKinds[KIND_CRASH_WITHOUT_ACTION], texts, 2);              /* the service, and how often */
    } else {
        for (index = KIND_CRASH_WITHOUT_ACTION + 1; index < EVENT_KINDS && kEventKinds[index].number != number; index++) ;
        if (index < EVENT_KINDS && count <= MOST_VALUES) Report(&kEventKinds[index], texts, count);
    }
    return isWritten;
}

/*===========================================================================
  Section 5 -- the thread that tells WMI.
===========================================================================*/
#define SOURCE_NAMESPACE                L"root\\cimv2"
#define SOURCE_NAME                     L"SCM Event Provider"
/* Windows XP's: events are collected for a tenth of a second, 32000 bytes of them. */
#define SOURCE_BUFFER_BYTES             32000
#define SOURCE_LATENCY_MS               100
#define SEND_FLAGS                      3                /* WMI_SENDCOMMIT_SET_NOT_REQUIRED | WMI_USE_VA_LIST */

static struct {
    HANDLE (WINAPI *connect)(LPCWSTR namespaceName, LPCWSTR provider, BOOL isBatched, DWORD bufferBytes, DWORD latency, PVOID user,
                             PVOID callback);
    HANDLE (WINAPI *createObject)(HANDLE source, LPCWSTR className, DWORD flags, LPCWSTR format);
    BOOL   (WINAPI *isActive)(HANDLE object);
    BOOL   (__cdecl *send)(HANDLE object, DWORD flags, ...);
} g_library;
static HANDLE g_eventObjects[EVENT_KINDS];               /* one for each kind, made when it is needed */
static HANDLE g_source;

static BOOL OpenSource(void)
{
    HMODULE library;
    if (g_source != NULL) return TRUE;
    library = LoadLibraryW(L"ncobjapi.dll");
    if (library == NULL) return FALSE;
    g_library.connect = (PVOID)GetProcAddress(library, "WmiEventSourceConnect");
    g_library.createObject = (PVOID)GetProcAddress(library, "WmiCreateObjectWithFormat");
    g_library.isActive = (PVOID)GetProcAddress(library, "WmiIsObjectActive");
    g_library.send = (PVOID)GetProcAddress(library, "WmiSetAndCommitObject");
    if (g_library.connect != NULL && g_library.createObject != NULL && g_library.isActive != NULL && g_library.send != NULL)
        g_source = g_library.connect(SOURCE_NAMESPACE, SOURCE_NAME, TRUE, SOURCE_BUFFER_BYTES, SOURCE_LATENCY_MS, NULL, NULL);
    if (g_source == NULL) FreeLibrary(library);
    return g_source != NULL;
}

/* The words for what a service is told and for its states: Windows XP's in English, and where
   the console of Windows 2000 has its own. */
typedef struct { DWORD number; LPCWSTR english; UINT resourceId; WCHAR word[64]; } SERVICE_WORD;
#define WORDS_FILE                      L"filemgmt.dll"
static SERVICE_WORD g_controlWords[] = {
    { CONTROL_START,             L"start",    32875, L"" }, { SERVICE_CONTROL_STOP_,     L"stop",     32877, L"" },
    { SERVICE_CONTROL_PAUSE_,    L"pause",    32879, L"" }, { SERVICE_CONTROL_CONTINUE_, L"continue", 32881, L"" }
};
static SERVICE_WORD g_stateWords[] = {
    { SERVICE_STATE_RUNNING,     L"running",  105,   L"" }, { SERVICE_STATE_STOPPED,     L"stopped",  106,   L"" },
    { SERVICE_STATE_PAUSED,      L"paused",   107,   L"" }
};

/* LoadStringW: the controller has user32.dll, this module has nothing to do with it elsewhere. */
typedef INT (WINAPI *LOAD_STRING_ROUTINE)(HMODULE module, UINT id, LPWSTR buffer, INT characters);

static void LoadWords(HMODULE file, SERVICE_WORD *words, DWORD count)
{
    HMODULE user = GetModuleHandleW(L"user32.dll");
    LOAD_STRING_ROUTINE loadString = user != NULL && file != NULL ? (LOAD_STRING_ROUTINE)GetProcAddress(user, "LoadStringW") : NULL;
    DWORD index;
    for (index = 0; loadString != NULL && index < count; index++) {
        INT length = loadString(file, words[index].resourceId, words[index].word, sizeof(words[index].word) / sizeof(WCHAR));
        if (length > 0) LCMapStringW(LOCALE_SYSTEM_DEFAULT_, LCMAP_LOWERCASE_, words[index].word, length, words[index].word, length);
        else words[index].word[0] = 0;
    }
}

static LPCWSTR WordFor(const SERVICE_WORD *words, DWORD count, LPCWSTR digit)
{
    static BOOL areLoaded;
    DWORD index;
    if (!areLoaded) {
        HMODULE file = PRIMARY_LANGUAGE(GetUserDefaultUILanguage()) != LANGUAGE_ENGLISH ? LoadLibraryExW(WORDS_FILE, NULL, LOAD_AS_DATA) : NULL;
        LoadWords(file, g_controlWords, sizeof(g_controlWords) / sizeof(g_controlWords[0]));
        LoadWords(file, g_stateWords, sizeof(g_stateWords) / sizeof(g_stateWords[0]));
        if (file != NULL) FreeLibrary(file);
        areLoaded = TRUE;
    }
    for (index = 0; index < count && words[index].number != (DWORD)(digit[0] - '0'); index++) ;
    if (index == count) return NULL;
    return words[index].word[0] != 0 ? words[index].word : words[index].english;
}

/* A text of the service's registry key; NULL without one. The caller's to free. */
static LPWSTR ServiceValue(LPCWSTR serviceName, LPCWSTR valueName)
{
    HANDLE services, service;
    DWORD type, bytes = 0;
    LPWSTR text = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_QUERY_VALUE_, &services) != 0) return NULL;
    if (RegOpenKeyExW(services, serviceName, 0, KEY_QUERY_VALUE_, &service) == 0) {
        if (RegQueryValueExW(service, valueName, NULL, &type, NULL, &bytes) == 0 && (type == REG_SZ_ || type == REG_EXPAND_SZ_) &&
            bytes <= LONGEST_VALUE * sizeof(WCHAR) && (text = (LPWSTR)LocalAlloc(LMEM_ZEROINIT_, bytes + sizeof(WCHAR))) != NULL &&
            (RegQueryValueExW(service, valueName, NULL, &type, text, &bytes) != 0 || text[0] == 0)) {
            LocalFree(text);
            text = NULL;
        }
        RegCloseKey(service);
    }
    RegCloseKey(services);
    return text;
}

static DWORD ReadNumber(LPCWSTR text, DWORD base)
{
    DWORD number = 0, digit;
    for (;; text++) {
        if (*text >= '0' && *text <= '9') digit = *text - '0';
        else if ((*text | 0x20) >= 'a' && (*text | 0x20) <= 'f') digit = (*text | 0x20) - 'a' + 10;
        else return number;
        if (digit >= base) return number;
        number = number * base + digit;
    }
}

/* "%%5" is the error 5; anything else a status in hexadecimal. */
static DWORD ReadError(LPCWSTR text)
{
    return text[0] == '%' && text[1] == '%' ? ReadNumber(text + 2, 10) : ReadNumber(text, 16);
}

/* The event's values as a C program would pass them, each in 4 bytes. */
static void Tell(const SERVICE_REPORT *report)
{
    HANDLE *object = &g_eventObjects[report->kind - kEventKinds];
    ULONG_PTR arguments[MOST_VALUES] = { 0 }, *argumentList = arguments;
    LPWSTR toFree[MOST_VALUES] = { 0 };
    LPCWSTR value = report->values;
    DWORD index;

    if (*object == NULL) *object = g_library.createObject(g_source, report->kind->className, 0, report->kind->properties);
    if (*object == NULL || !g_library.isActive(*object)) return;                /* nobody listens */
    for (index = 0; index < MOST_VALUES && report->kind->values[index] != 0; index++) {
        if (index >= report->valueCount) value = L"";
        switch (report->kind->values[index]) {
        case DECIMAL_:     arguments[index] = ReadNumber(value, 10); break;
        case HEXADECIMAL_: arguments[index] = ReadNumber(value, 16); break;
        case ERROR_:       arguments[index] = ReadError(value); break;
        case SERVICE_:     toFree[index] = ServiceValue(value, L"DisplayName");
                           arguments[index] = (ULONG_PTR)(toFree[index] != NULL ? toFree[index] : value); break;
        case USER_OF_:     toFree[index] = ServiceValue(value, L"ObjectName");
                           arguments[index] = (ULONG_PTR)toFree[index]; break;
        case CONTROL_:     arguments[index] = (ULONG_PTR)WordFor(g_controlWords, sizeof(g_controlWords) / sizeof(g_controlWords[0]), value); break;
        case STATE_:       arguments[index] = (ULONG_PTR)WordFor(g_stateWords, sizeof(g_stateWords) / sizeof(g_stateWords[0]), value); break;
        default:           arguments[index] = (ULONG_PTR)(value[0] != 0 ? value : NULL);
        }
        if (index < report->valueCount) value = ValueBehind(value);
    }
    g_library.send(*object, SEND_FLAGS, &argumentList);
    for (index = 0; index < MOST_VALUES; index++) if (toFree[index] != NULL) LocalFree(toFree[index]);
}

static DWORD WINAPI ReportThread(PVOID parameter)
{
    (void)parameter;
    for (;;) {
        SERVICE_REPORT *report;
        WaitForSingleObject(g_reported, INFINITE_);
        while ((report = NextReport()) != NULL) {
            if (OpenSource()) Tell(report);
            LocalFree(report);
        }
    }
    return 0;
}

/*===========================================================================
  Section 6 -- the start.
===========================================================================*/
void ExaBeginServiceEvents(HMODULE controller, HANDLE controllerThread)
{
    InitializeCriticalSection(&g_reportsLock);
    g_controllerThread = controllerThread;
    g_stateToTell = TlsAlloc();
    g_reported = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (g_reported == NULL) return;
    /* the end of a use of the log first, so that nobody ends what is none */
    if (ExCoreRedirectImport(controller, "advapi32.dll", "DeregisterEventSource", (PVOID)ControllerDeregisterEventSource, (PVOID *)&g_deregisterEventSource) &&
        ExCoreRedirectImport(controller, "advapi32.dll", "ReportEventW", (PVOID)ControllerReportEventW, (PVOID *)&g_reportEvent))
        ExCoreRedirectImport(controller, "advapi32.dll", "RegisterEventSourceW", (PVOID)ControllerRegisterEventSourceW, (PVOID *)&g_registerEventSource);
    ExCoreRedirectImport(controller, "ntdll.dll", "RtlInitUnicodeString", (PVOID)ControllerRtlInitUnicodeString, (PVOID *)&g_initUnicodeString);
}
