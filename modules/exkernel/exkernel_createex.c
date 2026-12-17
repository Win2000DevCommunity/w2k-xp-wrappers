/*============================================================================
 * exkernel_createex.c -- Windows Vista's CreateEventEx, CreateMutexEx,
 *                        CreateSemaphoreEx and CreateWaitableTimerEx (A and
 *                        W), for Windows 2000
 *
 * WHAT THEY ADD
 * -------------
 * Windows Vista's kernel32 creates (or opens) a named or unnamed event,
 * mutex, semaphore or waitable timer with the ACCESS the caller asks for --
 * CreateEvent and its siblings always ask for all access -- and with the
 * kind of object and its initial state as flags:
 *     CreateEventEx       CREATE_EVENT_MANUAL_RESET 1, CREATE_EVENT_INITIAL_SET 2
 *     CreateMutexEx       CREATE_MUTEX_INITIAL_OWNER 1
 *     CreateSemaphoreEx   no flag (reserved: 0)
 *     CreateWaitableTimerEx  CREATE_WAITABLE_TIMER_MANUAL_RESET 1
 * Asking for less than all access matters when the object exists already and
 * its security allows the caller only some access: a program built for Vista
 * creates its synchronization objects this way (the Visual C++ 2012+
 * runtime's concurrency support among them), and Windows 2000 does not have
 * the functions at all.
 *
 * WHERE IT COMES FROM
 * -------------------
 * Windows Vista SP2's kernel32.dll 6.0.6002.18005 with Microsoft's symbols:
 *   CreateEventExW 77E3B5DB, CreateMutexExW 77E3B769, CreateSemaphoreExW
 *   77E0C059, CreateWaitableTimerExW 77DFA10C, and the A forms (77E344F4,
 *   77E19457, 77E0EDFD, 77DF4E80):
 *     an unknown flag fails first: STATUS_INVALID_PARAMETER_3 (the flags are
 *       the third argument), CreateSemaphoreEx's STATUS_INVALID_PARAMETER_5;
 *     the name becomes a counted string; BaseFormatObjectAttributes builds the
 *       object attributes -- a name is looked up in the session's named-object
 *       directory, with OBJ_OPENIF, the security attributes give the security
 *       descriptor and OBJ_INHERIT -- and a failure to open that directory is
 *       the call's failure;
 *     NtCreateEvent / NtCreateMutant / NtCreateSemaphore / NtCreateTimer with
 *       the caller's access: an event of type NotificationEvent when
 *       MANUAL_RESET is set (else SynchronizationEvent) and signaled when
 *       INITIAL_SET is; a mutex owned when INITIAL_OWNER is; a NotificationTimer
 *       when MANUAL_RESET is (else SynchronizationTimer);
 *     success: the handle, and the last error ERROR_ALREADY_EXISTS when the
 *       name existed (STATUS_OBJECT_NAME_EXISTS), else 0; failure: NULL and
 *       the status's Win32 error;
 *     the A forms convert the name in the thread's static Unicode string
 *       (TEB.StaticUnicodeString) through the ANSI code page -- a name too
 *       long for it fails with ERROR_FILENAME_EXCED_RANGE -- then call W.
 *
 * WHAT IS WINDOWS 2000'S
 * ----------------------
 * The object namespace is the machine's own, so it is reached exactly as
 * Windows 2000's kernel32 reaches it for CreateEventW and its siblings
 * (read from its kernel32.dll 5.0.2195.7006: CreateEventW 7C599957,
 * BaseFormatObjectAttributes 7C5988AF, BaseGetNamedObjectDirectory
 * 7C58EEBA):
 *   * the named-object directory is the one the base server names for this
 *     session (BASE_STATIC_SERVER_DATA.NamedObjectDirectory -- \BaseNamedObjects,
 *     or \Sessions\<n>\BaseNamedObjects under Terminal Services), opened once
 *     under the PEB lock with READ_CONTROL and the directory's four rights;
 *     a process that may not open it so gets its "Restricted" subdirectory;
 *   * under Terminal Services in application mode, kernel32 loads tsappcmp.dll
 *     at start-up and passes every event, mutex and semaphore name through its
 *     TermsrvFormatObjectName (a new name, freed from the process heap after
 *     the call); the Ex forms do the same (Windows 2000's CreateWaitableTimerW
 *     does not, nor does this file's).
 * Vista's own additions to those rules -- private namespaces, the session-0
 * isolation of services -- do not exist on Windows 2000 and have nothing to
 * apply to.
 *============================================================================*/
#include "excore.h"

__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) PVOID   WINAPI GetProcessHeap(void);
__declspec(dllimport) BOOL    WINAPI HeapFree(PVOID heap, DWORD flags, PVOID memory);

/*----------------------------------------------------------------------------
 * Native structures and services.
 *--------------------------------------------------------------------------*/
typedef struct _EXC_UNICODE_STRING {
    USHORT Length;                       /* bytes, without the terminator */
    USHORT MaximumLength;
    PWSTR  Buffer;
} EXC_UNICODE_STRING;

typedef struct _EXC_ANSI_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PSTR   Buffer;
} EXC_ANSI_STRING;

typedef struct _EXC_OBJECT_ATTRIBUTES {
    ULONG               Length;
    HANDLE              RootDirectory;
    EXC_UNICODE_STRING *ObjectName;
    ULONG               Attributes;
    PVOID               SecurityDescriptor;
    PVOID               SecurityQualityOfService;
} EXC_OBJECT_ATTRIBUTES;

typedef struct _EXC_SECURITY_ATTRIBUTES {
    DWORD nLength;
    PVOID lpSecurityDescriptor;
    BOOL  bInheritHandle;
} EXC_SECURITY_ATTRIBUTES;

typedef NTSTATUS (WINAPI *PFN_NtOpenDirectoryObject)(HANDLE *directory, ULONG access, EXC_OBJECT_ATTRIBUTES *attributes);
typedef NTSTATUS (WINAPI *PFN_NtClose)(HANDLE handle);
typedef VOID     (WINAPI *PFN_RtlPebLock)(void);
typedef NTSTATUS (WINAPI *PFN_RtlAnsiStringToUnicodeString)(EXC_UNICODE_STRING *destination,
                                                           const EXC_ANSI_STRING *source, BOOLEAN allocate);
typedef NTSTATUS (WINAPI *PFN_NtCreateEvent)(HANDLE *event, ULONG access, EXC_OBJECT_ATTRIBUTES *attributes,
                                             ULONG eventType, BOOLEAN initialState);
typedef NTSTATUS (WINAPI *PFN_NtCreateMutant)(HANDLE *mutant, ULONG access, EXC_OBJECT_ATTRIBUTES *attributes,
                                              BOOLEAN initialOwner);
typedef NTSTATUS (WINAPI *PFN_NtCreateSemaphore)(HANDLE *semaphore, ULONG access, EXC_OBJECT_ATTRIBUTES *attributes,
                                                 LONG initialCount, LONG maximumCount);
typedef NTSTATUS (WINAPI *PFN_NtCreateTimer)(HANDLE *timer, ULONG access, EXC_OBJECT_ATTRIBUTES *attributes,
                                             ULONG timerType);
/* tsappcmp.dll's object-name formatting (Terminal Services application mode):
   a new name from the process heap, or NULL to keep the caller's. */
typedef PWSTR    (WINAPI *PFN_TermsrvFormatObjectName)(LPCWSTR name);

#define EXC_STATUS_OBJECT_NAME_EXISTS       ((NTSTATUS)0x40000000L)
#define EXC_STATUS_BUFFER_OVERFLOW          ((NTSTATUS)0x80000005L)
#define EXC_STATUS_INVALID_PARAMETER_3      ((NTSTATUS)0xC00000F1L)
#define EXC_STATUS_INVALID_PARAMETER_5      ((NTSTATUS)0xC00000F3L)
#define EXC_STATUS_PROCEDURE_NOT_FOUND      ((NTSTATUS)0xC000007AL)
#define EXC_ERROR_ALREADY_EXISTS            183u
#define EXC_ERROR_FILENAME_EXCED_RANGE      206u

#define EXC_OBJ_INHERIT                     0x00000002u
#define EXC_OBJ_OPENIF                      0x00000080u
#define EXC_OBJ_CASE_INSENSITIVE            0x00000040u
#define EXC_DIRECTORY_TRAVERSE              0x00000002u
/* READ_CONTROL | DIRECTORY_QUERY | TRAVERSE | CREATE_OBJECT | CREATE_SUBDIRECTORY */
#define EXC_NAMED_OBJECT_DIRECTORY_ACCESS   0x0002000Fu

#define EXC_NOTIFICATION_EVENT              0u    /* manual reset */
#define EXC_SYNCHRONIZATION_EVENT           1u    /* auto reset   */
#define EXC_NOTIFICATION_TIMER              0u
#define EXC_SYNCHRONIZATION_TIMER           1u

/* The flags of the Ex functions (winbase.h). */
#define CREATE_EVENT_MANUAL_RESET_          0x00000001u
#define CREATE_EVENT_INITIAL_SET_           0x00000002u
#define CREATE_MUTEX_INITIAL_OWNER_         0x00000001u
#define CREATE_WAITABLE_TIMER_MANUAL_RESET_ 0x00000001u

/* The PEB's ReadOnlyStaticServerData (+0x54): one pointer per CSR server
   DLL; the base server's (index 1) data starts with three counted strings,
   the third the session's named-object directory. TEB.StaticUnicodeString
   (+0xBF8) is the thread's buffer for converted names. */
#define EXC_PEB_STATIC_SERVER_DATA          0x54
#define EXC_BASESRV_SERVER_INDEX            1
#define EXC_BASE_NAMED_OBJECT_DIRECTORY     0x10
#define EXC_TEB_STATIC_UNICODE_STRING       0xBF8

/*----------------------------------------------------------------------------
 * The named-object directory (BaseGetNamedObjectDirectory).
 *--------------------------------------------------------------------------*/
static HANDLE volatile g_namedObjectDirectory;

static BYTE *CurrentPeb(void)
{
    BYTE *peb;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    return peb;
}

static NTSTATUS GetNamedObjectDirectory(HANDLE *directory)
{
    PFN_RtlPebLock acquirePebLock = (PFN_RtlPebLock)ExCoreGetNtRoutine("RtlAcquirePebLock");
    PFN_RtlPebLock releasePebLock = (PFN_RtlPebLock)ExCoreGetNtRoutine("RtlReleasePebLock");
    PFN_NtOpenDirectoryObject openDirectory = (PFN_NtOpenDirectoryObject)ExCoreGetNtRoutine("NtOpenDirectoryObject");
    PFN_NtClose closeHandle = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    NTSTATUS status = 0;

    if (acquirePebLock == NULL || releasePebLock == NULL || openDirectory == NULL || closeHandle == NULL)
        return EXC_STATUS_PROCEDURE_NOT_FOUND;
    acquirePebLock();
    if (g_namedObjectDirectory == NULL) {
        PVOID *serverData = *(PVOID **)(CurrentPeb() + EXC_PEB_STATIC_SERVER_DATA);
        EXC_UNICODE_STRING *directoryName =
            (EXC_UNICODE_STRING *)((BYTE *)serverData[EXC_BASESRV_SERVER_INDEX] + EXC_BASE_NAMED_OBJECT_DIRECTORY);
        EXC_OBJECT_ATTRIBUTES attributes = { sizeof(EXC_OBJECT_ATTRIBUTES), NULL, NULL,
                                             EXC_OBJ_CASE_INSENSITIVE, NULL, NULL };
        HANDLE opened = NULL;
        attributes.ObjectName = directoryName;
        status = openDirectory(&opened, EXC_NAMED_OBJECT_DIRECTORY_ACCESS, &attributes);
        if (status < 0) {
            /* not allowed in: the directory's "Restricted" subdirectory */
            static const WCHAR restricted[] = { 'R','e','s','t','r','i','c','t','e','d', 0 };
            HANDLE traverse;
            status = openDirectory(&traverse, EXC_DIRECTORY_TRAVERSE, &attributes);
            if (status >= 0) {
                EXC_UNICODE_STRING restrictedName = { sizeof(restricted) - sizeof(WCHAR), sizeof(restricted),
                                                      (PWSTR)restricted };
                EXC_OBJECT_ATTRIBUTES relative = { sizeof(EXC_OBJECT_ATTRIBUTES), NULL, NULL,
                                                   EXC_OBJ_CASE_INSENSITIVE, NULL, NULL };
                relative.RootDirectory = traverse;
                relative.ObjectName = &restrictedName;
                status = openDirectory(&opened, EXC_NAMED_OBJECT_DIRECTORY_ACCESS, &relative);
                closeHandle(traverse);
            }
        }
        if (status >= 0) g_namedObjectDirectory = opened;
    }
    *directory = g_namedObjectDirectory;
    releasePebLock();
    return status < 0 ? status : 0;
}

/*----------------------------------------------------------------------------
 * Terminal Services' object-name formatting (Windows 2000's kernel32 hook).
 *--------------------------------------------------------------------------*/
static PFN_TermsrvFormatObjectName g_termsrvFormatObjectName;

/* From ExKernel's DllEntry (process attach, under the loader lock, where
   looking a loaded module up is safe): kernel32 loads tsappcmp.dll at
   start-up exactly when it formats object names through it. */
void ExKernelCreateExProcessAttach(void)
{
    static const WCHAR tsappcmp[] = { 't','s','a','p','p','c','m','p','.','d','l','l', 0 };
    HMODULE module = GetModuleHandleW(tsappcmp);
    if (module != NULL)
        g_termsrvFormatObjectName = (PFN_TermsrvFormatObjectName)GetProcAddress(module, "TermsrvFormatObjectName");
}

/*----------------------------------------------------------------------------
 * BaseFormatObjectAttributes, Vista's form (a status, and the attributes or
 * NULL), over Windows 2000's directory.
 *--------------------------------------------------------------------------*/
static NTSTATUS FormatObjectAttributes(EXC_OBJECT_ATTRIBUTES *attributes, const EXC_SECURITY_ATTRIBUTES *security,
                                       EXC_UNICODE_STRING *name, EXC_OBJECT_ATTRIBUTES **formatted)
{
    HANDLE directory = NULL;
    ULONG flags = 0;
    PVOID descriptor = NULL;

    *formatted = NULL;
    if (security == NULL && name == NULL) return 0;
    if (security != NULL) {
        descriptor = security->lpSecurityDescriptor;
        if (security->bInheritHandle) flags |= EXC_OBJ_INHERIT;
    }
    if (name != NULL) {
        NTSTATUS status = GetNamedObjectDirectory(&directory);
        if (status < 0) return status;
        flags |= EXC_OBJ_OPENIF;
    }
    attributes->Length = sizeof(EXC_OBJECT_ATTRIBUTES);
    attributes->RootDirectory = directory;
    attributes->ObjectName = name;
    attributes->Attributes = flags;
    attributes->SecurityDescriptor = descriptor;
    attributes->SecurityQualityOfService = NULL;
    *formatted = attributes;
    return 0;
}

static void InitCountedString(EXC_UNICODE_STRING *string, LPCWSTR text)
{
    USHORT length = 0;
    while (text[length] != 0 && length < 0x7FFE) length++;
    string->Length = (USHORT)(length * sizeof(WCHAR));
    string->MaximumLength = (USHORT)(string->Length + sizeof(WCHAR));
    string->Buffer = (PWSTR)text;
}

/* The object kinds the four functions create. */
typedef enum _EXC_OBJECT_KIND { ExcEvent, ExcMutex, ExcSemaphore, ExcTimer } EXC_OBJECT_KIND;

typedef struct _EXC_CREATE_REQUEST {
    EXC_OBJECT_KIND kind;
    ULONG           access;
    ULONG           eventOrTimerType;    /* event / timer */
    BOOLEAN         initialStateOrOwner; /* event / mutex */
    LONG            initialCount, maximumCount;   /* semaphore */
} EXC_CREATE_REQUEST;

/* The common body: name formatting, the object attributes, the native call,
   the last error. Returns the handle or NULL. */
static HANDLE CreateNamedObject(const EXC_SECURITY_ATTRIBUTES *security, LPCWSTR name,
                                const EXC_CREATE_REQUEST *request)
{
    EXC_UNICODE_STRING countedName;
    EXC_OBJECT_ATTRIBUTES attributes, *formatted;
    PWSTR formattedName = NULL;
    HANDLE handle = NULL;
    NTSTATUS status;

    if (name != NULL) {
        if (request->kind != ExcTimer && g_termsrvFormatObjectName != NULL) {
            formattedName = g_termsrvFormatObjectName(name);
            if (formattedName != NULL) name = formattedName;
        }
        InitCountedString(&countedName, name);
    }
    status = FormatObjectAttributes(&attributes, security, name != NULL ? &countedName : NULL, &formatted);
    if (status >= 0) {
        switch (request->kind) {
        case ExcEvent: {
            PFN_NtCreateEvent createEvent = (PFN_NtCreateEvent)ExCoreGetNtRoutine("NtCreateEvent");
            status = createEvent != NULL ? createEvent(&handle, request->access, formatted, request->eventOrTimerType,
                                                       request->initialStateOrOwner)
                                         : EXC_STATUS_PROCEDURE_NOT_FOUND;
            break;
        }
        case ExcMutex: {
            PFN_NtCreateMutant createMutant = (PFN_NtCreateMutant)ExCoreGetNtRoutine("NtCreateMutant");
            status = createMutant != NULL ? createMutant(&handle, request->access, formatted,
                                                         request->initialStateOrOwner)
                                          : EXC_STATUS_PROCEDURE_NOT_FOUND;
            break;
        }
        case ExcSemaphore: {
            PFN_NtCreateSemaphore createSemaphore = (PFN_NtCreateSemaphore)ExCoreGetNtRoutine("NtCreateSemaphore");
            status = createSemaphore != NULL ? createSemaphore(&handle, request->access, formatted,
                                                               request->initialCount, request->maximumCount)
                                             : EXC_STATUS_PROCEDURE_NOT_FOUND;
            break;
        }
        default: {
            PFN_NtCreateTimer createTimer = (PFN_NtCreateTimer)ExCoreGetNtRoutine("NtCreateTimer");
            status = createTimer != NULL ? createTimer(&handle, request->access, formatted, request->eventOrTimerType)
                                         : EXC_STATUS_PROCEDURE_NOT_FOUND;
            break;
        }
        }
    }
    if (formattedName != NULL) HeapFree(GetProcessHeap(), 0, formattedName);
    if (status < 0) {
        ExCoreSetLastErrorFromNtStatus(status);
        return NULL;
    }
    SetLastError(status == EXC_STATUS_OBJECT_NAME_EXISTS ? EXC_ERROR_ALREADY_EXISTS : 0);
    return handle;
}

/* The A forms: the name through the ANSI code page into the thread's static
   Unicode string. Answers NULL (with the last error set) when it does not
   fit or cannot be converted; *converted is the Unicode name, or NULL. */
static BOOL ConvertAnsiName(LPCSTR name, LPCWSTR *converted)
{
    PFN_RtlAnsiStringToUnicodeString toUnicode;
    EXC_UNICODE_STRING *staticString;
    EXC_ANSI_STRING ansi;
    NTSTATUS status;
    BYTE *teb;
    USHORT length = 0;

    *converted = NULL;
    if (name == NULL) return TRUE;
    toUnicode = (PFN_RtlAnsiStringToUnicodeString)ExCoreGetNtRoutine("RtlAnsiStringToUnicodeString");
    if (toUnicode == NULL) { ExCoreSetLastErrorFromNtStatus(EXC_STATUS_PROCEDURE_NOT_FOUND); return FALSE; }
    while (name[length] != 0 && length < 0xFFFE) length++;
    ansi.Length = length;
    ansi.MaximumLength = (USHORT)(length + 1);
    ansi.Buffer = (PSTR)name;
    __asm__ volatile ("movl %%fs:0x18, %0" : "=r"(teb));
    staticString = (EXC_UNICODE_STRING *)(teb + EXC_TEB_STATIC_UNICODE_STRING);
    status = toUnicode(staticString, &ansi, FALSE);
    if (status < 0) {
        if (status == EXC_STATUS_BUFFER_OVERFLOW) SetLastError(EXC_ERROR_FILENAME_EXCED_RANGE);
        else ExCoreSetLastErrorFromNtStatus(status);
        return FALSE;
    }
    *converted = staticString->Buffer;
    return TRUE;
}

/*============================================================================
 * The exports.
 *==========================================================================*/
HANDLE WINAPI ExKernelCreateEventExW(const EXC_SECURITY_ATTRIBUTES *eventAttributes, LPCWSTR name, DWORD flags,
                                     DWORD desiredAccess)
{
    EXC_CREATE_REQUEST request = { ExcEvent, 0, 0, FALSE, 0, 0 };
    if ((flags & ~(CREATE_EVENT_MANUAL_RESET_ | CREATE_EVENT_INITIAL_SET_)) != 0) {
        ExCoreSetLastErrorFromNtStatus(EXC_STATUS_INVALID_PARAMETER_3);
        return NULL;
    }
    request.access = desiredAccess;
    request.eventOrTimerType = (flags & CREATE_EVENT_MANUAL_RESET_) ? EXC_NOTIFICATION_EVENT : EXC_SYNCHRONIZATION_EVENT;
    request.initialStateOrOwner = (flags & CREATE_EVENT_INITIAL_SET_) != 0;
    return CreateNamedObject(eventAttributes, name, &request);
}

HANDLE WINAPI ExKernelCreateEventExA(const EXC_SECURITY_ATTRIBUTES *eventAttributes, LPCSTR name, DWORD flags,
                                     DWORD desiredAccess)
{
    LPCWSTR wideName;
    if (!ConvertAnsiName(name, &wideName)) return NULL;
    return ExKernelCreateEventExW(eventAttributes, wideName, flags, desiredAccess);
}

HANDLE WINAPI ExKernelCreateMutexExW(const EXC_SECURITY_ATTRIBUTES *mutexAttributes, LPCWSTR name, DWORD flags,
                                     DWORD desiredAccess)
{
    EXC_CREATE_REQUEST request = { ExcMutex, 0, 0, FALSE, 0, 0 };
    if ((flags & ~CREATE_MUTEX_INITIAL_OWNER_) != 0) {
        ExCoreSetLastErrorFromNtStatus(EXC_STATUS_INVALID_PARAMETER_3);
        return NULL;
    }
    request.access = desiredAccess;
    request.initialStateOrOwner = (flags & CREATE_MUTEX_INITIAL_OWNER_) != 0;
    return CreateNamedObject(mutexAttributes, name, &request);
}

HANDLE WINAPI ExKernelCreateMutexExA(const EXC_SECURITY_ATTRIBUTES *mutexAttributes, LPCSTR name, DWORD flags,
                                     DWORD desiredAccess)
{
    LPCWSTR wideName;
    if (!ConvertAnsiName(name, &wideName)) return NULL;
    return ExKernelCreateMutexExW(mutexAttributes, wideName, flags, desiredAccess);
}

HANDLE WINAPI ExKernelCreateSemaphoreExW(const EXC_SECURITY_ATTRIBUTES *semaphoreAttributes, LONG initialCount,
                                         LONG maximumCount, LPCWSTR name, DWORD flags, DWORD desiredAccess)
{
    EXC_CREATE_REQUEST request = { ExcSemaphore, 0, 0, FALSE, 0, 0 };
    if (flags != 0) {                                  /* reserved */
        ExCoreSetLastErrorFromNtStatus(EXC_STATUS_INVALID_PARAMETER_5);
        return NULL;
    }
    request.access = desiredAccess;
    request.initialCount = initialCount;
    request.maximumCount = maximumCount;
    return CreateNamedObject(semaphoreAttributes, name, &request);
}

HANDLE WINAPI ExKernelCreateSemaphoreExA(const EXC_SECURITY_ATTRIBUTES *semaphoreAttributes, LONG initialCount,
                                         LONG maximumCount, LPCSTR name, DWORD flags, DWORD desiredAccess)
{
    LPCWSTR wideName;
    if (!ConvertAnsiName(name, &wideName)) return NULL;
    return ExKernelCreateSemaphoreExW(semaphoreAttributes, initialCount, maximumCount, wideName, flags, desiredAccess);
}

HANDLE WINAPI ExKernelCreateWaitableTimerExW(const EXC_SECURITY_ATTRIBUTES *timerAttributes, LPCWSTR name, DWORD flags,
                                             DWORD desiredAccess)
{
    EXC_CREATE_REQUEST request = { ExcTimer, 0, 0, FALSE, 0, 0 };
    if ((flags & ~CREATE_WAITABLE_TIMER_MANUAL_RESET_) != 0) {
        ExCoreSetLastErrorFromNtStatus(EXC_STATUS_INVALID_PARAMETER_3);
        return NULL;
    }
    request.access = desiredAccess;
    request.eventOrTimerType = (flags & CREATE_WAITABLE_TIMER_MANUAL_RESET_) ? EXC_NOTIFICATION_TIMER
                                                                             : EXC_SYNCHRONIZATION_TIMER;
    return CreateNamedObject(timerAttributes, name, &request);
}

HANDLE WINAPI ExKernelCreateWaitableTimerExA(const EXC_SECURITY_ATTRIBUTES *timerAttributes, LPCSTR name, DWORD flags,
                                             DWORD desiredAccess)
{
    LPCWSTR wideName;
    if (!ConvertAnsiName(name, &wideName)) return NULL;
    return ExKernelCreateWaitableTimerExW(timerAttributes, wideName, flags, desiredAccess);
}
