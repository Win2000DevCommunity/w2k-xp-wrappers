/*============================================================================
 * exkernel_memnotify.c -- CreateMemoryResourceNotification and
 *                         QueryMemoryResourceNotification (Windows XP) for
 *                         Windows 2000
 *
 * A program asks to be told when physical memory runs low (or is plentiful):
 * CreateMemoryResourceNotification returns a handle it can wait on, and
 * QueryMemoryResourceNotification reads the condition now. Office 2010 imports
 * both by name from FrontPage's FPSRVUTL.DLL and resolves them at run time in
 * MSO.DLL.
 *
 * Reverse-engineered from Windows XP SP3 kernel32 5.1.2600.5512:
 *   CreateMemoryResourceNotification(type)
 *     LowMemoryResourceNotification (0) / HighMemoryResourceNotification (1)
 *     select the event; any other type fails with ERROR_INVALID_PARAMETER.
 *     NtOpenEvent(SYNCHRONIZE | EVENT_QUERY_STATE) on it; the handle is the
 *     result, or NULL with the status's Win32 error.
 *   QueryMemoryResourceNotification(handle, state)
 *     a NULL or INVALID_HANDLE_VALUE handle, or a NULL state, fails with
 *     ERROR_INVALID_PARAMETER; else NtQueryEvent(EventBasicInformation) and
 *     *state = (EventState == 1) -- TRUE, or FALSE with the status's error.
 * On XP the events are the kernel memory manager's (\KernelObjects\
 * LowMemoryCondition / HighMemoryCondition). Windows 2000's kernel has none, so
 * the ExSvcHost service keeps the same two events, with XP's thresholds, at the
 * names in exmemcond.h; this file opens those. Without the service (ExWrapper
 * removed, service stopped) the open fails as a missing object does, with
 * ERROR_FILE_NOT_FOUND.
 *============================================================================*/
#include "excore.h"
#include "exmemcond.h"

__declspec(dllimport) VOID WINAPI SetLastError(DWORD error);

#define EXK_ERROR_INVALID_PARAMETER          87u
#define EXK_SYNCHRONIZE_AND_QUERY_STATE      0x00100001u   /* SYNCHRONIZE | EVENT_QUERY_STATE */
#define EXK_EVENT_BASIC_INFORMATION_CLASS    0     /* EventBasicInformation */
#define EXK_LOW_MEMORY_RESOURCE_NOTIFICATION  0
#define EXK_HIGH_MEMORY_RESOURCE_NOTIFICATION 1

typedef struct _EXK_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} EXK_UNICODE_STRING;

typedef struct _EXK_OBJECT_ATTRIBUTES {
    ULONG               Length;
    HANDLE              RootDirectory;
    EXK_UNICODE_STRING *ObjectName;
    ULONG               Attributes;
    PVOID               SecurityDescriptor;
    PVOID               SecurityQualityOfService;
} EXK_OBJECT_ATTRIBUTES;

typedef struct _EXK_EVENT_BASIC_INFORMATION {
    ULONG EventType;                       /* NotificationEvent / SynchronizationEvent */
    LONG  EventState;                      /* 1 = signalled                            */
} EXK_EVENT_BASIC_INFORMATION;

typedef NTSTATUS (WINAPI *PFN_NtOpenEvent)(HANDLE *event, ULONG access, EXK_OBJECT_ATTRIBUTES *attributes);
typedef NTSTATUS (WINAPI *PFN_NtQueryEvent)(HANDLE event, ULONG infoClass, PVOID info, ULONG length,
                                            ULONG *returned);

HANDLE WINAPI ExKernelCreateMemoryResourceNotification(int notificationType)
{
    static const WCHAR kLowEvent[]  = EXMEMCOND_LOW_EVENT_PATH;
    static const WCHAR kHighEvent[] = EXMEMCOND_HIGH_EVENT_PATH;
    PFN_NtOpenEvent       ntOpenEvent = (PFN_NtOpenEvent)ExCoreGetNtRoutine("NtOpenEvent");
    EXK_UNICODE_STRING    name;
    EXK_OBJECT_ATTRIBUTES attributes;
    const WCHAR          *path;
    HANDLE                event = NULL;
    NTSTATUS              status;

    if (notificationType == EXK_LOW_MEMORY_RESOURCE_NOTIFICATION)       path = kLowEvent;
    else if (notificationType == EXK_HIGH_MEMORY_RESOURCE_NOTIFICATION) path = kHighEvent;
    else { SetLastError(EXK_ERROR_INVALID_PARAMETER); return NULL; }
    if (ntOpenEvent == NULL) { SetLastError(EXK_ERROR_INVALID_PARAMETER); return NULL; }

    name.Length        = (USHORT)((path == kLowEvent ? sizeof(kLowEvent) : sizeof(kHighEvent)) - sizeof(WCHAR));
    name.MaximumLength = (USHORT)(name.Length + sizeof(WCHAR));
    name.Buffer        = (PWSTR)path;
    attributes.Length                   = sizeof(attributes);
    attributes.RootDirectory            = NULL;
    attributes.ObjectName               = &name;
    attributes.Attributes               = 0;          /* as XP: the exact name */
    attributes.SecurityDescriptor       = NULL;
    attributes.SecurityQualityOfService = NULL;

    status = ntOpenEvent(&event, EXK_SYNCHRONIZE_AND_QUERY_STATE, &attributes);
    if (status < 0) {
        ExCoreSetLastErrorFromNtStatus(status);
        return NULL;
    }
    return event;
}

BOOL WINAPI ExKernelQueryMemoryResourceNotification(HANDLE resourceNotificationHandle, BOOL *resourceState)
{
    PFN_NtQueryEvent ntQueryEvent = (PFN_NtQueryEvent)ExCoreGetNtRoutine("NtQueryEvent");
    EXK_EVENT_BASIC_INFORMATION information;
    NTSTATUS status;

    if (resourceNotificationHandle == NULL || resourceNotificationHandle == INVALID_HANDLE_VALUE ||
        resourceState == NULL || ntQueryEvent == NULL) {
        SetLastError(EXK_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    status = ntQueryEvent(resourceNotificationHandle, EXK_EVENT_BASIC_INFORMATION_CLASS,
                          &information, sizeof(information), NULL);
    if (status < 0) {
        ExCoreSetLastErrorFromNtStatus(status);
        return FALSE;
    }
    *resourceState = (information.EventState == 1);
    return TRUE;
}
