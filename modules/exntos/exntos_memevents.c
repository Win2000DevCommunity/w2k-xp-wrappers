/*============================================================================
 * exntos_memevents.c -- Windows XP's memory-resource condition events:
 *                       \KernelObjects\LowMemoryCondition and
 *                       \KernelObjects\HighMemoryCondition, kept by the
 *                       kernel as Windows XP's memory manager keeps them.
 *
 * WHAT WINDOWS XP HAS
 * -------------------
 * Windows XP's kernel (ntoskrnl 5.1.2600.5512, reverse engineered with its
 * symbols) creates an object directory \KernelObjects at start-up
 * (ObInitSystem, 0x5ECD08: permanent, case-insensitive; Administrators and
 * LocalSystem DIRECTORY_ALL_ACCESS, Everyone READ_CONTROL | DIRECTORY_QUERY |
 * DIRECTORY_TRAVERSE), and in it two notification events
 * (MiInitializeMemoryEvents 0x5ED901, MiCreateMemoryEvent 0x5EDA89: permanent,
 * kernel handles, Administrators and LocalSystem EVENT_ALL_ACCESS, Everyone
 * SYNCHRONIZE | READ_CONTROL | EVENT_QUERY_STATE):
 *     LowMemoryCondition   signalled while the available physical memory
 *                          (MmAvailablePages: free, zeroed and standby pages)
 *                          is at or below the low threshold;
 *     HighMemoryCondition  signalled while it is at or above the high one
 * (MiNotifyMemoryEvents 0x43A207, called by the page lists whenever the count
 * crosses a threshold). The thresholds, in pages:
 *     low  = MmPlentyFreePages (400, doubled on a machine with 0x3F00 pages --
 *            63 MB -- or more: MiAdjustWorkingSetManagerParameters 0x5DE8F4)
 *            up to 0x8000 pages (128 MB); base + (pages - 0x8000) / 32 up to
 *            0x40000 pages (1 GB); 0x2000 + (pages - 0x40000) / 128 above;
 *            never above 0x4000 pages (64 MB);
 *     high = 3 x low, never below low;
 * or, given in megabytes, Session Manager\Memory Management's
 * LowMemoryThreshold / HighMemoryThreshold (read at boot into
 * MmLowMemoryThreshold / MmHighMemoryThreshold; the low one not capped).
 *
 * Who uses them: kernel32's CreateMemoryResourceNotification hands programs
 * the events (Office 2010's MSO.DLL waits on them), and drivers open them --
 * Windows XP's HTTP driver, http.sys, opens LowMemoryCondition in its
 * DriverEntry (UlInitializeScavengerThread) and fails to load without it
 * (STATUS_OBJECT_PATH_NOT_FOUND: the HTTP Server API, and with it the .NET
 * Framework's WCF registration, could not start).
 *
 * HOW IT IS GIVEN ON WINDOWS 2000
 * -------------------------------
 * Windows 2000's kernel has neither the directory nor the events. ExNtos.sys,
 * a system-start driver, creates them in DriverEntry exactly as Windows XP's
 * kernel does -- the same names, attributes, security and thresholds -- before
 * any demand-start driver or program can look for them, and brings them in
 * line with the available memory with Windows XP's own rule (MiNotifyMemory-
 * Events): Low at or below the low threshold, High at or above the high one,
 * neither in between. Windows 2000's memory manager cannot tell anyone when the
 * count crosses a threshold, so a system thread of this driver reads it (the
 * kernel's SystemPerformanceInformation, whose AvailablePages is
 * MmAvailablePages) four times a second and applies the rule; each event
 * changes state only when it must, as in XP (KeReadStateEvent first).
 *
 * Once created the objects are permanent, like Windows XP's; ExNtos stays
 * loaded until the restart once it has published kernel exports, and so does
 * this thread.
 *============================================================================*/
#include "exntos.h"

__declspec(dllimport) NTSTATUS __stdcall ZwCreateDirectoryObject(HANDLE *directory, ULONG desiredAccess,
                                                                 OBJECT_ATTRIBUTES *attributes);
__declspec(dllimport) NTSTATUS __stdcall ZwCreateEvent(HANDLE *event, ULONG desiredAccess, OBJECT_ATTRIBUTES *attributes,
                                                       int eventType, BOOLEAN initialState);
__declspec(dllimport) LONG     __stdcall KeReadStateEvent(KEVENT *event);
__declspec(dllimport) void     __stdcall KeClearEvent(KEVENT *event);
__declspec(dllimport) NTSTATUS __stdcall PsCreateSystemThread(HANDLE *thread, ULONG desiredAccess,
                                                              OBJECT_ATTRIBUTES *attributes, HANDLE process,
                                                              PVOID clientId, void (__stdcall *startRoutine)(PVOID),
                                                              PVOID context);
__declspec(dllimport) NTSTATUS __stdcall RtlCreateSecurityDescriptor(PVOID descriptor, ULONG revision);
__declspec(dllimport) NTSTATUS __stdcall RtlCreateAcl(PVOID acl, ULONG aclLength, ULONG revision);
__declspec(dllimport) NTSTATUS __stdcall RtlAddAccessAllowedAce(PVOID acl, ULONG revision, ULONG accessMask, PVOID sid);
__declspec(dllimport) NTSTATUS __stdcall RtlSetDaclSecurityDescriptor(PVOID descriptor, BOOLEAN present, PVOID dacl,
                                                                      BOOLEAN defaulted);
__declspec(dllimport) extern PVOID ExEventObjectType;

#define OBJ_PERMANENT_ATTRIBUTE         0x00000010UL
#define OBJ_OPENIF_ATTRIBUTE            0x00000080UL
#define MEMORY_EVENT_ATTRIBUTES         0x00000210UL   /* OBJ_PERMANENT | OBJ_KERNEL_HANDLE (XP 0x5EDB8C) */
#define DIRECTORY_ATTRIBUTES            0x00000050UL   /* OBJ_PERMANENT | OBJ_CASE_INSENSITIVE (XP 0x5ECD4F) */
#define DIRECTORY_ALL_ACCESS_           0x000F000FUL
#define DIRECTORY_EVERYONE_ACCESS       0x00020003UL   /* READ_CONTROL | DIRECTORY_QUERY | DIRECTORY_TRAVERSE */
#define EVENT_ALL_ACCESS_               0x001F0003UL
#define EVENT_MODIFY_STATE_             0x00000002UL
#define EVENT_EVERYONE_ACCESS           0x00120001UL   /* SYNCHRONIZE | READ_CONTROL | EVENT_QUERY_STATE */
#define SECURITY_DESCRIPTOR_REVISION_   1UL
#define ACL_REVISION_                   2UL
#define STATUS_OBJECT_NAME_EXISTS_      ((NTSTATUS)0x40000000L)
#define SYSTEM_BASIC_INFORMATION_CLASS        0
#define SYSTEM_PERFORMANCE_INFORMATION_CLASS  2
#define BASIC_INFORMATION_BYTES               0x2C   /* Windows 2000's SYSTEM_BASIC_INFORMATION   */
#define BASIC_PHYSICAL_PAGES_OFFSET           0x0C   /* .NumberOfPhysicalPages                     */
#define PERFORMANCE_INFORMATION_BYTES         0x138  /* Windows 2000's SYSTEM_PERFORMANCE_INFORMATION */
#define PERFORMANCE_AVAILABLE_PAGES_OFFSET    0x2C   /* .AvailablePages (MmAvailablePages)         */

/* Windows XP's threshold arithmetic, in 4 KB pages. */
#define PLENTY_FREE_PAGES               400UL      /* MmPlentyFreePages at start-up              */
#define PLENTY_DOUBLED_FROM_PAGES       0x3F00UL   /* 63 MB                                      */
#define PAGES_128MB                     0x8000UL
#define PAGES_1GB                       0x40000UL
#define LOW_PAGES_AT_1GB                0x2000UL
#define LOW_PAGES_CEILING               0x4000UL   /* 64 MB                                      */
#define MEGABYTE_TO_PAGES_SHIFT         8

/* How often Windows 2000's available memory is compared (see the header). */
#define EVALUATION_INTERVAL_100NS       (-2500000LL)   /* 250 ms, relative */
#define THREAD_ALL_ACCESS_              0x001F03FFUL

static const WCHAR kDirectoryName[]  = L"\\KernelObjects";
static const WCHAR kLowEventName[]   = L"\\KernelObjects\\LowMemoryCondition";
static const WCHAR kHighEventName[]  = L"\\KernelObjects\\HighMemoryCondition";
static const WCHAR kMemoryManagementKey[] =
    L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management";

/* The well-known SIDs XP's code uses: Everyone (S-1-1-0), LocalSystem
   (S-1-5-18), BUILTIN\Administrators (S-1-5-32-544) -- revision, sub-authority
   count, identifier authority, sub-authorities. */
static const ULONG kWorldSid[]          = { 0x00000101, 0x01000000, 0 };
static const ULONG kLocalSystemSid[]    = { 0x00000101, 0x05000000, 18 };
static const ULONG kAdministratorsSid[] = { 0x00000201, 0x05000000, 32, 544 };

static KEVENT *g_lowMemoryEvent;      /* referenced objects, as XP's MiLowMemoryEvent / MiHighMemoryEvent */
static KEVENT *g_highMemoryEvent;
static ULONG   g_lowThresholdPages;
static ULONG   g_highThresholdPages;

/* A REG_DWORD of Memory Management, or 0 when it is not set. */
static ULONG MemoryManagementValue(HANDLE key, const WCHAR *name)
{
    ULONG information[8];                 /* KEY_VALUE_PARTIAL_INFORMATION: index, type, length, data */
    ULONG resultLength = 0, value = 0;
    UNICODE_STRING valueName;

    if (key == NULL) return 0;
    RtlInitUnicodeString(&valueName, name);
    if (NT_SUCCESS(ZwQueryValueKey(key, &valueName, KEY_VALUE_PARTIAL_INFORMATION_CLASS, information,
                                   sizeof(information), &resultLength)) &&
        information[1] == REG_DWORD_TYPE && information[2] == sizeof(ULONG))
        value = information[3];
    return value;
}

/* Windows XP's thresholds for this machine (see the header). */
static void ComputeThresholds(ULONG physicalPages)
{
    UNICODE_STRING keyName;
    OBJECT_ATTRIBUTES attributes;
    HANDLE key = NULL;
    ULONG plentyFreePages = PLENTY_FREE_PAGES, low, high, lowMegabytes, highMegabytes;

    RtlInitUnicodeString(&keyName, kMemoryManagementKey);
    memset(&attributes, 0, sizeof(attributes));
    attributes.Length = sizeof(attributes);
    attributes.ObjectName = &keyName;
    attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_QUERY_VALUE_ACCESS, &attributes))) key = NULL;
    lowMegabytes = MemoryManagementValue(key, L"LowMemoryThreshold");
    highMegabytes = MemoryManagementValue(key, L"HighMemoryThreshold");
    if (key != NULL) ZwClose(key);

    if (physicalPages >= PLENTY_DOUBLED_FROM_PAGES) plentyFreePages *= 2;
    if (lowMegabytes != 0) {
        low = lowMegabytes << MEGABYTE_TO_PAGES_SHIFT;             /* not capped, as in XP */
    } else {
        if (physicalPages > PAGES_1GB)        low = LOW_PAGES_AT_1GB + (physicalPages - PAGES_1GB) / 128;
        else if (physicalPages > PAGES_128MB) low = plentyFreePages + (physicalPages - PAGES_128MB) / 32;
        else                                  low = plentyFreePages;
        if (low > LOW_PAGES_CEILING) low = LOW_PAGES_CEILING;
    }
    high = highMegabytes != 0 ? highMegabytes << MEGABYTE_TO_PAGES_SHIFT : low * 3;
    if (high < low) high = low;
    g_lowThresholdPages = low;
    g_highThresholdPages = high;
}

/* A security descriptor in `storage` granting Administrators and
   LocalSystem `fullAccess` and Everyone `everyoneAccess` (XP's DACLs). */
static PVOID BuildDescriptor(ULONG *storage, ULONG fullAccess, ULONG everyoneAccess)
{
    PVOID descriptor = storage;           /* SECURITY_DESCRIPTOR: 20 bytes */
    PVOID acl = storage + 8;              /* the DACL after it */
    if (!NT_SUCCESS(RtlCreateSecurityDescriptor(descriptor, SECURITY_DESCRIPTOR_REVISION_)) ||
        !NT_SUCCESS(RtlCreateAcl(acl, 96, ACL_REVISION_)) ||
        !NT_SUCCESS(RtlAddAccessAllowedAce(acl, ACL_REVISION_, fullAccess, (PVOID)kAdministratorsSid)) ||
        !NT_SUCCESS(RtlAddAccessAllowedAce(acl, ACL_REVISION_, fullAccess, (PVOID)kLocalSystemSid)) ||
        !NT_SUCCESS(RtlAddAccessAllowedAce(acl, ACL_REVISION_, everyoneAccess, (PVOID)kWorldSid)) ||
        !NT_SUCCESS(RtlSetDaclSecurityDescriptor(descriptor, TRUE, acl, FALSE)))
        return NULL;
    return descriptor;
}

/* \KernelObjects, as ObInitSystem creates it; one that is already there is
   used as it is. */
static NTSTATUS CreateKernelObjectsDirectory(void)
{
    ULONG storage[32];
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;
    HANDLE directory;
    NTSTATUS status;
    PVOID descriptor = BuildDescriptor(storage, DIRECTORY_ALL_ACCESS_, DIRECTORY_EVERYONE_ACCESS);

    if (descriptor == NULL) return STATUS_UNSUCCESSFUL;
    RtlInitUnicodeString(&name, kDirectoryName);
    memset(&attributes, 0, sizeof(attributes));
    attributes.Length = sizeof(attributes);
    attributes.ObjectName = &name;
    attributes.Attributes = DIRECTORY_ATTRIBUTES | OBJ_OPENIF_ATTRIBUTE | OBJ_KERNEL_HANDLE;
    attributes.SecurityDescriptor = descriptor;
    status = ZwCreateDirectoryObject(&directory, DIRECTORY_ALL_ACCESS_, &attributes);
    if (NT_SUCCESS(status)) ZwClose(directory);           /* permanent: the name keeps it */
    return status;
}

/* One condition event, as MiCreateMemoryEvent creates it: a permanent
   notification event, not signalled, referenced for this driver. Returns
   STATUS_OBJECT_NAME_EXISTS_ when another component already keeps it (then
   it is not touched here). */
static NTSTATUS CreateMemoryEvent(const WCHAR *path, KEVENT **eventObject)
{
    ULONG storage[32];
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;
    HANDLE handle;
    NTSTATUS status, referenceStatus;
    PVOID descriptor = BuildDescriptor(storage, EVENT_ALL_ACCESS_, EVENT_EVERYONE_ACCESS);

    *eventObject = NULL;
    if (descriptor == NULL) return STATUS_UNSUCCESSFUL;
    RtlInitUnicodeString(&name, path);
    memset(&attributes, 0, sizeof(attributes));
    attributes.Length = sizeof(attributes);
    attributes.ObjectName = &name;
    attributes.Attributes = MEMORY_EVENT_ATTRIBUTES | OBJ_OPENIF_ATTRIBUTE;
    attributes.SecurityDescriptor = descriptor;
    status = ZwCreateEvent(&handle, EVENT_ALL_ACCESS_, &attributes, NotificationEvent, FALSE);
    if (!NT_SUCCESS(status)) return status;
    if (status != STATUS_OBJECT_NAME_EXISTS_) {
        referenceStatus = ObReferenceObjectByHandle(handle, EVENT_MODIFY_STATE_, ExEventObjectType, KERNEL_MODE,
                                                    (PVOID *)eventObject, NULL);
        if (!NT_SUCCESS(referenceStatus)) status = referenceStatus;
    }
    ZwClose(handle);
    return status;
}

/* The kernel's MmAvailablePages, or (ULONG)-1 when it cannot be read. */
static ULONG AvailablePages(void)
{
    ULONG information[PERFORMANCE_INFORMATION_BYTES / sizeof(ULONG) + 8];
    ULONG returned = 0;
    if (!NT_SUCCESS(ZwQuerySystemInformation(SYSTEM_PERFORMANCE_INFORMATION_CLASS, information,
                                             PERFORMANCE_INFORMATION_BYTES, &returned)))
        return (ULONG)-1;
    return information[PERFORMANCE_AVAILABLE_PAGES_OFFSET / sizeof(ULONG)];
}

/* Windows XP's MiNotifyMemoryEvents: Low at or below the low threshold, High
   at or above the high one, neither in between; an event changes state only
   when it must. */
static void NotifyMemoryEvents(ULONG availablePages)
{
    BOOLEAN low = availablePages <= g_lowThresholdPages;
    BOOLEAN high = !low && availablePages >= g_highThresholdPages;

    if (!high && KeReadStateEvent(g_highMemoryEvent) != 0) KeClearEvent(g_highMemoryEvent);
    if (low) {
        if (KeReadStateEvent(g_lowMemoryEvent) == 0) KeSetEvent(g_lowMemoryEvent, 0, FALSE);
    } else {
        if (high && KeReadStateEvent(g_highMemoryEvent) == 0) KeSetEvent(g_highMemoryEvent, 0, FALSE);
        if (KeReadStateEvent(g_lowMemoryEvent) != 0) KeClearEvent(g_lowMemoryEvent);
    }
}

/* The system thread that stands in for the memory manager's notifications. */
static void __stdcall MemoryConditionThread(PVOID context)
{
    LONGLONG interval = EVALUATION_INTERVAL_100NS;
    (void)context;
    for (;;) {
        ULONG available = AvailablePages();
        if (available != (ULONG)-1) NotifyMemoryEvents(available);
        KeDelayExecutionThread(KERNEL_MODE, FALSE, &interval);
    }
}

/*----------------------------------------------------------------------------
 * DriverEntry, once: the directory, the two events with this machine's
 * thresholds, their first state, and the thread that keeps them current.
 * Best effort: without them the driver's other work goes on.
 *--------------------------------------------------------------------------*/
void ExnStartMemoryConditionEvents(void)
{
    ULONG basic[BASIC_INFORMATION_BYTES / sizeof(ULONG) + 4];
    ULONG returned = 0, available;
    OBJECT_ATTRIBUTES threadAttributes;
    HANDLE thread;

    if (!NT_SUCCESS(ZwQuerySystemInformation(SYSTEM_BASIC_INFORMATION_CLASS, basic, BASIC_INFORMATION_BYTES,
                                             &returned)))
        return;
    ComputeThresholds(basic[BASIC_PHYSICAL_PAGES_OFFSET / sizeof(ULONG)]);
    if (!NT_SUCCESS(CreateKernelObjectsDirectory())) return;
    if (CreateMemoryEvent(kLowEventName, &g_lowMemoryEvent) != STATUS_SUCCESS ||
        CreateMemoryEvent(kHighEventName, &g_highMemoryEvent) != STATUS_SUCCESS ||
        g_lowMemoryEvent == NULL || g_highMemoryEvent == NULL)
        return;                                    /* kept by someone else, or not made */

    available = AvailablePages();
    if (available != (ULONG)-1) NotifyMemoryEvents(available);
    memset(&threadAttributes, 0, sizeof(threadAttributes));
    threadAttributes.Length = sizeof(threadAttributes);
    threadAttributes.Attributes = OBJ_KERNEL_HANDLE;
    if (NT_SUCCESS(PsCreateSystemThread(&thread, THREAD_ALL_ACCESS_, &threadAttributes, NULL, NULL,
                                        MemoryConditionThread, NULL))) {
        ZwClose(thread);
        ExnKeepLoadedUntilRestart();               /* the thread runs this driver's code for good */
    }
}
