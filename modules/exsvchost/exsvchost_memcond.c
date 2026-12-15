/*============================================================================
 * exsvchost_memcond.c -- the memory-resource condition events (see
 *                        include/exmemcond.h), kept by the ExSvcHost service.
 *
 * Windows XP's memory manager signals \KernelObjects\LowMemoryCondition while
 * available physical memory is below its low threshold and
 * \KernelObjects\HighMemoryCondition while it is above its high threshold, and
 * kernel32!CreateMemoryResourceNotification hands programs those events. The
 * Windows 2000 kernel has neither, so this LocalSystem service -- which runs
 * from boot for the life of the system -- creates the two notification events
 * in the global namespace and re-evaluates them once a second:
 *   available = GlobalMemoryStatusEx().ullAvailPhys  (free + zeroed + standby
 *               pages: the quantity XP's MmAvailablePages counts)
 *   available <  low   -> Low signalled,  High reset
 *   available >  high  -> High signalled, Low reset
 *   otherwise           -> both reset
 * The thresholds are XP SP3's (MiInitializeMemoryEvents, reverse-engineered;
 * see exmemcond.h) or the LowMemoryThreshold / HighMemoryThreshold overrides
 * (megabytes) under Session Manager\Memory Management, as on XP.
 *
 * Security: the events grant Everyone SYNCHRONIZE | EVENT_QUERY_STATE -- what
 * CreateMemoryResourceNotification opens them for, in any session -- and only
 * the service (LocalSystem) and Administrators may change them.
 *============================================================================*/
#include "excore.h"
#include "exmemcond.h"

typedef struct _EXS_MEMORYSTATUSEX {
    DWORD     dwLength;
    DWORD     dwMemoryLoad;
    ULONGLONG ullTotalPhys;
    ULONGLONG ullAvailPhys;
    ULONGLONG ullTotalPageFile;
    ULONGLONG ullAvailPageFile;
    ULONGLONG ullTotalVirtual;
    ULONGLONG ullAvailVirtual;
    ULONGLONG ullAvailExtendedVirtual;
} EXS_MEMORYSTATUSEX;

typedef struct _EXS_SECURITY_ATTRIBUTES {
    DWORD nLength;
    PVOID lpSecurityDescriptor;
    BOOL  bInheritHandle;
} EXS_SECURITY_ATTRIBUTES;

typedef struct _EXS_SID_IDENTIFIER_AUTHORITY { BYTE Value[6]; } EXS_SID_IDENTIFIER_AUTHORITY;

__declspec(dllimport) BOOL   WINAPI GlobalMemoryStatusEx(EXS_MEMORYSTATUSEX *status);
__declspec(dllimport) HANDLE WINAPI CreateEventW(void *sa, BOOL manualReset, BOOL initial, const WCHAR *name);
__declspec(dllimport) BOOL   WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL   WINAPI ResetEvent(HANDLE event);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD  WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) HANDLE WINAPI CreateThread(void *sa, SIZE_T stack, void *start, void *parameter,
                                                 DWORD flags, DWORD *threadId);
__declspec(dllimport) LONG   WINAPI RegOpenKeyExW(HANDLE key, const WCHAR *subKey, DWORD options,
                                                  DWORD access, HANDLE *result);
__declspec(dllimport) LONG   WINAPI RegQueryValueExW(HANDLE key, const WCHAR *name, DWORD *reserved,
                                                     DWORD *type, BYTE *data, DWORD *size);
__declspec(dllimport) LONG   WINAPI RegCloseKey(HANDLE key);
__declspec(dllimport) BOOL   WINAPI InitializeSecurityDescriptor(PVOID descriptor, DWORD revision);
__declspec(dllimport) BOOL   WINAPI SetSecurityDescriptorDacl(PVOID descriptor, BOOL present, PVOID dacl,
                                                              BOOL defaulted);
__declspec(dllimport) BOOL   WINAPI InitializeAcl(PVOID acl, DWORD length, DWORD revision);
__declspec(dllimport) BOOL   WINAPI AddAccessAllowedAce(PVOID acl, DWORD revision, DWORD mask, PVOID sid);
__declspec(dllimport) BOOL   WINAPI AllocateAndInitializeSid(EXS_SID_IDENTIFIER_AUTHORITY *authority,
                                                             BYTE count, DWORD a0, DWORD a1, DWORD a2,
                                                             DWORD a3, DWORD a4, DWORD a5, DWORD a6,
                                                             DWORD a7, PVOID *sid);
__declspec(dllimport) PVOID  WINAPI FreeSid(PVOID sid);

#define EXS_HKEY_LOCAL_MACHINE        ((HANDLE)(ULONG_PTR)0x80000002u)
#define EXS_KEY_QUERY_VALUE           0x0001u
#define EXS_REG_DWORD                 4u
#define EXS_SECURITY_DESCRIPTOR_REVISION 1u
#define EXS_ACL_REVISION              2u
#define EXS_SYNCHRONIZE               0x00100000u
#define EXS_EVENT_QUERY_STATE         0x00000001u
#define EXS_EVENT_ALL_ACCESS          0x001F0003u
#define EXS_SECURITY_WORLD_RID        0u
#define EXS_SECURITY_LOCAL_SYSTEM_RID 18u
#define EXS_SECURITY_BUILTIN_DOMAIN_RID 32u
#define EXS_DOMAIN_ALIAS_RID_ADMINS   544u
#define EXS_REEVALUATE_MILLISECONDS   1000u
#define EXS_WAIT_TIMEOUT              258u        /* WAIT_TIMEOUT */

/* Thresholds in 4 KB pages (XP SP3, MiInitializeMemoryEvents). */
#define EXS_PAGE_SHIFT                12
#define EXS_PAGES_128MB               0x8000u
#define EXS_PAGES_1GB                 0x40000u
#define EXS_BASE_LOW_PAGES            800u        /* 400-page minimum, doubled  */
#define EXS_LOW_PAGES_AT_1GB          0x2000u
#define EXS_LOW_PAGES_CEILING         0x4000u     /* 64 MB                      */

#define EXS_STOP_WAIT_MILLISECONDS    5000u       /* the thread wakes at least once a second */

static HANDLE g_lowCondition, g_highCondition;
static HANDLE g_conditionThread;                  /* keeps the two events current            */
static ULONGLONG g_lowThresholdBytes, g_highThresholdBytes;

/* A megabyte override from Session Manager\Memory Management (0 = none). */
static DWORD ExsMemoryManagementMegabytes(const WCHAR *valueName)
{
    static const WCHAR kKey[] =
        L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management";
    HANDLE key;
    DWORD  type = 0, value = 0, size = sizeof(value);
    if (RegOpenKeyExW(EXS_HKEY_LOCAL_MACHINE, kKey, 0, EXS_KEY_QUERY_VALUE, &key) != 0) return 0;
    if (RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)&value, &size) != 0 ||
        type != EXS_REG_DWORD || size != sizeof(value))
        value = 0;
    RegCloseKey(key);
    return value;
}

/* XP's low and high thresholds for this machine's physical memory. */
static void ExsComputeThresholds(ULONGLONG totalPhysicalBytes)
{
    DWORD     pages = (DWORD)(totalPhysicalBytes >> EXS_PAGE_SHIFT);
    DWORD     lowMegabytes  = ExsMemoryManagementMegabytes(L"LowMemoryThreshold");
    DWORD     highMegabytes = ExsMemoryManagementMegabytes(L"HighMemoryThreshold");
    ULONGLONG lowPages, highPages;

    if (lowMegabytes != 0) {
        lowPages = (ULONGLONG)lowMegabytes << 8;                  /* MB -> pages */
    } else {
        if (pages > EXS_PAGES_1GB)        lowPages = EXS_LOW_PAGES_AT_1GB + (pages - EXS_PAGES_1GB) / 128;
        else if (pages > EXS_PAGES_128MB) lowPages = EXS_BASE_LOW_PAGES + (pages - EXS_PAGES_128MB) / 32;
        else                              lowPages = EXS_BASE_LOW_PAGES;
        if (lowPages > EXS_LOW_PAGES_CEILING) lowPages = EXS_LOW_PAGES_CEILING;
    }
    highPages = (highMegabytes != 0) ? ((ULONGLONG)highMegabytes << 8) : lowPages * 3;
    if (highPages < lowPages) highPages = lowPages;
    g_lowThresholdBytes  = lowPages << EXS_PAGE_SHIFT;
    g_highThresholdBytes = highPages << EXS_PAGE_SHIFT;
}

/* Bring both events in line with the available memory now. */
static void ExsEvaluateConditions(void)
{
    EXS_MEMORYSTATUSEX status;
    status.dwLength = sizeof(status);
    if (!GlobalMemoryStatusEx(&status)) return;
    if (status.ullAvailPhys < g_lowThresholdBytes) {
        SetEvent(g_lowCondition);  ResetEvent(g_highCondition);
    } else if (status.ullAvailPhys > g_highThresholdBytes) {
        ResetEvent(g_lowCondition); SetEvent(g_highCondition);
    } else {
        ResetEvent(g_lowCondition); ResetEvent(g_highCondition);
    }
}

static DWORD WINAPI ExsMemoryConditionThread(void *stopEvent)
{
    /* Wakes once a second, or ends when the service stops -- or if the wait
       itself fails, rather than evaluating in a loop that never sleeps. */
    while (WaitForSingleObject((HANDLE)stopEvent, EXS_REEVALUATE_MILLISECONDS) == EXS_WAIT_TIMEOUT)
        ExsEvaluateConditions();
    return 0;
}

/* Create one condition event, readable and waitable by everyone. */
static HANDLE ExsCreateConditionEvent(const WCHAR *name, PVOID descriptor)
{
    EXS_SECURITY_ATTRIBUTES attributes;
    attributes.nLength              = sizeof(attributes);
    attributes.lpSecurityDescriptor = descriptor;
    attributes.bInheritHandle       = FALSE;
    return CreateEventW(&attributes, TRUE /* notification event */, FALSE, name);
}

/*
 * Create the two condition events and start the thread that keeps them
 * current until `stopEvent` is set. Best effort: without them the service still
 * hosts its accounts, and CreateMemoryResourceNotification fails as a missing
 * object does.
 */
void ExsStartMemoryConditionMonitor(HANDLE stopEvent)
{
    EXS_SID_IDENTIFIER_AUTHORITY worldAuthority = { { 0, 0, 0, 0, 0, 1 } };
    EXS_SID_IDENTIFIER_AUTHORITY ntAuthority    = { { 0, 0, 0, 0, 0, 5 } };
    PVOID  everyone = NULL, localSystem = NULL, administrators = NULL;
    DWORD  descriptor[16];                    /* SECURITY_DESCRIPTOR (20 bytes), aligned */
    DWORD  acl[64];                           /* room for the three ACEs        */
    EXS_MEMORYSTATUSEX status;

    status.dwLength = sizeof(status);
    if (!GlobalMemoryStatusEx(&status)) return;
    ExsComputeThresholds(status.ullTotalPhys);

    if (!AllocateAndInitializeSid(&worldAuthority, 1, EXS_SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone) ||
        !AllocateAndInitializeSid(&ntAuthority, 1, EXS_SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0,
                                  &localSystem) ||
        !AllocateAndInitializeSid(&ntAuthority, 2, EXS_SECURITY_BUILTIN_DOMAIN_RID, EXS_DOMAIN_ALIAS_RID_ADMINS,
                                  0, 0, 0, 0, 0, 0, &administrators))
        goto release;
    if (!InitializeAcl(acl, sizeof(acl), EXS_ACL_REVISION) ||
        !AddAccessAllowedAce(acl, EXS_ACL_REVISION, EXS_SYNCHRONIZE | EXS_EVENT_QUERY_STATE, everyone) ||
        !AddAccessAllowedAce(acl, EXS_ACL_REVISION, EXS_EVENT_ALL_ACCESS, localSystem) ||
        !AddAccessAllowedAce(acl, EXS_ACL_REVISION, EXS_EVENT_ALL_ACCESS, administrators) ||
        !InitializeSecurityDescriptor(descriptor, EXS_SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(descriptor, TRUE, acl, FALSE))
        goto release;

    g_lowCondition  = ExsCreateConditionEvent(EXMEMCOND_LOW_EVENT_NAME, descriptor);
    g_highCondition = ExsCreateConditionEvent(EXMEMCOND_HIGH_EVENT_NAME, descriptor);
    if (g_lowCondition == NULL || g_highCondition == NULL) goto release;
    ExsEvaluateConditions();
    /* Ends with the service's stop event; ExsStopMemoryConditionMonitor
       waits for it. */
    g_conditionThread = CreateThread(NULL, 0, (void *)ExsMemoryConditionThread, (void *)stopEvent, 0, NULL);

release:
    if (everyone != NULL)       FreeSid(everyone);
    if (localSystem != NULL)    FreeSid(localSystem);
    if (administrators != NULL) FreeSid(administrators);
}

/*
 * The service stops (its stop event is set): wait for the monitor's thread to
 * end, so that the stop event the thread waits on outlives that wait (the
 * service closes it next), and release the thread. The two condition events
 * stay until the process ends: programs may hold handles to them, and a named
 * event lives as long as any handle does.
 */
void ExsStopMemoryConditionMonitor(void)
{
    if (g_conditionThread == NULL) return;
    WaitForSingleObject(g_conditionThread, EXS_STOP_WAIT_MILLISECONDS);
    CloseHandle(g_conditionThread);
    g_conditionThread = NULL;
}
