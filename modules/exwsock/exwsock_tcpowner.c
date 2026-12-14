/*============================================================================
 * exwsock_tcpowner.c -- which process owns each TCP and UDP endpoint, on
 *                       Windows 2000
 *
 * Windows XP's TCP/IP stack records, for every address object and every
 * connection, the process that created it (tcpip.sys stores
 * PsGetCurrentProcessId() at bind, connect and listen time) and answers the
 * owner tables iphlpapi's GetExtendedTcpTable / GetExtendedUdpTable /
 * AllocateAndGetTcpExTableFromStack read (query ids 0x102 and up, see
 * exwsock_tcpstack.c). Windows 2000's tcpip.sys (5.0.2195.7049 checked:
 * TdiConnect, TdiListen and TdiOpenConnection store the process id in the
 * TCB / connection) keeps the number too but has no query for it: its
 * TdiQueryInformationEx answers the TCP and UDP entities only ids 1 and
 * 0x101 and anything else STATUS_INVALID_PARAMETER.
 *
 * What Windows 2000 does make visible is the handle each process holds to its
 * sockets' transport addresses. When a Winsock program binds a socket (also
 * the implicit bind of connect), Windows 2000's afd.sys creates the TCP or UDP
 * address object with a KERNEL handle (OBJ_KERNEL_HANDLE) and then, with
 * ObOpenObjectByPointer, a second, user-mode handle to the same file object in
 * the calling process (msafd.dll keeps it as the socket's TDI address handle,
 * WSPBind). So for every socket of every process the system handle list
 * (NtQuerySystemInformation class 16) shows the same file object twice: once
 * among the kernel's handles, once in the owning process. Windows 2000 lists
 * its kernel handle table under process id 0 (checked on the target: afd's
 * handle to a test socket's address object appears there, not under the
 * System process, 8); Windows XP keeps kernel handles in the System process's
 * table -- both are taken as kernel-held here. This module reads that list
 * and, for each such pair:
 *
 *   1. keeps only file objects held both by the kernel and by a user-mode
 *      process -- afd's address objects; no other I/O is ever
 *      issued on another process's handles (a name or information query on an
 *      arbitrary handle can block for good on Windows 2000, where the I/O
 *      manager takes a synchronous file object's lock for it);
 *   2. duplicates the user-mode handle, reads the object's name
 *      (\Device\Tcp or \Device\Udp) and asks the transport for the address
 *      (IOCTL_TDI_QUERY_INFORMATION, TDI_QUERY_ADDRESS_INFO -- the request
 *      tdi.sys's TdiMapUserRequest turns into TDI_QUERY_INFORMATION);
 *   3. records protocol, address, port -> process.
 *
 * Address objects only the kernel holds belong to kernel-mode transport
 * clients (NetBT's 137/138/139, the SMB server's 445 on Windows
 * 2000): Windows XP reports the System process for them, and so does the
 * caller of this module (exwsock_tcpstack.c) for any listener or UDP endpoint
 * no user-mode process holds -- but only when every user-mode holder could be
 * examined ("complete"); otherwise it cannot tell and reports 0.
 *
 * Opening other users' processes (PROCESS_DUP_HANDLE) needs SeDebugPrivilege;
 * the scan enables it in a copy of the process token set on the calling thread
 * for the duration (the process token itself is not changed) and restores the
 * thread's previous token -- so a caller that was impersonating continues to.
 * Without the privilege (a non-administrator) the endpoints of other users'
 * processes stay unknown (0).
 *
 * Differences from Windows XP that follow from Windows 2000's design:
 *   - a connection whose socket was closed but whose TCB lingers (FIN_WAIT,
 *     CLOSING, LAST_ACK) has no address handle left: 0, where XP still names
 *     the process that closed it;
 *   - a socket handle inherited or duplicated into several processes is
 *     reported for the oldest of them (on XP: the creator, as a rule the same).
 *============================================================================*/
#include "excore.h"
#include "exwsock_tcpstack.h"

__declspec(dllimport) HANDLE WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE WINAPI GetCurrentThread(void);
__declspec(dllimport) DWORD  WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HANDLE WINAPI OpenProcess(DWORD desiredAccess, BOOL inheritHandle, DWORD processId);
__declspec(dllimport) BOOL   WINAPI DuplicateHandle(HANDLE sourceProcess, HANDLE source, HANDLE targetProcess,
                                                    HANDLE *target, DWORD desiredAccess, BOOL inheritHandle,
                                                    DWORD options);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) HANDLE WINAPI CreateEventW(PVOID attributes, BOOL manualReset, BOOL initialState,
                                                 LPCWSTR name);
__declspec(dllimport) DWORD  WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) BOOL   WINAPI CancelIo(HANDLE file);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) LPVOID WINAPI HeapReAlloc(HANDLE heap, DWORD flags, LPVOID memory, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID memory);
__declspec(dllimport) BOOL   WINAPI ImpersonateSelf(int impersonationLevel);
__declspec(dllimport) BOOL   WINAPI OpenThreadToken(HANDLE thread, DWORD desiredAccess, BOOL openAsSelf,
                                                    HANDLE *token);
__declspec(dllimport) BOOL   WINAPI SetThreadToken(HANDLE *thread, HANDLE token);
__declspec(dllimport) BOOL   WINAPI RevertToSelf(void);
__declspec(dllimport) BOOL   WINAPI LookupPrivilegeValueW(LPCWSTR systemName, LPCWSTR name, PVOID luid);
__declspec(dllimport) BOOL   WINAPI AdjustTokenPrivileges(HANDLE token, BOOL disableAll, PVOID newState,
                                                          DWORD bufferLength, PVOID previousState,
                                                          DWORD *returnLength);

#define PROCESS_DUP_HANDLE_           0x0040
#define DUPLICATE_SAME_ACCESS_        0x00000002
#define TOKEN_IMPERSONATE_            0x0004
#define TOKEN_QUERY_                  0x0008
#define TOKEN_ADJUST_PRIVILEGES_      0x0020
#define SECURITY_IMPERSONATION_       2
#define SE_PRIVILEGE_ENABLED_         0x00000002
#define WAIT_OBJECT_0_                0
#define TDI_REQUEST_WAIT_MS           2000

/*---------------------------------------------------------------------------
  Native interfaces (ntdll), resolved through ExCore.
---------------------------------------------------------------------------*/
#define SYSTEM_PROCESS_INFORMATION_CLASS  5
#define SYSTEM_HANDLE_INFORMATION_CLASS   16
#define OBJECT_NAME_INFORMATION_CLASS     1
#define STATUS_INFO_LENGTH_MISMATCH_      ((NTSTATUS)0xC0000004L)
#define STATUS_PENDING_                   ((NTSTATUS)0x00000103L)
#define NT_SUCCESS_(status)               ((NTSTATUS)(status) >= 0)

typedef struct { ULONG_PTR Status; ULONG_PTR Information; } EXWS_IOSB;

typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(ULONG infoClass, PVOID buffer, ULONG length,
                                                        ULONG *returnLength);
typedef NTSTATUS (WINAPI *PFN_NtQueryObject)(HANDLE handle, ULONG infoClass, PVOID buffer, ULONG length,
                                             ULONG *returnLength);
typedef NTSTATUS (WINAPI *PFN_NtDeviceIoControlFile)(HANDLE file, HANDLE event, PVOID apcRoutine,
                                                     PVOID apcContext, EXWS_IOSB *ioStatus, ULONG code,
                                                     PVOID inBuffer, ULONG inLength, PVOID outBuffer,
                                                     ULONG outLength);

static PFN_NtQuerySystemInformation g_NtQuerySystemInformation;
static PFN_NtQueryObject            g_NtQueryObject;
static PFN_NtDeviceIoControlFile    g_NtDeviceIoControlFile;

static BOOL ResolveNative(void)
{
    if (g_NtQuerySystemInformation == NULL)
        g_NtQuerySystemInformation = (PFN_NtQuerySystemInformation)ExCoreGetNtRoutine("NtQuerySystemInformation");
    if (g_NtQueryObject == NULL)
        g_NtQueryObject = (PFN_NtQueryObject)ExCoreGetNtRoutine("NtQueryObject");
    if (g_NtDeviceIoControlFile == NULL)
        g_NtDeviceIoControlFile = (PFN_NtDeviceIoControlFile)ExCoreGetNtRoutine("NtDeviceIoControlFile");
    return g_NtQuerySystemInformation != NULL && g_NtQueryObject != NULL && g_NtDeviceIoControlFile != NULL;
}

/* SYSTEM_HANDLE_TABLE_ENTRY_INFO (class 16): one per open handle in the
   system. The process id field is 16 bits wide in this class (Windows XP
   added class 64 for wider ids); see ProcessOfShortId. */
typedef struct {
    USHORT UniqueProcessId;
    USHORT CreatorBackTraceIndex;
    UCHAR  ObjectTypeIndex;
    UCHAR  HandleAttributes;
    USHORT HandleValue;
    PVOID  Object;
    ULONG  GrantedAccess;
} EXWS_HANDLE_ENTRY;

typedef struct {
    ULONG             NumberOfHandles;
    EXWS_HANDLE_ENTRY Handles[1];
} EXWS_HANDLE_SNAPSHOT;

/* The fields of SYSTEM_PROCESS_INFORMATION (class 5) used here, at their
   x86 offsets on Windows 2000 and XP. */
#define PROCESS_INFO_NEXT_OFFSET      0x00
#define PROCESS_INFO_CREATE_TIME      0x20
#define PROCESS_INFO_IMAGE_NAME       0x38    /* UNICODE_STRING */
#define PROCESS_INFO_PROCESS_ID       0x44

/* TDI_REQUEST_QUERY_INFORMATION: a TDI_REQUEST, then the query type. tdi.sys
   (TdiMapUserRequest, IOCTL_TDI_QUERY_INFORMATION) takes the type at offset
   16 and needs at least these 24 bytes. */
typedef struct {
    HANDLE Handle;
    PVOID  RequestNotifyObject;
    PVOID  RequestContext;
    ULONG  TdiStatus;
    ULONG  QueryType;
    PVOID  RequestConnectionInformation;
} EXWS_TDI_QUERY_REQUEST;

#define IOCTL_TDI_QUERY_INFORMATION_  0x00210012UL   /* FILE_DEVICE_TRANSPORT, 4, METHOD_OUT_DIRECT */
#define TDI_QUERY_ADDRESS_INFO_       0x00000003UL
#define TDI_ADDRESS_TYPE_IP_          2
#define TDI_ADDRESS_IP_LENGTH         14              /* sin_port, in_addr, sin_zero[8] */

/* TDI_ADDRESS_INFO as tcpip returns it for an IPv4 address object:
   ActivityCount, then a TRANSPORT_ADDRESS with one TA_ADDRESS. */
#define TDI_INFO_ADDRESS_COUNT_AT     4
#define TDI_INFO_ADDRESS_LENGTH_AT    8
#define TDI_INFO_ADDRESS_TYPE_AT      10
#define TDI_INFO_PORT_AT              12
#define TDI_INFO_IN_ADDR_AT           14
#define TDI_INFO_BYTES                64

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static ULONG UlongAt(const BYTE *at)
{
    return (ULONG)at[0] | ((ULONG)at[1] << 8) | ((ULONG)at[2] << 16) | ((ULONG)at[3] << 24);
}

static USHORT UshortAt(const BYTE *at)
{
    return (USHORT)(at[0] | (at[1] << 8));
}

/* A system information class read whole: the buffer grows until it fits. */
static PVOID QuerySystemInformation(ULONG infoClass)
{
    HANDLE heap = GetProcessHeap();
    ULONG size = 0x10000;
    for (;;) {
        PVOID buffer = HeapAlloc(heap, 0, size);
        NTSTATUS status;
        if (buffer == NULL) return NULL;
        status = g_NtQuerySystemInformation(infoClass, buffer, size, NULL);
        if (NT_SUCCESS_(status)) return buffer;
        HeapFree(heap, 0, buffer);
        if (status != STATUS_INFO_LENGTH_MISMATCH_ || size >= 0x4000000) return NULL;
        size *= 2;
    }
}

/* "\Device\Tcp" / "\Device\Udp", any letter case. */
static BOOL NameIs(const WCHAR *name, USHORT lengthBytes, const char *expected)
{
    USHORT i, count = (USHORT)(lengthBytes / sizeof(WCHAR));
    for (i = 0; i < count; i++) {
        WCHAR a = name[i], b = (WCHAR)(BYTE)expected[i];
        if (expected[i] == 0) return FALSE;
        if (a >= 'a' && a <= 'z') a = (WCHAR)(a - 32);
        if (b >= 'a' && b <= 'z') b = (WCHAR)(b - 32);
        if (a != b) return FALSE;
    }
    return expected[count] == 0;
}

/*---------------------------------------------------------------------------
  The processes: the System process's id and each process's creation time
  (the oldest holder of a shared handle is taken as its owner).
---------------------------------------------------------------------------*/
typedef struct {
    ULONG    processId;
    LONGLONG createTime;
} EXWS_PROCESS_TIME;

typedef struct {
    EXWS_PROCESS_TIME *processes;
    ULONG              count;
    ULONG              systemProcessId;
} EXWS_PROCESS_LIST;

static BOOL ReadProcessList(EXWS_PROCESS_LIST *list)
{
    static const char systemName[] = "System";
    BYTE *information = (BYTE *)QuerySystemInformation(SYSTEM_PROCESS_INFORMATION_CLASS);
    BYTE *entry;
    ULONG capacity = 0, next;
    HANDLE heap = GetProcessHeap();
    list->processes = NULL;
    list->count = 0;
    list->systemProcessId = EXWS_OWNER_UNKNOWN;
    if (information == NULL) return FALSE;
    for (entry = information, capacity = 1; (next = UlongAt(entry + PROCESS_INFO_NEXT_OFFSET)) != 0;
         entry += next)
        capacity++;
    list->processes = (EXWS_PROCESS_TIME *)HeapAlloc(heap, 0, capacity * sizeof(EXWS_PROCESS_TIME));
    if (list->processes == NULL) {
        HeapFree(heap, 0, information);
        return FALSE;
    }
    entry = information;
    for (;;) {
        EXWS_PROCESS_TIME *process = &list->processes[list->count++];
        USHORT nameBytes = UshortAt(entry + PROCESS_INFO_IMAGE_NAME);
        const WCHAR *name = *(const WCHAR **)(entry + PROCESS_INFO_IMAGE_NAME + 4);
        process->processId = UlongAt(entry + PROCESS_INFO_PROCESS_ID);
        process->createTime = (LONGLONG)UlongAt(entry + PROCESS_INFO_CREATE_TIME) |
                              ((LONGLONG)UlongAt(entry + PROCESS_INFO_CREATE_TIME + 4) << 32);
        if (name != NULL && NameIs(name, nameBytes, systemName)) list->systemProcessId = process->processId;
        next = UlongAt(entry + PROCESS_INFO_NEXT_OFFSET);
        if (next == 0 || list->count == capacity) break;
        entry += next;
    }
    HeapFree(heap, 0, information);
    return list->systemProcessId != EXWS_OWNER_UNKNOWN;
}

/* The full process id for a 16-bit id of the handle list: the only process
   whose id has those low bits; EXWS_OWNER_UNKNOWN when none or several do. */
static ULONG ProcessOfShortId(const EXWS_PROCESS_LIST *list, USHORT shortId, LONGLONG *createTime)
{
    ULONG i, found = EXWS_OWNER_UNKNOWN;
    for (i = 0; i < list->count; i++) {
        if ((USHORT)list->processes[i].processId != shortId) continue;
        if (found != EXWS_OWNER_UNKNOWN) return EXWS_OWNER_UNKNOWN;
        found = list->processes[i].processId;
        *createTime = list->processes[i].createTime;
    }
    return found;
}

/*---------------------------------------------------------------------------
  SeDebugPrivilege on the calling thread, for the scan only.
---------------------------------------------------------------------------*/
typedef struct {
    HANDLE previousToken;     /* the thread's token before, NULL if it had none */
    BOOL   impersonating;     /* this module set a token on the thread */
} EXWS_PRIVILEGE_SCOPE;

static void EnterDebugPrivilege(EXWS_PRIVILEGE_SCOPE *scope)
{
    static const WCHAR debugPrivilege[] = { 'S','e','D','e','b','u','g','P','r','i','v','i','l','e','g','e', 0 };
    struct { DWORD count; DWORD luidLow; LONG luidHigh; DWORD attributes; } privileges;
    HANDLE token;
    scope->previousToken = NULL;
    scope->impersonating = FALSE;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_IMPERSONATE_, TRUE, &scope->previousToken))
        scope->previousToken = NULL;
    if (!ImpersonateSelf(SECURITY_IMPERSONATION_)) {
        if (scope->previousToken != NULL) CloseHandle(scope->previousToken);
        scope->previousToken = NULL;
        return;
    }
    scope->impersonating = TRUE;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES_ | TOKEN_QUERY_, TRUE, &token)) {
        if (LookupPrivilegeValueW(NULL, debugPrivilege, &privileges.luidLow)) {
            privileges.count = 1;
            privileges.attributes = SE_PRIVILEGE_ENABLED_;
            AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), NULL, NULL);
        }
        CloseHandle(token);
    }
}

static void LeaveDebugPrivilege(EXWS_PRIVILEGE_SCOPE *scope)
{
    if (!scope->impersonating) return;
    if (scope->previousToken != NULL) {
        SetThreadToken(NULL, scope->previousToken);
        CloseHandle(scope->previousToken);
    } else {
        RevertToSelf();
    }
}

/*---------------------------------------------------------------------------
  Reading one address object through a duplicate of a user-mode handle.
---------------------------------------------------------------------------*/
typedef enum { EXAMINED_OTHER, EXAMINED_TRANSPORT, EXAMINED_FAILED } EXWS_EXAMINATION;

static EXWS_EXAMINATION ExamineHandle(HANDLE process, USHORT handleValue, HANDLE event,
                                      EXWS_ENDPOINT_OWNER *owner)
{
    static const char tcpName[] = "\\Device\\Tcp";
    static const char udpName[] = "\\Device\\Udp";
    union { BYTE bytes[512]; struct { USHORT length, maximumLength; WCHAR *buffer; } name; } nameInformation;
    EXWS_TDI_QUERY_REQUEST request;
    BYTE information[TDI_INFO_BYTES];
    EXWS_IOSB ioStatus;
    NTSTATUS status;
    HANDLE duplicate;
    ULONG returned, i;
    EXWS_EXAMINATION result = EXAMINED_OTHER;

    if (!DuplicateHandle(process, (HANDLE)(ULONG_PTR)handleValue, GetCurrentProcess(), &duplicate, 0, FALSE,
                         DUPLICATE_SAME_ACCESS_))
        return EXAMINED_FAILED;
    status = g_NtQueryObject(duplicate, OBJECT_NAME_INFORMATION_CLASS, &nameInformation,
                             sizeof(nameInformation), &returned);
    if (NT_SUCCESS_(status) && nameInformation.name.buffer != NULL) {
        if (NameIs(nameInformation.name.buffer, nameInformation.name.length, tcpName))
            owner->protocol = EXWS_PROTOCOL_TCP;
        else if (NameIs(nameInformation.name.buffer, nameInformation.name.length, udpName))
            owner->protocol = EXWS_PROTOCOL_UDP;
        else
            owner->protocol = 0;
        if (owner->protocol != 0) {
            for (i = 0; i < sizeof(request); i++) ((BYTE *)&request)[i] = 0;
            for (i = 0; i < sizeof(information); i++) information[i] = 0;
            request.QueryType = TDI_QUERY_ADDRESS_INFO_;
            ioStatus.Status = 0;
            ioStatus.Information = 0;
            status = g_NtDeviceIoControlFile(duplicate, event, NULL, NULL, &ioStatus,
                                             IOCTL_TDI_QUERY_INFORMATION_, &request, sizeof(request),
                                             information, sizeof(information));
            if (status == STATUS_PENDING_) {
                if (WaitForSingleObject(event, TDI_REQUEST_WAIT_MS) != WAIT_OBJECT_0_) {
                    CancelIo(duplicate);
                    WaitForSingleObject(event, TDI_REQUEST_WAIT_MS);
                    status = (NTSTATUS)0xC0000120L;                /* STATUS_CANCELLED */
                } else {
                    status = (NTSTATUS)ioStatus.Status;
                }
            }
            if (NT_SUCCESS_(status) && (LONG)UlongAt(information + TDI_INFO_ADDRESS_COUNT_AT) >= 1 &&
                UshortAt(information + TDI_INFO_ADDRESS_TYPE_AT) == TDI_ADDRESS_TYPE_IP_ &&
                UshortAt(information + TDI_INFO_ADDRESS_LENGTH_AT) >= TDI_ADDRESS_IP_LENGTH) {
                owner->port = UshortAt(information + TDI_INFO_PORT_AT);
                owner->address = UlongAt(information + TDI_INFO_IN_ADDR_AT);
                result = EXAMINED_TRANSPORT;
            } else {
                result = EXAMINED_FAILED;
            }
        }
    } else {
        result = EXAMINED_FAILED;
    }
    CloseHandle(duplicate);
    return result;
}

/*---------------------------------------------------------------------------
  Building the map.
---------------------------------------------------------------------------*/
typedef struct {
    PVOID    object;
    ULONG    processId;
    LONGLONG createTime;
    USHORT   handleValue;
} EXWS_CANDIDATE;

typedef struct {
    ULONG  processId;
    HANDLE handle;            /* NULL: could not be opened */
} EXWS_OPEN_PROCESS;

static int __cdecl ComparePointers(const void *a, const void *b)
{
    ULONG_PTR x = (ULONG_PTR)*(PVOID const *)a, y = (ULONG_PTR)*(PVOID const *)b;
    return x < y ? -1 : x > y;
}

/* Candidates grouped by object, oldest holder first. */
static int __cdecl CompareCandidates(const void *a, const void *b)
{
    const EXWS_CANDIDATE *x = (const EXWS_CANDIDATE *)a, *y = (const EXWS_CANDIDATE *)b;
    if (x->object != y->object) return (ULONG_PTR)x->object < (ULONG_PTR)y->object ? -1 : 1;
    if (x->createTime != y->createTime) return x->createTime < y->createTime ? -1 : 1;
    return x->processId < y->processId ? -1 : x->processId > y->processId;
}

/* Owners ordered for lookup: protocol, port, address. */
static int __cdecl CompareOwners(const void *a, const void *b)
{
    const EXWS_ENDPOINT_OWNER *x = (const EXWS_ENDPOINT_OWNER *)a, *y = (const EXWS_ENDPOINT_OWNER *)b;
    if (x->protocol != y->protocol) return x->protocol < y->protocol ? -1 : 1;
    if (x->port != y->port) return x->port < y->port ? -1 : 1;
    return x->address < y->address ? -1 : x->address > y->address;
}

__declspec(dllimport) void __cdecl qsort(void *base, SIZE_T count, SIZE_T size,
                                         int (__cdecl *compare)(const void *, const void *));

static BOOL ContainsObject(PVOID const *sortedObjects, ULONG count, PVOID object)
{
    ULONG low = 0, high = count;
    while (low < high) {
        ULONG middle = low + (high - low) / 2;
        if ((ULONG_PTR)sortedObjects[middle] < (ULONG_PTR)object) low = middle + 1; else high = middle;
    }
    return low < count && sortedObjects[low] == object;
}

/* Handles the kernel holds: Windows 2000 lists its kernel handle table under
   process id 0, Windows XP under the System process. */
static BOOL IsKernelHolder(USHORT shortProcessId, ULONG systemProcessId)
{
    return shortProcessId == 0 || shortProcessId == (USHORT)systemProcessId;
}

/* An opened process from the per-scan cache (OpenProcess at most once each). */
static HANDLE OpenedProcess(EXWS_OPEN_PROCESS *opened, ULONG *openedCount, ULONG capacity, ULONG processId)
{
    ULONG i;
    for (i = 0; i < *openedCount; i++)
        if (opened[i].processId == processId) return opened[i].handle;
    if (*openedCount == capacity) return NULL;
    opened[*openedCount].processId = processId;
    opened[*openedCount].handle = processId == GetCurrentProcessId() ? GetCurrentProcess()
                                  : OpenProcess(PROCESS_DUP_HANDLE_, FALSE, processId);
    return opened[(*openedCount)++].handle;
}

BOOL ExWsockBuildOwnerMap(HANDLE referenceFileHandle, EXWS_OWNER_MAP *map)
{
    HANDLE heap = GetProcessHeap();
    EXWS_PRIVILEGE_SCOPE privilege;
    EXWS_PROCESS_LIST processes;
    EXWS_HANDLE_SNAPSHOT *snapshot = NULL;
    PVOID *systemObjects = NULL;
    EXWS_CANDIDATE *candidates = NULL;
    EXWS_OPEN_PROCESS *opened = NULL;
    ULONG systemObjectCount = 0, candidateCount = 0, openedCount = 0, openedCapacity = 0, i;
    ULONG selfId = GetCurrentProcessId();
    UCHAR fileType = 0;
    BOOL fileTypeKnown = FALSE;
    HANDLE event = NULL;

    map->owners = NULL;
    map->ownerCount = 0;
    map->systemProcessId = EXWS_OWNER_UNKNOWN;
    map->complete = FALSE;
    if (!ResolveNative()) return FALSE;

    EnterDebugPrivilege(&privilege);
    if (!ReadProcessList(&processes)) goto done;
    map->systemProcessId = processes.systemProcessId;
    snapshot = (EXWS_HANDLE_SNAPSHOT *)QuerySystemInformation(SYSTEM_HANDLE_INFORMATION_CLASS);
    if (snapshot == NULL) goto done;

    /* The file object type: the type of our own handle to \Device\Tcp. */
    for (i = 0; i < snapshot->NumberOfHandles; i++) {
        const EXWS_HANDLE_ENTRY *entry = &snapshot->Handles[i];
        if (entry->UniqueProcessId == (USHORT)selfId &&
            entry->HandleValue == (USHORT)(ULONG_PTR)referenceFileHandle) {
            fileType = entry->ObjectTypeIndex;
            fileTypeKnown = TRUE;
            break;
        }
    }
    if (!fileTypeKnown) goto done;

    /* The file objects the kernel holds handles to, sorted. */
    systemObjects = (PVOID *)HeapAlloc(heap, 0, (snapshot->NumberOfHandles + 1) * sizeof(PVOID));
    candidates = (EXWS_CANDIDATE *)HeapAlloc(heap, 0, (snapshot->NumberOfHandles + 1) * sizeof(EXWS_CANDIDATE));
    if (systemObjects == NULL || candidates == NULL) goto done;
    for (i = 0; i < snapshot->NumberOfHandles; i++) {
        const EXWS_HANDLE_ENTRY *entry = &snapshot->Handles[i];
        if (entry->ObjectTypeIndex == fileType && IsKernelHolder(entry->UniqueProcessId, map->systemProcessId))
            systemObjects[systemObjectCount++] = entry->Object;
    }
    qsort(systemObjects, systemObjectCount, sizeof(PVOID), ComparePointers);

    /* Their user-mode holders: afd's address handles (see the header). */
    for (i = 0; i < snapshot->NumberOfHandles; i++) {
        const EXWS_HANDLE_ENTRY *entry = &snapshot->Handles[i];
        EXWS_CANDIDATE *candidate;
        LONGLONG createTime;
        ULONG processId;
        if (entry->ObjectTypeIndex != fileType || IsKernelHolder(entry->UniqueProcessId, map->systemProcessId))
            continue;
        if (!ContainsObject(systemObjects, systemObjectCount, entry->Object)) continue;
        processId = ProcessOfShortId(&processes, entry->UniqueProcessId, &createTime);
        if (processId == EXWS_OWNER_UNKNOWN) continue;
        candidate = &candidates[candidateCount++];
        candidate->object = entry->Object;
        candidate->processId = processId;
        candidate->handleValue = entry->HandleValue;
        candidate->createTime = createTime;
    }
    qsort(candidates, candidateCount, sizeof(EXWS_CANDIDATE), CompareCandidates);

    map->owners = (EXWS_ENDPOINT_OWNER *)HeapAlloc(heap, 0, (candidateCount + 1) * sizeof(EXWS_ENDPOINT_OWNER));
    openedCapacity = processes.count + 1;
    opened = (EXWS_OPEN_PROCESS *)HeapAlloc(heap, 0, openedCapacity * sizeof(EXWS_OPEN_PROCESS));
    event = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (map->owners == NULL || opened == NULL || event == NULL) goto done;

    map->complete = TRUE;
    for (i = 0; i < candidateCount; ) {
        PVOID object = candidates[i].object;
        BOOL resolved = FALSE, blocked = FALSE;
        for (; i < candidateCount && candidates[i].object == object; i++) {
            HANDLE process;
            EXWS_ENDPOINT_OWNER owner;
            EXWS_EXAMINATION examination;
            if (resolved) continue;
            process = OpenedProcess(opened, &openedCount, openedCapacity, candidates[i].processId);
            if (process == NULL) { blocked = TRUE; continue; }
            examination = ExamineHandle(process, candidates[i].handleValue, event, &owner);
            if (examination == EXAMINED_FAILED) continue;      /* closed meanwhile: the next holder */
            resolved = TRUE;
            if (examination == EXAMINED_TRANSPORT) {
                owner.processId = candidates[i].processId;
                map->owners[map->ownerCount++] = owner;
            }
        }
        if (!resolved && blocked) map->complete = FALSE;
    }
    qsort(map->owners, map->ownerCount, sizeof(EXWS_ENDPOINT_OWNER), CompareOwners);

done:
    if (event != NULL) CloseHandle(event);
    if (opened != NULL) {
        for (i = 0; i < openedCount; i++)
            if (opened[i].handle != NULL && opened[i].processId != selfId) CloseHandle(opened[i].handle);
        HeapFree(heap, 0, opened);
    }
    if (candidates != NULL) HeapFree(heap, 0, candidates);
    if (systemObjects != NULL) HeapFree(heap, 0, systemObjects);
    if (snapshot != NULL) HeapFree(heap, 0, snapshot);
    if (processes.processes != NULL) HeapFree(heap, 0, processes.processes);
    LeaveDebugPrivilege(&privilege);
    if (!map->complete && map->owners == NULL) map->ownerCount = 0;
    return map->owners != NULL;
}

void ExWsockFreeOwnerMap(EXWS_OWNER_MAP *map)
{
    if (map->owners != NULL) HeapFree(GetProcessHeap(), 0, map->owners);
    map->owners = NULL;
    map->ownerCount = 0;
}

/* The process holding the address object of this endpoint: the one bound to
   exactly this address, else one bound to the wildcard address 0.0.0.0 on
   the port; EXWS_OWNER_UNKNOWN if no user-mode process holds one. */
ULONG ExWsockEndpointOwner(const EXWS_OWNER_MAP *map, ULONG protocol, ULONG address, ULONG port)
{
    ULONG low = 0, high = map->ownerCount, i, wildcard = EXWS_OWNER_UNKNOWN;
    port &= 0xFFFF;
    while (low < high) {
        ULONG middle = low + (high - low) / 2;
        const EXWS_ENDPOINT_OWNER *owner = &map->owners[middle];
        if (owner->protocol < protocol || (owner->protocol == protocol && owner->port < port)) low = middle + 1;
        else high = middle;
    }
    for (i = low; i < map->ownerCount && map->owners[i].protocol == protocol && map->owners[i].port == port; i++) {
        if (map->owners[i].address == address) return map->owners[i].processId;
        if (map->owners[i].address == 0 && wildcard == EXWS_OWNER_UNKNOWN) wildcard = map->owners[i].processId;
    }
    return wildcard;
}
