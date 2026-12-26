/*============================================================================
 * exntos_xpservices.c -- Windows XP's kernel exports of system services for
 *                        drivers built for Windows XP: job objects, file
 *                        attributes, threads and tokens (the Nt and Zw
 *                        names), SeFilterToken and
 *                        ObSetSecurityObjectByPointer.
 *
 * WHY
 * ---
 * Windows 2000's kernel has every one of these services -- its ntdll enters
 * them from user mode -- but exports few of them to drivers. Windows XP
 * exports Zw names for drivers to enter them as kernel-mode callers (the
 * previous mode KernelMode: no probing, kernel handles allowed) and, for a
 * few, the Nt routine itself (the caller's previous mode decides):
 *   ZwCreateJobObject, ZwOpenJobObject, ZwAssignProcessToJobObject,
 *   ZwQueryInformationJobObject, ZwSetInformationJobObject,
 *   ZwTerminateJobObject, ZwQueryFullAttributesFile,
 *   NtOpenThread, NtOpenThreadToken, NtQueryInformationThread,
 *   NtOpenProcessTokenEx / ZwOpenProcessTokenEx,
 *   NtOpenThreadTokenEx / ZwOpenThreadTokenEx
 * (the last two pairs are Windows XP's new services: Windows 2000's
 * NtOpenProcessToken / NtOpenThreadToken with handle attributes). Windows
 * XP does not export the Nt names of the job services and of
 * NtQueryFullAttributesFile; BlackWingCat's extended kernel does, and so does
 * this file -- the kernel's own routines, as Windows XP exports its other Nt
 * names.
 *
 * SeFilterToken is NtFilterToken for a token pointer (restricted tokens
 * made by a driver), ObSetSecurityObjectByPointer is NtSetSecurityObject for
 * an object pointer. Windows 2000's NtFilterToken probes its output handle
 * and its three blocks whatever the previous mode, so SeFilterToken hands it
 * copies in the System process's user space (see ExnSeFilterToken).
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 * Zw names     the system-service stub: the service number in EAX, EDX at
 *              the arguments, int 2Eh (or SYSENTER) -- the service runs with
 *              the previous mode KernelMode.
 * Nt names     the service routine itself.
 * NtOpenProcessTokenEx(Process, Access, HandleAttributes, &Token)
 *              HandleAttributes other than OBJ_KERNEL_HANDLE:
 *              STATUS_INVALID_PARAMETER; a user-mode caller has TokenHandle
 *              probed for writing and its HandleAttributes ignored;
 *              PsOpenTokenOfProcess (the process referenced for
 *              PROCESS_QUERY_INFORMATION with the previous mode, its primary
 *              token referenced), ObOpenObjectByPointer(Token,
 *              HandleAttributes, NULL, Access, SeTokenObjectType, previous
 *              mode), the token dereferenced, the handle stored.
 * NtOpenThreadTokenEx(Thread, Access, OpenAsSelf, HandleAttributes, &Token)
 *              the same checks, then Windows 2000's NtOpenThreadToken --
 *              the thread's impersonation token, opened as the process when
 *              OpenAsSelf, copied first when the token is to be copied on
 *              open -- with the handle made with HandleAttributes.
 * SeFilterToken(Token, Flags, SidsToDisable, PrivilegesToDelete,
 *               RestrictedSids, &NewToken)
 *              STATUS_INVALID_PARAMETER when a restricting SID has
 *              attributes; SepFilterToken with the previous mode KernelMode;
 *              the new token inserted without a handle and returned
 *              referenced.
 * ObSetSecurityObjectByPointer(Object, SecurityInformation, Descriptor)
 *              the object type's security procedure, SetSecurityDescriptor,
 *              with the object header's descriptor, the type's pool type and
 *              generic mapping (and Windows XP's ninth argument, the
 *              previous mode).
 *
 * ON WINDOWS 2000
 * ---------------
 * The services are Windows 2000's own, found by their numbers in the
 * machine's ntdll (exntos_services.c, read on first need, each checked
 * against the bytes of arguments the kernel's table gives it). A Zw name
 * enters its service as Windows 2000's own Zw stubs do (ExnInvokeSystemService);
 * an Nt name calls the table's entry.
 *
 * NtOpenProcessTokenEx is Windows XP's code over Windows 2000's exports.
 * NtOpenThreadTokenEx: a user-mode caller -- whose HandleAttributes Windows
 * XP ignores -- gets Windows 2000's NtOpenThreadToken itself; a kernel-mode
 * caller without OBJ_KERNEL_HANDLE gets ZwOpenThreadToken (Windows 2000's
 * export); for a kernel handle, Windows 2000's service makes the token
 * object (copying it if it must, as on Windows XP) in the System process --
 * the thread referenced first in the caller's process and handed to the
 * service by a handle made there -- and the token is then opened with
 * OBJ_KERNEL_HANDLE, so no handle to it ever lies in a user-mode process's
 * table.
 *
 * SeFilterToken: Windows 2000's NtFilterToken is SepFilterToken for a
 * handle; it is entered with the previous mode KernelMode (the caller's
 * kernel-mode lists are not probed) on handles of the System process --
 * the existing token opened there for TOKEN_DUPLICATE, as NtFilterToken
 * asks -- and the new token is taken by a reference and its handle closed:
 * the token inserted and referenced, as Windows XP returns it.
 *
 * ObSetSecurityObjectByPointer: Windows 2000's own routine of that name is
 * internal (NtSetSecurityObject calls it); its code is the one below -- the
 * security procedure of Windows 2000's object types takes eight arguments,
 * without Windows XP's previous mode.
 *============================================================================*/
#include "exntos.h"

#define STATUS_INVALID_SYSTEM_SERVICE_VALUE ((NTSTATUS)0xC000001CL)
#define PROCESS_QUERY_INFORMATION           0x0400UL
#define THREAD_QUERY_INFORMATION            0x0040UL
#define TOKEN_DUPLICATE_ACCESS              0x0002UL

/* OBJECT_HEADER (in front of the body) and OBJECT_TYPE: the security
   descriptor's place in the header, and the type initializer's fields the
   security procedure gets (Windows 2000's OBJECT_TYPE, x86). */
#define OBJECT_HEADER_SECURITY_DESCRIPTOR   0x14
#define OBJECT_TYPE_TYPE_INFORMATION        0x60
#define TYPE_INFORMATION_GENERIC_MAPPING    0x08
#define TYPE_INFORMATION_POOL_TYPE          0x20
#define TYPE_INFORMATION_SECURITY_PROCEDURE 0x40
#define SET_SECURITY_DESCRIPTOR_OPERATION   0       /* SECURITY_OPERATION_CODE */

/* TOKEN_GROUPS / SID_AND_ATTRIBUTES (the restricting SIDs' attributes). */
typedef struct _EXN_SID_AND_ATTRIBUTES {
    PVOID Sid;
    ULONG Attributes;
} EXN_SID_AND_ATTRIBUTES;
typedef struct _EXN_TOKEN_GROUPS {
    ULONG                  GroupCount;
    EXN_SID_AND_ATTRIBUTES Groups[1];
} EXN_TOKEN_GROUPS;

/* Windows 2000's security procedure (OB_SECURITY_METHOD, eight arguments). */
typedef NTSTATUS (__stdcall *EXN_OB_SECURITY_METHOD)(PVOID object, int operationCode, ULONG *securityInformation,
                                                     PVOID securityDescriptor, ULONG *capturedLength,
                                                     PVOID *objectsSecurityDescriptor, int poolType,
                                                     PVOID genericMapping);

/* Windows 2000's kernel exports this file uses beyond exntos.h's. */
__declspec(dllimport) NTSTATUS __stdcall ZwOpenThreadToken(HANDLE threadHandle, ULONG desiredAccess,
                                                           BOOLEAN openAsSelf, HANDLE *tokenHandle);
__declspec(dllimport) NTSTATUS __stdcall ZwAllocateVirtualMemory(HANDLE processHandle, PVOID *baseAddress,
                                                                 ULONG zeroBits, ULONG *regionSize,
                                                                 ULONG allocationType, ULONG protect);
__declspec(dllimport) NTSTATUS __stdcall ZwFreeVirtualMemory(HANDLE processHandle, PVOID *baseAddress,
                                                             ULONG *regionSize, ULONG freeType);
#define CURRENT_PROCESS_HANDLE          ((HANDLE)(ULONG_PTR)-1)          /* NtCurrentProcess() */
#define MEM_COMMIT_VALUE                0x1000UL
#define MEM_RELEASE_VALUE               0x8000UL
#define PAGE_READWRITE_PROTECTION       0x04UL

/* TOKEN_PRIVILEGES: a count, then LUID_AND_ATTRIBUTES (12 bytes each). */
#define TOKEN_PRIVILEGES_ENTRY_BYTES    12
#define TOKEN_GROUPS_ENTRY_BYTES        sizeof(EXN_SID_AND_ATTRIBUTES)
__declspec(dllimport) PVOID    __stdcall PsReferencePrimaryToken(PVOID process);

/*============================================================================
 * The Zw names: the service entered with the previous mode KernelMode.
 *==========================================================================*/
#define XP_SERVICE_NUMBER_OR_FAIL(service, number)                               \
    ULONG number = ExnXpServiceNumber(service);                                  \
    if (number == EXN_SERVICE_NUMBER_UNKNOWN) return STATUS_INVALID_SYSTEM_SERVICE_VALUE

NTSTATUS __stdcall ExnZwCreateJobObject(HANDLE *jobHandle, ULONG desiredAccess, OBJECT_ATTRIBUTES *objectAttributes)
{
    XP_SERVICE_NUMBER_OR_FAIL(EXN_XP_SERVICE_CREATE_JOB_OBJECT, number);
    return ExnInvokeSystemService(number, jobHandle, desiredAccess, objectAttributes);
}

NTSTATUS __stdcall ExnZwOpenJobObject(HANDLE *jobHandle, ULONG desiredAccess, OBJECT_ATTRIBUTES *objectAttributes)
{
    XP_SERVICE_NUMBER_OR_FAIL(EXN_XP_SERVICE_OPEN_JOB_OBJECT, number);
    return ExnInvokeSystemService(number, jobHandle, desiredAccess, objectAttributes);
}

NTSTATUS __stdcall ExnZwAssignProcessToJobObject(HANDLE jobHandle, HANDLE processHandle)
{
    XP_SERVICE_NUMBER_OR_FAIL(EXN_XP_SERVICE_ASSIGN_PROCESS_TO_JOB, number);
    return ExnInvokeSystemService(number, jobHandle, processHandle);
}

NTSTATUS __stdcall ExnZwQueryInformationJobObject(HANDLE jobHandle, ULONG informationClass, PVOID information,
                                                  ULONG informationLength, ULONG *returnLength)
{
    XP_SERVICE_NUMBER_OR_FAIL(EXN_XP_SERVICE_QUERY_INFORMATION_JOB, number);
    return ExnInvokeSystemService(number, jobHandle, informationClass, information, informationLength, returnLength);
}

NTSTATUS __stdcall ExnZwSetInformationJobObject(HANDLE jobHandle, ULONG informationClass, PVOID information,
                                                ULONG informationLength)
{
    XP_SERVICE_NUMBER_OR_FAIL(EXN_XP_SERVICE_SET_INFORMATION_JOB, number);
    return ExnInvokeSystemService(number, jobHandle, informationClass, information, informationLength);
}

NTSTATUS __stdcall ExnZwTerminateJobObject(HANDLE jobHandle, NTSTATUS exitStatus)
{
    XP_SERVICE_NUMBER_OR_FAIL(EXN_XP_SERVICE_TERMINATE_JOB_OBJECT, number);
    return ExnInvokeSystemService(number, jobHandle, exitStatus);
}

NTSTATUS __stdcall ExnZwQueryFullAttributesFile(OBJECT_ATTRIBUTES *objectAttributes, PVOID fileInformation)
{
    XP_SERVICE_NUMBER_OR_FAIL(EXN_XP_SERVICE_QUERY_FULL_ATTRIBUTES_FILE, number);
    return ExnInvokeSystemService(number, objectAttributes, fileInformation);
}

/*============================================================================
 * The Nt names: the kernel's own routine, with the caller's previous mode.
 *==========================================================================*/
#define XP_SERVICE_ROUTINE_OR_FAIL(service, routineType, routine)                \
    routineType routine = (routineType)ExnXpServiceRoutine(service);             \
    if (routine == NULL) return STATUS_INVALID_SYSTEM_SERVICE_VALUE

typedef NTSTATUS (__stdcall *NT_HANDLE_ACCESS_ATTRIBUTES)(HANDLE *, ULONG, OBJECT_ATTRIBUTES *);
typedef NTSTATUS (__stdcall *NT_TWO_HANDLES)(HANDLE, HANDLE);
typedef NTSTATUS (__stdcall *NT_QUERY_INFORMATION)(HANDLE, ULONG, PVOID, ULONG, ULONG *);
typedef NTSTATUS (__stdcall *NT_SET_INFORMATION)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS (__stdcall *NT_HANDLE_STATUS)(HANDLE, NTSTATUS);
typedef NTSTATUS (__stdcall *NT_ATTRIBUTES_INFORMATION)(OBJECT_ATTRIBUTES *, PVOID);
typedef NTSTATUS (__stdcall *NT_OPEN_THREAD)(HANDLE *, ULONG, OBJECT_ATTRIBUTES *, PVOID);
typedef NTSTATUS (__stdcall *NT_OPEN_THREAD_TOKEN)(HANDLE, ULONG, BOOLEAN, HANDLE *);

NTSTATUS __stdcall ExnNtCreateJobObject(HANDLE *jobHandle, ULONG desiredAccess, OBJECT_ATTRIBUTES *objectAttributes)
{
    XP_SERVICE_ROUTINE_OR_FAIL(EXN_XP_SERVICE_CREATE_JOB_OBJECT, NT_HANDLE_ACCESS_ATTRIBUTES, routine);
    return routine(jobHandle, desiredAccess, objectAttributes);
}

NTSTATUS __stdcall ExnNtOpenJobObject(HANDLE *jobHandle, ULONG desiredAccess, OBJECT_ATTRIBUTES *objectAttributes)
{
    XP_SERVICE_ROUTINE_OR_FAIL(EXN_XP_SERVICE_OPEN_JOB_OBJECT, NT_HANDLE_ACCESS_ATTRIBUTES, routine);
    return routine(jobHandle, desiredAccess, objectAttributes);
}

NTSTATUS __stdcall ExnNtAssignProcessToJobObject(HANDLE jobHandle, HANDLE processHandle)
{
    XP_SERVICE_ROUTINE_OR_FAIL(EXN_XP_SERVICE_ASSIGN_PROCESS_TO_JOB, NT_TWO_HANDLES, routine);
    return routine(jobHandle, processHandle);
}

NTSTATUS __stdcall ExnNtQueryInformationJobObject(HANDLE jobHandle, ULONG informationClass, PVOID information,
                                                  ULONG informationLength, ULONG *returnLength)
{
    XP_SERVICE_ROUTINE_OR_FAIL(EXN_XP_SERVICE_QUERY_INFORMATION_JOB, NT_QUERY_INFORMATION, routine);
    return routine(jobHandle, informationClass, information, informationLength, returnLength);
}

NTSTATUS __stdcall ExnNtSetInformationJobObject(HANDLE jobHandle, ULONG informationClass, PVOID information,
                                                ULONG informationLength)
{
    XP_SERVICE_ROUTINE_OR_FAIL(EXN_XP_SERVICE_SET_INFORMATION_JOB, NT_SET_INFORMATION, routine);
    return routine(jobHandle, informationClass, information, informationLength);
}

NTSTATUS __stdcall ExnNtTerminateJobObject(HANDLE jobHandle, NTSTATUS exitStatus)
{
    XP_SERVICE_ROUTINE_OR_FAIL(EXN_XP_SERVICE_TERMINATE_JOB_OBJECT, NT_HANDLE_STATUS, routine);
    return routine(jobHandle, exitStatus);
}

NTSTATUS __stdcall ExnNtQueryFullAttributesFile(OBJECT_ATTRIBUTES *objectAttributes, PVOID fileInformation)
{
    XP_SERVICE_ROUTINE_OR_FAIL(EXN_XP_SERVICE_QUERY_FULL_ATTRIBUTES_FILE, NT_ATTRIBUTES_INFORMATION, routine);
    return routine(objectAttributes, fileInformation);
}

NTSTATUS __stdcall ExnNtOpenThread(HANDLE *threadHandle, ULONG desiredAccess, OBJECT_ATTRIBUTES *objectAttributes,
                                   PVOID clientId)
{
    XP_SERVICE_ROUTINE_OR_FAIL(EXN_XP_SERVICE_OPEN_THREAD, NT_OPEN_THREAD, routine);
    return routine(threadHandle, desiredAccess, objectAttributes, clientId);
}

NTSTATUS __stdcall ExnNtOpenThreadToken(HANDLE threadHandle, ULONG desiredAccess, BOOLEAN openAsSelf,
                                        HANDLE *tokenHandle)
{
    XP_SERVICE_ROUTINE_OR_FAIL(EXN_XP_SERVICE_OPEN_THREAD_TOKEN, NT_OPEN_THREAD_TOKEN, routine);
    return routine(threadHandle, desiredAccess, openAsSelf, tokenHandle);
}

/*============================================================================
 * NtOpenProcessTokenEx / ZwOpenProcessTokenEx.
 *==========================================================================*/

/* Windows XP's ProbeForWriteHandle under the caller's exception handler:
   FALSE (and *status) when the user-mode pointer cannot be written.

   The handler only records the exception's code in a volatile local, and
   *status is written after it: the handler runs with the function's frame
   restored but not its registers, so a pointer the compiler kept in a
   register before the exception (status was in ECX) is garbage there -- a
   store through it stopped Windows 2000 with KMODE_EXCEPTION_NOT_HANDLED. */
static BOOLEAN ProbeUserHandle(HANDLE *tokenHandle, NTSTATUS *status)
{
    volatile NTSTATUS probeStatus = STATUS_SUCCESS;
    __try {
        if ((ULONG_PTR)tokenHandle >= (ULONG_PTR)MmUserProbeAddress)
            *(volatile ULONG *)MmUserProbeAddress = 0;           /* raises STATUS_ACCESS_VIOLATION */
        *(volatile HANDLE *)tokenHandle = *(volatile HANDLE *)tokenHandle;
    } __except (1) {
        probeStatus = (NTSTATUS)__exception_code();
    }
    if (probeStatus != STATUS_SUCCESS) {
        *status = probeStatus;
        return FALSE;
    }
    return TRUE;
}

static NTSTATUS StoreHandle(HANDLE *destination, HANDLE value, CHAR previousMode)
{
    if (previousMode == KERNEL_MODE) {
        *destination = value;
        return STATUS_SUCCESS;
    }
    __try {
        *destination = value;
    } __except (1) {
        /* As on Windows XP: the handle stays open, the caller learns nothing. */
    }
    return STATUS_SUCCESS;
}

static NTSTATUS OpenProcessTokenEx(HANDLE processHandle, ULONG desiredAccess, ULONG handleAttributes,
                                   HANDLE *tokenHandle, CHAR previousMode)
{
    PVOID process, token;
    HANDLE handle;
    NTSTATUS status;

    if ((handleAttributes & ~OBJ_KERNEL_HANDLE) != 0) return STATUS_INVALID_PARAMETER;
    if (previousMode != KERNEL_MODE) {
        if (!ProbeUserHandle(tokenHandle, &status)) return status;
        handleAttributes = 0;
    }
    /* PsOpenTokenOfProcess */
    status = ObReferenceObjectByHandle(processHandle, PROCESS_QUERY_INFORMATION, PsProcessType, previousMode,
                                       &process, NULL);
    if (!NT_SUCCESS(status)) return status;
    token = PsReferencePrimaryToken(process);
    ObfDereferenceObject(process);

    status = ObOpenObjectByPointer(token, handleAttributes, NULL, desiredAccess, ExnSeTokenObjectType, previousMode,
                                   &handle);
    ObfDereferenceObject(token);
    if (!NT_SUCCESS(status)) return status;
    return StoreHandle(tokenHandle, handle, previousMode);
}

NTSTATUS __stdcall ExnNtOpenProcessTokenEx(HANDLE processHandle, ULONG desiredAccess, ULONG handleAttributes,
                                           HANDLE *tokenHandle)
{
    return OpenProcessTokenEx(processHandle, desiredAccess, handleAttributes, tokenHandle, ExGetPreviousMode());
}

NTSTATUS __stdcall ExnZwOpenProcessTokenEx(HANDLE processHandle, ULONG desiredAccess, ULONG handleAttributes,
                                           HANDLE *tokenHandle)
{
    return OpenProcessTokenEx(processHandle, desiredAccess, handleAttributes, tokenHandle, KERNEL_MODE);
}

/*============================================================================
 * NtOpenThreadTokenEx / ZwOpenThreadTokenEx.
 *==========================================================================*/

/* A kernel-mode caller's OBJ_KERNEL_HANDLE (see ON WINDOWS 2000). */
static NTSTATUS OpenThreadTokenAsKernelHandle(HANDLE threadHandle, ULONG desiredAccess, BOOLEAN openAsSelf,
                                              HANDLE *tokenHandle)
{
    PVOID thread, token = NULL;
    HANDLE systemThreadHandle, systemTokenHandle, kernelHandle;
    KAPC_STATE apcState;
    NTSTATUS status;

    status = ObReferenceObjectByHandle(threadHandle, THREAD_QUERY_INFORMATION, PsThreadType, KERNEL_MODE, &thread,
                                       NULL);
    if (!NT_SUCCESS(status)) return status;

    KeStackAttachProcess(PsInitialSystemProcess, &apcState);
    status = ObOpenObjectByPointer(thread, 0, NULL, THREAD_QUERY_INFORMATION, PsThreadType, KERNEL_MODE,
                                   &systemThreadHandle);
    if (NT_SUCCESS(status)) {
        status = ZwOpenThreadToken(systemThreadHandle, desiredAccess, openAsSelf, &systemTokenHandle);
        ZwClose(systemThreadHandle);
        if (NT_SUCCESS(status)) {
            status = ObReferenceObjectByHandle(systemTokenHandle, 0, ExnSeTokenObjectType, KERNEL_MODE, &token,
                                               NULL);
            ZwClose(systemTokenHandle);
        }
    }
    KeUnstackDetachProcess(&apcState);
    ObfDereferenceObject(thread);
    if (!NT_SUCCESS(status)) return status;

    status = ObOpenObjectByPointer(token, OBJ_KERNEL_HANDLE, NULL, desiredAccess, ExnSeTokenObjectType, KERNEL_MODE,
                                   &kernelHandle);
    ObfDereferenceObject(token);
    if (NT_SUCCESS(status)) *tokenHandle = kernelHandle;
    return status;
}

static NTSTATUS OpenThreadTokenEx(HANDLE threadHandle, ULONG desiredAccess, BOOLEAN openAsSelf,
                                  ULONG handleAttributes, HANDLE *tokenHandle, CHAR previousMode)
{
    if ((handleAttributes & ~OBJ_KERNEL_HANDLE) != 0) return STATUS_INVALID_PARAMETER;
    if (previousMode != KERNEL_MODE) {
        /* Windows XP ignores a user-mode caller's handle attributes: the
           rest is Windows 2000's NtOpenThreadToken, probing included. */
        XP_SERVICE_ROUTINE_OR_FAIL(EXN_XP_SERVICE_OPEN_THREAD_TOKEN, NT_OPEN_THREAD_TOKEN, routine);
        return routine(threadHandle, desiredAccess, openAsSelf, tokenHandle);
    }
    if ((handleAttributes & OBJ_KERNEL_HANDLE) == 0)
        return ZwOpenThreadToken(threadHandle, desiredAccess, openAsSelf, tokenHandle);
    return OpenThreadTokenAsKernelHandle(threadHandle, desiredAccess, openAsSelf, tokenHandle);
}

NTSTATUS __stdcall ExnNtOpenThreadTokenEx(HANDLE threadHandle, ULONG desiredAccess, BOOLEAN openAsSelf,
                                          ULONG handleAttributes, HANDLE *tokenHandle)
{
    return OpenThreadTokenEx(threadHandle, desiredAccess, openAsSelf, handleAttributes, tokenHandle,
                             ExGetPreviousMode());
}

NTSTATUS __stdcall ExnZwOpenThreadTokenEx(HANDLE threadHandle, ULONG desiredAccess, BOOLEAN openAsSelf,
                                          ULONG handleAttributes, HANDLE *tokenHandle)
{
    return OpenThreadTokenEx(threadHandle, desiredAccess, openAsSelf, handleAttributes, tokenHandle, KERNEL_MODE);
}

/*============================================================================
 * SeFilterToken.
 *==========================================================================*/
/* The bytes of a TOKEN_GROUPS / TOKEN_PRIVILEGES block (0 for none). */
static ULONG GroupsBytes(const EXN_TOKEN_GROUPS *groups)
{
    return groups != NULL ? sizeof(ULONG) + groups->GroupCount * TOKEN_GROUPS_ENTRY_BYTES : 0;
}

static ULONG PrivilegesBytes(const ULONG *privileges)
{
    return privileges != NULL ? sizeof(ULONG) + privileges[0] * TOKEN_PRIVILEGES_ENTRY_BYTES : 0;
}

/* Windows 2000's NtFilterToken probes NewTokenHandle and the three blocks'
   headers whatever the previous mode (it reads the previous mode only for
   the capture after the probes), so from kernel mode they must lie in user
   space: they are copied into a page of the System process's own -- empty --
   user address space, which this code is attached to, and the SIDs the
   group blocks point at are captured from where they are (the capture runs
   with the previous mode KernelMode). */
NTSTATUS __stdcall ExnSeFilterToken(PVOID existingToken, ULONG flags, PVOID sidsToDisable, PVOID privilegesToDelete,
                                    EXN_TOKEN_GROUPS *restrictedSids, PVOID *filteredToken)
{
    HANDLE existingHandle, newHandle = NULL;
    PVOID newToken = NULL, userPage = NULL;
    ULONG sidsBytes = GroupsBytes((const EXN_TOKEN_GROUPS *)sidsToDisable);
    ULONG privilegeBytes = PrivilegesBytes((const ULONG *)privilegesToDelete);
    ULONG restrictedBytes = GroupsBytes(restrictedSids);
    ULONG pageBytes, index, number;
    UCHAR *cursor;
    HANDLE *userHandle;
    PVOID userSids = NULL, userPrivileges = NULL, userRestricted = NULL;
    KAPC_STATE apcState;
    NTSTATUS status;

    *filteredToken = NULL;
    if (restrictedSids != NULL) {
        for (index = 0; index < restrictedSids->GroupCount; index++)
            if (restrictedSids->Groups[index].Attributes != 0) return STATUS_INVALID_PARAMETER;
    }
    number = ExnXpServiceNumber(EXN_XP_SERVICE_FILTER_TOKEN);
    if (number == EXN_SERVICE_NUMBER_UNKNOWN) return STATUS_INVALID_SYSTEM_SERVICE_VALUE;
    pageBytes = sizeof(HANDLE) + sidsBytes + privilegeBytes + restrictedBytes;

    KeStackAttachProcess(PsInitialSystemProcess, &apcState);
    status = ZwAllocateVirtualMemory(CURRENT_PROCESS_HANDLE, &userPage, 0, &pageBytes, MEM_COMMIT_VALUE,
                                     PAGE_READWRITE_PROTECTION);
    if (NT_SUCCESS(status)) {
        cursor = (UCHAR *)userPage;
        userHandle = (HANDLE *)cursor;                       cursor += sizeof(HANDLE);
        if (sidsBytes != 0) {
            userSids = cursor;            memcpy(cursor, sidsToDisable, sidsBytes);        cursor += sidsBytes;
        }
        if (privilegeBytes != 0) {
            userPrivileges = cursor;      memcpy(cursor, privilegesToDelete, privilegeBytes); cursor += privilegeBytes;
        }
        if (restrictedBytes != 0) {
            userRestricted = cursor;      memcpy(cursor, restrictedSids, restrictedBytes);  cursor += restrictedBytes;
        }
        status = ObOpenObjectByPointer(existingToken, 0, NULL, TOKEN_DUPLICATE_ACCESS, ExnSeTokenObjectType,
                                       KERNEL_MODE, &existingHandle);
        if (NT_SUCCESS(status)) {
            status = ExnInvokeSystemService(number, existingHandle, flags, userSids, userPrivileges, userRestricted,
                                            userHandle);
            ZwClose(existingHandle);
            if (NT_SUCCESS(status)) {
                newHandle = *userHandle;
                status = ObReferenceObjectByHandle(newHandle, 0, ExnSeTokenObjectType, KERNEL_MODE, &newToken, NULL);
                ZwClose(newHandle);
            }
        }
        pageBytes = 0;
        ZwFreeVirtualMemory(CURRENT_PROCESS_HANDLE, &userPage, &pageBytes, MEM_RELEASE_VALUE);
    }
    KeUnstackDetachProcess(&apcState);
    if (NT_SUCCESS(status)) *filteredToken = newToken;
    return status;
}

/*============================================================================
 * ObSetSecurityObjectByPointer.
 *==========================================================================*/
NTSTATUS __stdcall ExnObSetSecurityObjectByPointer(PVOID object, ULONG securityInformation, PVOID securityDescriptor)
{
    UCHAR *header = (UCHAR *)object - OBJECT_HEADER_BODY;
    UCHAR *typeInformation = *(UCHAR **)(header + OBJECT_HEADER_TYPE) + OBJECT_TYPE_TYPE_INFORMATION;
    EXN_OB_SECURITY_METHOD method = *(EXN_OB_SECURITY_METHOD *)(typeInformation + TYPE_INFORMATION_SECURITY_PROCEDURE);
    return method(object, SET_SECURITY_DESCRIPTOR_OPERATION, &securityInformation, securityDescriptor, NULL,
                  (PVOID *)(header + OBJECT_HEADER_SECURITY_DESCRIPTOR),
                  *(int *)(typeInformation + TYPE_INFORMATION_POOL_TYPE),
                  typeInformation + TYPE_INFORMATION_GENERIC_MAPPING);
}
