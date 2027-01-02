/*============================================================================
 * exntos_regcallback.c -- Windows XP's registry callbacks (CmRegisterCallback,
 *                         CmUnRegisterCallback) for drivers built for
 *                         Windows XP, called where Windows XP's kernel calls
 *                         them and with what it passes.
 *
 * WHY
 * ---
 * Windows XP lets a driver watch -- and refuse -- registry operations: a
 * routine registered with CmRegisterCallback is called before each operation
 * on a key, before and after a key is created or opened, and when a key
 * object goes away, with the key object and the operation's arguments; a
 * failure status from it fails the operation. Security software protects its
 * own keys this way. Windows 2000 has nothing of it. Kaspersky Anti-Virus's
 * file system filter (klif) imports CmUnRegisterCallback and finds
 * CmRegisterCallback at run time; without the first it does not load at all,
 * without the second its registry self-protection does nothing.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 * CmRegisterCallback(Function, Context, &Cookie)
 *     a context block -- the cookie (the system time at registration), the
 *     list of the threads inside the routine and its lock, the caller's
 *     context -- and a callback block with run-down protection
 *     (ExAllocateCallBack); the cookie is handed back; the block goes into
 *     the first free slot of CmpCallBackVector (100 slots) and
 *     CmpCallBackCount + 1; STATUS_INSUFFICIENT_RESOURCES when all are taken.
 * CmUnRegisterCallback(Cookie)
 *     the slot whose block has that cookie is emptied, CmpCallBackCount - 1,
 *     and before the blocks are freed it waits until no processor is inside
 *     the routine any more (ExWaitForCallBacks); STATUS_INVALID_PARAMETER for
 *     a cookie nobody registered.
 * CmpCallCallBacks(NotifyClass, Argument)
 *     every routine in slot order, each under a run-down reference; a thread
 *     already inside a routine is not sent into it again (the routine's own
 *     registry operations do not reach it:
 *     CmpCheckRecursionAndRecordThreadInfo); the first failure status ends
 *     the walk and is the operation's status.
 * Who calls it (each only while CmpCallBackCount is not zero), and with what:
 *     NtDeleteKey               RegNtPreDeleteKey (0)
 *     NtSetValueKey             RegNtPreSetValueKey (1)
 *     NtDeleteValueKey          RegNtPreDeleteValueKey (2)
 *     NtSetInformationKey       RegNtPreSetInformationKey (3)
 *     NtRenameKey               RegNtPreRenameKey (4) -- Windows 2000 has no
 *                               NtRenameKey, so there is nothing to notify
 *     NtEnumerateKey            RegNtPreEnumerateKey (5)
 *     NtEnumerateValueKey       RegNtPreEnumerateValueKey (6)
 *     NtQueryKey                RegNtPreQueryKey (7)
 *     NtQueryValueKey           RegNtPreQueryValueKey (8)
 *     NtQueryMultipleValueKey   RegNtPreQueryMultipleValueKey (9)
 *     CmpParseKey, the key object type's parse routine, for every name the
 *     object manager resolves through a key: RegNtPreCreateKey (10) /
 *     RegNtPreOpenKey (12) with the complete name being parsed, before
 *     anything else is done (a failure is the parse's status), and
 *     RegNtPostCreateKey (11) / RegNtPostOpenKey (13) after it, with the
 *     complete name, the address of the caller's object variable (that is
 *     what Windows XP passes as "Object") and the parse's status
 *     (STATUS_REPARSE for a symbolic link, whose target is parsed again with
 *     its own notifications); the post-notifications' answer is not used.
 *     CmpDeleteKeyObject, the key object type's delete routine, when a key
 *     object's last reference goes: RegNtKeyHandleClose (14).
 *   Each service checks its information class, references the key by handle
 *   with the access the operation needs in the caller's mode, checks a
 *   user-mode caller's buffers (ProbeForWrite, or range checks), captures
 *   the counted string of a value name (NtSetValueKey copies its characters
 *   into paged pool; the other services leave them where the caller has
 *   them), rejects an odd-length name, drops trailing NUL characters where it
 *   would, calls the routines, and only then does the operation. The
 *   service's own arguments -- buffers, lengths, result pointers -- are passed
 *   as the caller gave them.
 *
 * ON WINDOWS 2000
 * ---------------
 * The registration, the slots, the run-down references and the recursion
 * check are Windows XP's, here (the slot vector is guarded by a push lock and
 * each block's run-down protection, the thread list by a spin lock).
 *
 * Windows 2000's registry services are reached only through the kernel's own
 * service table (KeServiceDescriptorTable; its GUI threads use the same
 * entries). When the first routine is registered, the table's entries of the
 * nine services above are pointed at this file's entries -- in memory only,
 * each a single aligned 32-bit store with the processor's write protection
 * lifted for it -- and each entry does Windows XP's part in Windows XP's
 * order (the class check, the reference, the probes, the capture, the
 * routines) and then runs Windows 2000's own service with the caller's
 * arguments and previous mode unchanged. A class Windows XP does not notify
 * goes straight to Windows 2000's service, as does everything while no
 * routine is registered. The services' numbers are the running kernel's
 * (exntos_services.c, from ntdll's stubs, read at the first registration --
 * the driver starts before the boot volume can be read), each checked
 * against the table's argument bytes for that service; a registration fails
 * (STATUS_INSUFFICIENT_RESOURCES, Windows XP's answer when it cannot
 * register) when any of them is not certain, or before the numbers can be
 * read. What can be checked without them -- the key type, the service table
 * -- is checked when the driver starts; the routines are not offered
 * (CmRegisterCallback is withheld) when it does not hold.
 *
 * The parse and delete notifications come from the key object type itself:
 * its parse routine and its delete routine are pointed at this file's,
 * which notify exactly where Windows XP's CmpParseKey and CmpDeleteKeyObject
 * do and run Windows 2000's own routines for the work. Windows 2000's
 * CmpParseKey takes Windows XP's ten arguments (ret 28h) and its key type's
 * initializer is Windows XP's (0x4C bytes, the delete routine at +38h, the
 * parse routine at +3Ch); the type is found from a key Windows 2000 opens
 * itself and checked by its name, "Key", before anything is changed.
 *
 * Once installed the entries stay until the restart, and the driver with
 * them (exntos.c, ExnKeepLoadedUntilRestart).
 *
 * One difference remains: Windows 2000's service references the key by the
 * caller's handle once more after the routines ran (Windows XP's references
 * it once). An operation whose handle another thread closes and reuses for
 * another key in between is notified for the first key and done on the
 * second -- a race of the caller's own making, without effect on the
 * kernel's state.
 *============================================================================*/
#include "exntos.h"

/*----------------------------------------------------------------------------
 * Windows XP's definitions (ntddk.h, ntifs.h of the XP DDK).
 *--------------------------------------------------------------------------*/
typedef enum _REG_NOTIFY_CLASS {
    RegNtPreDeleteKey               = 0,
    RegNtPreSetValueKey             = 1,
    RegNtPreDeleteValueKey          = 2,
    RegNtPreSetInformationKey       = 3,
    RegNtPreRenameKey               = 4,
    RegNtPreEnumerateKey            = 5,
    RegNtPreEnumerateValueKey       = 6,
    RegNtPreQueryKey                = 7,
    RegNtPreQueryValueKey           = 8,
    RegNtPreQueryMultipleValueKey   = 9,
    RegNtPreCreateKey               = 10,
    RegNtPostCreateKey              = 11,
    RegNtPreOpenKey                 = 12,
    RegNtPostOpenKey                = 13,
    RegNtKeyHandleClose             = 14
} REG_NOTIFY_CLASS;

/* What each notification's Argument2 points at. */
typedef struct _REG_KEY_OBJECT_INFORMATION {           /* RegNtPreDeleteKey, RegNtKeyHandleClose */
    PVOID           Object;
} REG_KEY_OBJECT_INFORMATION;

typedef struct _REG_SET_VALUE_KEY_INFORMATION {
    PVOID           Object;
    UNICODE_STRING *ValueName;
    ULONG           TitleIndex;
    ULONG           Type;
    PVOID           Data;
    ULONG           DataSize;
} REG_SET_VALUE_KEY_INFORMATION;

typedef struct _REG_DELETE_VALUE_KEY_INFORMATION {
    PVOID           Object;
    UNICODE_STRING *ValueName;
} REG_DELETE_VALUE_KEY_INFORMATION;

typedef struct _REG_SET_INFORMATION_KEY_INFORMATION {
    PVOID           Object;
    ULONG           KeySetInformationClass;
    PVOID           KeySetInformation;
    ULONG           KeySetInformationLength;
} REG_SET_INFORMATION_KEY_INFORMATION;

typedef struct _REG_ENUMERATE_KEY_INFORMATION {        /* also RegNtPreEnumerateValueKey */
    PVOID           Object;
    ULONG           Index;
    ULONG           InformationClass;
    PVOID           Information;
    ULONG           Length;
    ULONG          *ResultLength;
} REG_ENUMERATE_KEY_INFORMATION;

typedef struct _REG_QUERY_KEY_INFORMATION {
    PVOID           Object;
    ULONG           KeyInformationClass;
    PVOID           KeyInformation;
    ULONG           Length;
    ULONG          *ResultLength;
} REG_QUERY_KEY_INFORMATION;

typedef struct _REG_QUERY_VALUE_KEY_INFORMATION {
    PVOID           Object;
    UNICODE_STRING *ValueName;
    ULONG           KeyValueInformationClass;
    PVOID           KeyValueInformation;
    ULONG           Length;
    ULONG          *ResultLength;
} REG_QUERY_VALUE_KEY_INFORMATION;

typedef struct _REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION {
    PVOID           Object;
    PVOID           ValueEntries;
    ULONG           EntryCount;
    PVOID           ValueBuffer;
    ULONG          *BufferLength;
    ULONG          *RequiredBufferLength;
} REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION;

typedef struct _REG_PRE_CREATE_KEY_INFORMATION {       /* also RegNtPreOpenKey */
    UNICODE_STRING *CompleteName;
} REG_PRE_CREATE_KEY_INFORMATION;

typedef struct _REG_POST_CREATE_KEY_INFORMATION {      /* also RegNtPostOpenKey */
    UNICODE_STRING *CompleteName;
    PVOID           Object;
    NTSTATUS        Status;
} REG_POST_CREATE_KEY_INFORMATION;

/* The information classes Windows XP's services notify for (others are
   refused before any notification). */
#define KEY_INFORMATION_CLASSES_QUERIED         5       /* NtQueryKey: Basic .. Cached           */
#define KEY_INFORMATION_CLASSES_ENUMERATED      3       /* NtEnumerateKey: Basic, Node, Full     */
#define KEY_VALUE_INFORMATION_CLASSES_QUERIED   5       /* NtQueryValueKey: Basic .. PartialAlign64 */
#define KEY_VALUE_INFORMATION_CLASSES_ENUMERATED 3      /* NtEnumerateValueKey: Basic, Full, Partial */
#define KEY_NAME_INFORMATION_CLASS              3       /* NtQueryKey's class without an access right */
#define KEY_WRITE_TIME_INFORMATION_CLASS        0       /* NtSetInformationKey: LARGE_INTEGER    */
#define KEY_USER_FLAGS_INFORMATION_CLASS        1       /* NtSetInformationKey: ULONG            */

/* Limits Windows XP's services check before notifying. */
#define VALUE_NAME_LENGTH_LIMIT                 0x8000      /* bytes; longer names are refused       */
#define VALUE_DATA_SIZE_LIMIT                   0x80000000UL
#define QUERY_MULTIPLE_ENTRY_LIMIT              0x10000
#define KEY_VALUE_ENTRY_BYTES                   16          /* KEY_VALUE_ENTRY                       */

/* The access each operation references its key with (winnt.h). */
#define KEY_QUERY_VALUE_RIGHT                   0x0001UL
#define KEY_SET_VALUE_RIGHT                     0x0002UL
#define KEY_ENUMERATE_SUB_KEYS_RIGHT            0x0008UL
#define DELETE_RIGHT                            0x00010000UL

/* Pool tags, as Windows XP's. */
#define REGISTRY_CALLBACK_TAG                   0x62634D43UL    /* "CMcb" */
#define VALUE_NAME_COPY_TAG                     0x6E566D43UL    /* "CmVn" */

#define REGISTRY_CALLBACK_SLOTS                 100

/* ObReferenceObjectByHandle's report of the handle (OBJECT_HANDLE_INFORMATION). */
typedef struct _EXN_HANDLE_INFORMATION {
    ULONG HandleAttributes;
    ULONG GrantedAccess;
} EXN_HANDLE_INFORMATION;

/*----------------------------------------------------------------------------
 * The registered routines.
 *--------------------------------------------------------------------------*/
typedef NTSTATUS (__stdcall *EX_CALLBACK_FUNCTION)(PVOID callbackContext, PVOID argument1, PVOID argument2);

/* One registered routine: Windows XP's context block and callback block in
   one allocation (nonpaged: its spin lock is taken in the callback path). */
typedef struct _EXN_REGISTRY_CALLBACK {
    EX_RUNDOWN_REF       Rundown;           /* exntos_rundown.c                   */
    EX_CALLBACK_FUNCTION Function;
    PVOID                CallerContext;
    LONGLONG             Cookie;
    LIST_ENTRY           ThreadList;        /* EXN_CALLBACK_THREAD, inside Function */
    KSPIN_LOCK           ThreadListLock;
} EXN_REGISTRY_CALLBACK;

/* A thread inside a routine (kept on that thread's stack meanwhile). */
typedef struct _EXN_CALLBACK_THREAD {
    LIST_ENTRY Links;
    PVOID      Thread;
} EXN_CALLBACK_THREAD;

static EXN_REGISTRY_CALLBACK *volatile g_callbackSlots[REGISTRY_CALLBACK_SLOTS];
static EX_PUSH_LOCK  g_callbackSlotsLock;   /* shared: a slot read and referenced; exclusive: a slot emptied */
static volatile LONG g_callbackCount;       /* Windows XP's CmpCallBackCount */

/* TRUE, with the thread recorded, unless this thread is inside the routine
   already (Windows XP's CmpCheckRecursionAndRecordThreadInfo). */
static BOOLEAN EnterRoutine(EXN_REGISTRY_CALLBACK *callback, EXN_CALLBACK_THREAD *self)
{
    LIST_ENTRY *entry;
    KIRQL previousIrql = KfAcquireSpinLock(&callback->ThreadListLock);
    for (entry = callback->ThreadList.Flink; entry != &callback->ThreadList; entry = entry->Flink) {
        if (((EXN_CALLBACK_THREAD *)entry)->Thread == self->Thread) {
            KfReleaseSpinLock(&callback->ThreadListLock, previousIrql);
            return FALSE;
        }
    }
    self->Links.Flink = &callback->ThreadList;
    self->Links.Blink = callback->ThreadList.Blink;
    callback->ThreadList.Blink->Flink = &self->Links;
    callback->ThreadList.Blink = &self->Links;
    KfReleaseSpinLock(&callback->ThreadListLock, previousIrql);
    return TRUE;
}

static void LeaveRoutine(EXN_REGISTRY_CALLBACK *callback, EXN_CALLBACK_THREAD *self)
{
    KIRQL previousIrql = KfAcquireSpinLock(&callback->ThreadListLock);
    self->Links.Blink->Flink = self->Links.Flink;
    self->Links.Flink->Blink = self->Links.Blink;
    KfReleaseSpinLock(&callback->ThreadListLock, previousIrql);
}

/* Every routine in slot order; the first failure is the status (Windows
   XP's CmpCallCallBacks). */
static NTSTATUS CallRegistryCallbacks(REG_NOTIFY_CLASS notifyClass, PVOID argument)
{
    ULONG slot;
    for (slot = 0; slot < REGISTRY_CALLBACK_SLOTS; slot++) {
        EXN_REGISTRY_CALLBACK *callback;
        BOOLEAN referenced = FALSE;
        if (g_callbackSlots[slot] == NULL) continue;
        ExnAcquirePushLockShared(&g_callbackSlotsLock);
        callback = g_callbackSlots[slot];
        if (callback != NULL) referenced = ExnAcquireRundownProtection(&callback->Rundown);
        ExnReleasePushLock(&g_callbackSlotsLock);
        if (referenced) {
            EXN_CALLBACK_THREAD self;
            NTSTATUS status = STATUS_SUCCESS;
            self.Thread = KeGetCurrentThread();
            if (EnterRoutine(callback, &self)) {
                status = callback->Function(callback->CallerContext, (PVOID)(ULONG_PTR)notifyClass, argument);
                LeaveRoutine(callback, &self);
            }
            ExnReleaseRundownProtection(&callback->Rundown);
            if (!NT_SUCCESS(status)) return status;
        }
    }
    return STATUS_SUCCESS;
}

static BOOLEAN InstallRegistryNotifications(void);

NTSTATUS __stdcall ExnCmRegisterCallback(EX_CALLBACK_FUNCTION function, PVOID context, LONGLONG *cookie)
{
    EXN_REGISTRY_CALLBACK *callback;
    ULONG slot;

    if (!InstallRegistryNotifications()) return STATUS_INSUFFICIENT_RESOURCES;
    callback = (EXN_REGISTRY_CALLBACK *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*callback),
                                                              REGISTRY_CALLBACK_TAG);
    if (callback == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    ExnInitializeRundownProtection(&callback->Rundown);
    callback->Function = function;
    callback->CallerContext = context;
    KeQuerySystemTime(&callback->Cookie);
    callback->ThreadList.Flink = callback->ThreadList.Blink = &callback->ThreadList;
    callback->ThreadListLock = 0;
    *cookie = callback->Cookie;                         /* handed back first, as Windows XP does */

    for (slot = 0; slot < REGISTRY_CALLBACK_SLOTS; slot++) {
        if (InterlockedCompareExchange((volatile LONG *)&g_callbackSlots[slot], (LONG)(ULONG_PTR)callback, 0) == 0) {
            InterlockedIncrement(&g_callbackCount);
            return STATUS_SUCCESS;
        }
    }
    ExFreePool(callback);
    return STATUS_INSUFFICIENT_RESOURCES;
}

/* CmUnRegisterCallback(LARGE_INTEGER Cookie): the cookie by value. */
NTSTATUS __stdcall ExnCmUnRegisterCallback(LONGLONG cookie)
{
    ULONG slot;
    for (slot = 0; slot < REGISTRY_CALLBACK_SLOTS; slot++) {
        EXN_REGISTRY_CALLBACK *callback;
        if (g_callbackSlots[slot] == NULL) continue;
        ExnAcquirePushLockExclusive(&g_callbackSlotsLock);
        callback = g_callbackSlots[slot];
        if (callback != NULL && callback->Cookie == cookie) {
            g_callbackSlots[slot] = NULL;
            ExnReleasePushLock(&g_callbackSlotsLock);
            InterlockedDecrement(&g_callbackCount);
            /* Nobody may be inside the routine when its block goes. */
            ExnWaitForRundownProtectionRelease(&callback->Rundown);
            ExFreePool(callback);
            return STATUS_SUCCESS;
        }
        ExnReleasePushLock(&g_callbackSlotsLock);
    }
    return STATUS_INVALID_PARAMETER;
}

/*============================================================================
 * A user-mode caller's arguments, checked as Windows XP's services check them
 * before notifying (the service itself checks them again afterwards).
 *==========================================================================*/

static void CopyBytes(void *destination, const void *source, ULONG count)
{
    UCHAR *to = (UCHAR *)destination;
    const UCHAR *from = (const UCHAR *)source;
    while (count-- != 0) *to++ = *from++;
}

/* Windows XP's probe-and-read: `length` bytes from a user-mode address,
   which must lie below the user probe address. */
static NTSTATUS ReadUserBytes(const void *address, void *copy, ULONG length)
{
    NTSTATUS volatile status = STATUS_SUCCESS;
    if ((ULONG_PTR)address >= (ULONG_PTR)MmUserProbeAddress) return STATUS_ACCESS_VIOLATION;
    __try {
        CopyBytes(copy, address, length);
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        status = (NTSTATUS)_exception_code();
    }
    return status;
}

/* Windows XP's inline range check of a user-mode buffer (nothing touched):
   aligned, wholly below the user probe address. */
static NTSTATUS CheckUserRange(const void *address, ULONG length, ULONG alignment)
{
    ULONG_PTR start = (ULONG_PTR)address, end = start + length;
    if (length == 0) return STATUS_SUCCESS;
    if ((start & (alignment - 1)) != 0) return STATUS_DATATYPE_MISALIGNMENT;
    if (end < start || end > (ULONG_PTR)MmUserProbeAddress) return STATUS_ACCESS_VIOLATION;
    return STATUS_SUCCESS;
}

/* ProbeForWrite of a user-mode buffer (every page written once). */
static NTSTATUS ProbeUserBufferForWrite(PVOID address, ULONG length, ULONG alignment)
{
    NTSTATUS volatile status = STATUS_SUCCESS;
    __try {
        ProbeForWrite(address, length, alignment);
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        status = (NTSTATUS)_exception_code();
    }
    return status;
}

/* Windows XP's ProbeForWriteUlong: a user-mode ULONG written back with its
   own value. */
static NTSTATUS ProbeUserUlongForWrite(ULONG *address)
{
    NTSTATUS volatile status = STATUS_SUCCESS;
    if ((ULONG_PTR)address >= (ULONG_PTR)MmUserProbeAddress) return STATUS_ACCESS_VIOLATION;
    __try {
        *(volatile ULONG *)address = *(volatile ULONG *)address;
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        status = (NTSTATUS)_exception_code();
    }
    return status;
}

/* A value name's characters (a UNICODE_STRING already captured): aligned to
   a WCHAR, wholly below the user probe address. */
static NTSTATUS CheckUserNameCharacters(const UNICODE_STRING *capturedName)
{
    return CheckUserRange(capturedName->Buffer, capturedName->Length, sizeof(WCHAR));
}

/* A value name as Windows XP's services take it: the counted string read
   (and its characters checked) for a user-mode caller, used as it is for a
   kernel-mode one. */
static NTSTATUS CaptureValueName(const UNICODE_STRING *valueName, CHAR previousMode, UNICODE_STRING *capturedName)
{
    NTSTATUS status;
    if (previousMode == KERNEL_MODE) {
        *capturedName = *valueName;
        return STATUS_SUCCESS;
    }
    status = ReadUserBytes(valueName, capturedName, sizeof(*capturedName));
    if (NT_SUCCESS(status)) status = CheckUserNameCharacters(capturedName);
    return status;
}

/* Trailing NUL characters are not part of a value's name. */
static void DropTrailingNulCharacters(UNICODE_STRING *name)
{
    while (name->Length != 0 && name->Buffer[name->Length / sizeof(WCHAR) - 1] == 0)
        name->Length -= sizeof(WCHAR);
}

/* The same in a user-mode caller's memory, under the exception handler. */
static NTSTATUS DropTrailingNulCharactersOfUserName(UNICODE_STRING *name)
{
    NTSTATUS volatile status = STATUS_SUCCESS;
    __try {
        DropTrailingNulCharacters(name);
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        status = (NTSTATUS)_exception_code();
    }
    return status;
}

/* NtSetValueKey's kernel copy of a user-mode caller's value name (paged
   pool charged to the caller's quota, as Windows XP's). */
static NTSTATUS CopyUserNameIntoPool(UNICODE_STRING *capturedName, WCHAR **kernelCopy)
{
    WCHAR *volatile copy = NULL;
    NTSTATUS volatile status = STATUS_SUCCESS;
    *kernelCopy = NULL;
    if (capturedName->Length == 0) {
        capturedName->Buffer = NULL;
        return STATUS_SUCCESS;
    }
    __try {
        copy = (WCHAR *)ExAllocatePoolWithQuotaTag(PAGED_POOL, capturedName->Length, VALUE_NAME_COPY_TAG);
        if (copy != NULL) CopyBytes(copy, capturedName->Buffer, capturedName->Length);
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        status = (NTSTATUS)_exception_code();
    }
    if (NT_SUCCESS(status) && copy == NULL) status = STATUS_INSUFFICIENT_RESOURCES;
    if (!NT_SUCCESS(status)) {
        if (copy != NULL) ExFreePool(copy);
        return status;
    }
    capturedName->Buffer = copy;
    *kernelCopy = copy;
    return STATUS_SUCCESS;
}

/*============================================================================
 * The services' entries.
 *==========================================================================*/

typedef NTSTATUS (__stdcall *NT_DELETE_KEY)(HANDLE keyHandle);
typedef NTSTATUS (__stdcall *NT_SET_VALUE_KEY)(HANDLE keyHandle, UNICODE_STRING *valueName, ULONG titleIndex,
                                               ULONG type, PVOID data, ULONG dataSize);
typedef NTSTATUS (__stdcall *NT_DELETE_VALUE_KEY)(HANDLE keyHandle, UNICODE_STRING *valueName);
typedef NTSTATUS (__stdcall *NT_SET_INFORMATION_KEY)(HANDLE keyHandle, ULONG informationClass,
                                                     PVOID information, ULONG length);
typedef NTSTATUS (__stdcall *NT_ENUMERATE_KEY)(HANDLE keyHandle, ULONG index, ULONG informationClass,
                                               PVOID information, ULONG length, ULONG *resultLength);
typedef NTSTATUS (__stdcall *NT_QUERY_KEY)(HANDLE keyHandle, ULONG informationClass, PVOID information,
                                           ULONG length, ULONG *resultLength);
typedef NTSTATUS (__stdcall *NT_QUERY_VALUE_KEY)(HANDLE keyHandle, UNICODE_STRING *valueName,
                                                 ULONG informationClass, PVOID information, ULONG length,
                                                 ULONG *resultLength);
typedef NTSTATUS (__stdcall *NT_QUERY_MULTIPLE_VALUE_KEY)(HANDLE keyHandle, PVOID valueEntries, ULONG entryCount,
                                                          PVOID valueBuffer, ULONG *bufferLength,
                                                          ULONG *requiredBufferLength);

/* The key object type's routines this file stands in front of. */
typedef NTSTATUS (__stdcall *OBJECT_PARSE_PROCEDURE)(PVOID parseObject, PVOID objectType, PVOID accessState,
                                                     CHAR accessMode, ULONG attributes,
                                                     UNICODE_STRING *completeName, UNICODE_STRING *remainingName,
                                                     PVOID parseContext, PVOID securityQualityOfService,
                                                     PVOID *object);
typedef void (__stdcall *OBJECT_DELETE_PROCEDURE)(PVOID object);

/* Windows 2000's own routines, as the table and the type had them. */
static PVOID                   g_windowsService[EXN_REGISTRY_SERVICE_COUNT];
static OBJECT_PARSE_PROCEDURE  g_windowsParseKey;
static OBJECT_DELETE_PROCEDURE g_windowsDeleteKeyObject;
static PVOID                   g_keyObjectType;         /* Windows 2000's CmpKeyObjectType */

/* The key behind a handle, referenced as the service references it. */
static NTSTATUS ReferenceKey(HANDLE keyHandle, ULONG access, CHAR previousMode, PVOID *keyBody,
                             EXN_HANDLE_INFORMATION *handleInformation)
{
    return ObReferenceObjectByHandle(keyHandle, access, g_keyObjectType, previousMode, keyBody, handleInformation);
}

static NTSTATUS __stdcall EntryDeleteKey(HANDLE keyHandle)
{
    if (g_callbackCount != 0) {
        REG_KEY_OBJECT_INFORMATION information;
        NTSTATUS status = ReferenceKey(keyHandle, DELETE_RIGHT, ExGetPreviousMode(), &information.Object, NULL);
        if (!NT_SUCCESS(status)) return status;
        status = CallRegistryCallbacks(RegNtPreDeleteKey, &information);
        ObfDereferenceObject(information.Object);
        if (!NT_SUCCESS(status)) return status;
    }
    return ((NT_DELETE_KEY)g_windowsService[EXN_REGISTRY_DELETE_KEY])(keyHandle);
}

static NTSTATUS __stdcall EntrySetValueKey(HANDLE keyHandle, UNICODE_STRING *valueName, ULONG titleIndex,
                                           ULONG type, PVOID data, ULONG dataSize)
{
    if (g_callbackCount != 0) {
        CHAR previousMode = ExGetPreviousMode();
        REG_SET_VALUE_KEY_INFORMATION information;
        UNICODE_STRING capturedName;
        WCHAR *kernelCopy = NULL;
        PVOID keyBody;
        NTSTATUS status = ReferenceKey(keyHandle, KEY_SET_VALUE_RIGHT, previousMode, &keyBody, NULL);
        if (!NT_SUCCESS(status)) return status;

        if (previousMode != KERNEL_MODE) {
            /* The counted string, the data's range, the name's characters,
               and the characters copied into pool -- in Windows XP's order. */
            status = ReadUserBytes(valueName, &capturedName, sizeof(capturedName));
            if (NT_SUCCESS(status)) status = CheckUserRange(data, dataSize, sizeof(UCHAR));
            if (NT_SUCCESS(status)) status = CheckUserNameCharacters(&capturedName);
            if (NT_SUCCESS(status)) status = CopyUserNameIntoPool(&capturedName, &kernelCopy);
        } else {
            capturedName = *valueName;
        }
        if (NT_SUCCESS(status)) {
            if (capturedName.Length >= VALUE_NAME_LENGTH_LIMIT || (capturedName.Length & 1) != 0 ||
                dataSize > VALUE_DATA_SIZE_LIMIT) {
                status = STATUS_INVALID_PARAMETER;
            } else {
                DropTrailingNulCharacters(&capturedName);
                information.Object = keyBody;
                information.ValueName = &capturedName;
                information.TitleIndex = titleIndex;
                information.Type = type;
                information.Data = data;
                information.DataSize = dataSize;
                status = CallRegistryCallbacks(RegNtPreSetValueKey, &information);
            }
        }
        ObfDereferenceObject(keyBody);
        if (kernelCopy != NULL) ExFreePool(kernelCopy);
        if (!NT_SUCCESS(status)) return status;
    }
    return ((NT_SET_VALUE_KEY)g_windowsService[EXN_REGISTRY_SET_VALUE_KEY])(keyHandle, valueName, titleIndex, type,
                                                                            data, dataSize);
}

static NTSTATUS __stdcall EntryDeleteValueKey(HANDLE keyHandle, UNICODE_STRING *valueName)
{
    if (g_callbackCount != 0) {
        CHAR previousMode = ExGetPreviousMode();
        REG_DELETE_VALUE_KEY_INFORMATION information;
        UNICODE_STRING capturedName;
        PVOID keyBody;
        NTSTATUS status = ReferenceKey(keyHandle, KEY_SET_VALUE_RIGHT, previousMode, &keyBody, NULL);
        if (!NT_SUCCESS(status)) return status;
        status = CaptureValueName(valueName, previousMode, &capturedName);
        if (NT_SUCCESS(status) && (capturedName.Length & 1) != 0) status = STATUS_INVALID_PARAMETER;
        if (NT_SUCCESS(status)) {
            information.Object = keyBody;
            information.ValueName = &capturedName;
            status = CallRegistryCallbacks(RegNtPreDeleteValueKey, &information);
        }
        ObfDereferenceObject(keyBody);
        if (!NT_SUCCESS(status)) return status;
    }
    return ((NT_DELETE_VALUE_KEY)g_windowsService[EXN_REGISTRY_DELETE_VALUE_KEY])(keyHandle, valueName);
}

static NTSTATUS __stdcall EntrySetInformationKey(HANDLE keyHandle, ULONG informationClass, PVOID keyInformation,
                                                 ULONG length)
{
    /* Windows XP notifies the two classes it has, with their exact sizes. */
    BOOLEAN notified = (informationClass == KEY_WRITE_TIME_INFORMATION_CLASS && length == sizeof(LONGLONG)) ||
                       (informationClass == KEY_USER_FLAGS_INFORMATION_CLASS && length == sizeof(ULONG));
    if (g_callbackCount != 0 && notified) {
        CHAR previousMode = ExGetPreviousMode();
        REG_SET_INFORMATION_KEY_INFORMATION information;
        LONGLONG value;
        NTSTATUS status = STATUS_SUCCESS;
        if (previousMode != KERNEL_MODE) status = ReadUserBytes(keyInformation, &value, length);
        if (!NT_SUCCESS(status)) return status;
        status = ReferenceKey(keyHandle, KEY_SET_VALUE_RIGHT, previousMode, &information.Object, NULL);
        if (!NT_SUCCESS(status)) return status;
        information.KeySetInformationClass = informationClass;
        information.KeySetInformation = keyInformation;
        information.KeySetInformationLength = length;
        status = CallRegistryCallbacks(RegNtPreSetInformationKey, &information);
        ObfDereferenceObject(information.Object);
        if (!NT_SUCCESS(status)) return status;
    }
    return ((NT_SET_INFORMATION_KEY)g_windowsService[EXN_REGISTRY_SET_INFORMATION_KEY])(keyHandle, informationClass,
                                                                                        keyInformation, length);
}

/* NtEnumerateKey and NtEnumerateValueKey notify alike. */
static NTSTATUS NotifyEnumeration(REG_NOTIFY_CLASS notifyClass, ULONG access, HANDLE keyHandle, ULONG index,
                                  ULONG informationClass, PVOID information, ULONG length, ULONG *resultLength)
{
    CHAR previousMode = ExGetPreviousMode();
    REG_ENUMERATE_KEY_INFORMATION notification;
    NTSTATUS status = ReferenceKey(keyHandle, access, previousMode, &notification.Object, NULL);
    if (!NT_SUCCESS(status)) return status;
    if (previousMode != KERNEL_MODE) {
        status = ProbeUserBufferForWrite(information, length, sizeof(ULONG));
        if (NT_SUCCESS(status)) status = ProbeUserUlongForWrite(resultLength);
    }
    if (NT_SUCCESS(status)) {
        notification.Index = index;
        notification.InformationClass = informationClass;
        notification.Information = information;
        notification.Length = length;
        notification.ResultLength = resultLength;
        status = CallRegistryCallbacks(notifyClass, &notification);
    }
    ObfDereferenceObject(notification.Object);
    return status;
}

static NTSTATUS __stdcall EntryEnumerateKey(HANDLE keyHandle, ULONG index, ULONG informationClass,
                                            PVOID keyInformation, ULONG length, ULONG *resultLength)
{
    if (g_callbackCount != 0 && informationClass < KEY_INFORMATION_CLASSES_ENUMERATED) {
        NTSTATUS status = NotifyEnumeration(RegNtPreEnumerateKey, KEY_ENUMERATE_SUB_KEYS_RIGHT, keyHandle, index,
                                            informationClass, keyInformation, length, resultLength);
        if (!NT_SUCCESS(status)) return status;
    }
    return ((NT_ENUMERATE_KEY)g_windowsService[EXN_REGISTRY_ENUMERATE_KEY])(keyHandle, index, informationClass,
                                                                            keyInformation, length, resultLength);
}

static NTSTATUS __stdcall EntryEnumerateValueKey(HANDLE keyHandle, ULONG index, ULONG informationClass,
                                                 PVOID keyValueInformation, ULONG length, ULONG *resultLength)
{
    if (g_callbackCount != 0 && informationClass < KEY_VALUE_INFORMATION_CLASSES_ENUMERATED) {
        NTSTATUS status = NotifyEnumeration(RegNtPreEnumerateValueKey, KEY_QUERY_VALUE_RIGHT, keyHandle, index,
                                            informationClass, keyValueInformation, length, resultLength);
        if (!NT_SUCCESS(status)) return status;
    }
    return ((NT_ENUMERATE_KEY)g_windowsService[EXN_REGISTRY_ENUMERATE_VALUE_KEY])(keyHandle, index,
                                                                                  informationClass,
                                                                                  keyValueInformation, length,
                                                                                  resultLength);
}

static NTSTATUS __stdcall EntryQueryKey(HANDLE keyHandle, ULONG informationClass, PVOID keyInformation, ULONG length,
                                        ULONG *resultLength)
{
    if (g_callbackCount != 0 && informationClass < KEY_INFORMATION_CLASSES_QUERIED) {
        CHAR previousMode = ExGetPreviousMode();
        REG_QUERY_KEY_INFORMATION information;
        NTSTATUS status;
        if (informationClass == KEY_NAME_INFORMATION_CLASS) {
            /* A key's name needs no particular right, only some right. */
            EXN_HANDLE_INFORMATION handleInformation;
            status = ReferenceKey(keyHandle, 0, previousMode, &information.Object, &handleInformation);
            if (NT_SUCCESS(status) && handleInformation.GrantedAccess == 0) {
                ObfDereferenceObject(information.Object);
                status = STATUS_ACCESS_DENIED;
            }
        } else {
            status = ReferenceKey(keyHandle, KEY_QUERY_VALUE_RIGHT, previousMode, &information.Object, NULL);
        }
        if (!NT_SUCCESS(status)) return status;
        if (previousMode != KERNEL_MODE) {
            status = ProbeUserBufferForWrite(keyInformation, length, sizeof(ULONG));
            if (NT_SUCCESS(status)) status = ProbeUserUlongForWrite(resultLength);
        }
        if (NT_SUCCESS(status)) {
            information.KeyInformationClass = informationClass;
            information.KeyInformation = keyInformation;
            information.Length = length;
            information.ResultLength = resultLength;
            status = CallRegistryCallbacks(RegNtPreQueryKey, &information);
        }
        ObfDereferenceObject(information.Object);
        if (!NT_SUCCESS(status)) return status;
    }
    return ((NT_QUERY_KEY)g_windowsService[EXN_REGISTRY_QUERY_KEY])(keyHandle, informationClass, keyInformation,
                                                                    length, resultLength);
}

static NTSTATUS __stdcall EntryQueryValueKey(HANDLE keyHandle, UNICODE_STRING *valueName, ULONG informationClass,
                                             PVOID keyValueInformation, ULONG length, ULONG *resultLength)
{
    if (g_callbackCount != 0 && informationClass < KEY_VALUE_INFORMATION_CLASSES_QUERIED) {
        CHAR previousMode = ExGetPreviousMode();
        REG_QUERY_VALUE_KEY_INFORMATION information;
        UNICODE_STRING capturedName;
        PVOID keyBody;
        NTSTATUS status = ReferenceKey(keyHandle, KEY_QUERY_VALUE_RIGHT, previousMode, &keyBody, NULL);
        if (!NT_SUCCESS(status)) return status;
        status = CaptureValueName(valueName, previousMode, &capturedName);
        if (NT_SUCCESS(status) && previousMode != KERNEL_MODE) {
            status = CheckUserRange(keyValueInformation, length, sizeof(ULONG));
            if (NT_SUCCESS(status)) status = ProbeUserUlongForWrite(resultLength);
        }
        if (NT_SUCCESS(status)) {
            if ((capturedName.Length & 1) != 0) status = STATUS_INVALID_PARAMETER;
            else if (previousMode != KERNEL_MODE) status = DropTrailingNulCharactersOfUserName(&capturedName);
            else DropTrailingNulCharacters(&capturedName);
        }
        if (NT_SUCCESS(status)) {
            information.Object = keyBody;
            information.ValueName = &capturedName;
            information.KeyValueInformationClass = informationClass;
            information.KeyValueInformation = keyValueInformation;
            information.Length = length;
            information.ResultLength = resultLength;
            status = CallRegistryCallbacks(RegNtPreQueryValueKey, &information);
        }
        ObfDereferenceObject(keyBody);
        if (!NT_SUCCESS(status)) return status;
    }
    return ((NT_QUERY_VALUE_KEY)g_windowsService[EXN_REGISTRY_QUERY_VALUE_KEY])(keyHandle, valueName,
                                                                                informationClass,
                                                                                keyValueInformation, length,
                                                                                resultLength);
}

static NTSTATUS __stdcall EntryQueryMultipleValueKey(HANDLE keyHandle, PVOID valueEntries, ULONG entryCount,
                                                     PVOID valueBuffer, ULONG *bufferLength,
                                                     ULONG *requiredBufferLength)
{
    if (g_callbackCount != 0) {
        CHAR previousMode = ExGetPreviousMode();
        REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION information;
        NTSTATUS status = ReferenceKey(keyHandle, KEY_QUERY_VALUE_RIGHT, previousMode, &information.Object, NULL);
        if (!NT_SUCCESS(status)) return status;
        if (previousMode != KERNEL_MODE) {
            ULONG capturedBufferLength = 0;
            status = ReadUserBytes(bufferLength, &capturedBufferLength, sizeof(capturedBufferLength));
            if (NT_SUCCESS(status) && entryCount > QUERY_MULTIPLE_ENTRY_LIMIT) status = STATUS_INSUFFICIENT_RESOURCES;
            if (NT_SUCCESS(status))
                status = ProbeUserBufferForWrite(valueEntries, entryCount * KEY_VALUE_ENTRY_BYTES, sizeof(ULONG));
            if (NT_SUCCESS(status) && requiredBufferLength != NULL)
                status = ProbeUserUlongForWrite(requiredBufferLength);
            if (NT_SUCCESS(status)) status = ProbeUserBufferForWrite(valueBuffer, capturedBufferLength, sizeof(ULONG));
        }
        if (NT_SUCCESS(status)) {
            information.ValueEntries = valueEntries;
            information.EntryCount = entryCount;
            information.ValueBuffer = valueBuffer;
            information.BufferLength = bufferLength;
            information.RequiredBufferLength = requiredBufferLength;
            status = CallRegistryCallbacks(RegNtPreQueryMultipleValueKey, &information);
        }
        ObfDereferenceObject(information.Object);
        if (!NT_SUCCESS(status)) return status;
    }
    return ((NT_QUERY_MULTIPLE_VALUE_KEY)g_windowsService[EXN_REGISTRY_QUERY_MULTIPLE_VALUE_KEY])(
        keyHandle, valueEntries, entryCount, valueBuffer, bufferLength, requiredBufferLength);
}

/* The key type's parse routine: Windows XP's CmpParseKey notifications
   around Windows 2000's CmpParseKey. A parse context means NtCreateKey. */
static NTSTATUS __stdcall EntryParseKey(PVOID parseObject, PVOID objectType, PVOID accessState, CHAR accessMode,
                                        ULONG attributes, UNICODE_STRING *completeName,
                                        UNICODE_STRING *remainingName, PVOID parseContext,
                                        PVOID securityQualityOfService, PVOID *object)
{
    NTSTATUS status;
    BOOLEAN isKeyParse = objectType == g_keyObjectType;     /* otherwise Windows 2000 refuses it, unnotified */

    if (isKeyParse && g_callbackCount != 0) {
        REG_PRE_CREATE_KEY_INFORMATION preInformation;
        preInformation.CompleteName = completeName;
        status = CallRegistryCallbacks(parseContext != NULL ? RegNtPreCreateKey : RegNtPreOpenKey,
                                       &preInformation);
        if (!NT_SUCCESS(status)) return status;
    }
    status = g_windowsParseKey(parseObject, objectType, accessState, accessMode, attributes, completeName,
                               remainingName, parseContext, securityQualityOfService, object);
    if (isKeyParse && g_callbackCount != 0) {
        REG_POST_CREATE_KEY_INFORMATION postInformation;
        postInformation.CompleteName = completeName;
        postInformation.Object = (PVOID)object;             /* the caller's variable, as Windows XP passes it */
        postInformation.Status = status;
        CallRegistryCallbacks(parseContext != NULL ? RegNtPostCreateKey : RegNtPostOpenKey, &postInformation);
    }
    return status;
}

/* The key type's delete routine: RegNtKeyHandleClose, then Windows 2000's
   CmpDeleteKeyObject. A hive that is to be unloaded with its last key
   (exntos_unloadkey.c) learns of each of its keys here, too. */
static void __stdcall EntryDeleteKeyObject(PVOID object)
{
    const void *hive = ExnHiveOfClosingKey(object);
    if (g_callbackCount != 0) {
        REG_KEY_OBJECT_INFORMATION information;
        information.Object = object;
        CallRegistryCallbacks(RegNtKeyHandleClose, &information);
    }
    g_windowsDeleteKeyObject(object);
    ExnKeyOfHiveClosed(hive);
}

/*============================================================================
 * Start (DriverEntry) and installation (the first registration).
 *==========================================================================*/

/* OBJECT_TYPE (Windows 2000 and XP, x86): the type's name at 0x40, its
   OBJECT_TYPE_INITIALIZER at 0x60 -- the initializer's first word is its own
   size, 0x4C -- with the delete routine at +38h and the parse routine at
   +3Ch. */
#define OBJECT_TYPE_NAME                0x40
#define OBJECT_TYPE_TYPE_INFO           0x60
#define TYPE_INFO_SIZE                  0x4C
#define TYPE_INFO_DELETE_PROCEDURE      0x38
#define TYPE_INFO_PARSE_PROCEDURE       0x3C

/* The bytes of arguments each service takes (the kernel's argument table
   must say the same for the number found). */
static const UCHAR kServiceArgumentBytes[EXN_REGISTRY_SERVICE_COUNT] = {
    4,      /* NtDeleteKey               */
    24,     /* NtSetValueKey             */
    8,      /* NtDeleteValueKey          */
    16,     /* NtSetInformationKey       */
    24,     /* NtEnumerateKey            */
    24,     /* NtEnumerateValueKey       */
    20,     /* NtQueryKey                */
    24,     /* NtQueryValueKey           */
    24,     /* NtQueryMultipleValueKey   */
};

static const PVOID kServiceEntries[EXN_REGISTRY_SERVICE_COUNT] = {
    (PVOID)EntryDeleteKey, (PVOID)EntrySetValueKey, (PVOID)EntryDeleteValueKey, (PVOID)EntrySetInformationKey,
    (PVOID)EntryEnumerateKey, (PVOID)EntryEnumerateValueKey, (PVOID)EntryQueryKey, (PVOID)EntryQueryValueKey,
    (PVOID)EntryQueryMultipleValueKey,
};

static ULONG            g_serviceNumber[EXN_REGISTRY_SERVICE_COUNT];
static BOOLEAN          g_registryCallbacksAvailable;   /* what start could check holds; cleared when
                                                           the services' numbers turn out uncertain */
static volatile BOOLEAN g_notificationsInstalled;
static volatile BOOLEAN g_deleteRoutineInstalled;       /* EntryDeleteKeyObject alone: see ExnWatchClosedKeys */
static KMUTEX           g_installMutex;

/* Whether a type is the registry's key type: by its name ("Key", the same
   on every language of Windows 2000) and the size of its initializer. */
static BOOLEAN IsKeyObjectType(const UCHAR *objectType)
{
    static const WCHAR kKeyTypeName[] = L"Key";
    const UNICODE_STRING *typeName = (const UNICODE_STRING *)(objectType + OBJECT_TYPE_NAME);
    const UCHAR *typeInformation = objectType + OBJECT_TYPE_TYPE_INFO;
    ULONG index;
    if (typeName->Length != sizeof(kKeyTypeName) - sizeof(WCHAR) || typeName->Buffer == NULL) return FALSE;
    for (index = 0; index < typeName->Length / sizeof(WCHAR); index++)
        if (typeName->Buffer[index] != kKeyTypeName[index]) return FALSE;
    return *(const USHORT *)typeInformation == TYPE_INFO_SIZE &&
           *(PVOID const *)(typeInformation + TYPE_INFO_PARSE_PROCEDURE) != NULL &&
           *(PVOID const *)(typeInformation + TYPE_INFO_DELETE_PROCEDURE) != NULL;
}

/* The key object type, from a key Windows 2000 opens itself. */
static PVOID FindKeyObjectType(void)
{
    static const WCHAR kMachineKeyPath[] = L"\\Registry\\Machine";
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES attributes;
    HANDLE keyHandle;
    PVOID keyBody, objectType = NULL;

    RtlInitUnicodeString(&path, kMachineKeyPath);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &path;
    attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (!NT_SUCCESS(ZwOpenKey(&keyHandle, KEY_QUERY_VALUE_RIGHT, &attributes))) return NULL;
    if (NT_SUCCESS(ObReferenceObjectByHandle(keyHandle, 0, NULL, KERNEL_MODE, &keyBody, NULL))) {
        objectType = ExnObjectTypeOf(keyBody);
        ObfDereferenceObject(keyBody);
    }
    ZwClose(keyHandle);
    return (objectType != NULL && IsKeyObjectType((const UCHAR *)objectType)) ? objectType : NULL;
}

/* From DriverEntry: what the routines need that memory alone can tell --
   the key type (from a key Windows 2000 opens itself, at boot already) and
   the kernel's service table; nothing is changed yet. */
void ExnStartRegistryCallbacks(void)
{
    ULONG serviceCount = 0;
    const UCHAR *argumentBytes = NULL;
    PVOID *serviceTable;

    KeInitializeMutex(&g_installMutex, 0);
    g_keyObjectType = FindKeyObjectType();
    if (g_keyObjectType == NULL) return;
    serviceTable = ExnKernelServiceTable(&serviceCount, &argumentBytes);
    if (serviceTable == NULL || argumentBytes == NULL || serviceCount == 0) return;
    g_registryCallbacksAvailable = TRUE;
}

BOOLEAN ExnRegistryCallbacksAvailable(void)
{
    return g_registryCallbacksAvailable;
}

/* The nine services' numbers, each checked against the bytes of arguments
   the kernel's table gives it (under g_installMutex). TRUE when all are
   certain; FALSE -- for good -- when one is not; FALSE for now when ntdll
   cannot be read yet. */
static BOOLEAN LearnRegistryServiceNumbers(void)
{
    ULONG serviceCount = 0, service;
    const UCHAR *argumentBytes = NULL;
    ExnKernelServiceTable(&serviceCount, &argumentBytes);
    if (!ExnEnsureSystemServicesKnown()) return FALSE;
    for (service = 0; service < EXN_REGISTRY_SERVICE_COUNT; service++) {
        ULONG number = ExnRegistryServiceNumber((EXN_REGISTRY_SERVICE)service);
        if (number >= serviceCount || argumentBytes[number] != kServiceArgumentBytes[service]) {
            g_registryCallbacksAvailable = FALSE;
            return FALSE;
        }
        g_serviceNumber[service] = number;
    }
    return TRUE;
}

/* The key type's delete routine pointed at this file's (under g_installMutex):
   for the registered routines, and for exntos_unloadkey.c without them. */
static void InstallDeleteRoutine(void)
{
    PVOID *deleteRoutine = (PVOID *)((UCHAR *)g_keyObjectType + OBJECT_TYPE_TYPE_INFO + TYPE_INFO_DELETE_PROCEDURE);
    if (g_deleteRoutineInstalled) return;
    g_windowsDeleteKeyObject = (OBJECT_DELETE_PROCEDURE)*deleteRoutine;
    ExnKeepLoadedUntilRestart();                        /* the kernel calls into this driver from here on */
    InterlockedExchange((volatile LONG *)deleteRoutine, (LONG)(ULONG_PTR)EntryDeleteKeyObject);
    g_deleteRoutineInstalled = TRUE;
}

BOOLEAN ExnWatchClosedKeys(void)
{
    if (g_keyObjectType == NULL || KeGetCurrentIrql() != PASSIVE_IRQL) return FALSE;
    KeWaitForSingleObject(&g_installMutex, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    InstallDeleteRoutine();
    KeReleaseMutex(&g_installMutex, FALSE);
    return TRUE;
}

/* Once, at the first registration: the services' numbers, then the
   service-table entries and the key type's two routines pointed at this
   file's. KeWaitForSingleObject on the mutex enters a critical region:
   reading ntdll's file still completes (its I/O completes through special
   kernel APCs). */
static BOOLEAN InstallRegistryNotifications(void)
{
    if (g_notificationsInstalled) return TRUE;
    if (!g_registryCallbacksAvailable) return FALSE;
    if (KeGetCurrentIrql() != PASSIVE_IRQL) return FALSE;      /* CmRegisterCallback: PASSIVE_LEVEL */

    KeWaitForSingleObject(&g_installMutex, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    if (!g_notificationsInstalled && g_registryCallbacksAvailable && LearnRegistryServiceNumbers()) {
        ULONG serviceCount = 0, service;
        const UCHAR *argumentBytes = NULL;
        PVOID *serviceTable = ExnKernelServiceTable(&serviceCount, &argumentBytes);
        UCHAR *typeInformation = (UCHAR *)g_keyObjectType + OBJECT_TYPE_TYPE_INFO;

        /* Windows 2000's routines first: every entry calls through them. */
        for (service = 0; service < EXN_REGISTRY_SERVICE_COUNT; service++)
            g_windowsService[service] = serviceTable[g_serviceNumber[service]];
        g_windowsParseKey = *(OBJECT_PARSE_PROCEDURE *)(typeInformation + TYPE_INFO_PARSE_PROCEDURE);

        /* The kernel calls into this driver from here on. */
        ExnKeepLoadedUntilRestart();
        for (service = 0; service < EXN_REGISTRY_SERVICE_COUNT; service++)
            ExnStoreIntoReadOnlyKernelWord((volatile ULONG *)&serviceTable[g_serviceNumber[service]],
                                           (ULONG)(ULONG_PTR)kServiceEntries[service]);
        InterlockedExchange((volatile LONG *)(typeInformation + TYPE_INFO_PARSE_PROCEDURE),
                            (LONG)(ULONG_PTR)EntryParseKey);
        InstallDeleteRoutine();
        g_notificationsInstalled = TRUE;
    }
    KeReleaseMutex(&g_installMutex, FALSE);
    return g_notificationsInstalled;
}
