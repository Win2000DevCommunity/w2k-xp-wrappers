/*============================================================================
 * exntos_unloadkey.c -- Windows XP's NtUnloadKeyEx: a registry hive that is
 *                       still in use is unloaded as soon as its last key is
 *                       closed.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ------------------------------------------------------------------
 * NtUnloadKeyEx(TargetKey, Event) is NtUnloadKey for a caller that can wait:
 *   - without SeRestorePrivilege: STATUS_PRIVILEGE_NOT_HELD. The key is then
 *     opened for the kernel: the privilege is the only right that counts;
 *   - the event (EVENT_MODIFY_STATE) is reset;
 *   - a key that is not a hive's root: STATUS_INVALID_PARAMETER;
 *   - nobody has a key of the hive open: the hive is unloaded at once,
 *     STATUS_SUCCESS, and the event stays as it is;
 *   - somebody has: the hive is "frozen", STATUS_PENDING. Its keys work as
 *     before, and new ones can be opened. When the last one is closed
 *     (CmpDeleteKeyObject), a system worker thread unloads the hive and sets
 *     the event;
 *   - meanwhile NtUnloadKey, NtUnloadKeyEx and NtRestoreKey answer
 *     STATUS_TOO_LATE for the hive, and an NtLoadKey of the same file at the
 *     same key succeeds: the hive stays after all (CmpIsHiveAlreadyLoaded).
 *     The event is then set when the hive is unloaded later.
 * Windows XP's user profiles are unloaded this way at the end of a session.
 *
 * ON WINDOWS 2000
 * ---------------
 * NtUnloadKey does the unloading: it answers STATUS_CANNOT_DELETE for a hive
 * in use, and that is where the waiting begins. A record is kept of each such
 * hive, and a system thread that exists only while there are records unloads
 * it. What wakes the thread is the registry's own delete routine for key
 * objects, which exntos_regcallback.c runs through this driver: a key of that
 * hive was closed.
 *
 * The thread asks Windows 2000's NtQueryOpenSubKeys first whether the hive has
 * any open key left, because NtUnloadKey tells everybody who watches the
 * registry above the hive about a change, also when it does nothing. It looks
 * right when a key has been closed, as Windows XP does: a hive that others go
 * on opening is free for moments only. But each look stops the registry for
 * everybody: after some in a row the thread rests, and the longer it takes, the
 * longer it rests.
 *
 * NtUnloadKey, NtLoadKey, NtLoadKey2 and NtRestoreKey are given Windows XP's
 * answers for a frozen hive when the first hive is frozen: their entries in
 * the kernel's service table lead here then, in memory only, and everything
 * that is not about such a hive goes on to Windows 2000's routines.
 *============================================================================*/
#include "exntos.h"
#include "exunloadkey.h"

#define STATUS_PRIVILEGE_NOT_HELD       ((NTSTATUS)0xC0000061L)
#define STATUS_SHARING_VIOLATION        ((NTSTATUS)0xC0000043L)
#define STATUS_CANNOT_DELETE            ((NTSTATUS)0xC0000121L)
#define STATUS_TOO_LATE                 ((NTSTATUS)0xC0000189L)

#define SE_RESTORE_PRIVILEGE_VALUE      18
#define KEY_WRITE_ACCESS                0x00020006UL
#define EVENT_MODIFY_STATE_ACCESS       0x00000002UL
#define FILE_READ_ATTRIBUTES_ACCESS     0x00000080UL
#define FILE_OPEN_FOR_BACKUP_INTENT     0x00004000UL
#define THREAD_ALL_ACCESS_RIGHTS        0x001F03FFUL
#define FILE_INTERNAL_INFORMATION_CLASS 6
#define FILE_OBJECT_DEVICE_OBJECT       0x04            /* FILE_OBJECT.DeviceObject                     */
#define REG_WHOLE_HIVE_OR_REFRESH       0x00000003UL    /* NtRestoreKey's REG_WHOLE_HIVE_VOLATILE and
                                                           REG_REFRESH_HIVE: no check for a frozen hive */
#define KEY_VALUE_PARTIAL_INFORMATION_CLASS 2
#define UNLOAD_KEY_POOL_TAG             0x6B557845UL    /* "ExUk"                                       */
#define OBJECT_NAME_LARGEST_BYTES       (64 * 1024)

/* A key object and its key control block on Windows 2000 (CM_KEY_BODY, CM_KEY_CONTROL_BLOCK,
   HHIVE), for one question: which hive is the key in? */
#define KEY_BODY_TYPE                   0x00
#define KEY_BODY_TYPE_KEY               0x6B793032UL    /* "20yk"                                       */
#define KEY_BODY_CONTROL_BLOCK          0x04
#define CONTROL_BLOCK_KEY_HIVE          0x0C
#define HIVE_SIGNATURE                  0x00
#define HIVE_SIGNATURE_VALUE            0xBEE0BEE0UL

/* The thread is as urgent as the system's worker threads, one of which does this on Windows XP. */
#define WORKER_PRIORITY                 12
/* How many looks follow one another that find a key open, and how long it rests then, in 100 ns. */
#define LOOKS_IN_A_ROW                  8
#define FIRST_REST                      (20 * 10000LL)
#define LONGEST_REST                    (320 * 10000LL)
#define LONGEST_SLEEP                   (10 * 1000 * 10000LL)   /* without any key closed: look anyway  */

typedef NTSTATUS (__stdcall *EXN_NT_UNLOAD_KEY)(const OBJECT_ATTRIBUTES *targetKey);
typedef NTSTATUS (__stdcall *EXN_NT_LOAD_KEY)(const OBJECT_ATTRIBUTES *targetKey, const OBJECT_ATTRIBUTES *sourceFile);
typedef NTSTATUS (__stdcall *EXN_NT_LOAD_KEY2)(const OBJECT_ATTRIBUTES *targetKey, const OBJECT_ATTRIBUTES *sourceFile,
                                               ULONG flags);
typedef NTSTATUS (__stdcall *EXN_NT_RESTORE_KEY)(HANDLE key, HANDLE file, ULONG flags);

__declspec(dllimport) NTSTATUS __stdcall ZwUnloadKey(OBJECT_ATTRIBUTES *targetKey);
__declspec(dllimport) NTSTATUS __stdcall ZwQueryInformationFile(HANDLE file, IO_STATUS_BLOCK *ioStatus, PVOID information,
                                                                ULONG length, ULONG informationClass);
__declspec(dllimport) void     __stdcall ProbeForRead(const void *address, ULONG length, ULONG alignment);
__declspec(dllimport) void     __stdcall KeClearEvent(KEVENT *event);
__declspec(dllimport) NTSTATUS __stdcall PsCreateSystemThread(HANDLE *thread, ULONG desiredAccess, OBJECT_ATTRIBUTES *attributes,
                                                              HANDLE process, PVOID clientId, void (__stdcall *startRoutine)(PVOID),
                                                              PVOID startContext);
__declspec(dllimport) extern PVOID ExEventObjectType;

/* A hive that is to go, or was to go and was loaded again. In nonpaged memory: none of it is
   needed above PASSIVE_LEVEL but its event. */
typedef struct _UNLOAD_RECORD {
    LIST_ENTRY     Links;               /* in g_records                                                 */
    BOOLEAN        IsFrozen;            /* FALSE: loaded again; only its event is still waited for      */
    KEVENT        *Event;               /* referenced; NULL: nobody waits                               */
    const void    *Hive;                /* compared with closed keys' hives, never followed             */
    UNICODE_STRING KeyPath;             /* "\REGISTRY\USER\...", its characters behind the record        */
} UNLOAD_RECORD;

/* The frozen hives, for the delete routine, which cannot wait for the records: it may run while
   the registry is locked. More hives than places: every closed key counts. */
#define WATCHED_HIVES                   32
static KSPIN_LOCK           g_watchedLock;              /* the two below                                */
static const void          *g_watchedHives[WATCHED_HIVES];
static BOOLEAN              g_isEveryHiveWatched;
static volatile LONG        g_frozenCount;

static KMUTEX               g_recordsMutex;             /* the records, and every unloading             */
static LIST_ENTRY           g_records;
static KEVENT               g_keyClosed;                /* a frozen hive has one open key less          */
static PVOID volatile       g_unloadingThread;          /* inside ZwUnloadKey for a record              */
static PVOID volatile       g_workerThread;             /* its own opening and closing does not count   */
static BOOLEAN              g_isWorkerThere;
static BOOLEAN              g_rulesInstalled;

static EXN_NT_UNLOAD_KEY    g_windowsNtUnloadKey;
static EXN_NT_LOAD_KEY      g_windowsNtLoadKey;
static EXN_NT_LOAD_KEY2     g_windowsNtLoadKey2;
static EXN_NT_RESTORE_KEY   g_windowsNtRestoreKey;

static BOOLEAN HoldsRestorePrivilege(CHAR previousMode)
{
    EXN_PRIVILEGE_LUID restorePrivilege;
    restorePrivilege.LowPart = SE_RESTORE_PRIVILEGE_VALUE;
    restorePrivilege.HighPart = 0;
    return SeSinglePrivilegeCheck(restorePrivilege, previousMode);
}

static void LockRecords(void)
{
    KeEnterCriticalRegion();
    KeWaitForSingleObject(&g_recordsMutex, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
}

static void UnlockRecords(void)
{
    KeReleaseMutex(&g_recordsMutex, FALSE);
    KeLeaveCriticalRegion();
}

/*----------------------------------------------------------------------------
 * A key or a file as the caller names it.
 *--------------------------------------------------------------------------*/

/* The kernel's own copy of a caller's OBJECT_ATTRIBUTES, good for Zw routines. */
typedef struct _CAPTURED_ATTRIBUTES {
    OBJECT_ATTRIBUTES Attributes;
    UNICODE_STRING    Name;
} CAPTURED_ATTRIBUTES;

static void ReleaseAttributes(CAPTURED_ATTRIBUTES *captured)
{
    if (captured->Attributes.RootDirectory != NULL) ZwClose(captured->Attributes.RootDirectory);
    if (captured->Name.Buffer != NULL) ExFreePool(captured->Name.Buffer);
}

/* A handle of the caller's as one of the kernel's own: what it stands for cannot change any more,
   and a program cannot pass one of the kernel's handles for its own. */
static NTSTATUS TakeRootDirectory(HANDLE callersHandle, CHAR previousMode, HANDLE *kernelHandle)
{
    PVOID object;
    NTSTATUS status = ObReferenceObjectByHandle(callersHandle, 0, NULL, previousMode, &object, NULL);
    if (!NT_SUCCESS(status)) return status;
    status = ObOpenObjectByPointer(object, OBJ_KERNEL_HANDLE, NULL, 0, NULL, KERNEL_MODE, kernelHandle);
    ObfDereferenceObject(object);
    return status;
}

static NTSTATUS ReadCallersAttributes(const OBJECT_ATTRIBUTES *callers, CHAR previousMode, OBJECT_ATTRIBUTES *attributes,
                                      UNICODE_STRING *name)
{
    __try {
        if (previousMode != KERNEL_MODE) ProbeForRead(callers, sizeof(*callers), sizeof(ULONG));
        *attributes = *callers;
        if (attributes->ObjectName != NULL) {
            if (previousMode != KERNEL_MODE) ProbeForRead(attributes->ObjectName, sizeof(*name), sizeof(ULONG));
            *name = *attributes->ObjectName;
            if (previousMode != KERNEL_MODE) ProbeForRead(name->Buffer, name->Length, sizeof(WCHAR));
        }
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        return (NTSTATUS)_exception_code();
    }
    return STATUS_SUCCESS;
}

static NTSTATUS CopyCallersText(WCHAR *text, const WCHAR *callersText, ULONG bytes)
{
    __try {
        memcpy(text, callersText, bytes);
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        return (NTSTATUS)_exception_code();
    }
    return STATUS_SUCCESS;
}

static NTSTATUS CaptureAttributes(const OBJECT_ATTRIBUTES *callers, CHAR previousMode, CAPTURED_ATTRIBUTES *captured)
{
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING callersName;
    NTSTATUS status;

    callersName.Length = 0;
    callersName.Buffer = NULL;
    status = ReadCallersAttributes(callers, previousMode, &attributes, &callersName);
    if (!NT_SUCCESS(status)) return status;
    if (attributes.Length != sizeof(attributes) || (callersName.Length & 1) != 0) return STATUS_INVALID_PARAMETER;

    captured->Name.Length = captured->Name.MaximumLength = callersName.Length;
    captured->Name.Buffer = NULL;
    if (callersName.Length != 0) {
        captured->Name.Buffer = (WCHAR *)ExAllocatePoolWithTag(PAGED_POOL, callersName.Length, UNLOAD_KEY_POOL_TAG);
        if (captured->Name.Buffer == NULL) return STATUS_INSUFFICIENT_RESOURCES;
        status = CopyCallersText(captured->Name.Buffer, callersName.Buffer, callersName.Length);
    }
    captured->Attributes.Length = sizeof(captured->Attributes);
    captured->Attributes.RootDirectory = NULL;
    captured->Attributes.ObjectName = &captured->Name;
    captured->Attributes.Attributes = (attributes.Attributes & (OBJ_CASE_INSENSITIVE | OBJ_OPENLINK)) | OBJ_KERNEL_HANDLE;
    captured->Attributes.SecurityDescriptor = NULL;
    captured->Attributes.SecurityQualityOfService = NULL;
    if (NT_SUCCESS(status) && attributes.RootDirectory != NULL)
        status = TakeRootDirectory(attributes.RootDirectory, previousMode, &captured->Attributes.RootDirectory);
    if (!NT_SUCCESS(status)) ReleaseAttributes(captured);
    return status;
}

/* The hive a key object belongs to; NULL when that cannot be told. */
static const void *HiveOfKey(const void *keyBody)
{
    const UCHAR *controlBlock, *hive;
    if (*(const ULONG *)((const UCHAR *)keyBody + KEY_BODY_TYPE) != KEY_BODY_TYPE_KEY) return NULL;
    controlBlock = *(const UCHAR *const *)((const UCHAR *)keyBody + KEY_BODY_CONTROL_BLOCK);
    if (controlBlock == NULL) return NULL;
    hive = *(const UCHAR *const *)(controlBlock + CONTROL_BLOCK_KEY_HIVE);
    return hive != NULL && *(const ULONG *)(hive + HIVE_SIGNATURE) == HIVE_SIGNATURE_VALUE ? hive : NULL;
}

/* A key object's full path, "\REGISTRY\USER\..."; its memory is the caller's to free. */
static NTSTATUS PathOfKey(PVOID keyBody, OBJECT_NAME_INFORMATION **path)
{
    OBJECT_NAME_INFORMATION *name = (OBJECT_NAME_INFORMATION *)ExAllocatePoolWithTag(PAGED_POOL, OBJECT_NAME_LARGEST_BYTES,
                                                                                     UNLOAD_KEY_POOL_TAG);
    ULONG length = 0;
    NTSTATUS status;
    if (name == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    status = ObQueryNameString(keyBody, name, OBJECT_NAME_LARGEST_BYTES, &length);
    if (!NT_SUCCESS(status)) { ExFreePool(name); return status; }
    *path = name;
    return STATUS_SUCCESS;
}

/* The path and the hive of the key a caller names, opened for the kernel and closed again. */
static NTSTATUS FindNamedKey(const OBJECT_ATTRIBUTES *targetKey, CHAR previousMode, OBJECT_NAME_INFORMATION **path,
                             const void **hive)
{
    CAPTURED_ATTRIBUTES captured;
    HANDLE key;
    PVOID keyBody;
    NTSTATUS status = CaptureAttributes(targetKey, previousMode, &captured);

    if (!NT_SUCCESS(status)) return status;
    status = ZwOpenKey(&key, KEY_WRITE_ACCESS, &captured.Attributes);
    ReleaseAttributes(&captured);
    if (!NT_SUCCESS(status)) return status;
    status = ObReferenceObjectByHandle(key, 0, NULL, KERNEL_MODE, &keyBody, NULL);
    ZwClose(key);
    if (!NT_SUCCESS(status)) return status;
    *hive = HiveOfKey(keyBody);
    status = PathOfKey(keyBody, path);
    ObfDereferenceObject(keyBody);
    return status;
}

static void AttributesOfPath(UNICODE_STRING *path, OBJECT_ATTRIBUTES *attributes)
{
    attributes->Length = sizeof(*attributes);
    attributes->RootDirectory = NULL;
    attributes->ObjectName = path;
    attributes->Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes->SecurityDescriptor = NULL;
    attributes->SecurityQualityOfService = NULL;
}

/*----------------------------------------------------------------------------
 * The records. All of this with the records locked.
 *--------------------------------------------------------------------------*/

/* Whether `path` is the record's hive, or -- isInside -- a key anywhere in it. */
static BOOLEAN IsRecordOf(const UNLOAD_RECORD *record, const UNICODE_STRING *path, BOOLEAN isInside)
{
    ULONG rootLength = record->KeyPath.Length / sizeof(WCHAR), length = path->Length / sizeof(WCHAR);
    if (length < rootLength || !ExnWideEqualCaseless(record->KeyPath.Buffer, rootLength, path->Buffer, rootLength)) return FALSE;
    return length == rootLength || (isInside && path->Buffer[rootLength] == L'\\');
}

static UNLOAD_RECORD *FindFrozen(const UNICODE_STRING *path, BOOLEAN isInside)
{
    LIST_ENTRY *entry;
    for (entry = g_records.Flink; entry != &g_records; entry = entry->Flink) {
        UNLOAD_RECORD *record = (UNLOAD_RECORD *)entry;
        if (record->IsFrozen && IsRecordOf(record, path, isInside)) return record;
    }
    return NULL;
}

/* What the delete routine is to look for, after a change of the records. */
static void WatchFrozenHives(void)
{
    LIST_ENTRY *entry;
    LONG watched = 0, frozen = 0;
    BOOLEAN isEveryHiveWatched = FALSE;
    KIRQL formerIrql = KfAcquireSpinLock(&g_watchedLock);

    for (entry = g_records.Flink; entry != &g_records; entry = entry->Flink) {
        const UNLOAD_RECORD *record = (const UNLOAD_RECORD *)entry;
        if (!record->IsFrozen) continue;
        frozen++;
        if (record->Hive == NULL || watched == WATCHED_HIVES) isEveryHiveWatched = TRUE;
        else g_watchedHives[watched++] = record->Hive;
    }
    while (watched < WATCHED_HIVES) g_watchedHives[watched++] = NULL;
    g_isEveryHiveWatched = isEveryHiveWatched;
    g_frozenCount = frozen;
    KfReleaseSpinLock(&g_watchedLock, formerIrql);
}

static BOOLEAN IsHiveWatched(const void *hive)
{
    BOOLEAN isWatched;
    LONG index;
    KIRQL formerIrql = KfAcquireSpinLock(&g_watchedLock);

    isWatched = g_isEveryHiveWatched;
    for (index = 0; !isWatched && hive != NULL && index < WATCHED_HIVES; index++) isWatched = g_watchedHives[index] == hive;
    KfReleaseSpinLock(&g_watchedLock, formerIrql);
    return isWatched;
}

static void RemoveRecord(UNLOAD_RECORD *record)
{
    record->Links.Blink->Flink = record->Links.Flink;
    record->Links.Flink->Blink = record->Links.Blink;
    if (record->Event != NULL) ObfDereferenceObject(record->Event);
    ExFreePool(record);
}

/* The hive at `path` is gone: everybody who waits for it learns it. */
static void CompleteRecordsOf(const UNICODE_STRING *path)
{
    LIST_ENTRY *entry = g_records.Flink;
    while (entry != &g_records) {
        UNLOAD_RECORD *record = (UNLOAD_RECORD *)entry;
        entry = entry->Flink;
        if (!IsRecordOf(record, path, FALSE)) continue;
        if (record->Event != NULL) KeSetEvent(record->Event, 0, FALSE);
        RemoveRecord(record);
    }
    WatchFrozenHives();
}

/* Windows 2000's NtUnloadKey for the kernel, past this file's own rule for it. */
static NTSTATUS UnloadHive(UNICODE_STRING *path)
{
    OBJECT_ATTRIBUTES attributes;
    NTSTATUS status;
    AttributesOfPath(path, &attributes);
    g_unloadingThread = KeGetCurrentThread();
    status = ZwUnloadKey(&attributes);
    g_unloadingThread = NULL;
    return status;
}

/* Whether a hive still has an open key. When Windows 2000 cannot be asked, NtUnloadKey finds out. */
static BOOLEAN HasOpenKeys(UNICODE_STRING *path)
{
    ULONG number = ExnXpServiceNumber(EXN_XP_SERVICE_QUERY_OPEN_SUB_KEYS), openKeys = 0;
    OBJECT_ATTRIBUTES attributes;
    if (number == EXN_SERVICE_NUMBER_UNKNOWN) return FALSE;
    AttributesOfPath(path, &attributes);
    return NT_SUCCESS(ExnInvokeSystemService(number, &attributes, &openKeys)) && openKeys != 0;
}

/* The worker's look at every frozen hive. */
static void UnloadClosedHives(void)
{
    BOOLEAN isAnyUnloaded;
    do {
        LIST_ENTRY *entry;
        isAnyUnloaded = FALSE;
        for (entry = g_records.Flink; entry != &g_records; entry = entry->Flink) {
            UNLOAD_RECORD *record = (UNLOAD_RECORD *)entry;
            NTSTATUS status;
            if (!record->IsFrozen || HasOpenKeys(&record->KeyPath)) continue;
            status = UnloadHive(&record->KeyPath);
            /* Somebody opened a key meanwhile; or there is no memory for it now. */
            if (status == STATUS_CANNOT_DELETE || status == STATUS_INSUFFICIENT_RESOURCES) continue;
            /* Unloaded, or not there any more: the record is over either way. */
            CompleteRecordsOf(&record->KeyPath);
            isAnyUnloaded = TRUE;
            break;                                      /* the list has changed */
        }
    } while (isAnyUnloaded);
}

static void __stdcall UnloadWhenClosed(PVOID context)
{
    LONGLONG rest = FIRST_REST;
    ULONG looks = 0;
    (void)context;

    g_workerThread = KeGetCurrentThread();
    KeSetPriorityThread(g_workerThread, WORKER_PRIORITY);
    for (;;) {
        LONGLONG delay, sleep = -LONGEST_SLEEP;
        BOOLEAN isOver;

        LockRecords();
        UnloadClosedHives();
        isOver = g_frozenCount == 0;
        if (isOver) { g_workerThread = NULL; g_isWorkerThere = FALSE; }
        UnlockRecords();
        if (isOver) return;                             /* the kernel ends the thread */

        if (++looks == LOOKS_IN_A_ROW) {
            delay = -rest;
            KeDelayExecutionThread(KERNEL_MODE, FALSE, &delay);
            looks = 0;
            if (rest < LONGEST_REST) rest *= 2;
        }
        if (KeWaitForSingleObject(&g_keyClosed, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, &sleep) == STATUS_TIMEOUT)
            rest = FIRST_REST;
    }
}

static BOOLEAN StartWorker(void)
{
    OBJECT_ATTRIBUTES attributes;
    HANDLE thread;
    UNICODE_STRING *noName = NULL;

    if (g_isWorkerThere) return TRUE;
    AttributesOfPath(noName, &attributes);
    g_isWorkerThere = TRUE;
    if (!NT_SUCCESS(PsCreateSystemThread(&thread, THREAD_ALL_ACCESS_RIGHTS, &attributes, NULL, NULL, UnloadWhenClosed, NULL))) {
        g_isWorkerThere = FALSE;
        return FALSE;
    }
    ZwClose(thread);
    return TRUE;
}

/* A hive in use is to go when it can. */
static NTSTATUS FreezeHive(const UNICODE_STRING *path, const void *hive, KEVENT *event)
{
    UNLOAD_RECORD *record = (UNLOAD_RECORD *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*record) + path->Length,
                                                                   UNLOAD_KEY_POOL_TAG);
    if (record == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    record->IsFrozen = TRUE;
    record->Event = event;
    record->Hive = hive;
    record->KeyPath.Buffer = (WCHAR *)(record + 1);
    record->KeyPath.Length = record->KeyPath.MaximumLength = path->Length;
    memcpy(record->KeyPath.Buffer, path->Buffer, path->Length);
    record->Links.Flink = &g_records;
    record->Links.Blink = g_records.Blink;
    g_records.Blink->Flink = &record->Links;
    g_records.Blink = &record->Links;
    WatchFrozenHives();
    if (!StartWorker()) {
        record->Event = NULL;                           /* the caller still has it */
        RemoveRecord(record);
        WatchFrozenHives();
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    /* The last key may have been closed since Windows 2000 looked. */
    KeSetEvent(&g_keyClosed, 0, FALSE);
    return STATUS_PENDING;
}

/*----------------------------------------------------------------------------
 * The registry's delete routine for key objects (exntos_regcallback.c).
 *--------------------------------------------------------------------------*/

/* Before the key goes, as long as it can tell its hive. */
const void *ExnHiveOfClosingKey(const void *keyBody)
{
    return HiveOfKey(keyBody);
}

/* After it has gone: does somebody wait for the last key of its hive? Asked now and not before,
   because the hive may have been frozen meanwhile, when this key was still open. The hive itself
   may be gone: it is compared only. */
void ExnKeyOfHiveClosed(const void *hive)
{
    if (g_frozenCount != 0 && KeGetCurrentThread() != g_workerThread && IsHiveWatched(hive)) KeSetEvent(&g_keyClosed, 0, FALSE);
}

/*----------------------------------------------------------------------------
 * What the other services say about a frozen hive.
 *--------------------------------------------------------------------------*/

static NTSTATUS __stdcall EntryUnloadKey(const OBJECT_ATTRIBUTES *targetKey)
{
    CHAR previousMode = ExGetPreviousMode();
    OBJECT_NAME_INFORMATION *path;
    const void *hive;
    NTSTATUS status;

    if (g_records.Flink == &g_records || g_unloadingThread == KeGetCurrentThread() || !HoldsRestorePrivilege(previousMode) ||
        !NT_SUCCESS(FindNamedKey(targetKey, previousMode, &path, &hive)))
        return g_windowsNtUnloadKey(targetKey);

    LockRecords();
    if (FindFrozen(&path->Name, FALSE) != NULL) {
        status = STATUS_TOO_LATE;
    } else {
        status = g_windowsNtUnloadKey(targetKey);
        if (NT_SUCCESS(status)) CompleteRecordsOf(&path->Name);
    }
    UnlockRecords();
    ExFreePool(path);
    return status;
}

static NTSTATUS __stdcall EntryRestoreKey(HANDLE key, HANDLE file, ULONG flags)
{
    CHAR previousMode = ExGetPreviousMode();
    OBJECT_NAME_INFORMATION *path;
    PVOID keyBody;
    BOOLEAN isFrozen = FALSE;

    if (g_frozenCount != 0 && (flags & REG_WHOLE_HIVE_OR_REFRESH) == 0 && HoldsRestorePrivilege(previousMode) &&
        NT_SUCCESS(ObReferenceObjectByHandle(key, 0, NULL, previousMode, &keyBody, NULL))) {
        if (HiveOfKey(keyBody) != NULL && NT_SUCCESS(PathOfKey(keyBody, &path))) {
            LockRecords();
            isFrozen = FindFrozen(&path->Name, TRUE) != NULL;
            UnlockRecords();
            ExFreePool(path);
        }
        ObfDereferenceObject(keyBody);
    }
    return isFrozen ? STATUS_TOO_LATE : g_windowsNtRestoreKey(key, file, flags);
}

/* A file's identity: its volume's device and its number there. */
typedef struct _FILE_IDENTITY { PVOID Device; LONGLONG Number; } FILE_IDENTITY;

static BOOLEAN IdentifyFile(OBJECT_ATTRIBUTES *attributes, FILE_IDENTITY *identity)
{
    IO_STATUS_BLOCK ioStatus;
    HANDLE file;
    PVOID fileObject;
    BOOLEAN isIdentified = FALSE;

    if (!NT_SUCCESS(ZwCreateFile(&file, FILE_READ_ATTRIBUTES_ACCESS | SYNCHRONIZE, attributes, &ioStatus, NULL, 0,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
                                 FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT, NULL, 0)))
        return FALSE;
    if (NT_SUCCESS(ZwQueryInformationFile(file, &ioStatus, &identity->Number, sizeof(identity->Number),
                                          FILE_INTERNAL_INFORMATION_CLASS)) &&
        NT_SUCCESS(ObReferenceObjectByHandle(file, 0, IoFileObjectType, KERNEL_MODE, &fileObject, NULL))) {
        identity->Device = *(PVOID *)((UCHAR *)fileObject + FILE_OBJECT_DEVICE_OBJECT);
        ObfDereferenceObject(fileObject);
        isIdentified = TRUE;
    }
    ZwClose(file);
    return isIdentified;
}

/* Whether the hive at `path` was loaded from the file a caller names: the registry keeps the
   list of the hives' files. */
static BOOLEAN IsFileOfHive(UNICODE_STRING *path, const OBJECT_ATTRIBUTES *sourceFile, CHAR previousMode)
{
    static const WCHAR kHiveListKey[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\hivelist";
    typedef struct { ULONG TitleIndex, Type, DataLength; WCHAR Data[1]; } PARTIAL_VALUE;
    CAPTURED_ATTRIBUTES captured;
    OBJECT_ATTRIBUTES attributes;
    FILE_IDENTITY hiveFile, callersFile;
    UNICODE_STRING hiveFileName;
    PARTIAL_VALUE *value;
    HANDLE hiveList;
    ULONG length = 0;
    BOOLEAN isSame = FALSE;

    value = (PARTIAL_VALUE *)ExAllocatePoolWithTag(PAGED_POOL, OBJECT_NAME_LARGEST_BYTES, UNLOAD_KEY_POOL_TAG);
    if (value == NULL) return FALSE;
    if (NT_SUCCESS(ExnOpenKey(&hiveList, kHiveListKey, KEY_QUERY_VALUE_ACCESS))) {
        if (NT_SUCCESS(ZwQueryValueKey(hiveList, path, KEY_VALUE_PARTIAL_INFORMATION_CLASS, value, OBJECT_NAME_LARGEST_BYTES,
                                       &length)) && value->DataLength > sizeof(WCHAR)) {
            /* The kernel writes more than the name: what follows its NUL does not belong to it. */
            ULONG characters = 0;
            while (characters < value->DataLength / sizeof(WCHAR) && value->Data[characters] != 0) characters++;
            hiveFileName.Buffer = value->Data;
            hiveFileName.Length = hiveFileName.MaximumLength = (USHORT)(characters * sizeof(WCHAR));
            AttributesOfPath(&hiveFileName, &attributes);
            if (IdentifyFile(&attributes, &hiveFile) && NT_SUCCESS(CaptureAttributes(sourceFile, previousMode, &captured))) {
                isSame = IdentifyFile(&captured.Attributes, &callersFile) && callersFile.Device == hiveFile.Device &&
                         callersFile.Number == hiveFile.Number;
                ReleaseAttributes(&captured);
            }
        }
        ZwClose(hiveList);
    }
    ExFreePool(value);
    return isSame;
}

/* Windows 2000 could not load a hive because its file is in use: by the same hive, at the same
   key, and frozen? Then it stays. */
static NTSTATUS KeepFrozenHive(NTSTATUS windowsStatus, const OBJECT_ATTRIBUTES *targetKey, const OBJECT_ATTRIBUTES *sourceFile)
{
    CHAR previousMode = ExGetPreviousMode();
    OBJECT_NAME_INFORMATION *path;
    UNLOAD_RECORD *record;
    const void *hive;

    if (windowsStatus != STATUS_SHARING_VIOLATION || g_frozenCount == 0 ||
        !NT_SUCCESS(FindNamedKey(targetKey, previousMode, &path, &hive)))
        return windowsStatus;
    LockRecords();
    record = FindFrozen(&path->Name, FALSE);
    if (record != NULL && IsFileOfHive(&record->KeyPath, sourceFile, previousMode)) {
        record->IsFrozen = FALSE;
        if (record->Event == NULL) RemoveRecord(record);
        WatchFrozenHives();
        windowsStatus = STATUS_SUCCESS;
    }
    UnlockRecords();
    ExFreePool(path);
    /* The thread has nothing to wait for, perhaps. */
    if (windowsStatus == STATUS_SUCCESS) KeSetEvent(&g_keyClosed, 0, FALSE);
    return windowsStatus;
}

static NTSTATUS __stdcall EntryLoadKey(const OBJECT_ATTRIBUTES *targetKey, const OBJECT_ATTRIBUTES *sourceFile)
{
    return KeepFrozenHive(g_windowsNtLoadKey(targetKey, sourceFile), targetKey, sourceFile);
}

static NTSTATUS __stdcall EntryLoadKey2(const OBJECT_ATTRIBUTES *targetKey, const OBJECT_ATTRIBUTES *sourceFile, ULONG flags)
{
    return KeepFrozenHive(g_windowsNtLoadKey2(targetKey, sourceFile, flags), targetKey, sourceFile);
}

static void ReplaceService(PVOID *serviceTable, ULONG number, PVOID volatile *windowsRoutine, PVOID routine)
{
    if (number == EXN_SERVICE_NUMBER_UNKNOWN) return;
    *windowsRoutine = serviceTable[number];
    ExnStoreIntoReadOnlyKernelWord((volatile ULONG *)&serviceTable[number], (ULONG)(ULONG_PTR)routine);
}

/* Before the first hive is frozen; with the records locked. */
static BOOLEAN InstallRules(void)
{
    ULONG serviceCount = 0;
    const UCHAR *argumentBytes = NULL;
    PVOID *serviceTable;

    if (g_rulesInstalled) return TRUE;
    if (!ExnWatchClosedKeys()) return FALSE;            /* keeps the driver loaded, too */
    serviceTable = ExnKernelServiceTable(&serviceCount, &argumentBytes);
    ReplaceService(serviceTable, ExnKernelServiceNumberOf(L"ZwUnloadKey", NULL, 1 * sizeof(ULONG)),
                   (PVOID volatile *)&g_windowsNtUnloadKey, (PVOID)EntryUnloadKey);
    ReplaceService(serviceTable, ExnKernelServiceNumberOf(L"ZwLoadKey", NULL, 2 * sizeof(ULONG)),
                   (PVOID volatile *)&g_windowsNtLoadKey, (PVOID)EntryLoadKey);
    ReplaceService(serviceTable, ExnXpServiceNumber(EXN_XP_SERVICE_LOAD_KEY2),
                   (PVOID volatile *)&g_windowsNtLoadKey2, (PVOID)EntryLoadKey2);
    ReplaceService(serviceTable, ExnXpServiceNumber(EXN_XP_SERVICE_RESTORE_KEY),
                   (PVOID volatile *)&g_windowsNtRestoreKey, (PVOID)EntryRestoreKey);
    g_rulesInstalled = TRUE;
    return TRUE;
}

/*----------------------------------------------------------------------------
 * NtUnloadKeyEx.
 *--------------------------------------------------------------------------*/

/* A key that is not there: both systems open it in the way that makes a key, which right below
   \REGISTRY\USER and \REGISTRY\MACHINE nobody may, and find that it is no hive's root.
   Windows 2000's answer is Windows XP's. */
static NTSTATUS UnloadMissingKey(const OBJECT_ATTRIBUTES *targetKey, CHAR previousMode)
{
    CAPTURED_ATTRIBUTES captured;
    NTSTATUS status = CaptureAttributes(targetKey, previousMode, &captured);
    if (!NT_SUCCESS(status)) return status;
    status = ZwUnloadKey(&captured.Attributes);
    ReleaseAttributes(&captured);
    return status;
}

NTSTATUS ExnUnloadKeyEx(const EXNTOS_UNLOAD_KEY_REQUEST *request, CHAR previousMode)
{
    OBJECT_NAME_INFORMATION *path;
    const void *hive;
    PVOID event = NULL;
    NTSTATUS status;

    if (!HoldsRestorePrivilege(previousMode)) return STATUS_PRIVILEGE_NOT_HELD;
    status = FindNamedKey((const OBJECT_ATTRIBUTES *)request->TargetKey, previousMode, &path, &hive);
    if (status == STATUS_OBJECT_NAME_NOT_FOUND)
        return UnloadMissingKey((const OBJECT_ATTRIBUTES *)request->TargetKey, previousMode);
    if (!NT_SUCCESS(status)) return status;
    if (request->Event != NULL) {
        status = ObReferenceObjectByHandle(request->Event, EVENT_MODIFY_STATE_ACCESS, ExEventObjectType, previousMode, &event, NULL);
        if (!NT_SUCCESS(status)) { ExFreePool(path); return status; }
    }

    LockRecords();
    /* Not before: the event may be one that is just being set for another wait of the caller's. */
    if (event != NULL) KeClearEvent((KEVENT *)event);
    if (FindFrozen(&path->Name, FALSE) != NULL) {
        status = STATUS_TOO_LATE;
    } else {
        status = UnloadHive(&path->Name);
        if (NT_SUCCESS(status)) CompleteRecordsOf(&path->Name);         /* a hive that was kept before */
        else if (status == STATUS_CANNOT_DELETE)
            status = InstallRules() ? FreezeHive(&path->Name, hive, (KEVENT *)event) : status;
    }
    UnlockRecords();
    if (status != STATUS_PENDING && event != NULL) ObfDereferenceObject(event);
    ExFreePool(path);
    return status;
}

/* DriverEntry (exntos.c). */
void ExnPrepareLateUnload(void)
{
    KeInitializeMutex(&g_recordsMutex, 0);
    KeInitializeEvent(&g_keyClosed, SYNCHRONIZATION_EVENT, FALSE);
    g_records.Flink = g_records.Blink = &g_records;
}
