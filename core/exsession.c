/*===========================================================================
  exsession.c -- ExCore's record of session changes (logon, logoff, lock,
                 unlock): the channel between ExWinlogon, which sees them in
                 winlogon, and the modules that tell programs about them as
                 Windows XP does (ExAdvapi: SERVICE_CONTROL_SESSIONCHANGE to
                 services; ExUser: WM_WTSSESSION_CHANGE to windows).

  The record and why it exists are described in include/exsession.h.

      ExCoreReportSessionChange   records one event (ExWinlogon)
      ExCoreWatchSessionChanges   calls a module back for every event recorded
                                  after it asked (ExAdvapi, ExUser)

  Everything here goes through ntdll's registry services (NtOpenKey,
  NtQueryValueKey, NtSetValueKey, NtNotifyChangeKey), reached with
  ExCoreGetNtRoutine, so ExCore keeps importing kernel32 alone: it is loaded
  into processes that must not pull advapi32 in.

  The watcher is one thread per process, started by the first module that
  asks; it calls every subscriber, in the order they asked, for each event.
===========================================================================*/
#define EXCORE_BUILD
#include "excore.h"
#include "exsession.h"

__declspec(dllimport) HANDLE WINAPI CreateMutexW(PVOID attributes, BOOL initialOwner, LPCWSTR name);
__declspec(dllimport) BOOL   WINAPI ReleaseMutex(HANDLE mutex);
__declspec(dllimport) DWORD  WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) HANDLE WINAPI CreateEventW(PVOID attributes, BOOL manualReset, BOOL initialState,
                                                 LPCWSTR name);
__declspec(dllimport) HANDLE WINAPI CreateThread(PVOID attributes, SIZE_T stackSize,
                                                 DWORD (WINAPI *start)(PVOID), PVOID parameter,
                                                 DWORD flags, PDWORD threadId);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) VOID   WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) LONG   WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                               LONG comparand);
__declspec(dllimport) LONG   WINAPI InterlockedExchange(LONG volatile *target, LONG value);

/*---------------------------------------------------------------------------
  The native registry interface (ntdll; the same on Windows 2000 and XP).
---------------------------------------------------------------------------*/
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} EXS_COUNTED_STRING;

typedef struct {
    ULONG               Length;
    HANDLE              RootDirectory;
    EXS_COUNTED_STRING *ObjectName;
    ULONG               Attributes;
    PVOID               SecurityDescriptor;
    PVOID               SecurityQualityOfService;
} EXS_OBJECT_ATTRIBUTES;

typedef struct {
    NTSTATUS  Status;
    ULONG_PTR Information;
} EXS_IO_STATUS;

typedef struct {                       /* KEY_VALUE_PARTIAL_INFORMATION */
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    BYTE  Data[sizeof(EXSESSION_EVENT_RECORD)];
} EXS_PARTIAL_VALUE;

typedef NTSTATUS (WINAPI *PFN_NtOpenKey)(HANDLE *key, DWORD access, EXS_OBJECT_ATTRIBUTES *attributes);
typedef NTSTATUS (WINAPI *PFN_NtCreateKey)(HANDLE *key, DWORD access, EXS_OBJECT_ATTRIBUTES *attributes,
                                           ULONG titleIndex, EXS_COUNTED_STRING *keyClass, ULONG options,
                                           ULONG *disposition);
typedef NTSTATUS (WINAPI *PFN_NtQueryValueKey)(HANDLE key, EXS_COUNTED_STRING *valueName, ULONG infoClass,
                                               PVOID information, ULONG length, ULONG *resultLength);
typedef NTSTATUS (WINAPI *PFN_NtSetValueKey)(HANDLE key, EXS_COUNTED_STRING *valueName, ULONG titleIndex,
                                             ULONG type, PVOID data, ULONG dataSize);
typedef NTSTATUS (WINAPI *PFN_NtNotifyChangeKey)(HANDLE key, HANDLE event, PVOID apcRoutine, PVOID apcContext,
                                                 EXS_IO_STATUS *ioStatus, ULONG completionFilter,
                                                 BOOLEAN watchTree, PVOID buffer, ULONG bufferSize,
                                                 BOOLEAN asynchronous);
typedef NTSTATUS (WINAPI *PFN_NtClose)(HANDLE handle);

#define EXS_OBJ_CASE_INSENSITIVE          0x00000040UL
#define EXS_KEY_QUERY_VALUE               0x0001UL
#define EXS_KEY_SET_VALUE                 0x0002UL
#define EXS_KEY_NOTIFY                    0x0010UL
#define EXS_REG_OPTION_NON_VOLATILE       0x00000000UL
#define EXS_REG_DWORD                     4UL
#define EXS_REG_BINARY                    3UL
#define EXS_REG_NOTIFY_CHANGE_LAST_SET    0x00000004UL
#define EXS_KEY_VALUE_PARTIAL_INFORMATION 2UL
#define EXS_STATUS_PENDING                ((NTSTATUS)0x00000103L)
#define EXS_NT_SUCCESS(status)            ((NTSTATUS)(status) >= 0)

#define EXS_WRITER_WAIT_MILLISECONDS      5000UL   /* a reporter never waits longer for another */
#define EXS_KEY_RETRY_MILLISECONDS        2000UL   /* a watcher looks again for a missing record */
#define EXS_MAXIMUM_SUBSCRIBERS           8
#define INFINITE_WAIT                     0xFFFFFFFFUL
#define WAIT_OBJECT_0_                    0UL
#define WAIT_ABANDONED_                   0x80UL

typedef struct {
    PFN_NtOpenKey         OpenKey;
    PFN_NtCreateKey       CreateKey;
    PFN_NtQueryValueKey   QueryValueKey;
    PFN_NtSetValueKey     SetValueKey;
    PFN_NtNotifyChangeKey NotifyChangeKey;
    PFN_NtClose           Close;
} EXS_REGISTRY_SERVICES;

/* ntdll's registry services, or FALSE when one is missing. */
static BOOL GetRegistryServices(EXS_REGISTRY_SERVICES *services)
{
    services->OpenKey         = (PFN_NtOpenKey)ExCoreGetNtRoutine("NtOpenKey");
    services->CreateKey       = (PFN_NtCreateKey)ExCoreGetNtRoutine("NtCreateKey");
    services->QueryValueKey   = (PFN_NtQueryValueKey)ExCoreGetNtRoutine("NtQueryValueKey");
    services->SetValueKey     = (PFN_NtSetValueKey)ExCoreGetNtRoutine("NtSetValueKey");
    services->NotifyChangeKey = (PFN_NtNotifyChangeKey)ExCoreGetNtRoutine("NtNotifyChangeKey");
    services->Close           = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    return services->OpenKey != NULL && services->CreateKey != NULL && services->QueryValueKey != NULL &&
           services->SetValueKey != NULL && services->NotifyChangeKey != NULL && services->Close != NULL;
}

static void SetCountedString(EXS_COUNTED_STRING *counted, WCHAR *text)
{
    USHORT characters = 0;
    while (text[characters] != 0) characters++;
    counted->Buffer = text;
    counted->Length = (USHORT)(characters * sizeof(WCHAR));
    counted->MaximumLength = (USHORT)(counted->Length + sizeof(WCHAR));
}

/* Opens (or, for a reporter, creates) the record's key. */
static HANDLE OpenRecordKey(const EXS_REGISTRY_SERVICES *services, DWORD access, BOOL createWhenMissing)
{
    static WCHAR keyPath[] = EXSESSION_KEY_NT_PATH;
    EXS_COUNTED_STRING keyName;
    EXS_OBJECT_ATTRIBUTES attributes;
    HANDLE key = NULL;
    ULONG disposition;
    NTSTATUS status;

    SetCountedString(&keyName, keyPath);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &keyName;
    attributes.Attributes = EXS_OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor = NULL;          /* the parent's inheritable rights */
    attributes.SecurityQualityOfService = NULL;
    if (createWhenMissing)
        status = services->CreateKey(&key, access, &attributes, 0, NULL, EXS_REG_OPTION_NON_VOLATILE,
                                     &disposition);
    else
        status = services->OpenKey(&key, access, &attributes);
    return EXS_NT_SUCCESS(status) ? key : NULL;
}

/* The value name of an event's slot: "Event00" .. "Event15". */
static void SlotValueName(DWORD sequence, WCHAR *name)
{
    static const WCHAR prefix[] = EXSESSION_EVENT_VALUE_PREFIX;
    DWORD slot = sequence % EXSESSION_EVENT_SLOTS;
    int i;
    for (i = 0; prefix[i] != 0; i++) name[i] = prefix[i];
    name[i++] = (WCHAR)(L'0' + slot / 10);
    name[i++] = (WCHAR)(L'0' + slot % 10);
    name[i] = 0;
}

/* The last event's number (0 when nothing is recorded yet). */
static DWORD ReadSequence(const EXS_REGISTRY_SERVICES *services, HANDLE key)
{
    static WCHAR sequenceName[] = EXSESSION_SEQUENCE_VALUE;
    EXS_COUNTED_STRING valueName;
    EXS_PARTIAL_VALUE value;
    ULONG resultLength = 0;

    SetCountedString(&valueName, sequenceName);
    if (!EXS_NT_SUCCESS(services->QueryValueKey(key, &valueName, EXS_KEY_VALUE_PARTIAL_INFORMATION, &value,
                                                sizeof(value), &resultLength)) ||
        value.Type != EXS_REG_DWORD || value.DataLength != sizeof(DWORD))
        return 0;
    return *(DWORD *)value.Data;
}

/* Event `sequence`, when its slot still holds it. */
static BOOL ReadEvent(const EXS_REGISTRY_SERVICES *services, HANDLE key, DWORD sequence,
                      EXSESSION_EVENT_RECORD *record)
{
    WCHAR slotName[16];
    EXS_COUNTED_STRING valueName;
    EXS_PARTIAL_VALUE value;
    ULONG resultLength = 0;

    SlotValueName(sequence, slotName);
    SetCountedString(&valueName, slotName);
    if (!EXS_NT_SUCCESS(services->QueryValueKey(key, &valueName, EXS_KEY_VALUE_PARTIAL_INFORMATION, &value,
                                                sizeof(value), &resultLength)) ||
        value.Type != EXS_REG_BINARY || value.DataLength != sizeof(EXSESSION_EVENT_RECORD))
        return FALSE;
    *record = *(EXSESSION_EVENT_RECORD *)value.Data;
    return record->Sequence == sequence;
}

/*===========================================================================
  ExCoreReportSessionChange -- records one event (see exsession.h).
===========================================================================*/
EXCORE_API BOOL WINAPI ExCoreReportSessionChange(DWORD eventType, DWORD sessionId)
{
    static WCHAR sequenceName[] = EXSESSION_SEQUENCE_VALUE;
    EXS_REGISTRY_SERVICES services;
    EXSESSION_EVENT_RECORD record;
    EXS_COUNTED_STRING valueName;
    WCHAR slotName[16];
    HANDLE writerMutex, key;
    DWORD waitResult, sequence;
    BOOL recorded = FALSE;

    if (!GetRegistryServices(&services)) return FALSE;
    writerMutex = CreateMutexW(NULL, FALSE, EXSESSION_WRITER_MUTEX_NAME);
    if (writerMutex == NULL) return FALSE;
    waitResult = WaitForSingleObject(writerMutex, EXS_WRITER_WAIT_MILLISECONDS);
    if (waitResult == WAIT_OBJECT_0_ || waitResult == WAIT_ABANDONED_) {
        key = OpenRecordKey(&services, EXS_KEY_QUERY_VALUE | EXS_KEY_SET_VALUE, TRUE);
        if (key != NULL) {
            sequence = ReadSequence(&services, key) + 1;
            if (sequence == 0) sequence = 1;               /* 0 means "nothing recorded" */
            record.Sequence = sequence;
            record.EventType = eventType;
            record.SessionId = sessionId;
            record.Reserved = 0;
            /* The slot first, then the number that makes it visible. */
            SlotValueName(sequence, slotName);
            SetCountedString(&valueName, slotName);
            if (EXS_NT_SUCCESS(services.SetValueKey(key, &valueName, 0, EXS_REG_BINARY, &record,
                                                    sizeof(record)))) {
                SetCountedString(&valueName, sequenceName);
                recorded = EXS_NT_SUCCESS(services.SetValueKey(key, &valueName, 0, EXS_REG_DWORD, &sequence,
                                                               sizeof(sequence)));
            }
            services.Close(key);
        }
        ReleaseMutex(writerMutex);
    }
    CloseHandle(writerMutex);
    return recorded;
}

/*===========================================================================
  ExCoreWatchSessionChanges -- calls `callback` (on the process's watcher
  thread) for every event recorded after this call.
===========================================================================*/
typedef struct {
    EXCORE_SESSION_CHANGE_CALLBACK Callback;
    PVOID                          Context;
} EXS_SUBSCRIBER;

static EXS_SUBSCRIBER g_subscribers[EXS_MAXIMUM_SUBSCRIBERS];
static LONG volatile  g_subscriberCount;
static LONG volatile  g_subscriberLock;         /* 0 free, 1 taken (short sections only) */
static LONG volatile  g_watcherStarted;
static DWORD          g_lastDelivered;          /* the watcher thread's alone once it runs */

static void LockSubscribers(void)
{
    while (InterlockedCompareExchange(&g_subscriberLock, 1, 0) != 0) Sleep(0);
}

static void UnlockSubscribers(void)
{
    InterlockedExchange(&g_subscriberLock, 0);
}

/* Delivers events g_lastDelivered+1 .. the recorded Sequence. */
static void DeliverNewEvents(const EXS_REGISTRY_SERVICES *services, HANDLE key)
{
    EXS_SUBSCRIBER subscribers[EXS_MAXIMUM_SUBSCRIBERS];
    EXSESSION_EVENT_RECORD record;
    DWORD recorded = ReadSequence(services, key);
    DWORD sequence;
    LONG count, i;

    if (recorded == g_lastDelivered) return;
    /* Lagging by more than the slots hold, or a record older than the last
       event delivered (a reinstall restarted the numbering): resume with the
       events the slots still hold. */
    if ((DWORD)(recorded - g_lastDelivered) > EXSESSION_EVENT_SLOTS)
        g_lastDelivered = recorded - EXSESSION_EVENT_SLOTS;

    LockSubscribers();
    count = g_subscriberCount;
    for (i = 0; i < count; i++) subscribers[i] = g_subscribers[i];
    UnlockSubscribers();

    for (sequence = g_lastDelivered + 1; sequence != recorded + 1; sequence++) {
        if (sequence == 0) continue;                    /* never a valid number */
        if (!ReadEvent(services, key, sequence, &record)) continue;   /* overwritten meanwhile */
        for (i = 0; i < count; i++) subscribers[i].Callback(record.EventType, record.SessionId,
                                                            subscribers[i].Context);
    }
    g_lastDelivered = recorded;
}

static DWORD WINAPI SessionChangeWatcher(PVOID unused)
{
    EXS_REGISTRY_SERVICES services;
    EXS_IO_STATUS ioStatus;
    HANDLE key = NULL, changed;
    NTSTATUS status;

    (void)unused;
    if (!GetRegistryServices(&services)) return 0;
    changed = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (changed == NULL) return 0;

    for (;;) {
        if (key == NULL) {
            key = OpenRecordKey(&services, EXS_KEY_QUERY_VALUE | EXS_KEY_NOTIFY, FALSE);
            if (key == NULL) { Sleep(EXS_KEY_RETRY_MILLISECONDS); continue; }   /* not created yet */
        }
        /* Arm the notification first, then read: a change made while the
           events are read wakes the next wait. */
        status = services.NotifyChangeKey(key, changed, NULL, NULL, &ioStatus, EXS_REG_NOTIFY_CHANGE_LAST_SET,
                                          FALSE, NULL, 0, TRUE);
        if (!EXS_NT_SUCCESS(status)) {                  /* the key went away: open it again */
            services.Close(key);
            key = NULL;
            Sleep(EXS_KEY_RETRY_MILLISECONDS);
            continue;
        }
        DeliverNewEvents(&services, key);
        if (status == EXS_STATUS_PENDING) WaitForSingleObject(changed, INFINITE_WAIT);
    }
}

EXCORE_API BOOL WINAPI ExCoreWatchSessionChanges(EXCORE_SESSION_CHANGE_CALLBACK callback, PVOID context)
{
    EXS_REGISTRY_SERVICES services;
    HANDLE key, thread;
    DWORD threadId;
    BOOL added = FALSE;

    if (callback == NULL) return FALSE;
    LockSubscribers();
    if (g_subscriberCount < EXS_MAXIMUM_SUBSCRIBERS) {
        g_subscribers[g_subscriberCount].Callback = callback;
        g_subscribers[g_subscriberCount].Context = context;
        g_subscriberCount++;
        added = TRUE;
    }
    UnlockSubscribers();
    if (!added) return FALSE;

    if (InterlockedCompareExchange(&g_watcherStarted, 1, 0) == 0) {
        /* The first subscriber: events from now on. */
        if (GetRegistryServices(&services)) {
            key = OpenRecordKey(&services, EXS_KEY_QUERY_VALUE, FALSE);
            if (key != NULL) {
                g_lastDelivered = ReadSequence(&services, key);
                services.Close(key);
            }
        }
        thread = CreateThread(NULL, 0, SessionChangeWatcher, NULL, 0, &threadId);
        if (thread == NULL) {
            InterlockedExchange(&g_watcherStarted, 0);
            return FALSE;
        }
        CloseHandle(thread);
    }
    return TRUE;
}
