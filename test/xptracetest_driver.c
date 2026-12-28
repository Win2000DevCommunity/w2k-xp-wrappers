/*===========================================================================
  xptracetest_driver.c -- XPTRACE.SYS: a driver built for Windows XP
                    (subsystem 5.01) that traces and provides data as such
                    drivers do, for XPTRACE.EXE (test/xptracetest.c):

    - a trace provider registered the way WPP registers one (a provider
      block, WMIREG_FLAG_TRACE_PROVIDER | WMIREG_FLAG_CALLBACK): when a session
      enables it, it asks for the session's handle, level and flags with
      WmiQueryTraceInformation, and writes messages with WmiTraceMessage on
      request;
    - a data provider (WMIREG_FLAG_CALLBACK alone) with a data block of three
      instances that can be read, set and have a method, and an event;
    - Windows XP's kernel routines for the consumer's side, called for that
      data block: IoWMIOpenBlock, IoWMIQueryAllData, IoWMIQuerySingleInstance,
      IoWMISetSingleInstance, IoWMISetSingleItem, IoWMIExecuteMethod and the
      two ...Multiple; and those for a trace session: WmiQueryTrace,
      WmiFlushTrace, WmiGetClock.

  The driver imports Windows XP's names, so that it loads on Windows 2000 only
  when ExNtos.sys has published them.
===========================================================================*/
#include "exntos.h"
#include "xptracetest.h"

#define WMIREG_ACTION_REGISTER          1UL
#define WMIREG_ACTION_DEREGISTER        2UL
#define WMIREG_FLAG_TRACE_PROVIDER      0x00010000UL
#define WMIREG_FLAG_CALLBACK            0x80000000UL
#define WMIREG_FLAG_INSTANCE_BASENAME   0x00000008UL
#define WMIREG_FLAG_EVENT_ONLY_GUID     0x00000040UL
#define WMIREG_FLAG_TRACE_CONTROL_GUID  0x00001000UL
#define WMIREG_FLAG_TRACED_GUID         0x00080000UL

/* The minor functions, a provider's action codes. */
#define ACTION_QUERY_ALL_DATA           0x00
#define ACTION_QUERY_SINGLE_INSTANCE    0x01
#define ACTION_CHANGE_SINGLE_INSTANCE   0x02
#define ACTION_CHANGE_SINGLE_ITEM       0x03
#define ACTION_ENABLE_EVENTS            0x04
#define ACTION_DISABLE_EVENTS           0x05
#define ACTION_REGINFO                  0x08
#define ACTION_EXECUTE_METHOD           0x09
#define ACTION_REGINFO_EX               0x0B

#define PROBE_STATUS_BUFFER_TOO_SMALL       ((NTSTATUS)0xC0000023L)
#define PROBE_STATUS_INVALID_DEVICE_REQUEST ((NTSTATUS)0xC0000010L)
#define PROBE_STATUS_WMI_GUID_NOT_FOUND     ((NTSTATUS)0xC0000295L)
#define PROBE_STATUS_WMI_INSTANCE_NOT_FOUND ((NTSTATUS)0xC0000296L)
#define PROBE_STATUS_WMI_ITEMID_NOT_FOUND   ((NTSTATUS)0xC0000297L)
#define PROBE_DISPATCH_LEVEL                2

typedef struct _PROBE_GUID { ULONG Data1; USHORT Data2, Data3; UCHAR Data4[8]; } PROBE_GUID;
static const PROBE_GUID kControlGuid = XPTRACE_CONTROL_GUID;
static const PROBE_GUID kMessageGuid = XPTRACE_MESSAGE_GUID;
static const PROBE_GUID kDataGuid = XPTRACE_DATA_GUID;
static const PROBE_GUID kEventGuid = XPTRACE_EVENT_GUID;

/* wmistr.h's structures. */
typedef struct _PROBE_WNODE_HEADER {
    ULONG      BufferSize, ProviderId;
    ULONGLONG  HistoricalContext;
    ULONGLONG  TimeStamp;
    PROBE_GUID Guid;
    ULONG      ClientContext, Flags;
} PROBE_WNODE_HEADER;
#define NODE_FLAG_ALL_DATA              0x00000001UL
#define NODE_FLAG_SINGLE_INSTANCE       0x00000002UL
#define NODE_FLAG_EVENT_ITEM            0x00000008UL
#define NODE_FLAG_FIXED_INSTANCE_SIZE   0x00000010UL
#define NODE_FLAG_TOO_SMALL             0x00000020UL
#define NODE_FLAG_STATIC_INSTANCE_NAMES 0x00000080UL
typedef struct _PROBE_WNODE_TOO_SMALL { PROBE_WNODE_HEADER Header; ULONG SizeNeeded; ULONG Padding; } PROBE_WNODE_TOO_SMALL;
typedef struct _PROBE_WNODE_ALL_DATA {
    PROBE_WNODE_HEADER Header;
    ULONG DataBlockOffset, InstanceCount, OffsetInstanceNameOffsets, FixedInstanceSize;
} PROBE_WNODE_ALL_DATA;
typedef struct _PROBE_WNODE_SINGLE_INSTANCE {
    PROBE_WNODE_HEADER Header;
    ULONG OffsetInstanceName, InstanceIndex, DataBlockOffset, SizeDataBlock;
} PROBE_WNODE_SINGLE_INSTANCE;
typedef struct _PROBE_WNODE_ITEM {              /* WNODE_SINGLE_ITEM, WNODE_METHOD_ITEM        */
    PROBE_WNODE_HEADER Header;
    ULONG OffsetInstanceName, InstanceIndex, Id, DataBlockOffset, SizeDataBlock;
} PROBE_WNODE_ITEM;
typedef struct _PROBE_REGGUID { PROBE_GUID Guid; ULONG Flags, InstanceCount, InstanceInfo; } PROBE_REGGUID;
typedef struct _PROBE_REGINFO {
    ULONG BufferSize, NextWmiRegInfo, RegistryPath, MofResourceName, GuidCount;
    PROBE_REGGUID Guids[2];
} PROBE_REGINFO;

/* Windows XP's WMIENTRY, and a provider block. */
typedef NTSTATUS (__stdcall *PROBE_WMIENTRY)(UCHAR actionCode, PVOID dataPath, ULONG bufferSize, PVOID buffer,
                                             PVOID context, ULONG *size);
typedef struct _PROBE_PROVIDER { PROBE_WMIENTRY Callback; ULONG Reserved[7]; } PROBE_PROVIDER;

__declspec(dllimport) NTSTATUS __stdcall IoWMIRegistrationControl(PVOID deviceObject, ULONG action);
__declspec(dllimport) NTSTATUS __stdcall IoCreateSymbolicLink(UNICODE_STRING *link, UNICODE_STRING *target);
__declspec(dllimport) NTSTATUS __stdcall IoDeleteSymbolicLink(UNICODE_STRING *link);
/* Windows XP's, under test. */
#define TRACE_MESSAGE_SEQUENCE              1UL
#define TRACE_MESSAGE_GUID                  2UL
#define TRACE_MESSAGE_TIMESTAMP             8UL
#define TRACE_MESSAGE_SYSTEMINFO            32UL
#define TRACE_HANDLE_CLASS_                 1UL
#define TRACE_ENABLE_FLAGS_CLASS_           2UL
#define TRACE_ENABLE_LEVEL_CLASS_           3UL
__declspec(dllimport) NTSTATUS __cdecl    WmiTraceMessage(ULONGLONG loggerHandle, ULONG messageFlags, const PROBE_GUID *messageGuid,
                                                          USHORT messageNumber, ...);
__declspec(dllimport) NTSTATUS __stdcall  WmiQueryTraceInformation(ULONG informationClass, PVOID information, ULONG length,
                                                                   ULONG *returnLength, PVOID buffer);
__declspec(dllimport) NTSTATUS __stdcall  WmiQueryTrace(PVOID loggerInformation);
__declspec(dllimport) NTSTATUS __stdcall  WmiFlushTrace(PVOID loggerInformation);
__declspec(dllimport) LONGLONG __fastcall WmiGetClock(int clockType, PVOID context);
__declspec(dllimport) NTSTATUS __stdcall  IoWMIOpenBlock(const PROBE_GUID *guid, ULONG desiredAccess, PVOID *dataBlockObject);
__declspec(dllimport) NTSTATUS __stdcall  IoWMIQueryAllData(PVOID dataBlockObject, ULONG *inOutBufferSize, PVOID outBuffer);
__declspec(dllimport) NTSTATUS __stdcall  IoWMIQueryAllDataMultiple(PVOID *dataBlockObjectList, ULONG objectCount,
                                                                    ULONG *inOutBufferSize, PVOID outBuffer);
__declspec(dllimport) NTSTATUS __stdcall  IoWMIQuerySingleInstance(PVOID dataBlockObject, UNICODE_STRING *instanceName,
                                                                   ULONG *inOutBufferSize, PVOID outBuffer);
__declspec(dllimport) NTSTATUS __stdcall  IoWMIQuerySingleInstanceMultiple(PVOID *dataBlockObjectList, UNICODE_STRING *instanceNames,
                                                                           ULONG objectCount, ULONG *inOutBufferSize, PVOID outBuffer);
__declspec(dllimport) NTSTATUS __stdcall  IoWMISetSingleInstance(PVOID dataBlockObject, UNICODE_STRING *instanceName, ULONG version,
                                                                 ULONG valueBufferSize, PVOID valueBuffer);
__declspec(dllimport) NTSTATUS __stdcall  IoWMISetSingleItem(PVOID dataBlockObject, UNICODE_STRING *instanceName, ULONG dataItemId,
                                                             ULONG version, ULONG valueBufferSize, PVOID valueBuffer);
__declspec(dllimport) PVOID    __stdcall  IoGetRelatedDeviceObject(PVOID fileObject);
__declspec(dllimport) NTSTATUS __stdcall  IoWMIHandleToInstanceName(PVOID dataBlockObject, HANDLE fileHandle, UNICODE_STRING *name);
__declspec(dllimport) NTSTATUS __stdcall  IoWMIDeviceObjectToInstanceName(PVOID dataBlockObject, PVOID deviceObject,
                                                                          UNICODE_STRING *name);
__declspec(dllimport) NTSTATUS __stdcall  IoWMIExecuteMethod(PVOID dataBlockObject, UNICODE_STRING *instanceName, ULONG methodId,
                                                             ULONG inBufferSize, ULONG *outBufferSize, PVOID inOutBuffer);

static WCHAR          g_serviceKeyBuffer[200];
static UNICODE_STRING g_serviceKey;
static PVOID          g_device;
static PROBE_PROVIDER g_traceProvider, g_dataProvider;
static XPTRACE_STATE  g_state;
static XPTRACE_DATA   g_data[XPTRACE_INSTANCES];
static WCHAR          g_baseName[] = L"XpTraceProbe";

/*---------------------------------------------------------------------------
  The registration information of both providers.
---------------------------------------------------------------------------*/
static ULONG PutText(UCHAR *registration, ULONG offset, const WCHAR *text, ULONG bytes)
{
    *(USHORT *)(registration + offset) = (USHORT)bytes;
    memcpy(registration + offset + sizeof(USHORT), text, bytes);
    return offset + sizeof(USHORT) + bytes;
}

static NTSTATUS AnswerRegistration(BOOLEAN isTraceProvider, ULONG bufferSize, PVOID buffer, ULONG *size)
{
    PROBE_REGINFO *info = (PROBE_REGINFO *)buffer;
    ULONG baseNameBytes = sizeof(g_baseName) - sizeof(WCHAR), offset;
    ULONG needed = sizeof(*info) + 2 * sizeof(USHORT) + g_serviceKey.Length + baseNameBytes;
    if (bufferSize < needed) {
        *size = 0;
        if (bufferSize >= sizeof(ULONG)) { *(ULONG *)buffer = needed; *size = sizeof(ULONG); }
        return PROBE_STATUS_BUFFER_TOO_SMALL;
    }
    memset(info, 0, sizeof(*info));
    info->BufferSize = needed;
    info->RegistryPath = sizeof(*info);
    offset = PutText((UCHAR *)buffer, sizeof(*info), g_serviceKey.Buffer, g_serviceKey.Length);
    PutText((UCHAR *)buffer, offset, g_baseName, baseNameBytes);
    if (isTraceProvider) {
        info->GuidCount = 1;
        info->Guids[0].Guid = kControlGuid;
        info->Guids[0].Flags = WMIREG_FLAG_TRACE_CONTROL_GUID | WMIREG_FLAG_TRACED_GUID;
    } else {
        info->GuidCount = 2;
        info->Guids[0].Guid = kDataGuid;
        info->Guids[0].Flags = WMIREG_FLAG_INSTANCE_BASENAME;
        info->Guids[0].InstanceCount = XPTRACE_INSTANCES;
        info->Guids[0].InstanceInfo = offset;
        info->Guids[1].Guid = kEventGuid;
        info->Guids[1].Flags = WMIREG_FLAG_INSTANCE_BASENAME | WMIREG_FLAG_EVENT_ONLY_GUID;
        info->Guids[1].InstanceCount = 1;
        info->Guids[1].InstanceInfo = offset;
    }
    *size = needed;
    return STATUS_SUCCESS;
}

/*---------------------------------------------------------------------------
  The trace provider, as WPP's WppTraceCallback.
---------------------------------------------------------------------------*/
static NTSTATUS __stdcall TraceProviderCallback(UCHAR actionCode, PVOID dataPath, ULONG bufferSize, PVOID buffer,
                                                PVOID context, ULONG *size)
{
    ULONG returned, loggerId = 5;
    ULONGLONG handle = 0;
    (void)dataPath; (void)context;
    *size = 0;
    switch (actionCode) {
    case ACTION_REGINFO:
    case ACTION_REGINFO_EX:
        return AnswerRegistration(TRUE, bufferSize, buffer, size);
    case ACTION_ENABLE_EVENTS:
        if (bufferSize < sizeof(PROBE_WNODE_HEADER)) return PROBE_STATUS_INVALID_DEVICE_REQUEST;
        g_state.LoggerHandle = ((PROBE_WNODE_HEADER *)buffer)->HistoricalContext;
        /* a logger id becomes a handle */
        g_state.HandleStatus = (ULONG)WmiQueryTraceInformation(TRACE_HANDLE_CLASS_, &handle, sizeof(handle), &g_state.HandleBytes,
                                                               &loggerId);
        g_state.HandleOfId = (ULONG)handle;
        g_state.LevelStatus = (ULONG)WmiQueryTraceInformation(TRACE_ENABLE_LEVEL_CLASS_, &g_state.EnableLevel,
                                                              sizeof(g_state.EnableLevel), &returned, buffer);
        g_state.FlagsStatus = (ULONG)WmiQueryTraceInformation(TRACE_ENABLE_FLAGS_CLASS_, &g_state.EnableFlags,
                                                              sizeof(g_state.EnableFlags), &returned, buffer);
        g_state.EnableCalls++;
        return STATUS_SUCCESS;
    case ACTION_DISABLE_EVENTS:
        g_state.LoggerHandle = 0;
        g_state.DisableCalls++;
        return STATUS_SUCCESS;
    default:
        return PROBE_STATUS_INVALID_DEVICE_REQUEST;
    }
}

/*---------------------------------------------------------------------------
  The data provider.
---------------------------------------------------------------------------*/
static BOOLEAN SameGuid(const PROBE_GUID *first, const PROBE_GUID *second)
{
    const ULONG *left = (const ULONG *)first, *right = (const ULONG *)second;
    return left[0] == right[0] && left[1] == right[1] && left[2] == right[2] && left[3] == right[3];
}

/* An answer that does not fit: the size it needs. */
static NTSTATUS AnswerTooSmall(ULONG needed, ULONG bufferSize, PVOID buffer, ULONG *size)
{
    PROBE_WNODE_TOO_SMALL *node = (PROBE_WNODE_TOO_SMALL *)buffer;
    if (bufferSize < sizeof(*node)) { *size = 0; return PROBE_STATUS_BUFFER_TOO_SMALL; }
    node->Header.BufferSize = sizeof(*node);
    node->Header.Flags = NODE_FLAG_TOO_SMALL;
    node->SizeNeeded = needed;
    *size = sizeof(*node);
    return STATUS_SUCCESS;
}

static NTSTATUS QueryAllData(ULONG bufferSize, PVOID buffer, ULONG *size)
{
    PROBE_WNODE_ALL_DATA *node = (PROBE_WNODE_ALL_DATA *)buffer;
    ULONG dataOffset = (sizeof(*node) + 7) & ~7u, needed = dataOffset + sizeof(g_data);
    if (bufferSize < needed) return AnswerTooSmall(needed, bufferSize, buffer, size);
    node->Header.BufferSize = needed;
    node->Header.Flags |= NODE_FLAG_FIXED_INSTANCE_SIZE;
    KeQuerySystemTime((LONGLONG *)&node->Header.TimeStamp);
    node->DataBlockOffset = dataOffset;
    node->InstanceCount = XPTRACE_INSTANCES;
    node->FixedInstanceSize = sizeof(XPTRACE_DATA);
    memcpy((UCHAR *)node + dataOffset, g_data, sizeof(g_data));
    *size = needed;
    return STATUS_SUCCESS;
}

/* Does a request name an instance of this provider? WMI gives the index of a
   static name (they are: a base name and a number); a request with any other
   name goes to every provider without the flag (wmilib.sys answers the same). */
static BOOLEAN NamesInstance(const PROBE_WNODE_HEADER *header, ULONG instanceIndex)
{
    return (header->Flags & NODE_FLAG_STATIC_INSTANCE_NAMES) != 0 && instanceIndex < XPTRACE_INSTANCES;
}

static NTSTATUS QuerySingleInstance(ULONG bufferSize, PVOID buffer, ULONG *size)
{
    PROBE_WNODE_SINGLE_INSTANCE *node = (PROBE_WNODE_SINGLE_INSTANCE *)buffer;
    ULONG needed = node->DataBlockOffset + sizeof(XPTRACE_DATA);
    if (!NamesInstance(&node->Header, node->InstanceIndex)) return PROBE_STATUS_WMI_INSTANCE_NOT_FOUND;
    if (bufferSize < needed) return AnswerTooSmall(needed, bufferSize, buffer, size);
    node->Header.BufferSize = needed;
    KeQuerySystemTime((LONGLONG *)&node->Header.TimeStamp);
    node->SizeDataBlock = sizeof(XPTRACE_DATA);
    memcpy((UCHAR *)node + node->DataBlockOffset, &g_data[node->InstanceIndex], sizeof(XPTRACE_DATA));
    *size = needed;
    return STATUS_SUCCESS;
}

static NTSTATUS ChangeData(UCHAR actionCode, PVOID buffer, ULONG *size)
{
    if (actionCode == ACTION_CHANGE_SINGLE_INSTANCE) {
        PROBE_WNODE_SINGLE_INSTANCE *node = (PROBE_WNODE_SINGLE_INSTANCE *)buffer;
        if (!NamesInstance(&node->Header, node->InstanceIndex) || node->SizeDataBlock != sizeof(XPTRACE_DATA))
            return PROBE_STATUS_WMI_INSTANCE_NOT_FOUND;
        g_data[node->InstanceIndex].Value = ((XPTRACE_DATA *)((UCHAR *)node + node->DataBlockOffset))->Value;
        g_data[node->InstanceIndex].InstancesSet++;
        *size = node->Header.BufferSize;
    } else {
        PROBE_WNODE_ITEM *node = (PROBE_WNODE_ITEM *)buffer;
        if (!NamesInstance(&node->Header, node->InstanceIndex)) return PROBE_STATUS_WMI_INSTANCE_NOT_FOUND;
        if (node->Id != XPTRACE_ITEM_VALUE || node->SizeDataBlock != sizeof(ULONG)) return PROBE_STATUS_WMI_ITEMID_NOT_FOUND;
        g_data[node->InstanceIndex].Value = *(ULONG *)((UCHAR *)node + node->DataBlockOffset);
        g_data[node->InstanceIndex].ItemsSet++;
        *size = node->Header.BufferSize;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS ExecuteMethod(ULONG bufferSize, PVOID buffer, ULONG *size)
{
    PROBE_WNODE_ITEM *node = (PROBE_WNODE_ITEM *)buffer;
    ULONG needed = node->DataBlockOffset + sizeof(XPTRACE_METHOD);
    XPTRACE_METHOD *method = (XPTRACE_METHOD *)((UCHAR *)node + node->DataBlockOffset);
    if (!NamesInstance(&node->Header, node->InstanceIndex)) return PROBE_STATUS_WMI_INSTANCE_NOT_FOUND;
    if (node->Id != XPTRACE_METHOD_SUM || node->SizeDataBlock < 2 * sizeof(ULONG)) return PROBE_STATUS_WMI_ITEMID_NOT_FOUND;
    if (bufferSize < needed) return AnswerTooSmall(needed, bufferSize, buffer, size);
    method->Sum = method->First + method->Second + node->InstanceIndex;
    node->SizeDataBlock = sizeof(XPTRACE_METHOD);
    node->Header.BufferSize = needed;
    *size = needed;
    return STATUS_SUCCESS;
}

static NTSTATUS __stdcall DataProviderCallback(UCHAR actionCode, PVOID dataPath, ULONG bufferSize, PVOID buffer,
                                               PVOID context, ULONG *size)
{
    (void)context;
    *size = 0;
    if (actionCode == ACTION_REGINFO || actionCode == ACTION_REGINFO_EX)
        return AnswerRegistration(FALSE, bufferSize, buffer, size);
    if (actionCode == ACTION_ENABLE_EVENTS || actionCode == ACTION_DISABLE_EVENTS) return STATUS_SUCCESS;
    if (dataPath == NULL || !SameGuid((const PROBE_GUID *)dataPath, &kDataGuid)) return PROBE_STATUS_WMI_GUID_NOT_FOUND;
    switch (actionCode) {
    case ACTION_QUERY_ALL_DATA:         return QueryAllData(bufferSize, buffer, size);
    case ACTION_QUERY_SINGLE_INSTANCE:  return QuerySingleInstance(bufferSize, buffer, size);
    case ACTION_CHANGE_SINGLE_INSTANCE:
    case ACTION_CHANGE_SINGLE_ITEM:     return ChangeData(actionCode, buffer, size);
    case ACTION_EXECUTE_METHOD:         return ExecuteMethod(bufferSize, buffer, size);
    default:                            return PROBE_STATUS_INVALID_DEVICE_REQUEST;
    }
}

/*---------------------------------------------------------------------------
  The requests of XPTRACE.EXE.
---------------------------------------------------------------------------*/
static void AddResult(XPTRACE_RESULTS *results, const char *name, NTSTATUS status, ULONG value)
{
    XPTRACE_RESULT *result;
    ULONG index;
    if (results->Count == XPTRACE_RESULTS_AT_MOST) return;
    result = &results->Results[results->Count++];
    for (index = 0; index + 1 < XPTRACE_NAME_CHARACTERS && name[index] != 0; index++) result->Name[index] = name[index];
    for (; index < XPTRACE_NAME_CHARACTERS; index++) result->Name[index] = 0;
    result->Status = (ULONG)status;
    result->Value = value;
}

static void EmitMessages(XPTRACE_EMIT *request)
{
    ULONG index, bytes = request->DataBytes < 256 ? request->DataBytes : 256, count = request->Count;
    ULONGLONG logger = g_state.LoggerHandle;
    UCHAR content[256];
    KIRQL irql = 0;
    request->Written = 0;
    request->LastFailure = 0;
    if (request->AtDispatchLevel) irql = KfRaiseIrql(PROBE_DISPATCH_LEVEL);
    for (index = 0; index < count; index++) {
        NTSTATUS status;
        memset(content, (UCHAR)index, bytes);
        status = bytes != 0
                 ? WmiTraceMessage(logger, TRACE_MESSAGE_SEQUENCE | TRACE_MESSAGE_GUID | TRACE_MESSAGE_TIMESTAMP |
                                           TRACE_MESSAGE_SYSTEMINFO, &kMessageGuid, (USHORT)(request->FirstNumber + index % 16),
                                   &index, sizeof(index), content, bytes, NULL)
                 : WmiTraceMessage(logger, TRACE_MESSAGE_SEQUENCE | TRACE_MESSAGE_GUID | TRACE_MESSAGE_TIMESTAMP |
                                           TRACE_MESSAGE_SYSTEMINFO, &kMessageGuid, (USHORT)(request->FirstNumber + index % 16),
                                   &index, sizeof(index), NULL);
        if (NT_SUCCESS(status)) request->Written++;
        else request->LastFailure = (ULONG)status;
    }
    if (request->AtDispatchLevel) KfLowerIrql(irql);
}

/* The Value of an instance in a WNODE_SINGLE_INSTANCE. */
static ULONG ValueInNode(const void *buffer)
{
    const PROBE_WNODE_SINGLE_INSTANCE *node = (const PROBE_WNODE_SINGLE_INSTANCE *)buffer;
    return ((const XPTRACE_DATA *)((const UCHAR *)node + node->DataBlockOffset))->Value;
}

#define CONSUME_BUFFER_BYTES 4096
#define PROBE_POOL_TAG       0x62725058UL               /* "XPrb" */
#define WMI_ALL_RIGHTS       0x00000013UL               /* query, set, execute                      */

static void Consume(const XPTRACE_INSTANCE_NAMES *input, XPTRACE_RESULTS *results)
{
    static XPTRACE_INSTANCE_NAMES characters;           /* the results take the input's place       */
    UCHAR *buffer = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL, CONSUME_BUFFER_BYTES, PROBE_POOL_TAG);
    UNICODE_STRING names[XPTRACE_INSTANCES], unknown;
    PVOID block = NULL, blocks[2];
    XPTRACE_DATA data;
    XPTRACE_METHOD *method;
    ULONG size, value, index, chained;
    NTSTATUS status;

    memcpy(&characters, input, sizeof(characters));
    for (index = 0; index < XPTRACE_INSTANCES; index++) {
        characters.Names[index][XPTRACE_INSTANCE_NAME_CHARACTERS - 1] = 0;
        RtlInitUnicodeString(&names[index], characters.Names[index]);
    }
    results->Count = 0;
    if (buffer == NULL) { AddResult(results, "no-memory", STATUS_INSUFFICIENT_RESOURCES, 0); return; }
    status = IoWMIOpenBlock(&kDataGuid, WMI_ALL_RIGHTS, &block);
    AddResult(results, "IoWMIOpenBlock", status, 0);
    if (NT_SUCCESS(status)) {
        size = 0;
        status = IoWMIQueryAllData(block, &size, NULL);
        AddResult(results, "IoWMIQueryAllData-size", status, size != 0);
        size = CONSUME_BUFFER_BYTES;
        status = IoWMIQueryAllData(block, &size, buffer);
        AddResult(results, "IoWMIQueryAllData", status, NT_SUCCESS(status) ? ((PROBE_WNODE_ALL_DATA *)buffer)->InstanceCount : 0);
        if (NT_SUCCESS(status)) {
            AddResult(results, "IoWMIQueryAllData-names", status, ((PROBE_WNODE_ALL_DATA *)buffer)->OffsetInstanceNameOffsets != 0);
            AddResult(results, "IoWMIQueryAllData-flags", status, ((PROBE_WNODE_ALL_DATA *)buffer)->Header.Flags);
            RtlInitUnicodeString(&unknown, L"no such instance");
            size = 0;
            status = IoWMIQuerySingleInstance(block, &names[1], &size, NULL);
            AddResult(results, "QuerySingleInstance-size", status, size != 0);
            size = CONSUME_BUFFER_BYTES;
            status = IoWMIQuerySingleInstance(block, &names[1], &size, buffer);
            AddResult(results, "QuerySingleInstance", status, NT_SUCCESS(status) ? ValueInNode(buffer) : 0);
            size = CONSUME_BUFFER_BYTES;
            status = IoWMIQuerySingleInstance(block, &unknown, &size, buffer);
            AddResult(results, "QuerySingleInstance-unknown", status, 0);

            memset(&data, 0, sizeof(data));
            data.Value = 0xABCD;
            status = IoWMISetSingleInstance(block, &names[2], 1, sizeof(data), &data);
            AddResult(results, "SetSingleInstance", status, g_data[2].Value);
            value = 0x77;
            status = IoWMISetSingleItem(block, &names[0], XPTRACE_ITEM_VALUE, 1, sizeof(value), &value);
            AddResult(results, "SetSingleItem", status, g_data[0].Value);
            status = IoWMISetSingleItem(block, &names[0], 9, 1, sizeof(value), &value);
            AddResult(results, "SetSingleItem-unknown", status, g_data[0].Value);

            method = (XPTRACE_METHOD *)buffer;
            method->First = 40; method->Second = 2; method->Sum = 0;
            size = sizeof(*method);
            status = IoWMIExecuteMethod(block, &names[1], XPTRACE_METHOD_SUM, 2 * sizeof(ULONG), &size, method);
            AddResult(results, "ExecuteMethod", status, method->Sum);
            AddResult(results, "ExecuteMethod-size", status, size);
            method->First = 1; method->Second = 1;
            size = 4;
            status = IoWMIExecuteMethod(block, &names[1], XPTRACE_METHOD_SUM, 2 * sizeof(ULONG), &size, method);
            AddResult(results, "ExecuteMethod-small", status, size);

            blocks[0] = blocks[1] = block;
            size = CONSUME_BUFFER_BYTES;
            status = IoWMIQueryAllDataMultiple(blocks, 2, &size, buffer);
            AddResult(results, "QueryAllDataMultiple", status, size);
            for (index = 0, chained = 0; NT_SUCCESS(status); chained++) {
                ULONG linkage = ((ULONG *)(buffer + index))[3];
                if (linkage == 0) { chained++; break; }
                index += linkage;
            }
            AddResult(results, "QueryAllDataMultiple-nodes", status, chained);
            size = 0x60;
            status = IoWMIQueryAllDataMultiple(blocks, 2, &size, buffer);
            AddResult(results, "QueryAllDataMultiple-small", status, size);
            size = CONSUME_BUFFER_BYTES;
            status = IoWMIQuerySingleInstanceMultiple(blocks, names, 2, &size, buffer);
            AddResult(results, "QuerySingleMultiple", status, size);
            if (NT_SUCCESS(status)) {
                ULONG linkage = ((ULONG *)buffer)[3];
                AddResult(results, "QuerySingleMultiple-first", status, ValueInNode(buffer));
                AddResult(results, "QuerySingleMultiple-second", status, linkage != 0 ? ValueInNode(buffer + linkage) : 0);
            }
            for (index = 0; index < XPTRACE_INSTANCES; index++) {
                AddResult(results, "instances-set", STATUS_SUCCESS, g_data[index].InstancesSet);
                AddResult(results, "items-set", STATUS_SUCCESS, g_data[index].ItemsSet);
            }
        }
        ObfDereferenceObject(block);
    }
    status = IoWMIOpenBlock(&kMessageGuid, WMI_ALL_RIGHTS, &block);
    AddResult(results, "IoWMIOpenBlock-unknown", status, 0);
    if (NT_SUCCESS(status)) {
        size = CONSUME_BUFFER_BYTES;
        status = IoWMIQueryAllData(block, &size, buffer);
        AddResult(results, "IoWMIQueryAllData-unknown", status, 0);
        ObfDereferenceObject(block);
    }
    ExFreePool(buffer);
}

/* A name the kernel allocated, taken over into `name` and freed. */
static void TakeName(WCHAR *name, UNICODE_STRING *kernelName)
{
    ULONG index, characters = kernelName->Length / sizeof(WCHAR);
    if (characters > XPTRACE_DEVICE_NAME_CHARACTERS - 1) characters = XPTRACE_DEVICE_NAME_CHARACTERS - 1;
    for (index = 0; index < characters; index++) name[index] = kernelName->Buffer[index];
    name[characters] = 0;
    ExFreePool(kernelName->Buffer);
}

static void NameDevice(XPTRACE_NAME *question)
{
    PVOID block, fileObject;
    UNICODE_STRING name;
    question->HandleName[0] = question->DeviceName[0] = 0;
    question->HandleStatus = question->DeviceStatus = 0xFFFFFFFFUL;
    question->OpenStatus = (ULONG)IoWMIOpenBlock((const PROBE_GUID *)question->BlockGuid, WMI_ALL_RIGHTS, &block);
    if (!NT_SUCCESS((NTSTATUS)question->OpenStatus)) return;
    question->HandleStatus = (ULONG)IoWMIHandleToInstanceName(block, (HANDLE)(ULONG_PTR)question->FileHandle, &name);
    if (NT_SUCCESS((NTSTATUS)question->HandleStatus)) TakeName(question->HandleName, &name);
    question->DeviceStatus = (ULONG)ObReferenceObjectByHandle((HANDLE)(ULONG_PTR)question->FileHandle, 0, NULL, 0, &fileObject, NULL);
    if (NT_SUCCESS((NTSTATUS)question->DeviceStatus)) {
        question->DeviceStatus = (ULONG)IoWMIDeviceObjectToInstanceName(block, IoGetRelatedDeviceObject(fileObject), &name);
        if (NT_SUCCESS((NTSTATUS)question->DeviceStatus)) TakeName(question->DeviceName, &name);
        ObfDereferenceObject(fileObject);
    }
    ObfDereferenceObject(block);
}

/* WMI_LOGGER_INFORMATION's fields this test reads (x86; Windows 2000's has
   0x88 bytes, Windows XP's 0xA8). */
#define LOGGER_INFORMATION_BYTES        0xA8
#define LOGGER_INFORMATION_HANDLE       0x08
#define LOGGER_INFORMATION_FLAGS        0x2C
#define LOGGER_INFORMATION_WRITTEN      0x64
#define NODE_FLAG_TRACED_GUID           0x00020000UL

static void NameLogger(ULONGLONG handle, ULONG *information)
{
    memset(information, 0, LOGGER_INFORMATION_BYTES);
    information[0] = LOGGER_INFORMATION_BYTES;
    *(ULONGLONG *)((UCHAR *)information + LOGGER_INFORMATION_HANDLE) = handle;
    information[LOGGER_INFORMATION_FLAGS / 4] = NODE_FLAG_TRACED_GUID;
}

static void AskLogger(ULONGLONG handle, XPTRACE_RESULTS *results)
{
    ULONG information[LOGGER_INFORMATION_BYTES / sizeof(ULONG)], written;
    LONGLONG first, second;
    NTSTATUS status;
    results->Count = 0;
    NameLogger(handle, information);
    status = WmiQueryTrace(information);
    written = information[LOGGER_INFORMATION_WRITTEN / 4];
    AddResult(results, "WmiQueryTrace", status, 0);
    NameLogger(handle, information);
    status = WmiFlushTrace(information);
    AddResult(results, "WmiFlushTrace", status, 0);
    AddResult(results, "WmiFlushTrace-wrote", status, information[LOGGER_INFORMATION_WRITTEN / 4] > written);
    information[0] = 0x40;
    status = WmiFlushTrace(information);
    AddResult(results, "WmiFlushTrace-short", status, 0);
    first = WmiGetClock(1, NULL);                       /* WMICT_SYSTEMTIME */
    second = WmiGetClock(1, NULL);
    AddResult(results, "WmiGetClock-system", STATUS_SUCCESS, second >= first && first > 0);
    first = WmiGetClock(2, NULL);                       /* WMICT_PERFCOUNTER */
    second = WmiGetClock(2, NULL);
    AddResult(results, "WmiGetClock-counter", STATUS_SUCCESS, second > first);
}

/* An event of the data provider: one instance with the number as its value. */
static NTSTATUS WriteEvent(ULONG number)
{
    ULONG bytes = ((sizeof(PROBE_WNODE_SINGLE_INSTANCE) + 7) & ~7u) + sizeof(XPTRACE_DATA);
    PROBE_WNODE_SINGLE_INSTANCE *node = (PROBE_WNODE_SINGLE_INSTANCE *)ExAllocatePoolWithTag(NONPAGED_POOL, bytes, PROBE_POOL_TAG);
    XPTRACE_DATA *data;
    NTSTATUS status;
    if (node == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    memset(node, 0, bytes);
    node->Header.BufferSize = bytes;
    node->Header.ProviderId = (ULONG)(ULONG_PTR)&g_dataProvider;    /* IoWMIDeviceObjectToProviderId */
    node->Header.Guid = kEventGuid;
    node->Header.Flags = NODE_FLAG_SINGLE_INSTANCE | NODE_FLAG_EVENT_ITEM | NODE_FLAG_STATIC_INSTANCE_NAMES;
    KeQuerySystemTime((LONGLONG *)&node->Header.TimeStamp);
    node->DataBlockOffset = bytes - sizeof(XPTRACE_DATA);
    node->SizeDataBlock = sizeof(XPTRACE_DATA);
    data = (XPTRACE_DATA *)((UCHAR *)node + node->DataBlockOffset);
    data->Value = number;
    status = IoWMIWriteEvent(node);                     /* WMI frees the block when it takes it */
    if (!NT_SUCCESS(status)) ExFreePool(node);
    return status;
}

static NTSTATUS __stdcall DispatchRequest(PVOID deviceObject, PVOID irp)
{
    UCHAR *request = (UCHAR *)irp, *stack = *(UCHAR **)(request + IRP_CURRENT_STACK_LOCATION);
    PVOID buffer = *(PVOID *)(request + IRP_SYSTEM_BUFFER);
    NTSTATUS status = STATUS_SUCCESS;
    ULONG information = 0;
    (void)deviceObject;
    if (stack[0] == IRP_MJ_DEVICE_CONTROL) {
        ULONG outputLength = *(ULONG *)(stack + 4), inputLength = *(ULONG *)(stack + 8), code = *(ULONG *)(stack + 12);
        status = STATUS_INVALID_PARAMETER;
        if (code == IOCTL_XPTRACE_STATE && outputLength >= sizeof(XPTRACE_STATE)) {
            memcpy(buffer, &g_state, sizeof(g_state));
            information = sizeof(g_state);
            status = STATUS_SUCCESS;
        } else if (code == IOCTL_XPTRACE_EMIT && inputLength >= sizeof(XPTRACE_EMIT) && outputLength >= sizeof(XPTRACE_EMIT)) {
            EmitMessages((XPTRACE_EMIT *)buffer);
            information = sizeof(XPTRACE_EMIT);
            status = STATUS_SUCCESS;
        } else if (code == IOCTL_XPTRACE_CONSUME && inputLength >= sizeof(XPTRACE_INSTANCE_NAMES) &&
                   outputLength >= sizeof(XPTRACE_RESULTS)) {
            Consume((const XPTRACE_INSTANCE_NAMES *)buffer, (XPTRACE_RESULTS *)buffer);
            information = sizeof(XPTRACE_RESULTS);
            status = STATUS_SUCCESS;
        } else if (code == IOCTL_XPTRACE_LOGGER && inputLength >= sizeof(ULONGLONG) && outputLength >= sizeof(XPTRACE_RESULTS)) {
            AskLogger(*(ULONGLONG *)buffer, (XPTRACE_RESULTS *)buffer);
            information = sizeof(XPTRACE_RESULTS);
            status = STATUS_SUCCESS;
        } else if (code == IOCTL_XPTRACE_NAME && inputLength >= sizeof(XPTRACE_NAME) && outputLength >= sizeof(XPTRACE_NAME)) {
            NameDevice((XPTRACE_NAME *)buffer);
            information = sizeof(XPTRACE_NAME);
            status = STATUS_SUCCESS;
        } else if (code == IOCTL_XPTRACE_EVENT && inputLength >= sizeof(ULONG)) {
            status = WriteEvent(*(ULONG *)buffer);
        }
    }
    *(NTSTATUS *)(request + IRP_IO_STATUS_STATUS) = status;
    *(ULONG *)(request + IRP_IO_STATUS_INFORMATION) = information;
    IofCompleteRequest(irp, 0);
    return status;
}

static void InitializeNames(UNICODE_STRING *device, UNICODE_STRING *link)
{
    RtlInitUnicodeString(device, L"\\Device\\XpTraceProbe");
    RtlInitUnicodeString(link, L"\\DosDevices\\XpTraceProbe");
}

static void __stdcall DriverUnload(PVOID driverObject)
{
    UNICODE_STRING device, link;
    (void)driverObject;
    IoWMIRegistrationControl(&g_traceProvider, WMIREG_ACTION_DEREGISTER);
    IoWMIRegistrationControl(&g_dataProvider, WMIREG_ACTION_DEREGISTER);
    InitializeNames(&device, &link);
    IoDeleteSymbolicLink(&link);
    IoDeleteDevice(g_device);
}

NTSTATUS __stdcall DriverEntry(PVOID driverObject, UNICODE_STRING *registryPath)
{
    UCHAR *driver = (UCHAR *)driverObject;
    UNICODE_STRING device, link;
    ULONG copy = registryPath->Length < sizeof(g_serviceKeyBuffer) ? registryPath->Length : sizeof(g_serviceKeyBuffer);
    ULONG index;
    NTSTATUS status;

    memcpy(g_serviceKeyBuffer, registryPath->Buffer, copy);
    g_serviceKey.Buffer = g_serviceKeyBuffer;
    g_serviceKey.Length = g_serviceKey.MaximumLength = (USHORT)copy;
    for (index = 0; index < XPTRACE_INSTANCES; index++) {
        g_data[index].Instance = index;
        g_data[index].Value = XPTRACE_FIRST_VALUE(index);
    }
    InitializeNames(&device, &link);
    status = IoCreateDevice(driverObject, 0, &device, 0x22, 0, FALSE, &g_device);
    if (!NT_SUCCESS(status)) return status;
    status = IoCreateSymbolicLink(&link, &device);
    if (!NT_SUCCESS(status)) { IoDeleteDevice(g_device); return status; }
    ((PVOID *)(driver + DRIVER_OBJECT_MAJOR_FUNCTION))[IRP_MJ_CREATE] = (PVOID)DispatchRequest;
    ((PVOID *)(driver + DRIVER_OBJECT_MAJOR_FUNCTION))[IRP_MJ_CLOSE] = (PVOID)DispatchRequest;
    ((PVOID *)(driver + DRIVER_OBJECT_MAJOR_FUNCTION))[IRP_MJ_DEVICE_CONTROL] = (PVOID)DispatchRequest;
    *(PVOID *)(driver + DRIVER_OBJECT_DRIVER_UNLOAD) = (PVOID)DriverUnload;

    g_traceProvider.Callback = TraceProviderCallback;
    g_dataProvider.Callback = DataProviderCallback;
    g_state.RegisterStatus = (ULONG)IoWMIRegistrationControl(&g_traceProvider, WMIREG_ACTION_REGISTER |
                                                             WMIREG_FLAG_TRACE_PROVIDER | WMIREG_FLAG_CALLBACK);
    g_state.DataRegisterStatus = (ULONG)IoWMIRegistrationControl(&g_dataProvider, WMIREG_ACTION_REGISTER | WMIREG_FLAG_CALLBACK);
    return STATUS_SUCCESS;
}
