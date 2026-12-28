/*============================================================================
 * exntos_wmiquery.c -- Windows XP's kernel-mode WMI routines for one instance
 *                      of a data block, and for several blocks at once:
 *                        IoWMIQuerySingleInstance, IoWMISetSingleInstance,
 *                        IoWMISetSingleItem, IoWMIExecuteMethod,
 *                        IoWMIQueryAllDataMultiple,
 *                        IoWMIQuerySingleInstanceMultiple,
 *                        IoWMIDeviceObjectToInstanceName,
 *                        IoWMIHandleToInstanceName
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its public symbols)
 * ---------------------------------------------------------------------------
 * Every routine takes the data block objects IoWMIOpenBlock gives out
 * (exntos_wmi.c) and names an instance as the block's provider registered it.
 *
 * The four on one instance build a WNODE -- a WNODE_SINGLE_INSTANCE, a
 *   WNODE_SINGLE_ITEM or a WNODE_METHOD_ITEM -- and send it to the provider
 *   as the WMI request for the operation. The query returns the WNODE with
 *   the data; a buffer smaller than the WNODE with the name alone, or NULL,
 *   is replaced by the routine's own, and the answer is
 *   STATUS_BUFFER_TOO_SMALL with the size needed. The method returns its
 *   output alone; when it does not fit, STATUS_BUFFER_TOO_SMALL and the size
 *   rounded up to 8.
 * The two for several blocks chain the answers through WNODE_HEADER.Linkage,
 *   each on an 8-byte boundary. A block that gives no answer is left out.
 *   When the chain does not fit, the status is STATUS_BUFFER_TOO_SMALL and the
 *   size that of all of them.
 * The two about names answer "<device instance path>_<n>", the name under
 *   which the block's provider -- WMI names a Plug and Play device's instances
 *   by its path -- registered the device's instance.
 *
 * ON WINDOWS 2000
 * ---------------
 * The providers are asked by the WMI service, which the bridge reaches
 * (include/exwmibridge.h): the same operation through advapi32's
 * WmiQuerySingleInstance, WmiSetSingleInstance, WmiSetSingleItem and
 * WmiExecuteMethod. The chains are put together here.
 *
 * A device's instance path is read from the registry: the device's parameters
 * key, which IoOpenDeviceRegistryKey opens, lies in its instance key
 * (...\Enum\<device instance path>\Device Parameters), and the key tells its
 * own name. The number behind it is that of the instance the block has under
 * this path: the block's instances are looked through.
 *
 * All of it is for PASSIVE_LEVEL, as on Windows XP.
 *============================================================================*/
#include "exntos.h"
#include "exwmibridge.h"

#define STATUS_BUFFER_TOO_SMALL         ((NTSTATUS)0xC0000023L)
#define STATUS_NOT_SUPPORTED            ((NTSTATUS)0xC00000BBL)
#define STATUS_WMI_INSTANCE_NOT_FOUND   ((NTSTATUS)0xC0000296L)
#define STATUS_PENDING                  ((NTSTATUS)0x00000103L)
#define STATUS_OBJECT_NAME_NOT_FOUND    ((NTSTATUS)0xC0000034L)
#define STATUS_WMI_GUID_NOT_FOUND       ((NTSTATUS)0xC0000295L)

/* WNODE_HEADER and the WNODEs behind it (wmistr.h, x86). */
#define WNODE_BUFFER_SIZE               0x00
#define WNODE_LINKAGE                   0x0C    /* offset to the next WNODE, 0: none     */
#define WNODE_FLAGS                     0x2C
#define WNODE_HEADER_BYTES              0x30
#define WNODE_FLAG_TOO_SMALL            0x00000020UL
#define WNODE_FLAG_INTERNAL             0x00000100UL
/* WNODE_TOO_SMALL: the header and the size needed. */
#define TOO_SMALL_SIZE_NEEDED           0x30
#define TOO_SMALL_BYTES                 0x38
/* WNODE_ALL_DATA. */
#define ALL_DATA_INSTANCE_COUNT         0x34
#define ALL_DATA_NAME_OFFSETS           0x38    /* offset to a ULONG for each instance:
                                                   where its name (counted) lies        */
#define ALL_DATA_SMALLEST_BYTES         0x48
/* WNODE_SINGLE_INSTANCE: its counted name begins at 0x40. */
#define SINGLE_INSTANCE_NAME            0x40

#define WMI_QUERY_POOL_TAG              0x71576E45UL    /* "EnWq" */
#define WMI_NAME_POOL_TAG               0x49696D57UL    /* "WmiI", Windows XP's own for a returned name */

static ULONG AlignedTo8(ULONG bytes) { return (bytes + 7) & ~7UL; }
static ULONG FieldOf(const UCHAR *wnode, ULONG offset) { return *(const ULONG *)(wnode + offset); }

/* The size of a WNODE_SINGLE_INSTANCE that carries only the instance's name:
   the smallest buffer Windows XP asks the provider with. */
static ULONG SingleInstanceBytes(const UNICODE_STRING *instanceName)
{
    return AlignedTo8(SINGLE_INSTANCE_NAME + sizeof(USHORT) + instanceName->Length);
}

/*----------------------------------------------------------------------------
 * One instance.
 *--------------------------------------------------------------------------*/
static NTSTATUS AskAboutInstance(ULONG kind, PVOID dataBlockObject, const UNICODE_STRING *instanceName, ULONG answerSize,
                                 EXN_WMI_REPLY *reply)
{
    EXN_WMI_QUESTION question;
    memset(&question, 0, sizeof(question));
    question.Kind = kind;
    question.DataBlockObject = dataBlockObject;
    question.InstanceName = instanceName;
    question.AnswerSize = answerSize;
    return ExnAskWmiService(&question, reply);
}

NTSTATUS __stdcall ExnWmiQuerySingleInstance(PVOID dataBlockObject, const UNICODE_STRING *instanceName,
                                             ULONG *inOutBufferSize, PVOID outBuffer)
{
    ULONG smallestBuffer = SingleInstanceBytes(instanceName);
    BOOLEAN sizeOnly = outBuffer == NULL || *inOutBufferSize < smallestBuffer;
    EXN_WMI_REPLY reply;
    NTSTATUS status = AskAboutInstance(EXWMIBRIDGE_QUERY_SINGLE_INSTANCE, dataBlockObject, instanceName,
                                       sizeOnly ? smallestBuffer : *inOutBufferSize, &reply);
    if (status == STATUS_BUFFER_TOO_SMALL) {
        *inOutBufferSize = reply.RequiredSize;
        return status;
    }
    if (!NT_SUCCESS(status)) return status;
    if (reply.DataSize >= WNODE_HEADER_BYTES && (FieldOf(reply.Data, WNODE_FLAGS) & WNODE_FLAG_INTERNAL) != 0) {
        status = STATUS_NOT_SUPPORTED;
    } else {
        *inOutBufferSize = reply.DataSize;
        if (sizeOnly) status = STATUS_BUFFER_TOO_SMALL;                 /* the size is the answer */
        else memcpy(outBuffer, reply.Data, reply.DataSize);
    }
    if (reply.Data != NULL) ExFreePool(reply.Data);
    return status;
}

/* The operations that hand data to the provider. */
static NTSTATUS SendToInstance(ULONG kind, PVOID dataBlockObject, const UNICODE_STRING *instanceName, ULONG version,
                               ULONG itemOrMethod, ULONG dataSize, const void *data, ULONG answerSize,
                               EXN_WMI_REPLY *reply)
{
    EXN_WMI_QUESTION question;
    question.Kind = kind;
    question.DataBlockObject = dataBlockObject;
    question.InstanceName = instanceName;
    question.Version = version;
    question.ItemOrMethod = itemOrMethod;
    question.Data = data;
    question.DataSize = dataSize;
    question.AnswerSize = answerSize;
    return ExnAskWmiService(&question, reply);
}

NTSTATUS __stdcall ExnWmiSetSingleInstance(PVOID dataBlockObject, const UNICODE_STRING *instanceName, ULONG version,
                                           ULONG valueBufferSize, PVOID valueBuffer)
{
    EXN_WMI_REPLY reply;
    NTSTATUS status = SendToInstance(EXWMIBRIDGE_SET_SINGLE_INSTANCE, dataBlockObject, instanceName, version, 0,
                                     valueBufferSize, valueBuffer, 0, &reply);
    if (reply.Data != NULL) ExFreePool(reply.Data);
    return status;
}

NTSTATUS __stdcall ExnWmiSetSingleItem(PVOID dataBlockObject, const UNICODE_STRING *instanceName, ULONG dataItemId,
                                       ULONG version, ULONG valueBufferSize, PVOID valueBuffer)
{
    EXN_WMI_REPLY reply;
    NTSTATUS status = SendToInstance(EXWMIBRIDGE_SET_SINGLE_ITEM, dataBlockObject, instanceName, version, dataItemId,
                                     valueBufferSize, valueBuffer, 0, &reply);
    if (reply.Data != NULL) ExFreePool(reply.Data);
    return status;
}

/* InOutBuffer holds the method's input and gets its output; its size is
   *OutBufferSize, the input may be longer than it says. */
NTSTATUS __stdcall ExnWmiExecuteMethod(PVOID dataBlockObject, const UNICODE_STRING *instanceName, ULONG methodId,
                                       ULONG inBufferSize, ULONG *outBufferSize, PVOID inOutBuffer)
{
    EXN_WMI_REPLY reply;
    NTSTATUS status = SendToInstance(EXWMIBRIDGE_EXECUTE_METHOD, dataBlockObject, instanceName, 0, methodId,
                                     inBufferSize, inOutBuffer, *outBufferSize, &reply);
    if (status == STATUS_BUFFER_TOO_SMALL) {
        *outBufferSize = AlignedTo8(reply.RequiredSize);
    } else if (NT_SUCCESS(status)) {
        *outBufferSize = reply.DataSize;
        if (reply.DataSize != 0) memcpy(inOutBuffer, reply.Data, reply.DataSize);
    }
    if (reply.Data != NULL) ExFreePool(reply.Data);
    return status;
}

/*----------------------------------------------------------------------------
 * Several blocks: the chain of their WNODEs.
 *--------------------------------------------------------------------------*/
typedef struct _WNODE_CHAIN {
    UCHAR   *Buffer;                    /* the caller's, Size bytes                       */
    ULONG    Size;
    ULONG    Used;                      /* what all the answers so far need               */
    UCHAR   *Last;                      /* the last WNODE in Buffer, NULL: none yet       */
    BOOLEAN  Overflow;                  /* an answer did not fit: only sizes count now    */
} WNODE_CHAIN;

/* The room left for the next answer; without any, a provider is asked for the
   size of its answer only. */
static ULONG RoomInChain(const WNODE_CHAIN *chain, ULONG smallestBuffer)
{
    ULONG room = chain->Overflow || chain->Used >= chain->Size ? 0 : chain->Size - chain->Used;
    return room < smallestBuffer ? smallestBuffer : room;
}

/* One block's answer behind the others. One that failed, or that is WMI's own
   business, is left out, as Windows XP leaves it out. */
static void AppendToChain(WNODE_CHAIN *chain, NTSTATUS status, EXN_WMI_REPLY *reply)
{
    if (status == STATUS_BUFFER_TOO_SMALL) {
        chain->Used += AlignedTo8(reply->RequiredSize);
        chain->Overflow = TRUE;
    } else if (NT_SUCCESS(status) && reply->DataSize >= WNODE_HEADER_BYTES &&
               (FieldOf(reply->Data, WNODE_FLAGS) & WNODE_FLAG_INTERNAL) == 0) {
        if (!chain->Overflow && chain->Used <= chain->Size && reply->DataSize <= chain->Size - chain->Used) {
            UCHAR *wnode = chain->Buffer + chain->Used, *end = wnode + reply->DataSize;
            memcpy(wnode, reply->Data, reply->DataSize);
            if (chain->Last != NULL) *(ULONG *)(chain->Last + WNODE_LINKAGE) = (ULONG)(wnode - chain->Last);
            /* An answer may be a chain itself: its last WNODE leads on. */
            chain->Last = wnode;
            while (FieldOf(chain->Last, WNODE_LINKAGE) != 0 &&
                   FieldOf(chain->Last, WNODE_LINKAGE) <= (ULONG)(end - chain->Last) - WNODE_HEADER_BYTES)
                chain->Last += FieldOf(chain->Last, WNODE_LINKAGE);
        } else {
            chain->Overflow = TRUE;
        }
        chain->Used += AlignedTo8(reply->DataSize);
    }
    if (reply->Data != NULL) ExFreePool(reply->Data);
    reply->Data = NULL;
}

/* The routine's answer: the chain and its size, or -- too small a buffer --
   the size, also in a WNODE_TOO_SMALL when the caller gave a buffer. */
static NTSTATUS FinishChain(WNODE_CHAIN *chain, ULONG *inOutBufferSize)
{
    *inOutBufferSize = chain->Used;
    if (chain->Buffer == NULL) return STATUS_BUFFER_TOO_SMALL;
    if (!chain->Overflow) return STATUS_SUCCESS;
    memset(chain->Buffer, 0, TOO_SMALL_BYTES);
    *(ULONG *)(chain->Buffer + WNODE_BUFFER_SIZE) = TOO_SMALL_BYTES;
    *(ULONG *)(chain->Buffer + WNODE_FLAGS) = WNODE_FLAG_TOO_SMALL;
    *(ULONG *)(chain->Buffer + TOO_SMALL_SIZE_NEEDED) = chain->Used;
    return STATUS_BUFFER_TOO_SMALL;
}

static void StartChain(WNODE_CHAIN *chain, PVOID outBuffer, ULONG bufferSize, ULONG smallestBuffer)
{
    memset(chain, 0, sizeof(*chain));
    if (outBuffer == NULL || bufferSize < smallestBuffer) {
        chain->Overflow = TRUE;                                 /* no buffer: only the size */
        return;
    }
    chain->Buffer = (UCHAR *)outBuffer;
    chain->Size = bufferSize;
}

NTSTATUS __stdcall ExnWmiQueryAllDataMultiple(PVOID *dataBlockObjectList, ULONG objectCount, ULONG *inOutBufferSize,
                                              PVOID outBuffer)
{
    WNODE_CHAIN chain;
    ULONG index;
    StartChain(&chain, outBuffer, *inOutBufferSize, ALL_DATA_SMALLEST_BYTES);
    for (index = 0; index < objectCount; index++) {
        EXN_WMI_REPLY reply;
        NTSTATUS status = AskAboutInstance(EXWMIBRIDGE_QUERY_ALL_DATA, dataBlockObjectList[index], NULL,
                                           RoomInChain(&chain, ALL_DATA_SMALLEST_BYTES), &reply);
        AppendToChain(&chain, status, &reply);
    }
    return FinishChain(&chain, inOutBufferSize);
}

NTSTATUS __stdcall ExnWmiQuerySingleInstanceMultiple(PVOID *dataBlockObjectList, const UNICODE_STRING *instanceNames,
                                                     ULONG objectCount, ULONG *inOutBufferSize, PVOID outBuffer)
{
    WNODE_CHAIN chain;
    ULONG index;
    StartChain(&chain, outBuffer, *inOutBufferSize, TOO_SMALL_BYTES);
    for (index = 0; index < objectCount; index++) {
        EXN_WMI_REPLY reply;
        NTSTATUS status = AskAboutInstance(EXWMIBRIDGE_QUERY_SINGLE_INSTANCE, dataBlockObjectList[index],
                                           &instanceNames[index],
                                           RoomInChain(&chain, SingleInstanceBytes(&instanceNames[index])), &reply);
        AppendToChain(&chain, status, &reply);
    }
    return FinishChain(&chain, inOutBufferSize);
}

/*----------------------------------------------------------------------------
 * The name of a device's instance.
 *--------------------------------------------------------------------------*/
__declspec(dllimport) PVOID    __stdcall IoGetAttachedDeviceReference(PVOID deviceObject);
__declspec(dllimport) PVOID    __stdcall IoGetRelatedDeviceObject(PVOID fileObject);
__declspec(dllimport) PVOID    __stdcall IoBuildSynchronousFsdRequest(ULONG majorFunction, PVOID deviceObject, PVOID buffer,
                                                                      ULONG length, LONGLONG *startingOffset, KEVENT *event,
                                                                      IO_STATUS_BLOCK *ioStatusBlock);
__declspec(dllimport) NTSTATUS __fastcall IofCallDriver(PVOID deviceObject, PVOID irp);
__declspec(dllimport) NTSTATUS __stdcall IoOpenDeviceRegistryKey(PVOID deviceObject, ULONG devInstKeyType,
                                                                 ULONG desiredAccess, HANDLE *key);
__declspec(dllimport) NTSTATUS __stdcall ZwQueryKey(HANDLE key, ULONG keyInformationClass, PVOID keyInformation, ULONG length,
                                                    ULONG *resultLength);

#define IRP_MJ_PNP                      0x1B
#define IRP_MN_QUERY_DEVICE_RELATIONS   0x07
#define TARGET_DEVICE_RELATION          4
#define IO_STACK_LOCATION_BYTES         0x24
#define STACK_MINOR_FUNCTION            0x01
#define STACK_QUERY_RELATIONS_TYPE      0x04    /* Parameters.QueryDeviceRelations.Type  */
#define PLUGPLAY_REGKEY_DEVICE          1
#define KEY_READ_ACCESS_MASK            0x00020019UL
#define KEY_NAME_INFORMATION_CLASS      3       /* the length in bytes, the full name    */
#define KEY_NAME_BYTES                  1024
#define INSTANCE_NUMBER_CHARACTERS      12      /* "_4294967295" and a NUL               */
#define FIRST_ANSWER_BYTES              4096    /* the block's instances: a first try    */

typedef struct _DEVICE_RELATIONS { ULONG Count; PVOID Objects[1]; } DEVICE_RELATIONS;

/* The physical device object under a device object -- asked of its stack, as
   Windows XP's WMI asks -- referenced for the caller. */
static NTSTATUS PhysicalDeviceOf(PVOID deviceObject, PVOID *physicalDevice)
{
    PVOID top = IoGetAttachedDeviceReference(deviceObject), irp;
    IO_STATUS_BLOCK ioStatus;
    KEVENT done;
    NTSTATUS status;
    UCHAR *stack;

    KeInitializeEvent(&done, NotificationEvent, FALSE);
    irp = IoBuildSynchronousFsdRequest(IRP_MJ_PNP, top, NULL, 0, NULL, &done, &ioStatus);
    if (irp == NULL) {
        ObfDereferenceObject(top);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    stack = *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION) - IO_STACK_LOCATION_BYTES;
    stack[STACK_MINOR_FUNCTION] = IRP_MN_QUERY_DEVICE_RELATIONS;
    *(ULONG *)(stack + STACK_QUERY_RELATIONS_TYPE) = TARGET_DEVICE_RELATION;
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = STATUS_NOT_SUPPORTED;
    status = IofCallDriver(top, irp);
    if (status == STATUS_PENDING) {
        KeWaitForSingleObject(&done, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
        status = ioStatus.Status;
    }
    if (NT_SUCCESS(status)) {
        DEVICE_RELATIONS *relations = (DEVICE_RELATIONS *)ioStatus.Information;
        *physicalDevice = relations->Objects[0];                /* the driver referenced it */
        ExFreePool(relations);
    }
    ObfDereferenceObject(top);
    return status;
}

/* The device instance path of a physical device object: paged pool, a counted
   string with room for the instance's number behind it. */
static NTSTATUS DeviceInstancePath(PVOID physicalDevice, UNICODE_STRING *path)
{
    static const WCHAR enumKey[] = L"\\Enum\\";
    ULONG *keyName, returned, length, start, end;
    const WCHAR *name;
    LONG enumAt;
    HANDLE key;
    NTSTATUS status = IoOpenDeviceRegistryKey(physicalDevice, PLUGPLAY_REGKEY_DEVICE, KEY_READ_ACCESS_MASK, &key);
    if (!NT_SUCCESS(status)) return status;
    keyName = (ULONG *)ExAllocatePoolWithTag(PAGED_POOL, KEY_NAME_BYTES, WMI_QUERY_POOL_TAG);
    if (keyName == NULL) {
        ZwClose(key);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = ZwQueryKey(key, KEY_NAME_INFORMATION_CLASS, keyName, KEY_NAME_BYTES, &returned);
    ZwClose(key);
    if (NT_SUCCESS(status)) {
        /* \REGISTRY\MACHINE\SYSTEM\ControlSet001\Enum\<path>\Device Parameters */
        name = (const WCHAR *)(keyName + 1);
        length = keyName[0] / sizeof(WCHAR);
        enumAt = ExnWideFindCaseless(name, length, enumKey);
        start = (ULONG)enumAt + sizeof(enumKey) / sizeof(WCHAR) - 1;
        for (end = length; end > start && name[end - 1] != '\\'; end--) {}
        status = STATUS_OBJECT_NAME_NOT_FOUND;
        if (enumAt >= 0 && end > start + 1) {
            end--;                                              /* the backslash before "Device Parameters" */
            path->Length = (USHORT)((end - start) * sizeof(WCHAR));
            path->MaximumLength = (USHORT)(path->Length + INSTANCE_NUMBER_CHARACTERS * sizeof(WCHAR));
            path->Buffer = (WCHAR *)ExAllocatePoolWithTag(PAGED_POOL, path->MaximumLength, WMI_NAME_POOL_TAG);
            status = STATUS_INSUFFICIENT_RESOURCES;
            if (path->Buffer != NULL) {
                memcpy(path->Buffer, name + start, path->Length);
                status = STATUS_SUCCESS;
            }
        }
    }
    ExFreePool(keyName);
    return status;
}

/* The number in an instance's name "<path>_<number>": TRUE when the name is
   one of `path`. */
static BOOLEAN InstanceNumberOf(const UCHAR *countedName, ULONG bytesLeft, const UNICODE_STRING *path, ULONG *number)
{
    ULONG nameCharacters, pathCharacters = path->Length / sizeof(WCHAR), index, value = 0;
    const WCHAR *name = (const WCHAR *)(countedName + sizeof(USHORT));
    if (bytesLeft < sizeof(USHORT) || *(const USHORT *)countedName > bytesLeft - sizeof(USHORT)) return FALSE;
    nameCharacters = *(const USHORT *)countedName / sizeof(WCHAR);
    while (nameCharacters != 0 && name[nameCharacters - 1] == 0) nameCharacters--;
    if (nameCharacters < pathCharacters + 2 || name[pathCharacters] != '_' ||
        !ExnWideEqualCaseless(name, pathCharacters, path->Buffer, pathCharacters)) return FALSE;
    for (index = pathCharacters + 1; index < nameCharacters; index++) {
        if (name[index] < '0' || name[index] > '9') return FALSE;
        value = value * 10 + (name[index] - '0');
    }
    *number = value;
    return TRUE;
}

/* The lowest number the block's instances have under `path`; the path's
   first instance when the block does not tell its instances (one that has
   only events or methods). */
static NTSTATUS FindInstanceNumber(PVOID dataBlockObject, const UNICODE_STRING *path, ULONG *number)
{
    ULONG answerSize = FIRST_ANSWER_BYTES;
    EXN_WMI_REPLY reply;
    NTSTATUS status;
    BOOLEAN found = FALSE;
    ULONG wnodeAt = 0;

    do {
        status = AskAboutInstance(EXWMIBRIDGE_QUERY_ALL_DATA, dataBlockObject, NULL, answerSize, &reply);
        if (status != STATUS_BUFFER_TOO_SMALL || reply.RequiredSize <= answerSize) break;
        answerSize = reply.RequiredSize;                        /* it may grow in between */
    } while (answerSize <= EXWMIBRIDGE_MAXIMUM_DATA);
    *number = 0;
    if (!NT_SUCCESS(status)) return status == STATUS_WMI_GUID_NOT_FOUND ? status : STATUS_SUCCESS;

    while (reply.DataSize >= ALL_DATA_SMALLEST_BYTES && wnodeAt <= reply.DataSize - ALL_DATA_SMALLEST_BYTES) {
        const UCHAR *wnode = reply.Data + wnodeAt;
        ULONG bytes = reply.DataSize - wnodeAt, count = FieldOf(wnode, ALL_DATA_INSTANCE_COUNT), index;
        ULONG offsets = FieldOf(wnode, ALL_DATA_NAME_OFFSETS);
        for (index = 0; index < count && offsets <= bytes && (bytes - offsets) / sizeof(ULONG) > index; index++) {
            ULONG nameAt = FieldOf(wnode, offsets + index * sizeof(ULONG)), candidate;
            if (nameAt >= bytes || !InstanceNumberOf(wnode + nameAt, bytes - nameAt, path, &candidate)) continue;
            if (!found || candidate < *number) *number = candidate;
            found = TRUE;
        }
        if (FieldOf(wnode, WNODE_LINKAGE) == 0) break;
        wnodeAt += FieldOf(wnode, WNODE_LINKAGE);
    }
    ExFreePool(reply.Data);
    return found ? STATUS_SUCCESS : STATUS_WMI_INSTANCE_NOT_FOUND;
}

NTSTATUS __stdcall ExnWmiDeviceObjectToInstanceName(PVOID dataBlockObject, PVOID deviceObject, UNICODE_STRING *instanceName)
{
    PVOID physicalDevice;
    UNICODE_STRING path;
    ULONG number, used;
    NTSTATUS status = PhysicalDeviceOf(deviceObject, &physicalDevice);
    if (!NT_SUCCESS(status)) return status;
    status = DeviceInstancePath(physicalDevice, &path);
    ObfDereferenceObject(physicalDevice);
    if (!NT_SUCCESS(status)) return status;
    status = FindInstanceNumber(dataBlockObject, &path, &number);
    if (!NT_SUCCESS(status)) {
        ExFreePool(path.Buffer);
        return status;
    }
    used = path.Length / sizeof(WCHAR);
    ExnAppendText(path.Buffer, path.MaximumLength / sizeof(WCHAR), &used, L"_", 1);
    ExnAppendDecimal(path.Buffer, path.MaximumLength / sizeof(WCHAR), &used, number);
    instanceName->Buffer = path.Buffer;                         /* the caller frees it (ExFreePool) */
    instanceName->Length = instanceName->MaximumLength = (USHORT)(used * sizeof(WCHAR));
    return STATUS_SUCCESS;
}

NTSTATUS __stdcall ExnWmiHandleToInstanceName(PVOID dataBlockObject, HANDLE fileHandle, UNICODE_STRING *instanceName)
{
    PVOID fileObject;
    NTSTATUS status = ObReferenceObjectByHandle(fileHandle, 0, IoFileObjectType, KERNEL_MODE, &fileObject, NULL);
    if (!NT_SUCCESS(status)) return status;
    status = ExnWmiDeviceObjectToInstanceName(dataBlockObject, IoGetRelatedDeviceObject(fileObject), instanceName);
    ObfDereferenceObject(fileObject);
    return status;
}
