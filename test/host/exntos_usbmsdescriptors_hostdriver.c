/*===========================================================================
  exntos_usbmsdescriptors_hostdriver.c -- ExNtos.sys's reading of Microsoft's
  descriptors of USB devices (modules/exntos/exntos_usbmsdescriptors.c) run on the
  build host: the kernel, Windows 2000's hub driver, usbd.sys, the registry and the
  devices are played by this file. Built for 32-bit x86 (the driver's x86 layouts
  hold) with AddressSanitizer; test/host/exntos_usbmsdescriptors_hosttest.py builds
  and runs it.

  WHAT IS PLAYED HERE
  -------------------
    * the I/O manager: requests with stack locations, IofCallDriver,
      IofCompleteRequest, IoCancelIrp, and a wait with a time limit;
    * the hub driver: what it answers to IRP_MN_QUERY_ID for a device and for each
      interface of a composite device, its requests to the device (URB) and the reset,
      with which it makes a new record of the device and asks usbd.sys's
      USBD_RestoreDevice, through the module's replacement as on Windows 2000;
    * the registry: usbflags with its models, and each device's own key;
    * the device: one to six interfaces, in functions as it likes; its Microsoft
      descriptors, right, or wrong in any byte, too short, refused, answered late or never; some are confused by the question for string 0xEE and answer nothing
      until they are reset.

  WHAT MUST HOLD
  --------------
  The identifiers and the values in the registry are those this file works out from
  the same bytes after Microsoft's description (ExpectedIdentifiers, ExpectedValues,
  written without a look at the module's code); a model is asked for string 0xEE once; a
  device that refused it has been reset and works; a request never reads past the
  memory it was given; nothing is left over. Without memory the answer is Windows 2000's own.

  Usage: exntos_usbmsdescriptors_hostdriver <first seed> <seeds>
  Output: "PASS <name>" or "FAIL <name> <detail>", then
  "RESULT checks=<n> failures=<m>".
===========================================================================*/
#include "exntos.h"
#include "exntos_ctlcodes.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*---------------------------------------------------------------------------
  Checks and chance.
---------------------------------------------------------------------------*/
static int  g_checks, g_failures;
static unsigned g_seed;
static unsigned long long g_random;

static void Fail(const char *name, long detail)
{
    printf("FAIL %s %ld (seed %u)\n", name, detail, g_seed);
    if (++g_failures > 20) exit(1);
}
#define MUST(condition, name, detail) do { g_checks++; if (!(condition)) Fail(name, (long)(detail)); } while (0)

static unsigned Chance(unsigned limit)                  /* 0 .. limit - 1 */
{
    g_random = g_random * 6364136223846793005ULL + 1442695040888963407ULL;
    return (unsigned)(g_random >> 33) % limit;
}
static int OneIn(unsigned count) { return Chance(count) == 0; }

/*---------------------------------------------------------------------------
  Memory: counted, and failing at times.
---------------------------------------------------------------------------*/
#define TAG_OF_HUB_DRIVER 0x42554855UL
typedef struct _POOL { int Type; ULONG Bytes; } POOL;   /* before every block; AddressSanitizer watches its end */
static long g_allocations;
static int  g_memoryFails, g_memoryHasFailed;
#define MOST_BLOCKS 64
static POOL *g_blocks[MOST_BLOCKS];

PVOID __stdcall ExAllocatePoolWithTag(int poolType, ULONG bytes, ULONG tag)
{
    POOL *pool;
    int index;
    if (g_memoryFails && tag != TAG_OF_HUB_DRIVER && OneIn(6)) { g_memoryHasFailed = 1; return NULL; }
    pool = (POOL *)malloc(sizeof(*pool) + bytes);
    pool->Type = poolType;
    pool->Bytes = bytes;
    memset(pool + 1, 0xCC, bytes);
    g_allocations++;
    for (index = 0; index < MOST_BLOCKS && g_blocks[index] != NULL; index++) { }
    if (index < MOST_BLOCKS) g_blocks[index] = pool;
    return pool + 1;
}
void __stdcall ExFreePool(PVOID memory)
{
    int index;
    for (index = 0; index < MOST_BLOCKS; index++) if (g_blocks[index] == (POOL *)memory - 1) g_blocks[index] = NULL;
    g_allocations--;
    free((POOL *)memory - 1);
}
/* Memory a device writes to has to be there at any time. */
static int IsNonpaged(const void *memory)
{
    const UCHAR *at = (const UCHAR *)memory;
    int index;
    for (index = 0; index < MOST_BLOCKS; index++) {
        const UCHAR *block = (const UCHAR *)(g_blocks[index] + 1);
        if (g_blocks[index] != NULL && at >= block && at < block + g_blocks[index]->Bytes) return g_blocks[index]->Type == NONPAGED_POOL;
    }
    return 0;
}
ULONG __stdcall RtlCompareMemory(const void *first, const void *second, ULONG length)
{
    ULONG equal = 0;
    while (equal < length && ((const UCHAR *)first)[equal] == ((const UCHAR *)second)[equal]) equal++;
    return equal;
}

/*---------------------------------------------------------------------------
  The device.
---------------------------------------------------------------------------*/
#define MOST_INTERFACES         6
typedef enum { TEXT_RIGHT, TEXT_LATE, TEXT_WRONG, TEXT_SHORT, TEXT_REFUSED, TEXT_CONFUSING, TEXT_NEVER, TEXT_KINDS } TEXT_KIND;

typedef struct _ANSWER_BYTES { UCHAR *Bytes; ULONG Length; } ANSWER_BYTES;
typedef struct _DEVICE {
    UCHAR        Descriptor[18];
    int          Interfaces;
    UCHAR        InterfaceClass[MOST_INTERFACES][3];
    int          HubFunctions;                          /* as Windows 2000's hub driver divides a composite device: ... */
    int          HubFirst[MOST_INTERFACES], HubCount[MOST_INTERFACES];      /* ... which interfaces each device object has */
    TEXT_KIND    Text;
    UCHAR        VendorCode;
    ANSWER_BYTES Functions;                             /* the extended configuration descriptor       */
    ANSWER_BYTES Settings[MOST_INTERFACES];             /* the extended properties descriptors         */
    int          IsConfigured, IsConfused, IsGone;
    int          Questions, Resets;
} DEVICE;
static DEVICE g_device;

static void Put16(UCHAR *to, unsigned value) { to[0] = (UCHAR)value; to[1] = (UCHAR)(value >> 8); }
static void Put32(UCHAR *to, unsigned value) { Put16(to, value); Put16(to + 2, value >> 16); }
static unsigned Get16(const UCHAR *from) { return from[0] | from[1] << 8; }
static unsigned Get32(const UCHAR *from) { return Get16(from) | Get16(from + 2) << 16; }

/* A name of up to eight letters, seldom with a letter that is not allowed. */
static void PutName(UCHAR *to)
{
    static const char kLetters[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
    unsigned letters = Chance(9), index;
    memset(to, 0, 8);
    for (index = 0; index < letters; index++) to[index] = (UCHAR)kLetters[Chance(sizeof(kLetters) - 1)];
    if (OneIn(12)) to[Chance(8)] = (UCHAR)("a -*\x80\x00"[Chance(6)]);
}

static void Spoil(ANSWER_BYTES *answer)
{
    if (answer->Length == 0) return;
    if (OneIn(3)) answer->Bytes[Chance(answer->Length)] ^= (UCHAR)(1u << Chance(8));
    if (OneIn(6)) answer->Length = Chance(answer->Length);
}

static void MakeFunctions(DEVICE *device)
{
    UCHAR *bytes = (UCHAR *)calloc(1, 16 + 24 * MOST_INTERFACES + 8);
    int functions = 0, first = 0;
    if (!OneIn(5)) {
        while (first < device->Interfaces) {
            int count = functions == 0 && OneIn(2) ? device->Interfaces : 1 + (int)Chance(2);
            UCHAR *function = bytes + 16 + 24 * functions++;
            if (count > device->Interfaces - first && !OneIn(10)) count = device->Interfaces - first;
            function[0] = (UCHAR)first;
            function[1] = (UCHAR)count;
            PutName(function + 2);
            PutName(function + 10);
            if (!OneIn(4) && function[2] == 0) memcpy(function + 2, "MTP", 3);
            first += count;
            if (OneIn(12)) function[1] = 0;
            if (OneIn(12)) function[0] = (UCHAR)(function[0] + 1 - 2 * Chance(2));
            if (functions == MOST_INTERFACES) break;
        }
        if (functions < MOST_INTERFACES && OneIn(8)) {  /* one more, of interfaces the device does not have */
            UCHAR *function = bytes + 16 + 24 * functions++;
            function[0] = (UCHAR)first;
            function[1] = 1;
        }
        Put32(bytes, 16 + 24u * (unsigned)functions);
        Put16(bytes + 4, 0x100);
        Put16(bytes + 6, 4);
        bytes[8] = (UCHAR)functions;
        device->Functions.Length = 16 + 24u * (unsigned)functions;
    }
    device->Functions.Bytes = bytes;
    if (OneIn(3)) Spoil(&device->Functions);
}

static void MakeSettings(ANSWER_BYTES *settings)
{
    UCHAR *bytes = (UCHAR *)calloc(1, 4096);
    unsigned count = Chance(5), index, at = 10;
    for (index = 0; index < count; index++) {
        unsigned letters = 1 + Chance(12), dataBytes = Chance(40), position, length = 14 + 2 * letters + dataBytes;
        Put32(bytes + at, length);
        Put32(bytes + at + 4, 1 + Chance(7));
        Put16(bytes + at + 8, 2 * letters);
        for (position = 0; position + 1 < letters; position++) bytes[at + 10 + 2 * position] = (UCHAR)('a' + Chance(26));
        if (letters > 1) bytes[at + 10] = (UCHAR)('0' + index);     /* each name once */
        if (letters > 2 && OneIn(20)) {                 /* a name that ends with half a letter, all else right */
            Put16(bytes + at + 8, 2 * letters - 1);
            Put16(bytes + at + 10 + 2 * (letters - 2), 0);
            Put32(bytes + at, --length);
        }
        Put32(bytes + at + length - dataBytes - 4, dataBytes);
        for (position = 0; position < dataBytes; position++) bytes[at + length - dataBytes + position] = (UCHAR)Chance(256);
        at += length;
    }
    Put32(bytes, at);
    Put16(bytes + 4, 0x100);
    Put16(bytes + 6, 5);
    Put16(bytes + 8, count);
    settings->Bytes = bytes;
    settings->Length = OneIn(8) ? 0 : at;
    if (OneIn(3)) Spoil(settings);
}

static void MakeDevice(DEVICE *device)
{
    int index, first = 0;
    memset(device, 0, sizeof(*device));
    device->Descriptor[0] = 18;
    device->Descriptor[1] = 1;
    Put16(device->Descriptor + 2, 0x200);
    Put16(device->Descriptor + 8, OneIn(10) ? 0 : 0x1000 + Chance(4));
    Put16(device->Descriptor + 10, 0xA000 + Chance(3));
    Put16(device->Descriptor + 12, 0x0100 + Chance(2));
    device->Descriptor[15] = (UCHAR)Chance(2);
    device->Descriptor[16] = (UCHAR)Chance(2);
    device->Descriptor[17] = 1;
    device->Interfaces = 1 + (int)(OneIn(2) ? 0 : Chance(MOST_INTERFACES));
    for (index = 0; index < device->Interfaces; index++) {
        device->InterfaceClass[index][0] = (UCHAR)Chance(256);
        device->InterfaceClass[index][1] = (UCHAR)Chance(256);
        device->InterfaceClass[index][2] = (UCHAR)Chance(256);
    }
    while (first < device->Interfaces) {
        int count = 1 + (OneIn(3) ? (int)Chance((unsigned)(device->Interfaces - first)) : 0);
        device->HubFirst[device->HubFunctions] = first;
        device->HubCount[device->HubFunctions++] = count;
        first += count;
    }
    device->Text = OneIn(3) ? (TEXT_KIND)Chance(TEXT_KINDS) : TEXT_RIGHT;
    device->VendorCode = (UCHAR)Chance(256);
    MakeFunctions(device);
    for (index = 0; index < device->Interfaces; index++) MakeSettings(&device->Settings[index]);
}
static void UnmakeDevice(DEVICE *device)
{
    int index;
    free(device->Functions.Bytes);
    for (index = 0; index < device->Interfaces; index++) free(device->Settings[index].Bytes);
}

/*---------------------------------------------------------------------------
  The device objects and the hub driver.
---------------------------------------------------------------------------*/
typedef struct _DEVICE_OBJECT_ {
    UCHAR Bytes[0xB8];
    int   HubFunction;                                  /* -1: the device itself; else an index of HubFirst */
} DEVICE_OBJECT_;
#define FIELD(object, offset, type) (*(type *)((UCHAR *)(object) + (offset)))
#define STACK_OF_DEVICE         3

typedef struct _LOCATION {                              /* IO_STACK_LOCATION */
    UCHAR Major, Minor, Flags, Control;
    PVOID Argument1, Argument2;
    ULONG ControlCode;
    PVOID Argument4, DeviceObject, FileObject;
    IO_COMPLETION_ROUTINE Routine;
    PVOID Context;
} LOCATION;
typedef char AssertLocationSize[sizeof(LOCATION) == IO_STACK_LOCATION_BYTES ? 1 : -1];
typedef struct _IRP {
    UCHAR    Bytes[0x70];
    LOCATION Locations[STACK_OF_DEVICE];
} IRP;
#define CURRENT(irp)            FIELD(irp, IRP_CURRENT_STACK_LOCATION, LOCATION *)
static long g_requests;

PVOID __stdcall IoAllocateIrp(CHAR stackSize, BOOLEAN chargeQuota)
{
    IRP *irp;
    (void)chargeQuota;
    MUST(stackSize == STACK_OF_DEVICE, "a request has a stack location for every driver", stackSize);
    if (g_memoryFails && OneIn(8)) { g_memoryHasFailed = 1; return NULL; }
    irp = (IRP *)calloc(1, sizeof(*irp));
    FIELD(irp, IRP_STACK_COUNT, CHAR) = stackSize;
    FIELD(irp, IRP_CURRENT_LOCATION, CHAR) = (CHAR)(stackSize + 1);
    CURRENT(irp) = irp->Locations + stackSize;
    g_requests++;
    return irp;
}
static IRP *g_waiting;                                  /* the request the device has not answered yet */
void __stdcall IoFreeIrp(PVOID irp)
{
    MUST(irp != g_waiting, "no request is freed that is under way", 0);
    g_requests--;
    free(irp);
}
void __fastcall IofCompleteRequest(PVOID irp, CHAR boost)
{
    LOCATION *location = CURRENT(irp);
    (void)boost;
    if (FIELD(irp, IRP_CURRENT_LOCATION, CHAR) > FIELD(irp, IRP_STACK_COUNT, CHAR)) return;     /* the Plug and Play manager's own */
    FIELD(irp, IRP_CURRENT_LOCATION, CHAR)++;
    CURRENT(irp)++;
    if (location->Routine == NULL) return;
    MUST(location->Control == SL_INVOKE_ALWAYS, "the completion routine is for every end", location->Control);
    MUST(location->Routine(NULL, irp, location->Context) == STATUS_MORE_PROCESSING_REQUIRED, "a request of the module's stays its own", 0);
}

typedef struct _URB {
    USHORT Length, Function;
    ULONG  Status;
    PVOID  DeviceHandle;
    ULONG  DriverFlags;
    PVOID  Reserved;
    ULONG  TransferFlags, TransferLength;
    PVOID  Buffer, Mdl, NextUrb;
    ULONG  Area[8];
    UCHAR  Setup[8];
} URB;
typedef char AssertUrbSize[sizeof(URB) == 0x50 ? 1 : -1];

/* One of usbd.sys's records of the device: 8: the handle of its configuration. */
typedef struct _RECORD { ULONG Words[2]; PVOID Configuration; ULONG MoreWords[5]; UCHAR Descriptor[18]; } RECORD;
static RECORD *g_record;
static long g_records;
static RECORD *NewRecord(void)
{
    RECORD *record = (RECORD *)calloc(1, sizeof(*record));
    memcpy(record->Descriptor, g_device.Descriptor, 18);
    g_records++;
    return record;
}
/* usbd.sys of Windows 2000: USBD_RestoreDevice. */
static NTSTATUS __stdcall WindowsRestoreDevice(PVOID former, PVOID record, PVOID hostController)
{
    NTSTATUS status;
    (void)hostController;
    if (former == NULL || record == NULL) return STATUS_INVALID_PARAMETER;
    ((RECORD *)record)->Configuration = ((RECORD *)former)->Configuration;
    status = ((RECORD *)record)->Configuration == NULL ? STATUS_INVALID_PARAMETER : STATUS_SUCCESS;
    free(former);
    g_records--;
    return status;
}
typedef NTSTATUS (__stdcall *RESTORE_ROUTINE)(PVOID former, PVOID record, PVOID hostController);
static RESTORE_ROUTINE g_restoreImport = WindowsRestoreDevice;      /* usbhub.sys's import */

/* The reset of Windows 2000's usbhub.sys (USBH_ResetDevice): a new record, and the device
   is turned off when usbd.sys cannot restore it. */
static NTSTATUS ResetDevice(void)
{
    RECORD *record = NewRecord();
    NTSTATUS status;
    g_device.Resets++;
    g_device.IsConfused = 0;
    status = g_restoreImport(g_record, record, NULL);
    g_record = record;
    if (!NT_SUCCESS(status)) g_device.IsGone = 1;
    return status;
}

static void Answer(URB *urb, const UCHAR *bytes, ULONG length)
{
    MUST(IsNonpaged(urb->Buffer), "the device writes to nonpaged memory", urb->Function);
    if (length < urb->TransferLength) urb->TransferLength = length;
    memcpy(urb->Buffer, bytes, urb->TransferLength);
}

/* A configuration descriptor, whole or the one the hub driver makes for an interface. */
static ULONG ConfigurationDescriptor(int hubFunction, UCHAR *bytes)
{
    int first = hubFunction < 0 ? 0 : g_device.HubFirst[hubFunction];
    int count = hubFunction < 0 ? g_device.Interfaces : g_device.HubCount[hubFunction], index;
    memset(bytes, 0, 9 + 9 * MOST_INTERFACES);
    bytes[0] = 9; bytes[1] = 2; bytes[4] = (UCHAR)count; bytes[5] = 1; bytes[7] = 0x80;
    for (index = 0; index < count; index++) {
        UCHAR *interface = bytes + 9 + 9 * index;
        interface[0] = 9; interface[1] = 4; interface[2] = (UCHAR)(first + index);
        memcpy(interface + 5, g_device.InterfaceClass[first + index], 3);
    }
    Put16(bytes + 2, (unsigned)(9 + 9 * count));
    return (ULONG)(9 + 9 * count);
}

#define STATUS_DEVICE_DATA_ERROR_ ((NTSTATUS)0xC000009CL)
#define STATUS_NO_SUCH_DEVICE_    ((NTSTATUS)0xC000000EL)
#define STATUS_CANCELLED_         ((NTSTATUS)0xC0000120L)

static void MsString(UCHAR *bytes)
{
    memcpy(bytes, "\x12\x03M\0S\0F\0T\0" "1\0" "0\0" "0\0", 16);
    bytes[16] = g_device.VendorCode;
    bytes[17] = 0;
}
static int HasText(void) { return g_device.Text == TEXT_RIGHT || g_device.Text == TEXT_LATE; }

/* STATUS_PENDING: it does not answer, or later. */
static NTSTATUS DeviceDoes(const DEVICE_OBJECT_ *object, URB *urb)
{
    UCHAR bytes[9 + 9 * MOST_INTERFACES];
    const UCHAR *setup = urb->Setup;
    if (g_device.IsGone) return STATUS_NO_SUCH_DEVICE_;
    if (g_device.IsConfused) return STATUS_PENDING;
    if (urb->Function == 0x0B) {                        /* URB_FUNCTION_GET_DESCRIPTOR_FROM_DEVICE */
        unsigned index = setup[2], type = setup[3];
        if (type == 1) { Answer(urb, g_device.Descriptor, 18); return STATUS_SUCCESS; }
        if (type == 2) { Answer(urb, bytes, ConfigurationDescriptor(object->HubFunction, bytes)); return STATUS_SUCCESS; }
        MUST(type == 3 && index == 0xEE && Get16(setup + 4) == 0, "only string 0xEE is asked for, in no language", type << 8 | index);
        MUST(object->HubFunction < 0, "an interface is not asked for the string", object->HubFunction);
        MUST(!g_device.IsConfigured, "the question comes before the configuration", 0);
        g_device.Questions++;
        MsString(bytes);
        switch (g_device.Text) {
        case TEXT_RIGHT: Answer(urb, bytes, 18); return STATUS_SUCCESS;
        case TEXT_LATE: return STATUS_PENDING;
        case TEXT_WRONG: bytes[2 + Chance(14)] ^= (UCHAR)(1u << Chance(8)); Answer(urb, bytes, 18); return STATUS_SUCCESS;
        case TEXT_SHORT: Answer(urb, bytes, Chance(18)); return STATUS_SUCCESS;
        case TEXT_NEVER: return STATUS_PENDING;
        case TEXT_CONFUSING: g_device.IsConfused = 1; return OneIn(2) ? STATUS_PENDING : STATUS_DEVICE_DATA_ERROR_;
        default: return STATUS_DEVICE_DATA_ERROR_;
        }
    }
    /* A request of the maker's: Microsoft's descriptors. */
    MUST(HasText(), "no device is asked that has no such descriptors", g_device.Text);
    MUST(setup[1] == g_device.VendorCode, "the request is the one the device named", setup[1]);
    MUST(Get16(setup + 2) % 256 == 0, "a short descriptor has one page", setup[2]);
    if (urb->Function == 0x17) {                        /* URB_FUNCTION_VENDOR_DEVICE */
        MUST(Get16(setup + 4) == 4 && Get16(setup + 2) == 0, "the device is asked for its functions", Get16(setup + 4));
        if (g_device.Functions.Length == 0) return STATUS_DEVICE_DATA_ERROR_;
        Answer(urb, g_device.Functions.Bytes, g_device.Functions.Length);
        return STATUS_SUCCESS;
    }
    MUST(urb->Function == 0x18, "no other request", urb->Function);         /* URB_FUNCTION_VENDOR_INTERFACE */
    MUST(Get16(setup + 4) == 5, "an interface is asked for its settings", Get16(setup + 4));
    MUST(setup[3] == (object->HubFunction < 0 ? 0 : g_device.HubFirst[object->HubFunction]), "the interface asked is the device object's first", setup[3]);
    if (setup[3] >= g_device.Interfaces || g_device.Settings[setup[3]].Length == 0) return STATUS_DEVICE_DATA_ERROR_;
    Answer(urb, g_device.Settings[setup[3]].Bytes, g_device.Settings[setup[3]].Length);
    return STATUS_SUCCESS;
}

NTSTATUS __fastcall IofCallDriver(PVOID deviceObject, PVOID irp)
{
    LOCATION *location;
    URB *urb;
    NTSTATUS status;
    FIELD(irp, IRP_CURRENT_LOCATION, CHAR)--;
    location = --CURRENT(irp);
    MUST(location->Major == IRP_MJ_INTERNAL_DEVICE_CONTROL && location->ControlCode == 0x220003, "a request for the device", location->ControlCode);
    urb = (URB *)location->Argument1;
    MUST(urb->Length == sizeof(*urb) && urb->TransferFlags == 1 && urb->Mdl == NULL && urb->NextUrb == NULL, "the URB is filled in", urb->Length);
    MUST(((POOL *)urb - 1)->Type == NONPAGED_POOL, "the URB is not pageable", 0);
    status = DeviceDoes((const DEVICE_OBJECT_ *)deviceObject, urb);
    if (status == STATUS_PENDING) {
        MUST(g_waiting == NULL, "one request at a time", 0);
        g_waiting = (IRP *)irp;
        return status;
    }
    if (!NT_SUCCESS(status)) urb->TransferLength = 0;
    FIELD(irp, IRP_IO_STATUS_STATUS, NTSTATUS) = status;
    IofCompleteRequest(irp, 0);
    return status;
}
BOOLEAN __stdcall IoCancelIrp(PVOID irp)
{
    if (irp != g_waiting) return FALSE;
    g_waiting = NULL;
    ((URB *)CURRENT(irp)->Argument1)->TransferLength = 0;
    FIELD(irp, IRP_IO_STATUS_STATUS, NTSTATUS) = STATUS_CANCELLED_;
    IofCompleteRequest(irp, 0);
    return TRUE;
}
NTSTATUS ExnSendInternalControl(PVOID deviceObject, ULONG ioControlCode, PVOID firstArgument, PVOID secondArgument)
{
    (void)deviceObject; (void)firstArgument; (void)secondArgument;
    MUST(ioControlCode == 0x220007, "the only other request is the reset", ioControlCode);
    return ResetDevice();
}

/* Events: one word that says whether it is set. */
void __stdcall KeInitializeEvent(KEVENT *event, int type, BOOLEAN state) { (void)type; *(LONG *)event = state; }
LONG __stdcall KeSetEvent(KEVENT *event, LONG increment, BOOLEAN wait) { (void)increment; (void)wait; *(LONG *)event = 1; return 0; }
NTSTATUS __stdcall KeWaitForSingleObject(PVOID object, int waitReason, CHAR waitMode, BOOLEAN alertable, LONGLONG *timeout)
{
    (void)waitReason; (void)waitMode; (void)alertable;
    if (*(LONG *)object == 0 && timeout != NULL) {
        MUST(*timeout == -50000000LL, "the limit is five seconds", *timeout / 10000);
        if (g_waiting != NULL && g_device.Text == TEXT_LATE) {      /* it answers just before it is cancelled */
            IRP *irp = g_waiting;
            UCHAR bytes[18];
            g_waiting = NULL;
            MsString(bytes);
            Answer((URB *)CURRENT(irp)->Argument1, bytes, 18);
            FIELD(irp, IRP_IO_STATUS_STATUS, NTSTATUS) = STATUS_SUCCESS;
            IofCompleteRequest(irp, 0);
        }
        return STATUS_TIMEOUT;
    }
    MUST(*(LONG *)object != 0, "nobody waits for ever", 0);
    return STATUS_SUCCESS;
}
KIRQL __stdcall KeGetCurrentIrql(void) { return 0; }

/*---------------------------------------------------------------------------
  The hub driver's identifiers.
---------------------------------------------------------------------------*/
static ULONG PutWide(WCHAR *to, const char *text)
{
    ULONG length = 0;
    do to[length] = (WCHAR)(UCHAR)text[length]; while (text[length++] != 0);
    return length;
}
static int IsComposite(const DEVICE *device) { return device->Interfaces > 1; }

static ULONG WindowsIdentifiers(const DEVICE_OBJECT_ *object, int compatible, WCHAR *list)
{
    const UCHAR *class = g_device.InterfaceClass[object->HubFunction < 0 ? 0 : g_device.HubFirst[object->HubFunction]];
    const int isWholeComposite = object->HubFunction < 0 && IsComposite(&g_device);
    const char *kind = isWholeComposite ? "DevClass" : "Class";
    char text[100], interface[10] = "";
    ULONG length = 0;
    if (!compatible) {
        if (object->HubFunction >= 0) sprintf(interface, "&MI_%02x", g_device.HubFirst[object->HubFunction]);
        sprintf(text, "USB\\Vid_%04x&Pid_%04x&Rev_%04x%s", Get16(g_device.Descriptor + 8), Get16(g_device.Descriptor + 10),
                Get16(g_device.Descriptor + 12), interface);
        length += PutWide(list + length, text);
        sprintf(text, "USB\\Vid_%04x&Pid_%04x%s", Get16(g_device.Descriptor + 8), Get16(g_device.Descriptor + 10), interface);
        length += PutWide(list + length, text);
    } else {
        unsigned one = isWholeComposite ? 0 : class[0], two = isWholeComposite ? 0 : class[1], three = isWholeComposite ? 0 : class[2];
        sprintf(text, "USB\\%s_%02x&SubClass_%02x&Prot_%02x", kind, one, two, three);
        length += PutWide(list + length, text);
        sprintf(text, "USB\\%s_%02x&SubClass_%02x", kind, one, two);
        length += PutWide(list + length, text);
        sprintf(text, "USB\\%s_%02x", kind, one);
        length += PutWide(list + length, text);
        if (isWholeComposite) length += PutWide(list + length, "USB\\COMPOSITE");
    }
    list[length++] = 0;
    return length;
}

static int g_hubFails;
static NTSTATUS __stdcall HubDriver(PVOID deviceObject, PVOID irp)
{
    LOCATION *location = CURRENT(irp);
    WCHAR list[400], *answer;
    ULONG length;
    NTSTATUS status = STATUS_SUCCESS;
    MUST(location->DeviceObject == deviceObject && location->Major == IRP_MJ_PNP && location->Minor == 0x13, "the hub driver is asked for identifiers", location->Minor);
    MUST(FIELD(irp, IRP_IO_STATUS_STATUS, NTSTATUS) == STATUS_NOT_SUPPORTED, "a question begins with \"not supported\"", 0);
    if (g_hubFails) status = STATUS_INSUFFICIENT_RESOURCES;
    else {
        length = WindowsIdentifiers((const DEVICE_OBJECT_ *)deviceObject, (ULONG)location->Argument1 == 2, list);
        answer = (WCHAR *)ExAllocatePoolWithTag(PAGED_POOL, length * sizeof(WCHAR), TAG_OF_HUB_DRIVER);
        memcpy(answer, list, length * sizeof(WCHAR));
        FIELD(irp, IRP_IO_STATUS_INFORMATION, PVOID) = answer;
    }
    FIELD(irp, IRP_IO_STATUS_STATUS, NTSTATUS) = status;
    IofCompleteRequest(irp, 0);
    return status;
}

/*---------------------------------------------------------------------------
  The registry.
---------------------------------------------------------------------------*/
#define MODELS 64
typedef struct _MODEL { char Path[40]; UCHAR Value[4]; ULONG Bytes; } MODEL;
static MODEL g_models[MODELS];
static int   g_modelCount, g_hasModelsKey;
static void Narrow(const WCHAR *text, char *to) { while ((*to++ = (char)*text++) != 0) { } }
static MODEL *FindModel(const char *path)
{
    int index;
    for (index = 0; index < g_modelCount; index++) if (strcmp(g_models[index].Path, path) == 0) return &g_models[index];
    return NULL;
}
NTSTATUS __stdcall RtlQueryRegistryValues(ULONG relativeTo, const WCHAR *path, RTL_QUERY_REGISTRY_TABLE *query, PVOID context, PVOID environment)
{
    char name[64];
    MODEL *model;
    WCHAR valueName[] = { 'o','s','v','c',0 };
    (void)environment;
    MUST(relativeTo == REGISTRY_CONTROL && query[0].Flags == REGISTRY_QUERY_REQUIRED && query[1].QueryRoutine == NULL && query[1].Name == NULL, "one value is asked for", relativeTo);
    Narrow(path, name);
    model = FindModel(name);
    if (model == NULL) return STATUS_OBJECT_NAME_NOT_FOUND;
    return query[0].QueryRoutine(valueName, 3, model->Value, model->Bytes, context, query[0].EntryContext);
}
NTSTATUS __stdcall RtlCreateRegistryKey(ULONG relativeTo, const WCHAR *path)
{
    char name[64];
    Narrow(path, name);
    MUST(relativeTo == REGISTRY_CONTROL && strcmp(name, "usbflags") == 0, "the key of all models is made", 0);
    g_hasModelsKey = 1;
    return STATUS_SUCCESS;
}
NTSTATUS __stdcall RtlWriteRegistryValue(ULONG relativeTo, const WCHAR *path, const WCHAR *valueName, ULONG valueType, const void *data, ULONG bytes)
{
    char name[64], value[16];
    MODEL *model;
    Narrow(path, name);
    Narrow(valueName, value);
    MUST(relativeTo == REGISTRY_CONTROL && strcmp(value, "osvc") == 0 && valueType == 3 && bytes == 2, "the answer is kept as Windows XP keeps it", bytes);
    MUST(g_hasModelsKey, "the key of all models is there", 0);
    model = FindModel(name);
    if (model == NULL) { model = &g_models[g_modelCount++ % MODELS]; strcpy(model->Path, name); }
    memcpy(model->Value, data, bytes);
    model->Bytes = bytes;
    return STATUS_SUCCESS;
}

/* A device object's own key. */
typedef struct _VALUE { WCHAR Name[40]; ULONG Type, Bytes; UCHAR Data[64]; } VALUE;
typedef struct _KEY { VALUE Values[16]; int Count; int IsOpen; } KEY;
static KEY g_keys[1 + MOST_INTERFACES];
static int g_keysFail;
NTSTATUS __stdcall IoOpenDeviceRegistryKey(PVOID deviceObject, ULONG keyType, ULONG desiredAccess, HANDLE *key)
{
    KEY *opened = &g_keys[((const DEVICE_OBJECT_ *)deviceObject)->HubFunction + 1];
    MUST(keyType == 1 && desiredAccess == 3, "the device's own key is opened", keyType);
    if (g_keysFail) return STATUS_OBJECT_NAME_NOT_FOUND;
    opened->IsOpen++;
    *key = opened;
    return STATUS_SUCCESS;
}
NTSTATUS __stdcall ZwClose(HANDLE key) { ((KEY *)key)->IsOpen--; return STATUS_SUCCESS; }
static VALUE *FindValue(KEY *key, const WCHAR *name)
{
    int index, at;
    for (index = 0; index < key->Count; index++) {
        for (at = 0; name[at] == key->Values[index].Name[at] && name[at] != 0; at++) { }
        if (name[at] == key->Values[index].Name[at]) return &key->Values[index];
    }
    return NULL;
}
void __stdcall RtlInitUnicodeString(UNICODE_STRING *string, const WCHAR *text)
{
    string->Buffer = (WCHAR *)text;
    string->Length = 0;
    while (text[string->Length / 2] != 0) string->Length += 2;
    string->MaximumLength = (USHORT)(string->Length + 2);
}
static void SetValue(KEY *key, const WCHAR *name, ULONG type, const void *data, ULONG bytes)
{
    VALUE *value = FindValue(key, name);
    int at;
    if (value == NULL) value = &key->Values[key->Count++];
    for (at = 0; at < 39 && name[at] != 0; at++) value->Name[at] = name[at];
    value->Name[at] = 0;
    value->Type = type;
    value->Bytes = bytes;
    memcpy(value->Data, data, bytes < sizeof(value->Data) ? bytes : sizeof(value->Data));
}
NTSTATUS __stdcall ZwSetValueKey(HANDLE key, UNICODE_STRING *valueName, ULONG titleIndex, ULONG type, PVOID data, ULONG bytes)
{
    (void)titleIndex;
    MUST(((KEY *)key)->IsOpen == 1, "a value is written to an open key", 0);
    SetValue((KEY *)key, valueName->Buffer, type, data, bytes);
    return STATUS_SUCCESS;
}
NTSTATUS __stdcall ZwQueryValueKey(HANDLE key, UNICODE_STRING *valueName, ULONG informationClass, PVOID information, ULONG length, ULONG *returned)
{
    (void)informationClass; (void)information; (void)length;
    *returned = 16;
    return FindValue((KEY *)key, valueName->Buffer) == NULL ? STATUS_OBJECT_NAME_NOT_FOUND : STATUS_SUCCESS;
}

/*---------------------------------------------------------------------------
  The rest of the module's environment: usbd.sys as a loaded module.
---------------------------------------------------------------------------*/
BOOLEAN ExnImageBuiltForWindowsXp(const UCHAR *imageBase, ULONG imageSize) { (void)imageBase; (void)imageSize; return FALSE; }
void    ExnKeepLoadedUntilRestart(void) { }
PVOID   ExnFindLoadedExport(const char *moduleFileName, const char *name)
{
    MUST(strcmp(moduleFileName, "usbd.sys") == 0 && strcmp(name, "USBD_RestoreDevice") == 0, "usbd.sys's routine is looked for", 0);
    return (PVOID)WindowsRestoreDevice;
}
EXN_SYSTEM_MODULES *ExnTakeSystemModules(ULONG poolTag)
{
    EXN_SYSTEM_MODULES *list = (EXN_SYSTEM_MODULES *)ExAllocatePoolWithTag(PAGED_POOL, sizeof(*list), poolTag);
    if (list != NULL) { memset(list, 0, sizeof(*list)); list->NumberOfModules = 1; }
    return list;
}
BOOLEAN ExnIsModuleNamed(const EXN_SYSTEM_MODULE *module, const char *fileName) { (void)module; return strcmp(fileName, "usbd.sys") == 0; }
BOOLEAN ExnHasSequence(const EXN_CODE_IMAGE *image, const UCHAR *code, ULONG length, const USHORT *sequence, ULONG sequenceLength)
{
    (void)image; (void)length;
    return code == (const UCHAR *)WindowsRestoreDevice && sequenceLength == 8 && sequence[2] == 8;
}
ULONG ExnReplaceImports(PVOID imageBase, ULONG imageSize, const EXN_IMPORT_BINDING *bindings, ULONG count)
{
    (void)imageBase; (void)imageSize;
    if (count != 1 || bindings[0].WindowsRoutine != (PVOID)g_restoreImport) return 0;
    g_restoreImport = (RESTORE_ROUTINE)bindings[0].XpRoutine;
    return 1;
}

/*---------------------------------------------------------------------------
  What must come out, from the same bytes.
---------------------------------------------------------------------------*/
static int NameIsAllowed(const UCHAR *name)
{
    int index, length = 0;
    while (length < 8 && name[length] != 0) length++;
    for (index = 0; index < 8; index++) {
        if (index >= length) { if (name[index] != 0) return 0; continue; }
        if (strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_", name[index]) == NULL) return 0;
    }
    return 1;
}
static void AddIdentifier(WCHAR *list, ULONG *length, const char *begin, const UCHAR *name, const char *second, const UCHAR *subName)
{
    char text[64];
    sprintf(text, "%s%.8s%s%.8s", begin, name, second, subName);
    *length += PutWide(list + *length, text);
}

/* The list for a device object; `knowsDescriptors`: what the registry says by now. */
static ULONG ExpectedIdentifiers(const DEVICE_OBJECT_ *object, int hasDescriptors, WCHAR *list)
{
    const UCHAR *bytes = g_device.Functions.Bytes;
    const int first = object->HubFunction < 0 ? 0 : g_device.HubFirst[object->HubFunction];
    const int count = object->HubFunction < 0 ? g_device.Interfaces : g_device.HubCount[object->HubFunction];
    ULONG length = 0;
    int functions, index, next = -1, total = 0, chosen = -1, isRight = 1;

    if (hasDescriptors && g_device.Functions.Length >= 16 && Get16(bytes + 4) == 0x100 && Get16(bytes + 6) == 4 && bytes[8] != 0 &&
        Get32(bytes) == 16 + 24u * bytes[8] && g_device.Functions.Length == Get32(bytes)) {
        functions = bytes[8];
        for (index = 0; index < functions; index++) {
            const UCHAR *function = bytes + 16 + 24 * index;
            if (function[1] == 0 || (next >= 0 && function[0] != next) || !NameIsAllowed(function + 2) || !NameIsAllowed(function + 10) ||
                (function[2] == 0 && function[10] != 0)) isRight = 0;
            next = function[0] + function[1];
            total += function[1];
            if (function[0] == first && function[1] == count) chosen = index;
        }
        if (object->HubFunction < 0 && (total != g_device.Interfaces || functions != 1)) chosen = -1;
        if (isRight && chosen >= 0) {
            const UCHAR *function = bytes + 16 + 24 * chosen;
            if (function[10] != 0) AddIdentifier(list, &length, "USB\\MS_COMP_", function + 2, "&MS_SUBCOMP_", function + 10);
            if (function[2] != 0) AddIdentifier(list, &length, "USB\\MS_COMP_", function + 2, "", (const UCHAR *)"");
            if (object->HubFunction < 0 && IsComposite(&g_device)) {
                length += PutWide(list + length, "USB\\Class_00&SubClass_00&Prot_00");
                length += PutWide(list + length, "USB\\Class_00&SubClass_00");
                length += PutWide(list + length, "USB\\Class_00");
                list[length++] = 0;
                return length;
            }
        }
    }
    return length + WindowsIdentifiers(object, 1, list + length);
}

static void ExpectedValues(const DEVICE_OBJECT_ *object, int hasDescriptors, KEY *key)
{
    const ANSWER_BYTES *settings = &g_device.Settings[object->HubFunction < 0 ? 0 : g_device.HubFirst[object->HubFunction]];
    static const WCHAR kSemaphore[] = { 'E','x','t','P','r','o','p','D','e','s','c','S','e','m','a','p','h','o','r','e',0 };
    const ULONG one = 1;
    unsigned count, index, at, end;
    int pass;
    memset(key, 0, sizeof(*key));
    SetValue(key, kSemaphore, 4, &one, 4);
    if (!hasDescriptors || settings->Length < 10 || Get16(settings->Bytes + 4) != 0x100 || Get16(settings->Bytes + 6) != 5) return;
    count = Get16(settings->Bytes + 8);
    end = Get32(settings->Bytes);
    if (count == 0 || settings->Length != end) return;
    for (pass = 0; pass < 2; pass++)
        for (index = 0, at = 10; index < count; index++) {
            const UCHAR *property = settings->Bytes + at;
            unsigned length, nameBytes, dataBytes;
            if (at + 14 > end) return;
            length = Get32(property);
            nameBytes = Get16(property + 8);
            if (length < 14 || length > end - at || Get32(property + 4) < 1 || Get32(property + 4) > 7) return;
            if (nameBytes == 0 || (nameBytes & 1) != 0 || nameBytes + 14 > length || Get16(property + 8 + nameBytes) != 0) return;
            dataBytes = Get32(property + 10 + nameBytes);
            if (dataBytes > length - 14 - nameBytes) return;
            if (pass == 1) SetValue(key, (const WCHAR *)(property + 10), Get32(property + 4), property + 14 + nameBytes, dataBytes);
            at += length;
        }
}

/*---------------------------------------------------------------------------
  One device is plugged in.
---------------------------------------------------------------------------*/
static unsigned long g_devices, g_named, g_plain, g_written, g_resetDevices, g_withoutMemory;

static void MakeDeviceObject(DEVICE_OBJECT_ *object, int hubFunction)
{
    memset(object, 0, sizeof(*object));
    FIELD(object, 0x1C, ULONG) = 0x1000;                /* DO_BUS_ENUMERATED_DEVICE */
    FIELD(object, 0x30, CHAR) = STACK_OF_DEVICE;
    object->HubFunction = hubFunction;
}

/* The Plug and Play manager's question, which the module may leave to the driver. */
static NTSTATUS Ask(DEVICE_OBJECT_ *object, UCHAR minorFunction, ULONG argument, WCHAR **list)
{
    IRP *irp = (IRP *)calloc(1, sizeof(*irp));
    NTSTATUS status = STATUS_UNSUCCESSFUL;
    FIELD(irp, IRP_STACK_COUNT, CHAR) = STACK_OF_DEVICE;
    FIELD(irp, IRP_CURRENT_LOCATION, CHAR) = 1;
    CURRENT(irp) = irp->Locations;
    FIELD(irp, IRP_IO_STATUS_STATUS, NTSTATUS) = STATUS_NOT_SUPPORTED;
    irp->Locations[0].Major = IRP_MJ_PNP;
    irp->Locations[0].Minor = minorFunction;
    irp->Locations[0].Argument1 = (PVOID)argument;
    irp->Locations[0].DeviceObject = object;
    if (!ExnAnswerForUsbDevice(object, irp, (const UCHAR *)irp->Locations, HubDriver, &status)) {
        MUST(minorFunction == 0x0B, "the question for the identifiers is answered", minorFunction);
        status = STATUS_SUCCESS;
    } else {
        MUST(minorFunction == 0x13 && argument == 2, "no other question is answered", minorFunction);
        MUST(status == FIELD(irp, IRP_IO_STATUS_STATUS, NTSTATUS), "the status is the request's", status);
        MUST(FIELD(irp, IRP_CURRENT_LOCATION, CHAR) == 2, "the request is complete", 0);
        *list = FIELD(irp, IRP_IO_STATUS_INFORMATION, WCHAR *);
    }
    free(irp);
    return status;
}

static void CheckList(const DEVICE_OBJECT_ *object, int hasDescriptors, const WCHAR *list)
{
    WCHAR expected[800], windows[400];
    ULONG length = ExpectedIdentifiers(object, hasDescriptors, expected), windowsLength = WindowsIdentifiers(object, 1, windows);
    const ULONG bytes = ((const POOL *)list - 1)->Bytes;
    int isExpected = bytes >= length * 2 && memcmp(list, expected, length * 2) == 0;
    int isWindows = bytes >= windowsLength * 2 && memcmp(list, windows, windowsLength * 2) == 0;
    MUST(isExpected || (g_memoryHasFailed && isWindows), "the identifiers are the device's", object->HubFunction);
    MUST(((const POOL *)list - 1)->Type == PAGED_POOL, "the list is the Plug and Play manager's to free", 0);
    if (length != windowsLength || !isWindows) g_named++; else g_plain++;
}
static void CheckValues(const DEVICE_OBJECT_ *object, int hasDescriptors)
{
    KEY expected, *key = &g_keys[object->HubFunction + 1];
    int index;
    MUST(key->IsOpen == 0, "the device's key is closed", key->IsOpen);
    if (g_keysFail) { MUST(key->Count == 0, "no key, no value", key->Count); return; }
    ExpectedValues(object, hasDescriptors, &expected);
    if (g_memoryHasFailed && key->Count == 1) return;
    MUST(key->Count == expected.Count, "the values are the device's", key->Count * 100 + expected.Count);
    for (index = 0; index < expected.Count && index < key->Count; index++) {
        VALUE *value = FindValue(key, expected.Values[index].Name);
        MUST(value != NULL && value->Type == expected.Values[index].Type && value->Bytes == expected.Values[index].Bytes &&
             memcmp(value->Data, expected.Values[index].Data, value->Bytes < 64 ? value->Bytes : 64) == 0, "each value is as the device has it", index);
    }
    if (expected.Count > 1) g_written++;
}

static int RegistryHasDescriptors(void)
{
    char path[40];
    MODEL *model;
    sprintf(path, "usbflags\\%04X%04X%04X", Get16(g_device.Descriptor + 8), Get16(g_device.Descriptor + 10), Get16(g_device.Descriptor + 12));
    model = FindModel(path);
    return model != NULL && model->Bytes == 2 ? model->Value[0] : -1;
}

static void PlugIn(void)
{
    DEVICE_OBJECT_ objects[1 + MOST_INTERFACES];
    int index, known, hadNumbers, hasDescriptors, turn;
    long allocations = g_allocations, requests = g_requests;
    WCHAR *list;

    MakeDevice(&g_device);
    g_devices++;
    g_memoryHasFailed = 0;
    g_memoryFails = OneIn(5);
    g_hubFails = OneIn(40);
    g_keysFail = OneIn(25);
    memset(g_keys, 0, sizeof(g_keys));
    g_record = NewRecord();
    if (OneIn(30)) {                                    /* somebody has written nonsense there */
        sprintf(g_models[g_modelCount].Path, "usbflags\\%04X%04X%04X", Get16(g_device.Descriptor + 8), Get16(g_device.Descriptor + 10), Get16(g_device.Descriptor + 12));
        if (FindModel(g_models[g_modelCount].Path) == NULL) { g_models[g_modelCount].Bytes = 1 + 2 * Chance(2); g_modelCount++; }
    }
    known = RegistryHasDescriptors();
    /* Devices of one model have the same answer: the registry says it for all of them. */
    if (known == 1) {
        char path[40];
        g_device.Text = TEXT_RIGHT;
        sprintf(path, "usbflags\\%04X%04X%04X", Get16(g_device.Descriptor + 8), Get16(g_device.Descriptor + 10), Get16(g_device.Descriptor + 12));
        g_device.VendorCode = FindModel(path)->Value[1];
    }
    hadNumbers = Get16(g_device.Descriptor + 8) != 0 || g_device.Descriptor[15] != 0 || g_device.Descriptor[16] != 0;

    for (index = -1; index < (IsComposite(&g_device) ? g_device.HubFunctions : 0); index++) {
        DEVICE_OBJECT_ *object = &objects[index + 1];
        MakeDeviceObject(object, index);
        if (index == 0) { g_device.IsConfigured = 1; g_record->Configuration = g_record; }     /* the composite device has started */
        for (turn = 0; turn < 2; turn++) {
            list = NULL;
            NTSTATUS status = Ask(object, 0x13, 2, &list);
            hasDescriptors = RegistryHasDescriptors() == 1;
            if (g_hubFails || list == NULL) {
                MUST((g_hubFails || g_memoryHasFailed) && !NT_SUCCESS(status) && list == NULL, "the hub driver's failure is told", status);
            } else {
                MUST(status == STATUS_SUCCESS, "the identifiers are there", status);
                CheckList(object, hasDescriptors, list);
                ExFreePool(list);
            }
        }
        Ask(object, 0x0B, 0, NULL);
        hasDescriptors = RegistryHasDescriptors() == 1;
        if (!g_hubFails) CheckValues(object, hasDescriptors);
        if (g_keys[index + 1].Count > 1) {              /* somebody gives the device another name; it is plugged in again */
            VALUE *value = &g_keys[index + 1].Values[1];
            value->Bytes = 2;
            value->Data[0] = 0xAB;
            Ask(object, 0x0B, 0, NULL);
            MUST(value->Bytes == 2 && value->Data[0] == 0xAB, "the settings are written once", value->Bytes);
        }
        MUST(!g_device.IsGone && !g_device.IsConfused, "the device works after it was asked", g_device.Text);
    }
    if (known >= 0 || !hadNumbers) MUST(g_device.Questions == 0, "nobody is asked whose answer is known", g_device.Questions);
    else if (!g_memoryHasFailed) MUST(g_device.Questions == !g_hubFails, "a model is asked once", g_device.Questions);
    MUST(g_device.Resets <= g_device.Questions + g_memoryHasFailed, "only a device that was asked is reset", g_device.Resets);
    if (g_device.Questions != 0 && !HasText()) MUST(g_device.Resets != 0, "a device that has no answer is reset", g_device.Text);
    if (g_device.Questions != 0 && HasText() && !g_memoryHasFailed) MUST(g_device.Resets == 0, "a device with an answer is not reset", 0);
    if (g_device.Questions != 0) MUST(RegistryHasDescriptors() == HasText(), "the registry has the answer", RegistryHasDescriptors());
    g_resetDevices += g_device.Resets != 0;
    g_withoutMemory += g_memoryHasFailed != 0;
    MUST(g_allocations == allocations && g_requests == requests && g_waiting == NULL, "nothing is left over", g_allocations - allocations);
    free(g_record);
    g_records--;
    MUST(g_records == 0, "every record of the device is freed", g_records);
    UnmakeDevice(&g_device);
}

int main(int argc, char **argv)
{
    unsigned first = argc > 1 ? (unsigned)atoi(argv[1]) : 1, seeds = argc > 2 ? (unsigned)atoi(argv[2]) : 100, device;
    DEVICE_OBJECT_ hub;
    UCHAR stack[IO_STACK_LOCATION_BYTES] = { IRP_MJ_PNP, 0x13, 0, 0, 2 };     /* the compatible identifiers */
    NTSTATUS status;

    ExnBindUsbDeviceReset(NULL, 0);
    MUST(g_restoreImport != WindowsRestoreDevice, "usbhub.sys's reset leads through the module", 0);
    /* A hub's own device object is not a device it has found. */
    memset(&hub, 0, sizeof(hub));
    MUST(!ExnAnswerForUsbDevice(&hub, NULL, stack, HubDriver, &status), "a hub itself is left alone", 0);
    for (g_seed = first; g_seed < first + seeds; g_seed++) {
        g_random = g_seed * 0x9E3779B97F4A7C15ULL;
        g_modelCount = g_hasModelsKey = 0;
        memset(g_models, 0, sizeof(g_models));
        for (device = 0; device < 24; device++) PlugIn();
    }
    if (g_failures == 0)
        printf("PASS %lu devices: %lu lists with the device's own identifiers, %lu without, %lu keys with its settings, %lu devices reset, %lu short of memory\n",
               g_devices, g_named, g_plain, g_written, g_resetDevices, g_withoutMemory);
    printf("RESULT checks=%d failures=%d\n", g_checks, g_failures);
    return g_failures != 0;
}
