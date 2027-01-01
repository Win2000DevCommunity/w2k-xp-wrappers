/*============================================================================
 * exntos_ctlcodes.c -- the device control codes (IOCTL) that Windows XP's
 *                      drivers answer and Windows 2000's do not: how they
 *                      reach the code that answers them here.
 *
 * WHY
 * ---
 * A program asks a device with DeviceIoControl, a driver with a request of the
 * same kind (IRP_MJ_DEVICE_CONTROL). Windows XP gave its drivers new codes --
 * a disk's size beyond what cylinders can say, a partition table in the form
 * that knows GUID partitions, a volume's length --, and programs written for
 * Windows XP use them without another way. Windows 2000's drivers pass a code
 * they do not know down to the next driver until the last one answers
 * STATUS_INVALID_DEVICE_REQUEST (ERROR_INVALID_FUNCTION).
 *
 * HOW
 * ---
 * Windows 2000's drivers stay as they are, on the disk and in memory. A driver
 * tells the kernel where its requests go in its driver object, one routine for
 * each kind; for the drivers in g_servedDrivers ExNtos.sys puts its own routine
 * in the place for device control, in memory, and keeps the driver's
 * (ServeDriver). The routine (DispatchDeviceControl) looks the code up in the
 * driver's list. A code that is not there goes to the driver at once, and so
 * does every request above PASSIVE_LEVEL, where nothing here could wait.
 *
 * A handler for a class driver (disk.sys, cdrom.sys) runs while the device
 * cannot go away, as the driver's own routines do. And where a driver of Windows
 * XP keeps a drive for one program, more kinds of request than control codes
 * have to be looked at first: a gate sees them before the driver
 * (DispatchThroughGate).
 *
 * The same way a part of ExNtos.sys answers questions of the Plug and Play manager's
 * to the devices of a driver, where Windows XP's driver has more to say
 * (exntos_usbmsdescriptors.c).
 *
 * A handler answers with what Windows 2000's own drivers know: it asks the
 * same device with the older codes (ExnAskDevice) and gives the answer the form
 * and the rules of Windows XP's driver. What a handler does and where it has it
 * from is told where it stands.
 *
 * Nearly all of the codes hand their data over in the system's buffer
 * (METHOD_BUFFERED). For the few others a handler finds the caller's own memory,
 * locked by the I/O manager, with ExnDirectBuffer.
 *
 * WHEN
 * ----
 * The drivers of the disks start before the kernel calls ExNtos.sys back with
 * the system's volume there; those present then are served from then on
 * (ExnServeControlCodes). A driver that is loaded later -- for a CD-ROM drive
 * plugged in, say -- is looked for as soon as the kernel has loaded its file: a
 * thread waits until it has started (ExnServedDriverLoaded). For a driver whose
 * devices are asked by the Plug and Play manager that could be too late: it makes a
 * device, and the questions come at once. Such a driver is served when it is about
 * to make its first one, by which time it has started (CreateServedDevice stands
 * in its imports for IoCreateDevice).
 *============================================================================*/
#include "exntos.h"
#include "exntos_class.h"
#include "exntos_ctlcodes.h"

__declspec(dllimport) extern PVOID IoDriverObjectType;
__declspec(dllimport) NTSTATUS __stdcall ObReferenceObjectByName(UNICODE_STRING *objectName, ULONG attributes,
                                                                 PVOID passedAccessState, ULONG desiredAccess,
                                                                 PVOID objectType, CHAR accessMode, PVOID parseContext,
                                                                 PVOID *object);
__declspec(dllimport) NTSTATUS __stdcall PsCreateSystemThread(HANDLE *thread, ULONG desiredAccess,
                                                              OBJECT_ATTRIBUTES *attributes, HANDLE process,
                                                              PVOID clientId, void (__stdcall *startRoutine)(PVOID),
                                                              PVOID startContext);
__declspec(dllimport) void     __stdcall IoSetHardErrorOrVerifyDevice(PVOID irp, PVOID deviceObject);
__declspec(dllimport) PVOID    __stdcall MmMapLockedPagesSpecifyCache(PVOID mdl, CHAR accessMode, int cacheType,
                                                                      PVOID baseAddress, ULONG bugCheckOnFailure,
                                                                      int priority);

/* MDL, the description of memory that is locked. */
#define MDL_FLAGS                       0x06    /* USHORT                                     */
#define MDL_MAPPED_TO_SYSTEM_VA         0x0001
#define MDL_SOURCE_IS_NONPAGED_POOL     0x0004
#define MDL_MAPPED_SYSTEM_VA            0x0C    /* PVOID, with one of the two flags           */
#define MM_CACHED                       1
#define NORMAL_PAGE_PRIORITY            16

/* DRIVER_OBJECT.Flags: made with IoCreateDriver; DriverEntry succeeded. */
#define DRVO_BUILTIN_DRIVER             0x04
#define DRVO_INITIALIZED                0x10
#define THREAD_ALL_ACCESS_RIGHTS        0x001F03FFUL
#define START_POLL_INTERVAL             (-100 * 10000LL)    /* 100 ms                         */
#define START_POLL_COUNT                600u                /* one minute of them             */

/* Statuses that say something about the medium: the I/O manager notes the
   device for the file system to verify it, as disk.sys does. */
#define STATUS_VERIFY_REQUIRED          ((NTSTATUS)0x80000016L)
#define STATUS_WRONG_VOLUME             ((NTSTATUS)0xC0000012L)
#define STATUS_UNRECOGNIZED_MEDIA       ((NTSTATUS)0xC0000014L)
#define STATUS_DEVICE_NOT_READY         ((NTSTATUS)0xC00000A3L)

/*----------------------------------------------------------------------------
 * The drivers served.
 *--------------------------------------------------------------------------*/
#define STATUS_DEVICE_DOES_NOT_EXIST    ((NTSTATUS)0xC00000C0L)
#define FUNCTION_BIT(majorFunction)     (1UL << (majorFunction))
#define DRIVE_FUNCTIONS                 (FUNCTION_BIT(IRP_MJ_CLOSE) | FUNCTION_BIT(IRP_MJ_READ) | FUNCTION_BIT(IRP_MJ_WRITE) | \
                                         FUNCTION_BIT(IRP_MJ_PNP))

typedef struct _SERVED_DRIVER {
    const char             *FileName;           /* in lower case; NULL: a part of the kernel  */
    const WCHAR            *ObjectName;
    const EXN_CONTROL_CODE *Codes;
    BOOLEAN                 IsClassDriver;      /* its devices have classpnp.sys's extension  */
    EXN_REQUEST_GATE        Gate;               /* sees control codes and the next, or NULL   */
    ULONG                   GatedFunctions;     /* FUNCTION_BITs; without a gate only IRP_MJ_PNP */
    EXN_DEVICE_REMOVED      DeviceRemoved;      /* or NULL                                    */
    EXN_DRIVER_SERVED       Served;             /* or NULL                                    */
    EXN_PLUG_AND_PLAY       PlugAndPlay;        /* or NULL; then IRP_MJ_PNP is a gated function */
    PVOID volatile          DriverObject;       /* NULL: not served yet                       */
    DRIVER_DISPATCH         Own[IRP_MJ_MAXIMUM_FUNCTION + 1];   /* the driver's routines      */
} SERVED_DRIVER;

static SERVED_DRIVER g_servedDrivers[] = {
    { "disk.sys",     L"\\Driver\\Disk",     g_exnDiskControlCodes,      TRUE,  NULL, 0, NULL, ExnExtendDiskWmi },
    { "cdrom.sys",    L"\\Driver\\Cdrom",    g_exnCdRomControlCodes,     TRUE, ExnGateCdRomRequest, DRIVE_FUNCTIONS, ExnForgetCdRomDevice },
    { "sfloppy.sys",  L"\\Driver\\Sfloppy",  g_exnClassDriverCodes,      TRUE },
    { "partmgr.sys",  L"\\Driver\\PartMgr",  g_exnPartitionManagerCodes },
    { "ftdisk.sys",   L"\\Driver\\Ftdisk",   g_exnVolumeManagerCodes },
    { "dmio.sys",     L"\\Driver\\dmio",     g_exnDynamicDiskCodes },
    { "mountmgr.sys", L"\\Driver\\MountMgr", g_exnMountManagerCodes },
    { "atapi.sys",    L"\\Driver\\atapi",    g_exnAtaControlCodes,       FALSE, NULL, FUNCTION_BIT(IRP_MJ_PNP), ExnForgetAtaDrive },
    { "usbhub.sys",   L"\\Driver\\usbhub",   g_exnUsbHubControlCodes,    FALSE, NULL, FUNCTION_BIT(IRP_MJ_PNP), NULL,
      ExnExtendUsbHubWmi, ExnAnswerForUsbDevice },
    { "usbhub20.sys", L"\\Driver\\usbhub20", g_exnUsb2HubControlCodes,   FALSE, NULL, FUNCTION_BIT(IRP_MJ_PNP), NULL,
      ExnExtendUsbHubWmi, ExnAnswerForUsbDevice },
    { "ksecdd.sys",   L"\\Driver\\KSecDD",   g_exnSecurityCodes },
    { "tcpip.sys",    L"\\Driver\\Tcpip",    g_exnIpControlCodes,        FALSE, ExnGateIpRequest },
    { NULL,           L"\\Driver\\WMI",      g_exnTraceControlCodes },
};
#define SERVED_DRIVER_COUNT             (sizeof(g_servedDrivers) / sizeof(g_servedDrivers[0]))
static KMUTEX g_servingLock;                    /* one thread at a time puts routines into a driver object */

/* In the stack location of a request that is for the driver itself: a
   METHOD_BUFFERED request has nothing else there. */
static const ULONG g_forTheDriver = 0;

static const SERVED_DRIVER *ServedDriverOf(PVOID deviceObject)
{
    PVOID driverObject = *(PVOID *)((UCHAR *)deviceObject + DEVICE_OBJECT_DRIVER_OBJECT);
    ULONG index;
    for (index = 0; index < SERVED_DRIVER_COUNT; index++)
        if (g_servedDrivers[index].DriverObject == driverObject) return &g_servedDrivers[index];
    return NULL;
}

static EXN_CONTROL_HANDLER HandlerOf(const EXN_CONTROL_CODE *codes, ULONG ioControlCode)
{
    for (; codes->Handler != NULL; codes++)
        if (codes->IoControlCode == ioControlCode) return codes->Handler;
    return NULL;
}

/*----------------------------------------------------------------------------
 * Requests.
 *--------------------------------------------------------------------------*/
static BOOLEAN IsAboutTheMedium(NTSTATUS status)
{
    return status == STATUS_VERIFY_REQUIRED || status == STATUS_WRONG_VOLUME || status == STATUS_NO_MEDIA_IN_DEVICE ||
           status == STATUS_UNRECOGNIZED_MEDIA || status == STATUS_MEDIA_WRITE_PROTECTED ||
           status == STATUS_DEVICE_NOT_READY || status == STATUS_IO_TIMEOUT;
}

static NTSTATUS EndRequest(PVOID irp, NTSTATUS status, ULONG returnedLength)
{
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = status;
    *(ULONG *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = returnedLength;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

/* IRP_MJ_DEVICE_CONTROL of every driver served. */
static NTSTATUS __stdcall DispatchDeviceControl(PVOID deviceObject, PVOID irp)
{
    const SERVED_DRIVER *driver = ServedDriverOf(deviceObject);
    const UCHAR *stack = *(const UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION);
    EXN_CONTROL_REQUEST request;
    EXN_CONTROL_HANDLER handler;
    NTSTATUS status;

    if (driver == NULL) return EndRequest(irp, STATUS_INVALID_DEVICE_REQUEST, 0);   /* cannot be: every driver sent here has its record */
    if (driver->Gate != NULL && !NT_SUCCESS(status = driver->Gate(deviceObject, irp, stack))) return EndRequest(irp, status, 0);
    request.IoControlCode = *(const ULONG *)(stack + STACK_IO_CONTROL_CODE);
    handler = HandlerOf(driver->Codes, request.IoControlCode);
    if (handler == NULL || KeGetCurrentIrql() != PASSIVE_IRQL ||
        *(const void *const *)(stack + STACK_TYPE3_INPUT_BUFFER) == &g_forTheDriver)
        return driver->Own[IRP_MJ_DEVICE_CONTROL](deviceObject, irp);

    request.DeviceObject = deviceObject;
    request.Buffer = *(UCHAR **)((UCHAR *)irp + IRP_SYSTEM_BUFFER);
    request.DirectMemory = *(PVOID *)((UCHAR *)irp + IRP_MDL_ADDRESS);
    request.InputLength = *(const ULONG *)(stack + STACK_INPUT_BUFFER_LENGTH);
    request.OutputLength = *(const ULONG *)(stack + STACK_OUTPUT_BUFFER_LENGTH);
    request.Returned = 0;
    request.FileObject = *(PVOID const *)(stack + STACK_FILE_OBJECT);
    request.StackFlags = stack[STACK_FLAGS];
    request.RequestorMode = *(const CHAR *)((UCHAR *)irp + IRP_REQUESTOR_MODE);
    if (driver->IsClassDriver && !ExnEnterClassDevice(deviceObject, irp)) return EndRequest(irp, STATUS_DEVICE_DOES_NOT_EXIST, 0);
    status = handler(&request);
    if (driver->IsClassDriver) ExnLeaveClassDevice(deviceObject, irp);
    if (status == EXN_LEFT_TO_THE_DRIVER) return driver->Own[IRP_MJ_DEVICE_CONTROL](deviceObject, irp);
    if (IsAboutTheMedium(status)) IoSetHardErrorOrVerifyDevice(irp, deviceObject);
    return EndRequest(irp, status, request.Returned);
}

/* The other requests a gate looks at, the Plug and Play manager's questions, and the
   removal of a device. */
static NTSTATUS __stdcall DispatchThroughGate(PVOID deviceObject, PVOID irp)
{
    const SERVED_DRIVER *driver = ServedDriverOf(deviceObject);
    const UCHAR *stack = *(const UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION);
    UCHAR majorFunction = stack[STACK_MAJOR_FUNCTION], minorFunction = stack[STACK_MINOR_FUNCTION];
    NTSTATUS status;

    if (driver == NULL) return EndRequest(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    if (majorFunction != IRP_MJ_PNP) {
        status = driver->Gate(deviceObject, irp, stack);
        return NT_SUCCESS(status) ? driver->Own[majorFunction](deviceObject, irp) : EndRequest(irp, status, 0);
    }
    if (driver->PlugAndPlay != NULL && driver->PlugAndPlay(deviceObject, irp, stack, driver->Own[IRP_MJ_PNP], &status)) return status;
    /* The driver waits for the handlers that are under way; then nobody asks
       for this device any more. */
    status = driver->Own[IRP_MJ_PNP](deviceObject, irp);
    if (minorFunction == IRP_MN_REMOVE_DEVICE && driver->DeviceRemoved != NULL) driver->DeviceRemoved(deviceObject);
    return status;
}

PVOID ExnDirectBuffer(const EXN_CONTROL_REQUEST *request)
{
    UCHAR *mdl = (UCHAR *)request->DirectMemory;
    if (mdl == NULL) return NULL;
    if ((*(const USHORT *)(mdl + MDL_FLAGS) & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL)) != 0)
        return *(PVOID *)(mdl + MDL_MAPPED_SYSTEM_VA);
    return MmMapLockedPagesSpecifyCache(mdl, KERNEL_MODE, MM_CACHED, NULL, FALSE, NORMAL_PAGE_PRIORITY);
}

NTSTATUS ExnAskDevice(const EXN_CONTROL_REQUEST *request, ULONG ioControlCode, const void *input, ULONG inputLength,
                      void *output, ULONG outputLength, ULONG *returnedLength)
{
    return ExnSendDeviceControlAs(request->DeviceObject, ioControlCode, input, inputLength, output, outputLength,
                                  request->StackFlags, NULL, returnedLength);
}

NTSTATUS ExnAskDriverItself(const EXN_CONTROL_REQUEST *request, ULONG ioControlCode, const void *input, ULONG inputLength,
                            void *output, ULONG outputLength, ULONG *returnedLength)
{
    return ExnSendDeviceControlAs(request->DeviceObject, ioControlCode, input, inputLength, output, outputLength,
                                  request->StackFlags, &g_forTheDriver, returnedLength);
}

/*----------------------------------------------------------------------------
 * Serving a driver.
 *--------------------------------------------------------------------------*/
/* The I/O manager notes when a driver's DriverEntry has succeeded. Windows 2000
   does not for those that are a part of the kernel (IoCreateDriver, unlike
   Windows XP's); they have started before any file is loaded. */
static BOOLEAN HasStarted(const SERVED_DRIVER *served, PVOID driverObject)
{
    ULONG startedFlag = served->FileName != NULL ? DRVO_INITIALIZED : DRVO_BUILTIN_DRIVER;
    return (*(const ULONG *)((UCHAR *)driverObject + DRIVER_OBJECT_FLAGS) & startedFlag) != 0;
}

/* Puts the routines of this file into a driver that has started. TRUE when the
   driver is served now. */
static BOOLEAN ServeDriver(SERVED_DRIVER *served)
{
    UNICODE_STRING name;
    PVOID driverObject;
    DRIVER_DISPATCH volatile *routines;
    BOOLEAN isServed = FALSE;
    ULONG functions, majorFunction;

    RtlInitUnicodeString(&name, served->ObjectName);
    if (!NT_SUCCESS(ObReferenceObjectByName(&name, OBJ_CASE_INSENSITIVE, NULL, 0, IoDriverObjectType, KERNEL_MODE, NULL,
                                            &driverObject)))
        return FALSE;
    routines = (DRIVER_DISPATCH volatile *)((UCHAR *)driverObject + DRIVER_OBJECT_MAJOR_FUNCTION);
    KeWaitForSingleObject(&g_servingLock, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    if (routines[IRP_MJ_DEVICE_CONTROL] == DispatchDeviceControl) {
        isServed = TRUE;
    } else if (HasStarted(served, driverObject) && (!served->IsClassDriver || ExnLearnClassLibrary())) {
        /* The record first: the driver's requests come here from the moment
           the routines stand in its driver object. */
        functions = FUNCTION_BIT(IRP_MJ_DEVICE_CONTROL) | served->GatedFunctions;
        for (majorFunction = 0; majorFunction <= IRP_MJ_MAXIMUM_FUNCTION; majorFunction++) served->Own[majorFunction] = routines[majorFunction];
        InterlockedExchange((LONG volatile *)&served->DriverObject, (LONG)driverObject);
        for (majorFunction = 0; majorFunction <= IRP_MJ_MAXIMUM_FUNCTION; majorFunction++)
            if ((functions & FUNCTION_BIT(majorFunction)) != 0)
                InterlockedExchange((LONG volatile *)&routines[majorFunction],
                                    (LONG)(majorFunction == IRP_MJ_DEVICE_CONTROL ? DispatchDeviceControl : DispatchThroughGate));
        if (served->Served != NULL) served->Served(driverObject);
        isServed = TRUE;
    }
    KeReleaseMutex(&g_servingLock, FALSE);
    ObfDereferenceObject(driverObject);
    return isServed;
}

void ExnPrepareServedDrivers(void)
{
    KeInitializeMutex(&g_servingLock, 0);
}

void ExnServeControlCodes(void)
{
    ULONG index;
    BOOLEAN anyServed = FALSE;
    for (index = 0; index < SERVED_DRIVER_COUNT; index++)
        if (ServeDriver(&g_servedDrivers[index])) anyServed = TRUE;
    if (anyServed) ExnKeepLoadedUntilRestart();         /* their requests come here from now on */
}

/* A driver whose file the kernel has just loaded, once it has started. */
static void __stdcall ServeDriverWhenStarted(PVOID startContext)
{
    LONGLONG interval = START_POLL_INTERVAL;
    ULONG poll;
    for (poll = 0; poll < START_POLL_COUNT; poll++) {
        KeDelayExecutionThread(KERNEL_MODE, FALSE, &interval);
        if (ServeDriver((SERVED_DRIVER *)startContext)) break;
    }
    /* A system thread ends when its routine returns. */
}

/* IoCreateDevice for a driver whose devices the Plug and Play manager asks at once. */
static NTSTATUS __stdcall CreateServedDevice(PVOID driverObject, ULONG deviceExtensionSize, UNICODE_STRING *deviceName,
                                             ULONG deviceType, ULONG deviceCharacteristics, BOOLEAN exclusive, PVOID *deviceObject)
{
    const UNICODE_STRING *driverName = (const UNICODE_STRING *)((const UCHAR *)driverObject + DRIVER_OBJECT_DRIVER_NAME);
    ULONG index;
    for (index = 0; index < SERVED_DRIVER_COUNT; index++) {
        const WCHAR *objectName = g_servedDrivers[index].ObjectName;
        if (g_servedDrivers[index].PlugAndPlay != NULL &&
            ExnWideEqualCaseless(objectName, ExnWideLength(objectName), driverName->Buffer, driverName->Length / sizeof(WCHAR)))
            ServeDriver(&g_servedDrivers[index]);
    }
    return IoCreateDevice(driverObject, deviceExtensionSize, deviceName, deviceType, deviceCharacteristics, exclusive, deviceObject);
}

static BOOLEAN BindDeviceCreation(PVOID imageBase, ULONG imageSize)
{
    EXN_IMPORT_BINDING binding;
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"IoCreateDevice");
    binding.WindowsRoutine = MmGetSystemRoutineAddress(&name);
    binding.XpRoutine = (PVOID)CreateServedDevice;
    return ExnReplaceImports(imageBase, imageSize, &binding, 1) != 0;
}

/* Whether a file's path ends with `fileName` (in lower case). */
static BOOLEAN PathEndsWith(const UNICODE_STRING *path, const char *fileName)
{
    ULONG length = path->Length / sizeof(WCHAR), nameLength = 0, index;
    const WCHAR *name;
    while (fileName[nameLength] != 0) nameLength++;
    if (length < nameLength || (length > nameLength && path->Buffer[length - nameLength - 1] != '\\')) return FALSE;
    name = path->Buffer + length - nameLength;
    for (index = 0; index < nameLength; index++) {
        WCHAR character = name[index];
        if (character >= 'A' && character <= 'Z') character += 'a' - 'A';
        if (character != (WCHAR)fileName[index]) return FALSE;
    }
    return TRUE;
}

void ExnServedDriverLoaded(const UNICODE_STRING *fullImageName, PVOID imageBase, ULONG imageSize)
{
    OBJECT_ATTRIBUTES attributes;
    HANDLE thread;
    ULONG index;
    for (index = 0; index < SERVED_DRIVER_COUNT; index++) {
        if (g_servedDrivers[index].FileName == NULL || !PathEndsWith(fullImageName, g_servedDrivers[index].FileName)) continue;
        if (g_servedDrivers[index].PlugAndPlay != NULL && BindDeviceCreation(imageBase, imageSize)) {
            ExnKeepLoadedUntilRestart();        /* the driver calls into ExNtos.sys from now on */
            continue;
        }
        ExnInitializeAttributes(&attributes, NULL, NULL);
        if (NT_SUCCESS(PsCreateSystemThread(&thread, THREAD_ALL_ACCESS_RIGHTS, &attributes, NULL, NULL, ServeDriverWhenStarted,
                                            &g_servedDrivers[index]))) {
            ZwClose(thread);
            ExnKeepLoadedUntilRestart();        /* the thread runs this driver's code */
        }
    }
}
