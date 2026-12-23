/*===========================================================================
  xppnpdrivertest_driver.c -- XPPNPP.SYS (built for Windows XP, subsystem
                    5.01) and XPPNP0.SYS (the same source built for Windows
                    2000, subsystem 5.00): a Plug and Play driver that the
                    service control manager starts before any device uses
                    it, for the test of Windows XP's rule on Windows 2000
                    (modules/exntos/exntos_driverload.c). test/
                    xppnpdrivertest.c (XPPNPT.EXE) starts it as the
                    demand-start service "XpPnpProbe" (or "XpPnpProbe0").

  DriverEntry sets an AddDevice routine -- what makes it a Plug and Play
  driver -- and makes an unnamed control device object, as Kaspersky
  Anti-Virus 2019's klif does; no device node names it. Windows XP keeps such
  a driver loaded; Windows 2000 unloads it again after DriverEntry
  (IopStartDriverDevices: STATUS_PLUGPLAY_NO_DEVICE). In its own service key
  it records ProbeDriverEntry (1, from DriverEntry) and ProbeUnloaded (1,
  from the unload routine, which deletes the device).
===========================================================================*/
#include "exntos.h"

#define DRIVER_OBJECT_DRIVER_EXTENSION  0x18    /* DRIVER_OBJECT.DriverExtension   */
#define DRIVER_EXTENSION_ADD_DEVICE     0x04    /* DRIVER_EXTENSION.AddDevice      */
#define DRIVER_OBJECT_DRIVER_UNLOAD     0x34    /* DRIVER_OBJECT.DriverUnload      */
#define FILE_DEVICE_UNKNOWN_TYPE        0x22

#define SERVICE_KEY_CHARACTERS 200
static WCHAR          g_serviceKeyBuffer[SERVICE_KEY_CHARACTERS];
static UNICODE_STRING g_serviceKey;
static PVOID          g_controlDevice;

/* One DWORD value in the driver's own service key. */
static void RecordValue(const WCHAR *valueName, ULONG value)
{
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING name;
    HANDLE key;
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &g_serviceKey;
    attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_SET_VALUE_ACCESS, &attributes))) return;
    RtlInitUnicodeString(&name, valueName);
    ZwSetValueKey(key, &name, 0, REG_DWORD_TYPE, &value, sizeof(value));
    ZwClose(key);
}

/* AddDevice: called for a device node that names the driver -- none does in
   the test; a real filter would attach to the device here. */
static NTSTATUS __stdcall AddDevice(PVOID driverObject, PVOID physicalDeviceObject)
{
    (void)driverObject;
    (void)physicalDeviceObject;
    return STATUS_SUCCESS;
}

static void __stdcall DriverUnload(PVOID driverObject)
{
    (void)driverObject;
    if (g_controlDevice != NULL) IoDeleteDevice(g_controlDevice);
    g_controlDevice = NULL;
    RecordValue(L"ProbeUnloaded", 1);
}

NTSTATUS __stdcall DriverEntry(PVOID driverObject, UNICODE_STRING *registryPath)
{
    UCHAR *driverExtension = *(UCHAR **)((UCHAR *)driverObject + DRIVER_OBJECT_DRIVER_EXTENSION);
    ULONG copy = registryPath->Length < sizeof(g_serviceKeyBuffer) - sizeof(WCHAR)
               ? registryPath->Length : sizeof(g_serviceKeyBuffer) - sizeof(WCHAR);
    NTSTATUS status;
    memcpy(g_serviceKeyBuffer, registryPath->Buffer, copy);
    g_serviceKey.Buffer = g_serviceKeyBuffer;
    g_serviceKey.Length = (USHORT)copy;
    g_serviceKey.MaximumLength = sizeof(g_serviceKeyBuffer);

    status = IoCreateDevice(driverObject, 0, NULL, FILE_DEVICE_UNKNOWN_TYPE, 0, FALSE, &g_controlDevice);
    if (!NT_SUCCESS(status)) return status;
    *(PVOID *)(driverExtension + DRIVER_EXTENSION_ADD_DEVICE) = (PVOID)AddDevice;
    *(PVOID *)((UCHAR *)driverObject + DRIVER_OBJECT_DRIVER_UNLOAD) = (PVOID)DriverUnload;
    RecordValue(L"ProbeDriverEntry", 1);
    return STATUS_SUCCESS;
}
