/*===========================================================================
  xpdrvsettingstest_driver.c -- XPDRVSP.SYS: a driver built for Windows XP
                    (subsystem 5.01) whose version resource names it
                    XpDrvSettingsProbe of Win2000DevCommunity
                    (test/xpdrvsettingstest_driver.rc), for the test of the
                    settings ExNtos.sys writes for a vendor's driver before
                    its DriverEntry runs (modules/exntos/exntos_drivercompat.c).
                    test/xpdrvsettingstest.c (XPDRVST.EXE) starts it as the
                    demand-start service "XpDrvSettingsProbe".

  ExNtos.sys's table gives this driver ProbeSwitchOn = 1 and
  ProbeSwitchOff = 0 -- the names this image reads -- and ProbeSwitchAbsent
  = 1, a name this image does not contain, which must therefore never be
  written. DriverEntry reads its Parameters values as a vendor's driver reads
  its switches and records what it found in its own service key: SeenOn and
  SeenOff (the value, or 0xFFFFFFFF when absent or not a DWORD). The driver
  makes no device and can be stopped at once.
===========================================================================*/
#include "exntos.h"

#define DRIVER_OBJECT_DRIVER_UNLOAD     0x34    /* DRIVER_OBJECT.DriverUnload */
#define VALUE_NOT_FOUND                 0xFFFFFFFFUL
#define SERVICE_KEY_CHARACTERS          200
#define PARAMETERS_SUFFIX               L"\\Parameters"

static WCHAR          g_serviceKeyBuffer[SERVICE_KEY_CHARACTERS];
static UNICODE_STRING g_serviceKey;

static void InitializeAttributes(OBJECT_ATTRIBUTES *attributes, UNICODE_STRING *name)
{
    attributes->Length = sizeof(*attributes);
    attributes->RootDirectory = NULL;
    attributes->ObjectName = name;
    attributes->Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes->SecurityDescriptor = NULL;
    attributes->SecurityQualityOfService = NULL;
}

/* One DWORD value in the driver's own service key. */
static void RecordValue(const WCHAR *valueName, ULONG value)
{
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING name;
    HANDLE key;
    InitializeAttributes(&attributes, &g_serviceKey);
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_SET_VALUE_ACCESS, &attributes))) return;
    RtlInitUnicodeString(&name, valueName);
    ZwSetValueKey(key, &name, 0, REG_DWORD_TYPE, &value, sizeof(value));
    ZwClose(key);
}

/* A DWORD of the service's Parameters key, as a vendor's DriverEntry reads
   its switches; VALUE_NOT_FOUND when absent or of another type. */
static ULONG ReadSwitch(const WCHAR *valueName)
{
    static WCHAR parametersBuffer[SERVICE_KEY_CHARACTERS + 16];
    UNICODE_STRING parametersPath, name;
    OBJECT_ATTRIBUTES attributes;
    UCHAR information[16];                      /* KEY_VALUE_PARTIAL_INFORMATION + a DWORD */
    ULONG resultLength = 0, result = VALUE_NOT_FOUND, used = g_serviceKey.Length / sizeof(WCHAR), index;
    const WCHAR *suffix = PARAMETERS_SUFFIX;
    HANDLE key;

    memcpy(parametersBuffer, g_serviceKey.Buffer, g_serviceKey.Length);
    for (index = 0; suffix[index] != 0; index++) parametersBuffer[used + index] = suffix[index];
    parametersPath.Buffer = parametersBuffer;
    parametersPath.Length = (USHORT)((used + index) * sizeof(WCHAR));
    parametersPath.MaximumLength = sizeof(parametersBuffer);
    InitializeAttributes(&attributes, &parametersPath);
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_QUERY_VALUE_ACCESS, &attributes))) return VALUE_NOT_FOUND;
    RtlInitUnicodeString(&name, valueName);
    if (NT_SUCCESS(ZwQueryValueKey(key, &name, KEY_VALUE_PARTIAL_INFORMATION_CLASS, information, sizeof(information),
                                   &resultLength)) &&
        *(ULONG *)(information + 4) == REG_DWORD_TYPE && *(ULONG *)(information + 8) == sizeof(ULONG))
        result = *(ULONG *)(information + 12);
    ZwClose(key);
    return result;
}

static void __stdcall DriverUnload(PVOID driverObject)
{
    (void)driverObject;
}

NTSTATUS __stdcall DriverEntry(PVOID driverObject, UNICODE_STRING *registryPath)
{
    ULONG copy = registryPath->Length < sizeof(g_serviceKeyBuffer) - sizeof(WCHAR)
               ? registryPath->Length : sizeof(g_serviceKeyBuffer) - sizeof(WCHAR);
    memcpy(g_serviceKeyBuffer, registryPath->Buffer, copy);
    g_serviceKey.Buffer = g_serviceKeyBuffer;
    g_serviceKey.Length = (USHORT)copy;
    g_serviceKey.MaximumLength = sizeof(g_serviceKeyBuffer);

    *(PVOID *)((UCHAR *)driverObject + DRIVER_OBJECT_DRIVER_UNLOAD) = (PVOID)DriverUnload;
    RecordValue(L"SeenOn", ReadSwitch(L"ProbeSwitchOn"));
    RecordValue(L"SeenOff", ReadSwitch(L"ProbeSwitchOff"));
    return STATUS_SUCCESS;
}
