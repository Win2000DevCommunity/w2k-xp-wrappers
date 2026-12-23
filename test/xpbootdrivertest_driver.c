/*===========================================================================
  xpbootdrivertest_driver.c -- XPBOOTP.SYS: a boot-start driver built for
                    Windows XP, for the test of ExNtos.sys's start of such
                    drivers on Windows 2000 (modules/exntos/exntos_bootdrivers.c).
                    test/xpbootdrivertest.c (XPBOOTT.EXE) installs it as the
                    boot-start service "XpBootProbe" and, after the restart,
                    reads what it recorded.

  It imports RtlGetVersion, a name Windows 2000's kernel does not export: the
  OS loader binds a boot driver's imports against the kernel's file, so on
  Windows 2000 it is left out at boot and only ExNtos.sys can start it -- on
  Windows XP SP3 the loader starts it itself. Either way it records, in its
  own service key:
    ProbeDriverEntry  1, written by DriverEntry;
    ProbeVersion      RtlGetVersion's (major << 8) | minor;
    ProbeBootReinit   the count its IoRegisterBootDriverReinitialization
                      routine was called with -- the kernel calls it after
                      every boot driver (and, on Windows 2000, after the
                      drivers ExNtos.sys starts in the same phase).
  It has no device and no unload routine: like any boot driver it stays.
===========================================================================*/
#include "exntos.h"

/* RTL_OSVERSIONINFOW (the size first). */
typedef struct _TEST_OS_VERSION {
    ULONG Size, Major, Minor, Build, Platform;
    WCHAR ServicePack[128];
} TEST_OS_VERSION;
__declspec(dllimport) NTSTATUS __stdcall RtlGetVersion(TEST_OS_VERSION *version);

#define SERVICE_KEY_CHARACTERS 200
static WCHAR          g_serviceKeyBuffer[SERVICE_KEY_CHARACTERS];
static UNICODE_STRING g_serviceKey;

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

static void __stdcall BootReinitialization(PVOID driverObject, PVOID context, ULONG count)
{
    (void)driverObject;
    (void)context;
    RecordValue(L"ProbeBootReinit", count);
}

NTSTATUS __stdcall DriverEntry(PVOID driverObject, UNICODE_STRING *registryPath)
{
    TEST_OS_VERSION version;
    ULONG copy = registryPath->Length < sizeof(g_serviceKeyBuffer) - sizeof(WCHAR)
               ? registryPath->Length : sizeof(g_serviceKeyBuffer) - sizeof(WCHAR);
    memcpy(g_serviceKeyBuffer, registryPath->Buffer, copy);
    g_serviceKey.Buffer = g_serviceKeyBuffer;
    g_serviceKey.Length = (USHORT)copy;
    g_serviceKey.MaximumLength = sizeof(g_serviceKeyBuffer);

    memset(&version, 0, sizeof(version));
    version.Size = sizeof(version);
    RecordValue(L"ProbeDriverEntry", 1);
    RecordValue(L"ProbeVersion", NT_SUCCESS(RtlGetVersion(&version)) ? (version.Major << 8) | version.Minor : 0);
    IoRegisterBootDriverReinitialization(driverObject, BootReinitialization, NULL);
    return STATUS_SUCCESS;
}
