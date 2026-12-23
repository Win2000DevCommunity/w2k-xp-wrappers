/*===========================================================================
  xpwmiprovidertest_driver.c -- XPWMIP.SYS: a driver built for Windows XP
                    (subsystem 5.01) that registers a WMI provider the way
                    every driver with Windows XP software tracing (WPP) does,
                    for the test of Windows XP's WMI callback contract on
                    Windows 2000 (modules/exntos/exntos_wmiprovider.c).
                    test/xpwmiprovidertest.c (XPWMIT.EXE) loads it as the
                    demand-start service "XpWmiProbe" and reads what it
                    recorded.

  DriverEntry registers its provider block -- a structure whose first field
  is its WMIENTRY routine, as WPP's WPP_MAIN_CB -- with
  IoWMIRegistrationControl(&block, WMIREG_ACTION_REGISTER |
  WMIREG_FLAG_TRACE_PROVIDER | WMIREG_FLAG_CALLBACK), the action word
  Kaspersky Anti-Virus 2019's klhk.sys passes. Windows XP calls the routine
  through the block with six arguments; its routine answers IRP_MN_REGINFO
  and IRP_MN_REGINFO_EX with one traced control GUID, as WPP does (Windows
  XP's kernel asks with IRP_MN_REGINFO_EX while the provider registers, and
  fails the registration without an answer; Windows 2000's WMI service asks
  with IRP_MN_REGINFO). Its first call takes three
  seconds, so that a stop of the driver right after it began overlaps it:
  the deregistration in the unload routine -- WMIREG_ACTION_DEREGISTER with
  no flag, as WPP deregisters -- must not return before that call has
  (Windows XP waits for the calls of a provider it takes down). In its own
  service key it records:
    ProbeRegister            IoWMIRegistrationControl's status;
    ProbeCallbacks           how many times its routine was called;
    ProbeContextBlock        1 when the routine's context argument was the
                             block;
    ProbeFirstAction         the first call's action code (IRP_MN_REGINFO_EX,
                             0x0B, on Windows XP; IRP_MN_REGINFO, 8, on
                             Windows 2000);
    ProbeCallActiveAtUnload  1 when a call was in the routine as the unload
                             routine began;
    ProbeDeregister          the deregistration's status;
    ProbeCallActiveAfterDeregister
                             1 when a call was still in the routine once the
                             deregistration had returned (it must be 0).
===========================================================================*/
#include "exntos.h"

#define WMIREG_ACTION_REGISTER          1UL
#define WMIREG_ACTION_DEREGISTER        2UL
#define WMIREG_FLAG_TRACE_PROVIDER      0x00010000UL
#define WMIREG_FLAG_CALLBACK            0x80000000UL
#define WMIREG_FLAG_TRACE_CONTROL_GUID  0x00001000UL
#define WMIREG_FLAG_TRACED_GUID         0x00080000UL
#define IRP_MN_REGINFO                  0x08
#define IRP_MN_REGINFO_EX               0x0B    /* Windows XP asks with this one first */
#define STATUS_BUFFER_TOO_SMALL_        ((NTSTATUS)0xC0000023L)
#define STATUS_INVALID_DEVICE_REQUEST_  ((NTSTATUS)0xC0000010L)
#define DRIVER_OBJECT_DRIVER_UNLOAD     0x34    /* DRIVER_OBJECT.DriverUnload */
/* The first call's length (relative, in 100-nanosecond units: 3 seconds). */
#define FIRST_CALL_DURATION             (-30000000LL)

__declspec(dllimport) NTSTATUS __stdcall IoWMIRegistrationControl(PVOID deviceObject, ULONG action);

/* Windows XP's WMIENTRY, and the provider block it is the first field of. */
typedef NTSTATUS (__stdcall *TEST_XP_WMIENTRY)(UCHAR actionCode, PVOID dataPath, ULONG bufferSize, PVOID buffer,
                                               PVOID context, ULONG *size);
typedef struct _TEST_PROVIDER_BLOCK {
    TEST_XP_WMIENTRY Callback;               /* first, as WPP_REGISTRATION_BLOCK.Callback */
    ULONG            Reserved[7];
} TEST_PROVIDER_BLOCK;

/* WMIREGINFOW with one WMIREGGUIDW (wmistr.h), then the registry path as a
   counted string. */
typedef struct _TEST_REGINFO {
    ULONG BufferSize;
    ULONG NextWmiRegInfo;
    ULONG RegistryPath;                      /* offset of a USHORT length + characters */
    ULONG MofResourceName;
    ULONG GuidCount;
    UCHAR Guid[16];
    ULONG Flags;
    ULONG InstanceCount;
    ULONG InstanceInfo;
} TEST_REGINFO;

/* This probe's own control GUID: {6E15A5C1-3D2B-4F7A-9C11-0A5E2B7D9F41}. */
static const UCHAR kControlGuid[16] = { 0xC1, 0xA5, 0x15, 0x6E, 0x2B, 0x3D, 0x7A, 0x4F,
                                        0x9C, 0x11, 0x0A, 0x5E, 0x2B, 0x7D, 0x9F, 0x41 };

#define SERVICE_KEY_CHARACTERS 200
static WCHAR               g_serviceKeyBuffer[SERVICE_KEY_CHARACTERS];
static UNICODE_STRING      g_serviceKey;
static TEST_PROVIDER_BLOCK g_block;
static volatile LONG       g_callbacks;
static volatile LONG       g_callsInRoutine;   /* calls of ProviderCallback not yet returned */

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

/* The provider's answer to one call (ProviderCallback below counts it). */
static NTSTATUS AnswerCall(UCHAR actionCode, ULONG bufferSize, PVOID buffer, ULONG *size)
{
    if (actionCode != IRP_MN_REGINFO && actionCode != IRP_MN_REGINFO_EX) {
        if (size != NULL) *size = 0;
        return actionCode <= 0x0B ? STATUS_SUCCESS : STATUS_INVALID_DEVICE_REQUEST_;
    }
    {
        ULONG pathBytes = g_serviceKey.Length;
        ULONG needed = sizeof(TEST_REGINFO) + sizeof(USHORT) + pathBytes;
        TEST_REGINFO *info = (TEST_REGINFO *)buffer;
        if (bufferSize < needed) {
            if (bufferSize >= sizeof(ULONG)) { *(ULONG *)buffer = needed; *size = sizeof(ULONG); }
            else *size = 0;
            return STATUS_BUFFER_TOO_SMALL_;
        }
        memset(info, 0, sizeof(*info));
        info->BufferSize = needed;
        info->RegistryPath = sizeof(TEST_REGINFO);
        info->GuidCount = 1;
        memcpy(info->Guid, kControlGuid, sizeof(kControlGuid));
        info->Flags = WMIREG_FLAG_TRACE_CONTROL_GUID | WMIREG_FLAG_TRACED_GUID;
        *(USHORT *)((UCHAR *)buffer + sizeof(TEST_REGINFO)) = (USHORT)pathBytes;
        memcpy((UCHAR *)buffer + sizeof(TEST_REGINFO) + sizeof(USHORT), g_serviceKey.Buffer, pathBytes);
        *size = needed;
        return STATUS_SUCCESS;
    }
}

/* The provider's routine, called as Windows XP calls it. */
static NTSTATUS __stdcall ProviderCallback(UCHAR actionCode, PVOID dataPath, ULONG bufferSize, PVOID buffer,
                                           PVOID context, ULONG *size)
{
    LONG calls;
    NTSTATUS status;
    (void)dataPath;

    InterlockedIncrement(&g_callsInRoutine);
    calls = InterlockedIncrement(&g_callbacks);
    RecordValue(L"ProbeCallbacks", (ULONG)calls);
    if (calls == 1) {
        LONGLONG duration = FIRST_CALL_DURATION;
        RecordValue(L"ProbeFirstAction", actionCode);
        RecordValue(L"ProbeContextBlock", context == &g_block ? 1 : 0);
        KeDelayExecutionThread(KERNEL_MODE, FALSE, &duration);
    }
    status = AnswerCall(actionCode, bufferSize, buffer, size);
    InterlockedDecrement(&g_callsInRoutine);
    return status;
}

/* WPP's cleanup: WMIREG_ACTION_DEREGISTER, no flag. */
static void __stdcall DriverUnload(PVOID driverObject)
{
    NTSTATUS status;
    (void)driverObject;
    RecordValue(L"ProbeCallActiveAtUnload", g_callsInRoutine != 0 ? 1 : 0);
    status = IoWMIRegistrationControl(&g_block, WMIREG_ACTION_DEREGISTER);
    RecordValue(L"ProbeCallActiveAfterDeregister", g_callsInRoutine != 0 ? 1 : 0);
    RecordValue(L"ProbeDeregister", (ULONG)status);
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
    g_block.Callback = ProviderCallback;
    RecordValue(L"ProbeRegister", (ULONG)IoWMIRegistrationControl(&g_block, WMIREG_ACTION_REGISTER |
                                                                            WMIREG_FLAG_TRACE_PROVIDER |
                                                                            WMIREG_FLAG_CALLBACK));
    return STATUS_SUCCESS;
}
