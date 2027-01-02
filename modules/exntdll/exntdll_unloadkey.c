/*===========================================================================
  exntdll_unloadkey.c -- ExNtdll: Windows XP's NtUnloadKeyEx / ZwUnloadKeyEx,
                         which unload a registry hive as soon as its last key
                         is closed, and say so with an event.

  On Windows XP this is a system service. On Windows 2000 ExNtos.sys does its
  work (modules/exntos/exntos_unloadkey.c, where the rules are described): the
  two arguments go to its device as they are, and its answer comes back. The
  device is opened for the one request -- hives are unloaded rarely, and a
  program that is about to unload one has no use for one handle more.

  Where ExNtos.sys does not run (safe mode), NtUnloadKey answers: a hive in use
  cannot be unloaded then, STATUS_CANNOT_DELETE, and nothing waits for it.
===========================================================================*/
#include "excore.h"
#include "exntdll_native.h"
#include "exunloadkey.h"

typedef NTSTATUS (WINAPI *PFN_NtUnloadKey)(const NATIVE_OBJECT_ATTRIBUTES *targetKey);

#define SYNCHRONIZE_                0x00100000UL
#define FILE_SHARE_READ_WRITE_      0x00000003UL
#define STATUS_PROCEDURE_NOT_FOUND_ ((NTSTATUS)0xC000007A)

/* \Device\ExNtos for one synchronous request; NULL when the driver is not there. */
static HANDLE OpenExNtosDevice(void)
{
    static const WCHAR kDeviceName[] = { '\\','D','e','v','i','c','e','\\','E','x','N','t','o','s', 0 };
    PFN_NtOpenFile openFile = (PFN_NtOpenFile)ExCoreGetNtRoutine("NtOpenFile");
    NATIVE_OBJECT_ATTRIBUTES attributes;
    NATIVE_IO_STATUS ioStatus;
    NATIVE_STRING name;
    HANDLE device = NULL;

    if (openFile == NULL) return NULL;
    name.Buffer = (WCHAR *)kDeviceName;
    name.Length = sizeof(kDeviceName) - sizeof(WCHAR);
    name.MaximumLength = sizeof(kDeviceName);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &name;
    attributes.Attributes = OBJ_CASE_INSENSITIVE_;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (openFile(&device, SYNCHRONIZE_, &attributes, &ioStatus, FILE_SHARE_READ_WRITE_, FILE_SYNCHRONOUS_IO_NONALERT_) < 0)
        return NULL;
    return device;
}

NTSTATUS WINAPI ExNtdllNtUnloadKeyEx(const void *targetKey, HANDLE event)
{
    PFN_NtDeviceIoControlFile deviceIoControl = (PFN_NtDeviceIoControlFile)ExCoreGetNtRoutine("NtDeviceIoControlFile");
    PFN_NtClose closeHandle = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    PFN_NtUnloadKey unloadKey;
    HANDLE device = OpenExNtosDevice();

    if (device != NULL && deviceIoControl != NULL && closeHandle != NULL) {
        EXNTOS_UNLOAD_KEY_REQUEST request;
        NATIVE_IO_STATUS ioStatus;
        NTSTATUS answer = 0, status;
        request.TargetKey = targetKey;
        request.Event = event;
        status = deviceIoControl(device, NULL, NULL, NULL, &ioStatus, IOCTL_EXNTOS_UNLOAD_KEY, &request, sizeof(request),
                                 &answer, sizeof(answer));
        closeHandle(device);
        return status < 0 ? status : answer;
    }

    unloadKey = (PFN_NtUnloadKey)ExCoreGetNtRoutine("NtUnloadKey");
    return unloadKey != NULL ? unloadKey((const NATIVE_OBJECT_ATTRIBUTES *)targetKey) : STATUS_PROCEDURE_NOT_FOUND_;
}
