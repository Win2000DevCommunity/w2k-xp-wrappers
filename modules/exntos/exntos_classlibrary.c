/*============================================================================
 * exntos_classlibrary.c -- the routines of Windows 2000's class driver library
 *                          (classpnp.sys), for the handlers of Windows XP's
 *                          control codes.
 *
 * Windows XP's cdrom.sys builds its new codes on the library every class driver
 * uses: it sends a drive its SCSI commands, asks again when a drive is not
 * ready yet, makes a status out of the drive's sense data and keeps the device
 * while a request is under way. Windows 2000's library has the same routines
 * under the same names and with the same arguments (classpnp.h is one file for
 * both systems), so the handlers here stand on it as Windows XP's do on theirs.
 *
 * ExNtos.sys does not import them: classpnp.sys is loaded with the first class
 * driver, and where there is none ExNtos.sys has to start all the same. The
 * routines are looked up in the loaded library when the first class driver is
 * served.
 *============================================================================*/
#include "exntos.h"
#include "exntos_class.h"

__declspec(dllimport) NTSTATUS __stdcall IoReportTargetDeviceChangeAsynchronous(PVOID physicalDevice, PVOID notification,
                                                                                PVOID callback, PVOID context);

/* SCSI_REQUEST_BLOCK */
typedef struct _SCSI_REQUEST {
    USHORT Length;
    UCHAR  Function, SrbStatus, ScsiStatus, PathId, TargetId, Lun, QueueTag, QueueAction, CommandLength, SenseLength;
    ULONG  Flags, DataTransferLength, TimeOutValue;
    PVOID  DataBuffer, SenseBuffer, NextRequest, OriginalRequest, Extension;
    ULONG  InternalStatus;
    UCHAR  Command[SCSI_COMMAND_BYTES_AT_MOST];
} SCSI_REQUEST;
typedef char AssertScsiRequestSize[sizeof(SCSI_REQUEST) == 0x40 ? 1 : -1];

static struct {
    NTSTATUS (__stdcall *SendSrbSynchronous)(PVOID wholeDisk, SCSI_REQUEST *request, PVOID buffer, ULONG length, BOOLEAN isWrite);
    void     (__stdcall *GetDeviceParameter)(PVOID extension, const WCHAR *subkeyName, const WCHAR *valueName, ULONG *value);
    NTSTATUS (__stdcall *SetDeviceParameter)(PVOID extension, const WCHAR *subkeyName, const WCHAR *valueName, ULONG value);
    void     (__stdcall *EnableMediaChangeDetection)(PVOID extension);
    void     (__stdcall *DisableMediaChangeDetection)(PVOID extension);
    ULONG    (__stdcall *AcquireRemoveLockEx)(PVOID deviceObject, PVOID tag, const char *file, ULONG line);
    void     (__stdcall *ReleaseRemoveLock)(PVOID deviceObject, PVOID tag);
    NTSTATUS (__stdcall *WmiCompleteRequest)(PVOID deviceObject, PVOID irp, NTSTATUS status, ULONG usedLength, CHAR priorityBoost);
} g_library;
static BOOLEAN g_libraryKnown;

BOOLEAN ExnLearnClassLibrary(void)
{
    static const char *const kNames[] = {               /* in the order of g_library         */
        "ClassSendSrbSynchronous", "ClassGetDeviceParameter", "ClassSetDeviceParameter", "ClassEnableMediaChangeDetection",
        "ClassDisableMediaChangeDetection", "ClassAcquireRemoveLockEx", "ClassReleaseRemoveLock", "ClassWmiCompleteRequest",
    };
    typedef char AssertEveryRoutineHasAName[sizeof(kNames) / sizeof(kNames[0]) == sizeof(g_library) / sizeof(PVOID) ? 1 : -1];
    PVOID *routines = (PVOID *)&g_library;
    ULONG index;
    if (g_libraryKnown) return TRUE;
    for (index = 0; index < sizeof(kNames) / sizeof(kNames[0]); index++) {
        routines[index] = ExnFindLoadedExport("classpnp.sys", kNames[index]);
        if (routines[index] == NULL) return FALSE;
    }
    g_libraryKnown = TRUE;
    (void)sizeof(AssertEveryRoutineHasAName);
    return TRUE;
}

BOOLEAN ExnEnterClassDevice(PVOID deviceObject, PVOID tag)
{
    if (g_library.AcquireRemoveLockEx(deviceObject, tag, __FILE__, __LINE__) == 0) return TRUE;
    g_library.ReleaseRemoveLock(deviceObject, tag);     /* a lock on a device that goes is one too */
    return FALSE;
}

void ExnLeaveClassDevice(PVOID deviceObject, PVOID tag)
{
    g_library.ReleaseRemoveLock(deviceObject, tag);
}

NTSTATUS ExnSendScsiCommand(PVOID wholeDisk, EXN_SCSI_COMMAND *command)
{
    SCSI_REQUEST request;
    NTSTATUS status;
    memset(&request, 0, sizeof(request));
    request.CommandLength = command->CommandLength;
    request.TimeOutValue = command->TimeOut != 0 ? command->TimeOut
                                                 : *(const ULONG *)(ExnClassExtensionOf(wholeDisk) + WHOLE_DISK_TIME_OUT);
    memcpy(request.Command, command->Command, sizeof(request.Command));
    status = g_library.SendSrbSynchronous(wholeDisk, &request, command->Buffer, command->Length, command->IsWrite);
    command->Transferred = NT_SUCCESS(status) || status == STATUS_DATA_OVERRUN ? request.DataTransferLength : 0;
    if (command->Transferred > command->Length) command->Transferred = command->Length;
    return status;
}

void ExnGetClassParameter(PVOID wholeDisk, const WCHAR *driverKey, const WCHAR *valueName, ULONG *value)
{
    g_library.GetDeviceParameter(ExnClassExtensionOf(wholeDisk), driverKey, valueName, value);
}

void ExnSetClassParameter(PVOID wholeDisk, const WCHAR *driverKey, const WCHAR *valueName, ULONG value)
{
    g_library.SetDeviceParameter(ExnClassExtensionOf(wholeDisk), driverKey, valueName, value);
}

void ExnWatchForNewMedia(PVOID wholeDisk, BOOLEAN isWatched)
{
    if (isWatched) g_library.EnableMediaChangeDetection(ExnClassExtensionOf(wholeDisk));
    else g_library.DisableMediaChangeDetection(ExnClassExtensionOf(wholeDisk));
}

NTSTATUS ExnCompleteClassWmiRequest(PVOID deviceObject, PVOID irp, NTSTATUS status, ULONG usedLength)
{
    return g_library.WmiCompleteRequest(deviceObject, irp, status, usedLength, IO_NO_INCREMENT);
}

void ExnReportDeviceEvent(PVOID wholeDisk, const EXN_GUID *event)
{
    struct { USHORT Version, Size; EXN_GUID Event; PVOID FileObject; LONG NameBufferOffset; } notification;
    notification.Version = 1;
    notification.Size = sizeof(notification);
    notification.Event = *event;
    notification.FileObject = NULL;
    notification.NameBufferOffset = -1;
    IoReportTargetDeviceChangeAsynchronous(*(PVOID *)(ExnWholeDiskExtensionOf(wholeDisk) + WHOLE_DISK_PHYSICAL_DEVICE), &notification,
                                           NULL, NULL);
}
