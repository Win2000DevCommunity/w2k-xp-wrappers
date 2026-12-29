/*============================================================================
 * exntos_wmilib.c -- WMILIB.SYS's routines for the parts of ExNtos.sys that
 *                    have blocks of data for WMI (exntos_wmilib.h), and the
 *                    writing of such a block.
 *
 * WMILIB.SYS is a library drivers import. ExNtos.sys starts with the boot
 * drivers, before Windows is there to tell what went wrong; so it depends on
 * nothing but the kernel and looks the two routines up instead.
 *============================================================================*/
#include "exntos_wmilib.h"

/* SYSCTL_IRP_DISPOSITION: what WmiSystemControl did with a request. */
enum { REQUEST_IS_PROCESSED, REQUEST_IS_NOT_COMPLETED, REQUEST_IS_NOT_WMI, REQUEST_IS_FOR_ANOTHER_DEVICE };

typedef NTSTATUS (__stdcall *WMI_SYSTEM_CONTROL)(const WMILIB_CONTEXT *context, PVOID device, PVOID irp, ULONG *disposition);
typedef NTSTATUS (__stdcall *WMI_COMPLETE_REQUEST)(PVOID device, PVOID irp, NTSTATUS status, ULONG bufferUsed, CHAR priorityBoost);

static WMI_SYSTEM_CONTROL   g_systemControl;
static WMI_COMPLETE_REQUEST g_completeRequest;

BOOLEAN ExnFindWmiLibrary(void)
{
    if (g_systemControl == NULL || g_completeRequest == NULL) {
        g_completeRequest = (WMI_COMPLETE_REQUEST)ExnFindLoadedExport("wmilib.sys", "WmiCompleteRequest");
        g_systemControl = (WMI_SYSTEM_CONTROL)ExnFindLoadedExport("wmilib.sys", "WmiSystemControl");
    }
    return g_systemControl != NULL && g_completeRequest != NULL;
}

NTSTATUS ExnAnswerWmiRequest(const WMILIB_CONTEXT *context, PVOID device, PVOID irp)
{
    ULONG disposition = REQUEST_IS_NOT_WMI;
    NTSTATUS status = g_systemControl(context, device, irp, &disposition);
    if (disposition != REQUEST_IS_PROCESSED) {
        /* Not completed yet, or not for this device: there is no device below that
           could be asked, so it ends as it stands. */
        status = *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS);
        IofCompleteRequest(irp, IO_NO_INCREMENT);
    }
    return status;
}

NTSTATUS ExnCompleteWmiRequest(PVOID device, PVOID irp, NTSTATUS status, ULONG bytes)
{
    return g_completeRequest(device, irp, status, bytes, IO_NO_INCREMENT);
}

void ExnPutWmiBytes(WMI_DATA *data, const void *bytes, ULONG count)
{
    if (data->Buffer != NULL && data->Bytes <= data->Available && count <= data->Available - data->Bytes) {
        if (bytes != NULL) memcpy(data->Buffer + data->Bytes, bytes, count);
        else memset(data->Buffer + data->Bytes, 0, count);
    }
    data->Bytes += count;
}

void ExnPutWmiNumber(WMI_DATA *data, ULONG number)
{
    ExnPutWmiBytes(data, &number, sizeof(number));
}

/* Its length in bytes (16 bits), the characters, a NUL that counts. */
void ExnPutWmiText(WMI_DATA *data, const WCHAR *text, ULONG characters)
{
    USHORT length = (USHORT)((characters + 1) * sizeof(WCHAR));
    ExnPutWmiBytes(data, &length, sizeof(length));
    ExnPutWmiBytes(data, text, characters * sizeof(WCHAR));
    ExnPutWmiBytes(data, NULL, sizeof(WCHAR));
}

NTSTATUS ExnCompleteWmiData(PVOID device, PVOID irp, NTSTATUS status, const WMI_DATA *data, ULONG *instanceLengths)
{
    if (NT_SUCCESS(status) && (data->Buffer == NULL || data->Bytes > data->Available)) status = STATUS_BUFFER_TOO_SMALL;
    if (NT_SUCCESS(status)) *instanceLengths = data->Bytes;
    return ExnCompleteWmiRequest(device, irp, status, NT_SUCCESS(status) || status == STATUS_BUFFER_TOO_SMALL ? data->Bytes : 0);
}
