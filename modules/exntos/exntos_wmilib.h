/*============================================================================
 * exntos_wmilib.h -- WMILIB.SYS, the library through which Windows' drivers
 *                    answer WMI, for the parts of ExNtos.sys that have blocks
 *                    of data of Windows XP's (exntos_machinewmi.c,
 *                    exntos_keyboardwmi.c); implemented in exntos_wmilib.c.
 *
 * A driver describes its blocks in a structure (WMILIB_CONTEXT) and hands every
 * WMI request to the library's WmiSystemControl. That answers the registration
 * by itself and calls the driver's routine for a block's data, which ends the
 * request with WmiCompleteRequest.
 *============================================================================*/
#ifndef EXNTOS_WMILIB_H
#define EXNTOS_WMILIB_H

#include "exntos.h"

#define STATUS_WMI_GUID_NOT_FOUND       ((NTSTATUS)0xC0000295L)
#define STATUS_WMI_INSTANCE_NOT_FOUND   ((NTSTATUS)0xC0000296L)

#define WMIREG_ACTION_REGISTER          1
#define WMIREG_ACTION_DEREGISTER        2

/* WMIGUIDREGINFO: a block of the list. */
typedef struct _WMILIB_BLOCK {
    const EXN_GUID *Guid;
    ULONG           InstanceCount;
    ULONG           Flags;
} WMILIB_BLOCK;

/* `instanceName` becomes the beginning of the instances' names: from the paged
   pool, WMILIB.SYS frees it. */
typedef NTSTATUS (__stdcall *WMILIB_QUERY_REGISTRATION)(PVOID device, ULONG *flags, UNICODE_STRING *instanceName,
                                                        UNICODE_STRING **registryPath, UNICODE_STRING *mofResourceName,
                                                        PVOID *physicalDevice);
/* `instanceLengths` and `buffer` are NULL, `available` is 0 when the caller's memory
   does not even hold the answer's header. Ends with ExnCompleteWmiRequest. */
typedef NTSTATUS (__stdcall *WMILIB_QUERY_BLOCK)(PVOID device, PVOID irp, ULONG block, ULONG firstInstance,
                                                 ULONG instanceCount, ULONG *instanceLengths, ULONG available, UCHAR *buffer);

typedef struct _WMILIB_CONTEXT {
    ULONG                     BlockCount;
    const WMILIB_BLOCK       *Blocks;
    WMILIB_QUERY_REGISTRATION QueryRegistration;
    WMILIB_QUERY_BLOCK        QueryBlock;
    PVOID                     SetBlock, SetItem, ExecuteMethod, FunctionControl;      /* NULL: not supported */
} WMILIB_CONTEXT;

/* WMILIB.SYS's routines are looked up: FALSE when it is not loaded (the first driver
   that needs it -- ACPI, a disk -- brings it). PASSIVE_LEVEL. */
BOOLEAN  ExnFindWmiLibrary(void);
/* An IRP_MJ_SYSTEM_CONTROL request of a device below which there is none, answered and
   completed. */
NTSTATUS ExnAnswerWmiRequest(const WMILIB_CONTEXT *context, PVOID device, PVOID irp);
/* The end of a request for a block's data: `bytes` is what the block needs, also with
   STATUS_BUFFER_TOO_SMALL. */
NTSTATUS ExnCompleteWmiRequest(PVOID device, PVOID irp, NTSTATUS status, ULONG bytes);

/* A block's data while it is written. What does not fit into `Buffer` is counted and
   not written: afterwards `Bytes` is what the block needs. */
typedef struct _WMI_DATA {
    UCHAR *Buffer;
    ULONG  Available;
    ULONG  Bytes;
} WMI_DATA;
void     ExnPutWmiBytes(WMI_DATA *data, const void *bytes, ULONG count);        /* NULL: zeros */
void     ExnPutWmiNumber(WMI_DATA *data, ULONG number);
void     ExnPutWmiText(WMI_DATA *data, const WCHAR *text, ULONG characters);    /* a string property */
/* The request for the one instance of a block ends with this data. */
NTSTATUS ExnCompleteWmiData(PVOID device, PVOID irp, NTSTATUS status, const WMI_DATA *data, ULONG *instanceLengths);

#endif /* EXNTOS_WMILIB_H */
