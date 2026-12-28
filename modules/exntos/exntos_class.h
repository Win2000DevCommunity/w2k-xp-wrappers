/*============================================================================
 * exntos_class.h -- the class drivers of Windows 2000 (disk.sys, cdrom.sys,
 *                   sfloppy.sys) and their library (classpnp.sys) as the files
 *                   that answer Windows XP's control codes in their place see
 *                   them: the library's part of a device extension, as
 *                   classpnp.h publishes it for both systems, and the library's
 *                   own routines (exntos_classlibrary.c).
 *============================================================================*/
#ifndef EXNTOS_CLASS_H
#define EXNTOS_CLASS_H

#define DEVICE_OBJECT_FLAGS                     0x1C
#define DO_VERIFY_VOLUME                        0x02UL
#define DEVICE_OBJECT_CHARACTERISTICS           0x20
#define FILE_REMOVABLE_MEDIA                    0x01UL
#define DEVICE_OBJECT_VPB                       0x24            /* PVPB                      */
#define VPB_FLAGS                               0x04            /* USHORT                    */
#define VPB_MOUNTED                             0x01
#define DEVICE_OBJECT_DEVICE_EXTENSION          0x28

/* COMMON_DEVICE_EXTENSION */
#define CLASS_DEVICE_OBJECT                     0x04
#define CLASS_LOWER_DEVICE                      0x08
#define CLASS_WHOLE_DISK_EXTENSION              0x0C            /* PartitionZeroExtension    */
#define CLASS_FLAGS                             0x38
#define CLASS_FLAG_IS_WHOLE_DISK                0x01            /* IsFdo                     */
#define CLASS_LENGTH                            0x50            /* PartitionLength, LONGLONG */
/* FUNCTIONAL_DEVICE_EXTENSION, of a whole disk's or a drive's device */
#define WHOLE_DISK_PHYSICAL_DEVICE              0x100           /* LowerPdo                  */
#define WHOLE_DISK_DEVICE_DESCRIPTOR            0x104           /* STORAGE_DEVICE_DESCRIPTOR */
#define WHOLE_DISK_ADAPTER_DESCRIPTOR           0x108           /* STORAGE_ADAPTER_DESCRIPTOR */
#define WHOLE_DISK_TIME_OUT                     0x13C           /* TimeOutValue, seconds     */
#define WHOLE_DISK_MEDIA_CHANGE_COUNT           0x188
#define WHOLE_DISK_SPECIAL_FLAGS                0x204           /* ScanForSpecialFlags:      */
#define SPECIAL_DISABLE_WRITE_CACHE             0x10            /*   it loses data           */
#define SPECIAL_WRITE_CACHE_STAYS_ON            0x40            /*   it cannot be turned off */

#define DEVICE_DESCRIPTOR_REMOVABLE_MEDIA       0x0A            /* BOOLEAN                   */
#define ADAPTER_DESCRIPTOR_ALIGNMENT_MASK       0x10            /* ULONG                     */

static __inline UCHAR *ExnClassExtensionOf(PVOID deviceObject)
{
    return *(UCHAR **)((UCHAR *)deviceObject + DEVICE_OBJECT_DEVICE_EXTENSION);
}
/* The extension of the whole disk's device, for this device or for a
   partition's. */
static __inline UCHAR *ExnWholeDiskExtensionOf(PVOID deviceObject)
{
    return *(UCHAR **)(ExnClassExtensionOf(deviceObject) + CLASS_WHOLE_DISK_EXTENSION);
}
static __inline BOOLEAN ExnHasRemovableMedia(PVOID deviceObject)
{
    return (*(const ULONG *)((const UCHAR *)deviceObject + DEVICE_OBJECT_CHARACTERISTICS) & FILE_REMOVABLE_MEDIA) != 0;
}

/*----------------------------------------------------------------------------
 * The library's routines (exntos_classlibrary.c), PASSIVE_LEVEL.
 *--------------------------------------------------------------------------*/
/* Looks for the routines in the loaded classpnp.sys, once; FALSE when one of
   them is not there. The others are only called after a TRUE. */
BOOLEAN ExnLearnClassLibrary(void);

/* The device stays while a request is worked on: its removal waits for the
   ExnLeaveClassDevice of every ExnEnterClassDevice, which is FALSE when the
   device is already gone. `tag` tells the two apart from others'. */
BOOLEAN ExnEnterClassDevice(PVOID deviceObject, PVOID tag);
void    ExnLeaveClassDevice(PVOID deviceObject, PVOID tag);

/* A SCSI command for the drive, with the library's retries and its reading of
   the drive's sense data. `Buffer` is nonpaged memory of the driver's own. */
#define SCSI_COMMAND_BYTES_AT_MOST              16
typedef struct _EXN_SCSI_COMMAND {
    UCHAR   Command[SCSI_COMMAND_BYTES_AT_MOST];
    UCHAR   CommandLength;
    BOOLEAN IsWrite;                            /* the data goes to the drive                */
    PVOID   Buffer;                             /* NULL: there is no data                    */
    ULONG   Length;
    ULONG   TimeOut;                            /* seconds; 0: the drive's usual time        */
    ULONG   Transferred;                        /* bytes of data, afterwards                 */
} EXN_SCSI_COMMAND;
NTSTATUS ExnSendScsiCommand(PVOID wholeDisk, EXN_SCSI_COMMAND *command);
/* A command that got less data than there was room for. */
#define STATUS_DATA_OVERRUN                     ((NTSTATUS)0xC000003CL)

/* A driver's own value in the device's parameters in the registry; `value`
   stays as it is when there is none. */
void    ExnGetClassParameter(PVOID wholeDisk, const WCHAR *driverKey, const WCHAR *valueName, ULONG *value);
void    ExnSetClassParameter(PVOID wholeDisk, const WCHAR *driverKey, const WCHAR *valueName, ULONG value);

/* Whether the library looks for a new medium every second; the calls count. */
void    ExnWatchForNewMedia(PVOID wholeDisk, BOOLEAN isWatched);

/* The end of a WMI request of the library (exntos_diskwmi.c): its status and how
   many bytes of its buffer are the answer. The request and the device are not the
   caller's any more. Returns the status. */
NTSTATUS ExnCompleteClassWmiRequest(PVOID deviceObject, PVOID irp, NTSTATUS status, ULONG usedLength);

/* TARGET_DEVICE_CUSTOM_NOTIFICATION without data: the programs and drivers that
   watch the device hear that `event` has happened. */
void    ExnReportDeviceEvent(PVOID wholeDisk, const EXN_GUID *event);

#endif /* EXNTOS_CLASS_H */
