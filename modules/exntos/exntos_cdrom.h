/*============================================================================
 * exntos_cdrom.h -- what the files that answer Windows XP's CD-ROM control
 *                   codes share: the drive as they know it.
 *============================================================================*/
#ifndef EXNTOS_CDROM_H
#define EXNTOS_CDROM_H
#include "exntos_ctlcodes.h"

#define OWNER_NAME_BYTES                        64              /* CDROM_EXCLUSIVE_CALLER_LENGTH */

/* What Windows XP's cdrom.sys keeps in its part of the device extension, for a
   drive that has been asked for something new. */
typedef struct _CDROM_DRIVE {
    struct _CDROM_DRIVE *Next;
    PVOID         DeviceObject;
    KMUTEX        Lock;                         /* one handler at a time for what follows    */
    BOOLEAN       IsExamined;                   /* the next three are known                  */
    BOOLEAN       IsMmcDevice;                  /* it answers GET CONFIGURATION              */
    BOOLEAN       HasAacs;                      /* for discs protected by AACS               */
    BOOLEAN       HasNoSingleFeatures;          /* it fails when asked for just one feature  */
    BOOLEAN       RestoresSpeed;                /* its own speeds come back with a new disc: */
    ULONG         MediaChangeCount;             /*   when this is no longer the count        */
    UCHAR        *InquiryData;                  /* NULL: not asked yet                       */
    ULONG         InquiryLength;
    PVOID volatile Owner;                       /* the open file that has the drive for itself */
    char          OwnerName[OWNER_NAME_BYTES];
} CDROM_DRIVE;

/* The drive's record with its lock held, examined; NULL without memory. */
CDROM_DRIVE *ExnHoldDrive(PVOID deviceObject);
void         ExnReleaseDrive(CDROM_DRIVE *drive);

/* exntos_aacscodes.c: the codes for discs protected by AACS. */
NTSTATUS ExnReadMediaKeyBlockSize(EXN_CONTROL_REQUEST *request);
NTSTATUS ExnReadMediaKeyBlock(EXN_CONTROL_REQUEST *request);
NTSTATUS ExnStartAacsSession(EXN_CONTROL_REQUEST *request);
NTSTATUS ExnEndAacsSession(EXN_CONTROL_REQUEST *request);
NTSTATUS ExnSendAacsKey(EXN_CONTROL_REQUEST *request);          /* host certificate, challenge key   */
NTSTATUS ExnGetAacsKey(EXN_CONTROL_REQUEST *request);           /* drive certificate, challenge key  */
NTSTATUS ExnReadAacsIdentifier(EXN_CONTROL_REQUEST *request);   /* volume ID, serial number, media ID */
NTSTATUS ExnGetBindingNonce(EXN_CONTROL_REQUEST *request);
#define IOCTL_AACS_READ_MEDIA_KEY_BLOCK_SIZE    0x003350C0UL
#define IOCTL_AACS_READ_MEDIA_KEY_BLOCK         0x003350C4UL
#define IOCTL_AACS_START_SESSION                0x003350C8UL
#define IOCTL_AACS_END_SESSION                  0x003350CCUL
#define IOCTL_AACS_SEND_CERTIFICATE             0x003350D0UL
#define IOCTL_AACS_GET_CERTIFICATE              0x003350D4UL
#define IOCTL_AACS_GET_CHALLENGE_KEY            0x003350D8UL
#define IOCTL_AACS_SEND_CHALLENGE_KEY           0x003350DCUL
#define IOCTL_AACS_READ_VOLUME_ID               0x003350E0UL
#define IOCTL_AACS_READ_SERIAL_NUMBER           0x003350E4UL
#define IOCTL_AACS_READ_MEDIA_ID                0x003350E8UL
#define IOCTL_AACS_READ_BINDING_NONCE           0x003350ECUL
#define IOCTL_AACS_GENERATE_BINDING_NONCE       0x0033D0F0UL

#endif /* EXNTOS_CDROM_H */
