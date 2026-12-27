/*============================================================================
 * expointer.h -- the records of the machine's mice for Windows XP's raw input
 *                on Windows 2000: the protocol between ExNtos.sys, which sees
 *                them pass (modules/exntos/exntos_pointer.c), and ExUser, which
 *                makes WM_INPUT of them (modules/exuser/exuser_rawpointer.c).
 *
 * WHY THE KERNEL TAKES PART
 * -------------------------
 * Windows XP's win32k makes each RAWMOUSE from the MOUSE_INPUT_DATA the mouse
 * class driver gave it: the counts the mouse sent, whether they are movements
 * or positions, the buttons, and which mouse it was. Windows 2000's win32k
 * reads the same records and tells user mode only where the cursor goes -- in
 * whole pixels, after the pointer speed and acceleration. With the pointer
 * speed turned down three counts of four are gone by then, and no arithmetic
 * brings them back.
 *
 * THE PROTOCOL
 * ------------
 * Requests to \Device\ExNtos (METHOD_BUFFERED), open to every program, as raw
 * input is on Windows XP:
 *   IOCTL_EXPOINTER_START  out: EXPOINTER_STATE. From now on, until the caller's
 *                          handle is closed, the records of every mouse are
 *                          kept for a moment. Called again when a mouse came:
 *                          the new one is included.
 *   IOCTL_EXPOINTER_READ   in: EXPOINTER_READ_REQUEST; out: EXPOINTER_ANSWER with
 *                          as many records as fit, in the order they arrived.
 *   IOCTL_EXPOINTER_NAME   in: the number of a mouse (ULONG); out: its device
 *                          interface's symbolic link, as the kernel stores it
 *                          ("\??\Root#...#{378de44c-...}"), with its end.
 *
 * Every structure is made of 32-bit and 16-bit fields without holes, the same in
 * the kernel and in user mode.
 *============================================================================*/
#ifndef EXPOINTER_H
#define EXPOINTER_H

/* CTL_CODE(FILE_DEVICE_UNKNOWN, 0x820..0x822, METHOD_BUFFERED, FILE_ANY_ACCESS). */
#define IOCTL_EXPOINTER_START       0x00222080UL
#define IOCTL_EXPOINTER_READ        0x00222084UL
#define IOCTL_EXPOINTER_NAME        0x00222088UL

/* MOUSE_INPUT_DATA (ntddmou.h), what the mouse class driver reports. */
typedef struct _EXPOINTER_INPUT {
    unsigned short UnitId;
    unsigned short Flags;               /* MOUSE_MOVE_ABSOLUTE, MOUSE_VIRTUAL_DESKTOP, ... */
    unsigned short ButtonFlags;
    unsigned short ButtonData;          /* the wheel's delta */
    unsigned long  RawButtons;
    long           LastX;
    long           LastY;
    unsigned long  ExtraInformation;
} EXPOINTER_INPUT;                      /* 24 bytes */

/* What a record says. */
#define EXPOINTER_INPUT_SEEN        0   /* Input is what the mouse sent */
#define EXPOINTER_INPUT_MISSED      1   /* the mouse sent the one thing the driver could not see
                                           (EXPOINTER_STATE.MiceNotSeenYet); Input is empty */
#define EXPOINTER_MICE              32  /* the numbers of mice stay below this. A number may stand for
                                           another mouse after the one that had it left: ask for the
                                           names again after each START. */

typedef struct _EXPOINTER_RECORD {
    unsigned long   Time;               /* milliseconds, as GetTickCount counts them */
    unsigned short  Mouse;              /* its number (IOCTL_EXPOINTER_NAME)         */
    unsigned short  Kind;               /* EXPOINTER_INPUT_...                       */
    EXPOINTER_INPUT Input;
} EXPOINTER_RECORD;                     /* 32 bytes */

typedef struct _EXPOINTER_STATE {
    unsigned long Position;             /* where reading begins: Since of the first READ */
    unsigned long MiceWatched;          /* mice whose records are seen ...               */
    unsigned long MiceUnwatched;        /* ... and mice present whose records are not    */
    unsigned long MiceNotSeenYet;       /* of the watched ones, a bit each (1 << number): Windows was
                                           waiting for the mouse's next packet already when the driver
                                           came to it, so that one packet will not be seen. A record
                                           EXPOINTER_INPUT_MISSED says when it has come. */
} EXPOINTER_STATE;

typedef struct _EXPOINTER_READ_REQUEST {
    unsigned long Since;                /* EXPOINTER_STATE.Position, then EXPOINTER_ANSWER.Position */
} EXPOINTER_READ_REQUEST;

typedef struct _EXPOINTER_ANSWER {
    unsigned long    Position;          /* Since of the next READ */
    unsigned long    Count;
    EXPOINTER_RECORD Records[1];        /* Count of them */
} EXPOINTER_ANSWER;
#define EXPOINTER_ANSWER_BYTES(records) (2 * sizeof(unsigned long) + (records) * sizeof(EXPOINTER_RECORD))

#endif /* EXPOINTER_H */
