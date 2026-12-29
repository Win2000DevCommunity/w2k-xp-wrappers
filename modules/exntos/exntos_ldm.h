/*============================================================================
 * exntos_ldm.h -- the database of the dynamic disks, read from the disks
 *                 (exntos_ldm.c).
 *
 * A dynamic disk has a private region: its last megabyte. A header there (and
 * a copy of it in the disk's seventh sector) names the disk, its disk group and
 * the places of the rest; a database, the same on every disk of the group,
 * describes the group's disks, volumes, the copies of a volume ("plexes") and
 * the pieces of a copy ("subdisks").
 *============================================================================*/
#ifndef EXNTOS_LDM_H
#define EXNTOS_LDM_H

#define EXN_SECTOR_BYTES                512u
#define EXN_LDM_REGION_SECTORS          2048u           /* the private region: one megabyte        */
#define EXN_LDM_ID_CHARACTERS           64u             /* an identifier's room; the text ends with a zero */

/* What a disk says about itself ("PRIVHEAD"); places in sectors. */
typedef struct _EXN_LDM_DISK {
    char      DiskId[EXN_LDM_ID_CHARACTERS];            /* "12345678-...", as text                     */
    char      GroupId[EXN_LDM_ID_CHARACTERS];
    ULONGLONG FirstDataSector;                          /* where the volumes' pieces are counted from  */
    ULONGLONG DatabaseSector;                           /* the private region                          */
    ULONG     DiskNumber;                               /* of \Device\HarddiskN; the caller's          */
} EXN_LDM_DISK;

typedef enum _EXN_LDM_LAYOUT {                          /* the database's own numbers */
    ExnLdmStriped = 1,
    ExnLdmConcatenated = 2,                             /* simple and spanned volumes, and mirrors' copies */
    ExnLdmRaid5 = 3
} EXN_LDM_LAYOUT;

/* A piece of a copy, all in sectors. */
typedef struct _EXN_LDM_PIECE {
    ULONG     DiskNumber;
    ULONG     Column;                                   /* 0 when the pieces follow one another        */
    ULONGLONG DiskSector;                               /* from the beginning of the disk              */
    ULONGLONG ColumnSector;                             /* from the beginning of the column            */
    ULONGLONG Sectors;
} EXN_LDM_PIECE;

typedef struct _EXN_LDM_COPY {
    EXN_LDM_LAYOUT Layout;
    ULONG          Columns;
    ULONGLONG      StripeSectors;
    ULONG          FirstPiece, PieceCount;              /* in the volume's pieces                      */
} EXN_LDM_COPY;

#define EXN_LDM_COPIES_AT_MOST          8u
typedef struct _EXN_LDM_VOLUME {
    ULONGLONG     Sectors;
    ULONG         CopyCount;                            /* of those in use                             */
    EXN_LDM_COPY  Copies[EXN_LDM_COPIES_AT_MOST];
    ULONG         PieceCount;
    EXN_LDM_PIECE Pieces[1];
} EXN_LDM_VOLUME;

/* The database as it is read from a disk. */
typedef struct _EXN_LDM_DATABASE {
    const UCHAR *Bytes;                                 /* the region called "config"                  */
    ULONG        Length;
} EXN_LDM_DATABASE;

/*----------------------------------------------------------------------------
 * exntos_ldm.c, without any device: what the sectors say.
 *--------------------------------------------------------------------------*/
/* FALSE when the sector is no such header. */
BOOLEAN  ExnReadLdmHeader(const UCHAR *sector, EXN_LDM_DISK *disk);
BOOLEAN  ExnIsSameDiskGroup(const EXN_LDM_DISK *one, const EXN_LDM_DISK *other);
/* The place of the database's records, from a table of contents ("TOCBLOCK"):
   the first sector within the private region, and how many. */
BOOLEAN  ExnReadLdmContents(const UCHAR *sector, ULONG *firstSector, ULONG *sectors);
/* The volume with this identifier, in pool memory for ExFreePool. `disks` are
   those its pieces may be on. */
NTSTATUS ExnFindLdmVolume(const EXN_LDM_DATABASE *database, const EXN_GUID *volumeId, const EXN_LDM_DISK *disks, ULONG diskCount,
                          EXN_LDM_VOLUME **volume);
/* Where a sector of the volume is in copy `copy`, and how many of those behind it
   follow it on the disk, itself included; the volume's sector that is at a place of a
   disk. FALSE when there is none. */
BOOLEAN  ExnLocateVolumeSector(const EXN_LDM_VOLUME *volume, ULONG copy, ULONGLONG volumeSector, ULONG *diskNumber,
                               ULONGLONG *diskSector, ULONGLONG *sectorsInARow);
BOOLEAN  ExnFindVolumeSector(const EXN_LDM_VOLUME *volume, ULONG diskNumber, ULONGLONG diskSector, ULONGLONG *volumeSector);

#endif /* EXNTOS_LDM_H */
