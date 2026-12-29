/*============================================================================
 * exntos_ldm.c -- reads the database of the dynamic disks (Logical Disk
 *                 Manager) and says where a volume's sectors are.
 *
 * WHY
 * ---
 * Windows XP's dmio.sys tells where a volume's data lies on the disks, which
 * disks belong together and more, from what it keeps in memory. Windows 2000's
 * dmio.sys keeps the same, but answers no such question, and what it has in memory
 * changes under its own locks. The disks say it, too: every dynamic disk of a
 * group has the whole description of the group in its private region, and dmio.sys
 * writes each change there before it takes effect.
 *
 * WHAT IS ON THE DISK
 * -------------------
 * All numbers are big-endian; places count sectors of 512 bytes.
 *
 *   PRIVHEAD  in the disk's seventh sector, with two copies in the private
 *             region, one of them in the disk's last sector: identifiers of the
 *             disk and of its group, as text; the region of the volumes' data;
 *             the private region (1 MB, at the end of the disk)
 *   TOCBLOCK  in the second and third sector of the private region and in the two
 *             before its last: the parts of the region, among them "config", the
 *             database
 *   VMDB      the database's first sector: size and number of the records
 *   VBLK      the records, 128 bytes each. A longer one has several, with a
 *             group number in common.
 *
 * The records used here, each with a number of its own by which the others name
 * it: a volume (0x51: identifier, size), a copy of a volume (0x32: how its
 * pieces are put together), a piece (0x33: disk, place, size) and a disk (0x34,
 * with its identifier as text; 0x44, with the 16 bytes). Many fields have a
 * variable length: a byte that says how many follow.
 *
 * What is read here comes from a disk: nothing is taken for granted. A record is
 * looked at only within its own bytes, sizes are checked before they are added.
 *============================================================================*/
#include "exntos.h"
#include "exntos_ldm.h"

#define LDM_POOL_TAG                    0x6D644C45UL    /* "ELdm" */
#define STATUS_NO_SUCH_DEVICE           ((NTSTATUS)0xC000000EL)
#define STATUS_UNRECOGNIZED_VOLUME      ((NTSTATUS)0xC000014FL)

/*----------------------------------------------------------------------------
 * Big-endian numbers.
 *--------------------------------------------------------------------------*/
static ULONG ReadNumber(const UCHAR *bytes, ULONG count)
{
    ULONG value = 0;
    while (count-- != 0) value = value << 8 | *bytes++;
    return value;
}
static ULONGLONG ReadLongNumber(const UCHAR *bytes)
{
    return (ULONGLONG)ReadNumber(bytes, 4) << 32 | ReadNumber(bytes + 4, 4);
}

/*----------------------------------------------------------------------------
 * The header and the table of contents.
 *--------------------------------------------------------------------------*/
#define HEADER_VERSION                  0x0C            /* USHORT 2; the next one is 11 or 12        */
#define HEADER_MAJOR_VERSION            2u
#define HEADER_DISK_ID                  0x30
#define HEADER_GROUP_ID                 0xB0
#define HEADER_DATA_SECTOR              0x11B
#define HEADER_DATABASE_SECTOR          0x12B
#define CONTENTS_FIRST_PART             0x24            /* a name of 8 bytes, 2 bytes, the place ... */
#define CONTENTS_PART_BYTES             0x22            /* ... the size (8 bytes each), 8 bytes      */
#define CONTENTS_PARTS                  2u
#define CONTENTS_PART_PLACE             0x0A
#define CONTENTS_PART_SIZE              0x12

static BOOLEAN BeginsWith(const UCHAR *bytes, const char *text)
{
    while (*text != 0) if (*bytes++ != (UCHAR)*text++) return FALSE;
    return TRUE;
}

/* An identifier's text; FALSE when it has no end or is empty. */
static BOOLEAN CopyIdentifier(char *identifier, const UCHAR *field)
{
    ULONG length = 0;
    while (length < EXN_LDM_ID_CHARACTERS && field[length] != 0) length++;
    if (length == 0 || length == EXN_LDM_ID_CHARACTERS) return FALSE;
    memset(identifier, 0, EXN_LDM_ID_CHARACTERS);
    memcpy(identifier, field, length);
    return TRUE;
}

BOOLEAN ExnReadLdmHeader(const UCHAR *sector, EXN_LDM_DISK *disk)
{
    if (!BeginsWith(sector, "PRIVHEAD") || ReadNumber(sector + HEADER_VERSION, 2) != HEADER_MAJOR_VERSION ||
        !CopyIdentifier(disk->DiskId, sector + HEADER_DISK_ID) || !CopyIdentifier(disk->GroupId, sector + HEADER_GROUP_ID))
        return FALSE;
    disk->FirstDataSector = ReadLongNumber(sector + HEADER_DATA_SECTOR);
    disk->DatabaseSector = ReadLongNumber(sector + HEADER_DATABASE_SECTOR);
    return TRUE;
}

BOOLEAN ExnReadLdmContents(const UCHAR *sector, ULONG *firstSector, ULONG *sectors)
{
    ULONG part;
    if (!BeginsWith(sector, "TOCBLOCK")) return FALSE;
    for (part = 0; part < CONTENTS_PARTS; part++) {
        const UCHAR *entry = sector + CONTENTS_FIRST_PART + part * CONTENTS_PART_BYTES;
        ULONGLONG place, size;
        if (!BeginsWith(entry, "config")) continue;
        place = ReadLongNumber(entry + CONTENTS_PART_PLACE);
        size = ReadLongNumber(entry + CONTENTS_PART_SIZE);
        if (place == 0 || size == 0 || place >= EXN_LDM_REGION_SECTORS || size > EXN_LDM_REGION_SECTORS - place) return FALSE;
        *firstSector = (ULONG)place;
        *sectors = (ULONG)size;
        return TRUE;
    }
    return FALSE;
}

/*----------------------------------------------------------------------------
 * The records.
 *--------------------------------------------------------------------------*/
#define DATABASE_LAST_RECORD            0x04            /* ULONG: how many there are at most */
#define DATABASE_RECORD_BYTES           0x08
#define DATABASE_FIRST_RECORD           0x0C            /* ... in bytes from the beginning   */

#define RECORD_GROUP                    0x08            /* the parts of a long record        */
#define RECORD_PART                     0x0C            /* USHORT                            */
#define RECORD_PARTS                    0x0E            /* USHORT; 0: a free place           */
#define RECORD_PART_HEADER              0x10            /* a part's bytes begin behind       */
#define RECORD_STATUS                   0x10            /* USHORT                            */
#define RECORD_STATUS_NEW               2u              /* ... not in force yet              */
#define RECORD_FLAGS                    0x12
#define RECORD_KIND                     0x13
#define RECORD_FIELDS                   0x18
#define LARGEST_RECORD                  0x1000u
#define SMALLEST_RECORD_PLACE           0x80u

#define KIND_COPY                       0x32
#define KIND_PIECE                      0x33
#define KIND_DISK_WITH_TEXT             0x34
#define KIND_DISK_WITH_BYTES            0x44
#define KIND_VOLUME                     0x51

/* A record that is looked through from the front; `IsBroken` once a field was not
   within it. */
typedef struct _RECORD_READER {
    const UCHAR *Bytes;
    ULONG        Length, Position;
    BOOLEAN      IsBroken;
} RECORD_READER;

/* The next `count` bytes, or as many zeros. */
static const UCHAR *TakeBytes(RECORD_READER *record, ULONG count)
{
    static const UCHAR kNothing[16];
    const UCHAR *bytes = record->Bytes + record->Position;
    if (record->IsBroken || count > record->Length - record->Position) {
        record->IsBroken = TRUE;
        return kNothing;
    }
    record->Position += count;
    return bytes;
}
static ULONGLONG TakeLongNumber(RECORD_READER *record) { return ReadLongNumber(TakeBytes(record, 8)); }

/* A number of variable length. */
static ULONGLONG TakeNumber(RECORD_READER *record)
{
    ULONG length = *TakeBytes(record, 1), index;
    ULONGLONG value = 0;
    if (length > 8) record->IsBroken = TRUE;
    for (index = 0; index < length && !record->IsBroken; index++) value = value << 8 | *TakeBytes(record, 1);
    return value;
}

/* A text of variable length: where it is, and how long. */
static const UCHAR *TakeText(RECORD_READER *record, ULONG *length)
{
    const UCHAR *text;
    *length = *TakeBytes(record, 1);
    text = record->Bytes + record->Position;
    if (*length > record->Length - record->Position) {
        record->IsBroken = TRUE;
        *length = 0;
    }
    record->Position += *length;
    return text;
}
static void SkipText(RECORD_READER *record) { ULONG length; TakeText(record, &length); }

typedef struct _RECORD_LIST {
    const UCHAR *First;                                 /* the first place                   */
    ULONG        PlaceBytes, Places;
    UCHAR       *Joined;                                /* room for a record in several parts */
} RECORD_LIST;

static BOOLEAN FindRecords(const EXN_LDM_DATABASE *database, RECORD_LIST *list)
{
    ULONG first, places;
    if (database->Length < EXN_SECTOR_BYTES || !BeginsWith(database->Bytes, "VMDB")) return FALSE;
    list->PlaceBytes = ReadNumber(database->Bytes + DATABASE_RECORD_BYTES, 4);
    first = ReadNumber(database->Bytes + DATABASE_FIRST_RECORD, 4);
    if (list->PlaceBytes < SMALLEST_RECORD_PLACE || list->PlaceBytes > EXN_SECTOR_BYTES || first > database->Length) return FALSE;
    places = (database->Length - first) / list->PlaceBytes;
    list->Places = ReadNumber(database->Bytes + DATABASE_LAST_RECORD, 4);
    if (list->Places > places) list->Places = places;
    list->First = database->Bytes + first;
    return TRUE;
}

/* The parts of a long record put together, or FALSE when one is missing. */
static BOOLEAN JoinParts(const RECORD_LIST *list, const UCHAR *firstPart, ULONG parts, ULONG *length)
{
    ULONG group = ReadNumber(firstPart + RECORD_GROUP, 4), partBytes = list->PlaceBytes - RECORD_PART_HEADER, place, found = 0;
    if (parts > (LARGEST_RECORD - RECORD_PART_HEADER) / partBytes) return FALSE;
    memcpy(list->Joined, firstPart, RECORD_PART_HEADER);
    for (place = 0; place < list->Places; place++) {
        const UCHAR *record = list->First + place * list->PlaceBytes;
        ULONG part = ReadNumber(record + RECORD_PART, 2);
        if (!BeginsWith(record, "VBLK") || ReadNumber(record + RECORD_PARTS, 2) != parts ||
            ReadNumber(record + RECORD_GROUP, 4) != group || part >= parts) continue;
        memcpy(list->Joined + RECORD_PART_HEADER + part * partBytes, record + RECORD_PART_HEADER, partBytes);
        found++;
    }
    *length = RECORD_PART_HEADER + parts * partBytes;
    return found == parts;
}

/* The record at a place, ready to be read from its fields on. FALSE when the place
   is free, holds a later part of a record or one that is not in force. */
static BOOLEAN OpenRecord(const RECORD_LIST *list, ULONG place, RECORD_READER *record, UCHAR *kind, UCHAR *flags)
{
    const UCHAR *bytes = list->First + place * list->PlaceBytes;
    ULONG parts, length = list->PlaceBytes;
    if (!BeginsWith(bytes, "VBLK")) return FALSE;
    parts = ReadNumber(bytes + RECORD_PARTS, 2);
    if (parts == 0 || ReadNumber(bytes + RECORD_PART, 2) != 0) return FALSE;
    if (parts > 1) {
        if (!JoinParts(list, bytes, parts, &length)) return FALSE;
        bytes = list->Joined;
    }
    if (ReadNumber(bytes + RECORD_STATUS, 2) == RECORD_STATUS_NEW) return FALSE;
    *kind = bytes[RECORD_KIND];
    *flags = bytes[RECORD_FLAGS];
    record->Bytes = bytes;
    record->Length = length;
    record->Position = RECORD_FIELDS;
    record->IsBroken = FALSE;
    return TRUE;
}

/*----------------------------------------------------------------------------
 * What the records say.
 *--------------------------------------------------------------------------*/
#define FLAG_COPY_HAS_COLUMNS           0x10
#define FLAG_PIECE_HAS_COLUMN           0x08

typedef struct _VOLUME_RECORD { ULONGLONG Number, Sectors; EXN_GUID Identifier; } VOLUME_RECORD;
typedef struct _COPY_RECORD { ULONGLONG Number, Volume, StripeSectors, Columns; UCHAR Layout; BOOLEAN IsInUse; } COPY_RECORD;
typedef struct _PIECE_RECORD { ULONGLONG Number, Copy, Disk, DataSector, ColumnSector, Sectors, Column; } PIECE_RECORD;

/* An identifier as the disk has it: the numbers of a GUID with the high byte first. */
static void ReadIdentifier(EXN_GUID *identifier, const UCHAR *bytes)
{
    identifier->Data1 = ReadNumber(bytes, 4);
    identifier->Data2 = (USHORT)ReadNumber(bytes + 4, 2);
    identifier->Data3 = (USHORT)ReadNumber(bytes + 6, 2);
    memcpy(identifier->Data4, bytes + 8, sizeof(identifier->Data4));
}

/* A volume's record: its number, its name, the kind ("gen", "raid5"), a text, the
   state (14 bytes), a byte for the kind and more (7 bytes), how many copies ...,
   16 bytes, the size, 4 bytes, the partition's type, the identifier. */
static BOOLEAN ReadVolumeRecord(RECORD_READER *record, VOLUME_RECORD *volume)
{
    volume->Number = TakeNumber(record);
    SkipText(record);
    SkipText(record);
    SkipText(record);
    TakeBytes(record, 14);
    TakeBytes(record, 7);
    TakeNumber(record);
    TakeBytes(record, 16);
    volume->Sectors = TakeNumber(record);
    TakeBytes(record, 5);
    ReadIdentifier(&volume->Identifier, TakeBytes(record, 16));
    return !record->IsBroken;
}

/* A copy's record: its number, its name, its state ("ACTIVE"), the layout, 4 bytes,
   how many pieces, 16 bytes, the volume; with the flag the stripe's size and how many
   columns. */
static BOOLEAN ReadCopyRecord(RECORD_READER *record, UCHAR flags, COPY_RECORD *copy)
{
    const UCHAR *state;
    ULONG length;
    copy->Number = TakeNumber(record);
    SkipText(record);
    state = TakeText(record, &length);
    copy->IsInUse = length == 6 && BeginsWith(state, "ACTIVE");
    copy->Layout = *TakeBytes(record, 1);
    TakeBytes(record, 4);
    TakeNumber(record);
    TakeBytes(record, 16);
    copy->Volume = TakeNumber(record);
    copy->StripeSectors = 0;
    copy->Columns = 1;
    if ((flags & FLAG_COPY_HAS_COLUMNS) != 0) {
        TakeBytes(record, 1);
        copy->StripeSectors = TakeNumber(record);
        copy->Columns = TakeNumber(record);
    }
    return !record->IsBroken;
}

/* A piece's record: its number, its name, 12 bytes, its place in the disk's data and
   in the column, its size, the copy, the disk; with the flag the column. */
static BOOLEAN ReadPieceRecord(RECORD_READER *record, UCHAR flags, PIECE_RECORD *piece)
{
    piece->Number = TakeNumber(record);
    SkipText(record);
    TakeBytes(record, 12);
    piece->DataSector = TakeLongNumber(record);
    piece->ColumnSector = TakeLongNumber(record);
    piece->Sectors = TakeNumber(record);
    piece->Copy = TakeNumber(record);
    piece->Disk = TakeNumber(record);
    piece->Column = (flags & FLAG_PIECE_HAS_COLUMN) != 0 ? TakeNumber(record) : 0;
    return !record->IsBroken;
}

static ULONG HexDigit(char character)
{
    if (character >= '0' && character <= '9') return (ULONG)(character - '0');
    if (character >= 'a' && character <= 'f') return (ULONG)(character - 'a') + 10;
    if (character >= 'A' && character <= 'F') return (ULONG)(character - 'A') + 10;
    return 0x10;
}

/* Whether a disk's identifier, the text of its header, has these digits: `digits` as
   text with the same dashes, or as the bytes themselves. */
static BOOLEAN IsIdentifierText(const char *identifier, const UCHAR *digits, ULONG length)
{
    ULONG index;
    for (index = 0; index < length && identifier[index] != 0; index++)
        if ((identifier[index] | 0x20) != (digits[index] | 0x20)) return FALSE;
    return index == length && identifier[index] == 0;
}
static BOOLEAN IsIdentifierBytes(const char *identifier, const UCHAR *bytes)
{
    ULONG digit;
    for (digit = 0; digit < 2 * 16; digit++) {
        ULONG expected = (digit & 1) == 0 ? (ULONG)*bytes >> 4 : (ULONG)*bytes & 0x0F;
        if (*identifier == '-') identifier++;
        if (HexDigit(*identifier++) != expected) return FALSE;
        if ((digit & 1) != 0) bytes++;
    }
    return *identifier == 0;
}

BOOLEAN ExnIsSameDiskGroup(const EXN_LDM_DISK *one, const EXN_LDM_DISK *other)
{
    ULONG length = 0;
    while (other->GroupId[length] != 0) length++;
    return IsIdentifierText(one->GroupId, (const UCHAR *)other->GroupId, length);
}

/* Which of the disks a disk's record is about; `diskCount` when none. */
static ULONG DiskOfRecord(RECORD_READER *record, UCHAR kind, const EXN_LDM_DISK *disks, ULONG diskCount, ULONGLONG *number)
{
    const UCHAR *identifier;
    ULONG length = 0, index;
    *number = TakeNumber(record);
    SkipText(record);
    identifier = kind == KIND_DISK_WITH_TEXT ? TakeText(record, &length) : TakeBytes(record, 16);
    for (index = 0; index < diskCount && !record->IsBroken; index++)
        if (kind == KIND_DISK_WITH_TEXT ? IsIdentifierText(disks[index].DiskId, identifier, length)
                                        : IsIdentifierBytes(disks[index].DiskId, identifier)) return index;
    return diskCount;
}

/*----------------------------------------------------------------------------
 * A volume put together.
 *--------------------------------------------------------------------------*/
#define COLUMNS_AT_MOST                 32u             /* the Logical Disk Manager's own limit */
#define PIECES_AT_MOST                  1024u

/* The volume, and the numbers by which its copies and the disks are named. */
typedef struct _VOLUME_IN_THE_MAKING {
    const EXN_LDM_DISK *Disks;
    ULONG               DiskCount;
    ULONGLONG          *DiskNumbers;                    /* the record of each disk; 0: not found      */
    ULONGLONG           CopyNumbers[EXN_LDM_COPIES_AT_MOST];
    EXN_LDM_VOLUME     *Volume;
} VOLUME_IN_THE_MAKING;

static BOOLEAN FindVolumeRecord(const RECORD_LIST *list, const EXN_GUID *identifier, VOLUME_RECORD *volume)
{
    RECORD_READER record;
    UCHAR kind, flags;
    ULONG place;
    for (place = 0; place < list->Places; place++)
        if (OpenRecord(list, place, &record, &kind, &flags) && kind == KIND_VOLUME && ReadVolumeRecord(&record, volume) &&
            ExnIsSameGuid(&volume->Identifier, identifier)) return TRUE;
    return FALSE;
}

static void FindDisks(const RECORD_LIST *list, VOLUME_IN_THE_MAKING *making)
{
    RECORD_READER record;
    UCHAR kind, flags;
    ULONG place, disk;
    ULONGLONG number;
    for (place = 0; place < list->Places; place++) {
        if (!OpenRecord(list, place, &record, &kind, &flags) || (kind != KIND_DISK_WITH_TEXT && kind != KIND_DISK_WITH_BYTES)) continue;
        disk = DiskOfRecord(&record, kind, making->Disks, making->DiskCount, &number);
        if (disk < making->DiskCount) making->DiskNumbers[disk] = number;
    }
}

/* A copy that is in use and whose record makes sense. */
static BOOLEAN IsUsableCopy(const COPY_RECORD *copy)
{
    if (!copy->IsInUse) return FALSE;
    if (copy->Layout == ExnLdmConcatenated) return TRUE;
    if (copy->StripeSectors == 0 || copy->StripeSectors > 0xFFFFFFFFUL || copy->Columns > COLUMNS_AT_MOST) return FALSE;
    return (copy->Layout == ExnLdmStriped && copy->Columns >= 2) || (copy->Layout == ExnLdmRaid5 && copy->Columns >= 3);
}

static void FindCopies(const RECORD_LIST *list, ULONGLONG volumeNumber, VOLUME_IN_THE_MAKING *making)
{
    EXN_LDM_VOLUME *volume = making->Volume;
    RECORD_READER record;
    COPY_RECORD copy;
    UCHAR kind, flags;
    ULONG place;
    for (place = 0; place < list->Places && volume->CopyCount < EXN_LDM_COPIES_AT_MOST; place++) {
        EXN_LDM_COPY *made = &volume->Copies[volume->CopyCount];
        if (!OpenRecord(list, place, &record, &kind, &flags) || kind != KIND_COPY || !ReadCopyRecord(&record, flags, &copy) ||
            copy.Volume != volumeNumber || !IsUsableCopy(&copy)) continue;
        made->Layout = (EXN_LDM_LAYOUT)copy.Layout;
        made->Columns = copy.Layout == ExnLdmConcatenated ? 1 : (ULONG)copy.Columns;
        made->StripeSectors = copy.StripeSectors;
        making->CopyNumbers[volume->CopyCount++] = copy.Number;
    }
}

/* Puts a piece behind those of its copy that come before it. */
static void AddPiece(EXN_LDM_VOLUME *volume, EXN_LDM_COPY *copy, const EXN_LDM_PIECE *piece)
{
    ULONG at = volume->PieceCount++;
    copy->PieceCount++;
    for (; at > copy->FirstPiece; at--) {
        const EXN_LDM_PIECE *before = &volume->Pieces[at - 1];
        if (before->Column < piece->Column || (before->Column == piece->Column && before->ColumnSector <= piece->ColumnSector)) break;
        volume->Pieces[at] = *before;
    }
    volume->Pieces[at] = *piece;
}

/* The pieces of the copies, copy by copy, or only how many there are. A piece on a
   disk that is not there has no place. */
static ULONG FindPieces(const RECORD_LIST *list, VOLUME_IN_THE_MAKING *making, BOOLEAN onlyCount)
{
    EXN_LDM_VOLUME *volume = making->Volume;
    RECORD_READER record;
    PIECE_RECORD found;
    EXN_LDM_PIECE piece;
    UCHAR kind, flags;
    ULONG place, copyIndex, disk, count = 0;
    for (copyIndex = 0; copyIndex < volume->CopyCount; copyIndex++) {
        EXN_LDM_COPY *copy = &volume->Copies[copyIndex];
        if (!onlyCount) copy->FirstPiece = volume->PieceCount;
        for (place = 0; place < list->Places; place++) {
            if (!OpenRecord(list, place, &record, &kind, &flags) || kind != KIND_PIECE || !ReadPieceRecord(&record, flags, &found) ||
                found.Copy != making->CopyNumbers[copyIndex] || found.Column >= copy->Columns) continue;
            for (disk = 0; disk < making->DiskCount && (making->DiskNumbers[disk] != found.Disk || found.Disk == 0); disk++) { }
            if (disk == making->DiskCount) continue;
            count++;
            if (onlyCount) continue;
            piece.DiskNumber = making->Disks[disk].DiskNumber;
            piece.Column = (ULONG)found.Column;
            piece.DiskSector = making->Disks[disk].FirstDataSector + found.DataSector;
            piece.ColumnSector = found.ColumnSector;
            piece.Sectors = found.Sectors;
            AddPiece(volume, copy, &piece);
        }
    }
    return count;
}

NTSTATUS ExnFindLdmVolume(const EXN_LDM_DATABASE *database, const EXN_GUID *volumeId, const EXN_LDM_DISK *disks, ULONG diskCount,
                          EXN_LDM_VOLUME **volume)
{
    VOLUME_IN_THE_MAKING making;
    EXN_LDM_VOLUME withoutPieces;
    VOLUME_RECORD found;
    RECORD_LIST list;
    ULONG pieces, diskNumberBytes = diskCount * sizeof(ULONGLONG), bytes;
    NTSTATUS status = STATUS_NO_SUCH_DEVICE;

    *volume = NULL;
    if (!FindRecords(database, &list)) return STATUS_UNRECOGNIZED_VOLUME;
    list.Joined = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, LARGEST_RECORD + diskNumberBytes, LDM_POOL_TAG);
    if (list.Joined == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    making.Disks = disks;
    making.DiskCount = diskCount;
    making.DiskNumbers = (ULONGLONG *)(list.Joined + LARGEST_RECORD);
    making.Volume = &withoutPieces;
    memset(making.DiskNumbers, 0, diskNumberBytes);
    memset(&withoutPieces, 0, sizeof(withoutPieces));
    if (FindVolumeRecord(&list, volumeId, &found)) {
        withoutPieces.Sectors = found.Sectors;
        FindCopies(&list, found.Number, &making);
        FindDisks(&list, &making);
        pieces = FindPieces(&list, &making, TRUE);
        if (pieces != 0 && pieces <= PIECES_AT_MOST) {
            bytes = sizeof(withoutPieces) + (pieces - 1) * sizeof(EXN_LDM_PIECE);
            making.Volume = (EXN_LDM_VOLUME *)ExAllocatePoolWithTag(PAGED_POOL, bytes, LDM_POOL_TAG);
            if (making.Volume != NULL) {
                memset(making.Volume, 0, bytes);
                memcpy(making.Volume, &withoutPieces, sizeof(withoutPieces));
                FindPieces(&list, &making, FALSE);
                *volume = making.Volume;
            }
            status = making.Volume != NULL ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    ExFreePool(list.Joined);
    return status;
}

/*----------------------------------------------------------------------------
 * Where a sector is.
 *--------------------------------------------------------------------------*/
/* The column that holds the parity of a row of a RAID-5 volume: the last one for
   the first row, then one further to the left with each row. The data begin in the
   column behind it and go on in the first. */
static ULONG ParityColumn(const EXN_LDM_COPY *copy, ULONGLONG row)
{
    ULONG rowInTurn = (ULONG)(row - row / copy->Columns * copy->Columns);
    return copy->Columns - 1 - rowInTurn;
}

BOOLEAN ExnLocateVolumeSector(const EXN_LDM_VOLUME *volume, ULONG copyIndex, ULONGLONG volumeSector, ULONG *diskNumber,
                              ULONGLONG *diskSector, ULONGLONG *sectorsInARow)
{
    const EXN_LDM_COPY *copy = &volume->Copies[copyIndex];
    ULONGLONG columnSector = volumeSector, inARow = volume->Sectors - volumeSector, inThePiece;
    ULONG column = 0, index;
    if (copyIndex >= volume->CopyCount || volumeSector >= volume->Sectors) return FALSE;
    if (copy->Layout != ExnLdmConcatenated) {
        ULONG dataColumns = copy->Layout == ExnLdmRaid5 ? copy->Columns - 1 : copy->Columns;
        ULONGLONG stripe = volumeSector / copy->StripeSectors, row = stripe / dataColumns;
        column = (ULONG)(stripe - row * dataColumns);
        if (copy->Layout == ExnLdmRaid5) column = (ParityColumn(copy, row) + 1 + column) % copy->Columns;
        columnSector = row * copy->StripeSectors + (volumeSector - stripe * copy->StripeSectors);
        if (inARow > (stripe + 1) * copy->StripeSectors - volumeSector) inARow = (stripe + 1) * copy->StripeSectors - volumeSector;
    }
    for (index = copy->FirstPiece; index < copy->FirstPiece + copy->PieceCount; index++) {
        const EXN_LDM_PIECE *piece = &volume->Pieces[index];
        if (piece->Column != column || columnSector < piece->ColumnSector || columnSector - piece->ColumnSector >= piece->Sectors) continue;
        *diskNumber = piece->DiskNumber;
        *diskSector = piece->DiskSector + (columnSector - piece->ColumnSector);
        inThePiece = piece->Sectors - (columnSector - piece->ColumnSector);
        *sectorsInARow = inARow < inThePiece ? inARow : inThePiece;
        return TRUE;
    }
    return FALSE;
}

/* The volume's sector in a piece of a copy; FALSE for the parity's. */
static BOOLEAN VolumeSectorOf(const EXN_LDM_COPY *copy, ULONG column, ULONGLONG columnSector, ULONGLONG *volumeSector)
{
    ULONGLONG row;
    ULONG dataColumns = copy->Columns, parityColumn;
    if (copy->Layout == ExnLdmConcatenated) {
        *volumeSector = columnSector;
        return TRUE;
    }
    row = columnSector / copy->StripeSectors;
    if (copy->Layout == ExnLdmRaid5) {
        parityColumn = ParityColumn(copy, row);
        if (column == parityColumn) return FALSE;
        column = (column + copy->Columns - parityColumn - 1) % copy->Columns;
        dataColumns--;
    }
    *volumeSector = (row * dataColumns + column) * copy->StripeSectors + (columnSector - row * copy->StripeSectors);
    return TRUE;
}

BOOLEAN ExnFindVolumeSector(const EXN_LDM_VOLUME *volume, ULONG diskNumber, ULONGLONG diskSector, ULONGLONG *volumeSector)
{
    ULONG copyIndex, index;
    for (copyIndex = 0; copyIndex < volume->CopyCount; copyIndex++) {
        const EXN_LDM_COPY *copy = &volume->Copies[copyIndex];
        for (index = copy->FirstPiece; index < copy->FirstPiece + copy->PieceCount; index++) {
            const EXN_LDM_PIECE *piece = &volume->Pieces[index];
            if (piece->DiskNumber == diskNumber && diskSector >= piece->DiskSector && diskSector - piece->DiskSector < piece->Sectors &&
                VolumeSectorOf(copy, piece->Column, piece->ColumnSector + (diskSector - piece->DiskSector), volumeSector))
                return *volumeSector < volume->Sectors;
        }
    }
    return FALSE;
}
